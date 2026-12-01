//! The overlay's checks, reads and in-VM entries (skein next, SPEC.md section 7): calls of the
//! engine (input kind "call"), by `fn`:
//!
//!   admits            the check `<app>.admits` on `/<app>/submit` (read only, after chain.beef):
//!                     {pass: {blocks: [<the verdict record's CID>]}} when a served topic admits the
//!                     BEEF's subject now — judged once, here: the step admits from that record
//!                     (O2-1) — else {reject: {status: 422, code: "ERR_NOT_ADMITTED", reason}} —
//!                     undecided too; nothing persists
//!   unjudged          the recheck `<app>.unjudged` on `/<app>/sync` (F1; at COMMIT, read only):
//!                     {pass: {}} unless the overlay judged everything in the delivery already (its
//!                     own record) and the BEEF proves nothing the chain state holds unproven —
//!                     then {reject: {status: 409, code: "ERR_JUDGED", reason}}, nothing written
//!   lookup            read row `/<app>/lookup` (POST, JSON {service, query}) → {type: "output-list",
//!                     outputs: [{beef, outputIndex, context?}]}; X-Aggregation: yes → the compact form
//!   listTopicManagers, listLookupServiceProviders        read rows `/<app>/listTopicManagers`, …
//!   topicDocumentation (?manager=…), lookupDocumentation (?lookupService=…)   read rows
//!   holds (?txid=…)   read row (skein-overlay#4) → {txid, tx, via, outpoint?, beef?} or {}
//!   anchors (?topic=…&heights=…), admitted (?topic=…&fromHeight=…&toHeight=…&limit=…)   read rows
//!   sync              read row `/<app>/syncFrame` (0.15.0): the request body one dag-cbor frame of the
//!                     sync protocol, the answer one frame (`syncAnswer`)
//!   intake            in-VM, from a program of the instance in its step (skein-amm's amm-validator):
//!                     {app, beef, topics, offChainValues?} → the verdict (submit.zig `intake`)
//!   register / deregister / registerLookup / deregisterLookup   in-VM, from a program of the
//!                     instance in its step (registry.zig `byCall`) → {fn, result} | {fn, error}
//!
//! A read row's call names no program of its own: the engine's app is the one its row's handler
//! names (`<app>.<fn>`; config.zig `matchedApp`). A read writes nothing and logs nothing. Listings
//! and documentation are the programs' own answers: each configured topic's or service's program is
//! called (fn "metadata" / "documentation", topic.zig and lookup.zig); they read no file.
const std = @import("std");
const c = @import("chain");
const vm = @import("sk");
const ev_ = @import("engine_vm.zig");
const submit_mod = @import("submit.zig");
const calls = @import("calls.zig");
const state = @import("state.zig");
const registry = @import("registry.zig");
const config = @import("config.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const State = state.State;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

// ---------------------------------------------------------------- answers

pub fn respond(a: Allocator, status: u64, typ: []const u8, body: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "status", .value = .{ .uint = status } },
        .{ .key = "type", .value = .{ .text = typ } },
        .{ .key = "body", .value = .{ .bytes = body } },
    }) };
}

fn jsonOf(a: Allocator, v: anytype) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(v, .{}, &out.writer);
    return out.written();
}

/// overlay-express's error form: {status: "error", message}.
pub fn failure(a: Allocator, status: u64, message: []const u8) !Value {
    return respond(a, status, "application/json", try jsonOf(a, .{ .status = "error", .message = message }));
}

/// A dag-cbor answer: `{status, type: "application/cbor", body: <v encoded>}`.
pub fn cborAnswer(a: Allocator, status: u64, v: Value) !Value {
    return respond(a, status, "application/cbor", try cbor.encode(a, v));
}

/// A dag-cbor value as JSON (bytes as a number array, links as {"/": hex}).
fn writeJson(a: Allocator, jw: *std.json.Stringify, v: Value) !void {
    switch (v) {
        .uint => |n| try jw.write(n),
        .nint => |n| try jw.write(-1 - @as(i128, n)),
        .text => |t| try jw.write(t),
        .boolean => |b| try jw.write(b),
        .null => try jw.write(null),
        .float => |f| try jw.write(f),
        .bytes => |b| {
            try jw.beginArray();
            for (b) |x| try jw.write(x);
            try jw.endArray();
        },
        .cid => |cv| {
            try jw.beginObject();
            try jw.objectField("/");
            try jw.write(try vm.hexAlloc(a, cv));
            try jw.endObject();
        },
        .array => |xs| {
            try jw.beginArray();
            for (xs) |x| try writeJson(a, jw, x);
            try jw.endArray();
        },
        .map => |es| {
            try jw.beginObject();
            for (es) |e| {
                try jw.objectField(e.key);
                try writeJson(a, jw, e.value);
            }
            try jw.endObject();
        },
    }
}

fn toJson(a: Allocator, v: Value) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try writeJson(a, &jw, v);
    return out.written();
}

/// Client JSON → dag-cbor: integers stay integers; a non-integral number is refused (dag-cbor floats are not canonical here).
fn fromJson(a: Allocator, j: std.json.Value) !Value {
    return switch (j) {
        .null => .null,
        .bool => |b| .{ .boolean = b },
        .integer => |i| if (i >= 0) .{ .uint = @intCast(i) } else .{ .nint = @intCast(-1 - i) },
        .float, .number_string => error.NonIntegralNumber,
        .string => |s| .{ .text = s },
        .array => |arr| blk: {
            const out = try a.alloc(Value, arr.items.len);
            for (arr.items, out) |x, *o| o.* = try fromJson(a, x);
            break :blk .{ .array = out };
        },
        .object => |o| blk: {
            var es: std.ArrayList(cbor.Entry) = .empty;
            var it = o.iterator();
            while (it.next()) |e| try es.append(a, .{ .key = e.key_ptr.*, .value = try fromJson(a, e.value_ptr.*) });
            break :blk .{ .map = es.items };
        },
    };
}

// ---------------------------------------------------------------- the request

fn header(req: Value, name: []const u8) ?[]const u8 {
    const hs = req.get("headers") orelse return null;
    return hs.getText(name);
}

/// One query parameter, percent-decoded.
fn param(a: Allocator, req: Value, name: []const u8) !?[]const u8 {
    const q = req.getText("query") orelse return null;
    var it = std.mem.splitScalar(u8, if (std.mem.startsWith(u8, q, "?")) q[1..] else q, '&');
    while (it.next()) |kv| {
        const i = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        if (!eql(u8, kv[0..i], name)) continue;
        const v = try a.dupe(u8, kv[i + 1 ..]);
        for (v) |*ch| if (ch.* == '+') {
            ch.* = ' ';
        };
        return std.Uri.percentDecodeInPlace(v);
    }
    return null;
}

fn writeVarInt(a: Allocator, out: *std.ArrayList(u8), v: u64) !void {
    if (v < 0xfd) return out.append(a, @intCast(v));
    const n: usize, const f: u8 = if (v <= 0xffff) .{ 2, 0xfd } else if (v <= 0xffff_ffff) .{ 4, 0xfe } else .{ 8, 0xff };
    try out.append(a, f);
    for (0..n) |i| try out.append(a, @truncate(v >> @intCast(8 * i)));
}

// ---------------------------------------------------------------- config

/// A name → program map from the config (defaults.<key>, a JSON object in a string: the app record's
/// `config.overlay` or the genesis's, config.zig).
pub const configMap = calls.configObject;

/// The program record a served name runs: `programs` (the app's roles, or the genesis's) by the configured name.
pub const programFor = calls.configuredProgram;

/// The overlay's state over the chain state, through the call's store (its write cache).
fn load(a: Allocator, in: Value) !State {
    var l = try ev_.load(a, in);
    l.st.now = @intCast(in.getUint("now") orelse 0);
    return l.st;
}

// ---------------------------------------------------------------- the handlers

/// A call of the engine (input kind "call"): the checks, reads and in-VM entries above.
pub fn call(a: Allocator, call_in: Value) !void {
    const func = call_in.getText("fn") orelse return error.BadInput;
    const arg = try vm.callArg(a, call_in);
    // 0.18.0 (skein-overlay#10): a registration by a program of the instance, in its step.
    if (registry.isRegistration(func)) return vm.answer(a, try registry.byCall(a, ev_.effects(), call_in, func, arg));
    // 0.28.0: a program of the instance's submission in its own step (submit.zig `intake`).
    if (eql(u8, func, "intake")) return vm.answer(a, try intakeCall(a, call_in, arg));
    // The topics, lookup services and programs: the app record's (#72, config.zig: the app the
    // row's handler names), else the genesis's.
    const in = try ev_.configured(a, call_in, arg);
    if (eql(u8, func, "admits")) return vm.answer(a, try admitsCheck(a, in, arg));
    if (eql(u8, func, "unjudged")) return vm.answer(a, try unjudgedCheck(a, in, arg));
    const out = if (eql(u8, func, "lookup"))
        try lookup(a, in, arg)
    else if (eql(u8, func, "listTopicManagers"))
        try listing(a, in, "overlayTopics")
    else if (eql(u8, func, "listLookupServiceProviders"))
        try listing(a, in, "overlayLookups")
    else if (eql(u8, func, "topicDocumentation"))
        try documentation(a, in, "overlayTopics", (try param(a, arg, "manager")) orelse "", "Topic manager")
    else if (eql(u8, func, "lookupDocumentation"))
        try documentation(a, in, "overlayLookups", (try param(a, arg, "lookupService")) orelse "", "Lookup service")
    else if (eql(u8, func, "holds"))
        try holds(a, in, arg)
    else if (eql(u8, func, "anchors"))
        try anchors(a, in, arg)
    else if (eql(u8, func, "admitted"))
        try admitted(a, in, arg)
    else if (eql(u8, func, "sync"))
        try sync(a, in, arg)
    else
        return error.UnknownFunction;
    try vm.answer(a, out);
}

/// `<app>.admits` (SPEC 7, the public row's second check, after chain.beef): the package's body is
/// the envelope chain.beef wrote (its blocks visible to this call); judged by every served topic
/// over the state as committed (submit.zig `admits`), ONCE (plan-K2 §4, O2-1): on a pass the verdict
/// record is put and named in the answer's blocks (the kernel writes it at COMMIT and lists it in the
/// entry's `door.blocks`; the package is handed back as it came). → {pass: {blocks: [<cid>]}} |
/// {reject: {status, code, reason}}.
pub fn admitsCheck(a: Allocator, in: Value, arg: Value) !Value {
    const req = arg.get("request") orelse return reject(a, 400, "admits is a request row's check");
    const body = (req.get("payload") orelse return reject(a, 400, "a request with no payload")).get("body") orelse Value.null;
    const beef = submit_mod.Input.of(body) orelse return reject(a, 400, "the body is no BEEF envelope: chain.beef comes first on the row");
    var st = try load(a, in);
    const verdict = switch (try submit_mod.admits(a, ev_.caller(), &st, in, beef)) {
        .refused => |why| return reject(a, 422, why),
        .verdict => |v| v,
    };
    const vc = try vm.store().putValue(a, verdict);
    return .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "pass", .value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "blocks", .value = .{ .array = try a.dupe(Value, &.{.{ .cid = vc }}) } },
    }) } }}) };
}

/// `<app>.unjudged` (F1, build-review-2026-11-30 item 4): the sync row's recheck, at COMMIT, at the
/// tip, read only. The package's body is the envelope chain.beef wrote (its blocks visible); passed
/// unless the overlay judged everything in the delivery already by its own record and the BEEF
/// proves nothing the chain state holds unproven (submit.zig `judgedAlready`) → {pass: {}} |
/// {reject: {status: 409, code: "ERR_JUDGED", reason}}. Puts nothing.
pub fn unjudgedCheck(a: Allocator, in: Value, arg: Value) !Value {
    const req = arg.get("request") orelse return reject(a, 400, "unjudged is a request row's recheck");
    const body = (req.get("payload") orelse return reject(a, 400, "a request with no payload")).get("body") orelse Value.null;
    const beef = submit_mod.Input.of(body) orelse return reject(a, 400, "the body is no BEEF envelope: chain.beef comes first on the row");
    var st = try load(a, in);
    const why = (try submit_mod.judgedAlready(a, &st, try calls.servedTopics(a, in), beef)) orelse
        return .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "pass", .value = .{ .map = &.{} } }}) };
    return .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "reject", .value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "status", .value = .{ .uint = 409 } },
        .{ .key = "code", .value = .{ .text = "ERR_JUDGED" } },
        .{ .key = "reason", .value = .{ .text = why } },
    }) } }}) };
}

fn reject(a: Allocator, status: u64, reason: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "reject", .value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "status", .value = .{ .uint = status } },
        .{ .key = "code", .value = .{ .text = "ERR_NOT_ADMITTED" } },
        .{ .key = "reason", .value = .{ .text = reason } },
    }) } }}) };
}

/// The answer of `/<app>/submit` after the intake (BRC-22; B11 [D]: the door's verdict, whatever the
/// admission came to): 400 when the chain app rejects the subject (never admitted, plan-K2 ruling
/// Q4.2) or the body did not decode; else 200 with the STEAK of the verdict record (`verdict`, the
/// submission's event): per served topic its judgement of the subject there (`coinsRemoved` the
/// previous coins it does not retain), else — the topic judged it before the door, the verdict
/// carrying none — its `applied` record, else empty.
pub fn submitAnswer(a: Allocator, st: *State, t: submit_mod.Taken, verdict: ?Value, topics: []const []const u8) !Value {
    if (t.outcome == .rejected) if (t.reason) |why| if ((try st.ch.holds(t.txid)) == false or (try st.ch.status(t.txid)) == .rejected) return failure(a, 400, why);
    const v = verdict orelse return emptySteak(a, topics);
    const js = v.getArray("topics") orelse return error.BadEvent;
    const entries = try a.alloc([3][]const u64, topics.len);
    for (topics, entries) |t_, *e| {
        e.* = .{ &.{}, &.{}, &.{} };
        for (js) |j| {
            if (!eql(u8, j.getText("topic") orelse "", t_)) continue;
            const retain = try uintsJson(a, j.getArray("coinsToRetain") orelse &.{});
            var removed: std.ArrayList(u64) = .empty;
            for (try uintsJson(a, j.getArray("previousCoins") orelse &.{})) |p| if (std.mem.indexOfScalar(u64, retain, p) == null) try removed.append(a, p);
            e.* = .{ try uintsJson(a, j.getArray("outputsToAdmit") orelse &.{}), retain, removed.items };
            break;
        } else if (try st.appliedRecord(t_, t.txid)) |rec| {
            e.* = .{ try uintsJson(a, rec.getArray("outputsToAdmit") orelse &.{}), try uintsJson(a, rec.getArray("coinsToRetain") orelse &.{}), try uintsJson(a, rec.getArray("coinsRemoved") orelse &.{}) };
        }
    }
    return respond(a, 200, "application/json", try jsonOf(a, Steak{ .topics = topics, .entries = entries }));
}

/// The answer of `/<app>/sync` after the intake: `{txid, verdict: admitted | undecided | repeated |
/// rejected, reason?}` (dag-cbor).
pub fn syncIntakeAnswer(a: Allocator, t: submit_mod.Taken) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(t.txid)) } },
        .{ .key = "verdict", .value = .{ .text = @tagName(t.outcome) } },
    });
    if (t.reason) |r| try es.append(a, .{ .key = "reason", .value = .{ .text = r } });
    return cborAnswer(a, 200, .{ .map = es.items });
}

/// A call that admitted ended (the in-VM `intake`): the records it wrote kept, the beats
/// re-declared, the state saved (the head advanced when it changed), its result record kept — all
/// the calling step's.
fn callTail(a: Allocator, in: Value, loaded: anytype, op: []const u8, done: ?submit_mod.Stepped) !void {
    const engine = @import("engine.zig");
    var fields: std.ArrayList(cbor.Entry) = .empty;
    if (done) |d| try engine.steppedFields(a, d, &fields);
    const beats = try engine.emitBeats(a, in, &loaded.st);
    if (beats > 0) try fields.append(a, .{ .key = "beats", .value = .{ .uint = beats } });
    const new_state = try loaded.st.save();
    if (loaded.head == null or !eql(u8, loaded.head.?, new_state)) try vm.advance(try ev_.stateHead(a, in), new_state);
    try fields.append(a, .{ .key = "state", .value = .{ .cid = new_state } });
    try vm.keep(try vm.store().putValue(a, try registry.resultRecord(a, op, fields.items)));
}

/// fn "intake" (0.28.0): a program of the instance's submission in its own step, run as every
/// submission is (submit.zig `intake`) and answered with the verdict. `args.app` names the app whose
/// overlay it is; its configuration is that app's record, its engine the role `overlay`. The writes
/// are the engine's own scope's (the kernel's rule for a callee). A kernel call (no step) is refused:
/// it writes.
fn intakeCall(a: Allocator, call_in: Value, arg: Value) !Value {
    const sv = call_in.get("step") orelse return error.IntakeWrites;
    const app = arg.getText("app") orelse return error.IntakeNamesNoApp;
    const match = try mapOf(a, &.{.{ .key = "match", .value = try mapOf(a, &.{.{ .key = "app", .value = .{ .text = app } }}) }});
    if ((try config.matchedApp(a, ev_.heads(), vm.store(), call_in, match)) == null) return error.NoOverlayEngine;
    const in = try ev_.configured(a, call_in, match);
    var loaded = try ev_.load(a, in);
    loaded.st.now = @intCast(sv.getUint("at") orelse 0);
    const cx = submit_mod.Ctx{ .a = a, .caller = ev_.caller(), .wire = try ev_.wire(in), .st = &loaded.st, .in = in };
    const got = try submit_mod.intake(cx, arg);
    try callTail(a, in, &loaded, "intake", got.done);
    return got.result;
}

fn mapOf(a: Allocator, es: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, es) };
}

/// BRC-22's STEAK: `{<topic>: {outputsToAdmit, coinsToRetain, coinsRemoved}}`.
const Steak = struct {
    topics: []const []const u8,
    entries: []const [3][]const u64,

    pub fn jsonStringify(s: Steak, jw: anytype) !void {
        try jw.beginObject();
        for (s.topics, s.entries) |t, e| {
            try jw.objectField(t);
            try jw.write(.{ .outputsToAdmit = e[0], .coinsToRetain = e[1], .coinsRemoved = e[2] });
        }
        try jw.endObject();
    }
};

/// 200 with the empty STEAK: a valid transaction no topic took (BRC-22).
fn emptySteak(a: Allocator, topics: []const []const u8) !Value {
    const entries = try a.alloc([3][]const u64, topics.len);
    for (entries) |*e| e.* = .{ &.{}, &.{}, &.{} };
    return respond(a, 200, "application/json", try jsonOf(a, Steak{ .topics = topics, .entries = entries }));
}

fn uintsJson(a: Allocator, xs: []const Value) ![]u64 {
    const out = try a.alloc(u64, xs.len);
    for (xs, out) |x, *o| o.* = if (x == .uint) x.uint else return error.BadState;
    return out;
}

fn lookup(a: Allocator, in: Value, req: Value) !Value {
    const j = std.json.parseFromSliceLeaky(std.json.Value, a, req.getBytes("body") orelse "", .{}) catch return failure(a, 400, "Invalid request: the body is not JSON");
    const service = if (j == .object) j.object.get("service") else null;
    const q = if (j == .object) j.object.get("query") else null;
    if (service == null or service.? != .string or q == null) return failure(a, 400, "Invalid request: body must contain \"service\" (string) and \"query\" fields");
    const name = service.?.string;
    const prog = (try programFor(in, try configMap(a, in, "overlayLookups"), name)) orelse
        return failure(a, 400, try std.fmt.allocPrint(a, "Lookup service not supported: {s}", .{name}));
    const query = fromJson(a, q.?) catch return failure(a, 400, "the query has a non-integral number");
    const ans = vm.call(a, prog, "lookup", try calls.lookupArg(a, in, name, query)) catch |e| return failure(a, 400, if (e == error.ImportFailed) vm.lastError() else @errorName(e));
    const typ = ans.getText("type") orelse return error.BadAnswer;
    if (!eql(u8, typ, "output-list")) {
        return respond(a, 200, "application/json", try toJson(a, .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "type", .value = .{ .text = typ } },
            .{ .key = "result", .value = ans.get("result") orelse .null },
        }) }));
    }
    const outs = ans.getArray("outputs") orelse &.{};
    if (!eql(u8, header(req, "x-aggregation") orelse "", "yes")) {
        return respond(a, 200, "application/json", try toJson(a, .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "type", .value = .{ .text = "output-list" } },
            .{ .key = "outputs", .value = .{ .array = outs } },
        }) }));
    }
    // The compact form (overlay-express): count, each [txid, index, context], then one BEEF of them all.
    const st = try load(a, in);
    var out: std.ArrayList(u8) = .empty;
    var txids: std.ArrayList([32]u8) = .empty;
    try writeVarInt(a, &out, outs.len);
    for (outs) |o| {
        const b = try c.beef.parse(a, o.getBytes("beef") orelse return error.BadAnswer);
        const txid = b.subject() orelse return error.BadAnswer;
        var display = txid;
        std.mem.reverse(u8, &display);
        try out.appendSlice(a, &display);
        try writeVarInt(a, &out, o.getUint("outputIndex") orelse return error.BadAnswer);
        const ctx = o.getBytes("context") orelse "";
        try writeVarInt(a, &out, ctx.len);
        try out.appendSlice(a, ctx);
        for (txids.items) |t| {
            if (eql(u8, &t, &txid)) break;
        } else try txids.append(a, txid);
    }
    try out.appendSlice(a, try state.beefOfMany(st.ch, txids.items));
    return respond(a, 200, "application/octet-stream", out.items);
}

/// A configured topic's or service's answer to fn "metadata" / "documentation" (its program's call).
fn describe(a: Allocator, in: Value, key: []const u8, prog: []const u8, name: []const u8, func: []const u8) !Value {
    return vm.call(a, prog, func, try calls.describeArg(a, in, key, name));
}

fn callFailure(a: Allocator, e: anyerror) !Value {
    return failure(a, 500, if (e == error.ImportFailed) vm.lastError() else @errorName(e));
}

fn listing(a: Allocator, in: Value, key: []const u8) !Value {
    const map = try configMap(a, in, key);
    var es: std.ArrayList(cbor.Entry) = .empty;
    for (map.keys()) |name| {
        const prog = (try programFor(in, map, name)).?;
        const m = describe(a, in, key, prog, name, "metadata") catch |e| return callFailure(a, e);
        var fs: std.ArrayList(cbor.Entry) = .empty;
        try fs.appendSlice(a, &.{
            .{ .key = "name", .value = .{ .text = m.getText("name") orelse name } },
            .{ .key = "shortDescription", .value = .{ .text = m.getText("shortDescription") orelse "" } },
        });
        for ([_][]const u8{ "iconURL", "version", "informationURL" }) |f| {
            if (m.getText(f)) |x| try fs.append(a, .{ .key = f, .value = .{ .text = x } });
        }
        try es.append(a, .{ .key = name, .value = .{ .map = fs.items } });
    }
    return respond(a, 200, "application/json", try toJson(a, .{ .map = es.items }));
}

fn documentation(a: Allocator, in: Value, key: []const u8, name: []const u8, what: []const u8) !Value {
    const map = try configMap(a, in, key);
    const prog = (try programFor(in, map, name)) orelse return failure(a, 400, try std.fmt.allocPrint(a, "{s} not found: {s}", .{ what, name }));
    const d = describe(a, in, key, prog, name, "documentation") catch |e| return callFailure(a, e);
    return respond(a, 200, "text/markdown", d.getText("documentation") orelse "");
}

/// Whether the state reaches a transaction (skein-overlay#4; the host's want answers): `State.holds`
/// over the served topics. `?txid=` is the txid, hex. The answer carries the chain state's Atomic
/// BEEF of it (0.14.0: back to proven transactions, `state.beefFor`), what the host hands the peer
/// that asked.
fn holds(a: Allocator, in: Value, req: Value) !Value {
    const txid = c.header.fromHex((try param(a, req, "txid")) orelse "") catch return failure(a, 400, "Invalid request: txid must be a transaction id (hex)");
    var st = try load(a, in);
    const h = (try st.holds(try calls.servedTopics(a, in), txid)) orelse return respond(a, 200, "application/json", "{}");
    return respond(a, 200, "application/json", try toJson(a, try heldAnswer(a, &st, h)));
}

/// The `/holds` answer: `heldValue` and `beef` (hex), or without `beef` when the chain state cannot
/// build one (an ancestor it does not hold).
pub fn heldAnswer(a: Allocator, st: *State, h: state.Held) !Value {
    const v = try heldValue(a, h);
    const bytes = state.beefFor(st.ch, h.txid) catch return v;
    return .{ .map = try std.mem.concat(a, cbor.Entry, &.{ v.map, &.{.{ .key = "beef", .value = .{ .text = try vm.hexAlloc(a, bytes) } }} }) };
}

/// The most heights an `/admitted` read looks at, and the most blocks it answers (0.14.0).
pub const admitted_span: u32 = 10_000;
pub const admitted_limit: u64 = 1_000;

/// A served topic named by `?topic=`, or the 400 to answer.
fn servedTopic(a: Allocator, in: Value, req: Value) !union(enum) { ok: []const u8, refused: Value } {
    const t = (try param(a, req, "topic")) orelse return .{ .refused = try failure(a, 400, "Invalid request: topic is required") };
    for (try calls.servedTopics(a, in)) |x| if (eql(u8, x, t)) return .{ .ok = x };
    return .{ .refused = try failure(a, 400, try std.fmt.allocPrint(a, "Topic not served: {s}", .{t})) };
}

/// A `?name=` integer (u32), absent: null; one that is not, the 400 to answer.
fn heightParam(a: Allocator, req: Value, name: []const u8) !union(enum) { ok: ?u32, refused: Value } {
    const v = (try param(a, req, name)) orelse return .{ .ok = null };
    return .{ .ok = std.fmt.parseInt(u32, v, 10) catch return .{ .refused = try failure(a, 400, try std.fmt.allocPrint(a, "Invalid request: {s} must be a height", .{name})) } };
}

/// A topic's anchors (0.14.0, shruggr/skein#150; state.zig `anchorAt`): `?topic=` served here,
/// `?heights=` a comma list of heights (none: the locator's, `State.locator`). → `{topic,
/// genesisHeight, tipHeight, anchors: [{height, anchor (hex, internal byte order)}]}` for the heights
/// named where it keeps an anchor (0.22.0: a height with a mined transaction it judged), in the order
/// named; before a transaction it judged is mined, `{topic, anchors: []}`.
fn anchors(a: Allocator, in: Value, req: Value) !Value {
    const t = switch (try servedTopic(a, in, req)) {
        .ok => |x| x,
        .refused => |r| return r,
    };
    var heights: ?[]const u32 = null;
    if (try param(a, req, "heights")) |hs| {
        var xs: std.ArrayList(u32) = .empty;
        var it = std.mem.splitScalar(u8, hs, ',');
        while (it.next()) |h| {
            const x = std.mem.trim(u8, h, " ");
            if (x.len == 0) continue;
            try xs.append(a, std.fmt.parseInt(u32, x, 10) catch return failure(a, 400, "Invalid request: heights must be a comma list of heights"));
        }
        heights = xs.items;
    }
    var st = try load(a, in);
    return respond(a, 200, "application/json", try toJson(a, try anchorsAnswer(a, &st, t, heights)));
}

/// The `/anchors` answer over the state (null `heights`: the locator's).
pub fn anchorsAnswer(a: Allocator, st: *State, t: []const u8, heights: ?[]const u32) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.append(a, .{ .key = "topic", .value = .{ .text = t } });
    var out: std.ArrayList(Value) = .empty;
    if ((try st.tipsOf(t)).span) |sp| {
        try es.appendSlice(a, &.{
            .{ .key = "genesisHeight", .value = .{ .uint = sp.genesis } },
            .{ .key = "tipHeight", .value = .{ .uint = sp.tip } },
        });
        for (heights orelse try st.locator(t, sp)) |h| {
            const x = (try st.anchorAt(t, h)) orelse continue;
            try out.append(a, .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "height", .value = .{ .uint = h } },
                .{ .key = "anchor", .value = .{ .text = try vm.hexAlloc(a, &x.anchor) } },
            }) });
        }
    }
    try es.append(a, .{ .key = "anchors", .value = .{ .array = out.items } });
    return .{ .map = es.items };
}

/// A topic's admitted lists by height (0.14.0, shruggr/skein#150; state.zig `minedBlocks`): `?topic=`
/// served here, `?fromHeight=` (default its genesis), `?toHeight=` (default its tip), `?limit=` blocks
/// (default and most `admitted_limit`); at most `admitted_span` heights looked at. → `{topic, blocks:
/// [{height, blockHash (hex, display order), txids: [hex, display order] in block order, bump (hex: a
/// compound BUMP over them, BRC-74)}], nextHeight: the height to go on from | null}`; only heights
/// with transactions it judged come back.
fn admitted(a: Allocator, in: Value, req: Value) !Value {
    const t = switch (try servedTopic(a, in, req)) {
        .ok => |x| x,
        .refused => |r| return r,
    };
    const from = switch (try heightParam(a, req, "fromHeight")) {
        .ok => |x| x orelse 0,
        .refused => |r| return r,
    };
    const to = switch (try heightParam(a, req, "toHeight")) {
        .ok => |x| x orelse std.math.maxInt(u32),
        .refused => |r| return r,
    };
    const limit = switch (try heightParam(a, req, "limit")) {
        .ok => |x| @min(@as(u64, x orelse admitted_limit), admitted_limit),
        .refused => |r| return r,
    };
    var st = try load(a, in);
    return respond(a, 200, "application/json", try toJson(a, try admittedAnswer(a, &st, t, from, to, limit)));
}

/// The `/admitted` answer over the state.
pub fn admittedAnswer(a: Allocator, st: *State, t: []const u8, from: u32, to: u32, limit: u64) !Value {
    const got = try st.minedBlocks(t, from, to, @intCast(@max(limit, 1)), admitted_span);
    const blocks = try a.alloc(Value, got.blocks.len);
    for (got.blocks, blocks) |b, *o| {
        const txids = try a.alloc(Value, b.txids.len);
        for (b.txids, txids) |x, *y| y.* = .{ .text = try a.dupe(u8, &c.header.toHex(x)) };
        o.* = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "height", .value = .{ .uint = b.height } },
            .{ .key = "blockHash", .value = .{ .text = try a.dupe(u8, &c.header.toHex(b.block)) } },
            .{ .key = "txids", .value = .{ .array = txids } },
            .{ .key = "bump", .value = .{ .text = try vm.hexAlloc(a, b.bump) } },
        }) };
    }
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "topic", .value = .{ .text = t } },
        .{ .key = "blocks", .value = .{ .array = blocks } },
        .{ .key = "nextHeight", .value = if (got.next) |n| .{ .uint = n } else .null },
    }) };
}

// ---------------------------------------------------------------- the sync protocol (0.15.0)

/// The sync protocol's frames (skein-overlay#5, David 2026-10-23; shruggr/skein#150, #154): a read
/// row (skein next: `/<app>/syncFrame`, role anyone) whose request body is one dag-cbor frame; the
/// answer body is the frame written back. Always answered (status 200), an error too: `{kind:
/// "error", message}`. A read: nothing written, nothing logged.
fn sync(a: Allocator, in: Value, req: Value) !Value {
    const frame = req.getBytes("body") orelse "";
    var st = try load(a, in);
    const out = try syncAnswer(a, &st, try calls.servedTopics(a, in), frame);
    return respond(a, 200, sync_type, try cbor.encode(a, out));
}

/// The content type of a sync answer: one dag-cbor frame.
pub const sync_type = "application/vnd.ipld.dag-cbor";

fn syncError(a: Allocator, message: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "error" } },
        .{ .key = "message", .value = .{ .text = message } },
    }) };
}

/// One sync frame's answer over the state, the wire as the host's pulling half reads it (skein
/// src/host/sync.ts; the answering half moved here from its `OverlaySync.answer`):
///
///   {kind: "locator", topic, locator: [{height, anchor: bytes(32)}]}
///       → {kind: "locator", topic, genesisHeight?, agreedHeight?, tipHeight?}
///   {kind: "admitted", topic, fromHeight, toHeight, limit}
///       → {kind: "admitted", topic, blocks: [{height, blockHash, txids, bump}], nextHeight}   (hex, as /admitted)
///   {kind: "tx", topic, txid}
///       → {kind: "tx", txid, beef?: bytes}                                                   (absent: not held)
///   {kind: "tail", topic}                                                                    (0.20.0)
///       → {kind: "tail", topic, txids: [hex, display order]}: the topic's admitted transactions it
///         does not have mined (the set the beat's `tailDigest` is over), in admission order
///   anything else, a topic not served here, a frame that is not dag-cbor → {kind: "error", message}
pub fn syncAnswer(a: Allocator, st: *State, served_topics: []const []const u8, frame: []const u8) !Value {
    const req = cbor.decode(a, frame) catch return syncError(a, "not dag-cbor");
    return syncOf(a, st, served_topics, req) catch |e| syncError(a, @errorName(e));
}

fn syncOf(a: Allocator, st: *State, served_topics: []const []const u8, req: Value) !Value {
    const topic = req.getText("topic") orelse "";
    if (topic.len == 0) return syncError(a, "no topic");
    const t = for (served_topics) |x| {
        if (eql(u8, x, topic)) break x;
    } else return syncError(a, try std.fmt.allocPrint(a, "{s} is not served here", .{topic}));
    const kind = req.getText("kind") orelse "";
    if (eql(u8, kind, "locator")) return syncLocator(a, st, t, req);
    if (eql(u8, kind, "admitted")) return syncAdmitted(a, st, t, req);
    if (eql(u8, kind, "tx")) return syncTx(a, st, served_topics, req);
    if (eql(u8, kind, "tail")) return syncTail(a, st, t);
    return syncError(a, try std.fmt.allocPrint(a, "no request {s}", .{if (req.get("kind")) |k| (if (k == .text) k.text else "?") else "undefined"}));
}

/// A frame's number as a height: absent or not a number, null; a number that is not a height (negative,
/// fractional, past u32), `error.NotAHeight` (the `/anchors` and `/admitted` reads' 400).
fn heightOf(v: ?Value) !?u32 {
    const x = v orelse return null;
    return switch (x) {
        .uint => |n| if (n <= std.math.maxInt(u32)) @intCast(n) else error.NotAHeight,
        .nint => error.NotAHeight,
        .float => |f| if (f >= 0 and f <= std.math.maxInt(u32) and @floor(f) == f) @intFromFloat(f) else error.NotAHeight,
        else => null,
    };
}

/// The locator: the highest height in the peer's locator whose anchor equals ours; our genesis and tip.
/// Only entries with a height and an anchor (bytes) count; none: our anchor at 0 is asked, which gives
/// the span and no agreement.
fn syncLocator(a: Allocator, st: *State, t: []const u8, req: Value) !Value {
    var heights: std.ArrayList(u32) = .empty;
    var theirs: std.ArrayList([]const u8) = .empty;
    for (req.getArray("locator") orelse &.{}) |x| {
        const h = (heightOf(x.get("height")) catch return syncError(a, "Invalid request: heights must be a comma list of heights")) orelse continue;
        const anchor = x.getBytes("anchor") orelse continue;
        try heights.append(a, h);
        try theirs.append(a, anchor);
    }
    const ours = try anchorsAnswer(a, st, t, if (heights.items.len > 0) heights.items else &.{0});
    var agreed: ?u32 = null;
    for (heights.items, theirs.items) |h, anchor| {
        for (ours.getArray("anchors").?) |o| {
            if (o.getUint("height").? != h) continue;
            if (!eql(u8, o.getText("anchor").?, try vm.hexAlloc(a, anchor))) continue;
            if (agreed == null or h > agreed.?) agreed = h;
        }
    }
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "locator" } },
        .{ .key = "topic", .value = .{ .text = t } },
    });
    if (ours.get("genesisHeight")) |g| try es.appendSlice(a, &.{
        .{ .key = "genesisHeight", .value = g },
        .{ .key = "tipHeight", .value = ours.get("tipHeight").? },
    });
    if (agreed) |h| try es.append(a, .{ .key = "agreedHeight", .value = .{ .uint = h } });
    return .{ .map = es.items };
}

/// A range of the admitted lists, as `/admitted` answers it (the same defaults and bounds).
fn syncAdmitted(a: Allocator, st: *State, t: []const u8, req: Value) !Value {
    var q: [3]?u32 = undefined;
    for ([_][]const u8{ "fromHeight", "toHeight", "limit" }, &q) |name, *x| {
        x.* = heightOf(req.get(name)) catch return syncError(a, try std.fmt.allocPrint(a, "Invalid request: {s} must be a height", .{name}));
    }
    const ans = try admittedAnswer(a, st, t, q[0] orelse 0, q[1] orelse std.math.maxInt(u32), @min(@as(u64, q[2] orelse admitted_limit), admitted_limit));
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "admitted" } },
        .{ .key = "topic", .value = .{ .text = t } },
        .{ .key = "blocks", .value = ans.get("blocks").? },
        .{ .key = "nextHeight", .value = ans.get("nextHeight").? },
    }) };
}

/// A transaction the state reaches (`/holds` over the served topics): its Atomic BEEF from the chain
/// state, as bytes; absent when not held (or the chain state cannot build one).
fn syncTx(a: Allocator, st: *State, served_topics: []const []const u8, req: Value) !Value {
    const txid_hex = req.getText("txid") orelse "";
    const lower_hex = txid_hex.len == 64 and for (txid_hex) |ch| {
        if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) break false;
    } else true;
    if (!lower_hex) return syncError(a, "tx: txid is hex");
    const txid = c.header.fromHex(txid_hex) catch return syncError(a, "tx: txid is hex");
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "tx" } },
        .{ .key = "txid", .value = .{ .text = txid_hex } },
    });
    if (try st.holds(served_topics, txid)) |h| {
        if (state.beefFor(st.ch, h.txid)) |bytes| {
            try es.append(a, .{ .key = "beef", .value = .{ .bytes = bytes } });
        } else |_| {}
    }
    return .{ .map = es.items };
}

/// The topic's tail as transactions (0.20.0, state.zig `tailTxids`): the host asks it when a peer's
/// beat shows a tail digest unlike ours while the mined side agrees, and fetches what it lacks.
fn syncTail(a: Allocator, st: *State, t: []const u8) !Value {
    const txids = try st.tailTxids(t);
    const xs = try a.alloc(Value, txids.len);
    for (txids, xs) |x, *v| v.* = .{ .text = try a.dupe(u8, &c.header.toHex(x)) };
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "tail" } },
        .{ .key = "topic", .value = .{ .text = t } },
        .{ .key = "txids", .value = .{ .array = xs } },
    }) };
}

/// A `Held` as the read answers it: `{txid, tx: <tx CID>, via, outpoint?: {txid, vout}}`.
pub fn heldValue(a: Allocator, h: state.Held) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(h.txid)) } },
        .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, h.txid)) } },
        .{ .key = "via", .value = .{ .text = @tagName(h.via) } },
    });
    if (h.outpoint) |o| try es.append(a, .{ .key = "outpoint", .value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(o.txid)) } },
        .{ .key = "vout", .value = .{ .uint = o.vout } },
    }) } });
    return .{ .map = es.items };
}
