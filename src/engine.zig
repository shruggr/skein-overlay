//! overlay: the overlay engine (issues #36, #50, #57; re-split by skein #79; skein next, SPEC.md
//! section 7; step 1, WP-O1, WP-O2, WP-O4). Called, it is the overlay's checks and reads (routes.zig:
//! `admits` — the check on the submit and sync rows —, the answer reads `submitted` and `synced`, the listings and
//! documentation, `holds`, `anchors`, `admitted`, the sync read, `lookup`) and the registrations by
//! call; stepped, it is:
//!
//!   event overlay/chain       handler `heard` (the node's callback, service `chain`; WP-O1): the
//!                             install's chain node's event for the transactions this instance
//!                             registered — what changed, and their blocks (the instance's own now).
//!                             The topic manager runs once per (topic, transaction), at the first
//!                             event naming it; later events only align (submit.zig `heard`)
//!   request /<app>/register,  handlers `register`, `deregister`, `registerLookup`, `deregisterLookup`
//!   …                         (role root): body dag-cbor {topic, program} / {topic} / {service,
//!                             program, topics?} / {service} (registry.zig; CF1: no BEEF, no seed);
//!                             answered {fn, result} | {fn, error}; a change raises the facts the
//!                             host follows (`<app>/topic/registered/<topic>`, `<app>/topic/state/…`,
//!                             `<app>/lookup/registered/<service>`, `<app>/lookup/state/…`;
//!                             topics.zig, lookups.zig)
//!
//! Every step that changes a served topic's state raises `<app>/topic/state/<topic>` (`emitStates`);
//! a hook answering a registered lookup service's new body raises `<app>/lookup/state/<service>`.
//! 0.29.0 (skein next N2, David 2026-12-03): no intention is emitted (no `subscribe`, `liveness`,
//! `beacon` or their ends), no `rebeat`, no configured declarations: what is served is what root
//! registered; announcing it is the host's.
//!
//! The state is the overlay's own, under its app's name (state.zig: `<app>/state`). A step reads
//! nothing of the node's chain state (WP-O1: `loadStep`); a read may (`load`). The topics and lookup
//! services are the ones registered under `<app>/topics` and `<app>/lookups` (config.zig), read at
//! every step and call; `config.overlay` names none (0.29.0).
//!
//! Every step keeps its result record; a request handler prints its answer, the others the record's CID:
//!
//!   {kind: "overlay-result", op: "heard", event, txid, heard, admitted?, steak?,
//!    admissions?, unapplied?, states?, refs, state}
//!   {kind: "overlay-result", op: "register" | "deregister", topic, active, changed, topics?}
//!   {kind: "overlay-result", op: "registerLookup" | "deregisterLookup", service, active, changed,
//!    lookups?}
//!   {kind: "overlay-result", op, error}                         refused
const std = @import("std");
const c = @import("chain");
const vm = @import("sk");
const ev_ = @import("engine_vm.zig");
const routes = @import("routes.zig");
const submit = @import("submit.zig");
const calls = @import("calls.zig");
const config = @import("config.zig");
const topics = @import("topics.zig");
const lookups = @import("lookups.zig");
const registry = @import("registry.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub fn main() u8 {
    return vm.main("overlay", runNamed);
}

/// `run`, the lookup the engine refused named on the step's error line (0.27.0: a hook answer that
/// still hands back `events`).
fn runNamed(a: Allocator) anyerror!void {
    run(a) catch |e| {
        if (e == error.LookupHandsBackEvents) vm.noteError(std.fmt.allocPrint(a, "lookup program {s} handed back `events` (built for the 0.20.4 contract): rebuild it against skein-overlay 0.27.0, where a lookup raises its own events", .{calls.refused_by}) catch "a lookup handed back `events`");
        return e;
    };
}

const resultRecord = registry.resultRecord;
const cids = registry.cids;
const hexes = registry.hexes;
const steakOf = registry.steakOf;

/// The state facts a step raises (0.29.0): `<app>/topic/state/<topic>` for each registered topic whose
/// state it changed (state.zig `beatChanges`), and `<app>/lookup/state/<service>` for each registered
/// lookup service a hook gave a new body (the last per service). → how many.
pub fn emitStates(a: Allocator, step: Value, st: *@import("state.zig").State) !usize {
    const changes = try st.beatChanges();
    if (changes.len == 0 and st.lookup_beats.items.len == 0) return 0;
    const s = vm.store();
    const app = calls.appOf(step);
    const troot = try vm.head(a, try topics.headName(a, app));
    const tl = try topics.entriesOf(a, if (troot) |r| try s.getValue(a, r) else null);
    var n: usize = 0;
    for (try topics.stateEvents(a, app, tl, changes)) |e| {
        _ = try vm.emitEvent(a, e);
        n += 1;
    }
    for (try lookups.stateEvents(a, app, try lookupNames(a, step), st.lookup_beats.items)) |e| {
        _ = try vm.emitEvent(a, e);
        n += 1;
    }
    return n;
}

/// The registered lookup services' names (`<app>/lookups`).
fn lookupNames(a: Allocator, step: Value) ![]const []const u8 {
    return registry.lookupNames(a, ev_.effects(), step);
}

fn run(a: Allocator) anyerror!void {
    const in = try vm.input(a);
    if (eql(u8, in.getText("kind") orelse "", "call")) return routes.call(a, in);
    // The topics, lookup services, programs and the app's name: the app record's (config.zig), else the genesis's.
    const step = try ev_.configured(a, in, null);
    const args = step.get("args") orelse return error.BadInput;
    const func = args.getText("fn") orelse "";
    // WP-O1: the node's callback (the event row `overlay/chain`, args {fn, event, box}).
    if (eql(u8, func, submit.heard_fn)) return heardStep(a, step, args);
    if (registry.isRegistration(func)) return registrationStep(a, step, args, func);
    return error.BadInput;
}

/// The node's callback (WP-O1): the event row `overlay/chain`'s handler, args `{fn: "heard", event:
/// <the event record's CID>, box}` (skein-chain WP-C1's record; its blocks the instance's). The
/// overlay's state loaded with no chain state and the header map at the root the event names
/// (`headers`), the event heard (submit.zig `heard`), the state saved, the result kept.
fn heardStep(a: Allocator, step: Value, args: Value) !void {
    const ec = args.getCid("event") orelse return error.BadInput;
    const ev = try vm.store().getValue(a, ec);
    var loaded = try ev_.loadStep(a, step, ev.getCid("headers"));
    loaded.st.now = @intCast(step.getUint("at") orelse return error.BadInput);
    const cx = submit.Ctx{ .a = a, .caller = ev_.caller(), .wire = try ev_.wire(), .st = &loaded.st, .in = step };
    const done = try submit.heard(cx, ev);
    var fields: std.ArrayList(cbor.Entry) = .empty;
    try fields.append(a, .{ .key = "event", .value = .{ .cid = ec } });
    return steppedTail(a, step, &loaded, "heard", done, &fields);
}

/// A registration's request (role root): body dag-cbor `{topic, program}`, `{topic}`, `{service,
/// program, topics?}`,
/// `{service}` (registry.zig). Answered `{fn, result}` (200) or `{fn, error: {code: "bad-args",
/// message}}` (400). A refusal writes and emits nothing.
fn registrationStep(a: Allocator, step: Value, args: Value, func: []const u8) !void {
    const body: Value = switch (args.get("body") orelse Value.null) {
        .map => |m| .{ .map = m },
        .bytes => |b| cbor.decode(a, b) catch .null,
        else => .null,
    };
    const fargs: Value = if (body == .map) body else .{ .map = &.{} };
    const done = if (eql(u8, func, "register") or eql(u8, func, "deregister"))
        try registry.topic(a, ev_.effects(), step, fargs, func, null)
    else
        try registry.lookup(a, ev_.effects(), step, fargs, func, null);
    const ans: Value = if (done.refused) |why| .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "error", .value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "code", .value = .{ .text = "bad-args" } },
            .{ .key = "message", .value = .{ .text = why } },
        }) } },
    }) } else .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "result", .value = done.result.? },
    }) };
    try vm.keep(try vm.store().putValue(a, try resultRecord(a, func, done.fields)));
    return vm.answer(a, try routes.cborAnswer(a, if (done.refused != null) 400 else 200, ans));
}

/// A step that admitted (or acted on a fact) ended: the records kept, the result record, the facts of
/// the lookup hooks, the beats, the state saved.
fn steppedTail(a: Allocator, step: Value, loaded: anytype, op: []const u8, done: submit.Stepped, fields: *std.ArrayList(cbor.Entry)) !void {
    try steppedFields(a, done, fields);
    return savedTail(a, step, loaded, op, fields);
}

/// What a step admitted, for its result record — the records it wrote kept.
pub fn steppedFields(a: Allocator, done: submit.Stepped, fields: *std.ArrayList(cbor.Entry)) !void {
    for (done.records) |r| try vm.keep(r);
    const tx_cid = try a.dupe(u8, &c.store.hashCid(.tx, done.txid));
    try fields.appendSlice(a, &.{
        .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(done.txid)) } },
        .{ .key = "refs", .value = .{ .array = try a.dupe(Value, &.{.{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "to", .value = .{ .cid = tx_cid } },
            .{ .key = "rel", .value = .{ .text = "mentions" } },
        }) }}) } },
    });
    if (done.heard.len > 0) try fields.append(a, .{ .key = "heard", .value = .{ .text = done.heard } });
    if (done.admitted) {
        try fields.appendSlice(a, &.{
            .{ .key = "admitted", .value = .{ .boolean = true } },
            .{ .key = "steak", .value = try steakOf(a, done.topics, done.applied) },
        });
        // skein-overlay#1: every transaction this step admitted, oldest first.
        if (done.admissions.len > 1) {
            const xs = try a.alloc(Value, done.admissions.len);
            for (done.admissions, xs) |adm, *x| x.* = .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(adm.txid)) } },
                .{ .key = "steak", .value = try steakOf(a, adm.topics, adm.applied) },
            }) };
            try fields.append(a, .{ .key = "admissions", .value = .{ .array = xs } });
        }
    }
    if (done.unapplied.len > 0) {
        const gone = try a.alloc(Value, done.unapplied.len);
        for (done.unapplied, gone) |u, *g| g.* = .{ .text = u.topic };
        try fields.append(a, .{ .key = "unapplied", .value = .{ .array = gone } });
    }
}

/// The step's state facts emitted, the answers listed, the state saved, the result kept.
fn savedTail(a: Allocator, step: Value, loaded: anytype, op: []const u8, fields: *std.ArrayList(cbor.Entry)) !void {
    const s = vm.store();
    const states = try emitStates(a, step, &loaded.st);
    if (states > 0) try fields.append(a, .{ .key = "states", .value = .{ .uint = states } });
    const new_state = try loaded.st.save();
    if (loaded.head == null or !eql(u8, loaded.head.?, new_state)) try vm.advance(try ev_.stateHead(a, step), new_state);
    try fields.append(a, .{ .key = "state", .value = .{ .cid = new_state } });
    _ = try vm.finish(a, s, try resultRecord(a, op, fields.items));
}

