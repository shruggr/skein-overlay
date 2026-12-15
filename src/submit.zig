//! A submission (BRC-22): `POST /overlay/submit`, its body a BEEF, the topics named in `x-topics`.
//!
//!   the door `submission`   the request as it arrived, its headers only `x-topics`, no identity
//!   the BEEF type           maps the body (a body that is no BEEF is the type's refusal)
//!   the check `admits`      the named topics this node hosts judge the BEEF's SUBJECT (one
//!                           transaction; the rest of the BEEF is there for the proofs): a topic that
//!                           fails (MissingParents, any error, instructions that do not fit) refuses
//!                           the whole submission (422 ERR_NOT_ADMITTED, nothing enters the state); no
//!                           hosted topic newly takes it: the STEAK answered by the check itself,
//!                           nothing committed; else pass
//!   the check `chain.beef`  the chain app's: the BEEF handed to the chain; on its pass the admitting
//!                           step follows the transaction (`chain/tx/<txid>`)
//!   the class `submit`      the handler: per topic that takes it, `overlay/admit/<t>/<txid>` and
//!                           `overlay/spent/<t>/<coin>` per previous coin; every registered lookup
//!                           service called; its answer the STEAK
//!
//! "Takes" means it admits an output or spends a coin the topic holds. A named topic this node does
//! not host is passed over (BRC-22: no key in the STEAK).
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const c = @import("chain");
const state = @import("state.zig");
const topic_mod = @import("topic");
const calls = @import("calls.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const Admit = state.Admit;
const Transaction = state.Transaction;

pub const NOT_ADMITTED = "ERR_NOT_ADMITTED";
/// The start of the refusal of a subject a topic cannot judge yet.
pub const unknown_prefix = "Unknown: ";

// ---------------------------------------------------------------- the door

/// The door `submission`: the request as it arrived, its headers only `x-topics`; no key work, no
/// identity.
pub fn door(a: Allocator, in: sk.DoorInput) !sk.DoorAnswer {
    var r = in.request;
    var hs: std.ArrayList(sk.Header) = .empty;
    for (in.request.headers) |h| if (std.ascii.eqlIgnoreCase(h.name, "x-topics")) try hs.append(a, .{ .name = "x-topics", .value = h.value });
    r.headers = hs.items;
    return .{ .admit = .{ .request = r } };
}

// ---------------------------------------------------------------- the topics named

/// The topics `x-topics` names: a JSON array of strings when it parses as one, else a comma list;
/// each trimmed; empty names and repeats dropped; in order.
pub fn topicsOf(a: Allocator, header: ?[]const u8) ![]const []const u8 {
    const h = std.mem.trim(u8, header orelse return &.{}, " \t");
    var raw: std.ArrayList([]const u8) = .empty;
    const as_json: ?[]const []const u8 = if (h.len > 0 and h[0] == '[') blk: {
        const j = std.json.parseFromSliceLeaky(std.json.Value, a, h, .{}) catch break :blk null;
        if (j != .array) break :blk null;
        var xs: std.ArrayList([]const u8) = .empty;
        for (j.array.items) |x| {
            if (x != .string) break :blk null;
            try xs.append(a, x.string);
        }
        break :blk xs.items;
    } else null;
    if (as_json) |xs| {
        try raw.appendSlice(a, xs);
    } else {
        var it = std.mem.splitScalar(u8, h, ',');
        while (it.next()) |p| try raw.append(a, p);
    }
    var out: std.ArrayList([]const u8) = .empty;
    outer: for (raw.items) |p| {
        const t = std.mem.trim(u8, p, " \t");
        if (t.len == 0) continue;
        for (out.items) |x| if (eql(u8, x, t)) continue :outer;
        try out.append(a, t);
    }
    return out.items;
}

/// A named topic this node hosts: its name and the program that judges it.
pub const Judge = struct { topic: []const u8, program: []const u8 };

/// The named topics this node hosts (active registrations), in the header's order.
pub fn judgesOf(cx: anytype, named: []const []const u8) ![]const Judge {
    var out: std.ArrayList(Judge) = .empty;
    for (named) |t| if (try state.activeProgram(cx, state.topicRegisteredPrefix(), t)) |p| try out.append(cx.a, .{ .topic = t, .program = p });
    return out.items;
}

// ---------------------------------------------------------------- previous coins, instructions

/// The subject's inputs whose source outputs the topic admitted (its latest admit fact of the
/// source, not zeros, lists the output): spent or not is the chain's.
pub fn previousCoins(cx: anytype, topic: []const u8, tx: Transaction) ![]u32 {
    const a = cx.a;
    var out: std.ArrayList(u32) = .empty;
    for (tx.inputs, 0..) |in, i| {
        const ad = (try state.liveAdmit(cx, topic, in.previous_outpoint.txid.bytes)) orelse continue;
        if (std.mem.indexOfScalar(u32, ad.outputs, in.previous_outpoint.index) != null) try out.append(a, @intCast(i));
    }
    return out.items;
}

pub const BadInstructions = error{BadInstructions};

/// A topic's instructions checked against the transaction: output indices in range and distinct,
/// retained coins among the previous coins and distinct. → the admit fact's content (coinsRemoved:
/// the previous coins not retained).
pub fn admitOf(a: Allocator, tx: Transaction, previous: []const u32, ins: topic_mod.Instructions) !Admit {
    for (ins.outputs_to_admit, 0..) |o, i| {
        if (o >= tx.outputs.len) return error.BadInstructions;
        if (std.mem.indexOfScalar(u32, ins.outputs_to_admit[0..i], o) != null) return error.BadInstructions;
    }
    for (ins.coins_to_retain, 0..) |x, i| {
        if (std.mem.indexOfScalar(u32, previous, x) == null) return error.BadInstructions;
        if (std.mem.indexOfScalar(u32, ins.coins_to_retain[0..i], x) != null) return error.BadInstructions;
    }
    var removed: std.ArrayList(u32) = .empty;
    for (previous) |p| if (std.mem.indexOfScalar(u32, ins.coins_to_retain, p) == null) try removed.append(a, p);
    return .{ .outputs = ins.outputs_to_admit, .retained = ins.coins_to_retain, .removed = removed.items };
}

/// The topic's `identify` on the subject: its instructions, or the error's text.
pub const Judged = union(enum) { ok: topic_mod.Instructions, failed: []const u8 };

pub fn identify(cx: anytype, j: Judge, beef: Value, previous: []const u32) !Judged {
    const a = cx.a;
    var arg = cbor.MapBuilder.init(a);
    try arg.put("topic", cbor.string(j.topic));
    try arg.put("beef", beef);
    try arg.put("previousCoins", try state.uintValues(a, previous));
    const ans = cx.call(try state.ref(a, j.program, "identify"), arg.value()) catch |e| {
        if (e == error.OutOfMemory) return e;
        return .{ .failed = try a.dupe(u8, sk.errorText(e)) };
    };
    return .{ .ok = .{
        .outputs_to_admit = topic_mod.uintList(a, ans.get("outputsToAdmit")) catch return .{ .failed = "the topic's answer is not {outputsToAdmit, coinsToRetain}" },
        .coins_to_retain = topic_mod.uintList(a, ans.get("coinsToRetain")) catch return .{ .failed = "the topic's answer is not {outputsToAdmit, coinsToRetain}" },
    } };
}

/// The refusal's reason for a topic that failed: `Unknown: <t>: MissingParents: <hex>,…` when it
/// names missing parents, else `<t>: <its error>`.
pub fn failureReason(a: Allocator, topic: []const u8, text: []const u8) ![]const u8 {
    if (try topic_mod.needsOf(a, text)) |needs| return std.fmt.allocPrint(a, "{s}{s}: {s}", .{ unknown_prefix, topic, try topic_mod.missingText(a, needs) });
    return std.fmt.allocPrint(a, "{s}: {s}", .{ topic, text });
}

// ---------------------------------------------------------------- the STEAK

pub const Entry = struct { topic: []const u8, admit: Admit = .{} };

/// BRC-22's STEAK as JSON: `{<topic>: {outputsToAdmit, coinsToRetain, coinsRemoved}}`, in order.
pub fn steakJson(a: Allocator, entries: []const Entry) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    for (entries) |e| {
        try jw.objectField(e.topic);
        try jw.write(.{ .outputsToAdmit = e.admit.outputs, .coinsToRetain = e.admit.retained, .coinsRemoved = e.admit.removed });
    }
    try jw.endObject();
    return out.written();
}

/// An answer {status, type, body}.
pub fn answer(a: Allocator, status: u16, typ: []const u8, body: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.int(status));
    try m.put("type", cbor.string(typ));
    try m.put("body", .{ .bytes = body });
    return m.value();
}

pub fn steakAnswer(a: Allocator, entries: []const Entry) !Value {
    return answer(a, 200, "application/json", try steakJson(a, entries));
}

// ---------------------------------------------------------------- the check `admits`

/// The subject of a BEEF object and its transaction. error.NoSubject: the BEEF carries it by txid alone.
pub const Subject = struct { txid: [32]u8, tx: Transaction };

pub fn subjectOf(a: Allocator, beef: Value) !Subject {
    const b = state.parsedObject(a, beef) catch |e| return if (e == error.OutOfMemory) e else error.NoSubject;
    const txid = b.subject() orelse return error.NoSubject;
    const e = b.find(txid) orelse return error.NoSubject;
    return .{ .txid = txid, .tx = e.tx orelse return error.NoSubject };
}

fn refuse(a: Allocator, comptime fmt: []const u8, args: anytype) !sk.Verdict {
    return .{ .refuse = .{ .status = 422, .code = NOT_ADMITTED, .reason = try std.fmt.allocPrint(a, fmt, args) } };
}

/// The check `admits` over the request's `x-topics` and its BEEF object: refuse, answer the STEAK
/// (nothing committed), or pass `{judges: [topic], took: {<topic>: {outputsToAdmit, coinsToRetain,
/// previousCoins}}}`.
pub fn admits(cx: anytype, headers: []const sk.Header, beef: Value) !sk.Verdict {
    const a = cx.a;
    const judges = try judgesOf(cx, try topicsOf(a, sk.header(headers, "x-topics")));
    if (judges.len == 0) return .{ .response = try steakAnswer(a, &.{}) };
    const sub = subjectOf(a, beef) catch |e| {
        if (e == error.OutOfMemory) return e;
        return refuse(a, "the BEEF carries its subject by txid alone", .{});
    };
    var entries: std.ArrayList(Entry) = .empty;
    var took = cbor.MapBuilder.init(a);
    var any = false;
    for (judges) |j| {
        if (try state.liveAdmit(cx, j.topic, sub.txid)) |held| {
            try entries.append(a, .{ .topic = j.topic, .admit = held });
            continue;
        }
        const previous = try previousCoins(cx, j.topic, sub.tx);
        const ins = switch (try identify(cx, j, beef, previous)) {
            .failed => |why| return .{ .refuse = .{ .status = 422, .code = NOT_ADMITTED, .reason = try failureReason(a, j.topic, why) } },
            .ok => |x| x,
        };
        const ad = admitOf(a, sub.tx, previous, ins) catch |e| {
            if (e == error.OutOfMemory) return e;
            return refuse(a, "{s}: the topic's instructions do not fit the transaction", .{j.topic});
        };
        try entries.append(a, .{ .topic = j.topic });
        if (!ad.takes()) continue;
        any = true;
        var m = cbor.MapBuilder.init(a);
        try m.put("outputsToAdmit", try state.uintValues(a, ins.outputs_to_admit));
        try m.put("coinsToRetain", try state.uintValues(a, ins.coins_to_retain));
        try m.put("previousCoins", try state.uintValues(a, previous));
        try took.put(j.topic, m.value());
    }
    if (!any) return .{ .response = try steakAnswer(a, entries.items) };
    const names = try a.alloc(Value, judges.len);
    for (judges, names) |j, *n| n.* = cbor.string(j.topic);
    var p = cbor.MapBuilder.init(a);
    try p.put("judges", .{ .array = names });
    try p.put("took", took.value());
    return .{ .pass = p.value() };
}

// ---------------------------------------------------------------- the handler `submit`

/// What the handler admitted: the topics it admitted the subject to now.
pub const Submitted = struct { answer: Value, newly: []const []const u8, subject: Subject };

/// The handler `submit`: `passed` the check's pass, `beef` the BEEF object, `ids` the typed arrival's
/// IDs (the subject's bitcoin-tx ID among them). Per judge the check saw take the subject: the
/// previous coins read again (moved: the topic judges again; an error then takes nothing for it);
/// a topic that holds it already is passed over. Per topic that takes it: its admit fact, its spent
/// facts, the lookup services called. The STEAK: one key per judge.
pub fn submit(cx: anytype, passed: Value, beef: Value, ids: []const sk.Id) !Submitted {
    const a = cx.a;
    const sub = try subjectOf(a, beef);
    const want = state.txCid(sub.txid);
    const sid = for (ids) |id| {
        if (eql(u8, id.cid(), &want)) break id;
    } else return sk.report("overlay.submit: the arrival's ids do not name the subject's transaction");
    const js = passed.get("judges") orelse return sk.report("overlay.submit: the check passed no judges");
    if (js != .array) return sk.report("overlay.submit: the check's judges are not a list");
    const took = passed.get("took") orelse Value{ .map = &.{} };
    var entries: std.ArrayList(Entry) = .empty;
    var newly: std.ArrayList([]const u8) = .empty;
    for (js.array) |jv| {
        const t = Value.str(jv) orelse return sk.report("overlay.submit: a judge is not a topic");
        if (try state.liveAdmit(cx, t, sub.txid)) |held| {
            try entries.append(a, .{ .topic = t, .admit = held });
            continue;
        }
        const tk = took.get(t) orelse {
            try entries.append(a, .{ .topic = t });
            continue;
        };
        const previous = try previousCoins(cx, t, sub.tx);
        const seen = try state.uints(a, tk.get("previousCoins"));
        const ins: topic_mod.Instructions = if (eql(u32, previous, seen))
            .{ .outputs_to_admit = try state.uints(a, tk.get("outputsToAdmit")), .coins_to_retain = try state.uints(a, tk.get("coinsToRetain")) }
        else blk: {
            const program = (try state.activeProgram(cx, state.topicRegisteredPrefix(), t)) orelse {
                try entries.append(a, .{ .topic = t });
                continue;
            };
            switch (try identify(cx, .{ .topic = t, .program = program }, beef, previous)) {
                .ok => |x| break :blk x,
                .failed => {
                    try entries.append(a, .{ .topic = t });
                    continue;
                },
            }
        };
        const ad = admitOf(a, sub.tx, previous, ins) catch |e| {
            if (e == error.OutOfMemory) return e;
            try entries.append(a, .{ .topic = t });
            continue;
        };
        if (!ad.takes()) {
            try entries.append(a, .{ .topic = t });
            continue;
        }
        try admit(cx, t, sub, sid, ad, beef);
        try entries.append(a, .{ .topic = t, .admit = ad });
        try newly.append(a, t);
    }
    return .{ .answer = try steakAnswer(a, entries.items), .newly = newly.items, .subject = sub };
}

/// The topic takes the subject: `overlay/admit/<t>/<txid>`; `overlay/spent/<t>/<coin>` = the
/// subject's ID per previous coin; every registered lookup service told (`outputAdmittedByTopic` per
/// output, `outputSpent` per previous coin).
pub fn admit(cx: anytype, topic: []const u8, sub: Subject, sid: sk.Id, ad: Admit, beef: Value) !void {
    const a = cx.a;
    _ = try cx.state(try state.admitFact(a, topic, sub.txid, ad));
    const previous = try ad.previous(a);
    for (previous) |i| {
        const op = sub.tx.inputs[i].previous_outpoint;
        try cx.stateId(try state.spentName(a, topic, op.txid.bytes, op.index), sid);
    }
    try calls.admitted(cx, topic, sub, ad.outputs, previous, beef);
}
