//! A submission (BRC-22): `POST /overlay/submit`, its body a BEEF, the topics named in `x-topics`.
//!
//!   the door `submission`   the request as it arrived, its headers only `x-topics`, no identity
//!   the BEEF type           maps the body (a body that is no BEEF is the type's refusal)
//!   the check `admits`      the named topics this node hosts judge the BEEF's SUBJECT (one
//!                           transaction; the rest of the BEEF is there for the proofs): a topic that
//!                           fails (MissingParents, any error, instructions that do not fit) refuses
//!                           the whole submission (422 ERR_NOT_ADMITTED, nothing enters the state); an
//!                           unproven subject spending a coin the topic's live spender holds refuses
//!                           it too (409 ERR_SPENT, the chain module's shape); no
//!                           hosted topic newly takes it: the STEAK answered by the check itself,
//!                           nothing committed; else pass
//!   the check `chain.beef`  the chain app's: the BEEF handed to the chain; on its pass the admitting
//!                           step records each transaction of the BEEF (`chain/tx/<txid>` = its block)
//!   the class `submit`      the handler: per topic that takes it, a proven subject's rivals there
//!                           rolled back, then `overlay/admit/<t>/<txid>` and
//!                           `overlay/spent/<t>/<coin>` per previous coin; every registered lookup
//!                           service called; the chain's news subscribed (`chain/tx/<txid>`,
//!                           `chain/proof/<txid>`, `chain/spend/<txid>.<vout>`) and the chain as it
//!                           stands applied; its answer the STEAK
//!   the classes `status`, `proof`, `spend`   the chain's news: a rejection (chain/tx zeros) rolls a
//!                           transaction back, chain/tx stated again restores it; a proof (a BUMP
//!                           record) adds it to its block's fact; a proven rival spend rolls back the
//!                           topic's spender (ROLLBACK, RESTORE, BLOCK below)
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
/// The refusal of an unproven subject spending a coin the topic's live spender holds (the chain
/// module's shape for a spent input).
pub const SPENT = "ERR_SPENT";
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
/// source, not zeros, lists the output).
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
pub fn answer(a: Allocator, code: u16, typ: []const u8, body: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.int(code));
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

/// The subject carries its own proof: the BEEF's BUMP for it gives a root.
pub fn provenSubject(a: Allocator, beef: Value, txid: [32]u8) !bool {
    const b = state.parsedObject(a, beef) catch |e| return if (e == error.OutOfMemory) e else false;
    return state.subjectRoot(a, b, txid) != null;
}

/// A previous coin of the subject whose latest spent fact in the topic names another transaction
/// whose admit there is live: the coin and that spender.
pub const Rival = struct { txid: [32]u8, vout: u32, by: [32]u8 };

pub fn rivalOf(cx: anytype, topic: []const u8, sub: Subject, previous: []const u32) !?Rival {
    for (previous) |i| {
        const op = sub.tx.inputs[i].previous_outpoint;
        const now = (try state.latest(cx, try state.spentName(cx.a, topic, op.txid.bytes, op.index))) orelse continue;
        const by = state.rowTxid(now) orelse continue;
        if (eql(u8, &by, &sub.txid)) continue;
        if (try state.liveAdmit(cx, topic, by) != null) return .{ .txid = op.txid.bytes, .vout = op.index, .by = by };
    }
    return null;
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
    const proven = try provenSubject(a, beef, sub.txid);
    var entries: std.ArrayList(Entry) = .empty;
    var took = cbor.MapBuilder.init(a);
    var any = false;
    for (judges) |j| {
        if (try state.liveAdmit(cx, j.topic, sub.txid)) |held| {
            try entries.append(a, .{ .topic = j.topic, .admit = held });
            continue;
        }
        const previous = try previousCoins(cx, j.topic, sub.tx);
        if (!proven) if (try rivalOf(cx, j.topic, sub, previous)) |r|
            return .{ .refuse = .{ .status = 409, .code = SPENT, .reason = try std.fmt.allocPrint(a, "InputSpent: input {s}.{d} is already spent by {s}", .{ &state.hex(r.txid), r.vout, &state.hex(r.by) }) } };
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
    const proven = try provenSubject(a, beef, sub.txid);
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
        try admit(cx, t, sub, sid, ad, beef, proven);
        try entries.append(a, .{ .topic = t, .admit = ad });
        try newly.append(a, t);
    }
    try follow(cx, sub, newly.items);
    return .{ .answer = try steakAnswer(a, entries.items), .newly = newly.items, .subject = sub };
}

/// The topic takes the subject: a proven subject first rolls back every live other spender of its
/// previous coins in the topic (and what was built on it); then `overlay/admit/<t>/<txid>`;
/// `overlay/spent/<t>/<coin>` = the subject's ID per previous coin; every registered lookup service
/// told (`outputAdmittedByTopic` per output, `outputSpent` per previous coin).
pub fn admit(cx: anytype, topic: []const u8, sub: Subject, sid: sk.Id, ad: Admit, beef: Value, proven: bool) !void {
    const a = cx.a;
    const previous = try ad.previous(a);
    if (proven) for (previous) |i| {
        const op = sub.tx.inputs[i].previous_outpoint;
        const hs = try state.history(cx, try state.spentName(a, topic, op.txid.bytes, op.index));
        var k = hs.len;
        while (k > 0) {
            k -= 1;
            const y = state.rowTxid(hs[k]) orelse continue;
            if (eql(u8, &y, &sub.txid)) continue;
            if (try state.liveAdmit(cx, topic, y) != null) try rollback(cx, topic, y);
        }
    };
    _ = try cx.state(try state.admitFact(a, topic, sub.txid, ad));
    for (previous) |i| {
        const op = sub.tx.inputs[i].previous_outpoint;
        try cx.stateId(try state.spentName(a, topic, op.txid.bytes, op.index), sid);
    }
    try calls.admitted(cx, topic, sub, ad.outputs, previous, beef);
}

// ---------------------------------------------------------------- the chain's news

/// What the handler subscribes for a transaction it admitted: `chain/tx/<txid>` (class `status`),
/// `chain/proof/<txid>` (class `proof`) and `chain/spend/<txid>.<vout>` per output admitted (class
/// `spend`); then the chain as it stands at its own step (zeros or a proof may have landed between
/// the admitting step and this one): chain/tx zeros roll it back in the topics that took it now; a
/// proof (the latest chain/proof a BUMP record) adds it to their block facts.
pub fn follow(cx: anytype, sub: Subject, newly: []const []const u8) !void {
    const a = cx.a;
    if (newly.len == 0) return;
    try cx.on(try state.txName(a, sub.txid), "overlay.status");
    try cx.on(try state.proofName(a, sub.txid), "overlay.proof");
    var outs: std.ArrayList(u32) = .empty;
    for (newly) |t| {
        const ad = (try state.liveAdmit(cx, t, sub.txid)) orelse continue;
        for (ad.outputs) |v| if (std.mem.indexOfScalar(u32, outs.items, v) == null) try outs.append(a, v);
    }
    std.mem.sort(u32, outs.items, {}, std.sort.asc(u32));
    for (outs.items) |v| try cx.on(try state.chainSpendName(a, sub.txid, v), "overlay.spend");
    if (try state.latest(cx, try state.txName(a, sub.txid))) |now| if (state.isZero(now)) {
        for (newly) |t| try rollback(cx, t, sub.txid);
        return;
    };
    const root = state.proofRoot(if (try state.latest(cx, try state.proofName(a, sub.txid))) |r| state.rowRecord(r) else null) orelse return;
    for (newly) |t| try block(cx, t, sub.txid, root);
}

/// The class `status`, on `chain/tx/<txid>` (`rec` the statement's record: the transaction's bytes,
/// or null for the zero hash). Zeros: the transaction rolled back in every topic that holds it. The
/// transaction stated again (a later proof showed the rejection wrong): restored in every topic that
/// held it before a rollback, then — its proof as it stands — added to its block's fact. No topic
/// manager is called.
pub fn status(cx: anytype, txid: [32]u8, rec: ?Value) !void {
    const a = cx.a;
    const topics = try state.registrations(cx, state.topicRegisteredPrefix(), false);
    const raw = Value.bytesOf(rec orelse {
        for (topics) |t| try rollback(cx, t.name, txid);
        return;
    }) orelse return sk.report("overlay.status: chain/tx is not a transaction");
    const sub: Subject = .{ .txid = txid, .tx = try Transaction.parse(a, raw) };
    var beef: ?Value = null;
    for (topics) |t| {
        if (!try restorable(cx, t.name, txid)) continue;
        if (beef == null) beef = (try state.heldObject(cx, txid)) orelse return sk.report("overlay.status: no BEEF of a restored transaction can be built from what is held");
        try restore(cx, t.name, sub, beef.?);
    }
    const root = state.proofRoot(if (try state.latest(cx, try state.proofName(a, txid))) |r| state.rowRecord(r) else null) orelse return;
    for (topics) |t| if (try state.liveAdmit(cx, t.name, txid) != null) try block(cx, t.name, txid, root);
}

/// The class `proof`, on `chain/proof/<txid>` (`rec` the statement's record: the BUMP record, or null
/// for the zero hash: nothing — the transaction stays). A proof: added to its block's fact in every
/// topic that holds the transaction.
pub fn proof(cx: anytype, txid: [32]u8, rec: ?Value) !void {
    const root = state.proofRoot(rec) orelse return;
    for (try state.registrations(cx, state.topicRegisteredPrefix(), false)) |t|
        if (try state.liveAdmit(cx, t.name, txid) != null) try block(cx, t.name, txid, root);
}

/// The class `spend`, on `chain/spend/<txid>.<vout>` (`id` the proven spender's bitcoin-tx ID, or
/// its zero hash on a lost proof: nothing). In every topic that admitted the output, every live
/// spender it names other than the proven one is rolled back (and what was built on it). A spend
/// outside the topic changes nothing.
pub fn spend(cx: anytype, txid: [32]u8, vout: u32, id: sk.Id) !void {
    const a = cx.a;
    if (id.isZero()) return;
    const by = c.store.bitcoinHash(id.cid()) orelse return;
    for (try state.registrations(cx, state.topicRegisteredPrefix(), false)) |t| {
        const ad = (try state.liveAdmit(cx, t.name, txid)) orelse continue;
        if (std.mem.indexOfScalar(u32, ad.outputs, vout) == null) continue;
        const hs = try state.history(cx, try state.spentName(a, t.name, txid, vout));
        var i = hs.len;
        while (i > 0) {
            i -= 1;
            const y = state.rowTxid(hs[i]) orelse continue;
            if (eql(u8, &y, &by)) continue;
            if (try state.liveAdmit(cx, t.name, y) != null) try rollback(cx, t.name, y);
        }
    }
}

/// ROLLBACK(t, x): what the topic built on x first (each live spender of an output it admitted, from
/// the spent facts' history), then x's admit fact to the dag-cbor zero hash, then each previous coin's
/// spent fact to the newest other live spender in its history, else to the bitcoin-tx zero hash (a
/// coin GIVEN BACK); every registered lookup service told (`transactionRolledBack`).
pub fn rollback(cx: anytype, topic: []const u8, txid: [32]u8) anyerror!void {
    const a = cx.a;
    const ad = (try state.liveAdmit(cx, topic, txid)) orelse return;
    for (ad.outputs) |v| {
        const hs = try state.history(cx, try state.spentName(a, topic, txid, v));
        var i = hs.len;
        while (i > 0) {
            i -= 1;
            const y = state.rowTxid(hs[i]) orelse continue;
            if (eql(u8, &y, &txid)) continue;
            if (try state.liveAdmit(cx, topic, y) != null) try rollback(cx, topic, y);
        }
    }
    try cx.stateId(try state.admitName(a, topic, txid), sk.Id.zero(.dag_cbor));
    var given: std.ArrayList(calls.Outpoint) = .empty;
    const previous = try ad.previous(a);
    if (previous.len > 0) {
        const tx = (try state.followedTx(cx, txid)) orelse return sk.report("overlay: a rolled-back transaction is not held raw");
        for (previous) |i| {
            if (i >= tx.inputs.len) return sk.report("overlay: an admit fact names an input the transaction does not have");
            const op = tx.inputs[i].previous_outpoint;
            const name = try state.spentName(a, topic, op.txid.bytes, op.index);
            const hs = try state.history(cx, name);
            if (hs.len == 0) continue;
            const now = state.rowTxid(hs[hs.len - 1]) orelse continue;
            if (!eql(u8, &now, &txid)) continue;
            var j = hs.len;
            const other: ?sk.Id = while (j > 0) {
                j -= 1;
                const y = state.rowTxid(hs[j]) orelse continue;
                if (eql(u8, &y, &txid)) continue;
                if (try state.liveAdmit(cx, topic, y) != null) break state.rowId(hs[j]);
            } else null;
            if (other) |o| {
                try cx.stateId(name, o);
            } else {
                try cx.stateId(name, sk.Id.zero(.bitcoin_tx));
                try given.append(a, .{ .txid = op.txid.bytes, .vout = op.index });
            }
        }
    }
    try calls.rolledBack(cx, topic, txid, ad.outputs, given.items);
}

/// Whether RESTORE has anything to do in topic t: its admit fact of x is the zero hash now and held x
/// before.
fn restorable(cx: anytype, topic: []const u8, txid: [32]u8) !bool {
    const hs = try state.history(cx, try state.admitName(cx.a, topic, txid));
    if (hs.len < 2 or !state.isZero(hs[hs.len - 1])) return false;
    for (hs[0 .. hs.len - 1]) |r| if (!state.isZero(r)) return true;
    return false;
}

/// RESTORE(t, x) on chain/tx stated again: a topic whose admit fact is the zero hash now and held x
/// before gets that earlier content again (its row's ID); each previous coin's spent fact names x
/// again; every registered lookup service told as an admission (`outputAdmittedByTopic` per output,
/// `outputSpent` per previous coin; `beef` the BEEF built from what the instance holds).
pub fn restore(cx: anytype, topic: []const u8, sub: Subject, beef: Value) !void {
    const a = cx.a;
    const name = try state.admitName(a, topic, sub.txid);
    const hs = try state.history(cx, name);
    if (hs.len < 2 or !state.isZero(hs[hs.len - 1])) return;
    var i = hs.len - 1;
    const held = while (i > 0) {
        i -= 1;
        if (!state.isZero(hs[i])) break hs[i];
    } else return;
    const ad = (try state.admitOf(a, held)) orelse return;
    try cx.stateId(name, state.rowId(held) orelse return sk.report("overlay: an admit row has no ID"));
    const previous = try ad.previous(a);
    const mine = state.txCid(sub.txid);
    for (previous) |p| {
        if (p >= sub.tx.inputs.len) return sk.report("overlay: an admit fact names an input the transaction does not have");
        const op = sub.tx.inputs[p].previous_outpoint;
        const sname = try state.spentName(a, topic, op.txid.bytes, op.index);
        const sh = try state.history(cx, sname);
        if (sh.len > 0) if (state.rowTxid(sh[sh.len - 1])) |now| if (eql(u8, &now, &sub.txid)) continue;
        const row = for (sh) |r| {
            const rid = state.rowId(r) orelse continue;
            if (eql(u8, rid.cid(), &mine)) break r;
        } else return sk.report("overlay: a restored transaction's spent fact never named it");
        try cx.stateId(sname, state.rowId(row).?);
    }
    try calls.admitted(cx, topic, sub, ad.outputs, previous, beef);
}

/// BLOCK(t, x, root): the next version of `overlay/block/<t>/<root>` {count, xor, txid: x}. V0 is the
/// version of the earliest statement of `chain/proof/<x>` whose BUMP record's root is this root (the
/// statement being applied included): x can be listed in the block fact only by a statement made
/// after V0. So the block fact's versions after V0 are read; one carrying x: nothing is stated.
/// Otherwise the latest version alone is read and the next one stated.
pub fn block(cx: anytype, topic: []const u8, txid: [32]u8, root: [32]u8) !void {
    const a = cx.a;
    const v0 = (try firstProof(cx, txid, root)) orelse return sk.report("overlay: no statement of chain/proof proves the transaction under this root");
    const name = try state.blockName(a, topic, root);
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(name));
    try q.put("after", v0);
    for (try state.rows(cx, q.value())) |r| if (state.blockOf(r)) |v| if (eql(u8, &v.txid, &txid)) return;
    const last: ?state.BlockVersion = if (try state.latest(cx, name)) |r| state.blockOf(r) else null;
    _ = try cx.state(try state.blockFact(a, topic, root, state.nextBlock(last, txid)));
}

/// V0: the version {tick, i} of the earliest statement of `chain/proof/<x>` whose BUMP record's root
/// is `root`; null when none is.
fn firstProof(cx: anytype, txid: [32]u8, root: [32]u8) !?Value {
    for (try state.history(cx, try state.proofName(cx.a, txid))) |r| {
        const rr = state.proofRoot(state.rowRecord(r)) orelse continue;
        if (!eql(u8, &rr, &root)) continue;
        const v = r.get("version") orelse return sk.report("overlay: a chain/proof row gives no version");
        if (v != .map or Value.intOf(v.get("tick")) == null or Value.intOf(v.get("i")) == null)
            return sk.report("overlay: a chain/proof row gives no version {tick, i}");
        return v;
    }
    return null;
}
