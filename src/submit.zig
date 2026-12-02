//! A transaction, from the node's callback to the state (#50, re-split by skein #79; skein next,
//! SPEC.md section 7; step 1, WP-O1: the overlay judges at the callback).
//!
//! The overlay instance holds no chain app. A BEEF reaches the install's chain node through the
//! overlay's handler-less submit / sync rows (the kernel's chain service, WP-K5); the node proves it,
//! claims its inputs, records it and broadcasts it; then the node's EVENT reaches the overlay, in the
//! node's order, as an entry of the overlay's own log: the event row `overlay/chain` (service
//! `chain`), handler fn `heard`. The event (skein-chain WP-C1, as built) names what changed and
//! carries the transactions' blocks; the kernel lists them as the instance's own.
//!
//! - **The callback** (`heard`): every change is kept as the transaction's `heard` row (its status
//!   as the node told it: pending, seen, mined with height, offset and block, rejected). Then, the
//!   transactions in the event's order: one a served topic has not judged — by the overlay's own
//!   record, PER TOPIC: that topic applied or declined it, it is undecided here, or its `pending`
//!   context carries that topic's judgement — is judged by THAT topic (`judge`, one walk over the
//!   event's transactions, oldest first); the topics that judged it before only align. The topic
//!   manager runs once per (topic, transaction), at the first event that names it. Each transaction
//!   the walk judged gets its context (`pending`); then the overlay's records are brought in line
//!   with what the node said (`alignWithChain`): every one a topic takes that the node holds and does
//!   not reject is admitted, oldest first — each topic's judgement recorded (`applied`), the lookup
//!   services' hooks called, the facts emitted.
//! - **Later events** for a transaction judged before only align (`alignWithChain` over its
//!   context): mined or held places it (mined, or back in the tail after a reorg), rejected unwinds
//!   it (`State.unapply`, the lookup services' `rejected`, the verdict `reverted`); not admitted, a
//!   later word that it is held or mined admits it (a proof overrides a rejection).
//! - **A first change that is `rejected`**: the verdict `rejected`, nothing judged and nothing
//!   written, so a later proof (`mined`) is its first judgement.
//! - **Undecided** (David 2026-11-12): a transaction a topic cannot rule on (its `MissingParents`)
//!   is marked here (`pending` `undecided: true`), the fact `<app>/topic/tx/<txid>` `{verdict:
//!   "undecided"}`, and waits in the overlay's own list (`waiting`: a row under each source of its
//!   inputs). A source not heard here, or undecided here, is named to the topic as unheld
//!   (`unheldOf`), as is one undecided earlier in the same walk. When the overlay ADMITS a
//!   transaction its `waiting` rows are taken and, for each child still undecided, one step judging
//!   it again is launched (`rejudge`: one transaction per step; it carries the event's headers
//!   root). No subscription to a parent.
//! - **A step reads only what its instance holds**: its own records, the blocks the node's events
//!   carried, and — the 11-30 header exception — the header map and headers at the root the event
//!   names (anchors). Nothing of the node's state: "held" is `heard`, "consumed by a judgement" is
//!   `consumed`, "who waits on it" is `waiting`.
//! - **The facts**: `<app>/topic/tx/<txid>` `{verdict: undecided | admitted | rejected | reverted}`
//!   — `admitted` carries `topics: {<topic>: {outputsToAdmit, coinsToRetain}}`, what the host needs
//!   to announce the admission (SPEC 7 [P]) — and `<app>/topic/output/<txid>.<vout>` `{state:
//!   admitted | spent | reverted, spentBy?}`. Nobody is answered by message; nothing is published by
//!   the instance (the host announces).
//! - **The gate** (`gate`, the public submit row's check `overlay.admits`, in FRONT of the chain's
//!   check `chain.beef`; WP-O2): the LENIENT gate — refused only what the overlay can already tell it
//!   does not want (the body is not a BEEF; no topic is served; every served topic has judged the
//!   subject and took nothing), everything else passes, a subject a topic cannot rule on yet too. The
//!   BEEF decoded, its transactions judged oldest first by the served topics against the overlay's own
//!   records only, by the callback's own rule (WP-O3, `heardHolds`): a source is held when it was heard
//!   here or the BEEF carries it raw; "judged" is `judgedFor`. Nothing of the node is read; nothing
//!   written, nothing kept.
//!
//! The context record (a walk's judgements, put in the store; a `pending` record names it):
//!
//!   {kind: "submit", txid (hex: the walk's last transaction),
//!    topics: [{topic, previousCoins, outputsToAdmit, coinsToRetain, ancillaryTxids?}] (that one's),
//!    earlier?: [{txid, topics}] (the items before it, oldest first)}
const std = @import("std");
const c = @import("chain");
const topic_mod = @import("topic");
const state = @import("state.zig");
const calls = @import("calls.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const State = state.State;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

fn uints(a: Allocator, xs: []const u32) ![]Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = .{ .uint = x };
    return out;
}

fn uintList(a: Allocator, v: ?Value) ![]u32 {
    const items = if (v) |x| (if (x == .array) x.array else return error.BadEvent) else return &.{};
    const out = try a.alloc(u32, items.len);
    for (items, out) |it, *o| o.* = if (it == .uint and it.uint <= std.math.maxInt(u32)) @intCast(it.uint) else return error.BadEvent;
    return out;
}

/// A topic's judgement of the transaction: its previous coins then, and what it said.
pub const Judged = struct { topic: []const u8, previous: []const u32, ins: topic_mod.Instructions };

/// Call a topic's program (fn "identify") on the transaction's CID → its instructions.
pub fn identify(a: Allocator, caller: calls.Caller, program: []const u8, topic: []const u8, sub: state.Subject, previous: []const u32, off: ?[]const u8, unheld: []const [32]u8) !topic_mod.Instructions {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "topic-call" } },
        .{ .key = "topic", .value = .{ .text = topic } },
        .{ .key = "tx", .value = .{ .cid = sub.cid } },
        .{ .key = "previousCoins", .value = .{ .array = try uints(a, previous) } },
    });
    if (off) |o| try es.append(a, .{ .key = "offChainValues", .value = .{ .bytes = o } });
    if (unheld.len > 0) {
        const xs = try a.alloc(Value, unheld.len);
        for (unheld, xs) |u, *v| v.* = try hexText(a, u);
        try es.append(a, .{ .key = "unheld", .value = .{ .array = xs } });
    }
    return topic_mod.instructionsOf(a, try caller.call(a, program, "identify", .{ .map = es.items }));
}

/// What a walk asks of the record it judges against (WP-O1): whether a source transaction is held
/// (else the topic is told it is unheld), and whether a topic judged a transaction already (then it
/// is passed over by that topic). WP-O3: ONE rule for the gate and the callback (`heardHolds`): held =
/// heard here, or (the gate's walk) carried raw by the BEEF it judges; judged = `judgedFor`.
pub const Holds = struct {
    ctx: *anyopaque,
    heldFn: *const fn (ctx: *anyopaque, txid: [32]u8) anyerror!bool,
    judgedFn: *const fn (ctx: *anyopaque, topic: []const u8, txid: [32]u8, subject: bool) anyerror!bool,

    pub fn held(self: Holds, txid: [32]u8) !bool {
        return self.heldFn(self.ctx, txid);
    }
    pub fn judged(self: Holds, topic: []const u8, txid: [32]u8, subject: bool) !bool {
        return self.judgedFn(self.ctx, topic, txid, subject);
    }
};

/// The one rule for when a source is heard (WP-O3: the gate and the callback alike): the overlay
/// heard of it (`heard`), or — the gate's walk, before the node has told it of this BEEF — the BEEF
/// carries it raw (`carried`: the callback will hear it in the same event). Judged = `judgedFor`.
const Heard = struct { st: *State, carried: ?state.Decoded };
fn heardHeld(ctx: *anyopaque, txid: [32]u8) anyerror!bool {
    const h: *Heard = @ptrCast(@alignCast(ctx));
    if (try h.st.isHeard(txid)) return true;
    return if (h.carried) |d| inBeef(d, txid) else false;
}
fn heardJudged(ctx: *anyopaque, t: []const u8, txid: [32]u8, _: bool) anyerror!bool {
    const h: *Heard = @ptrCast(@alignCast(ctx));
    return judgedFor(h.st, t, txid);
}

/// The walk's record (WP-O3, one for the gate and the callback): held = heard here, or carried raw by
/// the BEEF the gate judges (`carried`; null in a step); judged = `judgedFor`.
pub fn heardHolds(a: Allocator, st: *State, carried: ?state.Decoded) !Holds {
    const h = try a.create(Heard);
    h.* = .{ .st = st, .carried = carried };
    return .{ .ctx = h, .heldFn = heardHeld, .judgedFn = heardJudged };
}

/// Whether topic `t` judged `txid` already, by the overlay's own record (WP-O1, per topic): it
/// applied or declined it, or the transaction's `pending` context carries its judgement (taken, not
/// yet admitted). Undecided here is the transaction's mark for every topic (`isUndecided`, read by
/// the walk before it asks this).
pub fn judgedFor(st: *State, t: []const u8, txid: [32]u8) !bool {
    if (try st.isApplied(t, txid)) return true;
    if (try st.isDeclined(t, txid)) return true;
    return contextCarries(st, t, txid);
}

/// Whether `txid`'s `pending` context carries topic `t`'s judgement of it (taken, not yet admitted —
/// or admitted and unwound: a later word that the node holds it admits it again, `alignWithChain`).
pub fn contextCarries(st: *State, t: []const u8, txid: [32]u8) !bool {
    const rec = (try st.pendingRecord(txid)) orelse return false;
    const ec = rec.getCid("event") orelse return false;
    const ev = try st.store.getValue(st.arena, ec);
    for (try itemsOf(st.arena, ev)) |it| {
        if (!eql(u8, &it.txid, &txid)) continue;
        for (it.topics) |j| if (eql(u8, j.getText("topic") orelse return error.BadEvent, t)) return true;
    }
    return false;
}

/// The input sources of `tx` a topic is to treat as unreadable (0.19.0; skein next, SPEC 7 [P]):
/// not held (`holds`: in a step, not heard here), or held but undecided here, or undecided earlier
/// in this walk (`walked`). Each once.
fn unheldOf(a: Allocator, st: *State, holds: Holds, tx: c.bsvz.transaction.Transaction, walked: []const [32]u8) ![]const [32]u8 {
    var out: std.ArrayList([32]u8) = .empty;
    for (tx.inputs) |in| {
        const t = in.previous_outpoint.txid.bytes;
        if (contains(out.items, t)) continue;
        const missing = contains(walked, t) or (try st.isUndecided(t)) or !(try holds.held(t));
        if (missing) try out.append(a, t);
    }
    return out.items;
}


/// One transaction of a submission a topic took, in the walk's order (skein-overlay#1).
pub const Item = struct { txid: [32]u8, judged: []const Judged, subject: bool };

/// A topic that judged a transaction and took nothing (plan B10: the overlay's `declined` mark).
pub const Declined = struct { txid: [32]u8, topic: []const u8 };

/// What the served topics' walk over a BEEF came to (`judge`): the transactions a topic took
/// (`items`, oldest first), those a topic could not rule on (`undecided`), those it reached that no
/// topic took and none was undecided on (`rejected`), each (transaction, topic) judged with nothing
/// taken (`declined`, plan B10), and for the subject: every served topic judged it before
/// (`unchanged`), why none took it (`why`).
pub const Walked = struct {
    subject: [32]u8,
    items: []const Item = &.{},
    undecided: []const [32]u8 = &.{},
    rejected: []const [32]u8 = &.{},
    declined: []const Declined = &.{},
    unchanged: bool = false,
    why: ?[]const u8 = null,

    pub fn taken(w: Walked, txid: [32]u8) bool {
        for (w.items) |it| if (eql(u8, &it.txid, &txid) and it.judged.len > 0) return true;
        return false;
    }
    /// Whether topic `t` took `txid` in this walk (WP-O2, the gate).
    pub fn takenBy(w: Walked, t: []const u8, txid: [32]u8) bool {
        for (w.items) |it| if (eql(u8, &it.txid, &txid)) for (it.judged) |j| if (eql(u8, j.topic, t)) return true;
        return false;
    }
    /// Whether topic `t` judged `txid` in this walk and took nothing (WP-O2, the gate).
    pub fn declinedBy(w: Walked, t: []const u8, txid: [32]u8) bool {
        for (w.declined) |x| if (eql(u8, &x.txid, &txid) and eql(u8, x.topic, t)) return true;
        return false;
    }
    pub fn isUndecided(w: Walked, txid: [32]u8) bool {
        return contains(w.undecided, txid);
    }
    /// Whether this walk judged `txid` (M18): a topic took it, could not rule on it, or declined it.
    pub fn judgedHere(w: Walked, txid: [32]u8) bool {
        for (w.items) |it| if (eql(u8, &it.txid, &txid)) return true;
        for (w.declined) |x| if (eql(u8, &x.txid, &txid)) return true;
        return w.isUndecided(txid);
    }
};

/// A BEEF's bytes decoded (`state.decode`, its blocks put — in a check, into the call's own write
/// cache, dropped afterwards). Against the overlay's own record (plan B10, never the node's holdings):
/// a transaction, not the subject, every one of `topics` judged already reads as txid-only.
pub fn decodeBytes(a: Allocator, st: *State, topics: []const []const u8, bytes: []const u8) !state.Decoded {
    return state.decode(a, st.store, .{ .st = st, .topics = topics }, bytes);
}

/// The served topics' judgement of transactions `txids`, oldest first (the last is the subject),
/// writing nothing (skein-overlay#1): each transaction is judged by each topic that has not judged it
/// (`holds.judged`: the overlay's own record), with the previous coins it would have once the
/// transactions before it are admitted (`previousCoinsWith`). A topic that judges one and takes
/// nothing is listed `declined`. A topic's `MissingParents` makes the transaction undecided (no
/// verdict); a transaction already undecided here is not judged again and, like one undecided
/// earlier in the walk, is unheld to what spends it. WP-O1: a rejected subject is the caller's
/// (the callback leaves a first `rejected` change unjudged; the check refuses it).
pub fn judge(a: Allocator, caller: calls.Caller, st: *State, in: Value, txids: []const [32]u8, holds: Holds, topics: []const []const u8, off: ?[]const u8) !Walked {
    const subject = txids[txids.len - 1];
    var w = Walked{ .subject = subject };
    const served = try calls.configObject(a, in, "overlayTopics");
    var dupes: usize = 0;
    for (topics) |t| {
        if (try st.isApplied(t, subject)) dupes += 1;
    }
    if (topics.len > 0 and dupes == topics.len) {
        w.unchanged = true;
        return w;
    }
    // The outputs each topic took earlier in the walk.
    const walked = try a.alloc(std.ArrayList([36]u8), topics.len);
    for (walked) |*x| x.* = .empty;
    var items: std.ArrayList(Item) = .empty;
    var undecided: std.ArrayList([32]u8) = .empty;
    var rejected: std.ArrayList([32]u8) = .empty;
    var declined: std.ArrayList(Declined) = .empty;
    var why: std.ArrayList(u8) = .empty;
    for (txids) |txid| {
        const is_subject = eql(u8, &txid, &subject);
        if (try st.isUndecided(txid)) {
            // Undecided here already: a repeated delivery changes nothing; unheld to its spenders.
            try undecided.append(a, txid);
            if (is_subject) break;
            continue;
        }
        const tx = try state.subjectOf(a, st.store, txid);
        var judged: std.ArrayList(Judged) = .empty;
        var unsure = false;
        var reached = false;
        for (topics, walked) |t, *wk| {
            if (try holds.judged(t, txid, is_subject)) continue;
            const prog = (try calls.configuredProgram(in, served, t)) orelse continue;
            reached = true;
            const previous = try st.previousCoinsWith(t, tx.tx, wk.items);
            const ins = identify(a, caller, prog, t, tx, previous, if (is_subject) off else null, try unheldOf(a, st, holds, tx.tx, undecided.items)) catch |e| {
                if ((try missingOf(a, caller, e)) != null) {
                    unsure = true;
                    continue;
                }
                if (is_subject) try why.print(a, "{s}{s}: {s}", .{ if (why.items.len > 0) "; " else "", t, @errorName(e) });
                try declined.append(a, .{ .txid = txid, .topic = t });
                continue;
            };
            check(a, st.store, tx.tx, previous, ins) catch |e| {
                if (is_subject) try why.print(a, "{s}{s}: {s}", .{ if (why.items.len > 0) "; " else "", t, @errorName(e) });
                try declined.append(a, .{ .txid = txid, .topic = t });
                continue;
            };
            if (!state.takes(previous, ins)) {
                try declined.append(a, .{ .txid = txid, .topic = t });
                continue;
            }
            try judged.append(a, .{ .topic = t, .previous = previous, .ins = ins });
            for (ins.outputs_to_admit) |o| try wk.append(a, c.store.outpointKey(txid, o));
        }
        if (unsure) try undecided.append(a, txid);
        if (judged.items.len > 0) {
            try items.append(a, .{ .txid = txid, .judged = judged.items, .subject = is_subject });
        } else if (!unsure and reached) try rejected.append(a, txid);
        if (is_subject) break;
    }
    w.items = items.items;
    w.undecided = undecided.items;
    w.rejected = rejected.items;
    w.declined = declined.items;
    if (why.items.len > 0) w.why = why.items;
    return w;
}

/// What the gate came to (WP-O2): pass, or refused with the status to answer and why.
pub const Gate = union(enum) { pass, refused: struct { status: u64, reason: []const u8 } };

fn gateRefused(status: u64, reason: []const u8) Gate {
    return .{ .refused = .{ .status = status, .reason = reason } };
}

/// `overlay.admits`, the overlay's LENIENT gate in front of the chain's check on the public submit row
/// (design "Submissions the topic does not want"; step 1, WP-O2): refused only what the overlay can
/// already tell it does not want — the body is not a BEEF's bytes (400) or does not decode (422, the
/// decoder's error), no topic is served (422), or EVERY served topic has judged the subject and took
/// nothing (422, the topics' reasons) — and everything else passes: a subject a topic took now or
/// took before, one a topic cannot rule on yet (MissingParents, or undecided here already), one a topic
/// has not judged, or one admitted and unwound whose context may admit it again. WP-O3: the served
/// topics judge the BEEF's transactions oldest first by the callback's own rule, over the overlay's OWN
/// records only (`heardHolds`: held = heard here, or carried raw by this BEEF — the callback hears it in
/// the same event; judged = `judgedFor`, so a subject declined before is not judged again). Nothing of
/// the node is read (`st.ch` is null). A chain status is not judged here: the node's check does.
/// Nothing is written and the judgement is not kept: the callback's verdict is the one written.
pub fn gate(a: Allocator, caller: calls.Caller, st: *State, in: Value, body: Value) !Gate {
    const bytes = switch (body) {
        .bytes => |b| b,
        else => return gateRefused(400, "the body is not a BEEF's bytes"),
    };
    const topics = try calls.servedTopics(a, in);
    if (topics.len == 0) return gateRefused(422, "NotAdmitted: no topic is served here");
    const d = decodeBytes(a, st, topics, bytes) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return gateRefused(422, @errorName(e)),
    };
    const w = try judge(a, caller, st, in, try walkOf(a, d), try heardHolds(a, st, d), topics, null);
    if (w.isUndecided(d.subject)) return .pass;
    for (topics) |t| {
        if (w.takenBy(t, d.subject)) return .pass;
        if (try st.appliedRecord(t, d.subject)) |rec| {
            if (tookSomething(rec)) return .pass;
            continue;
        }
        if (w.declinedBy(t, d.subject)) continue;
        // Declined here before, and no context of it left to admit it again: a definite "took nothing".
        if ((try st.isDeclined(t, d.subject)) and !(try contextCarries(st, t, d.subject))) continue;
        return .pass; // this topic has not judged it, or may still admit it
    }
    return gateRefused(422, w.why orelse not_admitted);
}

/// A decoded BEEF's transactions, parents first, up to and including its subject (the walk's list).
pub fn walkOf(a: Allocator, d: state.Decoded) ![]const [32]u8 {
    var out: std.ArrayList([32]u8) = .empty;
    for (d.txs) |dt| {
        try out.append(a, dt.txid);
        if (eql(u8, &dt.txid, &d.subject)) break;
    }
    return out.items;
}

/// The check's walk over a decoded BEEF (`admits`, and a test's preview of it).
pub fn judgeDecoded(a: Allocator, caller: calls.Caller, st: *State, in: Value, d: state.Decoded, topics: []const []const u8) !Walked {
    return judge(a, caller, st, in, try walkOf(a, d), try heardHolds(a, st, d), topics, null);
}


pub const not_admitted = "NotAdmitted: no topic admitted an output or consumed a previous coin";

/// Whether an applied record took something: an output admitted, or a previous coin consumed.
fn tookSomething(rec: Value) bool {
    const empty: []const Value = &.{};
    for ([_][]const u8{ "outputsToAdmit", "coinsToRetain", "coinsRemoved" }) |k| if ((rec.getArray(k) orelse empty).len > 0) return true;
    return false;
}

/// The transactions a topic's failed `identify` names as missing parents (topic.zig
/// `MissingParents`, 0.19.0) — the VM's call fails `ImportFailed` with the callee's error line; a
/// native caller's with `MissingParents` — or null when the failure is another (a refusal).
fn missingOf(a: Allocator, caller: calls.Caller, e: anyerror) !?[][32]u8 {
    if (e != error.ImportFailed and e != error.MissingParents) return null;
    return topic_mod.needsOf(a, caller.errorText(e));
}

/// Whether every requested topic judged `txid` before.
fn allApplied(st: *State, topics: []const []const u8, txid: [32]u8) !bool {
    for (topics) |t| if (!(try st.isApplied(t, txid))) return false;
    return true;
}

fn inBeef(d: state.Decoded, txid: [32]u8) bool {
    for (d.txs) |t| if (eql(u8, &t.txid, &txid)) return true;
    return false;
}

fn contains(xs: []const [32]u8, x: [32]u8) bool {
    for (xs) |y| if (eql(u8, &x, &y)) return true;
    return false;
}

/// A topic's instructions checked against the transaction (`state.check`) and its ancillary txids
/// resolved (`state.resolveAncillary`: in the route's call, the BEEF's blocks or the held ones).
fn check(a: Allocator, s: c.store.Store, tx: c.bsvz.transaction.Transaction, previous: []const u32, ins: topic_mod.Instructions) !void {
    try state.check(tx, previous, ins);
    _ = try state.resolveAncillary(a, s, ins.ancillary_txids);
}

fn judgements(a: Allocator, judged: []const Judged) ![]Value {
    const out = try a.alloc(Value, judged.len);
    for (judged, out) |j, *o| {
        var es: std.ArrayList(cbor.Entry) = .empty;
        try es.appendSlice(a, &.{
            .{ .key = "topic", .value = .{ .text = j.topic } },
            .{ .key = "previousCoins", .value = .{ .array = try uints(a, j.previous) } },
            .{ .key = "outputsToAdmit", .value = .{ .array = try uints(a, j.ins.outputs_to_admit) } },
            .{ .key = "coinsToRetain", .value = .{ .array = try uints(a, j.ins.coins_to_retain) } },
        });
        if (j.ins.ancillary_txids.len > 0) {
            const xs = try a.alloc(Value, j.ins.ancillary_txids.len);
            for (j.ins.ancillary_txids, xs) |x, *v| v.* = try hexText(a, x);
            try es.append(a, .{ .key = "ancillaryTxids", .value = .{ .array = xs } });
        }
        o.* = .{ .map = es.items };
    }
    return out;
}

fn hexText(a: Allocator, txid: [32]u8) !Value {
    return .{ .text = try a.dupe(u8, &c.header.toHex(txid)) };
}

/// A walk's context record: its last transaction's txid, that one's judgements (`topics`: none
/// when no topic took it), the items before it (`earlier`, oldest first, each `{txid, topics}`;
/// absent when none). WP-O1: no BEEF and no off-chain values — the overlay is handed neither.
pub fn event(a: Allocator, txid: [32]u8, items: []const Item) !Value {
    var subject: []const Judged = &.{};
    var earlier: std.ArrayList(Value) = .empty;
    for (items) |it| {
        if (it.subject) {
            subject = it.judged;
            continue;
        }
        try earlier.append(a, .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "txid", .value = try hexText(a, it.txid) },
            .{ .key = "topics", .value = .{ .array = try judgements(a, it.judged) } },
        }) });
    }
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "submit" } },
        .{ .key = "txid", .value = try hexText(a, txid) },
        .{ .key = "topics", .value = .{ .array = try judgements(a, subject) } },
    });
    if (earlier.items.len > 0) try es.append(a, .{ .key = "earlier", .value = .{ .array = earlier.items } });
    return .{ .map = es.items };
}

/// An event's items, in the walk's order: `earlier`, then the subject when a topic took it.
pub const EventItem = struct { txid: [32]u8, topics: []const Value, subject: bool };

pub fn itemsOf(a: Allocator, ev: Value) ![]EventItem {
    var out: std.ArrayList(EventItem) = .empty;
    for (ev.getArray("earlier") orelse &.{}) |e| try out.append(a, .{
        .txid = c.header.fromHex(e.getText("txid") orelse return error.BadEvent) catch return error.BadEvent,
        .topics = e.getArray("topics") orelse return error.BadEvent,
        .subject = false,
    });
    const js = ev.getArray("topics") orelse return error.BadEvent;
    if (js.len > 0) try out.append(a, .{ .txid = try txidOf(ev), .topics = js, .subject = true });
    return out.items;
}

fn hexList(a: Allocator, v: ?Value) ![][32]u8 {
    const x_ = v orelse return &.{};
    const xs = if (x_ == .array) x_.array else return error.BadEvent;
    const out = try a.alloc([32]u8, xs.len);
    for (xs, out) |x, *o| o.* = c.header.fromHex(if (x == .text) x.text else return error.BadEvent) catch return error.BadEvent;
    return out;
}

/// The event's transaction.
pub fn txidOf(ev: Value) ![32]u8 {
    return c.header.fromHex(ev.getText("txid") orelse return error.BadEvent) catch error.BadEvent;
}
// ---------------------------------------------------------------- the step's wire

/// What a step reaches beyond its own state: the facts it emits (`<app>/topic/tx/<txid>`,
/// `<app>/topic/output/<outpoint>`) and the launched re-judge steps. WP-O1: no subscription, no
/// in-VM call of a chain app, no chain state.
pub const Wire = struct {
    ctx: *anyopaque,
    /// A fact `{event: <name>, …fields}`.
    emitFn: ?*const fn (ctx: *anyopaque, a: Allocator, ev: Value) anyerror!void = null,
    /// skein next (SPEC 7): a step of the engine's own program launched (`launch`, not awaited)
    /// with `args` `{fn: "rejudge", txid, headers?}`.
    launchFn: ?*const fn (ctx: *anyopaque, a: Allocator, args: Value) anyerror!void = null,

    pub fn emit(self: Wire, a: Allocator, ev: Value) !void {
        if (self.emitFn) |f| try f(self.ctx, a, ev);
    }
    pub fn launch(self: Wire, a: Allocator, args: Value) !void {
        if (self.launchFn) |f| try f(self.ctx, a, args);
    }
};


/// What a step works with.
pub const Ctx = struct {
    a: Allocator,
    caller: calls.Caller,
    wire: Wire,
    st: *State,
    /// The configuration (calls.zig: `defaults.overlay*`, `programs`, `app`).
    in: Value,
};

// ---------------------------------------------------------------- the names (0.24.0)

/// The engine's fn a launched re-judge step runs (skein next, SPEC 7): `{fn: "rejudge", txid,
/// headers?}` (WP-O1: `headers` the header map root of the step that launched it).
pub const rejudge_fn = "rejudge";

/// The engine's fn the callback event row runs (WP-O1): `overlay.<role>.heard`.
pub const heard_fn = "heard";

/// The overlay's verdict on a transaction (0.24.0, David 2026-11-09): `<app>/topic/tx/<txid hex>`.
pub fn topicTxName(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/tx/{s}", .{ app, &c.header.toHex(txid) });
}

/// The overlay's state of an output: `<app>/topic/output/<txid hex>.<vout>`.
pub fn topicOutputName(a: Allocator, app: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/output/{s}.{d}", .{ app, &c.header.toHex(txid), vout });
}


pub const Verdict = enum { undecided, admitted, rejected, reverted };

/// The fact `<app>/topic/tx/<txid>` {verdict}: the overlay's verdict on it changed. `topics` (an
/// admission's): `{<topic>: {outputsToAdmit, coinsToRetain}}`, what the host announces.
fn emitVerdict(cx: Ctx, txid: [32]u8, v: Verdict, topics: ?Value) !void {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(cx.a, &.{
        .{ .key = "event", .value = .{ .text = try topicTxName(cx.a, calls.appOf(cx.in), txid) } },
        .{ .key = "verdict", .value = .{ .text = @tagName(v) } },
    });
    if (topics) |t| try es.append(cx.a, .{ .key = "topics", .value = t });
    try cx.wire.emit(cx.a, .{ .map = es.items });
}

pub const OutputState = enum { admitted, spent, reverted };

/// The fact `<app>/topic/output/<txid>.<vout>` {state, spentBy?}.
fn emitOutput(cx: Ctx, txid: [32]u8, vout: u32, s: OutputState, by: ?[32]u8) !void {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(cx.a, &.{
        .{ .key = "event", .value = .{ .text = try topicOutputName(cx.a, calls.appOf(cx.in), txid, vout) } },
        .{ .key = "state", .value = .{ .text = @tagName(s) } },
    });
    if (by) |t| try es.append(cx.a, .{ .key = "spentBy", .value = try hexText(cx.a, t) });
    try cx.wire.emit(cx.a, .{ .map = es.items });
}

/// An admission's facts: the transaction admitted (with each topic that took something: its
/// `outputsToAdmit` and `coinsToRetain`); each output a topic admitted `admitted`; each previous coin
/// a topic consumed (retained or not) `spent`, by it. Each outpoint once.
fn emitAdmitted(cx: Ctx, sub: state.Subject, topics: []const []const u8, previous: []const []const u32, applied: []const state.Applied) !void {
    var per: std.ArrayList(cbor.Entry) = .empty;
    for (topics, applied) |t, ap| {
        if (ap.records.len == 0) continue;
        try per.append(cx.a, .{ .key = t, .value = .{ .map = try cx.a.dupe(cbor.Entry, &.{
            .{ .key = "outputsToAdmit", .value = .{ .array = try uints(cx.a, ap.outputs_to_admit) } },
            .{ .key = "coinsToRetain", .value = .{ .array = try uints(cx.a, ap.coins_to_retain) } },
        }) } });
    }
    try emitVerdict(cx, sub.txid, .admitted, .{ .map = per.items });
    var outs: std.ArrayList(u32) = .empty;
    var spent: std.ArrayList([36]u8) = .empty;
    for (applied, previous) |ap, prev| {
        if (ap.records.len == 0) continue;
        for (ap.outputs_to_admit) |o| if (std.mem.indexOfScalar(u32, outs.items, o) == null) try outs.append(cx.a, o);
        for (prev) |i| {
            const po = sub.tx.inputs[i].previous_outpoint;
            const op = c.store.outpointKey(po.txid.bytes, po.index);
            for (spent.items) |x| {
                if (eql(u8, &x, &op)) break;
            } else try spent.append(cx.a, op);
        }
    }
    for (outs.items) |o| try emitOutput(cx, sub.txid, o, .admitted, null);
    for (spent.items) |op| {
        const o = try c.store.outpointOf(&op);
        try emitOutput(cx, o.txid, o.vout, .spent, sub.txid);
    }
}

/// What an admission of `txid` consumed and admitted, read before its judgements are removed: the
/// outputs any served topic admitted, and the previous coins any consumed.
const Undone = struct { outs: []const u32, coins: []const [36]u8 };

fn admissionOf(cx: Ctx, txid: [32]u8) !Undone {
    const a = cx.a;
    var outs: std.ArrayList(u32) = .empty;
    var coins: std.ArrayList([36]u8) = .empty;
    for (try calls.servedTopics(a, cx.in)) |t| {
        const rec = (try cx.st.appliedRecord(t, txid)) orelse continue;
        for (try uintList(a, rec.get("outputsToAdmit"))) |o| if (std.mem.indexOfScalar(u32, outs.items, o) == null) try outs.append(a, o);
        const raw = cx.st.store.get(a, rec.getCid("tx") orelse return error.BadRecord) catch return error.BadRecord;
        const tx = c.bsvz.transaction.Transaction.parse(a, raw) catch return error.BadRecord;
        for ([_][]const u8{ "coinsToRetain", "coinsRemoved" }) |f| for (try uintList(a, rec.get(f))) |i| {
            if (i >= tx.inputs.len) return error.BadRecord;
            const po = tx.inputs[i].previous_outpoint;
            const op = c.store.outpointKey(po.txid.bytes, po.index);
            for (coins.items) |x| {
                if (eql(u8, &x, &op)) break;
            } else try coins.append(a, op);
        };
    }
    return .{ .outs = outs.items, .coins = coins.items };
}

/// An admitted transaction the node rejected: its judgements removed (`State.unapply`), the
/// lookup services told; the facts — the transaction `reverted`, each output it admitted
/// `reverted`, each coin it consumed `admitted` again where a topic still holds it. Plan B10 [P]:
/// each topic that loses its judgement marks it `declined` — an unwound transaction stays judged,
/// not judged again (a later proof admits it again from its context, `alignWithChain`).
fn unwind(cx: Ctx, txid: [32]u8, out: *Stepped) !void {
    const un = try admissionOf(cx, txid);
    out.unapplied = try cx.st.unapply(try calls.servedTopics(cx.a, cx.in), txid);
    for (out.unapplied) |u| try cx.st.putDeclined(u.topic, txid);
    try calls.hookRejected(cx.a, cx.caller, cx.in, out.unapplied, cx.st);
    if (out.unapplied.len == 0) return;
    try emitVerdict(cx, txid, .reverted, null);
    for (un.outs) |o| try emitOutput(cx, txid, o, .reverted, null);
    for (un.coins) |op| {
        const o = try c.store.outpointOf(&op);
        if (try heldByATopic(cx, op)) try emitOutput(cx, o.txid, o.vout, .admitted, null);
    }
}

/// Whether a coin a rejected transaction gave back is live again in a served topic: admitted, and
/// consumed by no other judgement of the topic (`State.counted`, the view's rule). 0.26.0: a proven
/// spender may hold a judgement of it while the loser is unwound — then it stays spent, by it.
fn heldByATopic(cx: Ctx, op: [36]u8) !bool {
    const o = try c.store.outpointOf(&op);
    for (try calls.servedTopics(cx.a, cx.in)) |t| if (try cx.st.counted(t, o.txid, o.vout)) return true;
    return false;
}

// ---------------------------------------------------------------- the callback (WP-O1)

/// The callback (WP-O1; the event row `overlay/chain`, fn `heard`): the node's event `ev` (skein-chain
/// WP-C1 as built: `{kind: "event", app: "chain", event, watcher, callback, node, headers, changes:
/// [{txid, tx, status, height?, block?, offset?, reason?, by?}], blocks}`; its blocks are the
/// instance's own). In order:
///   1. every change kept as its transaction's `heard` row (the last for a transaction wins);
///   2. each transaction judged before (a `pending` context) aligned with what the node said
///      (`alignWithChain`, as a later event's work always is);
///   3. one walk (`judge`) over the transactions, in the event's order, that some served topic has
///      not judged (`judgedFor`) and that are neither undecided here nor heard `rejected` — each
///      judged only by the topics that have not judged it; a transaction the walk judged gets its
///      context (`pending`, unless it had one: its context stays), an undecided one its mark, the
///      verdict `undecided` and its `waiting` rows; the walk's records brought in line with the node
///      (`alignWithChain` at intake: admitted, oldest first);
///   4. a transaction heard `rejected` with no context: the verdict `rejected`, nothing written (a
///      later proof judges it).
pub fn heard(cx: Ctx, ev: Value) !Stepped {
    const a = cx.a;
    const st = cx.st;
    const changes = ev.getArray("changes") orelse return error.BadEvent;
    if (changes.len == 0) return error.BadEvent;
    var order: std.ArrayList([32]u8) = .empty;
    var last_status: []const u8 = "";
    for (changes) |ch| {
        const txid = c.header.fromHex(ch.getText("txid") orelse return error.BadEvent) catch return error.BadEvent;
        const tc = ch.getCid("tx") orelse return error.BadEvent;
        if (!eql(u8, tc, &c.store.hashCid(.tx, txid))) return error.BadEvent;
        try st.putHeard(txid, ch);
        last_status = ch.getText("status").?;
        if (!contains(order.items, txid)) try order.append(a, txid);
    }
    var out = Stepped{ .txid = order.items[0] };
    // 2. Judged before: aligned.
    var had: std.ArrayList([32]u8) = .empty;
    for (order.items) |t| {
        const rec = (try st.pendingRecord(t)) orelse continue;
        try had.append(a, t);
        const ec = rec.getCid("event") orelse continue;
        try merge(a, &out, try alignWithChain(cx, try st.store.getValue(a, ec), &.{t}, false));
    }
    // 3. The walk: what some served topic has not judged.
    const topics = try calls.servedTopics(a, cx.in);
    var walk: std.ArrayList([32]u8) = .empty;
    var rejected_first: std.ArrayList([32]u8) = .empty;
    for (order.items) |t| {
        const h = (try st.heardOf(t)).?;
        if (h.status == .rejected) {
            if (!contains(had.items, t)) try rejected_first.append(a, t);
            continue;
        }
        if (try st.isUndecided(t)) continue;
        for (topics) |tp| if (!(try judgedFor(st, tp, t))) {
            try walk.append(a, t);
            break;
        };
    }
    if (walk.items.len > 0) {
        const w = try judge(a, cx.caller, st, cx.in, walk.items, try heardHolds(a, st, null), topics, null);
        const last = walk.items[walk.items.len - 1];
        const ctx = try event(a, last, w.items);
        const ctx_cid = try st.store.putValue(a, ctx);
        var walked: std.ArrayList([32]u8) = .empty;
        for (walk.items) |t| {
            if (!w.judgedHere(t)) continue;
            const unsure = w.isUndecided(t);
            if (try st.pendingRecord(t)) |p| {
                // Judged before by other topics: its context stays; undecided for a topic now: marked.
                if (unsure) try st.putPending(t, .{ .submission = c.header.fromHex(p.getText("submission") orelse return error.BadState) catch return error.BadState, .event = p.getCid("event"), .undecided = true });
            } else try st.putPending(t, .{ .submission = last, .event = ctx_cid, .undecided = unsure });
            if (unsure) {
                try emitVerdict(cx, t, .undecided, null);
                try st.waitOn((try state.subjectOf(a, st.store, t)).tx, t);
            }
            try walked.append(a, t);
        }
        for (w.rejected) |t| if (!contains(had.items, t)) try emitVerdict(cx, t, .rejected, null);
        for (w.declined) |x| try st.putDeclined(x.topic, x.txid);
        try merge(a, &out, try alignWithChain(cx, ctx, walked.items, true));
    }
    // 4. A first change that is `rejected`: its verdict; nothing judged, nothing written.
    for (rejected_first.items) |t| try emitVerdict(cx, t, .rejected, null);
    if (!out.admitted) out.txid = order.items[0];
    out.heard = last_status;
    return out;
}

/// One step's work folded into the callback's result.
fn merge(a: Allocator, out: *Stepped, s: Stepped) !void {
    if (s.admitted) {
        out.admitted = true;
        out.txid = s.txid;
        out.topics = s.topics;
        out.applied = s.applied;
    }
    out.admissions = try std.mem.concat(a, Admission, &.{ out.admissions, s.admissions });
    out.records = try std.mem.concat(a, []const u8, &.{ out.records, s.records });
    out.unapplied = try std.mem.concat(a, state.Unapplied, &.{ out.unapplied, s.unapplied });
    out.launched += s.launched;
}

/// The overlay admitted `txid`: its `waiting` rows taken, and for each child still undecided here one
/// re-judge step launched (SPEC 7 [D]: launched, not awaited; one transaction per step), carrying
/// this step's header map root. → how many.
fn release(cx: Ctx, txid: [32]u8) !usize {
    var n: usize = 0;
    for (try cx.st.takeWaiting(txid)) |child| {
        if (!(try cx.st.isUndecided(child))) continue;
        var es: std.ArrayList(cbor.Entry) = .empty;
        try es.appendSlice(cx.a, &.{
            .{ .key = "fn", .value = .{ .text = rejudge_fn } },
            .{ .key = "txid", .value = try hexText(cx.a, child) },
        });
        if (cx.st.headers_root) |r| try es.append(cx.a, .{ .key = "headers", .value = .{ .cid = r } });
        try cx.wire.launch(cx.a, .{ .map = es.items });
        n += 1;
    }
    return n;
}


/// A launched re-judge step (`{fn: "rejudge", txid, headers?}`, SPEC 7): one transaction recorded
/// here as undecided, judged again by the served topics that have not applied it, its sources read
/// as the overlay heard them (a source not heard, or still undecided here, is unheld). Still
/// undecided: its `waiting` rows written again, nothing else. Taken by a topic: admitted (its pending
/// record's event replaced by one naming the judgement), the marker cleared, and its own waiting
/// children released. Taken by none and undecided for none: its verdict `rejected`, the marker
/// cleared. Not undecided any more, or heard rejected: nothing.
pub fn rejudge(cx: Ctx, txid: [32]u8) !Stepped {
    const a = cx.a;
    const st = cx.st;
    var out = Stepped{ .txid = txid, .heard = "rejudge" };
    const rec = (try st.pendingRecord(txid)) orelse return out;
    if (!(rec.getBool("undecided") orelse false)) return out;
    const now = try chainNow(st, txid);
    if (now == .absent or now == .rejected) return out;
    const topics = try calls.servedTopics(a, cx.in);
    const served = try calls.configObject(a, cx.in, "overlayTopics");
    const sub = try state.subjectOf(a, st.store, txid);
    var judged: std.ArrayList(Judged) = .empty;
    var declined: std.ArrayList([]const u8) = .empty;
    var unsure = false;
    for (topics) |t| {
        if (try st.isApplied(t, txid)) continue;
        const prog = (try calls.configuredProgram(cx.in, served, t)) orelse continue;
        const previous = try st.previousCoins(t, sub.tx);
        const ins = identify(a, cx.caller, prog, t, sub, previous, null, try unheldOf(a, st, try heardHolds(a, st, null), sub.tx, &.{})) catch |e| {
            if ((try missingOf(a, cx.caller, e)) != null) unsure = true else try declined.append(a, t);
            continue;
        };
        check(a, st.store, sub.tx, previous, ins) catch {
            try declined.append(a, t);
            continue;
        };
        if (!state.takes(previous, ins)) {
            try declined.append(a, t);
            continue;
        }
        try judged.append(a, .{ .topic = t, .previous = previous, .ins = ins });
    }
    if (judged.items.len == 0) {
        if (unsure) {
            try st.waitOn(sub.tx, txid);
            out.heard = "undecided";
            return out;
        }
        // Judged, nothing taken (plan B10): each topic that judged it marks it declined.
        for (declined.items) |t| try st.putDeclined(t, txid);
        try st.putPending(txid, .{ .submission = txid, .event = rec.getCid("event") });
        try emitVerdict(cx, txid, .rejected, null);
        out.heard = "rejected";
        return out;
    }
    const ev = try event(a, txid, &.{.{ .txid = txid, .judged = judged.items, .subject = true }});
    try st.putPending(txid, .{ .submission = txid, .event = try st.store.putValue(a, ev), .undecided = unsure });
    if (unsure) try st.waitOn(sub.tx, txid);
    try admitHeard(cx, ev, &out, true);
    return out;
}


/// One transaction admitted in a step: its topics and each one's judgement as recorded.
pub const Admission = struct { txid: [32]u8, topics: []const []const u8, applied: []const state.Applied };

/// What a step came to.
pub const Stepped = struct {
    /// The transaction the step was about (the subject's, when none of the submission's is).
    txid: [32]u8,
    /// What it acted on, for the result record.
    heard: []const u8 = "",
    /// Whether this step admitted a transaction (recorded its judgements, called the hooks).
    admitted: bool = false,
    /// The last transaction admitted: its topics and each one's judgement as recorded.
    topics: []const []const u8 = &.{},
    applied: []const state.Applied = &.{},
    /// Every transaction this step admitted, oldest first.
    admissions: []const Admission = &.{},
    /// The records the judgements wrote: the step keeps them.
    records: []const []const u8 = &.{},
    /// The judgements a rejection removed.
    unapplied: []const state.Unapplied = &.{},
    /// The re-judge steps launched (SPEC 7).
    launched: usize = 0,
};

/// Whether this item's own judgements are recorded (0.25.0): one of its topics has applied it.
/// An item no topic took (judged by none) is never applied.
fn itemApplied(st: *State, it: EventItem) !bool {
    for (it.topics) |j| if (try st.isApplied(j.getText("topic") orelse return error.BadEvent, it.txid)) return true;
    return false;
}

/// What the node said of a transaction, as its callback last told this overlay (`heard`; 0.25.0,
/// David 2026-11-09: "There is no deciding. There is reading the state" — WP-O1: the overlay's own
/// record of it): mined (proven on the node's best chain), held (pending or seen: unproven and not
/// rejected — admitted), rejected, or absent (never heard here).
const ChainNow = enum { mined, held, rejected, absent };

fn chainNow(st: *State, txid: [32]u8) !ChainNow {
    const h = (try st.heardOf(txid)) orelse return .absent;
    return switch (h.status) {
        .mined => .mined,
        .rejected => .rejected,
        .pending, .seen => .held,
    };
}


/// doStuff (David 2026-11-30: `doStuff(); onChange(doStuff)`): the overlay's records for the
/// transactions `txids` of the context `ev` (their `pending` record's `event`) brought in line with
/// what the node said of them (`heard`, read by `chainNow`; WP-O1: never the node's state) — run by
/// the callback that judged them (`at_intake`) and by each later event naming them. An item admitted
/// already (one of its topics applied it): held or mined places it (`settleMined`, idempotent: mined,
/// or back in the tail after a reorg); rejected unwinds it (the facts `reverted`). Not admitted:
/// rejected is the fact `rejected`. Then, oldest first, every item heard held or mined and not
/// admitted is admitted (`admitHeard`: a proof overrides a rejection; a revived item), up to the
/// first it does not. `heard`: the node's word for the last of `txids`.
pub fn alignWithChain(cx: Ctx, ev: Value, txids: []const [32]u8, at_intake: bool) !Stepped {
    const a = cx.a;
    const st = cx.st;
    var out = Stepped{ .txid = try txidOf(ev) };
    const its = try itemsOf(a, ev);
    var unapplied: std.ArrayList(state.Unapplied) = .empty;
    for (txids) |txid| {
        const now = try chainNow(st, txid);
        out.heard = @tagName(now);
        for (its) |it| {
            if (!eql(u8, &it.txid, &txid)) continue;
            out.txid = it.txid;
            if (try itemApplied(st, it)) {
                // Admitted already: what the node said of it last.
                switch (now) {
                    .mined, .held => _ = try st.settleMined(try calls.servedTopics(a, cx.in), it.txid),
                    .rejected => {
                        var o = Stepped{ .txid = it.txid };
                        try unwind(cx, it.txid, &o);
                        try unapplied.appendSlice(a, o.unapplied);
                    },
                    .absent => {},
                }
            } else if (now == .rejected) {
                // Not admitted: the verdict `rejected`; nothing deleted (a later proof admits it).
                try emitVerdict(cx, it.txid, .rejected, null);
            }
            break;
        }
    }
    out.unapplied = unapplied.items;
    try admitHeard(cx, ev, &out, at_intake);
    return out;
}

/// Admit, oldest first, every item the node holds and does not reject (as heard) and its own topics
/// have not applied yet, up to the first it does not (0.25.0: the state read). `at_intake`: the
/// step that judged the items — an item whose admission applied nothing gets its verdict (`rejected`)
/// there, once; on a later step it is passed over. One admitted before and unwound by a rejection,
/// then proven (or revived), is admitted again. The facts of each admission; each admission's
/// waiting children released (SPEC 7; WP-O1 `waiting`).
fn admitHeard(cx: Ctx, ev: Value, out: *Stepped, at_intake: bool) !void {
    const a = cx.a;
    const st = cx.st;
    const its = try itemsOf(a, ev);
    var admissions: std.ArrayList(Admission) = .empty;
    var records: std.ArrayList([]const u8) = .empty;
    for (its) |it| {
        if (try itemApplied(st, it)) continue;
        const now = try chainNow(st, it.txid);
        if (now == .absent or now == .rejected) break;
        const adm = try admitItem(cx, it, &records);
        // 0.20.5: an admission that applied nothing in any topic (its previous coins moved since the
        // judgement and no topic takes it now): its verdict the fact `rejected` — once, at intake.
        if (appliedNothing(adm)) {
            if (at_intake) try emitVerdict(cx, it.txid, .rejected, null);
            continue;
        }
        try admissions.append(a, adm);
        // A pending marker of it as undecided is cleared: it is decided (SPEC 7).
        if (try st.pendingRecord(it.txid)) |p| if (p.getBool("undecided") orelse false) try st.putPending(it.txid, .{ .submission = it.txid, .event = p.getCid("event") });
        out.launched += try release(cx, it.txid);
    }
    if (admissions.items.len > 0) {
        const last = admissions.items[admissions.items.len - 1];
        // The result names the transaction its STEAK is of: the last admitted.
        out.txid = last.txid;
        out.admitted = true;
        out.topics = last.topics;
        out.applied = last.applied;
    }
    out.admissions = try std.mem.concat(a, Admission, &.{ out.admissions, admissions.items });
    out.records = try std.mem.concat(a, []const u8, &.{ out.records, records.items });
}

/// Whether an admission recorded no judgement in any topic (none took anything, none had judged it before).
fn appliedNothing(adm: Admission) bool {
    for (adm.applied) |ap| if (ap.dupe or ap.records.len > 0) return false;
    return true;
}

/// The admission of one item: each topic's judgement recorded (`applied`; the admittances), and the
/// listening lookup services' hooks called (`admitted`, then `spent` for each previous coin
/// consumed). The transaction's block is the instance's (the node's event carried it). A judgement
/// is taken again only if the topic's previous coins moved since the walk.
fn admitItem(cx: Ctx, it: EventItem, records: *std.ArrayList([]const u8)) !Admission {
    const a = cx.a;
    const st = cx.st;
    const sub = try state.subjectOf(a, st.store, it.txid);
    const served = try calls.configObject(a, cx.in, "overlayTopics");
    const topics = try a.alloc([]const u8, it.topics.len);
    const applied = try a.alloc(state.Applied, it.topics.len);
    const prevs = try a.alloc([]const u32, it.topics.len);
    for (it.topics, topics, applied, prevs) |j, *t, *ap, *pv| {
        t.* = j.getText("topic") orelse return error.BadEvent;
        ap.* = .{};
        pv.* = &.{};
        const previous = try st.previousCoins(t.*, sub.tx);
        pv.* = previous;
        const ins: topic_mod.Instructions = if (std.mem.eql(u32, previous, try uintList(a, j.get("previousCoins"))))
            .{ .outputs_to_admit = try uintList(a, j.get("outputsToAdmit")), .coins_to_retain = try uintList(a, j.get("coinsToRetain")), .ancillary_txids = try hexList(a, j.get("ancillaryTxids")) }
        else blk: {
            const prog = (try calls.configuredProgram(cx.in, served, t.*)) orelse continue;
            break :blk identify(a, cx.caller, prog, t.*, sub, previous, null, try unheldOf(a, st, try heardHolds(a, st, null), sub.tx, &.{})) catch continue;
        };
        ap.* = st.apply(sub, t.*, previous, ins) catch |e| switch (e) {
            error.BadInstructions, error.UnknownAncillary => continue,
            else => return e,
        };
        if (ap.records.len == 0) continue;
        try records.appendSlice(a, ap.records);
        try calls.hookAdmitted(a, cx.caller, cx.in, t.*, sub, previous, ap.*, cx.st);
    }
    // 0.24.0: the admission's facts (the transaction, its outputs, the coins it consumed).
    for (applied) |ap| if (ap.records.len > 0) {
        try emitAdmitted(cx, sub, topics, prevs, applied);
        break;
    };
    return .{ .txid = it.txid, .topics = topics, .applied = applied };
}
