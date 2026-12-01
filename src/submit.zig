//! A submission, from the wire to the state (#50, re-split by skein #79; skein next, SPEC.md
//! section 7).
//!
//! Every BEEF enters through the chain app: before the entry, the row's check `chain.beef` proved
//! it (a BEEF with a missing source is refused there, nothing stored) and put its envelope where the
//! bytes were (`{form, beef: <pointer record>, subject?, vout?}`). Two request rows hand a BEEF to
//! the engine, both content-proven (`role: "anyone"`), the body just the BEEF, no topics handed in:
//! every topic this overlay serves judges it.
//!
//! - **The check** (`admits`, the public row's `overlay.admits`, read only): the BEEF decoded, its
//!   transactions judged oldest first by the served topics (`judge`) against the state as
//!   committed: a topic admits the subject NOW, else refused — undecided too — and nothing persists.
//!   Judged ONCE, at the door (plan-K2 §4, O2-1): on a pass the check puts its verdict record (the
//!   submit event below, with the walk's `undecided`, `rejected` and `declined`) and names it in its
//!   answer's blocks; the kernel lists it in the entry's `door.blocks`; the step finds it there
//!   (`verdictIn`: the record `kind: "submit"` whose `txid` is the subject) and admits from it,
//!   asking no topic again.
//! - **The intake** (`take`, the step of `/overlay/submit`, `/overlay/sync`,
//!   the in-VM `intake`): the chain app has the BEEF recorded FIRST — for an arrival, the chain stage
//!   recorded it before the handler (its `record` step over the entry's `door.chain`, 2026-11-30: the
//!   handler only reads; it does not call `ingest` for its arrival); for the in-VM `intake`, an
//!   in-VM call of the chain app's `ingest` in this step (its transactions, its proofs, the
//!   broadcast of each unproven one). Then the overlay judges what its own record says it has not
//!   judged (plan B10). Each transaction THIS walk judged gets its context (`pending`: the submission
//!   and its submit event) and the app's `chainTx` subscription on its `chain/tx/<txid>`; then the
//!   overlay's records for them are brought in line with the chain (`alignWithChain`, run directly
//!   here and by that subscription later: every one a topic takes and the chain state holds and
//!   does not reject is admitted in this step, oldest first — each topic's judgement recorded
//!   (`applied`), the lookup services' hooks called, the facts emitted).
//! - **Undecided** (David 2026-11-12): a valid BEEF a topic cannot rule on (its `MissingParents`) is
//!   recorded by the chain app and marked here (`pending` `undecided: true`), the fact
//!   `<app>/topic/tx/<txid>` `{verdict: "undecided"}`. A source held here but undecided is named to
//!   the topic as unheld (`unheldOf`), as is one undecided earlier in the same walk: a child of an
//!   undecided parent is undecided too. A delivery of a transaction already undecided here changes
//!   nothing (on the sync row such a repeat with nothing new is refused at COMMIT, `judgedAlready`,
//!   F1). The way out, with no token knowledge: when the overlay ADMITS a transaction it asks
//!   the chain state what spends its outputs (`spendersOfTx`) and launches, for each held spender
//!   recorded as undecided, one step judging it again (`rejudge`: launched, not awaited; one
//!   transaction per step; each admission launches its own spenders). Nothing is launched for a
//!   spender already decided.
//! - **Later** (`alignWithChain`, the subscription's step, fn `chainTx`): the chain app's next fact
//!   about a transaction steps the same work, the chain state read (not the fact) — held or mined
//!   places it (mined, or back in the tail), rejected unwinds it (`State.unapply`, the lookup
//!   services' `rejected`, the verdict `reverted`); not admitted, a chain state that no longer
//!   rejects it admits it.
//! - **The facts**: `<app>/topic/tx/<txid>` `{verdict: undecided | admitted | rejected | reverted}`
//!   — `admitted` carries `topics: {<topic>: {outputsToAdmit, coinsToRetain}}`, what the host needs
//!   to announce the admission (SPEC 7 [P]) — and `<app>/topic/output/<txid>.<vout>` `{state:
//!   admitted | spent | reverted, spentBy?}`. Nobody is answered by message; nothing is published by
//!   the instance (the host announces).
//!
//! The submit event (the context each transaction's subscription reads, put in the store):
//!
//!   {kind: "submit", txid (hex), beef: <envelope> | bytes,
//!    topics: [{topic, previousCoins, outputsToAdmit, coinsToRetain, ancillaryTxids?}] (the subject's),
//!    earlier?: [{txid, topics}] (the items before it, oldest first), offChainValues?: bytes}
//!
//! The door's verdict record (O2-1) is that event, plus the rest of the walk (each absent when empty):
//!
//!   undecided?: [txid hex], rejected?: [txid hex], declined?: [{txid (hex), topic}]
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

/// The chain app's name: its `ingest` (an in-VM call) and its facts `chain/tx/<txid>`.
pub const chain_app = "chain";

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

/// The input sources of `tx` a topic is to treat as unreadable (0.19.0; skein next, SPEC 7 [P]):
/// neither held by the chain app nor in the BEEF being judged (`d`: none for a re-judgement), or held
/// but undecided here, or undecided earlier in this walk (`walked`). Each once.
fn unheldOf(a: Allocator, st: *State, d: ?state.Decoded, tx: c.bsvz.transaction.Transaction, walked: []const [32]u8) ![]const [32]u8 {
    var out: std.ArrayList([32]u8) = .empty;
    for (tx.inputs) |in| {
        const t = in.previous_outpoint.txid.bytes;
        if (contains(out.items, t)) continue;
        const missing = contains(walked, t) or (try st.isUndecided(t)) or
            (!(try st.ch.holds(t)) and !(if (d) |dd| inBeef(dd, t) else false));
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

/// The BEEF as the engine was handed it, decoded: an envelope's pointer record read (the chain app's
/// check put its blocks), or bytes (the in-VM intake: the swap a validator built) decoded and their
/// blocks put. Against the overlay's own record (plan B10, never the chain app's holdings): a
/// transaction, not the subject, every one of `topics` judged already reads as txid-only.
pub fn decodeInput(a: Allocator, st: *State, topics: []const []const u8, beef: Input) !state.Decoded {
    const by = state.JudgedBy{ .st = st, .topics = topics };
    return switch (beef) {
        .envelope => |e| state.decodeRecord(a, st.store, by, e),
        .bytes => |b| state.decode(a, st.store, by, b),
    };
}

/// The served topics' judgement of a decoded BEEF, oldest first, up to and including the subject
/// (skein-overlay#1), writing nothing: each transaction every topic has not judged is judged by
/// each such topic, with the previous coins it would have once the transactions before it are
/// admitted (`previousCoinsWith`). "Judged" is the overlay's own record (plan B10): a topic passes
/// over a transaction it applied, and one, not the subject, it declined (a resubmitted subject is
/// judged again unless applied). A topic that judges one and takes nothing is listed `declined`. A
/// topic's `MissingParents` makes the transaction undecided (no verdict); a transaction already
/// undecided here is not judged again (a repeated delivery changes nothing) and, like one undecided
/// earlier in the walk, is unheld to what spends it. A subject the chain state rejects (and the BEEF
/// does not prove) is taken by none (`TransactionRejected`).
pub fn judge(a: Allocator, caller: calls.Caller, st: *State, in: Value, d: state.Decoded, topics: []const []const u8, off: ?[]const u8) !Walked {
    var w = Walked{ .subject = d.subject };
    if ((try st.ch.status(d.subject)) == .rejected and !state.provenIn(d, d.subject)) {
        w.why = "TransactionRejected";
        return w;
    }
    const served = try calls.configObject(a, in, "overlayTopics");
    var dupes: usize = 0;
    for (topics) |t| {
        if (try st.isApplied(t, d.subject)) dupes += 1;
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
    for (d.txs) |dt| {
        const is_subject = eql(u8, &dt.txid, &d.subject);
        if (try st.isUndecided(dt.txid)) {
            // Undecided here already: a repeated delivery changes nothing; unheld to its spenders.
            try undecided.append(a, dt.txid);
            if (is_subject) break;
            continue;
        }
        const tx = try state.subjectOf(a, st.store, dt.txid);
        var judged: std.ArrayList(Judged) = .empty;
        var unsure = false;
        var reached = false;
        for (topics, walked) |t, *wk| {
            if (try st.isApplied(t, dt.txid)) continue;
            if (!is_subject and try st.isDeclined(t, dt.txid)) continue;
            const prog = (try calls.configuredProgram(in, served, t)) orelse continue;
            reached = true;
            const previous = try st.previousCoinsWith(t, tx.tx, wk.items);
            const ins = identify(a, caller, prog, t, tx, previous, if (is_subject) off else null, try unheldOf(a, st, d, tx.tx, undecided.items)) catch |e| {
                if ((try missingOf(a, caller, e)) != null) {
                    unsure = true;
                    continue;
                }
                if (is_subject) try why.print(a, "{s}{s}: {s}", .{ if (why.items.len > 0) "; " else "", t, @errorName(e) });
                try declined.append(a, .{ .txid = dt.txid, .topic = t });
                continue;
            };
            check(a, st.store, tx.tx, previous, ins) catch |e| {
                if (is_subject) try why.print(a, "{s}{s}: {s}", .{ if (why.items.len > 0) "; " else "", t, @errorName(e) });
                try declined.append(a, .{ .txid = dt.txid, .topic = t });
                continue;
            };
            if (!state.takes(previous, ins)) {
                try declined.append(a, .{ .txid = dt.txid, .topic = t });
                continue;
            }
            try judged.append(a, .{ .topic = t, .previous = previous, .ins = ins });
            for (ins.outputs_to_admit) |o| try wk.append(a, c.store.outpointKey(dt.txid, o));
        }
        if (unsure) try undecided.append(a, dt.txid);
        if (judged.items.len > 0) {
            try items.append(a, .{ .txid = dt.txid, .judged = judged.items, .subject = is_subject });
        } else if (!unsure and reached) try rejected.append(a, dt.txid);
        if (is_subject) break;
    }
    w.items = items.items;
    w.undecided = undecided.items;
    w.rejected = rejected.items;
    w.declined = declined.items;
    if (why.items.len > 0) w.why = why.items;
    return w;
}

/// What the door's check came to: refused (why), or admitted with the verdict record to carry.
pub const Admits = union(enum) { refused: []const u8, verdict: Value };

/// `overlay.admits` (the public row's check, before the entry, read only): the verdict record (the
/// walk carried to the step, `verdictRecord`) when a served topic admits the BEEF's subject NOW —
/// takes it, or took it before — else the refusal's reason: a BEEF that does not decode, a subject
/// the chain state rejects, one a topic cannot rule on yet (undecided: refused here, never left
/// undecided), one no topic takes.
pub fn admits(a: Allocator, caller: calls.Caller, st: *State, in: Value, beef: Input) !Admits {
    const topics = try calls.servedTopics(a, in);
    if (topics.len == 0) return .{ .refused = "NotAdmitted: no topic is served here" };
    const d = decodeInput(a, st, topics, beef) catch |e| return .{ .refused = @errorName(e) };
    const w = try judge(a, caller, st, in, d, topics, null);
    if (w.taken(d.subject)) return .{ .verdict = try verdictRecord(a, beef, w) };
    if (w.unchanged) {
        for (topics) |t| if (try st.appliedRecord(t, d.subject)) |rec| {
            if (tookSomething(rec)) return .{ .verdict = try verdictRecord(a, beef, w) };
        };
        return .{ .refused = not_admitted };
    }
    if (w.isUndecided(d.subject)) return .{ .refused = "Undecided: a topic cannot rule on it yet (MissingParents): not admitted now" };
    return .{ .refused = w.why orelse not_admitted };
}

/// `overlay.unjudged`, the sync row's recheck (F1, build-review-2026-11-30 item 4; run at COMMIT, at
/// the tip, read only): null lets the delivery in; else why it is refused (409 ERR_JUDGED) — the
/// overlay judged everything in it already, by its OWN record (`applied`, `declined`, the
/// `undecided` marker; never the chain app's holdings):
///   (A) every served topic applied the subject — `judge` would walk nothing (`unchanged`); or
///   (B) every served topic judged the subject (`judgedByAll`: undecided here, or each applied or
///       declined it) and the BEEF carries no other transaction the overlay has not judged (the
///       decoder reads every judged non-subject entry txid-only: the subject is all that is left).
/// A proof is never refused as a repeat (planner's ruling F1-Q2): a delivery whose BEEF proves (a BUMP
/// proves it) a transaction the chain state holds without a proof — unproven, or rejected — is let
/// in (`newProof`: the chain state read for that one question). No served topic, or a BEEF that
/// does not decode: let in (the handler answers it as today).
pub fn judgedAlready(a: Allocator, st: *State, topics: []const []const u8, beef: Input) !?[]const u8 {
    if (topics.len == 0) return null;
    const d = decodeInput(a, st, topics, beef) catch return null;
    const subject = d.subject;
    const all_applied = try allApplied(st, topics, subject);
    if (!all_applied) {
        if (!(try st.judgedByAll(topics, subject))) return null;
        for (d.txs) |dt| if (!eql(u8, &dt.txid, &subject)) return null;
    }
    if (try newProof(a, st, beef)) return null;
    const how = if (all_applied) "applied" else if (try st.isUndecided(subject)) "undecided" else "applied or declined";
    return try std.fmt.allocPrint(a, "Judged: {s} is judged here already ({s} for every served topic); nothing in this delivery is new to the overlay", .{ &c.header.toHex(subject), how });
}

/// Whether the BEEF proves a transaction the chain state holds without a proof (unproven, or
/// rejected): for an envelope, what its pointer record says its BUMPs prove (`proves`, read as the
/// chain app's own recheck reads it, skein-sdk `record.provenBy`); for bytes, the transactions the
/// decoded BUMPs prove. Each such transaction's status read from the chain state at the tip.
fn newProof(a: Allocator, st: *State, beef: Input) !bool {
    switch (beef) {
        .envelope => |env| {
            const e = c.record.envelopeOf(env) orelse return false;
            const rec = st.store.getValue(a, e.beef) catch return false;
            const txs = rec.getArray("txs") orelse return false;
            const by = c.record.provenBy(a, rec) catch return false;
            for (txs, by) |t, p| {
                if (p == null or t != .cid) continue;
                const txid = c.store.bitcoinHash(t.cid) orelse continue;
                if (try heldUnproven(st, txid)) return true;
            }
        },
        .bytes => |b| {
            const d = state.decode(a, st.store, null, b) catch return false;
            for (d.proven) |p| if (try heldUnproven(st, p.txid)) return true;
        },
    }
    return false;
}

/// The chain state holds `txid` and has no proof of it (unproven, or rejected).
fn heldUnproven(st: *State, txid: [32]u8) !bool {
    if (!(try st.ch.holds(txid))) return false;
    return (try st.ch.status(txid)) != .proven;
}

/// The door's verdict record (O2-1): the submit event of the walk (`event`), plus its `undecided`,
/// `rejected` (txid hex lists) and `declined` (`[{txid, topic}]`), each absent when empty.
pub fn verdictRecord(a: Allocator, beef: Input, w: Walked) !Value {
    const ev = try event(a, w.subject, beef, w.items, null);
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, ev.map);
    if (w.undecided.len > 0) try es.append(a, .{ .key = "undecided", .value = .{ .array = try hexValues(a, w.undecided) } });
    if (w.rejected.len > 0) try es.append(a, .{ .key = "rejected", .value = .{ .array = try hexValues(a, w.rejected) } });
    if (w.declined.len > 0) {
        const xs = try a.alloc(Value, w.declined.len);
        for (w.declined, xs) |x, *v| v.* = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "txid", .value = try hexText(a, x.txid) },
            .{ .key = "topic", .value = .{ .text = x.topic } },
        }) };
        try es.append(a, .{ .key = "declined", .value = .{ .array = xs } });
    }
    return .{ .map = es.items };
}

fn hexValues(a: Allocator, txids: []const [32]u8) ![]Value {
    const out = try a.alloc(Value, txids.len);
    for (txids, out) |t, *o| o.* = try hexText(a, t);
    return out;
}

/// The walk a verdict record carries, read back (O2-1): its items (each topic's judgement as
/// recorded), `undecided`, `rejected`, `declined`.
pub fn walkedOf(a: Allocator, v: Value) !Walked {
    var w = Walked{ .subject = try txidOf(v) };
    const its = try itemsOf(a, v);
    const items = try a.alloc(Item, its.len);
    for (its, items) |it, *o| {
        const judged = try a.alloc(Judged, it.topics.len);
        for (it.topics, judged) |j, *x| x.* = .{
            .topic = j.getText("topic") orelse return error.BadEvent,
            .previous = try uintList(a, j.get("previousCoins")),
            .ins = .{ .outputs_to_admit = try uintList(a, j.get("outputsToAdmit")), .coins_to_retain = try uintList(a, j.get("coinsToRetain")), .ancillary_txids = try hexList(a, j.get("ancillaryTxids")) },
        };
        o.* = .{ .txid = it.txid, .judged = judged, .subject = it.subject };
    }
    w.items = items;
    w.undecided = try hexList(a, v.get("undecided"));
    w.rejected = try hexList(a, v.get("rejected"));
    const ds = v.getArray("declined") orelse &.{};
    const declined = try a.alloc(Declined, ds.len);
    for (ds, declined) |x, *o| o.* = .{
        .txid = c.header.fromHex(x.getText("txid") orelse return error.BadEvent) catch return error.BadEvent,
        .topic = x.getText("topic") orelse return error.BadEvent,
    };
    w.declined = declined;
    return w;
}

/// The door's verdict for `subject` among the entry's `door.blocks` (plan-K2 ruling Q4.1): the
/// dag-cbor record `kind: "submit"` whose `txid` is the subject; a transaction's block (raw) or any
/// other record is passed over. → its CID and the record, or null.
pub fn verdictIn(a: Allocator, s: c.store.Store, blocks: []const []const u8, subject: [32]u8) !?struct { cid: []const u8, value: Value } {
    const want = c.header.toHex(subject);
    for (blocks) |b| {
        if (c.store.bitcoinHash(b) != null) continue; // a transaction's or a merkle node's block
        const v = s.getValue(a, b) catch continue;
        if (v != .map) continue;
        if (!eql(u8, v.getText("kind") orelse "", "submit")) continue;
        if (!eql(u8, v.getText("txid") orelse "", &want)) continue;
        return .{ .cid = b, .value = v };
    }
    return null;
}

const not_admitted = "NotAdmitted: no topic admitted an output or consumed a previous coin";

/// Whether an applied record took something: an output admitted, or a previous coin consumed.
fn tookSomething(rec: Value) bool {
    const empty: []const Value = &.{};
    for ([_][]const u8{ "outputsToAdmit", "coinsToRetain", "coinsRemoved" }) |k| if ((rec.getArray(k) orelse empty).len > 0) return true;
    return false;
}

/// A submission's BEEF: the envelope the kernel's door put where the bytes were (shruggr/skein#121,
/// #146: `{form, beef: <pointer record CID>, subject?, vout?}` — the transactions and BUMPs are
/// blocks in the store already, every BUMP checked against the chain state's headers at the door;
/// the pointer record is the BEEF alone, the envelope beside it) — or the bytes (a body framed with
/// off-chain values, whose leading bytes are no BEEF pattern; a gossip message's `beef`, inside
/// its dag-cbor body, which the door does not reach; a host with no door), decoded and checked here
/// as before.
pub const Input = union(enum) {
    envelope: Value,
    bytes: []const u8,

    /// The value the submit event and the ingest message carry: the envelope, or the bytes.
    pub fn value(self: Input) Value {
        return switch (self) {
            .envelope => |e| e,
            .bytes => |b| .{ .bytes = b },
        };
    }

    /// An event's or a message's `beef` field read back: an envelope, or bytes.
    pub fn of(v: ?Value) ?Input {
        const x = v orelse return null;
        return switch (x) {
            .map => if (c.record.envelopeOf(x) != null) .{ .envelope = x } else null,
            .bytes => |b| .{ .bytes = b },
            else => null,
        };
    }

    /// The bytes as received: an envelope's exact wire bytes (skein-sdk `chain.record.wireOf`: its
    /// prefix, then the BEEF its pointer record stands for), or the bytes.
    pub fn wire(self: Input, a: Allocator, s: c.store.Store) ![]const u8 {
        return switch (self) {
            .envelope => |e| c.record.wireOf(a, s, e),
            .bytes => |b| b,
        };
    }
};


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

/// The submit event: the subject's txid, the BEEF (its envelope, or bytes), the subject's
/// judgements (`topics`: none when no topic took the subject), the items before it (`earlier`,
/// oldest first, each `{txid, topics}`; absent when none), the off-chain values.
pub fn event(a: Allocator, txid: [32]u8, beef: Input, items: []const Item, off: ?[]const u8) !Value {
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
        .{ .key = "beef", .value = beef.value() },
        .{ .key = "topics", .value = .{ .array = try judgements(a, subject) } },
    });
    if (earlier.items.len > 0) try es.append(a, .{ .key = "earlier", .value = .{ .array = earlier.items } });
    if (off) |o| try es.append(a, .{ .key = "offChainValues", .value = .{ .bytes = o } });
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
/// `<app>/topic/output/<outpoint>`), the app's subscriptions (`on(name, fn)`), the launched
/// re-judge steps, the chain app's `ingest` (an in-VM call: the in-VM `intake` alone — an arrival's
/// BEEF the chain stage recorded before the handler) and its state as the step sees it now.
pub const Wire = struct {
    ctx: *anyopaque,
    /// A fact `{event: <name>, …fields}`.
    emitFn: ?*const fn (ctx: *anyopaque, a: Allocator, ev: Value) anyerror!void = null,
    /// The engine's app subscribes its fn `chainTx` to `name` (the kernel's `on(name, fn)`).
    subscribeFn: ?*const fn (ctx: *anyopaque, a: Allocator, name: []const u8) anyerror!void = null,
    /// skein next (SPEC 7): a step of the engine's own program launched (`launch`, not awaited)
    /// with `args` `{fn: "rejudge", txid}`.
    launchFn: ?*const fn (ctx: *anyopaque, a: Allocator, args: Value) anyerror!void = null,
    /// The chain app's `ingest`, an in-VM call in this step: `arg` `{beef}` → its answer
    /// `{txid, status, height?, reason?, by?}`; an error when it refuses.
    ingestFn: *const fn (ctx: *anyopaque, a: Allocator, arg: Value) anyerror!Value,
    /// A failed ingest call's text (the callee's error line), else the error's name.
    ingestErrorFn: ?*const fn (ctx: *anyopaque, e: anyerror) []const u8 = null,
    /// The chain app's state as this step sees it now (the head `chain/state`, moved by an ingest call).
    chainHeadFn: *const fn (ctx: *anyopaque, a: Allocator) anyerror!?[]const u8,

    pub fn emit(self: Wire, a: Allocator, ev: Value) !void {
        if (self.emitFn) |f| try f(self.ctx, a, ev);
    }
    pub fn subscribe(self: Wire, a: Allocator, name: []const u8) !void {
        if (self.subscribeFn) |f| try f(self.ctx, a, name);
    }
    pub fn launch(self: Wire, a: Allocator, args: Value) !void {
        if (self.launchFn) |f| try f(self.ctx, a, args);
    }
    pub fn ingest(self: Wire, a: Allocator, arg: Value) !Value {
        return self.ingestFn(self.ctx, a, arg);
    }
    pub fn ingestError(self: Wire, e: anyerror) []const u8 {
        if (self.ingestErrorFn) |f| {
            const t = f(self.ctx, e);
            if (t.len > 0) return t;
        }
        return @errorName(e);
    }
    pub fn chainHead(self: Wire, a: Allocator) !?[]const u8 {
        return self.chainHeadFn(self.ctx, a);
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

/// The chain app's `ingest` call's argument: `{beef}` — the envelope chain.beef wrote, or bytes.
pub fn ingestArg(a: Allocator, beef: Input) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "beef", .value = beef.value() }}) };
}

// ---------------------------------------------------------------- the names (0.24.0)

/// The engine's fn its app subscribes to each transaction's `chain/tx/<txid>` (0.28.0).
pub const chain_tx_fn = "chainTx";

/// The engine's fn a launched re-judge step runs (skein next, SPEC 7): `{fn: "rejudge", txid}`.
pub const rejudge_fn = "rejudge";

/// The chain app's fact about a transaction (skein-chain 0.8.0): `chain/tx/<txid hex>`.
pub fn chainTxName(a: Allocator, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/tx/{s}", .{ chain_app, &c.header.toHex(txid) });
}

/// The overlay's verdict on a transaction (0.24.0, David 2026-11-09): `<app>/topic/tx/<txid hex>`.
pub fn topicTxName(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/tx/{s}", .{ app, &c.header.toHex(txid) });
}

/// The overlay's state of an output: `<app>/topic/output/<txid hex>.<vout>`.
pub fn topicOutputName(a: Allocator, app: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/output/{s}.{d}", .{ app, &c.header.toHex(txid), vout });
}

/// The transaction a `chain/tx/<txid>` or `<app>/topic/tx/<txid>` name is about.
pub fn txidOfName(name: []const u8) ?[32]u8 {
    const i = std.mem.lastIndexOfScalar(u8, name, '/') orelse return null;
    return c.header.fromHex(name[i + 1 ..]) catch null;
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

/// An admitted transaction rejected by the chain app: its judgements removed (`State.unapply`), the
/// lookup services told; the facts — the transaction `reverted`, each output it admitted
/// `reverted`, each coin it consumed `admitted` again where a topic still holds it. Plan B10 [P]:
/// each topic that loses its judgement marks it `declined` — an unwound transaction stays judged,
/// not walked again from the next BEEF that carries it (a later proof admits it by its subscription).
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

// ---------------------------------------------------------------- the intake

/// What the intake came to for the subject: admitted (a topic applied it, now or before), undecided
/// (a topic could not rule on it; marked), repeated (undecided here already: nothing changed),
/// rejected (the chain app refused or rejects it, or no topic took it: `reason`).
pub const Outcome = enum { admitted, undecided, repeated, rejected };

pub const Taken = struct {
    txid: [32]u8,
    outcome: Outcome,
    reason: ?[]const u8 = null,
    /// What the step admitted (the records to keep), the transactions it marked undecided.
    stepped: Stepped,
    /// The submit event put in the store.
    submission: ?[]const u8 = null,
};

/// How the BEEF reached the intake: an arrival the chain stage recorded before the handler
/// (`recorded`: the row's handler only reads the chain state, 2026-11-30) — on the public row also
/// judged at the door (`door`: the entry's `door.blocks`, where the check's verdict record is) — or
/// the in-VM `intake` (`ingest`: the chain app's `ingest` called in this step first, verified in
/// full there).
pub const Arrival = union(enum) { recorded, door: []const []const u8, ingest };

/// The intake (SPEC 7; the chain stage, 2026-11-30): the chain app has the BEEF recorded first —
/// by the chain stage before the handler (`recorded`), or by an in-VM call of its `ingest {beef}`
/// in this step (`ingest`: the in-VM `intake`), the chain state read again — then the overlay judges
/// the transactions its own record says it has not judged (`judge`, plan B10) — or, judged once at
/// the door (`door`, O2-1), takes the check's verdict record from the entry's `door.blocks` and
/// judges nothing (its items, undecided, rejected and declined from the record; the record is the
/// submission's event). A subject the chain stage recorded rejected is never admitted (plan-K2 ruling
/// Q4.2: the admission reads the chain state, `admitHeard`). Each transaction
/// THIS walk judged and the chain app holds (M18) gets its context (`pending`) and the `chainTx`
/// subscription; one a topic could not rule on is marked undecided (its fact `undecided`), one no
/// topic took has its verdict `rejected`, each (transaction, topic) judged with nothing taken is
/// marked `declined`. Then the overlay's records for them are brought in line with the chain once,
/// directly (`alignWithChain`, at intake — the subscription did not exist when the chain app made
/// its first announcement): every one taken is admitted, oldest first, each admission launching a
/// re-judge of its held undecided spenders. `topics`: the served topics that judge it.
pub fn take(cx: Ctx, beef: Input, topics: []const []const u8, off: ?[]const u8, arrival: Arrival) !Taken {
    const a = cx.a;
    const st = cx.st;
    const d = decodeInput(a, st, topics, beef) catch |e| return .{ .txid = .{0} ** 32, .outcome = .rejected, .reason = @errorName(e), .stepped = .{ .txid = .{0} ** 32 } };
    const subject = d.subject;
    const repeated = try st.isUndecided(subject);
    if (arrival == .ingest) {
        // Records first: the chain app's ingest of the BEEF, in this step.
        _ = cx.wire.ingest(a, try ingestArg(a, beef)) catch |e| {
            const why = try a.dupe(u8, cx.wire.ingestError(e));
            try emitVerdict(cx, subject, .rejected, null);
            return .{ .txid = subject, .outcome = .rejected, .reason = why, .stepped = .{ .txid = subject, .heard = "failed" } };
        };
        try st.reopenChain(try cx.wire.chainHead(a));
    }
    var w: Walked = undefined;
    var ev: Value = undefined;
    var submission: []const u8 = undefined;
    switch (arrival) {
        .door => |blocks| {
            // Judged once, at the door: the verdict the check put, the event this submission keeps.
            const v = (try verdictIn(a, st.store, blocks, subject)) orelse return error.NoDoorVerdict;
            w = try walkedOf(a, v.value);
            ev = v.value;
            submission = v.cid;
        },
        .recorded, .ingest => {
            w = try judge(a, cx.caller, st, cx.in, d, topics, off);
            ev = try event(a, subject, beef, w.items, off);
            submission = try st.store.putValue(a, ev);
        },
    }
    // Each transaction THIS walk judged (M18: not one judged before, whose context names its own
    // submission) that the chain app holds: its context and its subscription.
    var walked: std.ArrayList([32]u8) = .empty;
    for (d.txs) |dt| {
        if (!w.judgedHere(dt.txid)) continue;
        if (try st.isUndecided(dt.txid)) continue; // undecided here already: nothing changes
        if (!(try st.ch.holds(dt.txid))) continue;
        const unsure = w.isUndecided(dt.txid);
        try st.putPending(dt.txid, .{ .submission = subject, .event = submission, .undecided = unsure });
        try cx.wire.subscribe(a, try chainTxName(a, dt.txid));
        try walked.append(a, dt.txid);
        if (unsure) try emitVerdict(cx, dt.txid, .undecided, null);
        if (eql(u8, &dt.txid, &subject)) break;
    }
    for (w.rejected) |t| try emitVerdict(cx, t, .rejected, null);
    for (w.declined) |x| try st.putDeclined(x.topic, x.txid);
    var out = try alignWithChain(cx, ev, walked.items, true);
    out.txid = if (out.admitted) out.txid else subject;
    out.heard = if (arrival == .ingest) "ingested" else "recorded";
    var outcome: Outcome = .rejected;
    for (topics) |t| if (try st.isApplied(t, subject)) if (try st.appliedRecord(t, subject)) |rec| {
        if (tookSomething(rec)) outcome = .admitted;
    };
    if (outcome != .admitted) {
        if (repeated) outcome = .repeated else if (w.isUndecided(subject)) outcome = .undecided;
    }
    var reason: ?[]const u8 = null;
    if (outcome == .rejected) reason = if ((try st.ch.status(subject)) == .rejected) (if (try st.ch.rejectionOf(subject)) |rj| (if (rj.reason.len > 0) rj.reason else "rejected") else "rejected") else (w.why orelse not_admitted);
    return .{ .txid = subject, .outcome = outcome, .reason = reason, .stepped = out, .submission = submission };
}

/// Each held spender of `txid`'s outputs recorded here as undecided: one re-judge step launched
/// for it (SPEC 7 [D]: launched, not awaited; one transaction per step). → how many.
fn launchSpenders(cx: Ctx, txid: [32]u8) !usize {
    var n: usize = 0;
    for (try cx.st.ch.spendersOfTx(txid)) |sp| {
        if (!(try cx.st.isUndecided(sp))) continue;
        try cx.wire.launch(cx.a, .{ .map = try cx.a.dupe(cbor.Entry, &.{
            .{ .key = "fn", .value = .{ .text = rejudge_fn } },
            .{ .key = "txid", .value = try hexText(cx.a, sp) },
        }) });
        n += 1;
    }
    return n;
}

/// A launched re-judge step (`{fn: "rejudge", txid}`, SPEC 7): one transaction recorded here as
/// undecided, judged again by the served topics that have not judged it, its sources read as the
/// chain state has them now (a source still undecided here is unheld). Still undecided: nothing
/// changes. Taken by a topic: admitted (its pending record's event replaced by one naming the
/// judgement, the original BEEF kept), the marker cleared, and its own held undecided spenders each
/// launched. Taken by none and undecided for none: its verdict `rejected`, the marker cleared. Not
/// undecided any more, or no longer held or rejected by the chain app: nothing.
pub fn rejudge(cx: Ctx, txid: [32]u8) !Stepped {
    const a = cx.a;
    const st = cx.st;
    var out = Stepped{ .txid = txid, .heard = "rejudge" };
    const rec = (try st.pendingRecord(txid)) orelse return out;
    if (!(rec.getBool("undecided") orelse false)) return out;
    const now = try chainNow(st, txid);
    if (now == .absent or now == .rejected) return out;
    const prior = try st.store.getValue(a, rec.getCid("event") orelse return error.BadState);
    const beef = Input.of(prior.get("beef")) orelse return error.BadEvent;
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
        const ins = identify(a, cx.caller, prog, t, sub, previous, null, try unheldOf(a, st, null, sub.tx, &.{})) catch |e| {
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
    const ev = try event(a, txid, beef, &.{.{ .txid = txid, .judged = judged.items, .subject = true }}, null);
    try st.putPending(txid, .{ .submission = txid, .event = try st.store.putValue(a, ev), .undecided = unsure });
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

/// What the chain state says of a transaction now (0.25.0, David 2026-11-09: "There is no deciding.
/// There is reading the state"): mined (its proof on our best chain), held (0.28.0: unproven and
/// not rejected — the instance has done all it can to validate it, and admits it), rejected (its
/// latest status), or absent (not held: its ingest failed).
const ChainNow = enum { mined, held, rejected, absent };

fn chainNow(st: *State, txid: [32]u8) !ChainNow {
    if (!(try st.ch.holds(txid))) return .absent;
    return switch (try st.ch.status(txid)) {
        .proven => .mined,
        .rejected => .rejected,
        .unproven => .held,
    };
}

/// doStuff (David 2026-11-30: `doStuff(); onChange(doStuff)`): the overlay's records for the
/// transactions `txids` of the submission `ev` (its `pending` record's `event`) brought in line with
/// the chain, the chain state read (`chainNow`) — run directly by the handler that judged them
/// (`at_intake`) and by the subscription `chainTx` on each one's later `chain/tx/<txid>` facts (the
/// fact itself is not read: its `reason` and `by` were never used). An item admitted already (one
/// of its topics applied it): held or mined places it (`settleMined`, idempotent: mined, or back in
/// the tail after a reorg); rejected unwinds it (the facts `reverted`). Not admitted: rejected is
/// the fact `rejected`. Then, oldest first, every item the chain state holds and does not reject and
/// that is not admitted is admitted (`admitHeard`: a proof overrides a rejection; a revived item),
/// up to the first it does not. `heard`: the chain state's word for the last of `txids`.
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
                // Admitted already: what the chain state says now.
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

/// Admit, oldest first, every item the chain state holds and does not reject and its own topics
/// have not applied yet, up to the first it does not (0.25.0: the state read). `at_intake`: the
/// step that judged the items — an item whose admission applied nothing gets its verdict (`rejected`)
/// there, once; on a later step it is passed over. One admitted before and unwound by a rejection,
/// then proven (or revived), is admitted again. The facts of each admission; each admission's held
/// undecided spenders launched (SPEC 7).
fn admitHeard(cx: Ctx, ev: Value, out: *Stepped, at_intake: bool) !void {
    const a = cx.a;
    const st = cx.st;
    const its = try itemsOf(a, ev);
    var admissions: std.ArrayList(Admission) = .empty;
    var records: std.ArrayList([]const u8) = .empty;
    var beef_cid: ?[]const u8 = null;
    for (its) |it| {
        if (try itemApplied(st, it)) continue;
        const now = try chainNow(st, it.txid);
        if (now == .absent or now == .rejected) break;
        if (beef_cid == null) beef_cid = try beefCid(cx, ev);
        const adm = try admitItem(cx, ev, it, beef_cid.?, &records);
        // 0.20.5: an admission that applied nothing in any topic (its previous coins moved since the
        // judgement and no topic takes it now): its verdict the fact `rejected` — once, at intake.
        if (appliedNothing(adm)) {
            if (at_intake) try emitVerdict(cx, it.txid, .rejected, null);
            continue;
        }
        try admissions.append(a, adm);
        // A pending marker of it as undecided is cleared: it is decided (SPEC 7).
        if (try st.pendingRecord(it.txid)) |p| if (p.getBool("undecided") orelse false) try st.putPending(it.txid, .{ .submission = it.txid, .event = p.getCid("event") });
        out.launched += try launchSpenders(cx, it.txid);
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

/// The in-VM entry (0.28.0, David 2026-11-11): a program of the instance (skein-amm's
/// amm-validator) hands a transaction to its overlay in its own step — `fn "intake"`, `args`
/// `{beef, topics, offChainValues?}` and the `app` whose overlay it is (routes.zig `intakeCall`).
/// skein next (SPEC 7 [P]): judged first against the state as it stands; one a topic could not
/// rule on is refused before anything is recorded (`{txid, state: "undecided", waiting}`: nothing
/// handed to the chain app, nothing broadcast — a swap is a public-kind arrival). Otherwise the
/// intake (`take`): the chain app records it (bytes: verified in full there, once), then it is
/// judged and admitted. The call RETURNS with the verdict, read from the state:
///   `{txid, state: "admitted", status: "pending" | "proven", steak}`
///   `{txid?, state: "rejected", reason}`
/// `done`: what the step admitted (the records to keep), null when nothing was taken in.
pub fn intake(cx: Ctx, args: Value) !struct { result: Value, done: ?Stepped } {
    const a = cx.a;
    const bad = "intake: want {beef: <envelope> | bytes, topics: [string], offChainValues?: bytes}";
    const beef = Input.of(args.get("beef")) orelse return .{ .result = try rejectedResult(a, null, bad), .done = null };
    const tv = args.get("topics") orelse return .{ .result = try rejectedResult(a, null, bad), .done = null };
    if (tv != .array) return .{ .result = try rejectedResult(a, null, bad), .done = null };
    const requested = textList(a, tv) catch return .{ .result = try rejectedResult(a, null, bad), .done = null };
    const topics = try servedOf(a, cx.in, requested);
    if (topics.len == 0) return .{ .result = try rejectedResult(a, null, "no topic requested is served here"), .done = null };
    const off = args.getBytes("offChainValues");
    const d = decodeInput(a, cx.st, topics, beef) catch |e| return .{ .result = try rejectedResult(a, null, @errorName(e)), .done = null };
    const w = try judge(a, cx.caller, cx.st, cx.in, d, topics, off);
    if (w.isUndecided(d.subject) and !w.taken(d.subject)) {
        const sub = try state.subjectOf(a, cx.st.store, d.subject);
        return .{ .result = try undecidedResult(a, d.subject, try unheldOf(a, cx.st, d, sub.tx, w.undecided)), .done = null };
    }
    const t = try take(cx, beef, topics, off, .ingest);
    return .{ .result = switch (t.outcome) {
        .admitted => try judgedResult(cx, t.txid, topics),
        else => try rejectedResult(a, if (eql(u8, &t.txid, &(.{0} ** 32))) null else t.txid, t.reason orelse not_admitted),
    }, .done = t.stepped };
}

fn textList(a: Allocator, v: ?Value) ![]const []const u8 {
    const xs = (v orelse return &.{}).array;
    const out = try a.alloc([]const u8, xs.len);
    for (xs, out) |x, *o| o.* = if (x == .text) x.text else return error.BadEvent;
    return out;
}

/// **undecided**: `{txid, state: "undecided", waiting: [txid hex]}` — an in-VM caller's submission a
/// topic could not rule on, refused before recording; `waiting` the sources it could not read.
fn undecidedResult(a: Allocator, txid: [32]u8, waiting: []const [32]u8) !Value {
    const ws = try a.alloc(Value, waiting.len);
    for (waiting, ws) |x, *o| o.* = try hexText(a, x);
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "txid", .value = try hexText(a, txid) },
        .{ .key = "state", .value = .{ .text = "undecided" } },
        .{ .key = "waiting", .value = .{ .array = ws } },
    }) };
}

/// A begun subject's verdict as the state has it now (0.28.0, for an in-VM caller): admitted by a
/// requested topic; else why not — its ingest failed (`failed`), the chain app rejected it, or no
/// topic took it (`why`).
pub fn verdictNow(cx: Ctx, txid: [32]u8, topics: []const []const u8, failed: ?[]const u8, why: ?[]const u8) !Value {
    for (topics) |t| if (try cx.st.isApplied(t, txid)) return judgedResult(cx, txid, topics);
    if (failed) |f| return rejectedResult(cx.a, txid, f);
    if ((try cx.st.ch.holds(txid)) and (try cx.st.ch.status(txid)) == .rejected) {
        const reason = if (try cx.st.ch.rejectionOf(txid)) |rj| rj.reason else "rejected";
        return rejectedResult(cx.a, txid, if (reason.len > 0) reason else "rejected");
    }
    return rejectedResult(cx.a, txid, why orelse not_admitted);
}

fn steakEntry(a: Allocator, outs: []const u32, retain: []const u32, removed: []const u32) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "outputsToAdmit", .value = .{ .array = try uints(a, outs) } },
        .{ .key = "coinsToRetain", .value = .{ .array = try uints(a, retain) } },
        .{ .key = "coinsRemoved", .value = .{ .array = try uints(a, removed) } },
    }) };
}

/// **admitted**: `{txid, state: "admitted", status: "pending" | "proven", steak: {<topic>:
/// {outputsToAdmit, coinsToRetain, coinsRemoved}}}`.
fn admittedResult(a: Allocator, txid: [32]u8, status: []const u8, steak: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "txid", .value = try hexText(a, txid) },
        .{ .key = "state", .value = .{ .text = "admitted" } },
        .{ .key = "status", .value = .{ .text = status } },
        .{ .key = "steak", .value = .{ .map = try a.dupe(cbor.Entry, steak) } },
    }) };
}

/// **admitted**, read from the state: the STEAK per topic from its `applied` record (empty for a
/// topic that took nothing), `status` proven or pending.
fn judgedResult(cx: Ctx, txid: [32]u8, topics: []const []const u8) !Value {
    const a = cx.a;
    var steak: std.ArrayList(cbor.Entry) = .empty;
    for (topics) |t| {
        const rec = (try cx.st.appliedRecord(t, txid)) orelse {
            try steak.append(a, .{ .key = t, .value = try steakEntry(a, &.{}, &.{}, &.{}) });
            continue;
        };
        try steak.append(a, .{ .key = t, .value = try steakEntry(a, try uintList(a, rec.get("outputsToAdmit")), try uintList(a, rec.get("coinsToRetain")), try uintList(a, rec.get("coinsRemoved"))) });
    }
    const proven = (try cx.st.ch.status(txid)) == .proven;
    return admittedResult(a, txid, if (proven) "proven" else "pending", steak.items);
}

/// **rejected**: `{txid?, state: "rejected", reason}` (no txid: a BEEF that did not decode).
fn rejectedResult(a: Allocator, txid: ?[32]u8, reason: []const u8) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    if (txid) |t| try es.append(a, .{ .key = "txid", .value = try hexText(a, t) });
    try es.appendSlice(a, &.{
        .{ .key = "state", .value = .{ .text = "rejected" } },
        .{ .key = "reason", .value = .{ .text = reason } },
    });
    return .{ .map = es.items };
}

/// The requested topics this overlay serves, in request order, once each.
pub fn servedOf(a: Allocator, in: Value, requested: []const []const u8) ![]const []const u8 {
    const map = try calls.configObject(a, in, "overlayTopics");
    var out: std.ArrayList([]const u8) = .empty;
    outer: for (requested) |t| {
        if (!map.contains(t)) continue;
        for (out.items) |x| if (eql(u8, x, t)) continue :outer;
        try out.append(a, t);
    }
    return out.items;
}

/// The submission's BEEF as handed, named by each `applied` record (for internalizing;
/// skein-overlay#3): the door's envelope as a block of its own (dag-cbor `{form, beef: <pointer
/// record>, subject?, vout?}`, shruggr/skein#146; `wireOf` gives the bytes back), or the raw block
/// of the bytes.
fn beefCid(cx: Ctx, ev: Value) ![]const u8 {
    return switch (Input.of(ev.get("beef")) orelse return error.BadEvent) {
        .envelope => |e| try cx.st.store.putValue(cx.a, e),
        .bytes => |b| try state.putRaw(cx.a, cx.st.store, b),
    };
}

/// The admission of one item: each topic's judgement recorded (`applied`, naming the submission's
/// BEEF; the admittances), and the listening lookup services' hooks called (`admitted`, then
/// `spent` for each previous coin consumed). The transaction is the chain app's now (it put and
/// kept the blocks). A judgement is taken again only if the topic's previous coins moved since the
/// route.
fn admitItem(cx: Ctx, ev: Value, it: EventItem, beef: []const u8, records: *std.ArrayList([]const u8)) !Admission {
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
            break :blk identify(a, cx.caller, prog, t.*, sub, previous, if (it.subject) ev.getBytes("offChainValues") else null, try unheldOf(a, st, null, sub.tx, &.{})) catch continue;
        };
        ap.* = st.apply(sub, t.*, previous, ins, beef) catch |e| switch (e) {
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
