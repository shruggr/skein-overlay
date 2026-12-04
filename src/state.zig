//! The overlay's state (#36, re-split by skein #79; skein next, overlay on facts, 2026-12-04): what
//! its topics judged and admitted, under the app's own name. The overlay keeps NO map and no head of
//! its own: every write is a FACT it emits, every read the kernel's `events` (by name, or every name
//! a prefix starts; `latest`), which in a step sees the step's own facts too. A later fact of a name
//! replaces the earlier one; nothing is taken away. A second lookup is a second fact with another
//! name. Numbers in names are fixed width (heights and vouts 10 digits); txids are hex in display
//! order (as the chain app's names, skein-sdk `chain/facts.zig`).
//!
//!   <app>/judged/<t>/<txid>                 {verdict: applied | declined, outputsToAdmit?,
//!                                            coinsToRetain?, coinsRemoved?, at?, tx?}
//!       topic t's judgement of the transaction (plan 2.1): `applied` with what it took (the five
//!       fields the applied record has), `declined` when it took nothing — or a rejection unwound it
//!       (`unapply`: one fact). An output (txid, vout) is admitted in t ⇔ the latest says applied and
//!       its `outputsToAdmit` has vout (2.2). The applied record and the admittance records are still
//!       put and KEPT by the step (their `refs` are the kernel's `admits` / `mentions` edges).
//!   <app>/consumed/<t>/<txid>.<vout10>/<spender txid>   {by: true | false}
//!       an input of a transaction t applied (`by: true`), or no longer does (`false`) (2.3): an
//!       admitted output is counted in t's view while no row under its prefix says `by: true`
//!   <app>/ancillary/<x txid>/<t>/<txid>     {}   t's judgement of txid named x ancillary (2.4)
//!   <app>/context/<txid>                    {submission: <txid hex>, record: <context record CID>}
//!       the walk that judged it (2.5): what later events align it by
//!   <app>/heard/<txid>                      {status: pending | seen | mined | rejected, reason?, by?,
//!                                            height?, block?, offset?}
//!       what the node's event last told of it (2.7), the change's own fields as the node sent them
//!       (`block` and `by` hex as sent): the overlay's ONE copy of what it was told
//!   <app>/mined/<t>/<h10>/<txid>            {in: true, block, offset} | {in: false}
//!       t's transaction folded into (or out of) its block value at h (2.8): `/admitted` reads them
//!   <app>/sync/<t>/block/<h10>              {height, block?, count, xor: bytes(32)}
//!       the per-block value (4.1): the XOR of t's transactions (txid, internal byte order) mined in
//!       that block, and how many; a value folded down to nothing is {height, count: 0, xor: zero}
//!   <app>/topic/state/<t>                   {view: {count, digest}, mined: {count, total},
//!                                            tailDigest, tailCount}
//!       the topic's state (4.2): its VIEW (`View`, 0.12.0), the running total of its mined history
//!       (`mined`: the XOR of every transaction it applied whose heard fact says mined = the XOR of
//!       its block values) and its TAIL (the outputs it admitted in transactions not mined, folded as
//!       a view). A step reads it at the topic's first touch (`topicBeat`), keeps the running value
//!       and emits it once at the end when it changed (`emitStates`).
//!
//! Every fold of the summaries is decided from the own heard fact's previous value (`was`) and the
//! change (plan 4.3): the change for T in the node's event (`refold`), t applying T (`apply`), t
//! un-applying T (`unapply`). A reorg's `seen` change carries no height or block: its un-fold reads
//! the block from `was` (4.4). No step reads a header or the node.
//!
//! A STEP reads only what its instance holds: its own facts and blocks (the transactions the node's
//! events carried). The node's facts are read only by a VIEW — a read row, a lookup answer — through
//! the kernel's `chain` import (`ch`: skein-sdk `chain.state.State` over the node store, vm.zig
//! `nodeStore`), for exactly three things (plan 3.1): a BEEF's merkle paths (`beefFor`,
//! `beefOfMany`), the BUMP of `/admitted` (`minedBlocks`), and outside spends of admitted outputs
//! (`spender`, `inTopic`). In a step and in the check (`gate`) `ch` is null (`chainRead` refuses).
const std = @import("std");
const c = @import("chain");
const topic = @import("topic");

const bsvz = c.bsvz;
const cbor = c.cbor;
const hdr = c.header;
const beef_mod = c.beef;
const merkle = c.merkle;
const store_mod = c.store;
const Store = store_mod.Store;
const Value = cbor.Value;
const Transaction = bsvz.transaction.Transaction;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const Instructions = topic.Instructions;
/// The node's chain reader, read only (skein-sdk `chain.state.State` over the node store): a view's.
pub const Chain = c.state.State;
pub const Network = c.chain.Network;

const zero32: [32]u8 = .{0} ** 32;

/// A transaction's status as the node's event last told it (`<app>/heard/<txid>`).
pub const HeardStatus = enum { pending, seen, mined, rejected };

/// The heard fact of a transaction: its status, where it is mined (`mined`), and the node's reason
/// (`rejected`, `seen`; the answer reads `submitted` / `synced` give it).
pub const Heard = struct { status: HeardStatus, place: ?Placed = null, reason: ?[]const u8 = null };

/// A transaction's place in its block, as the node's event told it.
pub const Placed = struct {
    height: u32,
    offset: u64,
    block: [32]u8,

    pub fn eql(x: Placed, y: Placed) bool {
        return x.height == y.height and x.offset == y.offset and std.mem.eql(u8, &x.block, &y.block);
    }
};

/// The heights a topic's block values span: its lowest and highest height with a non-empty value.
pub const Span = struct { genesis: u32, tip: u32 };

/// The running total of a topic's mined history (4.2): how many transactions it applied are mined,
/// and their XOR (txids, internal byte order).
pub const Mined = struct {
    count: u64 = 0,
    total: [32]u8 = zero32,

    pub fn eql(x: Mined, y: Mined) bool {
        return x.count == y.count and std.mem.eql(u8, &x.total, &y.total);
    }
    pub fn fold(self: *Mined, txid: [32]u8, in: bool) void {
        xorInto(&self.total, txid);
        if (in) self.count += 1 else self.count -|= 1;
    }
};

/// What a topic's state fact carries (`<app>/topic/state/<t>`): its view, its mined total, its tail.
pub const Beat = struct {
    view: View = .{},
    mined: Mined = .{},
    /// The outputs it admitted in transactions not mined (count and digest, as a view's).
    tail: View = .{},

    pub fn eql(x: Beat, y: Beat) bool {
        return x.view.eql(y.view) and x.mined.eql(y.mined) and x.tail.eql(y.tail);
    }
};

fn xorInto(acc: *[32]u8, x: [32]u8) void {
    for (acc, x) |*p, q| p.* ^= q;
}

/// The heights a locator names (shruggr/skein#150, Bitcoin's headers-first locator): tip, tip-1,
/// tip-2, tip-4, tip-8 … while above genesis, then genesis.
pub fn locatorHeights(a: Allocator, span: Span) ![]const u32 {
    var out: std.ArrayList(u32) = .empty;
    var back: u64 = 0;
    while (back <= span.tip - span.genesis) {
        try out.append(a, span.tip - @as(u32, @intCast(back)));
        back = if (back == 0) 1 else back * 2;
    }
    if (out.items[out.items.len - 1] != span.genesis) try out.append(a, span.genesis);
    return out.items;
}

/// A topic's view digest (0.12.0): how many outputs the topic holds admitted and unspent, and the
/// sum (mod 2^256) of their outpoints' hashes (`outpointHash`). Two topics holding the same outputs
/// have the same view, whatever order they were admitted and spent in.
pub const View = struct {
    count: u64 = 0,
    digest: [32]u8 = .{0} ** 32,

    pub fn eql(x: View, y: View) bool {
        return x.count == y.count and std.mem.eql(u8, &x.digest, &y.digest);
    }

    /// The output `(txid, vout)` folded in (`in`: admitted) or out (spent).
    pub fn fold(self: *View, txid: [32]u8, vout: u32, in: bool) void {
        const h = std.mem.readInt(u256, &outpointHash(txid, vout), .big);
        const d = std.mem.readInt(u256, &self.digest, .big);
        std.mem.writeInt(u256, &self.digest, if (in) d +% h else d -% h, .big);
        if (in) self.count += 1 else self.count -|= 1;
    }
};

/// An outpoint's hash in the view digest: sha256(txid (32 bytes, internal byte order) ‖ vout (4
/// bytes, little-endian)) — the outpoint as a Bitcoin input serializes it.
pub fn outpointHash(txid: [32]u8, vout: u32) [32]u8 {
    var buf: [36]u8 = undefined;
    @memcpy(buf[0..32], &txid);
    std.mem.writeInt(u32, buf[32..36], vout, .little);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&buf, &out, .{});
    return out;
}

/// A topic whose state a step changed: what it was before the step, and what it is now.
pub const BeatChange = struct { topic: []const u8, before: Beat, now: Beat };

/// A lookup service's beat body, as a hook of its program answered it (`{beats: {<service>:
/// bytes}}`, calls.zig): raised as `<app>/lookup/state/<service>` (lookups.zig).
pub const LookupBeat = struct { service: []const u8, body: []const u8 };

/// What a topic's judgement came to (the STEAK's entry for it).
pub const Applied = struct {
    outputs_to_admit: []const u32 = &.{},
    coins_to_retain: []const u32 = &.{},
    /// The previous coins not retained (BRC-22 `coinsRemoved`).
    coins_removed: []const u32 = &.{},
    /// Judged before: nothing recorded again.
    dupe: bool = false,
    /// The records this judgement wrote (admittances, then the applied record): the step keeps them.
    records: []const []const u8 = &.{},
};

/// A transaction being judged: its txid, its CID (bitcoin-tx), and the transaction as its block decodes.
pub const Subject = struct {
    txid: [32]u8,
    cid: []const u8,
    tx: Transaction,
};

/// A transaction a submission carried, as decoded: its txid and block bytes.
pub const DecodedTx = struct { txid: [32]u8, raw: []const u8 };
/// A BUMP's block, as the submission's merkle nodes reach it: its height and root.
pub const Bump = struct { height: u32, root: [32]u8 };
/// A transaction a BUMP proves, at that BUMP's height and its position in it.
pub const Proven = struct { txid: [32]u8, height: u32, pos: merkle.Position };

/// A submitted BEEF decoded into records (#50): each transaction a
/// `bitcoin-tx` block, each BUMP the merkle nodes it reveals (64-byte
/// `bitcoin-tx` blocks). The blocks are put when decoded — in a front-door
/// call they land in the call's in-memory overlay, and nothing persists
/// unless the chain app ingests the submission.
pub const Decoded = struct {
    subject: [32]u8,
    /// Every transaction with its bytes, parents first (the BEEF's order, sorted where it was not).
    txs: []const DecodedTx,
    /// The merkle nodes the BUMPs reveal, each once.
    nodes: []const merkle.Node,
    /// The BUMPs that prove something here.
    bumps: []const Bump,
    proven: []const Proven,
    /// Entries that named a txid only (the chain must hold them).
    txid_only: []const [32]u8,
};

/// How a transaction is reachable from the state (`State.holds`, skein-overlay#4): an admitted
/// output's, a retained coin's, named by an admittance as ancillary, or (0.14.0, shruggr/skein#150)
/// judged by a topic that admitted no output of it (a spend it took: in its admitted lists).
/// `outpoint` is the output (for `ancillary`, the admitted output naming it; none for `judged`).
pub const Held = struct {
    txid: [32]u8,
    via: enum { admitted, retained, ancillary, judged },
    topic: []const u8,
    outpoint: ?struct { txid: [32]u8, vout: u32 },
};

/// A judgement a rejection removed (`unapply`): its topic, its transaction, and (0.26.0) the input
/// indices whose coins it gives back — live in the topic again, consumed by no other judgement of it
/// (`counted`): a coin another admitted transaction consumes (a proven winner) is not given back.
pub const Unapplied = struct { topic: []const u8, txid: [32]u8, given_back: []const u32 = &.{} };

fn contains(xs: []const u32, x: u32) bool {
    for (xs) |y| if (y == x) return true;
    return false;
}

fn uintList(a: Allocator, v: ?[]const Value) ![]u32 {
    const xs = v orelse return &.{};
    const out = try a.alloc(u32, xs.len);
    for (xs, out) |x, *o| o.* = if (x == .uint and x.uint <= std.math.maxInt(u32)) @intCast(x.uint) else return error.BadRecord;
    return out;
}

fn uints(a: Allocator, xs: []const u32) ![]Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = .{ .uint = x };
    return out;
}

fn hexText(a: Allocator, h: [32]u8) !Value {
    return .{ .text = try a.dupe(u8, &hdr.toHex(h)) };
}

/// A transaction's block, read (`get`: in a call, through its overlay) and decoded.
pub fn subjectOf(a: Allocator, s: Store, txid: [32]u8) !Subject {
    const tc = try a.dupe(u8, &store_mod.hashCid(.tx, txid));
    const raw = s.get(a, tc) catch return error.MissingInput;
    return .{ .txid = txid, .cid = tc, .tx = Transaction.parse(a, raw) catch return error.InvalidBeef };
}

// ---------------------------------------------------------------- the fact names

/// The overlay's fact names (all under `<app>/`; plan 2, 4.1, 4.2).
pub const names = struct {
    pub fn judged(a: Allocator, app: []const u8, t: []const u8, txid: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/judged/{s}/{s}", .{ app, t, &hdr.toHex(txid) });
    }
    pub fn judgedPrefix(a: Allocator, app: []const u8, t: []const u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/judged/{s}/", .{ app, t });
    }
    pub fn consumedPrefix(a: Allocator, app: []const u8, t: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/consumed/{s}/{s}.{d:0>10}/", .{ app, t, &hdr.toHex(txid), vout });
    }
    pub fn consumed(a: Allocator, app: []const u8, t: []const u8, txid: [32]u8, vout: u32, spender: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}{s}", .{ try consumedPrefix(a, app, t, txid, vout), &hdr.toHex(spender) });
    }
    pub fn ancillaryPrefix(a: Allocator, app: []const u8, x: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/ancillary/{s}/", .{ app, &hdr.toHex(x) });
    }
    pub fn ancillary(a: Allocator, app: []const u8, x: [32]u8, t: []const u8, txid: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}{s}/{s}", .{ try ancillaryPrefix(a, app, x), t, &hdr.toHex(txid) });
    }
    pub fn context(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/context/{s}", .{ app, &hdr.toHex(txid) });
    }
    pub fn heard(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/heard/{s}", .{ app, &hdr.toHex(txid) });
    }
    pub fn minedPrefix(a: Allocator, app: []const u8, t: []const u8, height: u32) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/mined/{s}/{d:0>10}/", .{ app, t, height });
    }
    pub fn mined(a: Allocator, app: []const u8, t: []const u8, height: u32, txid: [32]u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}{s}", .{ try minedPrefix(a, app, t, height), &hdr.toHex(txid) });
    }
    pub fn blockPrefix(a: Allocator, app: []const u8, t: []const u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/sync/{s}/block/", .{ app, t });
    }
    pub fn block(a: Allocator, app: []const u8, t: []const u8, height: u32) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}{d:0>10}", .{ try blockPrefix(a, app, t), height });
    }
    /// `<app>/topic/state/<t>`: the topic's state (4.2).
    pub fn state(a: Allocator, app: []const u8, t: []const u8) ![]const u8 {
        return std.fmt.allocPrint(a, "{s}/topic/state/{s}", .{ app, t });
    }
};

/// The txid a row's name ends with after `prefix` (exactly 64 hex), or null.
fn txidAfter(name: []const u8, prefix: []const u8) ?[32]u8 {
    if (name.len != prefix.len + 64 or !std.mem.startsWith(u8, name, prefix)) return null;
    return hdr.fromHex(name[prefix.len..]) catch null;
}

// ---------------------------------------------------------------- the state fact (4.2)

/// A topic's state as the fact carries it: `{view: {count, digest}, mined: {count, total},
/// tailDigest, tailCount}`.
pub fn stateFields(a: Allocator, b: Beat) ![]const cbor.Entry {
    return a.dupe(cbor.Entry, &.{
        .{ .key = "view", .value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "count", .value = .{ .uint = b.view.count } },
            .{ .key = "digest", .value = .{ .bytes = try a.dupe(u8, &b.view.digest) } },
        }) } },
        .{ .key = "mined", .value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "count", .value = .{ .uint = b.mined.count } },
            .{ .key = "total", .value = .{ .bytes = try a.dupe(u8, &b.mined.total) } },
        }) } },
        .{ .key = "tailDigest", .value = .{ .bytes = try a.dupe(u8, &b.tail.digest) } },
        .{ .key = "tailCount", .value = .{ .uint = b.tail.count } },
    });
}

/// The fact `<app>/topic/state/<t>` {view, mined, tailDigest, tailCount}.
pub fn stateFact(a: Allocator, app: []const u8, t: []const u8, b: Beat) !Value {
    return .{ .map = try std.mem.concat(a, cbor.Entry, &.{
        &.{.{ .key = "event", .value = .{ .text = try names.state(a, app, t) } }},
        try stateFields(a, b),
    }) };
}

fn bytes32(v: ?Value) !?[32]u8 {
    const x = v orelse return null;
    if (x != .bytes or x.bytes.len != 32) return error.BadRecord;
    return x.bytes[0..32].*;
}

/// A state fact's record read back (none: an empty topic).
pub fn stateOf(rec: ?Value) !Beat {
    const r = rec orelse return .{};
    var b: Beat = .{};
    if (r.get("view")) |v| b.view = .{ .count = v.getUint("count") orelse return error.BadRecord, .digest = (try bytes32(v.get("digest"))) orelse return error.BadRecord };
    if (r.get("mined")) |m| b.mined = .{ .count = m.getUint("count") orelse return error.BadRecord, .total = (try bytes32(m.get("total"))) orelse return error.BadRecord };
    b.tail = .{ .count = r.getUint("tailCount") orelse 0, .digest = (try bytes32(r.get("tailDigest"))) orelse zero32 };
    return b;
}

/// A per-block value (4.1), read back.
pub const BlockValue = struct { height: u32, block: ?[32]u8, count: u64, xor: [32]u8 };

fn blockValueOf(rec: Value) !BlockValue {
    const h = rec.getUint("height") orelse return error.BadRecord;
    return .{
        .height = std.math.cast(u32, h) orelse return error.BadRecord,
        .block = if (rec.getText("block")) |b| (hdr.fromHex(b) catch return error.BadRecord) else null,
        .count = rec.getUint("count") orelse return error.BadRecord,
        .xor = (try bytes32(rec.get("xor"))) orelse return error.BadRecord,
    };
}

/// A topic's total at a height (4.5): the XOR of its block values at heights ≤ height, and their count.
pub const Total = struct { height: u32, count: u64, total: [32]u8 };

pub const State = struct {
    arena: Allocator,
    /// The instance's store: its blocks, its facts (`events`, `emit`).
    store: Store,
    /// The app's name: every fact is under it.
    app: []const u8,
    /// The node's chain reader — a VIEW's (a read row, a lookup answer: plan 3.1); null in a step and
    /// in the check, which read nothing of the node (`chainRead` refuses).
    ch: ?*Chain = null,
    /// The step's time (ms): judgements are stamped with it.
    now: i64 = 0,
    /// The topics this step touched: each one's state before the step and its running state now
    /// (`topicBeat`; emitted once at the end, `emitStates`).
    beat_log: std.ArrayList(*BeatEntry) = .empty,
    /// The lookup beat bodies this step's hooks answered, in order (`LookupBeat`).
    lookup_beats: std.ArrayList(LookupBeat) = .empty,

    pub const BeatEntry = struct { topic: []const u8, before: Beat, now: Beat };

    pub fn init(arena: Allocator, s: Store, app: []const u8) State {
        return .{ .arena = arena, .store = s, .app = app };
    }

    /// The node's chain reader, for a view. A step has none: a step reads only what its instance holds.
    pub fn chainRead(self: *const State) !*Chain {
        return self.ch orelse error.NoChainInStep;
    }

    fn latest(self: *State, name: []const u8) !?Value {
        return self.store.latest(self.arena, name);
    }
    /// The latest row of every name `prefix` starts, in place order.
    fn rows(self: *State, prefix: []const u8) ![]const store_mod.Fact {
        return self.store.facts(self.arena, .{ .name = prefix, .prefix = true, .latest = true });
    }
    fn emit(self: *State, name: []const u8, fields: []const cbor.Entry) !void {
        try self.store.emit(self.arena, .{ .map = try std.mem.concat(self.arena, cbor.Entry, &.{
            &.{.{ .key = "event", .value = .{ .text = name } }},
            fields,
        }) });
    }

    // ------------------------------------------------------------ the context (2.5)

    /// A transaction's context (`<app>/context/<txid>` {submission, record}): `submission` the walk's
    /// last transaction, `record` the CID of its context record — what a later event aligns it by. (The
    /// plan's field `event` is the fact's own name key, so the CID is carried as `record`.)
    pub const Context = struct { submission: [32]u8, event: []const u8 };

    pub fn putContext(self: *State, txid: [32]u8, submission: [32]u8, event_cid: []const u8) !void {
        const a = self.arena;
        try self.emit(try names.context(a, self.app, txid), &.{
            .{ .key = "submission", .value = try hexText(a, submission) },
            .{ .key = "record", .value = .{ .cid = event_cid } },
        });
    }

    pub fn contextOf(self: *State, txid: [32]u8) !?Context {
        const v = (try self.latest(try names.context(self.arena, self.app, txid))) orelse return null;
        return .{
            .submission = hdr.fromHex(v.getText("submission") orelse return error.BadRecord) catch return error.BadRecord,
            .event = v.getCid("record") orelse return error.BadRecord,
        };
    }

    // ------------------------------------------------------------ heard (2.7)

    /// The node's change of `txid` (a change of its event: `{txid, tx, status, height?, block?,
    /// offset?, reason?, by?}`), kept as the own fact `<app>/heard/<txid>`: its own fields as sent.
    pub fn putHeard(self: *State, txid: [32]u8, change: Value) !void {
        const a = self.arena;
        const status = change.getText("status") orelse return error.BadEvent;
        _ = std.meta.stringToEnum(HeardStatus, status) orelse return error.BadEvent;
        var es: std.ArrayList(cbor.Entry) = .empty;
        try es.append(a, .{ .key = "status", .value = .{ .text = status } });
        if (change.get("height")) |h| try es.append(a, .{ .key = "height", .value = if (h == .uint) h else return error.BadEvent });
        if (change.get("block")) |b| {
            if (b != .text) return error.BadEvent;
            _ = hdr.fromHex(b.text) catch return error.BadEvent;
            try es.append(a, .{ .key = "block", .value = b });
        }
        if (change.get("offset")) |o| try es.append(a, .{ .key = "offset", .value = if (o == .uint) o else return error.BadEvent });
        if (change.get("reason")) |r| try es.append(a, .{ .key = "reason", .value = if (r == .text) r else return error.BadEvent });
        if (change.get("by")) |b| {
            if (b != .text) return error.BadEvent;
            _ = hdr.fromHex(b.text) catch return error.BadEvent;
            try es.append(a, .{ .key = "by", .value = b });
        }
        try self.emit(try names.heard(a, self.app, txid), es.items);
    }

    /// What the node's event last told of `txid`, or null: the overlay never heard of it.
    pub fn heardOf(self: *State, txid: [32]u8) !?Heard {
        const v = (try self.latest(try names.heard(self.arena, self.app, txid))) orelse return null;
        return try heardOfRecord(v);
    }

    fn heardOfRecord(v: Value) !Heard {
        const status = std.meta.stringToEnum(HeardStatus, v.getText("status") orelse return error.BadRecord) orelse return error.BadRecord;
        var out: Heard = .{ .status = status, .reason = v.getText("reason") };
        if (status == .mined) {
            const h = v.getUint("height") orelse return error.BadRecord;
            out.place = .{
                .height = std.math.cast(u32, h) orelse return error.BadRecord,
                .offset = v.getUint("offset") orelse return error.BadRecord,
                .block = hdr.fromHex(v.getText("block") orelse return error.BadRecord) catch return error.BadRecord,
            };
        }
        return out;
    }

    /// Whether the overlay heard of `txid` (the node holds it, and told this instance).
    pub fn isHeard(self: *State, txid: [32]u8) !bool {
        return (try self.latest(try names.heard(self.arena, self.app, txid))) != null;
    }

    /// Where the node has `txid` mined, as its event last told (the heard fact's place). Null while
    /// it is not mined.
    pub fn chainPlace(self: *State, txid: [32]u8) !?Placed {
        const h = (try self.heardOf(txid)) orelse return null;
        return h.place;
    }

    // ------------------------------------------------------------ judgements (2.1)

    /// The latest judgement fact of (topic, txid), or null: the topic has not judged it.
    pub fn judgementOf(self: *State, t: []const u8, txid: [32]u8) !?Value {
        if (t.len == 0) return error.BadTopic;
        return self.latest(try names.judged(self.arena, self.app, t, txid));
    }

    fn verdictIs(v: ?Value, verdict: []const u8) bool {
        const x = v orelse return false;
        return eql(u8, x.getText("verdict") orelse "", verdict);
    }

    /// The topic judged this transaction and took nothing: its judgement `declined`.
    pub fn putDeclined(self: *State, t: []const u8, txid: [32]u8) !void {
        if (t.len == 0) return error.BadTopic;
        try self.emit(try names.judged(self.arena, self.app, t, txid), &.{.{ .key = "verdict", .value = .{ .text = "declined" } }});
    }

    /// Whether the topic judged this transaction and took nothing (or a rejection unwound it).
    pub fn isDeclined(self: *State, t: []const u8, txid: [32]u8) !bool {
        return verdictIs(try self.judgementOf(t, txid), "declined");
    }

    /// Whether the topic applied this transaction (a dupe: BRC-22 answers it with nothing new).
    pub fn isApplied(self: *State, t: []const u8, txid: [32]u8) !bool {
        return verdictIs(try self.judgementOf(t, txid), "applied");
    }

    /// The topic's applied judgement of txid (the fact: outputsToAdmit, coinsToRetain, coinsRemoved,
    /// at, tx), or null.
    pub fn appliedRecord(self: *State, t: []const u8, txid: [32]u8) !?Value {
        const v = try self.judgementOf(t, txid);
        return if (verdictIs(v, "applied")) v else null;
    }

    /// Whether the overlay judged `txid` already for every one of `topics` (plan B10): each topic
    /// applied or declined it. No topics: false.
    pub fn judgedByAll(self: *State, topics: []const []const u8, txid: [32]u8) !bool {
        if (topics.len == 0) return false;
        for (topics) |t| if ((try self.judgementOf(t, txid)) == null) return false;
        return true;
    }

    /// Whether output (txid, vout) is admitted in t (2.2): t applied txid and admitted vout.
    pub fn admittedOut(self: *State, t: []const u8, txid: [32]u8, vout: u32) !bool {
        const rec = (try self.appliedRecord(t, txid)) orelse return false;
        for (rec.getArray("outputsToAdmit") orelse &.{}) |x| if (x == .uint and x.uint == vout) return true;
        return false;
    }

    /// The input indices of `tx` that spend an output the topic admitted: BRC-22's `previousCoins`.
    /// 0.26.0 (David 2026-11-09: "spent-ness is chain state, not topic state"): the topic's judgement
    /// alone — another held spender of the output does not take it out.
    pub fn previousCoins(self: *State, t: []const u8, tx: Transaction) ![]u32 {
        return self.previousCoinsWith(t, tx, &.{});
    }

    /// `previousCoins`, counting as live in the topic also `walked`: the outputs this topic took in
    /// the transactions of the same submission judged before this one (skein-overlay#1).
    pub fn previousCoinsWith(self: *State, t: []const u8, tx: Transaction, walked: []const [36]u8) ![]u32 {
        const a = self.arena;
        var out: std.ArrayList(u32) = .empty;
        for (tx.inputs, 0..) |in, i| {
            const po = in.previous_outpoint;
            const op = store_mod.outpointKey(po.txid.bytes, po.index);
            const in_walk = for (walked) |w| {
                if (std.mem.eql(u8, &w, &op)) break true;
            } else false;
            if (in_walk or try self.admittedOut(t, po.txid.bytes, po.index)) try out.append(a, @intCast(i));
        }
        return out.items;
    }

    /// Record a topic's judgement of a transaction the node holds (not rejected): each admitted
    /// output as an admittance record, the applied record (both kept by the step: their `refs` are
    /// the kernel's edges), and the facts — the judgement (`applied`), a `consumed` row per input, an
    /// `ancillary` row per ancillary txid; the view folded; then (4.3 item 2) the transaction folded
    /// into its block value and the mined total when its heard fact says mined, else its admitted
    /// outputs into the tail. `previous` is `previousCoins` for this topic, taken before any
    /// judgement of this step. A transaction the topic applied before is a dupe: nothing is written.
    pub fn apply(self: *State, sub: Subject, t: []const u8, previous: []const u32, ins: Instructions) !Applied {
        const a = self.arena;
        if (try self.isApplied(t, sub.txid)) return .{ .dupe = true };
        try check(sub.tx, previous, ins);
        const ancillary = try resolveAncillary(a, self.store, ins.ancillary_txids);
        var removed: std.ArrayList(u32) = .empty;
        for (previous) |p| if (!contains(ins.coins_to_retain, p)) try removed.append(a, p);
        if (!takes(previous, ins)) return .{};

        const txid_hex = try a.dupe(u8, &hdr.toHex(sub.txid));
        var records: std.ArrayList([]const u8) = .empty;
        const b = try self.topicBeat(t);
        // The view (0.12.0): each previous coin it consumes out (retained or not: spent), each output it admits in.
        for (previous) |p| {
            const po = sub.tx.inputs[p].previous_outpoint;
            if (try self.counted(t, po.txid.bytes, po.index)) b.now.view.fold(po.txid.bytes, po.index, false);
        }
        const sorted = try a.dupe(u32, ins.outputs_to_admit);
        std.mem.sort(u32, sorted, {}, std.sort.asc(u32));
        for (sorted) |vout| {
            var fields: std.ArrayList(cbor.Entry) = .empty;
            try fields.appendSlice(a, &.{
                .{ .key = "kind", .value = .{ .text = "admitted" } },
                .{ .key = "topic", .value = .{ .text = t } },
                .{ .key = "txid", .value = .{ .text = txid_hex } },
                .{ .key = "vout", .value = .{ .uint = vout } },
                .{ .key = "admittedAt", .value = .{ .uint = @intCast(@max(self.now, 0)) } },
                .{ .key = "tx", .value = .{ .cid = sub.cid } },
            });
            if (ancillary.len > 0) try fields.append(a, .{ .key = "ancillary", .value = .{ .array = try cidValues(a, ancillary) } });
            try fields.append(a, .{ .key = "refs", .value = try admittanceRefs(a, sub.cid, ancillary) });
            try records.append(a, try self.store.putValue(a, .{ .map = fields.items }));
            b.now.view.fold(sub.txid, vout, true);
        }
        const retained = try a.dupe(u32, ins.coins_to_retain);
        std.mem.sort(u32, retained, {}, std.sort.asc(u32));
        const at: u64 = @intCast(@max(self.now, 0));
        try records.append(a, try self.store.putValue(a, .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "applied" } },
            .{ .key = "topic", .value = .{ .text = t } },
            .{ .key = "txid", .value = .{ .text = txid_hex } },
            .{ .key = "outputsToAdmit", .value = .{ .array = try uints(a, sorted) } },
            .{ .key = "coinsToRetain", .value = .{ .array = try uints(a, retained) } },
            .{ .key = "coinsRemoved", .value = .{ .array = try uints(a, removed.items) } },
            .{ .key = "at", .value = .{ .uint = at } },
            .{ .key = "tx", .value = .{ .cid = sub.cid } },
            .{ .key = "refs", .value = try admitsRef(a, sub.cid) },
        }) }));
        try self.emit(try names.judged(a, self.app, t, sub.txid), &.{
            .{ .key = "verdict", .value = .{ .text = "applied" } },
            .{ .key = "outputsToAdmit", .value = .{ .array = try uints(a, sorted) } },
            .{ .key = "coinsToRetain", .value = .{ .array = try uints(a, retained) } },
            .{ .key = "coinsRemoved", .value = .{ .array = try uints(a, removed.items) } },
            .{ .key = "at", .value = .{ .uint = at } },
            .{ .key = "tx", .value = .{ .cid = sub.cid } },
        });
        try self.putConsumed(t, sub.tx, sub.txid, true);
        if (sorted.len > 0) for (ins.ancillary_txids) |x| try self.emit(try names.ancillary(a, self.app, x, t, sub.txid), &.{});
        // 4.3 item 2: where the node has it now (its heard fact, emitted earlier in this step).
        if (try self.chainPlace(sub.txid)) |p| try self.foldMined(t, sub.txid, p) else tailFold(&b.now.tail, sub.txid, sorted, true);
        return .{ .outputs_to_admit = sorted, .coins_to_retain = retained, .coins_removed = removed.items, .records = records.items };
    }

    /// The node rejected `txid`: each of `topics` that applied it loses the judgement — ONE fact, the
    /// judgement `declined` (plan 2.1: an unwound transaction stays judged; a later proof admits it
    /// again from its context) — and the outputs it admitted. → the judgements removed (their lookup
    /// services are told). 4.3 item 3: out of the block value and the mined total when its heard fact
    /// says mined, else its outputs out of the tail. The view (0.12.0): the outputs it admitted
    /// (those still counted) out, then the coins it consumed back in (those still admitted and
    /// consumed by no other judgement of the topic).
    pub fn unapply(self: *State, topics: []const []const u8, txid: [32]u8) ![]Unapplied {
        const a = self.arena;
        var out: std.ArrayList(Unapplied) = .empty;
        for (topics) |t| {
            const rec = (try self.appliedRecord(t, txid)) orelse continue;
            const outs = try uintList(a, rec.getArray("outputsToAdmit"));
            const b = try self.topicBeat(t);
            if (try self.chainPlace(txid)) |p| try self.unfoldMined(t, txid, p) else tailFold(&b.now.tail, txid, outs, false);
            for (outs) |o| if (try self.counted(t, txid, o)) b.now.view.fold(txid, o, false);
            try self.emit(try names.judged(a, self.app, t, txid), &.{.{ .key = "verdict", .value = .{ .text = "declined" } }});
            const tc = rec.getCid("tx") orelse try a.dupe(u8, &store_mod.hashCid(.tx, txid));
            const raw = self.store.get(a, tc) catch return error.BadRecord;
            const tx = Transaction.parse(a, raw) catch return error.BadRecord;
            try self.putConsumed(t, tx, txid, false);
            var given: std.ArrayList(u32) = .empty;
            for ([_][]const u8{ "coinsToRetain", "coinsRemoved" }) |field| for (rec.getArray(field) orelse &.{}) |x| {
                if (x != .uint or x.uint >= tx.inputs.len) return error.BadRecord;
                const po = tx.inputs[@intCast(x.uint)].previous_outpoint;
                if (try self.counted(t, po.txid.bytes, po.index)) {
                    b.now.view.fold(po.txid.bytes, po.index, true);
                    try given.append(a, @intCast(x.uint));
                }
            };
            std.mem.sort(u32, given.items, {}, std.sort.asc(u32));
            try out.append(a, .{ .topic = t, .txid = txid, .given_back = given.items });
        }
        return out.items;
    }

    /// The `consumed` rows of a transaction the topic applied (`by`) or no longer does: one per input.
    fn putConsumed(self: *State, t: []const u8, tx: Transaction, txid: [32]u8, by: bool) !void {
        for (tx.inputs) |in| {
            const po = in.previous_outpoint;
            try self.emit(try names.consumed(self.arena, self.app, t, po.txid.bytes, po.index, txid), &.{.{ .key = "by", .value = .{ .boolean = by } }});
        }
    }

    /// Whether the output is in the topic's view: admitted under it, and consumed by no transaction
    /// the topic applied (no `consumed` row under it says `by: true`).
    pub fn counted(self: *State, t: []const u8, txid: [32]u8, vout: u32) !bool {
        if (!(try self.admittedOut(t, txid, vout))) return false;
        for (try self.rows(try names.consumedPrefix(self.arena, self.app, t, txid, vout))) |r| {
            if (r.record.getBool("by") orelse false) return false;
        }
        return true;
    }

    // ------------------------------------------------------------ the topic's state (4.2)

    /// The topic's running state in this step: read from its state fact at its first touch (the
    /// step's own facts included), noted in the step's journal with its value before.
    pub fn topicBeat(self: *State, t: []const u8) !*BeatEntry {
        for (self.beat_log.items) |x| if (eql(u8, x.topic, t)) return x;
        const b = try stateOf(try self.latest(try names.state(self.arena, self.app, t)));
        const e = try self.arena.create(BeatEntry);
        e.* = .{ .topic = try self.arena.dupe(u8, t), .before = b, .now = b };
        try self.beat_log.append(self.arena, e);
        return e;
    }

    /// What the topic's state fact carries now (its running value in this step).
    pub fn beat(self: *State, t: []const u8) !Beat {
        return (try self.topicBeat(t)).now;
    }

    /// The topic's view as it stands.
    pub fn view(self: *State, t: []const u8) !View {
        return (try self.beat(t)).view;
    }

    /// The topics whose state this step changed (before ≠ now), in the order first touched.
    pub fn beatChanges(self: *State) ![]BeatChange {
        var out: std.ArrayList(BeatChange) = .empty;
        for (self.beat_log.items) |x| {
            if (x.now.eql(x.before)) continue;
            try out.append(self.arena, .{ .topic = x.topic, .before = x.before, .now = x.now });
        }
        return out.items;
    }

    /// The step's end (engine.zig `emitStates`): `<app>/topic/state/<t>` for each topic whose state
    /// it changed. → how many.
    pub fn emitStates(self: *State) !usize {
        const changes = try self.beatChanges();
        for (changes) |ch| try self.store.emit(self.arena, try stateFact(self.arena, self.app, ch.topic, ch.now));
        return changes.len;
    }

    // ------------------------------------------------------------ the sync summaries (4.1-4.4)

    fn tailFold(tail: *View, txid: [32]u8, outs: []const u32, in: bool) void {
        for (outs) |o| tail.fold(txid, o, in);
    }

    fn blockAt(self: *State, t: []const u8, height: u32) !BlockValue {
        const v = (try self.latest(try names.block(self.arena, self.app, t, height))) orelse return .{ .height = height, .block = null, .count = 0, .xor = zero32 };
        return blockValueOf(v);
    }

    fn putBlockValue(self: *State, t: []const u8, bv: BlockValue) !void {
        const a = self.arena;
        var es: std.ArrayList(cbor.Entry) = .empty;
        try es.append(a, .{ .key = "height", .value = .{ .uint = bv.height } });
        if (bv.count > 0) if (bv.block) |b| try es.append(a, .{ .key = "block", .value = try hexText(a, b) });
        try es.appendSlice(a, &.{
            .{ .key = "count", .value = .{ .uint = bv.count } },
            .{ .key = "xor", .value = .{ .bytes = try a.dupe(u8, if (bv.count > 0) &bv.xor else &zero32) } },
        });
        try self.emit(try names.block(a, self.app, t, bv.height), es.items);
    }

    /// T into t's block value at its place, and into t's mined total; `<app>/mined/<t>/<h10>/<txid>`
    /// {in: true, block, offset}.
    fn foldMined(self: *State, t: []const u8, txid: [32]u8, p: Placed) !void {
        const a = self.arena;
        var bv = try self.blockAt(t, p.height);
        bv.count += 1;
        xorInto(&bv.xor, txid);
        bv.block = p.block;
        try self.putBlockValue(t, bv);
        (try self.topicBeat(t)).now.mined.fold(txid, true);
        try self.emit(try names.mined(a, self.app, t, p.height, txid), &.{
            .{ .key = "in", .value = .{ .boolean = true } },
            .{ .key = "block", .value = try hexText(a, p.block) },
            .{ .key = "offset", .value = .{ .uint = p.offset } },
        });
    }

    /// T out of t's block value at the place it was folded at, and out of t's mined total;
    /// `<app>/mined/<t>/<h10>/<txid>` {in: false}.
    fn unfoldMined(self: *State, t: []const u8, txid: [32]u8, p: Placed) !void {
        var bv = try self.blockAt(t, p.height);
        bv.count -|= 1;
        xorInto(&bv.xor, txid);
        try self.putBlockValue(t, bv);
        (try self.topicBeat(t)).now.mined.fold(txid, false);
        try self.emit(try names.mined(self.arena, self.app, t, p.height, txid), &.{.{ .key = "in", .value = .{ .boolean = false } }});
    }

    /// 4.3 item 1: a change for `txid` in the node's event, before its heard fact is emitted — `was`
    /// its heard fact before (null: none), `now` the change. For each of `topics` that applied it:
    /// un-folded from the block `was` says it was mined in, folded into the block `now` says; its
    /// admitted outputs out of the tail when it becomes mined, into it when it stops being mined (a
    /// reorg's `seen`, which carries no height or block: the un-fold reads `was`, 4.4).
    pub fn refold(self: *State, topics: []const []const u8, txid: [32]u8, was: ?Heard, now: Heard) !void {
        const from: ?Placed = if (was) |w| w.place else null;
        const to = now.place;
        if (from != null and to != null and from.?.eql(to.?)) return;
        if (from == null and to == null) return;
        for (topics) |t| {
            const rec = (try self.appliedRecord(t, txid)) orelse continue;
            const outs = try uintList(self.arena, rec.getArray("outputsToAdmit"));
            if (from) |p| try self.unfoldMined(t, txid, p);
            if (to) |p| try self.foldMined(t, txid, p);
            const b = try self.topicBeat(t);
            if (from == null) tailFold(&b.now.tail, txid, outs, false);
            if (to == null) tailFold(&b.now.tail, txid, outs, true);
        }
    }

    /// The heard fact a change would make, read as the overlay reads its own (`heardOf`).
    pub fn heardOfChange(change: Value) !Heard {
        return heardOfRecord(change) catch error.BadEvent;
    }

    /// The topic's block values (4.1), by height, those folded down to nothing included.
    pub fn blockValues(self: *State, t: []const u8) ![]BlockValue {
        const a = self.arena;
        const prefix = try names.blockPrefix(a, self.app, t);
        const rs = try self.rows(prefix);
        var out: std.ArrayList(BlockValue) = .empty;
        for (rs) |r| {
            if (r.name.len != prefix.len + 10) continue;
            try out.append(a, try blockValueOf(r.record));
        }
        std.mem.sort(BlockValue, out.items, {}, struct {
            fn lt(_: void, x: BlockValue, y: BlockValue) bool {
                return x.height < y.height;
            }
        }.lt);
        return out.items;
    }

    /// The topic's non-empty block values, by height.
    fn filled(self: *State, t: []const u8) ![]BlockValue {
        var out: std.ArrayList(BlockValue) = .empty;
        for (try self.blockValues(t)) |bv| if (bv.count > 0) try out.append(self.arena, bv);
        return out.items;
    }

    /// The heights the topic's non-empty block values span (null: none yet).
    pub fn span(self: *State, t: []const u8) !?Span {
        const vs = try self.filled(t);
        if (vs.len == 0) return null;
        return .{ .genesis = vs[0].height, .tip = vs[vs.len - 1].height };
    }

    /// The topic's totals (4.5): its span, and at each of `heights` (null: the locator's — tip, tip-1,
    /// tip-2, tip-4 … genesis, each taken down to the nearest height with a non-empty block value,
    /// once each, highest first) the count and XOR of its block values at heights ≤ it.
    pub fn totals(self: *State, t: []const u8, heights: ?[]const u32) !struct { span: ?Span, totals: []const Total } {
        const a = self.arena;
        const vs = try self.filled(t);
        const sp: ?Span = if (vs.len == 0) null else .{ .genesis = vs[0].height, .tip = vs[vs.len - 1].height };
        var hs: std.ArrayList(u32) = .empty;
        if (heights) |x| try hs.appendSlice(a, x) else if (sp) |s| {
            for (try locatorHeights(a, s)) |h| {
                var floor: ?u32 = null;
                for (vs) |v| {
                    if (v.height > h) break;
                    floor = v.height;
                }
                const f = floor orelse continue;
                if (hs.items.len > 0 and hs.items[hs.items.len - 1] <= f) continue;
                try hs.append(a, f);
            }
        }
        const out = try a.alloc(Total, hs.items.len);
        for (hs.items, out) |h, *o| {
            o.* = .{ .height = h, .count = 0, .total = zero32 };
            for (vs) |v| {
                if (v.height > h) break;
                o.count += v.count;
                xorInto(&o.total, v.xor);
            }
        }
        return .{ .span = sp, .totals = out };
    }

    /// The topic's transactions folded into its block value at `height` (`<app>/mined/<t>/<h10>/`, the
    /// `in: true` rows), in block order (offset), with the block they name.
    pub fn minedAt(self: *State, t: []const u8, height: u32) !struct { block: ?[32]u8, txids: []const [32]u8 } {
        const a = self.arena;
        const prefix = try names.minedPrefix(a, self.app, t, height);
        const Row = struct { offset: u64, txid: [32]u8, block: [32]u8 };
        var got: std.ArrayList(Row) = .empty;
        for (try self.rows(prefix)) |r| {
            if (!(r.record.getBool("in") orelse false)) continue;
            const txid = txidAfter(r.name, prefix) orelse continue;
            try got.append(a, .{
                .offset = r.record.getUint("offset") orelse return error.BadRecord,
                .txid = txid,
                .block = hdr.fromHex(r.record.getText("block") orelse return error.BadRecord) catch return error.BadRecord,
            });
        }
        std.mem.sort(Row, got.items, {}, struct {
            fn lt(_: void, x: Row, y: Row) bool {
                return x.offset < y.offset;
            }
        }.lt);
        const txids = try a.alloc([32]u8, got.items.len);
        for (got.items, txids) |r, *o| o.* = r.txid;
        return .{ .block = if (got.items.len > 0) got.items[0].block else null, .txids = txids };
    }

    /// The topic's tail as transactions (0.20.0: the sync's `tail` read): those it applied whose heard
    /// fact does not say mined, in admission order — the judgement's `at`, then the txid. The outputs
    /// they admitted are what the state's `tailDigest` folds.
    pub fn tailTxids(self: *State, t: []const u8) ![]const [32]u8 {
        const a = self.arena;
        const prefix = try names.judgedPrefix(a, self.app, t);
        const Item = struct { at: u64, txid: [32]u8 };
        var items: std.ArrayList(Item) = .empty;
        for (try self.rows(prefix)) |r| {
            const txid = txidAfter(r.name, prefix) orelse continue;
            if (!verdictIs(r.record, "applied")) continue;
            if ((try self.chainPlace(txid)) != null) continue;
            try items.append(a, .{ .at = r.record.getUint("at") orelse 0, .txid = txid });
        }
        std.mem.sort(Item, items.items, {}, struct {
            fn lt(_: void, x: Item, y: Item) bool {
                if (x.at != y.at) return x.at < y.at;
                return std.mem.order(u8, &x.txid, &y.txid) == .lt;
            }
        }.lt);
        const out = try a.alloc([32]u8, items.items.len);
        for (items.items, out) |it, *o| o.* = it.txid;
        return out;
    }

    /// The topic's blocks with transactions folded into its block values, from `from` up to `to`, at
    /// most `limit` of them and at most `max_span` heights looked at (from the first height at or
    /// above `from` and its genesis): each block's height, hash, txids in block order (the own mined
    /// facts, 2.8) and a compound BUMP over them (BRC-74, from the node: plan 3.1 item 2). `next`: the
    /// height to go on from (null: none left up to `to`).
    pub const MinedBlock = struct { height: u32, block: [32]u8, txids: []const [32]u8, bump: []const u8 };
    pub fn minedBlocks(self: *State, t: []const u8, from: u32, to: u32, limit: usize, max_span: u32) !struct { blocks: []const MinedBlock, next: ?u32 } {
        const a = self.arena;
        var out: std.ArrayList(MinedBlock) = .empty;
        const vs = try self.filled(t);
        if (vs.len == 0) return .{ .blocks = &.{}, .next = null };
        const start = @max(from, vs[0].height);
        for (vs) |v| {
            if (v.height < start) continue;
            if (v.height > to) break;
            if (out.items.len >= limit) return .{ .blocks = out.items, .next = out.items[out.items.len - 1].height + 1 };
            if (v.height - start >= max_span) return .{ .blocks = out.items, .next = v.height };
            const m = try self.minedAt(t, v.height);
            if (m.txids.len == 0) continue;
            // One BUMP for the block's txids, selected from the node's tree nodes (no merges).
            const ch = try self.chainRead();
            var bumps = ch.bumps();
            for (m.txids) |x| if (try bumps.add(x) != 0) return error.MissingProof; // all of one block
            const path = (try bumps.build())[0];
            for (path.path[0]) |*l| if (l.hash) |hh| for (m.txids) |x| if (std.mem.eql(u8, &hh.bytes, &x)) {
                l.txid = true;
            };
            try out.append(a, .{ .height = v.height, .block = m.block.?, .txids = m.txids, .bump = try path.bytes(a) });
        }
        return .{ .blocks = out.items, .next = null };
    }

    // ------------------------------------------------------------ reads (views)

    /// Who spent an admitted output, as the topic sees it: the node's `spentBy` (plan 3.1 item 3)
    /// joined to the topic's judgement of that spender (whether it retained the coin). Null while it
    /// is unspent (or not admitted).
    pub fn spender(self: *State, t: []const u8, txid: [32]u8, vout: u32) !?struct { txid: [32]u8, retained: bool, judged: bool } {
        const a = self.arena;
        if (!(try self.admittedOut(t, txid, vout))) return null;
        const ch = try self.chainRead();
        const sp = (try ch.spentBy(txid, vout)) orelse return null;
        const rec = (try self.appliedRecord(t, sp)) orelse return .{ .txid = sp, .retained = false, .judged = false };
        const raw = (try ch.txRaw(sp)) orelse return error.BadRecord;
        const tx = try Transaction.parse(a, raw);
        const op = store_mod.outpointKey(txid, vout);
        var retained = false;
        for (rec.getArray("coinsToRetain") orelse &.{}) |x| {
            if (x != .uint or x.uint >= tx.inputs.len) continue;
            const in = tx.inputs[@intCast(x.uint)];
            retained = retained or std.mem.eql(u8, &store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index), &op);
        }
        return .{ .txid = sp, .retained = retained, .judged = true };
    }

    /// An admitted output as a lookup sees it: `record` its transaction's judgement fact.
    pub const Admitted = struct { topic: []const u8, txid: [32]u8, vout: u32, spent: bool, record: Value };

    /// The outputs admitted into a topic: the unspent ones (the node's `spentBy` names no spender),
    /// and the spent ones too with `include_spent`, each group in outpoint order.
    pub fn inTopic(self: *State, t: []const u8, include_spent: bool) ![]Admitted {
        const a = self.arena;
        const prefix = try names.judgedPrefix(a, self.app, t);
        var all: std.ArrayList(Admitted) = .empty;
        for (try self.rows(prefix)) |r| {
            const txid = txidAfter(r.name, prefix) orelse continue;
            if (!verdictIs(r.record, "applied")) continue;
            for (try uintList(a, r.record.getArray("outputsToAdmit"))) |vout| try all.append(a, .{ .topic = t, .txid = txid, .vout = vout, .spent = false, .record = r.record });
        }
        std.mem.sort(Admitted, all.items, {}, struct {
            fn lt(_: void, x: Admitted, y: Admitted) bool {
                return std.mem.order(u8, &store_mod.outpointKey(x.txid, x.vout), &store_mod.outpointKey(y.txid, y.vout)) == .lt;
            }
        }.lt);
        var unspent: std.ArrayList(Admitted) = .empty;
        var spent: std.ArrayList(Admitted) = .empty;
        for (all.items) |x| {
            var o = x;
            o.spent = (try (try self.chainRead()).spentBy(x.txid, x.vout)) != null;
            if (o.spent and !include_spent) continue;
            try (if (o.spent) &spent else &unspent).append(a, o);
        }
        try unspent.appendSlice(a, spent.items);
        return unspent.items;
    }

    /// How `txid` is reachable from what `topics` hold (skein-overlay#4; a want's answer): an output
    /// of it admitted and not taken out by a judgement of the topic (`admitted`), else one admitted
    /// and retained by the topic's judgement of its spender (`retained`), else named ancillary by a
    /// judgement a topic still applies (`ancillary`: that judgement's first admitted output; the first
    /// by topic, then txid). A coin the topic removed does not count; else judged by one of them
    /// (0.14.0). Topics in order, outputs in vout order; null: none of them.
    pub fn holds(self: *State, topics: []const []const u8, txid: [32]u8) !?Held {
        const a = self.arena;
        var retained: ?Held = null;
        for (topics) |t| {
            const rec = (try self.appliedRecord(t, txid)) orelse continue;
            for (try uintList(a, rec.getArray("outputsToAdmit"))) |vout| {
                const held: Held = .{ .txid = txid, .via = .admitted, .topic = t, .outpoint = .{ .txid = txid, .vout = vout } };
                const sp = (try self.spender(t, txid, vout)) orelse return held;
                if (!sp.judged) return held;
                if (sp.retained and retained == null) retained = .{ .txid = txid, .via = .retained, .topic = t, .outpoint = held.outpoint };
            }
        }
        if (retained) |r| return r;
        const prefix = try names.ancillaryPrefix(a, self.app, txid);
        var best: ?Held = null;
        for (try self.rows(prefix)) |r| {
            const rest = r.name[prefix.len..];
            if (rest.len < 66 or rest[rest.len - 65] != '/') continue;
            const t = rest[0 .. rest.len - 65];
            const by = hdr.fromHex(rest[rest.len - 64 ..]) catch continue;
            const x = for (topics) |y| {
                if (eql(u8, y, t)) break y;
            } else continue;
            const rec = (try self.appliedRecord(x, by)) orelse continue;
            const outs = try uintList(a, rec.getArray("outputsToAdmit"));
            if (outs.len == 0) continue;
            const cand: Held = .{ .txid = txid, .via = .ancillary, .topic = x, .outpoint = .{ .txid = by, .vout = outs[0] } };
            if (best == null or firstInKeyOrder(cand, best.?)) best = cand;
        }
        if (best) |b| return b;
        for (topics) |t| if (try self.isApplied(t, txid)) return .{ .txid = txid, .via = .judged, .topic = t, .outpoint = null };
        return null;
    }

    /// The order the ancillary rows were kept in before (topic by length then bytes, then outpoint).
    fn firstInKeyOrder(x: Held, y: Held) bool {
        if (x.topic.len != y.topic.len) return x.topic.len < y.topic.len;
        switch (std.mem.order(u8, x.topic, y.topic)) {
            .lt => return true,
            .gt => return false,
            .eq => {},
        }
        return std.mem.order(u8, &x.outpoint.?.txid, &y.outpoint.?.txid) == .lt;
    }
};

/// The tx CIDs of the transactions a topic named ancillary (skein-overlay#4): each a `bitcoin-tx`
/// block readable here (in a call, the submission's BEEF through its overlay, or held; in a step,
/// kept). One that is not refuses the judgement (`UnknownAncillary`).
pub fn resolveAncillary(a: Allocator, s: Store, txids: []const [32]u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, txids.len);
    for (txids, out) |x, *o| {
        const tc = try a.dupe(u8, &store_mod.hashCid(.tx, x));
        if (s.tryGet(a, tc) == null) return error.UnknownAncillary;
        o.* = tc;
    }
    return out;
}

fn cidValues(a: Allocator, cs: []const []const u8) ![]Value {
    const out = try a.alloc(Value, cs.len);
    for (cs, out) |x, *o| o.* = .{ .cid = x };
    return out;
}

fn ref(a: Allocator, to: []const u8, rel: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "to", .value = .{ .cid = to } },
        .{ .key = "rel", .value = .{ .text = rel } },
    }) };
}

/// An admittance's refs: `admits` its transaction, `mentions` each ancillary one.
fn admittanceRefs(a: Allocator, tx_cid: []const u8, ancillary: []const []const u8) !Value {
    const refs = try a.alloc(Value, 1 + ancillary.len);
    refs[0] = try ref(a, tx_cid, "admits");
    for (ancillary, refs[1..]) |x, *o| o.* = try ref(a, x, "mentions");
    return .{ .array = refs };
}

fn admitsRef(a: Allocator, tx_cid: []const u8) !Value {
    return admittanceRefs(a, tx_cid, &.{});
}

/// Check a topic's instructions against the transaction: output indices in
/// range and distinct, retained coins among the previous coins, ancillary
/// txids distinct.
pub fn check(tx: Transaction, previous: []const u32, ins: Instructions) !void {
    for (ins.ancillary_txids, 0..) |x, i| for (ins.ancillary_txids[0..i]) |y| {
        if (std.mem.eql(u8, &x, &y)) return error.BadInstructions;
    };
    for (ins.outputs_to_admit, 0..) |o, i| {
        if (o >= tx.outputs.len) return error.BadInstructions;
        if (contains(ins.outputs_to_admit[0..i], o)) return error.BadInstructions;
    }
    for (ins.coins_to_retain, 0..) |x, i| {
        if (!contains(previous, x)) return error.BadInstructions;
        if (contains(ins.coins_to_retain[0..i], x)) return error.BadInstructions;
    }
}

/// Whether a topic's instructions take anything: an output admitted, or a
/// previous coin consumed (retained or removed). One that takes nothing
/// records nothing.
pub fn takes(previous: []const u32, ins: Instructions) bool {
    return ins.outputs_to_admit.len > 0 or previous.len > 0;
}

// ---------------------------------------------------------------- a submission's BEEF, decoded once (#50)

/// Whether the BUMP flags this txid as a transaction (not just a sibling hash).
fn flagged(p: merkle.MerklePath, txid: [32]u8) bool {
    if (p.path.len == 0) return false;
    for (p.path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &txid)) return leaf.txid orelse false;
    return false;
}

/// Decode a submitted BEEF (V1, V2 or Atomic: the subject is the Atomic
/// BEEF's, else the last transaction) into records, parsing it once (#50):
/// each transaction put as its `bitcoin-tx` block, each BUMP as the merkle
/// nodes it reveals. Nothing is kept here: in a front-door call the blocks
/// live in the call's overlay. Structure is checked (a BUMP that names a
/// transaction holds it); the transactions are sorted parents-first, a
/// writer's order not refused (skein-sdk `beef.sorted`; only a cycle is);
/// the chain and the scripts are `verifyDecoded`'s.
///
/// The chain stage (2026-11-30, plan B10): the chain app's holdings are not consulted — the chain
/// app records the whole BEEF before the handler, so they no longer tell what the overlay judged.
/// Every raw entry is kept, but one the overlay judged already for every topic in question (`by`,
/// `judgedByAll`: each topic applied or declined it) and not the subject, which is
/// read as its txid-only entry without its block being put (today's cost). Only the BEEF's own
/// txid-only entries are otherwise txid-only. The BUMPs as the BEEF carries them.
pub fn decode(a: Allocator, s: Store, by: ?JudgedBy, bytes: []const u8) !Decoded {
    const parsed = beef_mod.parse(a, bytes) catch return error.InvalidBeef;
    const subject = parsed.subject() orelse return error.InvalidBeef;
    const entry = parsed.find(subject) orelse return error.InvalidBeef;
    if (entry.raw == null) return error.InvalidBeef; // a txid-only subject
    const ordered = beef_mod.sorted(a, parsed) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBeef => return error.NotParentsFirst,
    };
    var b = ordered;
    if (by) |j| {
        var es: ?[]beef_mod.Entry = null;
        for (ordered.entries, 0..) |e, i| {
            if (e.raw == null or std.mem.eql(u8, &e.txid, &subject)) continue;
            if (!(try j.all(e.txid))) continue;
            const xs = es orelse try a.dupe(beef_mod.Entry, ordered.entries);
            es = xs;
            xs[i] = .{ .txid = e.txid, .format = .txid_only };
        }
        if (es) |xs| b.entries = xs;
    }

    var bumps: std.ArrayList(Bump) = .empty;
    var nodes: std.ArrayList(merkle.Node) = .empty;
    const bump_of = try a.alloc(?usize, b.bumps.len);
    for (b.bumps, bump_of) |p, *bi| {
        bi.* = null;
        if (p.path.len == 0) return error.RootMismatch;
        var relevant = false;
        for (p.path[0]) |leaf| {
            const h = leaf.hash orelse continue;
            relevant = relevant or (leaf.txid orelse false) or b.find(h.bytes) != null;
        }
        if (!relevant) continue;
        const rev = merkle.reveal(a, p) catch return error.RootMismatch;
        outer: for (rev.nodes) |n| {
            for (nodes.items) |m| if (std.mem.eql(u8, &m.hash, &n.hash)) continue :outer;
            try nodes.append(a, n);
        }
        bi.* = bumps.items.len;
        try bumps.append(a, .{ .height = p.block_height, .root = rev.root });
    }
    for (nodes.items) |n| try s.putBlock(&merkle.nodeCid(n.hash), &n.bytes);

    var txs: std.ArrayList(DecodedTx) = .empty;
    var proven: std.ArrayList(Proven) = .empty;
    var txid_only: std.ArrayList([32]u8) = .empty;
    for (b.entries) |e| {
        switch (e.format) {
            .txid_only => {
                try txid_only.append(a, e.txid);
                continue;
            },
            .raw_with_bump => {
                const i = e.bump.?;
                if (!beef_mod.bumpHas(b.bumps[i], e.txid)) return error.NotInBump;
                const pos = merkle.positionIn(b.bumps[i], e.txid) orelse return error.NotInBump;
                try proven.append(a, .{ .txid = e.txid, .height = bumps.items[bump_of[i].?].height, .pos = pos });
            },
            .raw => for (b.bumps, bump_of) |p, bi| {
                const i = bi orelse continue;
                if (!flagged(p, e.txid)) continue;
                const pos = merkle.positionIn(p, e.txid) orelse return error.NotInBump;
                try proven.append(a, .{ .txid = e.txid, .height = bumps.items[i].height, .pos = pos });
                break;
            },
        }
        const raw = e.raw.?;
        try s.putBlock(&store_mod.hashCid(.tx, e.txid), raw);
        try txs.append(a, .{ .txid = e.txid, .raw = raw });
    }
    return .{ .subject = subject, .txs = txs.items, .nodes = nodes.items, .bumps = bumps.items, .proven = proven.items, .txid_only = txid_only.items };
}

/// The decoders' "already judged" (plan B10): the overlay's own record of the topics in question.
pub const JudgedBy = struct {
    st: *State,
    topics: []const []const u8,

    pub fn all(self: JudgedBy, txid: [32]u8) !bool {
        return self.st.judgedByAll(self.topics, txid);
    }
};

/// Decoded transactions parents-first (skein-sdk `beef.order`: stable, an order that already holds
/// kept), so that "decoded before it" (`missingParents`, `verifyDecoded`, the walk) means its
/// in-BEEF parents. error.NotParentsFirst: a cycle.
pub fn parentsFirst(a: Allocator, txs: []const DecodedTx) ![]const DecodedTx {
    const entries = try a.alloc(beef_mod.Entry, txs.len);
    for (entries, txs) |*e, t| e.* = .{
        .txid = t.txid,
        .format = .raw,
        .raw = t.raw,
        .tx = Transaction.parse(a, t.raw) catch return error.InvalidBeef,
    };
    const ord = beef_mod.order(a, entries) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBeef => return error.NotParentsFirst,
    };
    const out = try a.alloc(DecodedTx, txs.len);
    for (out, ord) |*o, j| o.* = txs[j];
    return out;
}

/// Whether the decoded BEEF proves `txid` by one of its BUMPs.
pub fn provenIn(d: Decoded, txid: [32]u8) bool {
    return provenAt(d, txid) != null;
}

fn provenAt(d: Decoded, txid: [32]u8) ?u32 {
    for (d.proven) |p| if (std.mem.eql(u8, &p.txid, &txid)) return p.height;
    return null;
}


// ---------------------------------------------------------------- a submission's bytes, kept

/// The bytes of a BEEF that came as bytes (no pointer record: a body framed with off-chain values,
/// a host with no door), put as a raw block (CIDv1 raw, sha2-256) → its CID: what the `applied`
/// records name.
pub fn putRaw(a: Allocator, s: Store, bytes: []const u8) ![]const u8 {
    var cid: [36]u8 = .{ 0x01, 0x55, 0x12, 0x20 } ++ @as([32]u8, undefined);
    std.crypto.hash.sha2.Sha256.hash(bytes, cid[4..36], .{});
    const out = try a.dupe(u8, &cid);
    try s.putBlock(out, bytes);
    return out;
}

// ---------------------------------------------------------------- BEEF out (a view's answer), from the node (plan 3.1 item 1)

/// The Atomic BEEF of a transaction the chain holds: its ancestry back to proven transactions.
pub fn beefFor(ch: *Chain, txid: [32]u8) ![]const u8 {
    return (try ch.beefOf(txid)) orelse error.UnknownTransaction;
}

/// One BEEF (V2, not atomic) of several transactions the chain holds, with their ancestry back to
/// proven ones: an aggregated lookup answer's.
pub fn beefOfMany(ch: *Chain, txids: []const [32]u8) ![]const u8 {
    var acc = BeefAcc{ .ch = ch, .bumps = ch.bumps() };
    for (txids) |t| try acc.visit(t);
    const paths = try acc.bumps.build();
    c.state.flagLeaves(acc.entries.items, paths);
    return beef_mod.serialize(ch.arena, .{ .version = beef_mod.V2, .bumps = paths, .entries = acc.entries.items });
}

/// The ancestry walk: proven transactions noted by block (their BUMPs built after, one per block,
/// selected from the chain's tree nodes: no merges), unproven ones over their parents, parents first.
const BeefAcc = struct {
    ch: *Chain,
    entries: std.ArrayList(beef_mod.Entry) = .empty,
    bumps: Chain.Bumps,

    fn visit(acc: *BeefAcc, txid: [32]u8) anyerror!void {
        const a = acc.ch.arena;
        for (acc.entries.items) |e| if (std.mem.eql(u8, &e.txid, &txid)) return;
        const raw = (try acc.ch.txRaw(txid)) orelse return error.MissingAncestor;
        const tx = try Transaction.parse(a, raw);
        if ((try acc.ch.status(txid)) == .proven) {
            const idx = try acc.bumps.add(txid);
            try acc.entries.append(a, .{ .txid = txid, .format = .raw_with_bump, .bump = idx, .raw = raw, .tx = tx });
            return;
        }
        for (tx.inputs) |in| try acc.visit(in.previous_outpoint.txid.bytes);
        try acc.entries.append(a, .{ .txid = txid, .format = .raw, .raw = raw, .tx = tx });
    }
};
