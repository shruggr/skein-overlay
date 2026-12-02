//! The overlay natively (#36, #50; re-split by skein #79; step 1, WP-O1), as the engine runs it,
//! with the install's chain node standing in (`Node`: skein-chain WP-C1's register and its events,
//! through the SDK's chain state over the node's own set and the host chain's set). A registration
//! (`take`) is the node recording the BEEF, its fan-out telling this instance what moved, then the
//! register handler's event listing the transactions newly watched; a later word of the node
//! (`chainStatus`, a proof, a reorg) reaches the overlay as one event (`hear`, `answer`). Every event
//! is delivered as the kernel does (WP-K4): its blocks into the instance's own set, then the
//! callback's step (`submit.heard`) over a STEP's state — the instance's own blocks and the host
//! chain's headers only, no chain state, no edges. The gate `overlay.admits` (WP-O2: lenient) and the
//! reads run over the node's chain state at the root the `chain` import would give (`state.openRead`,
//! unlogged); the answer reads `submitted` / `synced` over the overlay's own records. The tm_demo topic and the ls_demo lookup service are
//! called through a dispatch table in place of the VM's `call`; the facts and the launched re-judge
//! steps are recorded. Checked: the topic runs once per (topic, transaction), at the first event
//! naming it; later events align (placed, unwound, admitted again); undecided transactions wait in
//! the overlay's own list and are released when their source is admitted; the view digest and the
//! anchors from the overlay's own records; ls_demo answers from its own map with BEEF that verifies;
//! the configuration (the app record at `<app>/app`, the genesis defaults without one).
const std = @import("std");
const c = @import("chain");
const topic = @import("topic");
const lookup = @import("lookup");
const demo = @import("src/topic_demo.zig");
const chain_demo = @import("src/topic_chain_demo.zig");
const ls = @import("src/lookup_demo.zig");
const state = @import("src/state.zig");
const submit = @import("src/submit.zig");
const config = @import("src/config.zig");
const topics_mod = @import("src/topics.zig");
const calls = @import("src/calls.zig");
const routes = @import("src/routes.zig");
const configured = @import("src/configured.zig");
const registry = @import("src/registry.zig");

const bsvz = c.bsvz;
const beef = c.beef;
const hdr = c.header;
const cbor = c.cbor;
const Value = cbor.Value;
const Store = c.store.Store;
const Chain = c.state.State;
const Allocator = std.mem.Allocator;


fn mine(prev: [32]u8, root: [32]u8, time: u32) [80]u8 {
    var h = hdr.Header{ .version = 1, .prev_hash = prev, .merkle_root = root, .time = time, .bits = 0x207fffff, .nonce = 0 };
    while (true) : (h.nonce += 1) {
        const raw = h.serialize();
        if (hdr.powOk(&raw)) return raw;
    }
}

fn soloPath(a: Allocator, height: u32, txid: [32]u8) ![]const u8 {
    var path: std.ArrayList(u8) = .empty;
    if (height < 0xfd) try path.append(a, @intCast(height)) else {
        try path.append(a, 0xfd);
        try path.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u16, @intCast(height))));
    }
    try path.appendSlice(a, &.{ 0x01, 0x01, 0x00, 0x02 });
    try path.appendSlice(a, &txid);
    return path.items;
}

fn identityKey(priv: [32]u8) ![33]u8 {
    return (try (try bsvz.primitives.ec.PrivateKey.fromBytes(priv)).publicKey()).toCompressedSec1();
}

fn p2pkhOf(pubkey: [33]u8) [25]u8 {
    var s: [25]u8 = undefined;
    s[0..3].* = .{ 0x76, 0xa9, 0x14 };
    s[3..23].* = bsvz.crypto.hash.hash160(&pubkey).bytes;
    s[23..25].* = .{ 0x88, 0xac };
    return s;
}

const Spent = struct { tx: bsvz.transaction.Transaction, raw: []const u8, txid: [32]u8 };

fn spend(a: Allocator, src: *const bsvz.transaction.Transaction, vout: u32, outs: []const struct { u64, []const u8 }, priv: [32]u8) !Spent {
    var b = bsvz.transaction.Builder.init(a);
    try b.addInputFromTx(src, vout);
    for (outs) |o| try b.addOutput(.{ .satoshis = @intCast(o[0]), .locking_script = bsvz.script.Script.init(try a.dupe(u8, o[1])) });
    var tx = try b.build();
    const prev = src.outputs[vout];
    const sp = bsvz.transaction.templates.p2pkh_spend;
    const u = try sp.signAndBuildUnlockingScript(a, &tx, 0, prev.locking_script, prev.satoshis, try bsvz.crypto.PrivateKey.fromBytes(priv), sp.default_scope);
    @constCast(tx.inputs)[0].unlocking_script = u;
    const raw = try tx.serialize(a);
    return .{ .tx = tx, .raw = raw, .txid = beef.txidOf(raw) };
}

fn atomic(a: Allocator, t: Spent) ![]const u8 {
    const e = try a.dupe(beef.Entry, &.{.{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx }});
    return beef.serialize(a, .{ .version = beef.V2, .atomic = t.txid, .bumps = &.{}, .entries = e });
}

/// A funding transaction (outputs of 10 000 sats to `p2pkh`), mined alone at height 1 of a regtest chain.
const Fund = struct { tx: bsvz.transaction.Transaction, raw: []const u8, txid: [32]u8, h1: [80]u8, entry: beef.Entry, bumps: []bsvz.spv.MerklePath };

fn fund(a: Allocator, seed: u8, n: u8, p2pkh: []const u8) !Fund {
    var raw: std.ArrayList(u8) = .empty;
    try raw.appendSlice(a, &.{ 1, 0, 0, 0, 1 });
    try raw.appendSlice(a, &(.{seed} ** 32));
    try raw.appendSlice(a, &.{ 0, 0, 0, 0, 1, 0x51, 0xff, 0xff, 0xff, 0xff, n });
    for (0..n) |_| {
        var sats: [8]u8 = undefined;
        std.mem.writeInt(u64, &sats, 10_000, .little);
        try raw.appendSlice(a, &sats);
        try raw.append(a, @intCast(p2pkh.len));
        try raw.appendSlice(a, p2pkh);
    }
    try raw.appendSlice(a, &.{ 0, 0, 0, 0 });
    const tx = try bsvz.transaction.Transaction.parse(a, raw.items);
    const txid = beef.txidOf(raw.items);
    const h1 = mine(hdr.hash(&c.chain.Network.regtest.genesis()), txid, 1_700_000_600);
    const bumps = try a.dupe(bsvz.spv.MerklePath, &.{try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, txid))});
    return .{ .tx = tx, .raw = raw.items, .txid = txid, .h1 = h1, .entry = .{ .txid = txid, .format = .raw_with_bump, .bump = 0, .raw = raw.items, .tx = tx }, .bumps = bumps };
}

fn withFund(a: Allocator, f: Fund, t: Spent) ![]const u8 {
    return beef.serialize(a, .{ .version = beef.V2, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{ f.entry, .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx } }) });
}

/// The front-door call's world: reads fall through to the store; what is put stays here.
const Overlay = struct {
    inner: Store,
    blocks: std.StringHashMapUnmanaged([]const u8) = .empty,
    arena: Allocator,

    fn store(self: *Overlay) Store {
        return .{ .ptr = self, .getFn = get, .putFn = put, .putBlockFn = putBlock, .keepFn = keep, .edgesFn = edges };
    }
    fn get(ptr: *anyopaque, a: Allocator, cid: []const u8) anyerror![]const u8 {
        const self: *Overlay = @ptrCast(@alignCast(ptr));
        if (self.blocks.get(cid)) |b| return a.dupe(u8, b);
        return self.inner.get(a, cid);
    }
    fn put(ptr: *anyopaque, a: Allocator, bytes: []const u8) anyerror![]const u8 {
        const self: *Overlay = @ptrCast(@alignCast(ptr));
        const canon = try cbor.encode(self.arena, try cbor.decode(self.arena, bytes));
        const cid = cbor.cidOf(canon);
        try self.blocks.put(self.arena, try self.arena.dupe(u8, &cid), canon);
        return a.dupe(u8, &cid);
    }
    fn putBlock(ptr: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const self: *Overlay = @ptrCast(@alignCast(ptr));
        if (c.store.bitcoinHash(cid)) |h| if (!std.mem.eql(u8, &h, &c.store.dblSha256(bytes))) return error.HashMismatch;
        try self.blocks.put(self.arena, try self.arena.dupe(u8, cid), try self.arena.dupe(u8, bytes));
    }
    fn keep(_: *anyopaque, _: []const u8) anyerror!void {
        return error.ReadOnly; // a call keeps nothing
    }
    fn edges(ptr: *anyopaque, a: Allocator, to: []const u8, rel: ?[]const u8) anyerror![]const c.store.Edge {
        const self: *Overlay = @ptrCast(@alignCast(ptr));
        return self.inner.edges(a, to, rel);
    }
};

/// A store id's read gate (step1-plan A2), natively: its own blocks, then — reads only — the sets
/// under it, in order; puts and keeps go to its own. `edges`: its own's (`with_edges`), else none at
/// all (`NoEdges`: a step of the overlay reads no edges, WP-O1).
const Layered = struct {
    own: Store,
    under: []const Store,
    with_edges: bool,

    fn store(self: *Layered) Store {
        return .{ .ptr = self, .getFn = get, .putFn = put, .putBlockFn = putBlock, .keepFn = keep, .edgesFn = if (self.with_edges) edges else null };
    }
    fn get(ptr: *anyopaque, a: Allocator, cid: []const u8) anyerror![]const u8 {
        const self: *Layered = @ptrCast(@alignCast(ptr));
        if (self.own.tryGet(a, cid)) |b| return b;
        for (self.under) |u| if (u.tryGet(a, cid)) |b| return b;
        return error.NotFound;
    }
    fn put(ptr: *anyopaque, a: Allocator, bytes: []const u8) anyerror![]const u8 {
        const self: *Layered = @ptrCast(@alignCast(ptr));
        return self.own.put(a, bytes);
    }
    fn putBlock(ptr: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const self: *Layered = @ptrCast(@alignCast(ptr));
        return self.own.putBlock(cid, bytes);
    }
    fn keep(ptr: *anyopaque, cid: []const u8) anyerror!void {
        const self: *Layered = @ptrCast(@alignCast(ptr));
        return self.own.keep(cid);
    }
    fn edges(ptr: *anyopaque, a: Allocator, to: []const u8, rel: ?[]const u8) anyerror![]const c.store.Edge {
        const self: *Layered = @ptrCast(@alignCast(ptr));
        return self.own.edges(a, to, rel);
    }
};

/// The step's wire, recorded: the facts emitted, the re-judge steps launched (skein next, SPEC 7;
/// WP-O1: each with the header map root its launching step was given).
const FakeWire = struct {
    a: Allocator,
    /// The facts emitted (0.24.0).
    facts: std.ArrayList(Value) = .empty,
    /// skein next: the re-judge steps launched, their txids in order (a test runs each as its own step).
    launches: std.ArrayList([32]u8) = .empty,
    /// Each launch's `headers` (WP-O1), beside `launches`.
    launch_headers: std.ArrayList(?[]const u8) = .empty,

    fn emit(ctx: *anyopaque, _: Allocator, ev: Value) anyerror!void {
        const self: *FakeWire = @ptrCast(@alignCast(ctx));
        try self.facts.append(self.a, ev);
    }
    fn launch(ctx: *anyopaque, _: Allocator, args: Value) anyerror!void {
        const self: *FakeWire = @ptrCast(@alignCast(ctx));
        try std.testing.expectEqualStrings(submit.rejudge_fn, args.getText("fn").?);
        try self.launches.append(self.a, try hdr.fromHex(args.getText("txid").?));
        try self.launch_headers.append(self.a, if (args.getCid("headers")) |h| try self.a.dupe(u8, h) else null);
    }
    fn wire(self: *FakeWire) submit.Wire {
        return .{ .ctx = self, .emitFn = emit, .launchFn = launch };
    }
    /// The facts emitted under `name` (each fact's record).
    fn factsNamed(self: *FakeWire, name: []const u8) []const Value {
        var out: std.ArrayList(Value) = .empty;
        for (self.facts.items) |f| if (std.mem.eql(u8, f.getText("event").?, name)) out.append(self.a, f) catch unreachable;
        return out.items;
    }
    /// The verdicts emitted about `txid` (`overlay/topic/tx/<txid>`), oldest first.
    fn verdicts(self: *FakeWire, txid: [32]u8) []const []const u8 {
        const name = submit.topicTxName(self.a, "overlay", txid) catch unreachable;
        var out: std.ArrayList([]const u8) = .empty;
        for (self.factsNamed(name)) |f| out.append(self.a, f.getText("verdict").?) catch unreachable;
        return out.items;
    }
};

/// What a registration's callback came to for the BEEF's subject (WP-O1; the test's reading of the
/// overlay's own records after the node's events were heard): admitted (a topic applied it and took
/// something), undecided (marked here), repeated (the node sent nothing new: ERR_KNOWN), rejected.
const Outcome = enum { admitted, undecided, repeated, rejected };

const Taken = struct {
    txid: [32]u8,
    outcome: Outcome,
    /// What the last callback did (the new-watch event's, else the fan-out's).
    stepped: submit.Stepped,
    /// The subject's context record (its `pending` record's `event`), if any.
    submission: ?[]const u8 = null,
};

/// The install's chain node, standing in (skein-chain WP-C1 as built), natively: its own set (the
/// node's chain state, through the SDK) over the host chain's set (`host/chain`: the header chain,
/// the 11-30 holder). One watcher, this instance (`ov/overlay/chain`): the txids it watches, in the
/// order watched, and what it was last told of each (a change that restates nothing is not told).
const Node = struct {
    a: Allocator,
    ms: *c.store.MemStore,
    hc: *c.store.MemStore,
    lay: *Layered,
    root: ?[]const u8 = null,
    host: ?[]const u8 = null,
    now: i64 = 1000,
    /// The store the node's chain state is loaded over (a counting one in a test; else `lay`).
    chain_store: ?Store = null,
    watched: std.ArrayList([32]u8) = .empty,
    told: std.ArrayList([]const u8) = .empty,

    fn init(a: Allocator) !Node {
        const ms = try a.create(c.store.MemStore);
        ms.* = c.store.MemStore.init(a);
        const hc = try a.create(c.store.MemStore);
        hc.* = c.store.MemStore.init(a);
        const lay = try a.create(Layered);
        lay.* = .{ .own = ms.store(), .under = try a.dupe(Store, &.{hc.store()}), .with_edges = true };
        return .{ .a = a, .ms = ms, .hc = hc, .lay = lay };
    }
    fn store(self: *Node) Store {
        return self.lay.store();
    }
    fn chain(self: *Node) !Chain {
        var ch = try Chain.load(self.a, self.chain_store orelse self.store(), self.root, .regtest);
        ch.now = self.now;
        return ch;
    }
    /// The node state's `headers` map root (the event's `headers`).
    fn headersRoot(self: *Node) !?[]const u8 {
        var ch = try self.chain();
        return ch.map("headers").root;
    }
    /// Headers taken by the host chain, then the node points at them (A4 (g): the `chain` pointer event).
    fn headers(self: *Node, raws: []const []const u8) !void {
        var h = try c.host.Host.open(self.a, self.hc.store(), self.host, .regtest);
        _ = try h.add(raws);
        self.host = (try h.save()).?;
        var ch = try self.chain();
        _ = try ch.pointAt(self.host.?);
        self.root = try ch.save();
    }
    /// What the node says of `txid` now, as a change of its event (C1's `changeOf`), `was` the last
    /// told: mined (height, block, offset), rejected (reason, by), pending — or seen (reorged) when it
    /// was told mined and is no longer.
    fn changeOf(self: *Node, ch: *Chain, txid: [32]u8, was: ?Value) !Value {
        const a = self.a;
        var es: std.ArrayList(cbor.Entry) = .empty;
        try es.appendSlice(a, &.{
            .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &hdr.toHex(txid)) } },
            .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, txid)) } },
        });
        switch (try ch.status(txid)) {
            .proven => {
                const r = (try ch.proofRecord(txid)).?;
                const block = c.store.bitcoinHash(r.block).?;
                try es.appendSlice(a, &.{
                    .{ .key = "status", .value = .{ .text = "mined" } },
                    .{ .key = "height", .value = .{ .uint = (try ch.chain().heightOf(block)).? } },
                    .{ .key = "block", .value = .{ .text = try a.dupe(u8, &hdr.toHex(block)) } },
                    .{ .key = "offset", .value = .{ .uint = r.pos.offset } },
                });
            },
            .rejected => {
                const rj = try ch.rejectionOf(txid);
                try es.appendSlice(a, &.{
                    .{ .key = "status", .value = .{ .text = "rejected" } },
                    .{ .key = "reason", .value = .{ .text = if (rj) |x| (if (x.reason.len > 0) x.reason else "rejected") else "rejected" } },
                });
                if (rj) |x| if (x.by) |b| try es.append(a, .{ .key = "by", .value = .{ .text = try a.dupe(u8, &hdr.toHex(b)) } });
            },
            .unproven => if (was != null and std.mem.eql(u8, was.?.getText("status").?, "mined"))
                try es.appendSlice(a, &.{
                    .{ .key = "status", .value = .{ .text = "seen" } },
                    .{ .key = "reason", .value = .{ .text = "reorged" } },
                })
            else
                try es.append(a, .{ .key = "status", .value = .{ .text = "pending" } }),
        }
        return .{ .map = es.items };
    }
    fn toldOf(self: *Node, txid: [32]u8) ?usize {
        for (self.watched.items, 0..) |w, i| if (std.mem.eql(u8, &w, &txid)) return i;
        return null;
    }
    /// The changes since last told, for every watched transaction whose status moved (the fan-out).
    fn moved(self: *Node) ![]Value {
        var out: std.ArrayList(Value) = .empty;
        var ch = try self.chain();
        for (self.watched.items, 0..) |t, i| {
            const was = try cbor.decode(self.a, self.told.items[i]);
            const now = try self.changeOf(&ch, t, was);
            const enc = try cbor.encode(self.a, now);
            if (std.mem.eql(u8, enc, self.told.items[i])) continue;
            self.told.items[i] = enc;
            try out.append(self.a, now);
        }
        return out.items;
    }
    /// Watch `txids` (those not watched yet; parents first): their changes now, for the register's event.
    fn watch(self: *Node, txids: []const [32]u8) ![]Value {
        var out: std.ArrayList(Value) = .empty;
        var ch = try self.chain();
        for (txids) |t| {
            if (self.toldOf(t) != null) continue;
            const now = try self.changeOf(&ch, t, null);
            try self.watched.append(self.a, t);
            try self.told.append(self.a, try cbor.encode(self.a, now));
            try out.append(self.a, now);
        }
        return out.items;
    }
    /// The node's event record to this watcher (C1's, with the kernel's `kind` and `app`).
    fn event(self: *Node, changes: []const Value) !Value {
        const a = self.a;
        var blocks: std.ArrayList(Value) = .empty;
        each: for (changes) |ch| {
            const t = ch.getCid("tx").?;
            for (blocks.items) |b| if (std.mem.eql(u8, b.cid, t)) continue :each;
            try blocks.append(a, .{ .cid = t });
        }
        const hr = try self.headersRoot();
        return .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "event" } },
            .{ .key = "app", .value = .{ .text = "chain" } },
            .{ .key = "event", .value = .{ .text = "chain/watch/ov/overlay/chain" } },
            .{ .key = "watcher", .value = .{ .text = "ov" } },
            .{ .key = "callback", .value = .{ .text = "overlay/chain" } },
            .{ .key = "node", .value = .{ .cid = self.root.? } },
            .{ .key = "headers", .value = if (hr) |h| .{ .cid = h } else .null },
            .{ .key = "changes", .value = .{ .array = try a.dupe(Value, changes) } },
            .{ .key = "blocks", .value = .{ .array = blocks.items } },
        }) };
    }
};

/// An instance, natively: the overlay's own store (the instance's set: what the node's events
/// carried and what its steps put), its heads `overlay/state` and `overlay/ls_demo`, the config, the
/// programs behind the `call`s, and the install's chain node (`Node`). A step's store reads its own
/// blocks then the host chain's (the header exception), with no edges and no chain state; a read's
/// and a check's reads also the node's (an unlogged read).
const Instance = struct {
    a: Allocator,
    ms: *c.store.MemStore,
    current: Store,
    node: Node,
    step_lay: *Layered,
    read_lay: *Layered,
    ov_root: ?[]const u8 = null,
    ls_state: ?[]const u8 = null,
    in: Value,
    now: i64 = 1000,
    topic_prog: []const u8,
    lookup_prog: []const u8,
    /// The topics a submission requests (X-Topics, or the gossip message's).
    topics: []const []const u8 = &.{"tm_demo"},
    /// How the topic program judges: tm_demo's identify, or it naming ancillary txids (skein-overlay#4).
    /// `.pair` (WP-O3): the topic named in the call picks the rule — tm_chain_demo's for
    /// `tm_chain_demo`, tm_demo's shipped one for any other — so one instance serves both demo topics.
    identify_: enum { demo, funding, unknown, strict, chain, pair } = .demo,
    calls_: std.StringHashMapUnmanaged(usize) = .empty,
    /// Transactions a proof linked in a registration whose chain-app `proof` step (skein-sdk 0.21.0
    /// `settleProven`: double spends, inputs' spent, the broadcast) has not run.
    unsettled: std.ArrayList([32]u8) = .empty,
    /// The arguments of the lookup's `rejected` hook calls, in order (0.26.0: `givenBack`).
    rejected_args: std.ArrayList(Value) = .empty,
    wire_: *FakeWire,
    /// The view changes (0.12.0) and lookup beats of the last step.
    view_changes: []const state.BeatChange = &.{},
    lookup_beats: []const state.LookupBeat = &.{},
    /// A lookup built for the 0.20.4 contract: its answer still hands back `events` (0.27.0 refuses it).
    old_contract: bool = false,
    /// The lookup program's spec the dispatch table runs (ls_demo's unless a test sets another).
    ls_spec: lookup.Spec = ls.spec,
    /// The node's registrations (the chain stage at the node): each BEEF's subject, in order.
    recorded: std.ArrayList([32]u8) = .empty,
    /// The node's events this instance heard, in order (their records).
    heard_events: std.ArrayList(Value) = .empty,

    fn init(a: Allocator, ms: *c.store.MemStore) !Instance {
        const tp = try a.dupe(u8, &cbor.cidOf("topic-demo"));
        const lp = try a.dupe(u8, &cbor.cidOf("lookup-demo"));
        const in: Value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "defaults", .value = .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "walletNetwork", .value = .{ .text = "regtest" } },
                .{ .key = "overlayTopics", .value = .{ .text = "{\"tm_demo\":\"topic-demo\"}" } },
                .{ .key = "overlayLookups", .value = .{ .text = "{\"ls_demo\":{\"program\":\"lookup-demo\",\"topics\":[\"tm_demo\"]}}" } },
            }) } },
            .{ .key = "programs", .value = .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "lookup-demo", .value = .{ .cid = lp } },
                .{ .key = "topic-demo", .value = .{ .cid = tp } },
            }) } },
            .{ .key = "app", .value = .{ .text = "overlay" } },
        }) };
        const wire_ = try a.create(FakeWire);
        wire_.* = .{ .a = a };
        const node = try Node.init(a);
        const step_lay = try a.create(Layered);
        step_lay.* = .{ .own = ms.store(), .under = try a.dupe(Store, &.{node.hc.store()}), .with_edges = false };
        const read_lay = try a.create(Layered);
        read_lay.* = .{ .own = ms.store(), .under = try a.dupe(Store, &.{ node.ms.store(), node.hc.store() }), .with_edges = false };
        return .{ .a = a, .ms = ms, .current = ms.store(), .node = node, .step_lay = step_lay, .read_lay = read_lay, .in = in, .topic_prog = tp, .lookup_prog = lp, .wire_ = wire_ };
    }

    /// A step's store (WP-O1): the instance's own blocks, then the host chain's; no edges.
    fn stepStore(self: *Instance) Store {
        return self.step_lay.store();
    }
    /// A read's (or a check's) store: own, then the node's, then the host chain's.
    fn readStore(self: *Instance) Store {
        return self.read_lay.store();
    }

    fn callImpl(ctx: *anyopaque, a: Allocator, program: []const u8, func: []const u8, arg: Value) anyerror!Value {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        const gop = try self.calls_.getOrPut(self.a, try self.a.dupe(u8, func));
        if (!gop.found_existing) gop.value_ptr.* = 0;
        gop.value_ptr.* += 1;
        if (std.mem.eql(u8, program, self.topic_prog)) {
            if (!std.mem.eql(u8, func, "identify")) return error.UnknownFunction;
            return switch (self.identify_) {
                .demo => topic.judge(a, self.current, demo.identify, arg),
                .funding => topic.judge(a, self.current, fundingIdentify, arg),
                .unknown => topic.judge(a, self.current, unknownIdentify, arg),
                .strict => topic.judge(a, self.current, demo.identifyStrict, arg),
                .chain => topic.judge(a, self.current, chain_demo.identify, arg),
                .pair => if (std.mem.eql(u8, arg.getText("topic") orelse "", "tm_chain_demo")) topic.judge(a, self.current, chain_demo.identify, arg) else topic.judge(a, self.current, demo.identify, arg),
            };
        }
        if (std.mem.eql(u8, program, self.lookup_prog)) {
            try std.testing.expectEqualStrings("overlay", arg.getText("app").?);
            if (std.mem.eql(u8, func, "rejected")) try self.rejected_args.append(self.a, arg);
            const h = try lookup.handleWith(a, self.ls_spec, self.current, .regtest, self.ls_state, self.node.root, func, arg, self.kernelOf());
            if (h.state) |sc| self.ls_state = sc;
            if (self.old_contract and !std.mem.eql(u8, func, "lookup") and !std.mem.eql(u8, func, "beat")) return .{ .map = try std.mem.concat(a, cbor.Entry, &.{ h.answer.map, &.{.{ .key = "events", .value = .{ .array = &.{} } }} }) };
            return h.answer;
        }
        return error.UnknownProgram;
    }
    /// A failed call's text, as the VM's caller reads the callee's last stderr line: a topic's
    /// `MissingParents` line (0.19.0), else nothing (the error's name).
    fn errorImpl(ctx: *anyopaque) []const u8 {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        return std.mem.concat(self.a, u8, &.{ "call topic-demo.identify: topic: ", topic.missingText(self.a, topic.lastNeeds()) catch return "" }) catch "";
    }
    /// The kernel a lookup raises and reads its events with (0.27.0), natively: its facts join the
    /// step's (the FakeWire's, in order); a read sees every fact so far (as skein 0.8.0's own-step read).
    fn kernelOf(self: *Instance) lookup.Kernel {
        return .{ .ctx = self, .emitFn = kEmit, .eventsFn = kEvents };
    }
    fn kEmit(ctx: *anyopaque, _: Allocator, ev: Value) anyerror!void {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        try self.wire_.facts.append(self.a, ev);
    }
    fn kEvents(ctx: *anyopaque, a: Allocator, q: Value) anyerror!Value {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        const name = q.getText("name") orelse return error.BadQuery;
        var out: std.ArrayList(Value) = .empty;
        for (self.wire_.facts.items) |f| if (std.mem.eql(u8, f.getText("event") orelse "", name)) try out.append(a, try mapOf(a, &.{
            .{ .key = "name", .value = .{ .text = name } },
            .{ .key = "record", .value = f },
        }));
        if ((q.getBool("latest") orelse false) and out.items.len > 1) return .{ .array = out.items[out.items.len - 1 ..] };
        return .{ .array = out.items };
    }
    fn caller(self: *Instance) calls.Caller {
        return .{ .ctx = self, .callFn = callImpl, .errorFn = errorImpl };
    }
    fn count(self: *Instance, func: []const u8) usize {
        return self.calls_.get(func) orelse 0;
    }

    // ------------------------------------------------ the node, standing in

    fn chain(self: *Instance) !Chain {
        self.node.now = self.now;
        return self.node.chain();
    }
    fn headers(self: *Instance, raws: []const []const u8) !void {
        try self.node.headers(raws);
    }
    /// The node takes a BEEF from elsewhere (another instance's registration, or what this one never
    /// watches): → the subject's status. A proof it saves is settled by the chain app's `proof` step
    /// (skein-sdk 0.21.0), run here right after. Nothing is told to this instance.
    fn ingest(self: *Instance, bytes: []const u8) !c.state.Status {
        var ch = try self.chain();
        const got = try ch.ingest(bytes);
        for (ch.linked.items) |l| try ch.settleProven(l.txid);
        self.node.root = try ch.save();
        return got.status;
    }
    /// A status (or a proof, "MINED" with its path) reaching the node, and (skein-sdk 0.21.0) the chain
    /// app's `proof` step for what the path linked. Its watchers are told by `hear`.
    fn chainStatus(self: *Instance, txid: [32]u8, tx_status: []const u8, path: ?[]const u8) !Chain.Outcome {
        var ch = try self.chain();
        const o = try ch.applyStatus(txid, tx_status, path);
        for (ch.linked.items) |l| try ch.settleProven(l.txid);
        self.node.root = try ch.save();
        return o;
    }
    /// The chain app's `proof` steps (skein-sdk 0.21.0) for what a registration's proof linked.
    fn chainSettle(self: *Instance) !void {
        var ch = try self.chain();
        for (self.unsettled.items) |t| try ch.settleProven(t);
        self.unsettled.clearRetainingCapacity();
        self.node.root = try ch.save();
    }

    // ------------------------------------------------ the overlay

    /// The public row's check `overlay.admits`, the lenient gate (WP-O2; a call over a write cache of
    /// its own, dropped afterwards): the overlay's own records only (WP-O3: no chain state — a chain
    /// read in the gate fails `NoChainInStep`). null: it passes; else why not.
    fn admits(self: *Instance, bytes: []const u8) !?[]const u8 {
        return switch (try self.gateOf(.{ .bytes = bytes })) {
            .pass => null,
            .refused => |r| r.reason,
        };
    }
    /// The gate over a request body as the check is handed it (WP-O3, routes `loadOwn`): the overlay's
    /// own state, no chain state; its store the check's (own, then the node's set, then the host chain's).
    fn gateOf(self: *Instance, body: Value) !submit.Gate {
        return self.gateIn(body, self.readStore());
    }
    /// The gate over a store of the caller's choosing (WP-O3: one holding nothing of the node).
    fn gateIn(self: *Instance, body: Value, under: Store) !submit.Gate {
        var ovl = Overlay{ .inner = under, .arena = self.a };
        self.current = ovl.store();
        defer self.current = self.ms.store();
        var st = try state.State.load(self.a, ovl.store(), self.ov_root, null);
        st.now = self.now;
        return submit.gate(self.a, self.caller(), &st, self.in, body);
    }
    /// The served topics' judgement of a BEEF against the state as it stands (read only, as the check).
    fn judgeOf(self: *Instance, bytes: []const u8) !submit.Walked {
        var ovl = Overlay{ .inner = self.readStore(), .arena = self.a };
        self.current = ovl.store();
        defer self.current = self.ms.store();
        var st = try state.State.load(self.a, ovl.store(), self.ov_root, null);
        st.now = self.now;
        const d = try submit.decodeBytes(self.a, &st, self.topics, bytes);
        return submit.judgeDecoded(self.a, self.caller(), &st, self.in, d, self.topics);
    }

    /// A step's context over the step's state.
    fn cx(self: *Instance, st: *state.State) !submit.Ctx {
        return .{ .a = self.a, .caller = self.caller(), .wire = self.wire_.wire(), .st = st, .in = self.in };
    }
    /// A STEP's state (WP-O1, engine_vm `loadStep`): the instance's own, no chain state (a chain read
    /// fails `NoChainInStep`), no edges, the header map at `headers`.
    fn stepLoad(self: *Instance, hroot: ?[]const u8) !state.State {
        self.current = self.stepStore();
        var st = try state.State.load(self.a, self.current, self.ov_root, null);
        try st.useHeaders(hroot, .regtest);
        st.now = self.now;
        return st;
    }
    /// A READ's state (an unlogged read, the test's assertions): over the node's chain state.
    fn load(self: *Instance) !state.State {
        self.current = self.ms.store();
        var st = try state.openRead(self.a, self.readStore(), self.ov_root, self.node.root, .regtest);
        st.now = self.now;
        return st;
    }

    /// The node's event delivered (WP-K4 / H7, standing in): its blocks copied from the node's set into
    /// the instance's, the record put (the kernel's), then the callback's step (`submit.heard`) over a
    /// step's state at the event's headers root. → what the step did.
    fn deliver(self: *Instance, changes: []const Value) !submit.Stepped {
        const rec = try self.node.event(changes);
        for (rec.getArray("blocks").?) |b| try self.ms.store().putBlock(b.cid, try self.node.store().get(self.a, b.cid));
        _ = try self.ms.store().putValue(self.a, rec);
        try self.heard_events.append(self.a, rec);
        var st = try self.stepLoad(rec.getCid("headers"));
        const done = try submit.heard(try self.cx(&st), rec);
        self.view_changes = try st.beatChanges();
        self.lookup_beats = st.lookup_beats.items;
        self.ov_root = try st.save();
        self.current = self.ms.store();
        return done;
    }

    /// The node's fan-out for this watcher: one event listing every watched transaction whose status
    /// moved since it was last told; none when nothing moved. → what the step did, or null.
    fn hear(self: *Instance) !?submit.Stepped {
        const changes = try self.node.moved();
        if (changes.len == 0) return null;
        return try self.deliver(changes);
    }

    /// A registration through `/overlay/submit` or `/overlay/sync` (the kernel's chain service and the
    /// node's register row, standing in): the node records the BEEF (`State.ingest`; what a proof linked
    /// settled later, `chainSettle`), its fan-out tells what moved of what this instance watched, then
    /// the register handler's event lists the transactions newly watched (every one of the BEEF,
    /// txid-only ones too, parents first) — none: the node's ERR_KNOWN, no event. A refusal by the node
    /// is the error; nothing recorded. → what the callback came to for the subject.
    fn take(self: *Instance, bytes: []const u8) !Taken {
        var ch = try self.chain();
        const got = try ch.ingest(bytes);
        self.node.root = try ch.save();
        for (ch.linked.items) |l| try self.unsettled.append(self.a, l.txid);
        try self.recorded.append(self.a, got.txid);
        const parsed = try beef.parse(self.a, bytes);
        const sorted = try beef.sorted(self.a, parsed);
        const txids = try self.a.alloc([32]u8, sorted.entries.len);
        for (sorted.entries, txids) |e, *t| t.* = e.txid;
        var last: ?submit.Stepped = try self.hear();
        const fresh = try self.node.watch(txids);
        const subject = got.txid;
        if (fresh.len > 0) last = try self.deliver(fresh);
        var out: Taken = .{ .txid = subject, .outcome = .rejected, .stepped = last orelse .{ .txid = subject } };
        var st = try self.load();
        if (fresh.len == 0) out.outcome = .repeated else {
            for (self.topics) |t| if (try st.appliedRecord(t, subject)) |rec| {
                for ([_][]const u8{ "outputsToAdmit", "coinsToRetain", "coinsRemoved" }) |k| if ((rec.getArray(k) orelse @as([]const Value, &.{})).len > 0) {
                    out.outcome = .admitted;
                };
            };
            if (out.outcome != .admitted and try st.isUndecided(subject)) out.outcome = .undecided;
        }
        if (try st.pendingRecord(subject)) |p| out.submission = p.getCid("event");
        return out;
    }

    /// A launched re-judge step of `txid` (skein next, SPEC 7), at the header map root it carries.
    fn rejudge(self: *Instance, txid: [32]u8, hroot: ?[]const u8) !submit.Stepped {
        var st = try self.stepLoad(hroot);
        const done = try submit.rejudge(try self.cx(&st), txid);
        self.view_changes = try st.beatChanges();
        self.ov_root = try st.save();
        self.current = self.ms.store();
        return done;
    }

    /// Run every launched re-judge step, one per step, oldest first, until none is left. → how many ran.
    fn runLaunched(self: *Instance) !usize {
        var n: usize = 0;
        while (self.wire_.launches.items.len > 0) {
            const t = self.wire_.launches.orderedRemove(0);
            const h = self.wire_.launch_headers.orderedRemove(0);
            _ = try self.rejudge(t, h);
            n += 1;
        }
        return n;
    }

    /// The node's later word on a transaction this instance watches (a proof, a rejection, a reorg),
    /// heard: the fan-out's event, which must name `txid`. → what the step did.
    fn answer(self: *Instance, txid: [32]u8) !submit.Stepped {
        try std.testing.expect(self.node.toldOf(txid) != null);
        const changes = try self.node.moved();
        var named = false;
        for (changes) |ch| named = named or std.mem.eql(u8, ch.getText("txid").?, &hdr.toHex(txid));
        if (!named) return .{ .txid = txid };
        return self.deliver(changes);
    }

    /// A later status of an admitted transaction, heard.
    fn watched(self: *Instance, txid: [32]u8) !submit.Stepped {
        return self.answer(txid);
    }

    /// Whether the overlay keeps a `pending` record of `txid` (an item's context for later events).
    fn pending(self: *Instance, txid: [32]u8) !bool {
        var st = try self.load();
        return (try st.pendingRecord(txid)) != null;
    }
    /// The served topic's applied judgement of `txid` (the first topic's).
    fn judged(self: *Instance, txid: [32]u8) !struct { outputs_to_admit: []u32, coins_to_retain: []u32 } {
        var st = try self.load();
        const rec = (try st.appliedRecord(self.topics[0], txid)).?;
        const f = struct {
            fn of(al: Allocator, v: ?Value) ![]u32 {
                const xs = v.?.array;
                const out = try al.alloc(u32, xs.len);
                for (xs, out) |x, *o| o.* = @intCast(x.uint);
                return out;
            }
        }.of;
        return .{ .outputs_to_admit = try f(self.a, rec.get("outputsToAdmit")), .coins_to_retain = try f(self.a, rec.get("coinsToRetain")) };
    }
    fn undecided(self: *Instance, txid: [32]u8) !bool {
        var st = try self.load();
        return st.isUndecided(txid);
    }
    fn applied(self: *Instance, txid: [32]u8) !bool {
        var st = try self.load();
        for (self.topics) |t| if (try st.isApplied(t, txid)) return true;
        return false;
    }

    /// The public row (WP-O2): its gate passes, then the registration and the callback (`take`): →
    /// what the callback did.
    fn submitted(self: *Instance, bytes: []const u8) !submit.Stepped {
        if (try self.admits(bytes)) |why| {
            std.debug.print("not admitted: {s}\n", .{why});
            return error.NotAdmitted;
        }
        return (try self.take(bytes)).stepped;
    }

    /// Submitted and admitted in its callback.
    fn admitted(self: *Instance, bytes: []const u8, txid: [32]u8) !submit.Stepped {
        const done = try self.submitted(bytes);
        try std.testing.expect(try self.applied(txid));
        return done;
    }

    /// A lookup (fn "lookup" of the service, an unlogged read): the outputs.
    fn look(self: *Instance, fields: []const cbor.Entry) ![]const Value {
        self.current = self.readStore();
        defer self.current = self.ms.store();
        const ans = try self.caller().call(self.a, self.lookup_prog, "lookup", try calls.lookupArg(self.a, self.in, "ls_demo", .{ .map = try self.a.dupe(cbor.Entry, fields) }));
        try std.testing.expectEqualStrings("output-list", ans.getText("type").?);
        return ans.getArray("outputs").?;
    }
    fn lookTopic(self: *Instance) !usize {
        return (try self.look(&.{.{ .key = "topic", .value = .{ .text = "tm_demo" } }})).len;
    }

    fn snapshot(self: *Instance) !std.StringHashMapUnmanaged([]const u8) {
        var out: std.StringHashMapUnmanaged([]const u8) = .empty;
        var it = self.ms.blocks.iterator();
        while (it.next()) |e| try out.put(self.a, try self.a.dupe(u8, e.key_ptr.*), try self.a.dupe(u8, e.value_ptr.*));
        return out;
    }
};

/// tm_demo naming, when it admits a token, the source transactions of the inputs that are not
/// previous coins as ancillary (a 1Sat transfer's funding parents, skein-overlay#4).
fn fundingIdentify(a: Allocator, call: topic.Call) anyerror!topic.Instructions {
    var ins = try demo.identify(a, call);
    if (ins.outputs_to_admit.len == 0) return ins;
    var anc: std.ArrayList([32]u8) = .empty;
    for (call.tx.inputs, 0..) |in, i| {
        const coin = for (call.previous_coins) |p| {
            if (p == i) break true;
        } else false;
        if (!coin) try anc.append(a, in.previous_outpoint.txid.bytes);
    }
    ins.ancillary_txids = anc.items;
    return ins;
}

const unknown_txid: [32]u8 = .{0xee} ** 32;

/// tm_demo naming a transaction it could not have read as ancillary.
fn unknownIdentify(a: Allocator, call: topic.Call) anyerror!topic.Instructions {
    var ins = try demo.identify(a, call);
    ins.ancillary_txids = &.{unknown_txid};
    return ins;
}

fn subjectOf(a: Allocator, v: Value) ![32]u8 {
    return (try beef.parse(a, v.getBytes("beef").?)).subject().?;
}

const Keys = struct { priv: [32]u8, p2pkh: [25]u8, token: [34]u8, token_hash: [32]u8 };

fn keys(seed: u8) !Keys {
    const priv: [32]u8 = .{seed} ** 32;
    const pub_key = try identityKey(priv);
    const pkh = bsvz.crypto.hash.hash160(&pub_key).bytes;
    const token: [34]u8 = demo.tag.* ++ [_]u8{ 0x76, 0xa9, 0x14 } ++ pkh ++ [_]u8{ 0x88, 0xac };
    var th: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&token, &th, .{});
    return .{ .priv = priv, .p2pkh = p2pkhOf(pub_key), .token = token, .token_hash = th };
}

test "the submission flow: parse once, persist only on admission, a lookup service's own map through its hooks" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x11, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});

    // ------------------------------------------------ tm_demo takes nothing: the check (a call) refuses it and writes nothing
    // (skein next, SPEC 7: a public submission no topic admits now is refused, nothing persisted)
    {
        const plain = try spend(a, &f.tx, 1, &.{.{ 9_000, &k.p2pkh }}, k.priv);
        const bytes = try withFund(a, f, plain);
        const before = try inst.snapshot();
        const parses = beef.parses;
        const why = (try inst.admits(bytes)).?;
        try std.testing.expect(std.mem.startsWith(u8, why, "NotAdmitted"));
        try std.testing.expectEqual(parses + 1, beef.parses);
        try std.testing.expectEqual(@as(usize, 2), inst.count("identify")); // the funding transaction, then the subject (oldest first, skein-overlay#1)
        try std.testing.expectEqual(before.count(), ms.count());
        var it = before.iterator();
        while (it.next()) |e| try std.testing.expectEqualSlices(u8, e.value_ptr.*, ms.blocks.get(e.key_ptr.*).?);
        try std.testing.expectEqualStrings("InvalidBeef", (try inst.admits(&.{ 1, 2, 3 })).?);
        try std.testing.expectEqual(before.count(), ms.count());
    }

    // ------------------------------------------------ T1 admits a token: the BEEF to the chain app and admitted in that step (0.28.0)
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const t1_beef = try withFund(a, f, t1);
    {
        try std.testing.expect((try inst.admits(t1_beef)) == null);
        const t = try inst.take(t1_beef);
        const done = t.stepped;
        try std.testing.expectEqual(Outcome.admitted, t.outcome);
        const ev = try ms.store().getValue(a, t.submission.?);
        // WP-O1: the context names no BEEF (the overlay is handed none).
        try std.testing.expect(ev.get("beef") == null);
        try std.testing.expect(ev.get("txs") == null);
        // The chain stage recorded it before the handler (2026-11-30; no ingest in the step): the
        // chain app holds the transaction, unproven (its broadcast emitted); admitted in the step.
        try std.testing.expectEqualSlices(u8, &t1.txid, &inst.recorded.items[inst.recorded.items.len - 1]);
        var ch1 = try inst.chain();
        try std.testing.expect(try ch1.holds(t1.txid));
        try std.testing.expectEqual(c.state.Status.unproven, try ch1.status(t1.txid));
        try std.testing.expect(done.admitted);
        try std.testing.expectEqualSlices(u32, &.{0}, done.applied[0].outputs_to_admit);
        try std.testing.expectEqual(@as(usize, 1), inst.count("admitted"));
        try std.testing.expectEqual(@as(usize, 0), inst.count("spent"));
        // Its context for the subscription's step (the submission and its event); no thread rests on
        // its `chain/tx`: the engine's app subscribes `chainTx` to it.
        var st = try inst.load();
        const rec = (try st.pendingRecord(t1.txid)).?;
        try std.testing.expect(rec.get("undecided") == null);
        try std.testing.expectEqualSlices(u8, t.submission.?, rec.getCid("event").?);
        // WP-O1: no subscription; what the node said of it is its `heard` row.
        try std.testing.expectEqual(state.HeardStatus.pending, (try st.heardOf(t1.txid)).?.status);
        // The facts — the transaction admitted, its output admitted.
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(t1.txid));
        const of = inst.wire_.factsNamed(try submit.topicOutputName(a, "overlay", t1.txid, 0));
        try std.testing.expectEqual(@as(usize, 1), of.len);
        try std.testing.expectEqualStrings("admitted", of[0].getText("state").?);
        // The records are in the overlay's state; the transaction is the chain app's.
        for (done.records) |rc| try std.testing.expect(ms.blocks.contains(rc));
        try std.testing.expect(ms.blocks.contains(&c.store.hashCid(.tx, t1.txid)));
        // A dupe: admitted before (the check passes), nothing judged again.
        const calls_before = inst.count("identify");
        try std.testing.expect((try inst.admits(t1_beef)) == null);
        try std.testing.expect((try inst.judgeOf(t1_beef)).unchanged);
        try std.testing.expectEqual(calls_before, inst.count("identify"));
    }

    // ------------------------------------------------ ls_demo answers from its own map
    {
        const by_topic = try inst.look(&.{.{ .key = "topic", .value = .{ .text = "tm_demo" } }});
        try std.testing.expectEqual(@as(usize, 1), by_topic.len);
        try std.testing.expectEqualSlices(u8, &t1.txid, &(try subjectOf(a, by_topic[0])));
        // Its BEEF verifies against a node that holds only the headers.
        var headers_only = c.store.MemStore.init(std.testing.allocator);
        defer headers_only.deinit();
        var hc = try Chain.load(a, headers_only.store(), null, .regtest);
        _ = try hc.addHeaders(&.{&f.h1});
        var sctx = Chain.SpvCtx{ .st = &hc };
        _ = try c.spv.verify(a, try beef.parse(a, by_topic[0].getBytes("beef").?), .{ .ptr = &sctx, .rootAtFn = Chain.SpvCtx.rootAt, .knownRawFn = Chain.SpvCtx.knownRaw });
        const by_script = try inst.look(&.{.{ .key = "scriptHash", .value = .{ .text = &std.fmt.bytesToHex(k.token_hash, .lower) } }});
        try std.testing.expectEqual(@as(usize, 1), by_script.len);
        const by_op = try inst.look(&.{
            .{ .key = "topic", .value = .{ .text = "tm_demo" } },
            .{ .key = "txid", .value = .{ .text = &hdr.toHex(t1.txid) } },
            .{ .key = "outputIndex", .value = .{ .uint = 1 } },
        });
        try std.testing.expectEqual(@as(usize, 0), by_op.len);
        // The overlay's own view: unspent.
        var st = try inst.load();
        const in_topic = try st.inTopic("tm_demo", true);
        try std.testing.expectEqual(@as(usize, 1), in_topic.len);
        try std.testing.expect(!in_topic[0].spent);
        // The view digest (0.12.0): T1's token folded in.
        try std.testing.expect((try st.view("tm_demo")).eql(viewOf(&.{.{ t1.txid, 0 }})));
    }

    // ------------------------------------------------ T2 spends the token into a new one: `spent`
    const t2 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    {
        inst.now = 2000;
        const done = try inst.admitted(try atomic(a, t2), t2.txid);
        try std.testing.expectEqualSlices(u32, &.{0}, done.applied[0].coins_to_retain);
        try std.testing.expectEqual(@as(usize, 1), inst.count("spent"));
        try std.testing.expectEqual(@as(usize, 1), try inst.lookTopic());
        const all = try inst.look(&.{ .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "includeSpent", .value = .{ .boolean = true } } });
        try std.testing.expectEqual(@as(usize, 2), all.len);
        var st = try inst.load();
        const sp = (try st.spender("tm_demo", t1.txid, 0)).?;
        try std.testing.expectEqualSlices(u8, &t2.txid, &sp.txid);
        try std.testing.expect(sp.retained and sp.judged);
        try std.testing.expectEqual(@as(usize, 1), (try st.inTopic("tm_demo", false)).len);
        // The view digest: T1's token out (spent; retained, but spent), T2's in; the step's change.
        try std.testing.expect((try st.view("tm_demo")).eql(viewOf(&.{.{ t2.txid, 0 }})));
        try std.testing.expectEqual(@as(usize, 1), inst.view_changes.len);
        try std.testing.expectEqualStrings("tm_demo", inst.view_changes[0].topic);
        try std.testing.expect(inst.view_changes[0].before.view.eql(viewOf(&.{.{ t1.txid, 0 }})));
    }

    // ------------------------------------------------ T2 rejected later (its subscription's step hears it): `rejected`, T1's token live again
    {
        inst.now = 3000;
        _ = try inst.chainStatus(t2.txid, "REJECTED", null);
        const done = try inst.watched(t2.txid);
        try std.testing.expectEqual(@as(usize, 1), done.unapplied.len);
        try std.testing.expectEqual(@as(usize, 1), inst.count("rejected"));
        try std.testing.expect(!(try inst.applied(t2.txid)));
        const live = try inst.look(&.{ .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "includeSpent", .value = .{ .boolean = true } } });
        try std.testing.expectEqual(@as(usize, 1), live.len);
        try std.testing.expectEqualSlices(u8, &t1.txid, &(try subjectOf(a, live[0])));
        var st = try inst.load();
        try std.testing.expect((try st.spender("tm_demo", t1.txid, 0)) == null);
        // The view digest: T2's token out, T1's back in — the same view as before T2.
        try std.testing.expect((try st.view("tm_demo")).eql(viewOf(&.{.{ t1.txid, 0 }})));
        try std.testing.expectEqual(@as(usize, 1), inst.view_changes.len);
        // Resubmitting it: WP-O2, the lenient gate passes it (a chain status is the node's to judge;
        // the node's check refuses it or its answer reaches the submitter); nothing written.
        const before_t2 = ms.count();
        try std.testing.expect((try inst.admits(try atomic(a, t2))) == null);
        try std.testing.expectEqual(before_t2, ms.count());
    }

    // ------------------------------------------------ T3 spends the token and admits none: the coin removed
    {
        inst.now = 4000;
        const t3 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.p2pkh }}, k.priv);
        const done = try inst.admitted(try atomic(a, t3), t3.txid);
        try std.testing.expectEqual(@as(usize, 0), done.applied[0].outputs_to_admit.len);
        try std.testing.expectEqualSlices(u32, &.{0}, done.applied[0].coins_removed);
        try std.testing.expectEqual(@as(usize, 2), inst.count("spent"));
        try std.testing.expectEqual(@as(usize, 0), try inst.lookTopic());
        // The view digest: empty again — count 0, the digest 32 zero bytes.
        var st = try inst.load();
        const v = try st.view("tm_demo");
        try std.testing.expectEqual(@as(u64, 0), v.count);
        try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &v.digest);
    }
}

/// The view (0.12.0) of a topic holding exactly `ops` (txid, vout), folded in that order.
fn viewOf(ops: []const struct { [32]u8, u32 }) state.View {
    var v: state.View = .{};
    for (ops) |o| v.fold(o[0], o[1], true);
    return v;
}

test "the intake (0.28.0, David 2026-11-11; the chain stage 2026-11-30): admitted in the handler's step after the chain stage recorded it, no ingest there, its broadcast registered by the chain app; a later REJECTED reverts it by the subscription, no thread held; a proof after that admits it again; an arrival the chain stage refuses reaches no handler" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x22, 5, &k.p2pkh);
    try inst.headers(&.{&f.h1});

    // ------------------------------------------------ (a) admitted at intake; its broadcast registered in that step; a copy is judged before; the proof places it
    const ta = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const h2 = mine(hdr.hash(&f.h1), ta.txid, 1_700_001_200);
    {
        const bytes = try withFund(a, f, ta);
        const rec0 = inst.recorded.items.len;
        const ok = try inst.submitted(bytes);
        // The chain stage recorded the whole BEEF ONCE, before the handler (every transaction, the
        // broadcast registered); the handler's step called no ingest, admitted, no status delivered.
        try std.testing.expectEqual(rec0 + 1, inst.recorded.items.len);
        var ch = try inst.chain();
        try std.testing.expect((try ch.broadcastRecord(ta.txid)) != null);
        try std.testing.expectEqual(c.state.Status.unproven, try ch.status(ta.txid));
        try std.testing.expect(ok.admitted);
        try std.testing.expectEqual(@as(usize, 1), try inst.lookTopic());
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(ta.txid));
        // Its context kept for the node's later events (WP-O1: no subscription).
        try std.testing.expect(try inst.pending(ta.txid));
        // skein next (SPEC 7): nothing published by the instance; the `admitted` fact carries what
        // the host announces — per topic its outputsToAdmit and coinsToRetain.
        const fa = inst.wire_.factsNamed(try submit.topicTxName(a, "overlay", ta.txid))[0];
        const per = fa.get("topics").?.get("tm_demo").?;
        try expectUints(&.{0}, per.get("outputsToAdmit"));
        try expectUints(&.{}, per.get("coinsToRetain"));
        try std.testing.expectEqual(@as(usize, 1), fa.get("topics").?.map.len);
        // A copy: judged before, nothing run again.
        try std.testing.expect((try inst.judgeOf(bytes)).unchanged);
        // A status that is neither a rejection nor a proof changes nothing (skein-sdk 0.22.0); the
        // intake fact `pending` delivered to the subscription: nothing.
        try std.testing.expectEqual(Chain.Outcome.pending, try inst.chainStatus(ta.txid, "RECEIVED", null));
        const again = try inst.watched(ta.txid);
        try std.testing.expect(!again.admitted);
        try inst.headers(&.{&h2});
        try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(ta.txid, "MINED", try soloPath(a, 2, ta.txid)));
        _ = try inst.watched(ta.txid);
        try std.testing.expectEqual(@as(usize, 1), inst.count("admitted"));
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(ta.txid));
    }

    // ------------------------------------------------ (b) admitted; REJECTED later: reverted by its subscription's step; a proof after: admitted again
    const tb = try spend(a, &f.tx, 1, &.{.{ 1, &k.token }}, k.priv);
    const h3 = mine(hdr.hash(&h2), tb.txid, 1_700_001_800);
    {
        const n = inst.count("admitted");
        const bytes = try withFund(a, f, tb);
        try std.testing.expect((try inst.submitted(bytes)).admitted);
        try std.testing.expectEqual(n + 1, inst.count("admitted"));
        const live = try inst.lookTopic();
        try std.testing.expectEqual(Chain.Outcome.rejected, try inst.chainStatus(tb.txid, "REJECTED", null));
        const rj = try inst.watched(tb.txid);
        try std.testing.expectEqual(@as(usize, 1), rj.unapplied.len);
        try std.testing.expectEqual(@as(usize, 1), inst.count("rejected"));
        try std.testing.expect(!(try inst.applied(tb.txid)));
        try std.testing.expectEqual(live - 1, try inst.lookTopic());
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted" }), inst.wire_.verdicts(tb.txid));
        // A copy now: WP-O2, the lenient gate passes it (the node holds it rejected: the node's to
        // judge); nothing admitted, nothing written.
        const before_copy = ms.count();
        try std.testing.expect((try inst.admits(bytes)) == null);
        try std.testing.expectEqual(before_copy, ms.count());
        try std.testing.expect(!(try inst.applied(tb.txid)));
        // Mined after all (a proof overrides a rejection): the subscription's step admits it again,
        // from the context its record keeps.
        try inst.headers(&.{&h3});
        try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(tb.txid, "MINED", try soloPath(a, 3, tb.txid)));
        const back = try inst.watched(tb.txid);
        try std.testing.expect(back.admitted);
        try std.testing.expect(try inst.applied(tb.txid));
        try std.testing.expectEqual(live, try inst.lookTopic());
        try std.testing.expectEqual(n + 2, inst.count("admitted"));
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted", "admitted" }), inst.wire_.verdicts(tb.txid));
        // Heard again: nothing more.
        const twice = try inst.watched(tb.txid);
        try std.testing.expect(!twice.admitted);
    }

    // ------------------------------------------------ (e) an arrival the chain stage refuses: no entry, no handler, nothing here; a valid one admitted
    {
        const te = try spend(a, &f.tx, 4, &.{.{ 1, &k.token }}, k.priv);
        const bytes = try withFund(a, f, te);
        // Its script spoiled: the chain stage refuses it before the entry (skein-chain's tests); the
        // overlay's handler never runs — no verdict, no context, no subscription.
        const broken = try brokenSpend(a, te);
        try std.testing.expectError(error.ScriptFailed, inst.take(try withFund(a, f, broken)));
        try std.testing.expectEqual(@as(usize, 0), inst.wire_.verdicts(broken.txid).len);
        try std.testing.expect(!(try inst.pending(broken.txid)));
        // The valid one: admitted in its handler's step.
        try std.testing.expect((try inst.submitted(bytes)).admitted);
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(te.txid));
    }
}

test "every proof places it (0.25.0: none published, no -proof gossip): a reorg's new proof too; heard by the resting thread, once per place" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x22, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const ta = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const ok = try inst.admitted(try withFund(a, f, ta), ta.txid);
    try std.testing.expect(ok.admitted);

    // Mined at height 2: published.
    const h2 = mine(hdr.hash(&f.h1), ta.txid, 1_700_001_200);
    try inst.headers(&.{&h2});
    _ = try inst.chainStatus(ta.txid, "MINED", try soloPath(a, 2, ta.txid));
    // Placed; nothing published (skein next: the instance publishes nothing).
    _ = try inst.watched(ta.txid);
    _ = try inst.watched(ta.txid);

    // A reorg: a longer chain without h2 — reorged: back in the tail, nothing published; ta mined at
    // height 3 in it, the chain app takes the new proof — published.
    const h2x = mine(hdr.hash(&f.h1), .{0x5a} ** 32, 1_700_001_250);
    const h3x = mine(hdr.hash(&h2x), ta.txid, 1_700_001_850);
    try inst.headers(&.{ &h2x, &h3x });
    _ = try inst.watched(ta.txid);
    {
        var st = try inst.load();
        try std.testing.expect((try st.tipsOf("tm_demo")).span == null); // nothing mined in the topic now
        try std.testing.expectEqual(@as(u64, 1), (try st.tipsOf("tm_demo")).tail.count);
    }
    _ = try inst.chainStatus(ta.txid, "MINED", try soloPath(a, 3, ta.txid));
    _ = try inst.watched(ta.txid);
    {
        var st = try inst.load();
        const at3 = try st.minedAt("tm_demo", 3);
        try std.testing.expectEqual(@as(usize, 1), at3.len); // placed at 3, the new proof
    }
    // Its verdict never changed: one fact, admitted.
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(ta.txid));
}

test "ancillary txids (skein-overlay#4): kept on the admittance with mentions refs; an unknown one refused; holds answers admitted, retained, ancillary; a rejection takes the index entry out" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x33, 3, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const topics = &[_][]const u8{"tm_demo"};
    const fund_cid = c.store.hashCid(.tx, f.txid);

    // ------------------------------------------------ a verdict naming the funding parent: kept on the admittance
    inst.identify_ = .funding;
    const t1 = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    try std.testing.expect((try inst.admitted(try withFund(a, f, t1), t1.txid)).admitted);
    {
        var st = try inst.load();
        const tp = try state.topicPrefix(a, "tm_demo");
        const rec = try st.record((try st.map("admitted").link(try std.mem.concat(a, u8, &.{ tp, &c.store.outpointKey(t1.txid, 0) }))).?);
        const anc = rec.getArray("ancillary").?;
        try std.testing.expectEqual(@as(usize, 1), anc.len);
        try std.testing.expectEqualSlices(u8, &fund_cid, anc[0].cid);
        const refs = rec.getArray("refs").?;
        try std.testing.expectEqual(@as(usize, 2), refs.len);
        try std.testing.expectEqualStrings("admits", refs[0].getText("rel").?);
        try std.testing.expectEqualSlices(u8, &c.store.hashCid(.tx, t1.txid), refs[0].getCid("to").?);
        try std.testing.expectEqualStrings("mentions", refs[1].getText("rel").?);
        try std.testing.expectEqualSlices(u8, &fund_cid, refs[1].getCid("to").?);

        const by_anc = (try st.holds(topics, f.txid)).?;
        try std.testing.expect(by_anc.via == .ancillary);
        try std.testing.expectEqualSlices(u8, &t1.txid, &by_anc.outpoint.?.txid);
        try std.testing.expectEqual(@as(u32, 0), by_anc.outpoint.?.vout);
        const by_adm = (try st.holds(topics, t1.txid)).?;
        try std.testing.expect(by_adm.via == .admitted);
        try std.testing.expectEqualSlices(u8, &t1.txid, &by_adm.outpoint.?.txid);
        // The read's answer.
        const v = try routes.heldValue(a, by_anc);
        try std.testing.expectEqualStrings(&hdr.toHex(f.txid), v.getText("txid").?);
        try std.testing.expectEqualSlices(u8, &fund_cid, v.getCid("tx").?);
        try std.testing.expectEqualStrings("ancillary", v.getText("via").?);
        try std.testing.expectEqualStrings(&hdr.toHex(t1.txid), v.get("outpoint").?.getText("txid").?);
        try std.testing.expectEqual(@as(u64, 0), v.get("outpoint").?.getUint("vout").?);
        // A transaction the state does not reach.
        try std.testing.expect((try st.holds(topics, unknown_txid)) == null);
    }

    // ------------------------------------------------ a spend that retains the coin: holds answers `retained`
    const t2 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    try std.testing.expect((try inst.admitted(try atomic(a, t2), t2.txid)).admitted);
    {
        var st = try inst.load();
        const tp = try state.topicPrefix(a, "tm_demo");
        // Its one input is a previous coin: nothing named.
        const rec = try st.record((try st.map("admitted").link(try std.mem.concat(a, u8, &.{ tp, &c.store.outpointKey(t2.txid, 0) }))).?);
        try std.testing.expect(rec.get("ancillary") == null);
        try std.testing.expectEqual(@as(usize, 1), rec.getArray("refs").?.len);
        const h = (try st.holds(topics, t1.txid)).?;
        try std.testing.expect(h.via == .retained);
        try std.testing.expectEqualSlices(u8, &t1.txid, &h.outpoint.?.txid);
        try std.testing.expect((try st.holds(topics, t2.txid)).?.via == .admitted);
        try std.testing.expect((try st.holds(topics, f.txid)).?.via == .ancillary);
    }

    // ------------------------------------------------ an ancillary txid it could not have read: refused, nothing persists
    inst.identify_ = .unknown;
    {
        const t3 = try spend(a, &f.tx, 1, &.{.{ 1, &k.token }}, k.priv);
        const before = ms.count();
        // Taken by no topic: refused at the check (it writes nothing); why named.
        const why = (try inst.admits(try withFund(a, f, t3))).?;
        try std.testing.expect(std.mem.indexOf(u8, why, "UnknownAncillary") != null);
        try std.testing.expectEqual(before, ms.count());
        var st = try inst.load();
        try std.testing.expect((try st.holds(topics, t3.txid)) == null);
        // Named twice: refused as bad instructions.
        const tx = (try state.subjectOf(a, ms.store(), t1.txid)).tx;
        try std.testing.expectError(error.BadInstructions, state.check(tx, &.{}, .{ .ancillary_txids = &.{ f.txid, f.txid } }));
    }

    // ------------------------------------------------ admitted on acceptance, then rejected: the index entry goes with the admittance
    inst.identify_ = .funding;
    {
        const f2 = try fund(a, 0x34, 1, &k.p2pkh);
        const h2 = mine(hdr.hash(&f.h1), f2.txid, 1_700_001_200);
        try inst.headers(&.{&h2});
        const bumps = try a.dupe(bsvz.spv.MerklePath, &.{try bsvz.spv.MerklePath.parse(a, try soloPath(a, 2, f2.txid))});
        const f2b: Fund = .{ .tx = f2.tx, .raw = f2.raw, .txid = f2.txid, .h1 = h2, .entry = f2.entry, .bumps = bumps };
        const t4 = try spend(a, &f2.tx, 0, &.{.{ 1, &k.token }}, k.priv);
        try std.testing.expect((try inst.admitted(try withFund(a, f2b, t4), t4.txid)).admitted);
        {
            var st = try inst.load();
            try std.testing.expect((try st.holds(topics, f2.txid)).?.via == .ancillary);
        }
        _ = try inst.chainStatus(t4.txid, "REJECTED", null);
        try std.testing.expectEqual(@as(usize, 1), (try inst.watched(t4.txid)).unapplied.len);
        var st = try inst.load();
        try std.testing.expect((try st.holds(topics, f2.txid)) == null);
        try std.testing.expect((try st.holds(topics, t4.txid)) == null);
        try std.testing.expect((try st.holds(topics, f.txid)).?.via == .ancillary);
    }
}

test "the topic contract: identify on a CID, reading records" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    try std.testing.expectError(error.BadArgs, topic.judge(a, s, demo.identify, .{ .map = &.{} }));
    const missing: Value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "topic-call" } },
        .{ .key = "topic", .value = .{ .text = "tm_demo" } },
        .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, .{0x5a} ** 32)) } },
    }) };
    try std.testing.expectError(error.UnknownTransaction, topic.judge(a, s, demo.identify, missing));

    // ancillaryTxids (skein-overlay#4): written when named, read back; none named, no field.
    const k = try keys(0x42);
    const f = try fund(a, 0x11, 1, &k.p2pkh);
    const t = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    try s.putBlock(&c.store.hashCid(.tx, t.txid), t.raw);
    const call: Value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "topic-call" } },
        .{ .key = "topic", .value = .{ .text = "tm_demo" } },
        .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, t.txid)) } },
    }) };
    const named = try cbor.decode(a, try cbor.encode(a, try topic.judge(a, s, fundingIdentify, call)));
    try std.testing.expectEqualStrings(&hdr.toHex(f.txid), named.getArray("ancillaryTxids").?[0].text);
    const ins = try topic.instructionsOf(a, named);
    try std.testing.expectEqual(@as(usize, 1), ins.ancillary_txids.len);
    try std.testing.expectEqualSlices(u8, &f.txid, &ins.ancillary_txids[0]);
    const plain = try topic.judge(a, s, demo.identify, call);
    try std.testing.expect(plain.get("ancillaryTxids") == null);
    try std.testing.expectEqual(@as(usize, 0), (try topic.instructionsOf(a, plain)).ancillary_txids.len);
}

test "metadata and documentation: the program's own, else the default" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const in: Value = .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "app", .value = .{ .text = "overlay" } }}) };
    const ta = try calls.describeArg(a, in, "overlayTopics", "tm_demo");
    const la = try calls.describeArg(a, in, "overlayLookups", "ls_demo");

    const tm = try topic.describe(a, demo, "metadata", ta);
    try std.testing.expectEqualStrings("metadata", tm.getText("kind").?);
    try std.testing.expectEqualStrings("tm_demo", tm.getText("name").?);
    try std.testing.expectEqualStrings((try demo.metadata(a, "tm_demo")).short_description, tm.getText("shortDescription").?);
    try std.testing.expect(tm.get("iconURL") == null);
    try std.testing.expect(std.mem.startsWith(u8, (try topic.describe(a, demo, "documentation", ta)).getText("documentation").?, "# tm_demo"));

    const lm = try lookup.describe(a, ls, "metadata", la);
    try std.testing.expectEqualStrings("ls_demo", lm.getText("name").?);
    try std.testing.expect(lm.getText("shortDescription").?.len > 0);
    try std.testing.expect(std.mem.startsWith(u8, (try lookup.describe(a, ls, "documentation", la)).getText("documentation").?, "# ls_demo"));

    // A program that defines neither: its configured name, "" and "".
    const None = struct {};
    const dm = try topic.describe(a, None, "metadata", ta);
    try std.testing.expectEqualStrings("tm_demo", dm.getText("name").?);
    try std.testing.expectEqualStrings("", dm.getText("shortDescription").?);
    try std.testing.expectEqualStrings("", (try lookup.describe(a, None, "documentation", la)).getText("documentation").?);
    try std.testing.expectEqualStrings("ls_demo", (try lookup.describe(a, None, "metadata", la)).getText("name").?);

    // Optional fields when the program gives them.
    const Full = struct {
        pub fn metadata(_: Allocator, _: []const u8) anyerror!topic.Metadata {
            return .{ .name = "Full", .short_description = "s", .icon_url = "i", .version = "1", .information_url = "u" };
        }
    };
    const fm = try topic.describe(a, Full, "metadata", ta);
    try std.testing.expectEqualStrings("Full", fm.getText("name").?);
    try std.testing.expectEqualStrings("i", fm.getText("iconURL").?);
    try std.testing.expectEqualStrings("1", fm.getText("version").?);
    try std.testing.expectEqualStrings("u", fm.getText("informationURL").?);

    try std.testing.expectError(error.BadArgs, topic.describe(a, demo, "metadata", la));
    try std.testing.expectError(error.UnknownFunction, lookup.describe(a, ls, "nope", la));
}






/// Heads by name, for config.zig.
const HeadMap = struct {
    m: std.StringHashMapUnmanaged([]const u8) = .empty,
    fn head(ctx: *anyopaque, _: Allocator, name: []const u8) anyerror!?[]const u8 {
        const self: *HeadMap = @ptrCast(@alignCast(ctx));
        return self.m.get(name);
    }
    fn heads(self: *HeadMap) config.Heads {
        return .{ .ctx = self, .headFn = head };
    }
};

fn mapOf(a: Allocator, es: []const cbor.Entry) !Value {
    return .{ .map = try a.dupe(cbor.Entry, es) };
}

/// An app record (the head `<app>/app`'s root, as an install writes it): the roles and config.overlay.
fn appRecordOf(a: Allocator, s: Store, name: []const u8, engine: []const u8, tp: []const u8, lp: []const u8, topics: []const cbor.Entry, gossip_: []const cbor.Entry) ![]const u8 {
    return s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "app" } },
        .{ .key = "name", .value = .{ .text = name } },
        .{ .key = "programs", .value = try mapOf(a, &.{
            .{ .key = "overlay", .value = .{ .cid = engine } },
            .{ .key = "topic-demo", .value = .{ .cid = tp } },
            .{ .key = "lookup-demo", .value = .{ .cid = lp } },
        }) },
        .{ .key = "config", .value = try mapOf(a, &.{.{ .key = "overlay", .value = try mapOf(a, &.{
            .{ .key = "topics", .value = try mapOf(a, topics) },
            .{ .key = "lookups", .value = try mapOf(a, &.{.{ .key = "ls_demo", .value = try mapOf(a, &.{
                .{ .key = "program", .value = .{ .text = "lookup-demo" } },
                .{ .key = "topics", .value = .{ .array = try a.dupe(Value, &.{.{ .text = "tm_demo" }}) } },
            }) }}) },
            .{ .key = "gossip", .value = try mapOf(a, gossip_) },
        }) }}) },
    }));
}

/// `in` stepped on a thread whose origin runs `program`.
fn withThread(a: Allocator, s: Store, in: Value, program: []const u8) !Value {
    const t = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "thread" } },
        .{ .key = "program", .value = .{ .cid = program } },
    }));
    return .{ .map = try std.mem.concat(a, cbor.Entry, &.{ in.map, &.{.{ .key = "thread", .value = .{ .cid = t } }} }) };
}

test "the configuration (skein #72, #79): an installed engine's config.overlay from its app record at <app>/app, its heads under its app's name; the genesis defaults only without one" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};

    // Two overlay apps' engines on one instance: `overlay` and `amm`, each its own app record.
    const engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    const amm_engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "app", .value = .{ .text = "amm" } },
    }));
    const genesis_engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
    }));
    const two = [_]cbor.Entry{ .{ .key = "tm_demo", .value = .{ .text = "topic-demo" } }, .{ .key = "tm_two", .value = .{ .text = "topic-demo" } } };
    try hm.m.put(a, "overlay/app", try appRecordOf(a, s, "overlay", engine, inst.topic_prog, inst.lookup_prog, &two, &.{.{ .key = "tm_two", .value = .{ .boolean = false } }}));
    try hm.m.put(a, "amm/app", try appRecordOf(a, s, "amm", amm_engine, inst.topic_prog, inst.lookup_prog, two[1..], &.{}));
    // The bare name is no head (the #77 alias is gone): an app record there is not read.
    try hm.m.put(a, "overlay", try appRecordOf(a, s, "overlay", engine, inst.topic_prog, inst.lookup_prog, two[0..1], &.{}));

    const genesis_in = try mapOf(a, &.{
        .{ .key = "defaults", .value = try mapOf(a, &.{
            .{ .key = "walletNetwork", .value = .{ .text = "regtest" } },
            .{ .key = "overlayTopics", .value = .{ .text = "{\"tm_genesis\":\"topic-demo\"}" } },
        }) },
        .{ .key = "programs", .value = try mapOf(a, &.{.{ .key = "overlay", .value = .{ .cid = genesis_engine } }}) },
    });

    // A step (its thread's program is the installed engine): the app's config, the roles as programs, `app`.
    const step = try config.resolve(a, s, hm.heads(), try withThread(a, s, genesis_in, engine), null);
    const topics = try calls.configObject(a, step, "overlayTopics");
    try std.testing.expectEqual(@as(usize, 2), topics.count());
    try std.testing.expect(topics.contains("tm_demo") and topics.contains("tm_two") and !topics.contains("tm_genesis"));
    try std.testing.expectEqualStrings("overlay", calls.appOf(step));
    try std.testing.expectEqualStrings("regtest", step.get("defaults").?.getText("walletNetwork").?);
    try std.testing.expectEqualSlices(u8, inst.topic_prog, (try calls.programNamed(step, "topic-demo")).?);
    const ls_ = try calls.listeners(a, step, "tm_demo");
    try std.testing.expectEqual(@as(usize, 1), ls_.len);
    try std.testing.expectEqualStrings("ls_demo", ls_[0].service);
    try std.testing.expectEqual(@as(usize, 0), (try calls.listeners(a, step, "tm_two")).len);
    try std.testing.expectEqualSlices(u8, engine, step.getCid("engine").?);
    try std.testing.expectEqualStrings("overlay/ls_demo", try lookup.headName(a, calls.appOf(step), "ls_demo"));

    // The other app's engine: its own config, its own name — its heads `amm/…`.
    const amm = try config.resolve(a, s, hm.heads(), try withThread(a, s, genesis_in, amm_engine), null);
    try std.testing.expectEqualStrings("amm", calls.appOf(amm));
    try std.testing.expectEqual(@as(usize, 1), (try calls.configObject(a, amm, "overlayTopics")).count());
    try std.testing.expectEqualStrings("amm/ls_demo", try lookup.headName(a, calls.appOf(amm), "ls_demo"));

    // A route's call (no thread; the matched dispatch row names the engine): the same.
    const arg = try mapOf(a, &.{.{ .key = "match", .value = try mapOf(a, &.{
        .{ .key = "address", .value = .{ .text = "tm_demo" } },
        .{ .key = "program", .value = .{ .cid = engine } },
        .{ .key = "fn", .value = .{ .text = "submit" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }) }});
    const called = try config.resolve(a, s, hm.heads(), genesis_in, arg);
    try std.testing.expectEqual(@as(usize, 2), (try calls.configObject(a, called, "overlayTopics")).count());

    // A read route's filter (shruggr/skein#143: /lookup, the listings): the route names no program,
    // only its app; the app record's config, the engine its role `overlay`.
    const read_arg = try mapOf(a, &.{.{ .key = "match", .value = try mapOf(a, &.{
        .{ .key = "transport", .value = .{ .text = "http" } },
        .{ .key = "address", .value = .{ .text = "/amm/lookup" } },
        .{ .key = "app", .value = .{ .text = "amm" } },
    }) }});
    const read = try config.resolve(a, s, hm.heads(), genesis_in, read_arg);
    try std.testing.expectEqualStrings("amm", calls.appOf(read));
    try std.testing.expectEqual(@as(usize, 1), (try calls.configObject(a, read, "overlayTopics")).count());
    try std.testing.expectEqualSlices(u8, amm_engine, read.getCid("engine").?);

    // WP-O2: a check of a request row with NO handler (the submit and sync rows: the gate
    // `overlay.overlay.admits`): the kernel's call names no program; the row's callback, under its app's
    // own name, names the app — its record's config, its engine.
    const handlerless = try mapOf(a, &.{.{ .key = "row", .value = try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "request" } },
        .{ .key = "path", .value = .{ .text = "/amm/submit" } },
        .{ .key = "role", .value = .{ .text = "anyone" } },
        .{ .key = "checks", .value = .{ .array = try a.dupe(Value, &.{ .{ .text = "amm.overlay.admits" }, .{ .text = "chain.beef" } }) } },
        .{ .key = "callback", .value = .{ .text = "amm/chain" } },
        .{ .key = "answer", .value = .{ .text = "/amm/submitted" } },
    }) }});
    const gated = try config.resolve(a, s, hm.heads(), genesis_in, handlerless);
    try std.testing.expectEqualStrings("amm", calls.appOf(gated));
    try std.testing.expectEqual(@as(usize, 1), (try calls.configObject(a, gated, "overlayTopics")).count());
    try std.testing.expectEqualSlices(u8, amm_engine, gated.getCid("engine").?);
    try std.testing.expectEqualStrings("overlay", config.rowApp(try mapOf(a, &.{.{ .key = "callback", .value = .{ .text = "overlay" } }})).?);
    try std.testing.expect(config.rowApp(try mapOf(a, &.{.{ .key = "callback", .value = .{ .text = "/x" } }})) == null);
    // Without the callback's app (the rule before WP-O2): the genesis defaults — no served topic of the app.
    const no_app = try config.resolve(a, s, hm.heads(), genesis_in, try mapOf(a, &.{.{ .key = "row", .value = try mapOf(a, &.{.{ .key = "kind", .value = .{ .text = "request" } }}) }}));
    try std.testing.expect((try calls.configObject(a, no_app, "overlayTopics")).contains("tm_genesis"));

    // A genesis-wired engine (its record names no app), or a host's call: the genesis defaults; its name the program's.
    const wired = try config.resolve(a, s, hm.heads(), try withThread(a, s, genesis_in, genesis_engine), null);
    try std.testing.expect((try calls.configObject(a, wired, "overlayTopics")).contains("tm_genesis"));
    try std.testing.expect(wired.get("engine") == null);
    try std.testing.expectEqualStrings("overlay", calls.appOf(wired));
    try std.testing.expect((try calls.configObject(a, try config.resolve(a, s, hm.heads(), genesis_in, null), "overlayTopics")).contains("tm_genesis"));

    // A submission judged with the app's config: tm_demo is served.
    inst.in = called;
    const k = try keys(0x5a);
    const f = try fund(a, 0x72, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const tok = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    try std.testing.expect((try inst.admits(try withFund(a, f, tok))) == null);
    // skein next: every served topic judges it (no topics handed in): tm_demo and tm_two, the
    // funding transaction then the subject each (oldest first, skein-overlay#1).
    try std.testing.expectEqual(@as(usize, 4), inst.count("identify"));

    // A reinstall (a new app record under `overlay/app`, tm_demo gone): read at the next call.
    try hm.m.put(a, "overlay/app", try appRecordOf(a, s, "overlay", engine, inst.topic_prog, inst.lookup_prog, two[1..], &.{}));
    const after = try config.resolve(a, s, hm.heads(), genesis_in, arg);
    const now_topics = try calls.configObject(a, after, "overlayTopics");
    try std.testing.expect(!now_topics.contains("tm_demo") and now_topics.contains("tm_two"));
}

test "register and deregister (skein #120): the set under <app>/topics, the events with their handler, idempotent, an unknown role refused; a registered topic judged and seen by a lookup with no topic list" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};

    // A dynamic overlay: its manifest declares no topic; its lookup service names no topic list.
    const engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    try hm.m.put(a, "overlay/app", try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "app" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "programs", .value = try mapOf(a, &.{
            .{ .key = "engine", .value = .{ .cid = engine } },
            .{ .key = "topic-demo", .value = .{ .cid = inst.topic_prog } },
            .{ .key = "lookup-demo", .value = .{ .cid = inst.lookup_prog } },
        }) },
        .{ .key = "config", .value = try mapOf(a, &.{.{ .key = "overlay", .value = try mapOf(a, &.{
            .{ .key = "lookups", .value = try mapOf(a, &.{.{ .key = "ls_demo", .value = try mapOf(a, &.{.{ .key = "program", .value = .{ .text = "lookup-demo" } }}) }}) },
        }) }}) },
    })));
    const genesis_in = try mapOf(a, &.{.{ .key = "defaults", .value = try mapOf(a, &.{.{ .key = "walletNetwork", .value = .{ .text = "regtest" } }}) }});
    const in = try withThread(a, s, genesis_in, engine);

    const before = try config.resolve(a, s, hm.heads(), in, null);
    try std.testing.expectEqual(@as(usize, 0), (try calls.configObject(a, before, "overlayTopics")).count());
    try std.testing.expectEqual(@as(usize, 0), (try calls.listeners(a, before, "tm_reg")).len);
    // The engine's own role is the app's name for its program record (here `engine`), what the events name.
    const self = try config.selfRole(a, s, before, null);
    try std.testing.expectEqualStrings("engine", self);
    const programs = before.get("programs").?;
    const args = struct {
        fn of(al: Allocator, topic_: []const u8, program: ?[]const u8) !Value {
            var es: std.ArrayList(cbor.Entry) = .empty;
            try es.append(al, .{ .key = "topic", .value = .{ .text = topic_ } });
            if (program) |p| try es.append(al, .{ .key = "program", .value = .{ .text = p } });
            return .{ .map = es.items };
        }
    }.of;

    // register: the set, the two subscribes with the engine's role and its function for each (0.12.0,
    // David 2026-10-09): `<topic>` one mesh for submit and admit (fn submit reads the kind), `<topic>-proof`
    // its own; no `<topic>-admit`; no door filter (dag-cbor bodies). (`<topic>-live` is the roles':
    // liveness and beacon, the runtime's, never subscribed here.)
    const reg = (try topics_mod.register(a, &.{}, try args(a, "tm_reg", "topic-demo"), programs, self)).done;
    try std.testing.expectEqual(@as(usize, 1), reg.list.?.len);
    try std.testing.expectEqualStrings("topic-demo", reg.list.?[0].program);
    try std.testing.expect(reg.answer.get("active").?.boolean);
    try std.testing.expectEqualStrings("tm_reg", reg.answer.getText("topic").?);
    // 0.25.0: one subscribe, `<topic>` (no `<topic>-proof`); skein next: `{topic}` only, membership.
    const want = [_][2][]const u8{.{ "tm_reg", "submit" }};
    try std.testing.expectEqual(@as(usize, 1), reg.events.len);
    for (reg.events, want) |ev, w| {
        try std.testing.expectEqual(@as(usize, 2), ev.map.len);
        try std.testing.expect(ev.get("filter") == null);
        try std.testing.expectEqualStrings("subscribe", ev.getText("event").?);
        try std.testing.expectEqualStrings(w[0], ev.getText("topic").?);
        try std.testing.expect(ev.get("program") == null and ev.get("fn") == null);
    }
    // Idempotent: again, nothing written, nothing emitted.
    const again = (try topics_mod.register(a, reg.list.?, try args(a, "tm_reg", "topic-demo"), programs, self)).done;
    try std.testing.expect(again.list == null and again.events.len == 0 and again.answer.get("active").?.boolean);
    // Refused: an unknown role, no program, another program for a registered topic.
    try std.testing.expect(try topics_mod.register(a, reg.list.?, try args(a, "tm_x", "nope"), programs, self) == .refused);
    try std.testing.expect(try topics_mod.register(a, reg.list.?, try args(a, "tm_x", null), programs, self) == .refused);
    try std.testing.expect(try topics_mod.register(a, reg.list.?, try args(a, "tm_reg", "lookup-demo"), programs, self) == .refused);

    // The engine writes the set under `overlay/topics`: served from the next step or call on.
    const rec = try topics_mod.recordOf(a, reg.list.?);
    try std.testing.expectEqualDeep(reg.list.?, try topics_mod.entriesOf(a, rec));
    try std.testing.expectEqualStrings("overlay/topics", try topics_mod.headName(a, "overlay"));
    try hm.m.put(a, "overlay/topics", try s.putValue(a, rec));
    const now = try config.resolve(a, s, hm.heads(), in, null);
    const served = try calls.configObject(a, now, "overlayTopics");
    try std.testing.expectEqual(@as(usize, 1), served.count());
    try std.testing.expectEqualSlices(u8, inst.topic_prog, (try calls.configuredProgram(now, served, "tm_reg")).?);
    const ls_ = try calls.listeners(a, now, "tm_reg");
    try std.testing.expectEqual(@as(usize, 1), ls_.len);
    try std.testing.expectEqualStrings("ls_demo", ls_[0].service);

    // A submission to the registered topic: judged by its program, admitted, and the lookup sees it.
    inst.in = now;
    inst.topics = &.{"tm_reg"};
    const k = try keys(0x3c);
    const f = try fund(a, 0x4d, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const tok = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const done = try inst.admitted(try withFund(a, f, tok), tok.txid);
    try std.testing.expect(done.admitted);
    // The funding transaction, then the subject (oldest first, skein-overlay#1): at the check (until
    // WP-O2 makes it the lenient gate), then once at the callback (WP-O1: the topic runs at the callback).
    try std.testing.expectEqual(@as(usize, 4), inst.count("identify"));
    var st = try inst.load();
    try std.testing.expect(try st.isApplied("tm_reg", tok.txid));
    try std.testing.expectEqual(@as(usize, 1), (try inst.look(&.{.{ .key = "topic", .value = .{ .text = "tm_reg" } }})).len);

    // deregister: the set without it, one unsubscribe {event, topic}; again, nothing.
    const dereg = (try topics_mod.deregister(a, reg.list.?, try args(a, "tm_reg", null))).done;
    try std.testing.expectEqual(@as(usize, 1), dereg.events.len);
    try std.testing.expectEqual(@as(usize, 0), dereg.list.?.len);
    try std.testing.expect(!dereg.answer.get("active").?.boolean);
    for (dereg.events, want) |ev, w| {
        try std.testing.expectEqual(@as(usize, 2), ev.map.len);
        try std.testing.expectEqualStrings("unsubscribe", ev.getText("event").?);
        try std.testing.expectEqualStrings(w[0], ev.getText("topic").?);
    }
    const none = (try topics_mod.deregister(a, dereg.list.?, try args(a, "tm_reg", null))).done;
    try std.testing.expect(none.list == null and none.events.len == 0 and !none.answer.get("active").?.boolean);
    try hm.m.put(a, "overlay/topics", try s.putValue(a, try topics_mod.recordOf(a, dereg.list.?)));
    try std.testing.expect(!(try calls.configObject(a, try config.resolve(a, s, hm.heads(), in, null), "overlayTopics")).contains("tm_reg"));

    // A declared topic keeps its own program; a genesis-wired engine's role is its record's name.
    try hm.m.put(a, "overlay/topics", try s.putValue(a, try topics_mod.recordOf(a, &.{.{ .topic = "tm_demo", .program = "lookup-demo" }})));
    const g = try s.putValue(a, try mapOf(a, &.{ .{ .key = "kind", .value = .{ .text = "program" } }, .{ .key = "name", .value = .{ .text = "overlay" } } }));
    const wired = try mapOf(a, &.{
        .{ .key = "defaults", .value = try mapOf(a, &.{.{ .key = "overlayTopics", .value = .{ .text = "{\"tm_demo\":\"topic-demo\"}" } }}) },
        .{ .key = "programs", .value = try mapOf(a, &.{.{ .key = "topic-demo", .value = .{ .cid = inst.topic_prog } }}) },
    });
    const w = try config.resolve(a, s, hm.heads(), try withThread(a, s, wired, g), null);
    try std.testing.expectEqualStrings("overlay", try config.selfRole(a, s, w, null));
    const wt = try calls.configObject(a, w, "overlayTopics");
    try std.testing.expectEqualStrings("topic-demo", wt.get("tm_demo").?.string);
}



test "market and validator, always (0.12.0, David 2026-10-09): liveness and beacon on <topic>-live at every register, unliveness and unbeacon at deregister; config.overlay's ms, else the defaults; no switch" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const inst = try Instance.init(a, &ms);
    const s = ms.store();

    const engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    const genesis_in = try mapOf(a, &.{.{ .key = "defaults", .value = try mapOf(a, &.{
        .{ .key = "walletNetwork", .value = .{ .text = "regtest" } },
        // A genesis default the app's config replaces: an app naming no market has the default window.
        .{ .key = "overlayMarket", .value = .{ .text = "{\"window\":5000}" } },
    }) }});
    const in = try withThread(a, s, genesis_in, engine);
    const reg_args = try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_r" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    });
    const dereg_args = try mapOf(a, &.{.{ .key = "topic", .value = .{ .text = "tm_r" } }});
    const body = try topics_mod.beatBody(a, .{}, null);

    const Case = struct { market: ?u64, validator: ?u64 };
    for ([_]Case{ .{ .market = 60_000, .validator = null }, .{ .market = null, .validator = 20_000 }, .{ .market = 60_000, .validator = 20_000 }, .{ .market = null, .validator = null } }) |case| {
        var hm = HeadMap{};
        var ov: std.ArrayList(cbor.Entry) = .empty;
        if (case.market) |w| try ov.append(a, .{ .key = "market", .value = try mapOf(a, &.{.{ .key = "window", .value = .{ .uint = w } }}) });
        if (case.validator) |e| try ov.append(a, .{ .key = "validator", .value = try mapOf(a, &.{.{ .key = "every", .value = .{ .uint = e } }}) });
        try hm.m.put(a, "overlay/app", try s.putValue(a, try mapOf(a, &.{
            .{ .key = "kind", .value = .{ .text = "app" } },
            .{ .key = "name", .value = .{ .text = "overlay" } },
            .{ .key = "programs", .value = try mapOf(a, &.{
                .{ .key = "engine", .value = .{ .cid = engine } },
                .{ .key = "topic-demo", .value = .{ .cid = inst.topic_prog } },
            }) },
            .{ .key = "config", .value = try mapOf(a, &.{.{ .key = "overlay", .value = .{ .map = ov.items } }}) },
        })));
        const step = try config.resolve(a, s, hm.heads(), in, null);
        const roles = try config.rolesOf(a, step);
        const window = case.market orelse topics_mod.default_window_ms;
        const every = case.validator orelse topics_mod.default_every_ms;
        try std.testing.expectEqual(window, roles.market);
        try std.testing.expectEqual(every, roles.validator);
        const programs = step.get("programs").?;
        const self = try config.selfRole(a, s, step, null);

        // register: the subscribe (0.25.0: one, no -proof), then liveness (the market), then beacon (the validator) on
        // tm_r-live, its body the topic's beat body.
        const reg = (try topics_mod.withRoles(a, try topics_mod.register(a, &.{}, reg_args, programs, self), true, roles, body)).done;
        try std.testing.expectEqual(@as(usize, 3), reg.events.len);
        for (reg.events[0..1]) |ev| try std.testing.expectEqualStrings("subscribe", ev.getText("event").?);
        const live = reg.events[1];
        try std.testing.expectEqual(@as(usize, 3), live.map.len);
        try std.testing.expectEqualStrings("liveness", live.getText("event").?);
        try std.testing.expectEqualStrings("tm_r-live", live.getText("topic").?);
        try std.testing.expectEqual(window, live.getUint("window").?);
        const beat = reg.events[2];
        try std.testing.expectEqual(@as(usize, 4), beat.map.len);
        try std.testing.expectEqualStrings("beacon", beat.getText("event").?);
        try std.testing.expectEqualStrings("tm_r-live", beat.getText("topic").?);
        try std.testing.expectEqual(every, beat.getUint("every").?);
        try std.testing.expectEqualSlices(u8, body, beat.getBytes("body").?);
        // Idempotent: registered already, nothing emitted, the roles' events neither.
        const again = (try topics_mod.withRoles(a, try topics_mod.register(a, reg.list.?, reg_args, programs, self), true, roles, body)).done;
        try std.testing.expect(again.list == null and again.events.len == 0);
        // A refusal stays one.
        try std.testing.expect(try topics_mod.withRoles(a, try topics_mod.register(a, &.{}, try mapOf(a, &.{}), programs, self), true, roles, body) == .refused);

        // deregister reverses: the unsubscribe, then unliveness, then unbeacon.
        const dereg = (try topics_mod.withRoles(a, try topics_mod.deregister(a, reg.list.?, dereg_args), false, roles, "")).done;
        try std.testing.expectEqual(@as(usize, 3), dereg.events.len);
        try std.testing.expectEqualStrings("unliveness", dereg.events[1].getText("event").?);
        try std.testing.expectEqualStrings("tm_r-live", dereg.events[1].getText("topic").?);
        try std.testing.expectEqual(@as(usize, 2), dereg.events[2].map.len);
        try std.testing.expectEqualStrings("unbeacon", dereg.events[2].getText("event").?);
        try std.testing.expectEqualStrings("tm_r-live", dereg.events[2].getText("topic").?);
        try std.testing.expectEqual(@as(usize, 2), dereg.events[1].map.len);
        const none = (try topics_mod.withRoles(a, try topics_mod.deregister(a, dereg.list.?, dereg_args), false, roles, "")).done;
        try std.testing.expect(none.list == null and none.events.len == 0);
    }

    // A bad shape, or a window outside 1 000 ms .. a day: error.BadRoles (the engine refuses the registration).
    for ([_][]const u8{ "{\"window\":10}", "{}", "{\"window\":\"40s\"}", "40000", "{\"off\":true}" }) |text| {
        const bad = try mapOf(a, &.{.{ .key = "defaults", .value = try mapOf(a, &.{.{ .key = "overlayMarket", .value = .{ .text = text } }}) }});
        try std.testing.expectError(error.BadRoles, config.rolesOf(a, bad));
    }
    // A genesis-wired engine reads its defaults as they are; what they name not, the default.
    const wired = try config.rolesOf(a, genesis_in);
    try std.testing.expectEqual(@as(u64, 5000), wired.market);
    try std.testing.expectEqual(topics_mod.default_every_ms, wired.validator);

    // No switch: `market` and `validator` are no function of the engine (0.9.2's switch is gone), and
    // a set's record carries the topics alone.
    try std.testing.expect(!registry.isRegistration("market") and !registry.isRegistration("validator"));
    const rec = try topics_mod.recordOf(a, &.{.{ .topic = "tm_a", .program = "topic-demo" }});
    try std.testing.expectEqual(@as(usize, 2), rec.map.len);
}

test "the view digest (0.12.0, David 2026-10-09): count and an order-independent sum of outpoint hashes; admit folds in, spend folds out; the beat body; re-declared on change" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t1: [32]u8 = .{0x11} ** 32;
    const t2: [32]u8 = .{0x22} ** 32;
    const t3: [32]u8 = .{0x33} ** 32;

    // An outpoint's hash: sha256(txid ‖ vout as 4 bytes little-endian).
    var pre: [36]u8 = undefined;
    @memcpy(pre[0..32], &t1);
    @memcpy(pre[32..36], &[_]u8{ 7, 0, 0, 0 });
    var want: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&pre, &want, .{});
    try std.testing.expectEqualSlices(u8, &want, &state.outpointHash(t1, 7));

    // Order independence: the same outputs in any order of admission give the same view.
    const ops = [_]struct { [32]u8, u32 }{ .{ t1, 0 }, .{ t2, 1 }, .{ t3, 2 }, .{ t1, 3 } };
    const x = viewOf(&ops);
    const y = viewOf(&.{ ops[3], ops[1], ops[0], ops[2] });
    try std.testing.expect(x.eql(y));
    try std.testing.expectEqual(@as(u64, 4), x.count);
    // The digest is the sum mod 2^256 of the hashes (big-endian), not their concatenation or XOR.
    var sum: u256 = 0;
    for (ops) |o| sum +%= std.mem.readInt(u256, &state.outpointHash(o[0], o[1]), .big);
    var sb: [32]u8 = undefined;
    std.mem.writeInt(u256, &sb, sum, .big);
    try std.testing.expectEqualSlices(u8, &sb, &x.digest);
    // Spend folds out: interleaved admits and spends land where the remaining outputs alone do.
    var z: state.View = .{};
    z.fold(t2, 1, true);
    z.fold(t1, 0, true);
    z.fold(t2, 1, false);
    z.fold(t3, 2, true);
    z.fold(t1, 3, true);
    try std.testing.expect(z.eql(viewOf(&.{ .{ t3, 2 }, .{ t1, 0 }, .{ t1, 3 } })));
    z.fold(t1, 0, false);
    z.fold(t1, 3, false);
    z.fold(t3, 2, false);
    try std.testing.expect(z.eql(.{}));
    try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &z.digest);
    // Kept as 40 bytes: count (big-endian) ‖ digest.
    try std.testing.expect((try state.View.parse(&x.bytes())).eql(x));
    try std.testing.expectError(error.BadIndex, state.View.parse("short"));

    // The beat body: dag-cbor {view: {count, digest}} (no terms configured: no `terms`).
    const body = try cbor.decode(a, try topics_mod.beatBody(a, .{ .view = x }, null));
    try std.testing.expectEqual(@as(usize, 2), body.map.len); // view and tailDigest (0.14.0)
    try std.testing.expectEqual(@as(u64, 4), body.get("view").?.getUint("count").?);
    try std.testing.expectEqualSlices(u8, &x.digest, body.get("view").?.getBytes("digest").?);

    // Re-declared on change (an app's new beacon for the same topic replaces its previous one): one
    // beacon per registered topic whose view changed, with the body over its view now; a topic not
    // registered (a declared one), none.
    const list = [_]topics_mod.Entry{.{ .topic = "tm_a", .program = "topic-demo" }};
    const changes = [_]state.BeatChange{
        .{ .topic = "tm_a", .before = .{}, .now = .{ .view = x } },
        .{ .topic = "tm_declared", .before = .{}, .now = .{ .view = x } },
    };
    const evs = try topics_mod.beatEvents(a, .{ .validator = 30_000 }, &list, &.{}, &changes, &.{});
    try std.testing.expectEqual(@as(usize, 1), evs.len);
    try std.testing.expectEqualStrings("beacon", evs[0].getText("event").?);
    try std.testing.expectEqualStrings("tm_a-live", evs[0].getText("topic").?);
    try std.testing.expectEqual(@as(u64, 30_000), evs[0].getUint("every").?);
    try std.testing.expectEqualSlices(u8, try topics_mod.beatBody(a, .{ .view = x }, null), evs[0].getBytes("body").?);
}

test "lookup beats (0.12.0, David 2026-10-09): <service>-live for each registered lookup service; the body the program's own — fn beat at the declaration, a hook's answer to update it" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();

    // A lookup program with a beat and a hook that updates it.
    const P = struct {
        fn answer(_: Allocator, _: *lookup.Service, _: *lookup.Chain, _: Value) anyerror!lookup.Answer {
            return .{ .output_list = &.{} };
        }
        fn beat(_: Allocator, svc: *lookup.Service) anyerror![]const u8 {
            return if (std.mem.eql(u8, svc.name, "ls_x")) "price 1" else "";
        }
        fn rejected(_: Allocator, svc: *lookup.Service, _: []const u8, _: lookup.Tx) anyerror!void {
            try svc.beat("ls_x", "price 2");
            try svc.beat("ls_y", "price 3");
        }
    };
    const spec: lookup.Spec = .{ .maps = &.{"m"}, .answer = P.answer, .beat = P.beat, .rejected = P.rejected };
    const beat_arg = try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "lookup-beat" } },
        .{ .key = "app", .value = .{ .text = "amm" } },
        .{ .key = "service", .value = .{ .text = "ls_x" } },
        .{ .key = "program", .value = .{ .text = "x-lookup" } },
    });
    const h = try lookup.handle(a, spec, s, .regtest, null, null, "beat", beat_arg);
    try std.testing.expectEqualStrings("lookup-beat", h.answer.getText("kind").?);
    try std.testing.expectEqualStrings("price 1", h.answer.getBytes("body").?);
    // A program with no beat: the empty body.
    const plain: lookup.Spec = .{ .maps = &.{"m"}, .answer = P.answer };
    try std.testing.expectEqualStrings("", (try lookup.handle(a, plain, s, .regtest, null, null, "beat", beat_arg)).answer.getBytes("body").?);

    // A hook's answer carries the new bodies by service; calls.zig reads them in order.
    var raw_tx: [10]u8 = .{ 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; // version 1, no inputs, no outputs, locktime 0
    var h1: [32]u8 = undefined;
    var h2: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&raw_tx, &h1, .{});
    std.crypto.hash.sha2.Sha256.hash(&h1, &h2, .{});
    const tc = try a.dupe(u8, &c.store.hashCid(.tx, h2));
    try s.putBlock(tc, &raw_tx);
    const hooked = try lookup.handle(a, spec, s, .regtest, null, null, "rejected", try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "lookup-hook" } },
        .{ .key = "app", .value = .{ .text = "amm" } },
        .{ .key = "service", .value = .{ .text = "ls_x" } },
        .{ .key = "program", .value = .{ .text = "x-lookup" } },
        .{ .key = "topic", .value = .{ .text = "tm_a" } },
        .{ .key = "tx", .value = .{ .cid = tc } },
    }));
    var got: std.ArrayList(state.LookupBeat) = .empty;
    try calls.beatsOf(a, hooked.answer, &got);
    try std.testing.expectEqual(@as(usize, 2), got.items.len);
    try std.testing.expectEqualStrings("ls_x", got.items[0].service);
    try std.testing.expectEqualStrings("price 2", got.items[0].body);
    // A hook that sets none: no `beats`.
    var none: std.ArrayList(state.LookupBeat) = .empty;
    try calls.beatsOf(a, try mapOf(a, &.{.{ .key = "kind", .value = .{ .text = "lookup-hooked" } }}), &none);
    try std.testing.expectEqual(@as(usize, 0), none.items.len);

    // Re-declared: a beacon on <service>-live for each registered service given a body (the last per
    // service), none for an unregistered one.
    const later = [_]state.LookupBeat{ got.items[0], got.items[1], .{ .service = "ls_x", .body = "price 4" } };
    const evs = try topics_mod.beatEvents(a, .{ .validator = 30_000 }, &.{}, &.{"ls_x"}, &.{}, &later);
    try std.testing.expectEqual(@as(usize, 1), evs.len);
    try std.testing.expectEqualStrings("ls_x-live", evs[0].getText("topic").?);
    try std.testing.expectEqualStrings("price 4", evs[0].getBytes("body").?);
    // Declared and ended with the registration (0.12.1: liveness too, as a topic's — a skein keeps
    // the other peers' lookup beats as it keeps topic beats): liveness then beacon on
    // <service>-live at registerLookup, unliveness then unbeacon at deregisterLookup.
    const roles: topics_mod.Roles = .{ .market = 40_000, .validator = 30_000 };
    const on = try topics_mod.roleEvents(a, true, "ls_x", roles, "price 1");
    try std.testing.expectEqual(@as(usize, 2), on.len);
    try std.testing.expectEqualStrings("liveness", on[0].getText("event").?);
    try std.testing.expectEqualStrings("ls_x-live", on[0].getText("topic").?);
    try std.testing.expectEqual(@as(u64, 40_000), on[0].getUint("window").?);
    try std.testing.expectEqualStrings("beacon", on[1].getText("event").?);
    try std.testing.expectEqualStrings("ls_x-live", on[1].getText("topic").?);
    try std.testing.expectEqual(@as(u64, 30_000), on[1].getUint("every").?);
    try std.testing.expectEqualStrings("price 1", on[1].getBytes("body").?);
    const off = try topics_mod.roleEvents(a, false, "ls_x", roles, "");
    try std.testing.expectEqual(@as(usize, 2), off.len);
    try std.testing.expectEqualStrings("unliveness", off[0].getText("event").?);
    try std.testing.expectEqualStrings("ls_x-live", off[0].getText("topic").?);
    try std.testing.expectEqualStrings("unbeacon", off[1].getText("event").?);
    try std.testing.expectEqualStrings("ls_x-live", off[1].getText("topic").?);
}

test "a lookup raises its own events (0.27.0, David 2026-11-10: \"The Lookup is what handles its own storage and events\"): in its hook's own execution, in the order its hooks run, before the overlay's facts of that admission; nothing handed back; an answer still carrying `events` fails the step, the lookup named" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x11, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});

    // t1 admitted: ls_demo's own fact for its output, raised while its `admitted` hook ran — before
    // the overlay's `topic/output` fact for the same output (emitted after the hooks).
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const f0 = inst.wire_.facts.items.len;
    const d1 = try inst.admitted(try withFund(a, f, t1), t1.txid);
    try std.testing.expect(d1.admitted);
    const own = try std.fmt.allocPrint(a, "overlay/demo/output/{s}.0", .{&hdr.toHex(t1.txid)});
    const topic_out = try submit.topicOutputName(a, "overlay", t1.txid, 0);
    var at_own: ?usize = null;
    var at_topic: ?usize = null;
    for (inst.wire_.facts.items[f0..], f0..) |fx, i| {
        const n = fx.getText("event").?;
        if (at_own == null and std.mem.eql(u8, n, own)) at_own = i;
        if (at_topic == null and std.mem.eql(u8, n, topic_out)) at_topic = i;
    }
    try std.testing.expect(at_own.? < at_topic.?);
    try std.testing.expectEqualStrings("admitted", inst.wire_.facts.items[at_own.?].getText("state").?);

    // t2 spends it: `admitted` (t2's output) then `spent` (t1's), in the order the hooks ran; the
    // `spent` hook read its own earlier fact for the coin (`Service.latest`).
    const t2 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    inst.now = 2000;
    _ = try inst.admitted(try atomic(a, t2), t2.txid);
    const of1 = inst.wire_.factsNamed(own);
    try std.testing.expectEqual(@as(usize, 2), of1.len);
    try std.testing.expectEqualStrings("spent", of1[1].getText("state").?);
    try std.testing.expectEqualStrings(&hdr.toHex(t2.txid), of1[1].getText("spentBy").?);
    try std.testing.expect(of1[1].getBool("sawAdmitted").?);

    // A rejection heard by the subscription's step: the `rejected` hook's own facts (t2's output reverted,
    // t1's coin admitted again).
    inst.now = 3000;
    _ = try inst.chainStatus(t2.txid, "REJECTED", null);
    _ = try inst.watched(t2.txid);
    const of2 = inst.wire_.factsNamed(try std.fmt.allocPrint(a, "overlay/demo/output/{s}.0", .{&hdr.toHex(t2.txid)}));
    try std.testing.expectEqualStrings("reverted", of2[of2.len - 1].getText("state").?);
    try std.testing.expectEqualStrings("admitted", inst.wire_.factsNamed(own)[2].getText("state").?);

    // Nothing comes back in the answer: no `events` field.
    const hooked = try lookup.handleWith(a, ls.spec, ms.store(), .regtest, null, null, "admitted", try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "lookup-hook" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
        .{ .key = "service", .value = .{ .text = "ls_demo" } },
        .{ .key = "program", .value = .{ .text = "lookup-demo" } },
        .{ .key = "topic", .value = .{ .text = "tm_demo" } },
        .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, t1.txid)) } },
        .{ .key = "outputsToAdmit", .value = .{ .array = &.{} } },
        .{ .key = "coinsRetained", .value = .{ .array = &.{} } },
    }), inst.kernelOf());
    try std.testing.expect(hooked.answer.get("events") == null);
    // With no kernel (`handle`), a hook that emits is refused.
    const t3 = try spend(a, &f.tx, 1, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    try ms.store().putBlock(try a.dupe(u8, &c.store.hashCid(.tx, t3.txid)), t3.raw);
    try std.testing.expectError(error.NoKernel, lookup.handle(a, ls.spec, ms.store(), .regtest, null, null, "admitted", try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "lookup-hook" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
        .{ .key = "service", .value = .{ .text = "ls_demo" } },
        .{ .key = "program", .value = .{ .text = "lookup-demo" } },
        .{ .key = "topic", .value = .{ .text = "tm_demo" } },
        .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, t3.txid)) } },
        .{ .key = "outputsToAdmit", .value = .{ .array = try a.dupe(Value, &.{.{ .uint = 0 }}) } },
        .{ .key = "coinsRetained", .value = .{ .array = &.{} } },
    })));

    // A lookup built for the 0.20.4 contract (its answer hands back `events`): the step fails, the
    // lookup named; nothing emitted for it, nothing dropped silently.
    inst.old_contract = true;
    const t4 = try spend(a, &f.tx, 1, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    // 0.28.0: admitted in its intake step, so that step fails.
    try std.testing.expectError(error.LookupHandsBackEvents, inst.submitted(try withFund(a, f, t4)));
    try std.testing.expectEqualStrings("lookup-demo", calls.refused_by);
}

test "the beat's terms (0.16.0): the head <app>/terms's record, opaque, copied into each topic's beat body as `terms`; no head, no field; a change re-declares every topic's beacon; config.overlay.terms is no more" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    const engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    const genesis_in = try mapOf(a, &.{.{ .key = "defaults", .value = try mapOf(a, &.{.{ .key = "walletNetwork", .value = .{ .text = "regtest" } }}) }});
    const in = try withThread(a, s, genesis_in, engine);
    const appWith = struct {
        fn f(al: Allocator, st: Store, eng: []const u8, ov: Value) ![]const u8 {
            return st.putValue(al, try mapOf(al, &.{
                .{ .key = "kind", .value = .{ .text = "app" } },
                .{ .key = "name", .value = .{ .text = "overlay" } },
                .{ .key = "programs", .value = try mapOf(al, &.{.{ .key = "engine", .value = .{ .cid = eng } }}) },
                .{ .key = "config", .value = try mapOf(al, &.{.{ .key = "overlay", .value = ov }}) },
            }));
        }
    }.f;
    const v: state.View = viewOf(&.{.{ .{0x11} ** 32, 0 }});
    const reg = [_]topics_mod.Entry{ .{ .topic = "tm_a", .program = "p" }, .{ .topic = "tm_b", .program = "p" } };
    const beats = [_]state.Beat{ .{ .view = v }, .{} };
    var hm = HeadMap{};

    // config.overlay.terms (0.17.0, skein-amm#4): the initial value while no head <app>/terms is written.
    const initial = try mapOf(a, &.{.{ .key = "fee", .value = .{ .uint = 1 } }});
    try hm.m.put(a, "overlay/app", try appWith(a, s, engine, try mapOf(a, &.{.{ .key = "terms", .value = initial }})));
    {
        const st0 = try config.resolve(a, s, hm.heads(), in, null);
        try std.testing.expect((try config.rolesOf(a, st0)).terms == null); // rolesOf names none: termsOf does
        try std.testing.expect(st0.get("defaults").?.get("overlayTerms") == null);
        const t0 = (try config.termsOf(a, s, hm.heads(), "overlay")).?;
        try std.testing.expectEqualSlices(u8, try cbor.encode(a, initial), try cbor.encode(a, t0));
        // The head wins once written, its cleared null too.
        try hm.m.put(a, "overlay/terms", try s.putValue(a, .null));
        try std.testing.expect(try config.termsOf(a, s, hm.heads(), "overlay") == null);
        _ = hm.m.remove("overlay/terms");
    }
    try hm.m.put(a, "overlay/app", try appWith(a, s, engine, try mapOf(a, &.{})));
    const step = try config.resolve(a, s, hm.heads(), in, null);

    // Without: no head <app>/terms, no field (a market only; the beat stays).
    var plain = try config.rolesOf(a, step);
    plain.terms = try config.termsOf(a, s, hm.heads(), "overlay");
    try std.testing.expect(plain.terms == null);
    const plain_body = try cbor.decode(a, try topics_mod.beatBody(a, .{ .view = v }, plain.terms));
    try std.testing.expect(plain_body.get("terms") == null);
    try std.testing.expectEqual(@as(u64, 1), plain_body.get("view").?.getUint("count").?);

    // With: the head's record, as is (dag-cbor's map order is the encoder's: compare by encoding).
    const terms = try mapOf(a, &.{
        .{ .key = "lpFeeBps", .value = .{ .uint = 30 } },
        .{ .key = "validatorFeeBps", .value = .{ .uint = 5 } },
        .{ .key = "commissionBps", .value = .{ .uint = 0 } },
    });
    try std.testing.expectEqualStrings("overlay/terms", try config.termsHeadName(a, "overlay"));
    try hm.m.put(a, "overlay/terms", try s.putValue(a, terms));
    var roles = try config.rolesOf(a, step);
    roles.terms = try config.termsOf(a, s, hm.heads(), "overlay");
    try std.testing.expect(roles.terms != null);
    const body = try cbor.decode(a, try topics_mod.beatBody(a, .{ .view = v }, roles.terms));
    try std.testing.expectEqual(@as(usize, 3), body.map.len); // view, terms, tailDigest
    try std.testing.expectEqualSlices(u8, try cbor.encode(a, terms), try cbor.encode(a, body.get("terms").?));
    // A beacon re-declared on a view change carries them, and so does the register's.
    const evs = try topics_mod.beatEvents(a, roles, reg[0..1], &.{}, &.{.{ .topic = "tm_a", .before = .{}, .now = .{ .view = v } }}, &.{});
    try std.testing.expectEqualSlices(u8, try topics_mod.beatBody(a, .{ .view = v }, roles.terms), evs[0].getBytes("body").?);
    const reg_body = try cbor.decode(a, (try topics_mod.roleEvents(a, true, "tm_a", roles, try topics_mod.beatBody(a, .{}, roles.terms)))[1].getBytes("body").?);
    try std.testing.expect(reg_body.get("terms") != null);

    // After a change (the rebeat): every registered topic's liveness (0.20.1: the market's window now)
    // then its beacon, its body over its beat now, the new terms.
    const changed = try mapOf(a, &.{
        .{ .key = "lpFeeBps", .value = .{ .uint = 30 } },
        .{ .key = "validatorFeeBps", .value = .{ .uint = 5 } },
        .{ .key = "commissionBps", .value = .{ .uint = 25 } },
    });
    try hm.m.put(a, "overlay/terms", try s.putValue(a, changed));
    roles.terms = try config.termsOf(a, s, hm.heads(), "overlay");
    const re = try topics_mod.rebeatEvents(a, roles, &reg, &beats);
    try std.testing.expectEqual(@as(usize, 4), re.len);
    for (0..reg.len) |i| {
        const l = re[2 * i];
        try std.testing.expectEqualStrings("liveness", l.getText("event").?);
        try std.testing.expectEqualStrings(try std.mem.concat(a, u8, &.{ reg[i].topic, "-live" }), l.getText("topic").?);
        try std.testing.expectEqual(topics_mod.default_window_ms, l.getUint("window").?);
    }
    for (0..reg.len) |i| {
        const e = re[2 * i + 1];
        const r = reg[i];
        const b = beats[i];
        try std.testing.expectEqualStrings("beacon", e.getText("event").?);
        try std.testing.expectEqualStrings(try std.mem.concat(a, u8, &.{ r.topic, "-live" }), e.getText("topic").?);
        try std.testing.expectEqual(topics_mod.default_every_ms, e.getUint("every").?);
        try std.testing.expectEqualSlices(u8, try topics_mod.beatBody(a, b, roles.terms), e.getBytes("body").?);
        const t = (try cbor.decode(a, e.getBytes("body").?)).get("terms").?;
        try std.testing.expectEqual(@as(u64, 25), t.getUint("commissionBps").?);
    }
    // Cleared (the app writes the record null): none again, and the rebeat's bodies carry no terms.
    try hm.m.put(a, "overlay/terms", try s.putValue(a, .null));
    roles.terms = try config.termsOf(a, s, hm.heads(), "overlay");
    try std.testing.expect(roles.terms == null);
    for (try topics_mod.rebeatEvents(a, roles, &reg, &beats)) |e| if (e.getBytes("body")) |bb| try std.testing.expect((try cbor.decode(a, bb)).get("terms") == null);
}

test "rebeat re-declares the liveness window (0.20.1, 2026-11-04): the pair a register declares, the market's window now, so a window declared under an older default is replaced" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const reg = [_]topics_mod.Entry{ .{ .topic = "tm_a", .program = "p" }, .{ .topic = "tm_b", .program = "p" } };
    const beats = [_]state.Beat{ .{}, .{} };
    // A configured window (config.overlay.market) and the defaults: each rebeat carries the window now.
    for ([_]topics_mod.Roles{ .{}, .{ .market = 45_000, .validator = 15_000 } }) |roles| {
        const re = try topics_mod.rebeatEvents(a, roles, &reg, &beats);
        try std.testing.expectEqual(@as(usize, 2 * reg.len), re.len);
        for (reg, 0..) |r, i| {
            // Exactly what a register of the same topic declares (`roleEvents`, one helper `livePair`).
            const on = try topics_mod.roleEvents(a, true, r.topic, roles, try topics_mod.beatBody(a, beats[i], roles.terms));
            try std.testing.expectEqual(@as(usize, 2), on.len);
            for (on, re[2 * i .. 2 * i + 2]) |want, got| try std.testing.expectEqualSlices(u8, try cbor.encode(a, want), try cbor.encode(a, got));
            try std.testing.expectEqual(roles.market, re[2 * i].getUint("window").?);
            try std.testing.expectEqual(roles.validator, re[2 * i + 1].getUint("every").?);
        }
    }
    // 0.20.2: the lookup services' liveness alone (their beacon bodies are their programs'), the
    // registered then the CONFIGURED ones (config.overlay.lookups, registered by nobody: the rack's
    // discovery keeps ls_color from its manifest), each `<service>-live` with the market's window now.
    const app: Value = try mapOf(a, &.{.{ .key = "config", .value = try mapOf(a, &.{.{ .key = "overlay", .value = try mapOf(a, &.{
        .{ .key = "lookups", .value = try mapOf(a, &.{ .{ .key = "ls_color", .value = .{ .text = "color-lookup" } }, .{ .key = "ls_reg", .value = .{ .text = "x" } } }) },
    }) }}) }});
    const regd = [_][]const u8{"ls_reg"};
    const conf = try configured.of(a, app, &.{}, &regd);
    const confNames = try configured.lookupNames(a, conf);
    try std.testing.expectEqual(@as(usize, 1), confNames.len); // ls_reg is the registration's
    const roles = topics_mod.Roles{ .market = 300_000 };
    const lev = try topics_mod.rebeatLookupEvents(a, roles, &regd, confNames);
    try std.testing.expectEqual(@as(usize, 2), lev.len);
    for (lev, [_][]const u8{ "ls_reg-live", "ls_color-live" }) |e, want| {
        try std.testing.expectEqualStrings("liveness", e.getText("event").?);
        try std.testing.expectEqualStrings(want, e.getText("topic").?);
        try std.testing.expectEqual(@as(u64, 300_000), e.getUint("window").?);
        try std.testing.expect(e.get("body") == null);
    }
    // A lookup service's liveness alone (its beacon body is its program's): `<service>-live`, the window now.
    const l = try topics_mod.livenessEvent(a, "ls_x", 300_000);
    try std.testing.expectEqualStrings("liveness", l.getText("event").?);
    try std.testing.expectEqualStrings("ls_x-live", l.getText("topic").?);
    try std.testing.expectEqual(@as(u64, 300_000), l.getUint("window").?);
}

/// fund (mined) → t1 (mints a token) → t2 (spends it into a new one), both unproven.
const Chain3 = struct { k: Keys, f: Fund, t1: Spent, t2: Spent };

fn chain3(a: Allocator, inst: *Instance) !Chain3 {
    const k = try keys(0x42);
    const f = try fund(a, 0x33, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const t2 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    return .{ .k = k, .f = f, .t1 = t1, .t2 = t2 };
}

fn uintsOf(v: ?Value) ![]const u64 {
    const xs = v.?.array;
    const out = try std.testing.allocator.alloc(u64, xs.len);
    for (xs, out) |x, *o| o.* = x.uint;
    return out;
}

fn expectUints(want: []const u64, v: ?Value) !void {
    const got = try uintsOf(v);
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualSlices(u64, want, got);
}

test "oldest first (skein-overlay#1): a two-transaction BEEF recorded first, whole, then judged in order and admitted in order in the intake step (SPEC 7)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try chain3(a, &inst);
    const two = try beef.serialize(a, .{ .version = beef.V2, .bumps = x.f.bumps, .entries = try a.dupe(beef.Entry, &.{
        x.f.entry,
        .{ .txid = x.t1.txid, .format = .raw, .raw = x.t1.raw, .tx = x.t1.tx },
        .{ .txid = x.t2.txid, .format = .raw, .raw = x.t2.raw, .tx = x.t2.tx },
    }) });

    // The check: fund, t1, t2 judged in that order; t2's previous coins count t1's token, which the
    // walk took before it (not admitted yet).
    try std.testing.expect((try inst.admits(two)) == null);
    try std.testing.expectEqual(@as(usize, 3), inst.count("identify"));

    // The intake: the chain stage records the submission's BEEF first, once, whole, before the
    // handler (2026-11-30); the handler calls no ingest.
    const rec0 = inst.recorded.items.len;
    const t = try inst.take(two);
    const both = t.stepped;
    try std.testing.expectEqual(rec0 + 1, inst.recorded.items.len);
    try std.testing.expectEqualSlices(u8, &x.t2.txid, &inst.recorded.items[rec0]);
    const ev = try ms.store().getValue(a, t.submission.?);
    const earlier = ev.getArray("earlier").?;
    // The items: t1 (taken), then the subject; fund (taken by no topic) is no item.
    try std.testing.expectEqual(@as(usize, 1), earlier.len);
    try std.testing.expectEqualStrings(&hdr.toHex(x.t1.txid), earlier[0].getText("txid").?);
    try expectUints(&.{0}, earlier[0].getArray("topics").?[0].get("outputsToAdmit"));
    try expectUints(&.{}, earlier[0].getArray("topics").?[0].get("previousCoins"));
    const subj = ev.getArray("topics").?[0];
    try expectUints(&.{0}, subj.get("previousCoins"));
    try expectUints(&.{0}, subj.get("coinsToRetain"));
    try expectUints(&.{0}, subj.get("outputsToAdmit"));
    // The chain app took both (the Atomic BEEF verifies as a BEEF of its own): unproven. Each item
    // the chain app holds: its context and its subscription.
    var chb = try inst.chain();
    try std.testing.expectEqual(c.state.Status.unproven, try chb.status(x.t1.txid));
    try std.testing.expectEqual(c.state.Status.unproven, try chb.status(x.t2.txid));
    for ([_][32]u8{ x.f.txid, x.t1.txid, x.t2.txid }) |tt| {
        try std.testing.expect(try inst.pending(tt));
    }
    // fund (proven, taken by no topic): its verdict `rejected` at its intake.
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"rejected"}), inst.wire_.verdicts(x.f.txid));

    // t1 admitted, then t2 — in order, in this step; t2 retains t1's token; the facts.
    try std.testing.expect(both.admitted);
    try std.testing.expectEqual(@as(usize, 2), both.admissions.len);
    try std.testing.expectEqualSlices(u8, &x.t1.txid, &both.admissions[0].txid);
    try std.testing.expectEqualSlices(u8, &x.t2.txid, &both.admissions[1].txid);
    try std.testing.expectEqualSlices(u32, &.{0}, both.admissions[1].applied[0].coins_to_retain);
    const o1 = inst.wire_.factsNamed(try submit.topicOutputName(a, "overlay", x.t1.txid, 0));
    try std.testing.expectEqual(@as(usize, 2), o1.len);
    try std.testing.expectEqualStrings("admitted", o1[0].getText("state").?);
    try std.testing.expectEqualStrings("spent", o1[1].getText("state").?);
    try std.testing.expectEqualStrings(&hdr.toHex(x.t2.txid), o1[1].getText("spentBy").?);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(x.t2.txid));
    try std.testing.expectEqual(@as(usize, 2), inst.count("admitted"));
    try std.testing.expectEqual(@as(usize, 1), inst.count("spent"));
    var st = try inst.load();
    try std.testing.expect(try st.isApplied("tm_demo", x.t1.txid));
    try std.testing.expect(try st.isApplied("tm_demo", x.t2.txid));
    const sp = (try st.spender("tm_demo", x.t1.txid, 0)).?;
    try std.testing.expect(sp.retained and std.mem.eql(u8, &sp.txid, &x.t2.txid));
    try std.testing.expectEqual(@as(usize, 1), (try st.inTopic("tm_demo", false)).len);
    // Resubmitted: judged before.
    try std.testing.expect((try inst.judgeOf(two)).unchanged);
    // The intake facts delivered to the subscriptions (each item's `pending`, fund's `mined`): nothing more.
    const n = inst.count("admitted");
    for ([_][32]u8{ x.t1.txid, x.t2.txid }) |tt| try std.testing.expect(!(try inst.answer(tt)).admitted);
    try std.testing.expect(!(try inst.answer(x.f.txid)).admitted);
    try std.testing.expectEqual(n, inst.count("admitted"));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"rejected"}), inst.wire_.verdicts(x.f.txid));
}













// ---------------------------------------------------------------- 0.7.2 (shruggr/skein#112)


/// The submission message's args: `{beef, topics: ["tm_demo"]}`.
fn submitArgs(a: Allocator, bytes: []const u8) !Value {
    return mapOf(a, &.{
        .{ .key = "beef", .value = .{ .bytes = bytes } },
        .{ .key = "topics", .value = .{ .array = try a.dupe(Value, &.{.{ .text = "tm_demo" }}) } },
    });
}




/// fund, t1, t2 in one BEEF (the puller's shape: a block's transactions back to back).
fn chainBeef(a: Allocator, x: Chain3) ![]const u8 {
    return beef.serialize(a, .{ .version = beef.V2, .bumps = x.f.bumps, .entries = try a.dupe(beef.Entry, &.{
        x.f.entry,
        .{ .txid = x.t1.txid, .format = .raw, .raw = x.t1.raw, .tx = x.t1.tx },
        .{ .txid = x.t2.txid, .format = .raw, .raw = x.t2.raw, .tx = x.t2.tx },
    }) });
}

test "a parent admitted at its intake (0.28.0: nothing in flight, skein-overlay#6's pause on it gone): a child carrying it is judged at once with its token live and admitted in one pass; a copy of the parent judged before" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try chain3(a, &inst);

    // t1 submitted: recorded by the chain stage, admitted in its handler's step.
    const parent = try withFund(a, x.f, x.t1);
    try std.testing.expect((try inst.submitted(parent)).admitted);
    try std.testing.expect(!(try inst.undecided(x.t1.txid)));

    // t2 arrives with t1 in its BEEF: t1 is held (read as txid-only), not an item again; t2 judged
    // with t1's token live and admitted in its own intake step.
    const two = try chainBeef(a, x);
    const t = try inst.take(two);
    const ev = try ms.store().getValue(a, t.submission.?);
    try std.testing.expect(ev.get("earlier") == null);
    try expectUints(&.{0}, ev.getArray("topics").?[0].get("previousCoins"));
    const done = t.stepped;
    try std.testing.expect(done.admitted);
    try std.testing.expectEqualSlices(u32, &.{0}, done.applied[0].coins_to_retain);
    try std.testing.expect(try inst.applied(x.t2.txid));
    // A copy of t1 alone: judged before.
    try std.testing.expect((try inst.judgeOf(parent)).unchanged);
}












test "the manifest (skein next, SPEC 3 and 7; step 1, WP-O2): services [chain], no requires; the submit and sync rows with NO handler — the gate then the chain's check on submit, the chain's check on sync — their callback overlay/chain and answer rows; the callback event row taking the chain service (handler heard); the two answer reads; the commands with role root, the reads with role anyone; no row of the old forms" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const j = try std.json.parseFromSliceLeaky(std.json.Value, a, @embedFile("etc/app.json"), .{});
    // The chain service (WP-K5) replaces `requires: ["chain/1"]` (no installed app provides it here).
    try std.testing.expect(j.object.get("requires") == null);
    try expectStrings(j.object.get("services").?, &.{"chain"});
    // The rows in this order (the kernel's A5 fixture's order).
    const order = [_][]const u8{
        "/overlay/submit",                                  "/overlay/sync",
        "overlay/chain",                                    "/overlay/submitted",
        "/overlay/synced",                                  "/overlay/register",
        "/overlay/deregister",                              "/overlay/registerLookup",
        "/overlay/deregisterLookup",                        "/overlay/lookup",
        "/overlay/listTopicManagers",                       "/overlay/listLookupServiceProviders",
        "/overlay/getDocumentationForTopicManager",         "/overlay/getDocumentationForLookupServiceProvider",
        "/overlay/holds",                                   "/overlay/anchors",
        "/overlay/admitted",                                "/overlay/syncFrame",
    };
    const rows = j.object.get("routes").?.array.items;
    try std.testing.expectEqual(order.len, rows.len);
    for (order, rows) |w, r| try std.testing.expectEqualStrings(w, (r.object.get("path") orelse r.object.get("name").?).string);
    // CF3: every function this app's rows name is `<app>.<program>.<fn>` (the app has four programs);
    // a row with no handler names its callback under the app's own name.
    for (rows) |r| {
        if (r.object.get("handler")) |h| {
            try std.testing.expect(std.mem.startsWith(u8, h.string, "overlay.overlay."));
        } else try std.testing.expect(std.mem.startsWith(u8, r.object.get("callback").?.string, "overlay/"));
        if (r.object.get("checks")) |cs| for (cs.array.items) |ch| {
            if (std.mem.startsWith(u8, ch.string, "overlay.")) try std.testing.expect(std.mem.startsWith(u8, ch.string, "overlay.overlay."));
        };
        try std.testing.expect(r.object.get("recheck") == null);
    }
    // The two BEEF rows: role anyone, content-proven, the body just the BEEF; no handler of their own.
    const sub = (try manifestRow(a, "/overlay/submit")).?;
    try std.testing.expectEqualStrings("request", sub.get("kind").?.string);
    try std.testing.expectEqualStrings("anyone", sub.get("role").?.string);
    try expectStrings(sub.get("checks").?, &.{ "overlay.overlay.admits", "chain.beef" });
    try std.testing.expect(sub.get("handler") == null);
    try std.testing.expectEqualStrings("overlay/chain", sub.get("callback").?.string);
    try std.testing.expectEqualStrings("/overlay/submitted", sub.get("answer").?.string);
    const syn = (try manifestRow(a, "/overlay/sync")).?;
    try std.testing.expectEqualStrings("request", syn.get("kind").?.string);
    try std.testing.expectEqualStrings("anyone", syn.get("role").?.string);
    try expectStrings(syn.get("checks").?, &.{"chain.beef"});
    try std.testing.expect(syn.get("handler") == null);
    try std.testing.expectEqualStrings("overlay/chain", syn.get("callback").?.string);
    try std.testing.expectEqualStrings("/overlay/synced", syn.get("answer").?.string);
    // The callback: the event row taking only the chain service's arrivals, its handler `heard`.
    const ev = rows[2].object;
    try std.testing.expectEqualStrings("event", ev.get("kind").?.string);
    try std.testing.expectEqualStrings("overlay/chain", ev.get("name").?.string);
    try std.testing.expectEqualStrings("chain", ev.get("service").?.string);
    try std.testing.expectEqualStrings("overlay.overlay.heard", ev.get("handler").?.string);
    try std.testing.expectEqualStrings(submit.heard_fn, "heard");
    // The commands: role root, no checks (CF1: register takes no BEEF).
    for ([_][]const u8{ "register", "deregister", "registerLookup", "deregisterLookup" }) |f| {
        const r = (try manifestRow(a, try std.fmt.allocPrint(a, "/overlay/{s}", .{f}))).?;
        try std.testing.expectEqualStrings("request", r.get("kind").?.string);
        try std.testing.expectEqualStrings("root", r.get("role").?.string);
        try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "overlay.overlay.{s}", .{f}), r.get("handler").?.string);
        try std.testing.expect(r.get("checks") == null);
    }
    // The reads: role anyone, no checks, no service, the engine's function the handler.
    const want = [_][2][]const u8{
        .{ "/overlay/submitted", "submitted" },
        .{ "/overlay/synced", "synced" },
        .{ "/overlay/lookup", "lookup" },
        .{ "/overlay/listTopicManagers", "listTopicManagers" },
        .{ "/overlay/listLookupServiceProviders", "listLookupServiceProviders" },
        .{ "/overlay/getDocumentationForTopicManager", "topicDocumentation" },
        .{ "/overlay/getDocumentationForLookupServiceProvider", "lookupDocumentation" },
        .{ "/overlay/holds", "holds" },
        .{ "/overlay/anchors", "anchors" },
        .{ "/overlay/admitted", "admitted" },
        .{ "/overlay/syncFrame", "sync" },
    };
    for (want) |w| {
        const r = (try manifestRow(a, w[0])).?;
        try std.testing.expectEqualStrings("read", r.get("kind").?.string);
        try std.testing.expectEqualStrings("anyone", r.get("role").?.string);
        try std.testing.expect(r.get("checks") == null and r.get("recheck") == null and r.get("service") == null);
        try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "overlay.overlay.{s}", .{w[1]}), r.get("handler").?.string);
    }
    // No row of the old forms: no handler submit / syncIntake, no recheck unjudged.
    const text = @embedFile("etc/app.json");
    for ([_][]const u8{ "overlay.overlay.submit\"", "overlay.overlay.syncIntake", "overlay.overlay.unjudged", "chain/1" }) |gone|
        try std.testing.expect(std.mem.indexOf(u8, text, gone) == null);
    // The configuration as before: the demo topics and lookup; no config.overlay.gossip, no filters map.
    try std.testing.expect(j.object.get("filters") == null);
    const ov = j.object.get("config").?.object.get("overlay").?.object;
    try std.testing.expect(ov.get("gossip") == null);
    try std.testing.expectEqualStrings("topic-demo", ov.get("topics").?.object.get("tm_demo").?.string);
    try std.testing.expectEqualStrings("topic-chain-demo", ov.get("topics").?.object.get("tm_chain_demo").?.string);
    try std.testing.expectEqualStrings("lookup-demo", ov.get("lookups").?.object.get("ls_demo").?.object.get("program").?.string);
}


/// The manifest's route at (transport, address) — transport absent is mailbox — or null.
/// The manifest's row at `path` (skein next: rows in the new format — no transport, address, filters).
fn manifestRow(a: Allocator, path: []const u8) !?std.json.ObjectMap {
    const j = try std.json.parseFromSliceLeaky(std.json.Value, a, @embedFile("etc/app.json"), .{});
    for (j.object.get("routes").?.array.items) |r| {
        try std.testing.expect(r.object.get("transport") == null and r.object.get("address") == null and r.object.get("filters") == null);
        if (r.object.get("path")) |p| if (std.mem.eql(u8, p.string, path)) return r.object;
    }
    return null;
}

fn expectStrings(v: std.json.Value, want: []const []const u8) !void {
    const fs = v.array.items;
    try std.testing.expectEqual(want.len, fs.len);
    for (want, fs) |w, f| try std.testing.expectEqualStrings(w, f.string);
}

// ---------------------------------------------------------------- 0.11.0: registered lookup services

const lookups_mod = @import("src/lookups.zig");

test "registerLookup / deregisterLookup (0.11.0, David 2026-10-08): the set under <app>/lookups, idempotent, refusals; separate from the topics' register" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    const prog = try s.putValue(a, try mapOf(a, &.{.{ .key = "kind", .value = .{ .text = "program" } }}));
    const programs = try mapOf(a, &.{ .{ .key = "lookup-demo", .value = .{ .cid = prog } }, .{ .key = "other", .value = .{ .cid = prog } } });
    const args = struct {
        fn of(al: Allocator, service: ?[]const u8, program: ?[]const u8, topics: ?[]const []const u8) !Value {
            var es: std.ArrayList(cbor.Entry) = .empty;
            if (service) |x| try es.append(al, .{ .key = "service", .value = .{ .text = x } });
            if (program) |p| try es.append(al, .{ .key = "program", .value = .{ .text = p } });
            if (topics) |ts| {
                const xs = try al.alloc(Value, ts.len);
                for (ts, xs) |t, *x| x.* = .{ .text = t };
                try es.append(al, .{ .key = "topics", .value = .{ .array = xs } });
            }
            return .{ .map = es.items };
        }
    }.of;

    // The calls, by `fn`: their own pair, apart from register / deregister.
    for ([_][]const u8{ "registerLookup", "deregisterLookup", "register" }) |x| try std.testing.expect(registry.isRegistration(x));
    try std.testing.expect(!registry.isRegistration("lookup"));
    try std.testing.expectEqualStrings("amm/lookups", try lookups_mod.headName(a, "amm"));

    // Register: the set, answered {service, active}.
    const reg = (try lookups_mod.register(a, &.{}, try args(a, "ls_x", "lookup-demo", &.{"tm_x"}), programs)).done;
    try std.testing.expectEqual(@as(usize, 1), reg.list.?.len);
    try std.testing.expectEqualStrings("ls_x", reg.answer.getText("service").?);
    try std.testing.expect(reg.answer.get("active").?.boolean);
    try std.testing.expectEqual(@as(usize, 2), reg.answer.map.len);
    // A second, sorted by service; no topics: every topic served.
    const two = (try lookups_mod.register(a, reg.list.?, try args(a, "ls_a", "lookup-demo", null), programs)).done.list.?;
    try std.testing.expectEqualStrings("ls_a", two[0].service);
    try std.testing.expect(two[0].topics == null);
    try std.testing.expectEqualStrings("tm_x", two[1].topics.?[0]);
    // Idempotent: the same again writes nothing.
    const again = (try lookups_mod.register(a, two, try args(a, "ls_x", "lookup-demo", &.{"tm_x"}), programs)).done;
    try std.testing.expect(again.list == null and again.answer.get("active").?.boolean);
    // Refused: no service, no program, an empty service, an unknown role, topics not a list of
    // names, another program or other topics for a registered service.
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, null, "lookup-demo", null), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "ls_y", null, null), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "", "lookup-demo", null), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "ls_y", "nope", null), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try mapOf(a, &.{ .{ .key = "service", .value = .{ .text = "ls_y" } }, .{ .key = "program", .value = .{ .text = "lookup-demo" } }, .{ .key = "topics", .value = .{ .text = "tm_x" } } }), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "ls_y", "lookup-demo", &.{""}), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "ls_x", "other", &.{"tm_x"}), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "ls_x", "lookup-demo", &.{"tm_y"}), programs) == .refused);
    try std.testing.expect(try lookups_mod.register(a, two, try args(a, "ls_x", "lookup-demo", null), programs) == .refused);

    // The record round-trips.
    const rec = try lookups_mod.recordOf(a, two);
    try std.testing.expectEqualStrings("overlay-lookups", rec.getText("kind").?);
    try std.testing.expectEqualDeep(two, try lookups_mod.entriesOf(a, rec));
    try std.testing.expectError(error.BadLookupSet, lookups_mod.entriesOf(a, try mapOf(a, &.{.{ .key = "kind", .value = .{ .text = "overlay-topics" } }})));

    // Deregister: the set without it; again (or never registered), nothing, active false.
    const dereg = (try lookups_mod.deregister(a, two, try args(a, "ls_x", null, null))).done;
    try std.testing.expectEqual(@as(usize, 1), dereg.list.?.len);
    try std.testing.expect(!dereg.answer.get("active").?.boolean);
    const none = (try lookups_mod.deregister(a, dereg.list.?, try args(a, "ls_x", null, null))).done;
    try std.testing.expect(none.list == null and !none.answer.get("active").?.boolean);
    try std.testing.expect(try lookups_mod.deregister(a, two, try mapOf(a, &.{})) == .refused);
}

test "a registered lookup is served as a configured one (0.11.0): /lookup routes it, the listing lists it, its hooks reach it; a declared one keeps its own; an unknown name is not supported" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};
    const engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    try hm.m.put(a, "overlay/app", try appRecordOf(a, s, "overlay", engine, inst.topic_prog, inst.lookup_prog, &.{.{ .key = "tm_demo", .value = .{ .text = "topic-demo" } }}, &.{}));
    const in = try withThread(a, s, try mapOf(a, &.{}), engine);
    const before = try config.resolve(a, s, hm.heads(), in, null);
    const declared = try calls.configObject(a, before, "overlayLookups");

    // Not registered: not served (the route's 400 "Lookup service not supported"; no wildcard).
    try std.testing.expect((try calls.configuredProgram(before, declared, "ls_mandala_x")) == null);

    // Registered: in overlayLookups beside the declared, {program, topics?}; the declared one keeps its own.
    const reg = (try lookups_mod.register(a, &.{}, try mapOf(a, &.{
        .{ .key = "service", .value = .{ .text = "ls_reg" } },
        .{ .key = "program", .value = .{ .text = "lookup-demo" } },
        .{ .key = "topics", .value = .{ .array = try a.dupe(Value, &.{.{ .text = "tm_demo" }}) } },
    }), before.get("programs").?)).done.list.?;
    const shadow = (try lookups_mod.register(a, reg, try mapOf(a, &.{
        .{ .key = "service", .value = .{ .text = "ls_demo" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    }), before.get("programs").?)).done.list.?;
    try hm.m.put(a, "overlay/lookups", try s.putValue(a, try lookups_mod.recordOf(a, shadow)));
    const now = try config.resolve(a, s, hm.heads(), in, null);
    const served = try calls.configObject(a, now, "overlayLookups");
    try std.testing.expectEqual(@as(usize, 2), served.count());
    try std.testing.expectEqualSlices(u8, inst.lookup_prog, (try calls.configuredProgram(now, served, "ls_reg")).?);
    try std.testing.expectEqualSlices(u8, inst.lookup_prog, (try calls.configuredProgram(now, served, "ls_demo")).?);
    try std.testing.expectEqualStrings("tm_demo", served.get("ls_reg").?.object.get("topics").?.array.items[0].string);
    try std.testing.expect((try calls.configuredProgram(now, served, "ls_other")) == null);
    // The lookup-call names the role it is called as: the program's index (lookup.zig `indexOf`).
    const arg = try calls.lookupArg(a, now, "ls_reg", try mapOf(a, &.{}));
    try std.testing.expectEqualStrings("lookup-demo", arg.getText("program").?);
    // The listing's names (routes.zig `listing` walks this map): both.
    try std.testing.expectEqualStrings("ls_demo", served.keys()[0]);
    try std.testing.expectEqualStrings("ls_reg", served.keys()[1]);
    // Its listeners: ls_reg hears tm_demo; tm_other no one but ls_demo (which hears every served topic).
    const ls_ = try calls.listeners(a, now, "tm_demo");
    try std.testing.expectEqual(@as(usize, 2), ls_.len);
    try std.testing.expectEqualStrings("lookup-demo", ls_[1].role);
}

test "admitted-output hooks reach a lookup program once, not once per name (0.11.0): one index shared by its names, each call naming the name it was called as" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    // Three names on one program, all hearing tm_demo: one declared, two as registration would add them.
    inst.in = try config.withLookups(a, inst.in, &.{
        .{ .service = "ls_demo_a", .program = "lookup-demo", .topics = &.{"tm_demo"} },
        .{ .service = "ls_demo_b", .program = "lookup-demo" },
    });
    try std.testing.expectEqual(@as(usize, 3), (try calls.listeners(a, inst.in, "tm_demo")).len);
    const targets = try calls.hookTargets(a, inst.in, "tm_demo");
    try std.testing.expectEqual(@as(usize, 1), targets.len);
    try std.testing.expectEqualStrings("ls_demo", targets[0].service);
    try std.testing.expectEqualStrings("lookup-demo", targets[0].role);

    const k = try keys(0x5a);
    const f = try fund(a, 0x6b, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    try std.testing.expect((try inst.admitted(try withFund(a, f, t1), t1.txid)).admitted);
    try std.testing.expectEqual(@as(usize, 1), inst.count("admitted"));
    // A spend of it: one `spent`, one `admitted`, once each.
    const t2 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const t2_beef = try beef.serialize(a, .{ .version = beef.V2, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{ f.entry, .{ .txid = t1.txid, .format = .raw, .raw = t1.raw, .tx = t1.tx }, .{ .txid = t2.txid, .format = .raw, .raw = t2.raw, .tx = t2.tx } }) });
    try std.testing.expect((try inst.admitted(t2_beef, t2.txid)).admitted);
    try std.testing.expectEqual(@as(usize, 2), inst.count("admitted"));
    try std.testing.expectEqual(@as(usize, 1), inst.count("spent"));
    // One index (ls_demo's: `Spec.index`), so the outputs are there whichever name.
    try std.testing.expectEqual(@as(usize, 1), try inst.lookTopic());
}

/// A lookup program serving any name: its index counts admissions; it answers the name it was
/// called as and the count (the shared index, 0.11.0).
const Shared = struct {
    fn admitted(_: Allocator, svc: *lookup.Service, _: []const u8, tx: lookup.Tx, _: []const u32, _: []const u32) anyerror!void {
        try svc.map("seen").add(&tx.txid);
    }
    fn answer(a: Allocator, svc: *lookup.Service, _: *lookup.Chain, _: Value) anyerror!lookup.Answer {
        return .{ .freeform = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "called", .value = .{ .text = svc.name } },
            .{ .key = "index", .value = .{ .text = svc.index } },
            .{ .key = "seen", .value = .{ .uint = (try svc.map("seen").prefixed(&.{})).len } },
        }) } };
    }
    const spec: lookup.Spec = .{ .maps = &.{"seen"}, .answer = answer, .admitted = admitted };
};

test "a lookup program's index (0.11.0): Spec.index, else ls_<role> after the role it is called as; every name it serves reads the one index and knows its own name" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    // The index: the spec's, else the role's, else (an engine naming no role) the called name.
    const call = struct {
        fn of(al: Allocator, kind: []const u8, service: []const u8, program: ?[]const u8, rest: []const cbor.Entry) !Value {
            var es: std.ArrayList(cbor.Entry) = .empty;
            try es.appendSlice(al, &.{
                .{ .key = "kind", .value = .{ .text = kind } },
                .{ .key = "app", .value = .{ .text = "mandala" } },
                .{ .key = "service", .value = .{ .text = service } },
            });
            if (program) |p| try es.append(al, .{ .key = "program", .value = .{ .text = p } });
            try es.appendSlice(al, rest);
            return .{ .map = es.items };
        }
    }.of;
    try std.testing.expectEqualStrings("ls_demo", try lookup.indexOf(a, ls.spec, try call(a, "lookup-call", "ls_other", "lookup-demo", &.{})));
    try std.testing.expectEqualStrings("ls_mandala-lookup", try lookup.indexOf(a, Shared.spec, try call(a, "lookup-call", "ls_mandala_x", "mandala-lookup", &.{})));
    try std.testing.expectEqualStrings("ls_x", try lookup.indexOf(a, Shared.spec, try call(a, "lookup-call", "ls_y", "ls_x", &.{})));
    try std.testing.expectEqualStrings("ls_y", try lookup.indexOf(a, Shared.spec, try call(a, "lookup-call", "ls_y", null, &.{})));
    try std.testing.expectEqualStrings("mandala/ls_mandala-lookup", try lookup.headName(a, "mandala", "ls_mandala-lookup"));

    // A hook under one name, a lookup under another: the same index, each answer naming its own call.
    const k = try keys(0x21);
    const f = try fund(a, 0x22, 1, &k.p2pkh);
    try s.putBlock(&c.store.hashCid(.tx, f.txid), f.raw);
    const hooked = try lookup.handle(a, Shared.spec, s, .regtest, null, null, "admitted", try call(a, "lookup-hook", "ls_mandala_a", "mandala-lookup", &.{
        .{ .key = "topic", .value = .{ .text = "tm_mandala_a" } },
        .{ .key = "tx", .value = .{ .cid = try a.dupe(u8, &c.store.hashCid(.tx, f.txid)) } },
        .{ .key = "outputsToAdmit", .value = .{ .array = try a.dupe(Value, &.{.{ .uint = 0 }}) } },
    }));
    const st = hooked.state.?;
    try std.testing.expectEqualStrings("ls_mandala-lookup", (try s.getValue(a, st)).getText("service").?);
    for ([_][]const u8{ "ls_mandala_a", "ls_mandala_b" }) |name| {
        const got = (try lookup.handle(a, Shared.spec, s, .regtest, st, null, "lookup", try call(a, "lookup-call", name, "mandala-lookup", &.{.{ .key = "query", .value = try mapOf(a, &.{}) }}))).answer.get("result").?;
        try std.testing.expectEqualStrings(name, got.getText("called").?);
        try std.testing.expectEqualStrings("ls_mandala-lookup", got.getText("index").?);
        try std.testing.expectEqual(@as(u64, 1), got.getUint("seen").?);
    }
    // Another index's record is not this one's.
    try std.testing.expectError(error.BadState, lookup.handle(a, Shared.spec, s, .regtest, st, null, "lookup", try call(a, "lookup-call", "ls_q", "other-lookup", &.{.{ .key = "query", .value = try mapOf(a, &.{}) }})));
}


/// A BUMP for a block of two transactions, `x` at offset 0 and `y` at 1, both flagged (BRC-74).
fn pairPath(a: Allocator, height: u32, x: [32]u8, y: [32]u8) ![]const u8 {
    var path: std.ArrayList(u8) = .empty;
    try path.appendSlice(a, &.{ @intCast(height), 0x01, 0x02, 0x00, 0x02 });
    try path.appendSlice(a, &x);
    try path.appendSlice(a, &.{ 0x01, 0x02 });
    try path.appendSlice(a, &y);
    return path.items;
}

fn dbl(x: [32]u8, y: [32]u8) [32]u8 {
    return c.store.dblSha256(&(x ++ y));
}

/// Admitted at its proof: submitted (recorded by the chain stage), mined by `path`, the proven answer stepped.
/// skein-sdk 0.21.0: a path saved earlier that covers `txid` (a pair's sibling) linked it already, so
/// the chain app has it mined at intake and the thread's first step admits it.
fn admittedProven(inst: *Instance, bytes: []const u8, txid: [32]u8, path: []const u8) !void {
    const first = try inst.submitted(bytes);
    _ = try inst.ingest(bytes);
    try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(txid, "MINED", path));
    const later = try inst.answer(txid);
    try std.testing.expect(first.admitted != later.admitted);
}

test "anchors (0.14.0, shruggr/skein#150): BRC-136's root and anchor per height from the topic's genesis, kept as proofs land; the tail; the beat; the locator; the admitted lists with a compound BUMP" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const zero: [32]u8 = .{0} ** 32;
    const x: [32]u8 = .{0x11} ** 32;
    const y: [32]u8 = .{0x22} ** 32;
    const z: [32]u8 = .{0x33} ** 32;

    // ------------------------------------------------ the root: none → zero; one → itself; more → Bitcoin's tree, the odd last paired with itself
    try std.testing.expectEqualSlices(u8, &zero, &(try state.basmRoot(a, &.{})));
    try std.testing.expectEqualSlices(u8, &x, &(try state.basmRoot(a, &.{x})));
    try std.testing.expectEqualSlices(u8, &dbl(x, y), &(try state.basmRoot(a, &.{ x, y })));
    try std.testing.expectEqualSlices(u8, &dbl(dbl(x, y), dbl(z, z)), &(try state.basmRoot(a, &.{ x, y, z })));
    try std.testing.expectEqualSlices(u8, &c.store.dblSha256(&(x ++ y ++ z)), &state.anchorStep(x, y, z));

    // ------------------------------------------------ the locator: tip, tip-1, tip-2, tip-4, tip-8 … then genesis
    try std.testing.expectEqualSlices(u32, &.{ 20, 19, 18, 16, 12, 4, 0 }, try state.locatorHeights(a, .{ .genesis = 0, .tip = 20 }));
    try std.testing.expectEqualSlices(u32, &.{ 20, 19, 18, 16, 12, 10 }, try state.locatorHeights(a, .{ .genesis = 10, .tip = 20 }));
    try std.testing.expectEqualSlices(u32, &.{5}, try state.locatorHeights(a, .{ .genesis = 5, .tip = 5 }));

    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x33, 4, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t1 = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const t2 = try spend(a, &f.tx, 1, &.{.{ 1, &k.token }}, k.priv);
    const t3 = try spend(a, &f.tx, 2, &.{.{ 1, &k.token }}, k.priv);
    const t4 = try spend(a, &f.tx, 3, &.{.{ 1, &k.token }}, k.priv);
    const h2 = mine(hdr.hash(&f.h1), dbl(t1.txid, t2.txid), 1_700_001_000);
    const h3 = mine(hdr.hash(&h2), .{0x77} ** 32, 1_700_001_600);
    const h4 = mine(hdr.hash(&h3), t3.txid, 1_700_002_200);
    const pair = try pairPath(a, 2, t1.txid, t2.txid);

    // ------------------------------------------------ t1 admitted on acceptance: in the tail, no tip yet
    _ = try inst.admitted(try withFund(a, f, t1), t1.txid);
    {
        var st = try inst.load();
        const b = try st.beat("tm_demo");
        try std.testing.expect(b.tip == null and b.genesis == null);
        try std.testing.expect(b.tail.eql(viewOf(&.{.{ t1.txid, 0 }})));
        const body = try cbor.decode(a, try topics_mod.beatBody(a, b, null));
        try std.testing.expect(body.get("tipHeight") == null and body.get("tipAnchor") == null);
        try std.testing.expectEqualSlices(u8, &b.tail.digest, body.getBytes("tailDigest").?);
        try std.testing.expect(inst.view_changes[0].now.eql(b));
    }

    // ------------------------------------------------ its proof (the watch): mined at 2, the tail empty; genesis = tip = 2
    try inst.headers(&.{ &h2, &h3, &h4 });
    _ = try inst.chainStatus(t1.txid, "MINED", pair);
    _ = try inst.watched(t1.txid);
    const a2_alone = state.anchorStep(zero, hdr.hash(&h2), t1.txid);
    {
        var st = try inst.load();
        const b = try st.beat("tm_demo");
        try std.testing.expectEqual(@as(?u32, 2), b.genesis);
        try std.testing.expectEqual(@as(u32, 2), b.tip.?.height);
        try std.testing.expectEqualSlices(u8, &a2_alone, &b.tip.?.anchor);
        try std.testing.expect(b.tail.eql(.{}));
        // The step's beat changed: the beacon is declared again.
        try std.testing.expectEqual(@as(usize, 1), inst.view_changes.len);
        try std.testing.expect(inst.view_changes[0].now.eql(b));
    }

    // ------------------------------------------------ t2, proven first: the same block, after t1 in block order
    try admittedProven(&inst, try withFund(a, f, t2), t2.txid, pair);
    const a2 = state.anchorStep(zero, hdr.hash(&h2), dbl(t1.txid, t2.txid));
    // ------------------------------------------------ t3 at 4: the span 2..4, an empty height between
    try admittedProven(&inst, try withFund(a, f, t3), t3.txid, try soloPath(a, 4, t3.txid));
    const a3 = state.anchorStep(a2, hdr.hash(&h3), zero);
    const a4 = state.anchorStep(a3, hdr.hash(&h4), t3.txid);
    // ------------------------------------------------ t4 accepted, not mined: the tail
    _ = try inst.admitted(try withFund(a, f, t4), t4.txid);
    {
        var st = try inst.load();
        const b = try st.beat("tm_demo");
        try std.testing.expectEqual(@as(?u32, 2), b.genesis);
        try std.testing.expectEqual(@as(u32, 4), b.tip.?.height);
        try std.testing.expectEqualSlices(u8, &a4, &b.tip.?.anchor);
        try std.testing.expect(b.tail.eql(viewOf(&.{.{ t4.txid, 0 }})));
        try std.testing.expectEqualSlices(u8, &a2, &(try st.anchorAt("tm_demo", 2)).?.anchor);
        // 0.22.0: no row at 3 (no mined transaction there); the chain still runs through it (a4 over a3).
        try std.testing.expect((try st.anchorAt("tm_demo", 3)) == null);
        try std.testing.expectEqualSlices(u8, &a4, &(try st.anchorAt("tm_demo", 4)).?.anchor);
        try std.testing.expectEqualSlices(u8, &t3.txid, &(try st.anchorAt("tm_demo", 4)).?.root);
        try std.testing.expect((try st.anchorAt("tm_demo", 1)) == null and (try st.anchorAt("tm_demo", 5)) == null);
        const body = try cbor.decode(a, try topics_mod.beatBody(a, b, null));
        try std.testing.expectEqual(@as(u64, 4), body.getUint("tipHeight").?);
        try std.testing.expectEqualSlices(u8, &a4, body.getBytes("tipAnchor").?);
        try std.testing.expectEqualSlices(u8, &b.tail.digest, body.getBytes("tailDigest").?);

        // The admitted lists: only heights with admissions, txids in block order, a compound BUMP whose
        // root is the header's and which flags each.
        const got = try st.minedBlocks("tm_demo", 0, std.math.maxInt(u32), 100, 10_000);
        try std.testing.expect(got.next == null);
        try std.testing.expectEqual(@as(usize, 2), got.blocks.len);
        try std.testing.expectEqual(@as(u32, 2), got.blocks[0].height);
        try std.testing.expectEqualSlices(u8, &hdr.hash(&h2), &got.blocks[0].block);
        try std.testing.expectEqualSlices([32]u8, &.{ t1.txid, t2.txid }, got.blocks[0].txids);
        const bump = try bsvz.spv.MerklePath.parse(a, got.blocks[0].bump);
        try std.testing.expectEqual(@as(u32, 2), bump.block_height);
        try std.testing.expectEqualSlices(u8, &dbl(t1.txid, t2.txid), &(try bump.computeRoot(a, null)).bytes);
        for (bump.path[0]) |l| try std.testing.expect(l.txid orelse false);
        try std.testing.expectEqualSlices([32]u8, &.{t3.txid}, got.blocks[1].txids);
        // A limit: the height to go on from; a span bound likewise.
        const one = try st.minedBlocks("tm_demo", 0, std.math.maxInt(u32), 1, 10_000);
        try std.testing.expectEqual(@as(usize, 1), one.blocks.len);
        try std.testing.expectEqual(@as(?u32, 3), one.next);
        const short = try st.minedBlocks("tm_demo", 3, std.math.maxInt(u32), 100, 1);
        try std.testing.expectEqual(@as(usize, 0), short.blocks.len);
        try std.testing.expectEqual(@as(?u32, 4), short.next);
        try std.testing.expectEqual(@as(usize, 0), (try st.minedBlocks("tm_demo", 3, 3, 100, 10_000)).blocks.len);

        // The reads' answers.
        const an = try routes.anchorsAnswer(a, &st, "tm_demo", null);
        try std.testing.expectEqual(@as(u64, 2), an.getUint("genesisHeight").?);
        try std.testing.expectEqual(@as(u64, 4), an.getUint("tipHeight").?);
        const loc = an.getArray("anchors").?;
        try std.testing.expectEqual(@as(usize, 2), loc.len); // 4, 2 (0.22.0: 3 has no row; tip-1 taken down to 2)
        try std.testing.expectEqual(@as(u64, 4), loc[0].getUint("height").?);
        try std.testing.expectEqualStrings(&std.fmt.bytesToHex(a4, .lower), loc[0].getText("anchor").?);
        try std.testing.expectEqual(@as(u64, 2), loc[1].getUint("height").?);
        try std.testing.expectEqualSlices(u32, &.{ 4, 2 }, try st.locator("tm_demo", .{ .genesis = 2, .tip = 4 }));
        const named = try routes.anchorsAnswer(a, &st, "tm_demo", &.{ 9, 3, 4 });
        try std.testing.expectEqual(@as(usize, 1), named.getArray("anchors").?.len);
        try std.testing.expectEqual(@as(u64, 4), named.getArray("anchors").?[0].getUint("height").?);
        const ad = try routes.admittedAnswer(a, &st, "tm_demo", 0, std.math.maxInt(u32), 100);
        const blk = ad.getArray("blocks").?[0];
        try std.testing.expectEqualStrings(&hdr.toHex(hdr.hash(&h2)), blk.getText("blockHash").?);
        try std.testing.expectEqualStrings(&hdr.toHex(t1.txid), blk.getArray("txids").?[0].text);
        try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "{x}", .{got.blocks[0].bump}), blk.getText("bump").?);
        try std.testing.expect(ad.get("nextHeight").? == .null);
        try std.testing.expectEqual(@as(usize, 0), (try routes.anchorsAnswer(a, &st, "tm_other", null)).getArray("anchors").?.len);
    }

    // ------------------------------------------------ holds (0.14.0): with the chain state's BEEF; a spend the topic took, `judged`
    const t5 = try spend(a, &t3.tx, 0, &.{.{ 1, &k.p2pkh }}, k.priv);
    try std.testing.expectEqualSlices(u32, &.{0}, (try inst.admitted(try atomic(a, t5), t5.txid)).applied[0].coins_removed);
    {
        var st = try inst.load();
        const h1 = (try st.holds(&.{"tm_demo"}, t1.txid)).?;
        const ans = try routes.heldAnswer(a, &st, h1);
        try std.testing.expectEqualStrings("admitted", ans.getText("via").?);
        const got = try beef.parse(a, try hexBytes(a, ans.getText("beef").?));
        try std.testing.expectEqualSlices(u8, &t1.txid, &got.subject().?);
        const h5 = (try st.holds(&.{"tm_demo"}, t5.txid)).?;
        try std.testing.expect(h5.via == .judged and h5.outpoint == null);
        const ans5 = try routes.heldAnswer(a, &st, h5);
        try std.testing.expect(ans5.get("outpoint") == null);
        try std.testing.expectEqualSlices(u8, &t5.txid, &(try beef.parse(a, try hexBytes(a, ans5.getText("beef").?))).subject().?);
    }

    // ------------------------------------------------ another instance, the same history in another order: the same anchors
    {
        var ms2 = c.store.MemStore.init(std.testing.allocator);
        defer ms2.deinit();
        var other = try Instance.init(a, &ms2);
        try other.headers(&.{ &f.h1, &h2, &h3, &h4 });
        try admittedProven(&other, try withFund(a, f, t3), t3.txid, try soloPath(a, 4, t3.txid));
        try admittedProven(&other, try withFund(a, f, t2), t2.txid, pair);
        {
            var st = try other.load();
            try std.testing.expect(!std.mem.eql(u8, &a4, &(try st.beat("tm_demo")).tip.?.anchor));
        }
        try admittedProven(&other, try withFund(a, f, t1), t1.txid, pair);
        var st = try other.load();
        const b = try st.beat("tm_demo");
        try std.testing.expectEqual(@as(?u32, 2), b.genesis);
        try std.testing.expectEqualSlices(u8, &a4, &b.tip.?.anchor);
        try std.testing.expect(b.tail.eql(.{}));
    }

    // ------------------------------------------------ t3's judgement removed: the tip back to 2, the anchors above gone
    // (0.25.0: a proven transaction is never rejected by the chain app — its latest status is its proof —
    // so the judgements are removed here directly, as an unwind does.)
    try unapplyIn(&inst, t3.txid);
    {
        var st = try inst.load();
        const b = try st.beat("tm_demo");
        try std.testing.expectEqual(@as(u32, 2), b.tip.?.height);
        try std.testing.expectEqualSlices(u8, &a2, &b.tip.?.anchor);
        try std.testing.expect((try st.anchorAt("tm_demo", 3)) == null and (try st.anchorAt("tm_demo", 4)) == null);
    }
    // ------------------------------------------------ t4 rejected while unmined: out of the tail
    _ = try inst.chainStatus(t4.txid, "REJECTED", null);
    _ = try inst.watched(t4.txid);
    {
        var st = try inst.load();
        try std.testing.expect((try st.beat("tm_demo")).tail.eql(.{}));
    }
    // ------------------------------------------------ t1 and t2 removed: no span, no anchors
    try unapplyIn(&inst, t2.txid);
    {
        var st = try inst.load();
        try std.testing.expectEqualSlices(u8, &a2_alone, &(try st.beat("tm_demo")).tip.?.anchor);
    }
    try unapplyIn(&inst, t1.txid);
    {
        var st = try inst.load();
        const b = try st.beat("tm_demo");
        try std.testing.expect(b.tip == null and b.genesis == null);
        try std.testing.expect((try st.anchorAt("tm_demo", 2)) == null);
    }
}

/// A transaction's judgements removed from the overlay's state directly (`State.unapply`).
fn unapplyIn(inst: *Instance, txid: [32]u8) !void {
    var st = try inst.stepLoad(try inst.node.headersRoot());
    _ = try st.unapply(&.{"tm_demo"}, txid);
    inst.ov_root = try st.save();
}

fn hexBytes(a: Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

// ---------------------------------------------------------------- 0.15.0: the sync protocol (skein-overlay#5)

fn syncFrame(a: Allocator, es: []const cbor.Entry) ![]u8 {
    return cbor.encode(a, .{ .map = try a.dupe(cbor.Entry, es) });
}

fn locatorFrame(a: Allocator, tp: []const u8, entries: []const struct { u64, []const u8 }) ![]u8 {
    const loc = try a.alloc(Value, entries.len);
    for (entries, loc) |e, *v| v.* = try mapOf(a, &.{ .{ .key = "height", .value = .{ .uint = e[0] } }, .{ .key = "anchor", .value = .{ .bytes = e[1] } } });
    return syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "locator" } }, .{ .key = "topic", .value = .{ .text = tp } }, .{ .key = "locator", .value = .{ .array = loc } } });
}

/// One frame through `syncAnswer`, its answer round-tripped through dag-cbor as the wire carries it.
fn syncAsk(a: Allocator, st: *state.State, frame: []const u8) !Value {
    return cbor.decode(a, try cbor.encode(a, try routes.syncAnswer(a, st, &.{"tm_demo"}, frame)));
}

fn expectSyncError(v: Value, message: []const u8) !void {
    try std.testing.expectEqualStrings("error", v.getText("kind").?);
    try std.testing.expectEqualStrings(message, v.getText("message").?);
}

test "the sync protocol (0.15.0, skein-overlay#5): fn sync a filter on the libp2p row; locator agreement, admitted ranges, a transaction's BEEF; errors for a topic not served, an unknown kind, a frame not dag-cbor" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const zero: [32]u8 = .{0} ** 32;

    // ------------------------------------------------ the manifest: a read row (skein next), the frame the request body
    {
        const r = (try manifestRow(a, "/overlay/syncFrame")).?;
        try std.testing.expectEqualStrings("read", r.get("kind").?.string);
        try std.testing.expectEqualStrings("overlay.overlay.sync", r.get("handler").?.string);
        for ([_][]const u8{ "/overlay/anchors", "/overlay/admitted", "/overlay/holds" }) |p| try std.testing.expect((try manifestRow(a, p)) != null);
    }

    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x33, 4, &k.p2pkh);
    try inst.headers(&.{&f.h1});

    // ------------------------------------------------ before anything is mined: no span, no agreement
    {
        var st = try inst.load();
        const ans = try syncAsk(a, &st, try locatorFrame(a, "tm_demo", &.{}));
        try std.testing.expectEqualStrings("locator", ans.getText("kind").?);
        try std.testing.expectEqualStrings("tm_demo", ans.getText("topic").?);
        try std.testing.expect(ans.get("genesisHeight") == null and ans.get("tipHeight") == null and ans.get("agreedHeight") == null);
    }

    const t1 = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const t2 = try spend(a, &f.tx, 1, &.{.{ 1, &k.token }}, k.priv);
    const t3 = try spend(a, &f.tx, 2, &.{.{ 1, &k.token }}, k.priv);
    const h2 = mine(hdr.hash(&f.h1), dbl(t1.txid, t2.txid), 1_700_001_000);
    const h3 = mine(hdr.hash(&h2), .{0x77} ** 32, 1_700_001_600);
    const h4 = mine(hdr.hash(&h3), t3.txid, 1_700_002_200);
    const pair = try pairPath(a, 2, t1.txid, t2.txid);
    try inst.headers(&.{ &h2, &h3, &h4 });
    try admittedProven(&inst, try withFund(a, f, t1), t1.txid, pair);
    try admittedProven(&inst, try withFund(a, f, t2), t2.txid, pair);
    try admittedProven(&inst, try withFund(a, f, t3), t3.txid, try soloPath(a, 4, t3.txid));
    const a2 = state.anchorStep(zero, hdr.hash(&h2), dbl(t1.txid, t2.txid));
    const a3 = state.anchorStep(a2, hdr.hash(&h3), zero);
    const a4 = state.anchorStep(a3, hdr.hash(&h4), t3.txid);
    const other: [32]u8 = .{0x99} ** 32;

    var st = try inst.load();

    // ------------------------------------------------ the locator: the highest height where the anchors agree
    {
        // Agree at every height named: the highest, 4.
        const all = try syncAsk(a, &st, try locatorFrame(a, "tm_demo", &.{ .{ 4, &a4 }, .{ 3, &a3 }, .{ 2, &a2 } }));
        try std.testing.expectEqualStrings("locator", all.getText("kind").?);
        try std.testing.expectEqual(@as(u64, 2), all.getUint("genesisHeight").?);
        try std.testing.expectEqual(@as(u64, 4), all.getUint("tipHeight").?);
        try std.testing.expectEqual(@as(u64, 4), all.getUint("agreedHeight").?);
        // A peer ahead of us (heights past our tip) that agrees below: 2, whatever the order named (0.22.0:
        // no row at 3, an empty height, so a3 named there agrees on nothing).
        const below = try syncAsk(a, &st, try locatorFrame(a, "tm_demo", &.{ .{ 2, &a2 }, .{ 6, &other }, .{ 4, &other }, .{ 3, &a3 } }));
        try std.testing.expectEqual(@as(u64, 2), below.getUint("agreedHeight").?);
        // Agreeing only at the genesis.
        const low = try syncAsk(a, &st, try locatorFrame(a, "tm_demo", &.{ .{ 4, &other }, .{ 3, &other }, .{ 2, &a2 } }));
        try std.testing.expectEqual(@as(u64, 2), low.getUint("agreedHeight").?);
        // Agreeing at none (another history; heights below our genesis): the span, no agreedHeight.
        const none = try syncAsk(a, &st, try locatorFrame(a, "tm_demo", &.{ .{ 4, &other }, .{ 2, &other }, .{ 1, &a2 }, .{ 0, &zero } }));
        try std.testing.expect(none.get("agreedHeight") == null);
        try std.testing.expectEqual(@as(u64, 2), none.getUint("genesisHeight").?);
        try std.testing.expectEqual(@as(u64, 4), none.getUint("tipHeight").?);
        // An empty locator: the span only.
        const empty = try syncAsk(a, &st, try locatorFrame(a, "tm_demo", &.{}));
        try std.testing.expect(empty.get("agreedHeight") == null);
        try std.testing.expectEqual(@as(u64, 2), empty.getUint("genesisHeight").?);
        try std.testing.expectEqual(@as(u64, 4), empty.getUint("tipHeight").?);
        // No `locator` at all: the same.
        const missing = try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "locator" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } } }));
        try std.testing.expect(missing.get("agreedHeight") == null and missing.getUint("tipHeight").? == 4);
        // Entries without a height or an anchor (bytes) do not count.
        const odd = try syncAsk(a, &st, try syncFrame(a, &.{
            .{ .key = "kind", .value = .{ .text = "locator" } },
            .{ .key = "topic", .value = .{ .text = "tm_demo" } },
            .{ .key = "locator", .value = .{ .array = &.{
                try mapOf(a, &.{ .{ .key = "height", .value = .{ .uint = 4 } }, .{ .key = "anchor", .value = .{ .text = try a.dupe(u8, &std.fmt.bytesToHex(a4, .lower)) } } }),
                try mapOf(a, &.{.{ .key = "anchor", .value = .{ .bytes = &a3 } }}),
                try mapOf(a, &.{ .{ .key = "height", .value = .{ .uint = 2 } }, .{ .key = "anchor", .value = .{ .bytes = &a2 } } }),
            } } },
        }));
        try std.testing.expectEqual(@as(u64, 2), odd.getUint("agreedHeight").?);
        // A height that is not one: the reads' 400, as an error frame.
        const neg = try syncAsk(a, &st, try syncFrame(a, &.{
            .{ .key = "kind", .value = .{ .text = "locator" } },
            .{ .key = "topic", .value = .{ .text = "tm_demo" } },
            .{ .key = "locator", .value = .{ .array = &.{try mapOf(a, &.{ .{ .key = "height", .value = .{ .nint = 0 } }, .{ .key = "anchor", .value = .{ .bytes = &a2 } } })} } },
        }));
        try expectSyncError(neg, "Invalid request: heights must be a comma list of heights");
    }

    // ------------------------------------------------ admitted: as /admitted answers, with kind
    {
        const ans = try syncAsk(a, &st, try syncFrame(a, &.{
            .{ .key = "kind", .value = .{ .text = "admitted" } },
            .{ .key = "topic", .value = .{ .text = "tm_demo" } },
            .{ .key = "fromHeight", .value = .{ .uint = 0 } },
            .{ .key = "toHeight", .value = .{ .uint = 10 } },
            .{ .key = "limit", .value = .{ .uint = 1_000 } },
        }));
        try std.testing.expectEqualStrings("admitted", ans.getText("kind").?);
        try std.testing.expectEqualStrings("tm_demo", ans.getText("topic").?);
        const http = try routes.admittedAnswer(a, &st, "tm_demo", 0, 10, 1_000);
        try std.testing.expectEqualSlices(u8, try cbor.encode(a, http.get("blocks").?), try cbor.encode(a, ans.get("blocks").?));
        const blocks = ans.getArray("blocks").?;
        try std.testing.expectEqual(@as(usize, 2), blocks.len);
        try std.testing.expectEqual(@as(u64, 2), blocks[0].getUint("height").?);
        try std.testing.expectEqualStrings(&hdr.toHex(hdr.hash(&h2)), blocks[0].getText("blockHash").?);
        try std.testing.expectEqualStrings(&hdr.toHex(t1.txid), blocks[0].getArray("txids").?[0].text);
        try std.testing.expectEqualStrings(&hdr.toHex(t2.txid), blocks[0].getArray("txids").?[1].text);
        try std.testing.expect(blocks[0].getText("bump") != null);
        try std.testing.expectEqualStrings(&hdr.toHex(t3.txid), blocks[1].getArray("txids").?[0].text);
        try std.testing.expect(ans.get("nextHeight").? == .null);
        // A limit: the height to go on from.
        const one = try syncAsk(a, &st, try syncFrame(a, &.{
            .{ .key = "kind", .value = .{ .text = "admitted" } },
            .{ .key = "topic", .value = .{ .text = "tm_demo" } },
            .{ .key = "fromHeight", .value = .{ .uint = 2 } },
            .{ .key = "toHeight", .value = .{ .uint = 4 } },
            .{ .key = "limit", .value = .{ .uint = 1 } },
        }));
        try std.testing.expectEqual(@as(usize, 1), one.getArray("blocks").?.len);
        try std.testing.expectEqual(@as(u64, 3), one.getUint("nextHeight").?);
        // No range named: the defaults (genesis to tip).
        const all = try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "admitted" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } } }));
        try std.testing.expectEqual(@as(usize, 2), all.getArray("blocks").?.len);
        const bad = try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "admitted" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "fromHeight", .value = .{ .nint = 4 } } }));
        try expectSyncError(bad, "Invalid request: fromHeight must be a height");
    }

    // ------------------------------------------------ tx: the chain state's Atomic BEEF as bytes; absent when not held
    {
        const ans = try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "tx" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "txid", .value = .{ .text = &hdr.toHex(t1.txid) } } }));
        try std.testing.expectEqualStrings("tx", ans.getText("kind").?);
        try std.testing.expectEqualStrings(&hdr.toHex(t1.txid), ans.getText("txid").?);
        try std.testing.expectEqual(@as(usize, 3), ans.map.len);
        try std.testing.expectEqualSlices(u8, &t1.txid, &(try beef.parse(a, ans.getBytes("beef").?)).subject().?);
        try std.testing.expectEqualSlices(u8, try state.beefFor(try st.chainRead(), t1.txid), ans.getBytes("beef").?);
        const not_held = try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "tx" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "txid", .value = .{ .text = &hdr.toHex(other) } } }));
        try std.testing.expectEqualStrings("tx", not_held.getText("kind").?);
        try std.testing.expect(not_held.get("beef") == null);
        try std.testing.expectEqual(@as(usize, 2), not_held.map.len);
        const upper = try a.dupe(u8, &hdr.toHex(t1.txid));
        for (upper) |*ch| ch.* = std.ascii.toUpper(ch.*);
        try expectSyncError(try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "tx" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "txid", .value = .{ .text = upper } } })), "tx: txid is hex");
        try expectSyncError(try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "tx" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "txid", .value = .{ .bytes = &t1.txid } } })), "tx: txid is hex");
    }

    // ------------------------------------------------ tail (0.20.0): the admitted transactions not mined, in admission order
    {
        const tail_frame = try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "tail" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } } });
        const none = try syncAsk(a, &st, tail_frame);
        try std.testing.expectEqualStrings("tail", none.getText("kind").?);
        try std.testing.expectEqualStrings("tm_demo", none.getText("topic").?);
        try std.testing.expectEqual(@as(usize, 0), none.getArray("txids").?.len); // all three mined
        // Two unmined admissions, the later one first by txid order: admission order wins.
        const t4 = try spend(a, &f.tx, 3, &.{.{ 1, &k.token }}, k.priv);
        const t5 = try spend(a, &t4.tx, 0, &.{.{ 1, &k.token }}, k.priv);
        inst.now = 2000;
        try std.testing.expect((try inst.admitted(try withFund(a, f, t4), t4.txid)).admitted);
        inst.now = 3000;
        try std.testing.expect((try inst.admitted(try atomic(a, t5), t5.txid)).admitted);
        var st2 = try inst.load();
        const two = (try syncAsk(a, &st2, tail_frame)).getArray("txids").?;
        try std.testing.expectEqual(@as(usize, 2), two.len);
        try std.testing.expectEqualStrings(&hdr.toHex(t4.txid), two[0].text);
        try std.testing.expectEqualStrings(&hdr.toHex(t5.txid), two[1].text);
        try std.testing.expect((try st2.tipsOf("tm_demo")).tail.count > 0);
        // t4 mined: out of the tail.
        const h5 = mine(hdr.hash(&h4), t4.txid, 1_700_002_800);
        try inst.headers(&.{&h5});
        _ = try inst.chainStatus(t4.txid, "MINED", try soloPath(a, 5, t4.txid));
        _ = try inst.watched(t4.txid);
        st2 = try inst.load();
        const after = (try syncAsk(a, &st2, tail_frame)).getArray("txids").?;
        try std.testing.expectEqual(@as(usize, 1), after.len);
        try std.testing.expectEqualStrings(&hdr.toHex(t5.txid), after[0].text);
    }

    // ------------------------------------------------ errors: not served, no topic, unknown kind, not dag-cbor
    {
        try expectSyncError(try syncAsk(a, &st, try locatorFrame(a, "tm_other", &.{.{ 4, &a4 }})), "tm_other is not served here");
        try expectSyncError(try syncAsk(a, &st, try syncFrame(a, &.{.{ .key = "kind", .value = .{ .text = "locator" } }})), "no topic");
        try expectSyncError(try syncAsk(a, &st, try syncFrame(a, &.{ .{ .key = "kind", .value = .{ .text = "gossip" } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } } })), "no request gossip");
        try expectSyncError(try syncAsk(a, &st, "\xa1\x64kind"), "not dag-cbor");
        try expectSyncError(try syncAsk(a, &st, ""), "not dag-cbor");
        try expectSyncError(try syncAsk(a, &st, try cbor.encode(a, .{ .text = "tm_demo" })), "no topic");
    }
}

// ---------------------------------------------------------------- register by call (0.18.0)

/// A registration's effects in memory (registry.zig `Fx`): the heads a map (a head moved reads back
/// moved, as in a step), the events and kept records collected, the overlay's state under
/// `<app>/state` over the Instance's chain state, the Instance's topic and lookup programs and wire.
const FakeFx = struct {
    inst: *Instance,
    hm: *HeadMap,
    events: std.ArrayList(Value) = .empty,
    kept: std.ArrayList([]const u8) = .empty,
    /// The subscriptions made (`on(name, fn)`), one per (name, fn) as the kernel keeps them.
    subs: std.ArrayList([2][]const u8) = .empty,

    fn advance(ctx: *anyopaque, name: []const u8, cid: []const u8) anyerror!void {
        const self: *FakeFx = @ptrCast(@alignCast(ctx));
        try self.hm.m.put(self.inst.a, try self.inst.a.dupe(u8, name), try self.inst.a.dupe(u8, cid));
    }
    fn emit(ctx: *anyopaque, a: Allocator, ev: Value) anyerror![]const u8 {
        const self: *FakeFx = @ptrCast(@alignCast(ctx));
        try self.events.append(self.inst.a, ev);
        return a.dupe(u8, &cbor.cidOf(try cbor.encode(a, ev)));
    }
    fn keep(ctx: *anyopaque, cid: []const u8) anyerror!void {
        const self: *FakeFx = @ptrCast(@alignCast(ctx));
        try self.kept.append(self.inst.a, try self.inst.a.dupe(u8, cid));
    }
    fn load(ctx: *anyopaque, a: Allocator, in: Value) anyerror!registry.Loaded {
        const self: *FakeFx = @ptrCast(@alignCast(ctx));
        // A registration's step (WP-O1, engine_vm `loadStep`): no chain state.
        const s = self.inst.ms.store();
        const h = self.hm.m.get(try std.fmt.allocPrint(a, "{s}/state", .{calls.appOf(in)}));
        var st = try state.State.load(a, s, h, null);
        st.now = self.inst.now;
        return .{ .st = st, .head = h };
    }
    fn on(ctx: *anyopaque, name: []const u8, func: []const u8) anyerror!void {
        const self: *FakeFx = @ptrCast(@alignCast(ctx));
        for (self.subs.items) |x| if (std.mem.eql(u8, x[0], name) and std.mem.eql(u8, x[1], func)) return;
        try self.subs.append(self.inst.a, .{ try self.inst.a.dupe(u8, name), try self.inst.a.dupe(u8, func) });
    }
    /// The functions a fact under `name` steps (the kernel's dispatch of a fact to its subscriptions).
    fn stepped(self: *FakeFx, name: []const u8) []const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        for (self.subs.items) |x| if (std.mem.eql(u8, x[0], name)) out.append(self.inst.a, x[1]) catch unreachable;
        return out.items;
    }
    fn fx(self: *FakeFx) registry.Fx {
        return .{ .ctx = self, .store = self.inst.ms.store(), .heads = self.hm.heads(), .caller = self.inst.caller(), .advanceFn = advance, .emitFn = emit, .keepFn = keep, .loadFn = load, .onFn = on };
    }
    /// The events emitted since `from`, by name.
    fn names(self: *FakeFx, a: Allocator, from: usize) ![]const []const u8 {
        const out = try a.alloc([]const u8, self.events.items.len - from);
        for (self.events.items[from..], out) |e, *o| o.* = e.getText("event").?;
        return out;
    }
};

/// An app `overlay` installed as an install writes it: the engine (role `overlay`), the demo topic and
/// lookup programs, and `setup`, the app's own program whose thread calls the engine in its step.
const CallApp = struct { engine: []const u8, setup: []const u8, thread: []const u8 };

fn callApp(a: Allocator, s: Store, hm: *HeadMap, inst: *Instance) !CallApp {
    const engine = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    const setup = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "program" } },
        .{ .key = "name", .value = .{ .text = "setup" } },
        .{ .key = "app", .value = .{ .text = "overlay" } },
    }));
    try hm.m.put(a, "overlay/app", try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "app" } },
        .{ .key = "name", .value = .{ .text = "overlay" } },
        .{ .key = "programs", .value = try mapOf(a, &.{
            .{ .key = "overlay", .value = .{ .cid = engine } },
            .{ .key = "setup", .value = .{ .cid = setup } },
            .{ .key = "topic-demo", .value = .{ .cid = inst.topic_prog } },
            .{ .key = "lookup-demo", .value = .{ .cid = inst.lookup_prog } },
        }) },
        .{ .key = "config", .value = try mapOf(a, &.{.{ .key = "overlay", .value = try mapOf(a, &.{}) }}) },
    })));
    const thread = try s.putValue(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "thread" } },
        .{ .key = "program", .value = .{ .cid = setup } },
    }));
    return .{ .engine = engine, .setup = setup, .thread = thread };
}

/// The input an in-VM call from a step gives the engine (skein docs/VM.md "Calls", kernel
/// scheduler.zig `hCall`): `caller` the calling step's thread, `step` its thread, step, entry, at.
/// `thread` null: a kernel call (no step).
fn callInput(a: Allocator, func: []const u8, arg: Value, thread: ?[]const u8) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "call" } },
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "arg", .value = .{ .bytes = try cbor.encode(a, arg) } },
        .{ .key = "now", .value = .{ .uint = 5000 } },
        .{ .key = "self", .value = try mapOf(a, &.{.{ .key = "identity", .value = .{ .bytes = &(.{0x02} ++ .{0x11} ** 32) } }}) },
        .{ .key = "programs", .value = try mapOf(a, &.{}) },
        .{ .key = "defaults", .value = try mapOf(a, &.{.{ .key = "walletNetwork", .value = .{ .text = "regtest" } }}) },
    });
    if (thread) |t| try es.appendSlice(a, &.{
        .{ .key = "caller", .value = .{ .bytes = t } },
        .{ .key = "step", .value = try mapOf(a, &.{
            .{ .key = "thread", .value = .{ .cid = t } },
            .{ .key = "step", .value = .{ .uint = 1 } },
            .{ .key = "entry", .value = .{ .cid = &cbor.cidOf("the entry") } },
            .{ .key = "at", .value = .{ .uint = 5000 } },
        }) },
    });
    return .{ .map = es.items };
}

fn byCall(a: Allocator, f: *FakeFx, func: []const u8, arg: Value, thread: ?[]const u8) !Value {
    const in = try callInput(a, func, arg, thread);
    // As the engine reads it: the call's `arg` bytes decoded (routes.zig `call`).
    return registry.byCall(a, f.fx(), in, func, try cbor.decode(a, in.getBytes("arg").?));
}

test "register / registerLookup / deregister by call (0.18.0, skein-overlay#10): from a program of the instance in its step, what the message in <app>/register does; the engine's app the calling thread's; the answer {fn, result}; the record kept with the caller" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};
    const app = try callApp(a, s, &hm, &inst);
    var f = FakeFx{ .inst = &inst, .hm = &hm };

    try std.testing.expect(registry.isRegistration("register") and registry.isRegistration("deregisterLookup"));
    try std.testing.expect(!registry.isRegistration("submit") and !registry.isRegistration("lookup"));
    // The step a call is read as: the calling thread's app, its engine the app's role `overlay`, the step's `at`.
    const step = (try registry.callStep(a, s, hm.heads(), try callInput(a, "register", .null, app.thread))).?;
    try std.testing.expectEqualStrings("overlay", calls.appOf(step));
    try std.testing.expectEqualSlices(u8, app.engine, step.getCid("engine").?);
    try std.testing.expectEqual(@as(u64, 5000), step.getUint("at").?);
    try std.testing.expectEqualStrings("overlay", try config.selfRole(a, s, step, null));

    // register {topic, program}: the set under `overlay/topics`, subscribe ×2 (the engine's role), liveness + beacon.
    const reg = try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_call" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    }), app.thread);
    try std.testing.expectEqualStrings("register", reg.getText("fn").?);
    try std.testing.expect(reg.get("error") == null and reg.get("request") == null);
    const result = reg.get("result").?;
    try std.testing.expectEqualStrings("tm_call", result.getText("topic").?);
    try std.testing.expect(result.get("active").?.boolean);
    const set = try topics_mod.entriesOf(a, try s.getValue(a, hm.m.get("overlay/topics").?));
    try std.testing.expectEqual(@as(usize, 1), set.len);
    try std.testing.expectEqualStrings("tm_call", set[0].topic);
    try std.testing.expectEqualStrings("topic-demo", set[0].program);
    const evs = try f.names(a, 0);
    try std.testing.expectEqual(@as(usize, 3), evs.len); // 0.25.0: one subscribe (no -proof)
    for (evs, [_][]const u8{ "subscribe", "liveness", "beacon" }) |got, want| try std.testing.expectEqualStrings(want, got);
    try std.testing.expect(f.events.items[0].get("program") == null); // skein next: {topic} only
    try std.testing.expectEqualStrings("tm_call-live", f.events.items[2].getText("topic").?);
    // The record kept on the step: op register, the set, changed, and the call's caller.
    try std.testing.expectEqual(@as(usize, 1), f.kept.items.len);
    const rec = try s.getValue(a, f.kept.items[0]);
    try std.testing.expectEqualStrings("overlay-result", rec.getText("kind").?);
    try std.testing.expectEqualStrings("register", rec.getText("op").?);
    try std.testing.expect(rec.get("changed").?.boolean);
    try std.testing.expectEqualSlices(u8, hm.m.get("overlay/topics").?, rec.getCid("topics").?);
    try std.testing.expectEqualSlices(u8, app.thread, rec.getBytes("caller").?);
    // Served from the next step or call on, as a registration by message is.
    const now = try config.resolve(a, s, hm.heads(), try withThread(a, s, try mapOf(a, &.{}), app.engine), null);
    try std.testing.expect((try calls.configObject(a, now, "overlayTopics")).contains("tm_call"));

    // Again: idempotent — nothing written or emitted, still active.
    const again = try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_call" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    }), app.thread);
    try std.testing.expect(again.get("result").?.get("active").?.boolean);
    try std.testing.expectEqual(@as(usize, 3), f.events.items.len);
    try std.testing.expect(!(try s.getValue(a, f.kept.items[1])).get("changed").?.boolean);

    // registerLookup {service, program}: the set under `overlay/lookups`, liveness + beacon on `<service>-live`.
    const lreg = try byCall(a, &f, "registerLookup", try mapOf(a, &.{
        .{ .key = "service", .value = .{ .text = "ls_call" } },
        .{ .key = "program", .value = .{ .text = "lookup-demo" } },
    }), app.thread);
    try std.testing.expectEqualStrings("registerLookup", lreg.getText("fn").?);
    try std.testing.expectEqualStrings("ls_call", lreg.get("result").?.getText("service").?);
    try std.testing.expect(lreg.get("result").?.get("active").?.boolean);
    const lset = try lookups_mod.entriesOf(a, try s.getValue(a, hm.m.get("overlay/lookups").?));
    try std.testing.expectEqual(@as(usize, 1), lset.len);
    try std.testing.expectEqualStrings("ls_call", lset[0].service);
    const levs = try f.names(a, 3);
    try std.testing.expectEqual(@as(usize, 2), levs.len);
    try std.testing.expectEqualStrings("liveness", levs[0]);
    try std.testing.expectEqualStrings("beacon", levs[1]);
    try std.testing.expectEqualStrings("ls_call-live", f.events.items[4].getText("topic").?);
    try std.testing.expectEqual(@as(usize, 1), inst.count("beat")); // the lookup program's fn beat, its body

    // deregister {topic} and deregisterLookup {service}: the sets without them, the ends emitted.
    const dereg = try byCall(a, &f, "deregister", try mapOf(a, &.{.{ .key = "topic", .value = .{ .text = "tm_call" } }}), app.thread);
    try std.testing.expect(!dereg.get("result").?.get("active").?.boolean);
    try std.testing.expectEqual(@as(usize, 0), (try topics_mod.entriesOf(a, try s.getValue(a, hm.m.get("overlay/topics").?))).len);
    const devs = try f.names(a, 5);
    try std.testing.expectEqual(@as(usize, 3), devs.len);
    for (devs, [_][]const u8{ "unsubscribe", "unliveness", "unbeacon" }) |got, want| try std.testing.expectEqualStrings(want, got);
    const ldereg = try byCall(a, &f, "deregisterLookup", try mapOf(a, &.{.{ .key = "service", .value = .{ .text = "ls_call" } }}), app.thread);
    try std.testing.expect(!ldereg.get("result").?.get("active").?.boolean);
    try std.testing.expectEqual(@as(usize, 0), (try lookups_mod.entriesOf(a, try s.getValue(a, hm.m.get("overlay/lookups").?))).len);
    const ldevs = try f.names(a, 8);
    try std.testing.expectEqual(@as(usize, 2), ldevs.len);
    try std.testing.expectEqualStrings("unliveness", ldevs[0]);
    try std.testing.expectEqualStrings("unbeacon", ldevs[1]);
}

test "a registration by call refused (0.18.0): bad args answered bad-args with the message form's words, nothing written or emitted; a kernel call (no step) and a thread of no overlay app refused; the box path's gate unchanged" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};
    const app = try callApp(a, s, &hm, &inst);
    var f = FakeFx{ .inst = &inst, .hm = &hm };

    const expectRefused = struct {
        fn of(v: Value, func: []const u8, message: []const u8) !void {
            try std.testing.expectEqualStrings(func, v.getText("fn").?);
            try std.testing.expect(v.get("result") == null);
            const e = v.get("error").?;
            try std.testing.expectEqualStrings("bad-args", e.getText("code").?);
            try std.testing.expectEqualStrings(message, e.getText("message").?);
        }
    }.of;
    // No program: the message form's refusal (topics.zig `register`), word for word.
    const bad = try mapOf(a, &.{.{ .key = "topic", .value = .{ .text = "tm_x" } }});
    const by_message = (try topics_mod.register(a, &.{}, bad, try mapOf(a, &.{}), "overlay")).refused;
    try expectRefused(try byCall(a, &f, "register", bad, app.thread), "register", by_message);
    // An unknown role; registerLookup with no service.
    try expectRefused(try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_x" } },
        .{ .key = "program", .value = .{ .text = "nope" } },
    }), app.thread), "register", "register: program nope is not a role in programs");
    const lbad = try byCall(a, &f, "registerLookup", try mapOf(a, &.{.{ .key = "program", .value = .{ .text = "lookup-demo" } }}), app.thread);
    try std.testing.expectEqualStrings("bad-args", lbad.get("error").?.getText("code").?);
    try std.testing.expect(hm.m.get("overlay/topics") == null and hm.m.get("overlay/lookups") == null);
    try std.testing.expectEqual(@as(usize, 0), f.events.items.len);
    // Each refusal's record kept on the step, its error and the caller.
    try std.testing.expectEqual(@as(usize, 3), f.kept.items.len);
    const rec = try s.getValue(a, f.kept.items[0]);
    try std.testing.expectEqualStrings(by_message, rec.getText("error").?);
    try std.testing.expectEqualSlices(u8, app.thread, rec.getBytes("caller").?);

    // A kernel call (no step: it writes nothing): refused, nothing kept.
    try expectRefused(try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_x" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    }), null), "register", "register: by call only from a step (a kernel call writes nothing)");
    try std.testing.expectEqual(@as(usize, 3), f.kept.items.len);
    // A thread whose program is of no app with an overlay engine: refused, the record kept.
    const loose = try s.putValue(a, try mapOf(a, &.{ .{ .key = "kind", .value = .{ .text = "program" } }, .{ .key = "name", .value = .{ .text = "loose" } } }));
    const lt = try s.putValue(a, try mapOf(a, &.{ .{ .key = "kind", .value = .{ .text = "thread" } }, .{ .key = "program", .value = .{ .cid = loose } } }));
    try expectRefused(try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_x" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    }), lt), "register", "register: by call, the calling thread's program is of no app with an overlay engine (role `overlay`)");
    try std.testing.expectEqual(@as(usize, 4), f.kept.items.len);
    try std.testing.expect(hm.m.get("overlay/topics") == null);
}

test {
    _ = configured;
}

// ---------------------------------------------------------------- undecided is not rejected (0.19.0)

/// `t` mined alone at `height` (after `prev`): its header, and its Atomic BEEF (`t` and its BUMP).
const MinedAlone = struct { header: [80]u8, beef: []const u8 };

fn minedAlone(a: Allocator, prev: [80]u8, height: u32, t: Spent) !MinedAlone {
    const h = mine(hdr.hash(&prev), t.txid, 1_700_000_000 + height * 600);
    const bumps = try a.dupe(bsvz.spv.MerklePath, &.{try bsvz.spv.MerklePath.parse(a, try soloPath(a, height, t.txid))});
    const b = try beef.serialize(a, .{ .version = beef.V2, .atomic = t.txid, .bumps = bumps, .entries = try a.dupe(beef.Entry, &.{.{ .txid = t.txid, .format = .raw_with_bump, .bump = 0, .raw = t.raw, .tx = t.tx }}) });
    return .{ .header = h, .beef = b };
}

/// The fund's own Atomic BEEF (mined at 1).
fn fundBeef(a: Allocator, f: Fund) ![]const u8 {
    return beef.serialize(a, .{ .version = beef.V2, .atomic = f.txid, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{f.entry}) });
}

/// The chain under the strict rule: fund F (mined at 1, no token), t1 a mint from F (mined at 2),
/// t2 spending t1's token (mined at 3). Headers 1..3 held; nothing else.
const Strict = struct { k: Keys, f: Fund, t1: Spent, t2: Spent, b1: []const u8, b2: []const u8, bf: []const u8 };

fn strictChain(a: Allocator, inst: *Instance) !Strict {
    inst.identify_ = .strict;
    const k = try keys(0x42);
    const f = try fund(a, 0x33, 1, &k.p2pkh);
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const t2 = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const m1 = try minedAlone(a, f.h1, 2, t1);
    const m2 = try minedAlone(a, m1.header, 3, t2);
    try inst.headers(&.{ &f.h1, &m1.header, &m2.header });
    return .{ .k = k, .f = f, .t1 = t1, .t2 = t2, .b1 = m1.beef, .b2 = m2.beef, .bf = try fundBeef(a, f) };
}





test "decided with what is here (0.19.0): a mined funding-only transaction and a mint with its parent in the BEEF never want; a spend of a token that is no coin is still rejected" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);

    // F alone (mined, no token output, its own parent unknown here): taken by nothing, at once —
    // decided (refused at the public check), never undecided.
    const why_f = (try inst.admits(x.bf)).?;
    try std.testing.expect(std.mem.startsWith(u8, why_f, "NotAdmitted"));
    try std.testing.expect(!(try inst.judgeOf(x.bf)).isUndecided(x.f.txid));

    // A mint with its funding parent in the BEEF: decided from the BEEF alone — admitted, no want.
    const mint = try spend(a, &x.f.tx, 0, &.{ .{ 1, &x.k.token }, .{ 9_000, &x.k.p2pkh } }, x.k.priv);
    const mb = try withFund(a, x.f, mint);
    _ = try inst.submitted(mb);
    _ = try inst.ingest(mb);
    try std.testing.expect(try inst.applied(mint.txid)); // 0.28.0: admitted at intake

    // A spend of the mint's token, then a second spend of the same token: the second's source is
    // readable and no coin of the topic (spent) — refused, nothing paused or wanted. 0.20.5: refused
    // at intake already (`DoubleSpend`: the first spender is held, unproven, not rejected), before
    // the topic is asked.
    const s1 = try spend(a, &mint.tx, 0, &.{.{ 1, &x.k.token }}, x.k.priv);
    _ = try inst.submitted(try atomic(a, s1));
    _ = try inst.ingest(try atomic(a, s1));
    try std.testing.expect(try inst.applied(s1.txid)); // 0.28.0: admitted at intake
    // skein next: the second spend of a held coin is the chain stage's (its `recheck`, at COMMIT,
    // before any entry: skein-chain's test); the topic's judgement alone (0.26.0: spent-ness
    // is chain state) still sees the coin — decided, never undecided.
    const s2 = try spend(a, &mint.tx, 0, &.{.{ 2, &x.k.token }}, x.k.priv);
    const w2 = try inst.judgeOf(try atomic(a, s2));
    try std.testing.expect(w2.taken(s2.txid) and !w2.isUndecided(s2.txid));
    const st = try inst.load();
    _ = st;
}

test "the topic contract's MissingParents (0.19.0): the error line names every source it lacks; the engine reads it back; another error is a refusal" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t1: [32]u8 = .{0x11} ** 32;
    const t2: [32]u8 = .{0x22} ** 32;
    try std.testing.expectEqual(error.MissingParents, topic.missingParents(&.{ t1, t2 }));
    try std.testing.expectEqual(@as(usize, 2), topic.lastNeeds().len);
    const text = try topic.missingText(a, topic.lastNeeds());
    try std.testing.expectEqualStrings("MissingParents: " ++ ("11" ** 32) ++ "," ++ ("22" ** 32), text);
    const line = try std.mem.concat(a, u8, &.{ "call color-topic.identify: topic: ", text });
    const back = (try topic.needsOf(a, line)).?;
    try std.testing.expectEqual(@as(usize, 2), back.len);
    try std.testing.expectEqualSlices(u8, &t1, &back[0]);
    try std.testing.expectEqualSlices(u8, &t2, &back[1]);
    try std.testing.expect((try topic.needsOf(a, "call color-topic.identify: topic: NotAdmitted")) == null);
    try std.testing.expect((try topic.needsOf(a, "MissingParents: zz")) == null);
}

test "unheld (0.19.0): a parent's block in the store but neither in the BEEF nor held by the chain app is not read — the topic is undecided, as in a replay whose store holds what came later" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);
    // t1's block is in the store (another instance's, or a later entry's in a replay); the chain app holds nothing.
    _ = try ms.store().putBitcoin(a, .tx, x.t1.raw);
    const w = try inst.judgeOf(x.b2);
    try std.testing.expect(w.isUndecided(x.t2.txid));
    // Its topic-call named it: `unheld`.
    _ = try ms.store().putBitcoin(a, .tx, x.t2.raw);
    const st = try inst.load();
    const sub = try state.subjectOf(a, st.store, x.t2.txid);
    // Not named: read — t1's token is no coin of the topic: decided, refused.
    try std.testing.expectError(error.SpendsNoCoin, submit.identify(a, inst.caller(), inst.topic_prog, "tm_demo", sub, &.{}, null, &.{}));
    try std.testing.expectError(error.MissingParents, submit.identify(a, inst.caller(), inst.topic_prog, "tm_demo", sub, &.{}, null, &.{x.t1.txid}));
}


test "spent-ness is not the topic's (0.26.0, David 2026-11-09): a spender the chain app came to hold outside this engine's route does not change a submission's previous coins; it is admitted on its own judgement" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x66, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    try std.testing.expect((try inst.admitted(try withFund(a, f, t1), t1.txid)).admitted);
    const alice: [33]u8 = .{0x03} ++ .{0xa1} ** 32;
    const m1 = try a.dupe(u8, &cbor.cidOf("message E"));

    // E burns the token (no token output; consumes the coin): taken at the route, previous [0];
    // 0.28.0: admitted in the message step.
    const se = try spend(a, &t1.tx, 0, &.{.{ 1, &k.p2pkh }}, k.priv);
    _ = alice;
    _ = m1;
    const done = try inst.submitted(try atomic(a, se));
    // Then the chain app comes to hold another spender of the coin (not by this engine's route).
    // 0.25.x took the coin out of E's previous coins (`spentByOther`); 0.26.0: the topic's
    // judgement is the topic's, the network settles the conflict — its later fact steps E's
    // subscription: nothing changes.
    const sf = try spend(a, &t1.tx, 0, &.{.{ 2, &k.p2pkh }}, k.priv);
    _ = try inst.ingest(try atomic(a, sf));
    try std.testing.expect(!(try inst.answer(se.txid)).admitted);
    try std.testing.expect(done.admitted);
    try std.testing.expectEqualSlices(u32, &.{0}, done.applied[0].coins_removed);
    try std.testing.expect(try inst.applied(se.txid));
    try std.testing.expect(try inst.applied(t1.txid));
}

test "a proof after a rejection (0.25.0, case a, skein-sdk 0.18.0; 0.28.0): admitted at intake, rejected — reverted; its context kept; the later `mined` admits it again by its subscription" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x66, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const bytes = try withFund(a, f, t);
    try std.testing.expect((try inst.submitted(bytes)).admitted);
    _ = try inst.chainStatus(t.txid, "REJECTED", null);
    const r = try inst.answer(t.txid);
    try std.testing.expect(!r.admitted and r.unapplied.len == 1);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted" }), inst.wire_.verdicts(t.txid));
    {
        var st = try inst.load();
        try std.testing.expect((try st.pendingRecord(t.txid)) != null and !(try st.isApplied("tm_demo", t.txid))); // its context kept
        // Plan B10 [P]: unwound, it stays judged (declined), not walked again from a later BEEF.
        try std.testing.expect(try st.isDeclined("tm_demo", t.txid));
        try std.testing.expect(try st.judgedByAll(&.{"tm_demo"}, t.txid));
    }
    {
        const u = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, (try keys(0x43)).priv); // a subject only judged here (read only), never recorded
        const later = try beef.serialize(a, .{ .version = beef.V2, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{
            f.entry,
            .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx },
            .{ .txid = u.txid, .format = .raw, .raw = u.raw, .tx = u.tx },
        }) });
        const n0 = inst.count("identify");
        const w = try inst.judgeOf(later);
        try std.testing.expectEqual(n0 + 1, inst.count("identify")); // the subject alone: F and t judged before
        for (w.items) |it| try std.testing.expect(!std.mem.eql(u8, &it.txid, &t.txid));
    }
    // Mined at 2: the chain app's latest fact is `mined` (its proof over the rejection); the
    // subscription's step (the same event, from its record) admits it, placed at 2.
    const h2 = mine(hdr.hash(&f.h1), t.txid, 1_700_001_200);
    try inst.headers(&.{&h2});
    try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(t.txid, "MINED", try soloPath(a, 2, t.txid)));
    const m = try inst.answer(t.txid);
    try std.testing.expect(m.admitted);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted", "admitted" }), inst.wire_.verdicts(t.txid));
    var st = try inst.load();
    try std.testing.expect(try st.isApplied("tm_demo", t.txid));
    const at2 = try st.minedAt("tm_demo", 2);
    try std.testing.expectEqual(@as(usize, 1), at2.len);
}


test "plan B10: a declined ancestor is not judged again; M18 — a later BEEF carrying a transaction judged before leaves its pending context (its own submission) unchanged" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x5a, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    // P: a plain spend, no token — the topic judges it and takes nothing (declined), as it does F.
    const p = try spend(a, &f.tx, 0, &.{.{ 9_000, &k.p2pkh }}, k.priv);
    const n_0 = inst.count("identify");
    const tp = try inst.take(try withFund(a, f, p));
    try std.testing.expectEqual(Outcome.rejected, tp.outcome);
    try std.testing.expectEqual(n_0 + 2, inst.count("identify"));
    var st0 = try inst.load();
    try std.testing.expect(try st0.isDeclined("tm_demo", p.txid));
    try std.testing.expect(try st0.isDeclined("tm_demo", f.txid));
    try std.testing.expect(!(try st0.isApplied("tm_demo", p.txid)));
    const ev_p = (try st0.pendingRecord(p.txid)).?.getCid("event").?;
    // C mints a token from P, its BEEF carrying F and P raw: only C is judged (the overlay's own
    // record says P and F were; the chain app is not asked); P's context is its own submission still.
    const cc = try spend(a, &p.tx, 0, &.{ .{ 1, &k.token }, .{ 8_000, &k.p2pkh } }, k.priv);
    const wire = try beef.serialize(a, .{ .version = beef.V2, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{
        f.entry,
        .{ .txid = p.txid, .format = .raw, .raw = p.raw, .tx = p.tx },
        .{ .txid = cc.txid, .format = .raw, .raw = cc.raw, .tx = cc.tx },
    }) });
    const n_1 = inst.count("identify");
    const w = try inst.judgeOf(wire);
    try std.testing.expectEqual(@as(usize, 1), w.items.len);
    try std.testing.expectEqual(@as(usize, 0), w.declined.len);
    try std.testing.expectEqual(n_1 + 1, inst.count("identify"));
    const tc = try inst.take(wire);
    try std.testing.expectEqual(Outcome.admitted, tc.outcome);
    var st1 = try inst.load();
    try std.testing.expectEqualSlices(u8, ev_p, (try st1.pendingRecord(p.txid)).?.getCid("event").?);
    try std.testing.expectEqualSlices(u8, tc.submission.?, (try st1.pendingRecord(cc.txid)).?.getCid("event").?);
    // A third delivery of the same BEEF: the subject applied — nothing judged, nothing rewritten.
    const n_2 = inst.count("identify");
    _ = try inst.take(wire);
    try std.testing.expectEqual(n_2, inst.count("identify"));
    var st2 = try inst.load();
    try std.testing.expectEqualSlices(u8, tc.submission.?, (try st2.pendingRecord(cc.txid)).?.getCid("event").?);
    try std.testing.expectEqualSlices(u8, ev_p, (try st2.pendingRecord(p.txid)).?.getCid("event").?);
}

test "WP-O1 one event F, t1, t2: F declined, t1 then t2 admitted in order in one callback (one walk, one entry); t2's previous coin t1:0 is consumed by t2 in the topic's own record; the same BEEF again: the node sends nothing, nothing changes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try chain3(a, &inst);
    const two = try chainBeef(a, x);
    const t = try inst.take(two);
    try std.testing.expectEqual(Outcome.admitted, t.outcome);
    // One event: F (mined), t1, t2 (pending), parents first.
    try std.testing.expectEqual(@as(usize, 1), inst.heard_events.items.len);
    const chs = inst.heard_events.items[0].getArray("changes").?;
    try std.testing.expectEqual(@as(usize, 3), chs.len);
    try std.testing.expectEqualStrings("mined", chs[0].getText("status").?);
    try std.testing.expectEqual(@as(usize, 3), inst.count("identify")); // fund (declined), t1, t2
    try std.testing.expectEqual(@as(usize, 2), t.stepped.admissions.len);
    try std.testing.expectEqualSlices(u8, &x.t1.txid, &t.stepped.admissions[0].txid);
    try std.testing.expectEqualSlices(u8, &x.t2.txid, &t.stepped.admissions[1].txid);
    try std.testing.expect(try inst.applied(x.t1.txid));
    try std.testing.expect(try inst.applied(x.t2.txid));
    var st = try inst.load();
    try std.testing.expect(try st.isDeclined("tm_demo", x.f.txid));
    // `consumed`: t1's input (F:0) by t1, t2's (t1:0) by t2; so t1:0 is not counted, t2:0 is.
    const tp = try state.topicPrefix(a, "tm_demo");
    const t1_0 = c.store.outpointKey(x.t1.txid, 0);
    try std.testing.expect(try st.map("consumed").has(try std.mem.concat(a, u8, &.{ tp, &t1_0, &x.t2.txid })));
    try std.testing.expect(!(try st.counted("tm_demo", x.t1.txid, 0)));
    try std.testing.expect(try st.counted("tm_demo", x.t2.txid, 0));
    try std.testing.expect((try st.view("tm_demo")).eql(viewOf(&.{.{ x.t2.txid, 0 }})));
    const facts = factCount(&inst);
    const root = inst.ov_root.?;
    // Again: every transaction held and watched — the node's ERR_KNOWN, no event; nothing judged.
    const again = try inst.take(two);
    try std.testing.expectEqual(Outcome.repeated, again.outcome);
    try std.testing.expectEqual(@as(usize, 1), inst.heard_events.items.len);
    try std.testing.expectEqual(@as(usize, 3), inst.count("identify"));
    try std.testing.expectEqual(facts, factCount(&inst));
    try std.testing.expectEqualSlices(u8, root, inst.ov_root.?);
}

test "doStuff (alignWithChain): the handler's direct run and the subscription's step are the same work — mined known at intake places it as a later proof does; a rejection unwinds it the same by either" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const k = try keys(0x42);
    // Mined: X has its proof when the BEEF arrives (the handler's direct run places it); Y learns it later
    // (the subscription's step on the chain app's fact places it). The same placement, the same beat.
    var beats: [2]state.Beat = undefined;
    for (0..2) |i| {
        var ms = c.store.MemStore.init(std.testing.allocator);
        defer ms.deinit();
        var inst = try Instance.init(a, &ms);
        const f = try fund(a, 0x3c, 1, &k.p2pkh);
        try inst.headers(&.{&f.h1});
        const t = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
        const m2 = try minedAlone(a, f.h1, 2, t);
        try inst.headers(&.{&m2.header});
        if (i == 0) {
            try std.testing.expect((try inst.take(m2.beef)).stepped.admitted);
        } else {
            try std.testing.expect((try inst.take(try withFund(a, f, t))).stepped.admitted);
            var st0 = try inst.load();
            try std.testing.expectEqual(@as(usize, 0), (try st0.minedAt("tm_demo", 2)).len);
            try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(t.txid, "MINED", try soloPath(a, 2, t.txid)));
            _ = try inst.watched(t.txid);
        }
        var st = try inst.load();
        const at2 = try st.minedAt("tm_demo", 2);
        try std.testing.expectEqual(@as(usize, 1), at2.len);
        try std.testing.expectEqualSlices(u8, &t.txid, &at2[0]);
        beats[i] = try st.beat("tm_demo");
    }
    try std.testing.expect(beats[0].eql(beats[1]));
    // Rejected: admitted, then the chain app rejects it — by the subscription's step (X) or the
    // same function run directly as a handler runs it (Y): the same records, the same facts.
    var roots: [2][]const u8 = undefined;
    var verdicts: [2][]const []const u8 = undefined;
    for (0..2) |i| {
        var ms = c.store.MemStore.init(std.testing.allocator);
        defer ms.deinit();
        var inst = try Instance.init(a, &ms);
        const f = try fund(a, 0x3d, 1, &k.p2pkh);
        try inst.headers(&.{&f.h1});
        const t = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
        try std.testing.expect((try inst.take(try withFund(a, f, t))).stepped.admitted);
        _ = try inst.chainStatus(t.txid, "REJECTED", null);
        if (i == 0) {
            try std.testing.expectEqual(@as(usize, 1), (try inst.watched(t.txid)).unapplied.len);
        } else {
            // The node's change kept as the callback keeps it (`heard`), then the same function run
            // directly over a step's state.
            const chs = try inst.node.moved();
            try std.testing.expectEqual(@as(usize, 1), chs.len);
            var st = try inst.stepLoad(try inst.node.headersRoot());
            try st.putHeard(t.txid, chs[0]);
            const ev = try ms.store().getValue(a, (try st.pendingRecord(t.txid)).?.getCid("event").?);
            try std.testing.expectEqual(@as(usize, 1), (try submit.alignWithChain(try inst.cx(&st), ev, &.{t.txid}, true)).unapplied.len);
            inst.ov_root = try st.save();
        }
        var st = try inst.load();
        try std.testing.expect(!(try st.isApplied("tm_demo", t.txid)));
        try std.testing.expect(try st.isDeclined("tm_demo", t.txid));
        roots[i] = try a.dupe(u8, inst.ov_root.?);
        verdicts[i] = inst.wire_.verdicts(t.txid);
    }
    try std.testing.expectEqualSlices(u8, roots[0], roots[1]);
    try std.testing.expectEqualDeep(verdicts[0], verdicts[1]);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted" }), verdicts[0]);
}

/// A token world under the strict rule (a transfer must spend a coin of the topic): F funding (mined
/// at 1), t1 a mint from F admitted unmined, A spending t1's token admitted unmined.
const HeldA = struct { k: Keys, f: Fund, t1: Spent, sa: Spent };

fn heldA(a: Allocator, inst: *Instance) !HeldA {
    inst.identify_ = .strict;
    const k = try keys(0x42);
    const f = try fund(a, 0x77, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t1 = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    try std.testing.expect((try inst.admitted(try withFund(a, f, t1), t1.txid)).admitted);
    const sa = try spend(a, &t1.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    try std.testing.expect((try inst.admitted(try atomic(a, sa), sa.txid)).admitted);
    return .{ .k = k, .f = f, .t1 = t1, .sa = sa };
}

/// Case (ii) of the 0.26.0 plan: a PROVEN B spending the coin a held unmined A spends, under a topic
/// that counts coins (tm_demo strict). `source`: how B came (a message, or the host's sync).
fn provenAgainstHeld(a: Allocator) !void {
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try heldA(a, &inst);
    const sb = try spend(a, &x.t1.tx, 0, &.{.{ 2, &x.k.token }}, x.k.priv);
    const m2 = try minedAlone(a, x.f.h1, 2, sb);
    try inst.headers(&.{&m2.header});
    // Not refused (proven: the chain stage's recheck passes a mined one), and judged WITH the coin: B's token
    // output admitted, the coin retained (the sync row's intake).
    const r = try inst.take(m2.beef);
    try std.testing.expectEqual(Outcome.admitted, r.outcome);
    const topics = (try ms.store().getValue(a, r.submission.?)).getArray("topics").?;
    try std.testing.expectEqual(@as(usize, 1), topics.len);
    try expectUints(&.{0}, topics[0].get("previousCoins"));
    try expectUints(&.{0}, topics[0].get("outputsToAdmit"));
    // The chain stage recorded it before the handler (B mined; A rejected, double-spent by B); the
    // handler reads the state: B admitted at once.
    const done = r.stepped;
    try std.testing.expect(done.admitted);
    try std.testing.expectEqualSlices(u32, &.{0}, done.applied[0].coins_to_retain);
    try std.testing.expect(try inst.applied(sb.txid));
    var ch = try inst.chain();
    try std.testing.expectEqual(c.state.Status.proven, try ch.status(sb.txid));
    // skein-sdk 0.21.0: A is rejected (double-spent, by B) in the chain app's `proof` step for B.
    try std.testing.expectEqual(c.state.Status.unproven, try ch.status(x.sa.txid));
    try inst.chainSettle();
    ch = try inst.chain();
    try std.testing.expectEqual(c.state.Status.rejected, try ch.status(x.sa.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"admitted"}), inst.wire_.verdicts(sb.txid));
    // A's subscription's step on its rejection (the chain app's fact: double-spent, by B) reads the
    // chain state (rejected) and unwinds A.
    const rej0 = inst.rejected_args.items.len;
    const un = try inst.watched(x.sa.txid);
    try std.testing.expect(un.unapplied.len > 0);
    // The lookup's `rejected` hook is told A gives back nothing: the coin it consumed, B consumes.
    try std.testing.expectEqual(rej0 + 1, inst.rejected_args.items.len);
    const rarg = inst.rejected_args.items[rej0];
    try std.testing.expectEqualSlices(u8, &c.store.hashCid(.tx, x.sa.txid), rarg.getCid("tx").?);
    try expectUints(&.{}, rarg.get("givenBack"));
    // So ls_demo keeps t1:0 spent (by B): it lists it only with includeSpent.
    const live = try inst.look(&.{ .{ .key = "txid", .value = .{ .text = &hdr.toHex(x.t1.txid) } }, .{ .key = "outputIndex", .value = .{ .uint = 0 } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } } });
    try std.testing.expectEqual(@as(usize, 0), live.len);
    const any = try inst.look(&.{ .{ .key = "txid", .value = .{ .text = &hdr.toHex(x.t1.txid) } }, .{ .key = "outputIndex", .value = .{ .uint = 0 } }, .{ .key = "topic", .value = .{ .text = "tm_demo" } }, .{ .key = "includeSpent", .value = .{ .boolean = true } } });
    try std.testing.expectEqual(@as(usize, 1), any.len);
    try std.testing.expect(!(try inst.applied(x.sa.txid)));
    try std.testing.expect(try inst.applied(sb.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted" }), inst.wire_.verdicts(x.sa.txid));
    // B's output is in the topic; A's is not; the coin's latest fact names B.
    try std.testing.expect(try inst.lookTopic() >= 1);
    const of = inst.wire_.factsNamed(try submit.topicOutputName(a, "overlay", x.t1.txid, 0));
    try std.testing.expectEqualStrings("spent", of[of.len - 1].getText("state").?);
    try std.testing.expectEqualStrings(&hdr.toHex(sb.txid), of[of.len - 1].getText("spentBy").?);
}


test "a proven spender against a held unmined one (0.26.0, case ii): the same in the host's sync shape (the submit message from the instance itself)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    try provenAgainstHeld(arena_state.allocator());
}



test "G-6 / WP-O1 the proof wins: a transaction whose FIRST change is `rejected` is left unjudged — the verdict `rejected`, no context, no `declined`, no topic run; the node's later proof is its first judgement, and it is admitted" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x79, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const bytes = try withFund(a, f, t);
    // The node holds t (another instance's registration) and rejects it.
    _ = try inst.ingest(bytes);
    _ = try inst.chainStatus(t.txid, "REJECTED", null);
    // WP-O2: the lenient gate passes it (the node's status is the node's to judge).
    try std.testing.expect((try inst.admits(bytes)) == null);
    // This instance registers it: one event, F mined, t rejected.
    const n0 = inst.count("identify");
    const tk = try inst.take(bytes);
    try std.testing.expectEqual(Outcome.rejected, tk.outcome);
    try std.testing.expectEqual(n0 + 1, inst.count("identify")); // F alone: t is not judged
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"rejected"}), inst.wire_.verdicts(t.txid));
    try std.testing.expect(!(try inst.pending(t.txid)));
    var st0 = try inst.load();
    try std.testing.expect(!(try st0.isDeclined("tm_demo", t.txid)));
    try std.testing.expectEqual(state.HeardStatus.rejected, (try st0.heardOf(t.txid)).?.status);
    // Mined at 2 after all (a proof overrides a rejection): the node tells `mined`; t is judged now, once, and admitted.
    const m2 = try minedAlone(a, f.h1, 2, t);
    try inst.headers(&.{&m2.header});
    try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(t.txid, "MINED", try soloPath(a, 2, t.txid)));
    const done = try inst.answer(t.txid);
    try std.testing.expect(done.admitted);
    try std.testing.expectEqual(n0 + 2, inst.count("identify"));
    try std.testing.expect(try inst.applied(t.txid));
    try std.testing.expect(try inst.pending(t.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "rejected", "admitted" }), inst.wire_.verdicts(t.txid));
    var st = try inst.load();
    try std.testing.expectEqual(@as(u32, 2), (try st.heardOf(t.txid)).?.place.?.height);
}


// ---------------------------------------------------------------- 0.28.1: a held entry read as txid-only

/// A store counting the bitcoin blocks kept through it (the chain app's keeps).
const KeepCount = struct {
    inner: Store,
    keeps: usize = 0,
    fn store(self: *KeepCount) Store {
        return .{ .ptr = self, .getFn = get, .putFn = put, .putBlockFn = putBlock, .keepFn = keep, .edgesFn = edges };
    }
    fn get(ptr: *anyopaque, a: Allocator, cid: []const u8) anyerror![]const u8 {
        const self: *KeepCount = @ptrCast(@alignCast(ptr));
        return self.inner.get(a, cid);
    }
    fn put(ptr: *anyopaque, a: Allocator, bytes: []const u8) anyerror![]const u8 {
        const self: *KeepCount = @ptrCast(@alignCast(ptr));
        return self.inner.put(a, bytes);
    }
    fn putBlock(ptr: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const self: *KeepCount = @ptrCast(@alignCast(ptr));
        return self.inner.putBlock(cid, bytes);
    }
    fn keep(ptr: *anyopaque, cid: []const u8) anyerror!void {
        const self: *KeepCount = @ptrCast(@alignCast(ptr));
        if (c.store.bitcoinHash(cid) != null) self.keeps += 1;
        return self.inner.keep(cid);
    }
    fn edges(ptr: *anyopaque, a: Allocator, to: []const u8, rel: ?[]const u8) anyerror![]const c.store.Edge {
        const self: *KeepCount = @ptrCast(@alignCast(ptr));
        return self.inner.edges(a, to, rel);
    }
};

/// `t` with its input 0's unlocking script OP_1: a spend whose script fails.
fn brokenSpend(a: Allocator, t: Spent) !Spent {
    var tx = t.tx;
    const ins = try a.dupe(bsvz.transaction.Input, tx.inputs);
    ins[0].unlocking_script = bsvz.script.Script.init(try a.dupe(u8, &.{0x51}));
    tx.inputs = ins;
    const raw = try tx.serialize(a);
    return .{ .tx = try bsvz.transaction.Transaction.parse(a, raw), .raw = raw, .txid = beef.txidOf(raw) };
}

const HeldRun = struct { admits: bool, items: usize, identify: usize, admitted: bool, records: usize, keeps: usize, subject_items: usize, again_identify: usize = 0, again_items: usize = 0 };

/// The funding proven and held; N plain spends over it held unmined by the chain app alone (never
/// judged here), each with a failing script (put straight into the chain state: never run again);
/// a new subject minting a token from the last. Submitted with the held entries raw (`raw_held`) or
/// txid-only, as bytes. Then (`again_*`) a second BEEF carrying the same
/// entries the same way, the first subject and a new subject spending its change.
fn heldRun(n: usize, raw_held: bool) !HeldRun {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x11, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    _ = try inst.ingest(try beef.serialize(a, .{ .version = beef.V2, .atomic = f.txid, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{f.entry}) }));
    var ch = try inst.chain();
    var held: std.ArrayList(Spent) = .empty;
    var prev_tx = f.tx;
    for (0..n) |i| {
        const t = try brokenSpend(a, try spend(a, &prev_tx, 0, &.{.{ 9_000 - 10 * i, &k.p2pkh }}, k.priv));
        _ = try ch.putTx(t.txid, t.raw);
        try held.append(a, t);
        prev_tx = t.tx;
    }
    inst.node.root = try ch.save();
    const s = try spend(a, &prev_tx, 0, &.{ .{ 1, &k.token }, .{ 500, &k.p2pkh } }, k.priv);
    var es: std.ArrayList(beef.Entry) = .empty;
    try es.append(a, if (raw_held) f.entry else .{ .txid = f.txid, .format = .txid_only });
    for (held.items) |t| try es.append(a, if (raw_held) .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx } else .{ .txid = t.txid, .format = .txid_only });
    try es.append(a, .{ .txid = s.txid, .format = .raw, .raw = s.raw, .tx = s.tx });
    const wire = try beef.serialize(a, .{ .version = beef.V2, .atomic = s.txid, .bumps = if (raw_held) f.bumps else &.{}, .entries = es.items });
    const ok = (try inst.admits(wire)) == null;
    var out: HeldRun = .{ .admits = ok, .items = 0, .identify = inst.count("identify"), .admitted = false, .records = 0, .keeps = 0, .subject_items = 0 };
    if (!ok) return out;
    var kc = KeepCount{ .inner = inst.node.store() };
    inst.node.chain_store = kc.store();
    out.identify = inst.count("identify");
    const t = try inst.take(wire);
    const items = try submit.itemsOf(a, try ms.store().getValue(a, t.submission.?));
    out.items = items.len;
    for (items) |it| if (std.mem.eql(u8, &it.txid, &s.txid)) {
        out.subject_items += 1;
    };
    out.identify = inst.count("identify") - out.identify;
    const done = t.stepped;
    out.admitted = done.admitted;
    out.records = done.records.len;
    out.keeps = kc.keeps;
    inst.node.chain_store = null;
    var ch2 = try inst.chain();
    for (held.items) |hx| try std.testing.expectEqual(c.state.Status.unproven, try ch2.status(hx.txid));
    // The second BEEF: the node tells only the new subject (the rest is watched already).
    const s2 = try spend(a, &s.tx, 1, &.{ .{ 1, &k.token }, .{ 400, &k.p2pkh } }, k.priv);
    try es.append(a, .{ .txid = s2.txid, .format = .raw, .raw = s2.raw, .tx = s2.tx });
    if (!raw_held) es.items[es.items.len - 2] = .{ .txid = s.txid, .format = .txid_only };
    const wire2 = try beef.serialize(a, .{ .version = beef.V2, .atomic = s2.txid, .bumps = if (raw_held) f.bumps else &.{}, .entries = es.items });
    const id1 = inst.count("identify");
    const t2 = try inst.take(wire2);
    out.again_identify = inst.count("identify") - id1;
    out.again_items = (try submit.itemsOf(a, try ms.store().getValue(a, t2.submission.?))).len;
    try std.testing.expect(try inst.applied(s2.txid));
    return out;
}

test "plan B10 / WP-O1: N entries the node holds but the overlay never heard — raw or txid-only (M7: the node's event lists a txid-only one too, with its block) — are judged once each (declined) at the first event naming them; the second BEEF's event names only the new subject; their scripts never run here; no item for them" {
    // WP-O2: the gate is in front of the chain's check, so it is handed the BEEF's bytes only (the
    // 11-30 door's envelope variant is gone with it).
    {
        for ([_]usize{ 1, 6 }) |n| for ([_]bool{ false, true }) |raw_held| {
            const r = try heldRun(n, raw_held);
            try std.testing.expect(r.admits);
            try std.testing.expectEqual(@as(usize, 1), r.items); // the subject alone
            try std.testing.expectEqual(@as(usize, 1), r.subject_items);
            // The funding, the N held ones (taken by none: declined) and the subject, once each.
            try std.testing.expectEqual(n + 2, r.identify);
            try std.testing.expect(r.admitted);
            try std.testing.expectEqual(@as(usize, 1), r.keeps); // the subject's block, kept by the node
            try std.testing.expectEqual(@as(usize, 1), r.again_identify); // the new subject alone
            try std.testing.expectEqual(@as(usize, 1), r.again_items);
        };
    }
}

test "0.28.1 a held unmined entry carried raw with a BUMP we lack, beside a new subject: judged once here (plan B10: the overlay never judged it; taken by none), its proof checked and linked by the chain stage; the subject admitted" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x11, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const p = try spend(a, &f.tx, 0, &.{.{ 9_000, &k.p2pkh }}, k.priv);
    // P held unmined by the chain app (never judged here).
    _ = try inst.ingest(try withFund(a, f, p));
    var ch0 = try inst.chain();
    try std.testing.expectEqual(c.state.Status.unproven, try ch0.status(p.txid));
    // P mined alone at 2.
    const h2 = mine(hdr.hash(&f.h1), p.txid, 1_700_001_200);
    try inst.headers(&.{&h2});
    const s = try spend(a, &p.tx, 0, &.{ .{ 1, &k.token }, .{ 8_000, &k.p2pkh } }, k.priv);
    const bumps = try a.dupe(bsvz.spv.MerklePath, &.{ f.bumps[0], try bsvz.spv.MerklePath.parse(a, try soloPath(a, 2, p.txid)) });
    const wire = try beef.serialize(a, .{ .version = beef.V2, .bumps = bumps, .entries = try a.dupe(beef.Entry, &.{
        f.entry,
        .{ .txid = p.txid, .format = .raw_with_bump, .bump = 1, .raw = p.raw, .tx = p.tx },
        .{ .txid = s.txid, .format = .raw, .raw = s.raw, .tx = s.tx },
    }) });
    // A BUMP for P (held, unproven) whose root is not our header's: refused — the proof is checked.
    {
        var pb: std.ArrayList(u8) = .empty;
        try pb.appendSlice(a, &.{ 2, 0x01, 0x02, 0x00, 0x02 });
        try pb.appendSlice(a, &p.txid);
        try pb.appendSlice(a, &.{ 0x01, 0x00 });
        try pb.appendSlice(a, &s.txid);
        const bad = try beef.serialize(a, .{ .version = beef.V2, .bumps = try a.dupe(bsvz.spv.MerklePath, &.{ f.bumps[0], try bsvz.spv.MerklePath.parse(a, pb.items) }), .entries = try a.dupe(beef.Entry, &.{
            f.entry,
            .{ .txid = p.txid, .format = .raw_with_bump, .bump = 1, .raw = p.raw, .tx = p.tx },
            .{ .txid = s.txid, .format = .raw, .raw = s.raw, .tx = s.tx },
        }) });
        // The chain stage's (chain.beef before the entry): the arrival refused, no handler runs.
        try std.testing.expectError(error.RootMismatch, inst.take(bad));
    }
    const before = inst.count("identify");
    try std.testing.expect((try inst.admits(wire)) == null);
    // The funding and P (held, never judged here: walked, taken by none) and the subject.
    try std.testing.expectEqual(before + 3, inst.count("identify"));
    const t = try inst.take(wire);
    const items = try submit.itemsOf(a, try ms.store().getValue(a, t.submission.?));
    try std.testing.expectEqual(@as(usize, 1), items.len);
    const done = t.stepped;
    try std.testing.expect(done.admitted);
    // The chain stage's record linked P (its `chain/proof` fact raised by the chain app), P proven.
    var linked_p = false;
    for (inst.unsettled.items) |ux| linked_p = linked_p or std.mem.eql(u8, &ux, &p.txid);
    try std.testing.expect(linked_p);
    var ch = try inst.chain();
    try std.testing.expectEqual(c.state.Status.proven, try ch.status(p.txid));
    try std.testing.expect(try inst.applied(s.txid));
}

// ---------------------------------------------------------------- undecided (skein next, SPEC 7)

/// The facts emitted so far (their count): a step that changes nothing emits none.
fn factCount(inst: *Instance) usize {
    return inst.wire_.facts.items.len;
}

test "WP-O2 the lenient gate passes what a topic cannot rule on yet (undecided), nothing written (it was refused before WP-O2); the registration records it undecided; `submitted` answers the STEAK as it stands (every entry empty, 200), `synced` undecided" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);
    _ = try inst.take(x.bf); // F recorded (the sync row): no token, taken by none
    const before = try inst.snapshot();
    try std.testing.expect((try inst.gateOf(.{ .bytes = x.b2 })) == .pass);
    try std.testing.expectEqual(before.count(), ms.count());
    var ch = try inst.chain();
    try std.testing.expect(!(try ch.holds(x.t2.txid)));
    try std.testing.expect(!(try inst.pending(x.t2.txid)));
    // Registered (the node records it: proven), heard: undecided, waiting on t1.
    _ = try inst.take(x.b2);
    try std.testing.expect(try inst.undecided(x.t2.txid));
    var st = try inst.load();
    const served = try calls.servedTopics(a, inst.in);
    const sub = try routes.submittedAnswer(a, &st, served, x.b2);
    try std.testing.expectEqual(@as(u64, 200), sub.getUint("status").?);
    try std.testing.expectEqualStrings("{\"tm_demo\":{\"outputsToAdmit\":[],\"coinsToRetain\":[],\"coinsRemoved\":[]}}", sub.getBytes("body").?);
    const syn = try cbor.decode(a, (try routes.syncedAnswer(a, &st, served, x.b2)).getBytes("body").?);
    try std.testing.expectEqualStrings("undecided", syn.getText("verdict").?);
    try std.testing.expect(syn.get("reason") == null);
}

test "skein next: sync leaves a child undecided before its parent (recorded first, marked); the parent's admission launches its re-judge, a separate step; a repeated delivery changes nothing; a rejected spender is not admitted" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);
    _ = try inst.take(x.bf);

    // t2 (mined, its parent t1 not held): recorded by the chain app, undecided here, no verdict.
    const r2 = try inst.take(x.b2);
    try std.testing.expectEqual(Outcome.undecided, r2.outcome);
    var ch = try inst.chain();
    try std.testing.expect(try ch.holds(x.t2.txid));
    try std.testing.expect(try inst.undecided(x.t2.txid));
    try std.testing.expect(!(try inst.applied(x.t2.txid)));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"undecided"}), inst.wire_.verdicts(x.t2.txid));
    try std.testing.expect(try inst.pending(x.t2.txid));
    try std.testing.expectEqual(@as(usize, 0), inst.wire_.launches.items.len);
    try std.testing.expectEqual(@as(usize, 0), try ch.map("rejected").count()); // nothing rejected
    // WP-O1: it waits on its parent in the overlay's own list.
    var st = try inst.load();
    try std.testing.expect(try st.map("waiting").has(&(x.t1.txid ++ x.t2.txid)));

    // The same delivery again: recognised, nothing changes — no judgement, no fact, the marker kept.
    const ids = inst.count("identify");
    const facts = factCount(&inst);
    var st1 = try inst.load();
    const pend = (try st1.pendingRecord(x.t2.txid)).?;
    const again = try inst.take(x.b2);
    try std.testing.expectEqual(Outcome.repeated, again.outcome);
    try std.testing.expectEqual(ids, inst.count("identify"));
    try std.testing.expectEqual(facts, factCount(&inst));
    var st2 = try inst.load();
    try std.testing.expectEqualDeep(pend, (try st2.pendingRecord(x.t2.txid)).?);

    // t1 (the parent) arrives: admitted in its own step; that step judges only t1 and launches t2's re-judge.
    const ids1 = inst.count("identify");
    const r1 = try inst.take(x.b1);
    try std.testing.expectEqual(Outcome.admitted, r1.outcome);
    try std.testing.expectEqual(ids1 + 1, inst.count("identify"));
    try std.testing.expectEqual(@as(usize, 1), r1.stepped.launched);
    try std.testing.expectEqual(@as(usize, 1), inst.wire_.launches.items.len);
    try std.testing.expectEqualSlices(u8, &x.t2.txid, &inst.wire_.launches.items[0]);
    try std.testing.expect(try inst.undecided(x.t2.txid)); // not judged in t1's step

    // The launched step: t2 judged, admitted, the marker cleared; nothing more launched.
    const ids2 = inst.count("identify");
    try std.testing.expectEqual(@as(usize, 1), try inst.runLaunched());
    try std.testing.expectEqual(ids2 + 1, inst.count("identify"));
    try std.testing.expect(try inst.applied(x.t2.txid));
    try std.testing.expect(!(try inst.undecided(x.t2.txid)));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "undecided", "admitted" }), inst.wire_.verdicts(x.t2.txid));
    // Nothing is launched for a spender already admitted: t1 seen again changes nothing.
    try std.testing.expect((try inst.judgeOf(x.b1)).unchanged);

    // A rejected spender is not admitted by its re-judge: t3 (unproven, spending the undecided t2)
    // undecided, then rejected by the chain app before its launched step runs.
    var ms2 = c.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var y = try Instance.init(a, &ms2);
    const z = try strictChain(a, &y);
    _ = try y.take(z.bf);
    _ = try y.take(z.b2);
    const t3 = try spend(a, &z.t2.tx, 0, &.{.{ 1, &z.k.token }}, z.k.priv);
    try std.testing.expectEqual(Outcome.undecided, (try y.take(try atomic(a, t3))).outcome);
    _ = try y.chainStatus(t3.txid, "REJECTED", null);
    _ = try y.take(z.b1);
    try std.testing.expectEqual(@as(usize, 2), try y.runLaunched()); // t2's step, then t3's (launched by t2's admission)
    try std.testing.expect(try y.applied(z.t2.txid));
    try std.testing.expect(!(try y.applied(t3.txid)));
    try std.testing.expect(try y.undecided(t3.txid)); // its marker stays: nothing decided for it
}

test "skein next: a grandchild arriving after an undecided child is undecided too (a held undecided source is unheld to the topic); the root's admission releases both, one per step" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);
    const t3 = try spend(a, &x.t2.tx, 0, &.{.{ 1, &x.k.token }}, x.k.priv);
    var ch0 = try inst.chain();
    const h3 = (try ch0.chain().at(3)).?.raw;
    const m3 = try minedAlone(a, h3, 4, t3);
    try inst.headers(&.{&m3.header});
    _ = try inst.take(x.bf);
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(x.b2)).outcome);
    // t3's source t2 is held (recorded) but undecided here: named unheld — t3 undecided, not judged
    // on t2's outputs as if t2 were decided.
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(m3.beef)).outcome);
    try std.testing.expect(try inst.undecided(t3.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"undecided"}), inst.wire_.verdicts(t3.txid));
    // The root: t1 admitted → t2's step → t3's step.
    _ = try inst.take(x.b1);
    try std.testing.expectEqual(@as(usize, 1), inst.wire_.launches.items.len);
    try std.testing.expectEqual(@as(usize, 2), try inst.runLaunched());
    try std.testing.expect(try inst.applied(x.t2.txid));
    try std.testing.expect(try inst.applied(t3.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "undecided", "admitted" }), inst.wire_.verdicts(t3.txid));
}

test "skein next: a chain of 300 undecided transactions, delivered newest first, released one per step when the root arrives — each step judges one transaction and launches at most one" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    inst.identify_ = .strict;
    const k = try keys(0x42);
    const f = try fund(a, 0x33, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const n = 300;
    // t[0] a mint from F; t[i] spends t[i-1]'s token; each mined alone at its own height (BUMP only).
    var txs: [n + 1]Spent = undefined;
    var beefs: [n + 1][]const u8 = undefined;
    txs[0] = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    var prev = f.h1;
    var hs: std.ArrayList([]const u8) = .empty;
    for (0..n + 1) |i| {
        if (i > 0) txs[i] = try spend(a, &txs[i - 1].tx, 0, &.{.{ 1, &k.token }}, k.priv);
        const m = try minedAlone(a, prev, @intCast(i + 2), txs[i]);
        beefs[i] = m.beef;
        prev = m.header;
        try hs.append(a, try a.dupe(u8, &m.header));
    }
    try inst.headers(hs.items);
    _ = try inst.take(try fundBeef(a, f));
    // Newest first: each undecided (its parent not held, or held but undecided).
    var i: usize = n;
    while (i > 0) : (i -= 1) try std.testing.expectEqual(Outcome.undecided, (try inst.take(beefs[i])).outcome);
    // The root.
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(beefs[0])).outcome);
    // Each launched step: one judgement, at most one launch; 300 steps in all, every one admitted.
    var steps: usize = 0;
    while (inst.wire_.launches.items.len > 0) {
        try std.testing.expectEqual(@as(usize, 1), inst.wire_.launches.items.len);
        const t = inst.wire_.launches.orderedRemove(0);
        const ids = inst.count("identify");
        const done = try inst.rejudge(t, inst.wire_.launch_headers.orderedRemove(0));
        try std.testing.expectEqual(ids + 1, inst.count("identify"));
        try std.testing.expect(done.admitted and done.launched <= 1);
        steps += 1;
    }
    try std.testing.expectEqual(@as(usize, n), steps);
    for (txs) |t| try std.testing.expect(try inst.applied(t.txid));
}

test "skein next (CF1): register takes no BEEF — {topic, program} under role root succeeds; a body carrying `seed` is refused as an unknown argument, nothing written" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};
    const app = try callApp(a, s, &hm, &inst);
    var f = FakeFx{ .inst = &inst, .hm = &hm };
    // The row: role root, no check (no BEEF to validate).
    const row = (try manifestRow(a, "/overlay/register")).?;
    try std.testing.expectEqualStrings("root", row.get("role").?.string);
    try std.testing.expect(row.get("checks") == null);
    // A seed: refused, nothing written, nothing emitted, nothing handed to the node.
    const calls0 = inst.recorded.items.len;
    const bad = try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_seeded" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
        .{ .key = "seed", .value = .{ .bytes = &.{ 1, 0, 0xbe, 0xef } } },
    }), app.thread);
    try std.testing.expectEqualStrings("register: unknown argument seed: want {topic, program}", bad.get("error").?.getText("message").?);
    try std.testing.expect(hm.m.get("overlay/topics") == null);
    try std.testing.expectEqual(@as(usize, 0), f.events.items.len);
    try std.testing.expectEqual(calls0, inst.recorded.items.len);
    // Without one: registered.
    const ok = try byCall(a, &f, "register", try mapOf(a, &.{
        .{ .key = "topic", .value = .{ .text = "tm_seeded" } },
        .{ .key = "program", .value = .{ .text = "topic-demo" } },
    }), app.thread);
    try std.testing.expect(ok.get("error") == null);
    try std.testing.expect(ok.get("result").?.get("active").?.boolean);
    try std.testing.expect(hm.m.get("overlay/topics") != null);
    try std.testing.expectEqual(calls0, inst.recorded.items.len);
}

test "skein next (CF2): a register subscribes the engine's rebeat to the app's own fact <app>/terms (once per (name, fn)); an emitted <app>/terms fact steps the rebeat handler once; nothing in the overlay emits it" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const s = ms.store();
    var hm = HeadMap{};
    const app = try callApp(a, s, &hm, &inst);
    var f = FakeFx{ .inst = &inst, .hm = &hm };
    for ([_][]const u8{ "tm_a", "tm_b", "tm_a" }) |t| {
        const r = try byCall(a, &f, "register", try mapOf(a, &.{
            .{ .key = "topic", .value = .{ .text = t } },
            .{ .key = "program", .value = .{ .text = "topic-demo" } },
        }), app.thread);
        try std.testing.expect(r.get("error") == null);
    }
    // Three registers, one subscription (the kernel keeps one per (name, fn)).
    try std.testing.expectEqual(@as(usize, 1), f.subs.items.len);
    try std.testing.expectEqualStrings("overlay/terms", f.subs.items[0][0]);
    try std.testing.expectEqualStrings("overlay.rebeat", f.subs.items[0][1]);
    // An emitted `overlay/terms` fact steps exactly one function: the engine's `rebeat` (engine.zig
    // dispatches args.fn == registry.rebeat_fn with an event to `rebeatStep`).
    const steps = f.stepped("overlay/terms");
    try std.testing.expectEqual(@as(usize, 1), steps.len);
    try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "overlay.{s}", .{registry.rebeat_fn}), steps[0]);
    // The overlay emits no `<app>/terms` fact itself.
    for (f.events.items) |e| try std.testing.expect(!std.mem.eql(u8, e.getText("event") orelse "", "overlay/terms"));
    // A deregister and the lookup registrations make none.
    _ = try byCall(a, &f, "registerLookup", try mapOf(a, &.{
        .{ .key = "service", .value = .{ .text = "ls_x" } },
        .{ .key = "program", .value = .{ .text = "lookup-demo" } },
    }), app.thread);
    try std.testing.expectEqual(@as(usize, 1), f.subs.items.len);
}

// ---------------------------------------------------------------- tm_chain_demo (CF4)

/// An instance serving tm_chain_demo alone (its program the test's dispatch: chain_demo.identify).
fn chainDemo(a: Allocator, ms: *c.store.MemStore) !Instance {
    var inst = try Instance.init(a, ms);
    inst.identify_ = .chain;
    var es: std.ArrayList(cbor.Entry) = .empty;
    for (inst.in.map) |e| {
        if (!std.mem.eql(u8, e.key, "defaults")) {
            try es.append(a, e);
            continue;
        }
        var ds: std.ArrayList(cbor.Entry) = .empty;
        for (e.value.map) |d| try ds.append(a, if (std.mem.eql(u8, d.key, "overlayTopics")) .{ .key = d.key, .value = .{ .text = "{\"tm_chain_demo\":\"topic-demo\"}" } } else d);
        try es.append(a, .{ .key = "defaults", .value = .{ .map = ds.items } });
    }
    inst.in = .{ .map = es.items };
    inst.topics = &.{"tm_chain_demo"};
    return inst;
}

test "CF4 tm_chain_demo: a root admitted; a child of an admitted output admitted; a child whose parent is not here MissingParents (undecided); a child whose parent is held but undecided MissingParents too — released when the root comes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try chainDemo(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x51, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});

    // A root: its first output carries tm_demo's marker — admitted, every output.
    const root = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const tr = try inst.take(try withFund(a, f, root));
    try std.testing.expectEqual(Outcome.admitted, tr.outcome);
    var st = try inst.load();
    try std.testing.expect(try st.isApplied("tm_chain_demo", root.txid));
    try std.testing.expectEqualSlices(u32, &.{ 0, 1 }, (try inst.judged(root.txid)).outputs_to_admit);

    // A child spending an output the topic admitted: admitted, the coin retained (no marker of its own).
    const child = try spend(a, &root.tx, 1, &.{.{ 8_000, &k.p2pkh }}, k.priv);
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(try atomic(a, child))).outcome);
    try std.testing.expectEqualSlices(u32, &.{0}, (try inst.judged(child.txid)).coins_to_retain);

    // Function level: neither a root nor spending a coin, its source unreadable → MissingParents
    // naming it; readable and no coin → nothing.
    const other = try spend(a, &f.tx, 1, &.{.{ 9_000, &k.p2pkh }}, k.priv);
    const orphan = try spend(a, &other.tx, 0, &.{.{ 8_000, &k.p2pkh }}, k.priv);
    _ = try ms.store().putBitcoin(a, .tx, orphan.raw);
    const sub = try state.subjectOf(a, ms.store(), orphan.txid);
    try std.testing.expectError(error.MissingParents, submit.identify(a, inst.caller(), inst.topic_prog, "tm_chain_demo", sub, &.{}, null, &.{}));
    try std.testing.expectEqual(@as(usize, 1), topic.lastNeeds().len);
    try std.testing.expectEqualSlices(u8, &other.txid, &topic.lastNeeds()[0]);
    _ = try ms.store().putBitcoin(a, .tx, other.raw);
    const none = try submit.identify(a, inst.caller(), inst.topic_prog, "tm_chain_demo", sub, &.{}, null, &.{});
    try std.testing.expectEqual(@as(usize, 0), none.outputs_to_admit.len);
    // Named unheld (held but undecided here): MissingParents again, whatever the store holds.
    try std.testing.expectError(error.MissingParents, submit.identify(a, inst.caller(), inst.topic_prog, "tm_chain_demo", sub, &.{}, null, &.{other.txid}));
}

test "CF4 tm_chain_demo end to end: a child delivered before its parent is undecided, its grandchild (its parent held but undecided) too; the root's admission releases both, one per step" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try chainDemo(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x52, 1, &k.p2pkh);
    const root = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const child = try spend(a, &root.tx, 1, &.{.{ 8_000, &k.p2pkh }}, k.priv);
    const m2 = try minedAlone(a, f.h1, 2, root);
    const m3 = try minedAlone(a, m2.header, 3, child);
    try inst.headers(&.{ &f.h1, &m2.header, &m3.header });
    // The child, mined, its parent not here: recorded, undecided.
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(m3.beef)).outcome);
    // A grandchild, unproven, its parent the held but undecided child: undecided too.
    const grand = try spend(a, &child.tx, 0, &.{.{ 7_000, &k.p2pkh }}, k.priv);
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(try atomic(a, grand))).outcome);
    // The root (its funding parent F not here, but a root needs none): admitted; the child's
    // re-judge launched, then the grandchild's.
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(m2.beef)).outcome);
    try std.testing.expectEqual(@as(usize, 2), try inst.runLaunched());
    try std.testing.expect(try inst.applied(child.txid));
    try std.testing.expect(try inst.applied(grand.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "undecided", "admitted" }), inst.wire_.verdicts(grand.txid));
}

// ---------------------------------------------------------------- step 1, WP-O1: the callback

test "WP-O1 the callback judges once: the first event names a transaction and the topic runs; a later `mined` only places it (no topic run, its anchor kept); a later `rejected` unwinds it (no topic run)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x61, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const ta = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    const tb = try spend(a, &f.tx, 1, &.{.{ 1, &k.token }}, k.priv);
    const n0 = inst.count("identify");
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(try withFund(a, f, ta))).outcome);
    try std.testing.expectEqual(n0 + 2, inst.count("identify")); // F (declined), ta
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(try atomic(a, tb))).outcome);
    try std.testing.expectEqual(n0 + 3, inst.count("identify")); // tb alone: F is watched already
    // ta mined at 2: the node tells `mined`; placed, its anchor at 2; no topic run.
    const h2 = mine(hdr.hash(&f.h1), ta.txid, 1_700_001_200);
    try inst.headers(&.{&h2});
    try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(ta.txid, "MINED", try soloPath(a, 2, ta.txid)));
    const placed = try inst.answer(ta.txid);
    try std.testing.expect(!placed.admitted);
    try std.testing.expectEqual(n0 + 3, inst.count("identify"));
    var st = try inst.load();
    try std.testing.expectEqualSlices(u8, &ta.txid, &(try st.minedAt("tm_demo", 2))[0]);
    try std.testing.expect((try st.anchorAt("tm_demo", 2)) != null);
    // tb rejected: unwound — the judgement removed, the lookup told; no topic run.
    try std.testing.expectEqual(Chain.Outcome.rejected, try inst.chainStatus(tb.txid, "REJECTED", null));
    const un = try inst.answer(tb.txid);
    try std.testing.expectEqual(@as(usize, 1), un.unapplied.len);
    try std.testing.expectEqual(n0 + 3, inst.count("identify"));
    try std.testing.expect(!(try inst.applied(tb.txid)));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "admitted", "reverted" }), inst.wire_.verdicts(tb.txid));
    // Nothing moved: the node tells nothing (a restatement is not sent).
    try std.testing.expect((try inst.hear()) == null);
}

test "WP-O1 a step reads only what its instance holds: no chain state (a chain read refuses), no edges; the instance holds the event's blocks and not the node's state; every block a record of the callback names is held" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    inst.identify_ = .funding; // names the token's funding parent ancillary (skein-overlay#4)
    const k = try keys(0x42);
    const f = try fund(a, 0x62, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const tk = try inst.take(try withFund(a, f, t));
    try std.testing.expectEqual(Outcome.admitted, tk.outcome);
    // A step's state: no chain state, no edges.
    var st = try inst.stepLoad(try inst.node.headersRoot());
    try std.testing.expectError(error.NoChainInStep, st.chainRead());
    try std.testing.expectError(error.NoEdges, inst.stepStore().edges(a, &c.store.hashCid(.tx, f.txid), "spends"));
    // The instance holds the event's blocks (F, t), not the node's state record.
    const ev = inst.heard_events.items[0];
    for (ev.getArray("blocks").?) |b| try std.testing.expect(ms.blocks.contains(b.cid));
    try std.testing.expect(!ms.blocks.contains(ev.getCid("node").?));
    // Every block the records name (tx, ancillary, refs) is held; no record names a BEEF.
    for (tk.stepped.records) |rc| {
        const r = try ms.store().getValue(a, rc);
        try std.testing.expect(r.get("beef") == null);
        if (r.getCid("tx")) |x| try std.testing.expect(ms.blocks.contains(x));
        for (r.getArray("ancillary") orelse &.{}) |x| try std.testing.expect(ms.blocks.contains(x.cid));
        for (r.getArray("refs") orelse &.{}) |x| try std.testing.expect(ms.blocks.contains(x.getCid("to").?));
    }
    const ctx = try ms.store().getValue(a, tk.submission.?);
    try std.testing.expect(ctx.get("beef") == null and ctx.get("offChainValues") == null);
}

test "WP-O1 the headers root: a child heard before its parent waits; the parent's admission launches its re-judge carrying the event's header map root; the re-judge places the mined child and settles the anchors from that root" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try chainDemo(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x63, 1, &k.p2pkh);
    const root = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const child = try spend(a, &root.tx, 1, &.{.{ 8_000, &k.p2pkh }}, k.priv);
    const m2 = try minedAlone(a, f.h1, 2, root);
    const m3 = try minedAlone(a, m2.header, 3, child);
    try inst.headers(&.{ &f.h1, &m2.header, &m3.header });
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(m3.beef)).outcome);
    var st0 = try inst.load();
    try std.testing.expect(try st0.map("waiting").has(&(root.txid ++ child.txid)));
    try std.testing.expectEqual(@as(usize, 0), (try st0.minedAt("tm_chain_demo", 3)).len);
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(m2.beef)).outcome);
    // One launch, carrying the root the parent's event named; the row taken.
    try std.testing.expectEqual(@as(usize, 1), inst.wire_.launches.items.len);
    try std.testing.expectEqualSlices(u8, (try inst.node.headersRoot()).?, inst.wire_.launch_headers.items[0].?);
    var st1 = try inst.load();
    try std.testing.expect(!(try st1.map("waiting").has(&(root.txid ++ child.txid))));
    try std.testing.expectEqual(@as(usize, 1), try inst.runLaunched());
    var st = try inst.load();
    try std.testing.expect(try st.isApplied("tm_chain_demo", child.txid));
    try std.testing.expectEqualSlices(u8, &child.txid, &(try st.minedAt("tm_chain_demo", 3))[0]);
    // The anchors over heights 2..3 from the host chain's headers: BRC-136's fold.
    const r2 = try state.basmRoot(a, &.{root.txid});
    const r3 = try state.basmRoot(a, &.{child.txid});
    const a2 = state.anchorStep(.{0} ** 32, hdr.hash(&m2.header), r2);
    const a3 = state.anchorStep(a2, hdr.hash(&m3.header), r3);
    try std.testing.expectEqualSlices(u8, &a3, &(try st.anchorAt("tm_chain_demo", 3)).?.anchor);
    // A re-judge given no root cannot settle anchors: the step reads no node state.
    const bare = try inst.stepLoad(null);
    try std.testing.expect(bare.headers == null);
}

test "WP-O1 `waiting`: an undecided transaction waits under EVERY distinct source of its inputs (as `launchSpenders` released every undecided spender) — the source the topic named and one it did not; admitting the named one releases it, once" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try chainDemo(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x64, 2, &k.p2pkh);
    const root = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const m2 = try minedAlone(a, f.h1, 2, root);
    try inst.headers(&.{ &f.h1, &m2.header });
    // F heard (declined); C spends F:1 (readable, heard, not named) and root:1 (not heard: named).
    _ = try inst.take(try fundBeef(a, f));
    var b = bsvz.transaction.Builder.init(a);
    try b.addInputFromTx(&f.tx, 1);
    try b.addInputFromTx(&root.tx, 1);
    try b.addOutput(.{ .satoshis = 15_000, .locking_script = bsvz.script.Script.init(try a.dupe(u8, &k.p2pkh)) });
    var tx = try b.build();
    const sp = bsvz.transaction.templates.p2pkh_spend;
    for ([_]bsvz.transaction.Output{ f.tx.outputs[1], root.tx.outputs[1] }, 0..) |prev, i| {
        const u = try sp.signAndBuildUnlockingScript(a, &tx, @intCast(i), prev.locking_script, prev.satoshis, try bsvz.crypto.PrivateKey.fromBytes(k.priv), sp.default_scope);
        @constCast(tx.inputs)[i].unlocking_script = u;
    }
    const raw = try tx.serialize(a);
    const cc: Spent = .{ .tx = tx, .raw = raw, .txid = beef.txidOf(raw) };
    _ = try inst.ingest(m2.beef); // the node holds the root (another instance's); this one never heard it
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(try atomic(a, cc))).outcome);
    var st = try inst.load();
    try std.testing.expect(try st.map("waiting").has(&(root.txid ++ cc.txid)));
    try std.testing.expect(try st.map("waiting").has(&(f.txid ++ cc.txid)));
    // The root heard and admitted: the child released, judged again, admitted (it spends a coin of the topic now).
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(m2.beef)).outcome);
    try std.testing.expectEqual(@as(usize, 1), try inst.runLaunched());
    try std.testing.expect(try inst.applied(cc.txid));
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "undecided", "admitted" }), inst.wire_.verdicts(cc.txid));
}

test "WP-O1 `consumed`: a row for EVERY input of an applied transaction (as the kernel's `spends` edges answered `counted`) — a spender applied before its coin's transaction was admitted keeps that coin out of the view's count" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try chainDemo(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x65, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    // X: a root (output 0 the marker); S: a root too, spending X:0.
    const x = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const s = try spend(a, &x.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    _ = try inst.ingest(try withFund(a, f, x)); // the node holds X; this instance has not heard it
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(try atomic(a, s))).outcome);
    // X heard afterwards: a root, admitted — its output 0 admitted, consumed already by S.
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(try withFund(a, f, x))).outcome);
    var st = try inst.load();
    const tp = try state.topicPrefix(a, "tm_chain_demo");
    const op = c.store.outpointKey(x.txid, 0);
    try std.testing.expect(try st.map("admitted").has(try std.mem.concat(a, u8, &.{ tp, &op })));
    try std.testing.expect(try st.map("consumed").has(try std.mem.concat(a, u8, &.{ tp, &op, &s.txid })));
    try std.testing.expect(!(try st.counted("tm_chain_demo", x.txid, 0)));
    try std.testing.expect(try st.counted("tm_chain_demo", x.txid, 1));
    // S unwound (rejected): its rows go; X:0 counted again.
    try std.testing.expectEqual(Chain.Outcome.rejected, try inst.chainStatus(s.txid, "REJECTED", null));
    try std.testing.expectEqual(@as(usize, 1), (try inst.answer(s.txid)).unapplied.len);
    var st2 = try inst.load();
    try std.testing.expect(!(try st2.map("consumed").has(try std.mem.concat(a, u8, &.{ tp, &op, &s.txid }))));
    try std.testing.expect(try st2.counted("tm_chain_demo", x.txid, 0));
}

test "WP-O1 judged per topic (Q8): a topic served after a transaction was judged judges it at the next event naming it; the topic that judged it before only aligns; a later event runs no topic" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const k = try keys(0x42);
    const f = try fund(a, 0x66, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const t = try spend(a, &f.tx, 0, &.{.{ 1, &k.token }}, k.priv);
    try std.testing.expectEqual(Outcome.admitted, (try inst.take(try withFund(a, f, t))).outcome);
    const n0 = inst.count("identify");
    // A second topic served from now on (the same program).
    var es: std.ArrayList(cbor.Entry) = .empty;
    for (inst.in.map) |e| {
        if (!std.mem.eql(u8, e.key, "defaults")) {
            try es.append(a, e);
            continue;
        }
        var ds: std.ArrayList(cbor.Entry) = .empty;
        for (e.value.map) |d| try ds.append(a, if (std.mem.eql(u8, d.key, "overlayTopics")) .{ .key = d.key, .value = .{ .text = "{\"tm_demo\":\"topic-demo\",\"tm_late\":\"topic-demo\"}" } } else d);
        try es.append(a, .{ .key = "defaults", .value = .{ .map = ds.items } });
    }
    inst.in = .{ .map = es.items };
    inst.topics = &.{ "tm_demo", "tm_late" };
    // t mined: the next event naming it. tm_late judges t (once); tm_demo only places it.
    const h2 = mine(hdr.hash(&f.h1), t.txid, 1_700_001_200);
    try inst.headers(&.{&h2});
    try std.testing.expectEqual(Chain.Outcome.proven, try inst.chainStatus(t.txid, "MINED", try soloPath(a, 2, t.txid)));
    const done = try inst.answer(t.txid);
    try std.testing.expect(done.admitted);
    try std.testing.expectEqual(n0 + 1, inst.count("identify"));
    var st = try inst.load();
    try std.testing.expect(try st.isApplied("tm_late", t.txid));
    try std.testing.expect(try st.isApplied("tm_demo", t.txid));
    try std.testing.expectEqualSlices(u8, &t.txid, &(try st.minedAt("tm_demo", 2))[0]);
    try std.testing.expectEqualSlices(u8, &t.txid, &(try st.minedAt("tm_late", 2))[0]);
    // Both judged it now: a later event (a reorg's) runs no topic.
    const h2b = mine(hdr.hash(&f.h1), f.txid, 1_700_001_300);
    const h3b = mine(hdr.hash(&h2b), f.txid, 1_700_001_900);
    try inst.headers(&.{ &h2b, &h3b });
    _ = try inst.hear();
    try std.testing.expectEqual(n0 + 1, inst.count("identify"));
}

// ---------------------------------------------------------------- WP-O2: the gate, the answer reads, the unlogged reads

test "WP-O2 the lenient gate refuses only what the overlay can already tell — a body that is not a BEEF's bytes (400), bytes that are no BEEF (422), no topic served (422), a subject every served topic judged and took nothing (422) — each ERR_NOT_ADMITTED, nothing written; a pass is {pass: {}} (nothing handed on, nothing kept)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);
    const n0 = ms.count();
    const expectRefused = struct {
        fn f(al: Allocator, g: submit.Gate, status: u64, why: []const u8) !void {
            try std.testing.expect(g == .refused);
            try std.testing.expectEqual(status, g.refused.status);
            try std.testing.expect(std.mem.startsWith(u8, g.refused.reason, why));
            const ans = (try routes.gateAnswer(al, g)).get("reject").?;
            try std.testing.expectEqual(status, ans.getUint("status").?);
            try std.testing.expectEqualStrings("ERR_NOT_ADMITTED", ans.getText("code").?);
            try std.testing.expectEqualStrings(g.refused.reason, ans.getText("reason").?);
        }
    }.f;
    try expectRefused(a, try inst.gateOf(.{ .text = "beef" }), 400, "the body is not a BEEF's bytes");
    try expectRefused(a, try inst.gateOf(.{ .bytes = &.{ 1, 2, 3 } }), 422, "InvalidBeef");
    // F alone (no token output): the one served topic judges it and takes nothing.
    try expectRefused(a, try inst.gateOf(.{ .bytes = x.bf }), 422, "NotAdmitted");
    // No topic served.
    const served_in = inst.in;
    inst.in = try mapOf(a, &.{
        .{ .key = "defaults", .value = try mapOf(a, &.{
            .{ .key = "walletNetwork", .value = .{ .text = "regtest" } },
            .{ .key = "overlayTopics", .value = .{ .text = "{}" } },
        }) },
        .{ .key = "programs", .value = served_in.get("programs").? },
    });
    try expectRefused(a, try inst.gateOf(.{ .bytes = x.b1 }), 422, "NotAdmitted: no topic is served here");
    inst.in = served_in;
    // A pass: the mint with its funding parent in the BEEF.
    const mint = try spend(a, &x.f.tx, 0, &.{ .{ 1, &x.k.token }, .{ 9_000, &x.k.p2pkh } }, x.k.priv);
    const g = try inst.gateOf(.{ .bytes = try withFund(a, x.f, mint) });
    try std.testing.expect(g == .pass);
    const pass = try routes.gateAnswer(a, g);
    try std.testing.expectEqual(@as(usize, 1), pass.map.len);
    try std.testing.expectEqual(@as(usize, 0), pass.get("pass").?.map.len);
    try std.testing.expectEqual(n0, ms.count());
}

test "WP-O2 / WP-O3 the gate passes a repeat of an admitted subject (the node answers ERR_KNOWN; the submitter is answered from `submitted`); a child whose parent only the node holds — never heard here — is undecided at the gate as at the callback (WP-O3: it was refused 422 when the gate counted what the node holds as held)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const x = try strictChain(a, &inst);
    // t1 recorded by the node alone (another instance's registration): this overlay never heard of it.
    _ = try inst.ingest(x.b1);
    const n0 = ms.count();
    // Not heard here: t1 is unheld to the topic, which cannot rule on t2 yet — the gate passes, nothing written.
    try std.testing.expect((try inst.gateOf(.{ .bytes = x.b2 })) == .pass);
    try std.testing.expectEqual(n0, ms.count());
    // The callback over the same state: undecided, waiting on t1.
    try std.testing.expectEqual(Outcome.undecided, (try inst.take(x.b2)).outcome);

    // A repeat of an admitted subject passes.
    const mint = try spend(a, &x.f.tx, 0, &.{ .{ 1, &x.k.token }, .{ 9_000, &x.k.p2pkh } }, x.k.priv);
    const mb = try withFund(a, x.f, mint);
    _ = try inst.admitted(mb, mint.txid);
    try std.testing.expect((try inst.gateOf(.{ .bytes = mb })) == .pass);
}

test "WP-O2 `submitted` and `synced` answer from the overlay's own records: admitted — the STEAK / admitted; a repeat after the node's ERR_KNOWN the same; declined — the empty STEAK / rejected NotAdmitted; rejected by the node — 400 with its reason / rejected; not heard here yet — 404 from both; a body that is no BEEF — 400" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const served = try calls.servedTopics(a, inst.in);
    const k = try keys(0x63);
    const f = try fund(a, 0x64, 2, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const tok = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    const tb = try withFund(a, f, tok);
    const verdictOf = struct {
        fn f_(al: Allocator, st: *state.State, ts: []const []const u8, body: []const u8) !Value {
            const ans = try routes.syncedAnswer(al, st, ts, body);
            try std.testing.expectEqual(@as(u64, 200), ans.getUint("status").?);
            try std.testing.expectEqualStrings("application/cbor", ans.getText("type").?);
            return cbor.decode(al, ans.getBytes("body").?);
        }
    }.f_;

    // Not heard here yet: 404 from both, the plain message.
    {
        var st = try inst.load();
        const want = try std.fmt.allocPrint(a, "{{\"status\":\"error\",\"message\":\"{s}: not heard here yet\"}}", .{hdr.toHex(tok.txid)});
        for ([_]Value{ try routes.submittedAnswer(a, &st, served, tb), try routes.syncedAnswer(a, &st, served, tb) }) |ans| {
            try std.testing.expectEqual(@as(u64, 404), ans.getUint("status").?);
            try std.testing.expectEqualStrings(want, ans.getBytes("body").?);
        }
        try std.testing.expectEqual(@as(u64, 400), (try routes.submittedAnswer(a, &st, served, &.{ 1, 2 })).getUint("status").?);
        try std.testing.expectEqual(@as(u64, 400), (try routes.syncedAnswer(a, &st, served, null)).getUint("status").?);
    }
    // Admitted: the STEAK from the applied record.
    _ = try inst.admitted(tb, tok.txid);
    const j = try inst.judged(tok.txid);
    const steak = try std.fmt.allocPrint(a, "{{\"tm_demo\":{{\"outputsToAdmit\":{f},\"coinsToRetain\":{f},\"coinsRemoved\":[]}}}}", .{ std.json.fmt(j.outputs_to_admit, .{}), std.json.fmt(j.coins_to_retain, .{}) });
    {
        var st = try inst.load();
        const ans = try routes.submittedAnswer(a, &st, served, tb);
        try std.testing.expectEqual(@as(u64, 200), ans.getUint("status").?);
        try std.testing.expectEqualStrings("application/json", ans.getText("type").?);
        try std.testing.expectEqualStrings(steak, ans.getBytes("body").?);
        try std.testing.expect(j.outputs_to_admit.len > 0);
        const v = try verdictOf(a, &st, served, tb);
        try std.testing.expectEqualStrings(&hdr.toHex(tok.txid), v.getText("txid").?);
        try std.testing.expectEqualStrings("admitted", v.getText("verdict").?);
        try std.testing.expect(v.get("reason") == null);
    }
    // The same BEEF again: the node's ERR_KNOWN (no event), the same answer.
    try std.testing.expectEqual(Outcome.repeated, (try inst.take(tb)).outcome);
    {
        var st = try inst.load();
        try std.testing.expectEqualStrings(steak, (try routes.submittedAnswer(a, &st, served, tb)).getBytes("body").?);
    }
    // Declined: a plain spend of the funding's other output, judged and taken by none.
    const plain = try spend(a, &f.tx, 1, &.{.{ 9_000, &k.p2pkh }}, k.priv);
    const pb = try withFund(a, f, plain);
    _ = try inst.take(pb);
    try std.testing.expect(!(try inst.applied(plain.txid)));
    {
        var st = try inst.load();
        const ans = try routes.submittedAnswer(a, &st, served, pb);
        try std.testing.expectEqual(@as(u64, 200), ans.getUint("status").?);
        try std.testing.expectEqualStrings("{\"tm_demo\":{\"outputsToAdmit\":[],\"coinsToRetain\":[],\"coinsRemoved\":[]}}", ans.getBytes("body").?);
        const v = try verdictOf(a, &st, served, pb);
        try std.testing.expectEqualStrings("rejected", v.getText("verdict").?);
        try std.testing.expect(std.mem.startsWith(u8, v.getText("reason").?, "NotAdmitted"));
    }
    // Rejected by the node after its admission: unwound; 400 with the node's reason / rejected.
    _ = try inst.chainStatus(tok.txid, "REJECTED", null);
    _ = try inst.watched(tok.txid);
    try std.testing.expect(!(try inst.applied(tok.txid)));
    {
        var st = try inst.load();
        const h = (try st.heardOf(tok.txid)).?;
        try std.testing.expectEqual(state.HeardStatus.rejected, h.status);
        const why = h.reason orelse "rejected";
        const ans = try routes.submittedAnswer(a, &st, served, tb);
        try std.testing.expectEqual(@as(u64, 400), ans.getUint("status").?);
        try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "{{\"status\":\"error\",\"message\":\"{s}\"}}", .{why}), ans.getBytes("body").?);
        const v = try verdictOf(a, &st, served, tb);
        try std.testing.expectEqualStrings("rejected", v.getText("verdict").?);
        try std.testing.expectEqualStrings(why, v.getText("reason").?);
    }
}

test "WP-O2 the unlogged reads stand on the chain state at the root the `chain` import gives (the node's current one; the instance holds none): ls_demo's lookup and the compact form's BEEF, /holds and syncFrame `tx` with the BEEF; with no chain state the BEEF is not there; /anchors reads no chain state" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = c.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var inst = try Instance.init(a, &ms);
    const served = try calls.servedTopics(a, inst.in);
    const k = try keys(0x66);
    const f = try fund(a, 0x67, 1, &k.p2pkh);
    try inst.headers(&.{&f.h1});
    const tok = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
    _ = try inst.admitted(try withFund(a, f, tok), tok.txid);
    // The instance's own store holds no chain state record: only the node's root names one.
    try std.testing.expect(inst.node.root != null);
    try std.testing.expect(ms.store().tryGet(a, inst.node.root.?) == null);

    var at_node = try state.openRead(a, inst.readStore(), inst.ov_root, inst.node.root, .regtest);
    var none = try state.openRead(a, inst.readStore(), inst.ov_root, null, .regtest);
    // ls_demo's lookup (the lookup program, fn "lookup", the chain state's root given): the output with its BEEF.
    const query = try mapOf(a, &.{.{ .key = "topic", .value = .{ .text = "tm_demo" } }});
    const outs = try inst.look(&.{.{ .key = "topic", .value = .{ .text = "tm_demo" } }});
    try std.testing.expectEqual(@as(usize, 1), outs.len);
    const want_beef = (try (try at_node.chainRead()).beefOf(tok.txid)).?;
    try std.testing.expectEqualSlices(u8, want_beef, outs[0].getBytes("beef").?);
    try std.testing.expectError(error.UnknownTransaction, lookup.handle(a, ls.spec, inst.readStore(), .regtest, inst.ls_state, null, "lookup", try calls.lookupArg(a, inst.in, "ls_demo", query)));
    // The compact form's one BEEF of them all.
    const many = try state.beefOfMany(try at_node.chainRead(), &.{tok.txid});
    try std.testing.expectEqual(tok.txid, (try beef.parse(a, many)).subject().?);
    try std.testing.expect(std.meta.isError(state.beefOfMany(try none.chainRead(), &.{tok.txid})));
    // /holds: the BEEF at the node's root; none without chain state.
    const h = (try at_node.holds(served, tok.txid)).?;
    try std.testing.expect((try routes.heldAnswer(a, &at_node, h)).get("beef") != null);
    try std.testing.expect((try routes.heldAnswer(a, &none, h)).get("beef") == null);
    // syncFrame `tx`: the same.
    const frame = try cbor.encode(a, try mapOf(a, &.{
        .{ .key = "kind", .value = .{ .text = "tx" } },
        .{ .key = "topic", .value = .{ .text = "tm_demo" } },
        .{ .key = "txid", .value = .{ .text = &hdr.toHex(tok.txid) } },
    }));
    try std.testing.expect((try routes.syncAnswer(a, &at_node, served, frame)).get("beef") != null);
    try std.testing.expect((try routes.syncAnswer(a, &none, served, frame)).get("beef") == null);
    // /anchors: the overlay's own state alone (no chain state opened) answers as over the node's.
    var own = try state.State.load(a, inst.readStore(), inst.ov_root, null);
    try std.testing.expectEqualSlices(u8, try cbor.encode(a, try routes.anchorsAnswer(a, &at_node, "tm_demo", null)), try cbor.encode(a, try routes.anchorsAnswer(a, &own, "tm_demo", null)));
}

// ---------------------------------------------------------------- step 1, WP-O3: the gate asks the callback's question

/// The topics an instance serves (WP-O3): tm_demo alone, tm_chain_demo alone, or both (the shipped manifest).
const Served = enum { demo, chain, both };

/// An instance serving `which` with the demo topics' shipped rules (identify `.pair`).
fn servedInstance(a: Allocator, ms: *c.store.MemStore, which: Served) !Instance {
    var inst = try Instance.init(a, ms);
    inst.identify_ = .pair;
    const topics_json: []const u8 = switch (which) {
        .demo => "{\"tm_demo\":\"topic-demo\"}",
        .chain => "{\"tm_chain_demo\":\"topic-demo\"}",
        .both => "{\"tm_demo\":\"topic-demo\",\"tm_chain_demo\":\"topic-demo\"}",
    };
    var es: std.ArrayList(cbor.Entry) = .empty;
    for (inst.in.map) |e| {
        if (!std.mem.eql(u8, e.key, "defaults")) {
            try es.append(a, e);
            continue;
        }
        var ds: std.ArrayList(cbor.Entry) = .empty;
        for (e.value.map) |d| try ds.append(a, if (std.mem.eql(u8, d.key, "overlayTopics")) .{ .key = d.key, .value = .{ .text = topics_json } } else d);
        try es.append(a, .{ .key = "defaults", .value = .{ .map = ds.items } });
    }
    inst.in = .{ .map = es.items };
    inst.topics = switch (which) {
        .demo => &.{"tm_demo"},
        .chain => &.{"tm_chain_demo"},
        .both => &.{ "tm_demo", "tm_chain_demo" },
    };
    return inst;
}

/// WP-O3's transactions: F a mined funding (proven by its BUMP); P a tm_demo token spending F:0 (its
/// output 0 carries the marker: a tm_chain_demo root too); C a p2pkh spend of P:0; X a p2pkh spend of
/// F:1 — and the BEEFs the cases submit.
const O3 = struct {
    f: Fund,
    p: Spent,
    c: Spent,
    x: Spent,
    bF: []const u8,
    bP: []const u8,
    bPC: []const u8,
    bC: []const u8,
    bPtC: []const u8,
    bX: []const u8,

    fn make(a: Allocator, inst: *Instance) !O3 {
        const k = try keys(0x42);
        const f = try fund(a, 0x61, 3, &k.p2pkh);
        try inst.headers(&.{&f.h1});
        const p = try spend(a, &f.tx, 0, &.{ .{ 1, &k.token }, .{ 9_000, &k.p2pkh } }, k.priv);
        const ch = try spend(a, &p.tx, 0, &.{.{ 1, &k.p2pkh }}, k.priv);
        const x = try spend(a, &f.tx, 1, &.{.{ 9_000, &k.p2pkh }}, k.priv);
        const raw = struct {
            fn of(t: Spent) beef.Entry {
                return .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx };
            }
        }.of;
        return .{
            .f = f,
            .p = p,
            .c = ch,
            .x = x,
            .bF = try fundBeef(a, f),
            .bP = try withFund(a, f, p),
            .bPC = try beef.serialize(a, .{ .version = beef.V2, .bumps = f.bumps, .entries = try a.dupe(beef.Entry, &.{ f.entry, raw(p), raw(ch) }) }),
            .bC = try atomic(a, ch),
            .bPtC = try beef.serialize(a, .{ .version = beef.V2, .atomic = ch.txid, .bumps = &.{}, .entries = try a.dupe(beef.Entry, &.{ .{ .txid = p.txid, .format = .txid_only }, raw(ch) }) }),
            .bX = try withFund(a, f, x),
        };
    }
};

/// What the callback wrote of `txid`, per served topic: applied, a `declined` mark, or neither; and
/// whether it is undecided here.
const Said3 = struct { applied: usize, declined: usize, undecided: bool };

fn said3(inst: *Instance, txid: [32]u8) !Said3 {
    var st = try inst.load();
    var out = Said3{ .applied = 0, .declined = 0, .undecided = try st.isUndecided(txid) };
    for (inst.topics) |t| {
        if (try st.isApplied(t, txid)) out.applied += 1 else if (try st.isDeclined(t, txid)) out.declined += 1;
    }
    return out;
}

/// The property (WP-O3): when the gate refused, the callback over the same state wrote a definite
/// "took nothing" for every served topic — declined by each, applied by none, not undecided.
fn declinedByAllServed(inst: *Instance, txid: [32]u8) !bool {
    const s = try said3(inst, txid);
    return !s.undecided and s.applied == 0 and s.declined == inst.topics.len;
}

const O3Case = enum { root, child_with_parent, child_parent_admitted, child_parent_unheard, child_parent_txid_only, child_racing_parent, plain_spend };

test "WP-O3 the gate asks the callback's question: one rule (held = heard here or carried raw by the BEEF; judged = judgedFor); over every case and the served topics tm_chain_demo alone and both (the shipped manifest), the gate refuses only what the callback over the same state declines for every topic; tm_demo alone: two KNOWN refusals" {
    for ([_]Served{ .demo, .chain, .both }) |which| for (std.enums.values(O3Case)) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        var ms = c.store.MemStore.init(std.testing.allocator);
        defer ms.deinit();
        var inst = try servedInstance(a, &ms, which);
        const x = try O3.make(a, &inst);
        var subject = x.c.txid;
        var g: submit.Gate = .pass;
        switch (case) {
            .root => {
                subject = x.p.txid;
                g = try inst.gateOf(.{ .bytes = x.bP });
                _ = try inst.take(x.bP);
            },
            .child_with_parent => {
                g = try inst.gateOf(.{ .bytes = x.bPC });
                _ = try inst.take(x.bPC);
            },
            .child_parent_admitted => {
                _ = try inst.take(x.bP);
                g = try inst.gateOf(.{ .bytes = x.bC });
                _ = try inst.take(x.bC);
            },
            .child_parent_unheard => {
                // P recorded at the node by another instance: never heard here (the E1 defect).
                _ = try inst.ingest(x.bP);
                g = try inst.gateOf(.{ .bytes = x.bC });
                _ = try inst.take(x.bC);
            },
            .child_parent_txid_only => {
                _ = try inst.ingest(x.bP);
                g = try inst.gateOf(.{ .bytes = x.bPtC });
                _ = try inst.take(x.bPtC);
            },
            .child_racing_parent => {
                // P registered by this instance, its event not delivered yet; then C alone.
                _ = try inst.ingest(x.bP);
                const fresh = try inst.node.watch(&.{ x.f.txid, x.p.txid });
                g = try inst.gateOf(.{ .bytes = x.bC });
                _ = try inst.deliver(fresh);
                _ = try inst.take(x.bC);
            },
            .plain_spend => {
                subject = x.x.txid;
                g = try inst.gateOf(.{ .bytes = x.bX });
                _ = try inst.take(x.bX);
            },
        }
        _ = try inst.runLaunched();
        const s = try said3(&inst, subject);
        if (which == .demo and (case == .child_parent_txid_only or case == .child_racing_parent)) {
            // KNOWN refusals (WP-O3 ruling Q1, the open design question): tm_demo never answers that it
            // lacks a parent, so the gate declines what it cannot judge yet — a parent carried
            // txid-only and not heard here, or one whose event is still on its way — while the
            // callback, hearing the parent first, admits the child. A retry after the parent is heard passes.
            try std.testing.expect(g == .refused);
            try std.testing.expectEqual(@as(usize, 1), s.applied);
            continue;
        }
        if (g == .refused) try std.testing.expect(try declinedByAllServed(&inst, subject));
        // The gate's outcome, case by case (wp/O3-build.md, the case tables).
        const refused = which == .demo and (case == .child_parent_unheard or case == .plain_spend);
        try std.testing.expectEqual(refused, g == .refused);
        // The defect's case: undecided at the callback wherever tm_chain_demo is served.
        if (case == .child_parent_unheard and which != .demo) try std.testing.expect(s.undecided);
    };
}

test "WP-O3 repeats: a subject every served topic declined before is refused (the callback never judges it again), even when the topic's coins moved since; an admitted-then-unwound subject passes (its context may admit it again); an undecided one passes" {
    for ([_]Served{ .demo, .chain, .both }) |which| for (0..3) |case| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        var ms = c.store.MemStore.init(std.testing.allocator);
        defer ms.deinit();
        var inst = try servedInstance(a, &ms, which);
        const x = try O3.make(a, &inst);
        const n0 = blk: {
            switch (case) {
                0 => {
                    // F alone again: declined by tm_demo; undecided where tm_chain_demo is served.
                    _ = try inst.take(x.bF);
                    break :blk ms.count();
                },
                1 => {
                    // P admitted, then rejected by the node (unwound: declined marks beside its context).
                    _ = try inst.take(x.bP);
                    _ = try inst.chainStatus(x.p.txid, "REJECTED", null);
                    _ = try inst.answer(x.p.txid);
                    const s = try said3(&inst, x.p.txid);
                    try std.testing.expectEqual(inst.topics.len, s.declined);
                    break :blk ms.count();
                },
                else => {
                    // C heard while P was not (declined by tm_demo); P admitted here since; C alone again.
                    _ = try inst.ingest(x.bP);
                    _ = try inst.take(x.bC);
                    _ = try inst.runLaunched();
                    _ = try inst.take(x.bP);
                    _ = try inst.runLaunched();
                    break :blk ms.count();
                },
            }
        };
        const bytes = switch (case) {
            0 => x.bF,
            1 => x.bP,
            else => x.bC,
        };
        const g = try inst.gateOf(.{ .bytes = bytes });
        try std.testing.expectEqual(n0, ms.count());
        const want_refused = which == .demo and case != 1;
        try std.testing.expectEqual(want_refused, g == .refused);
        if (g == .refused) {
            try std.testing.expectEqual(@as(u64, 422), g.refused.status);
            try std.testing.expect(std.mem.startsWith(u8, g.refused.reason, "NotAdmitted"));
        }
    };
}

test "WP-O3 the gate reads nothing of the node: no chain state (a chain read fails NoChainInStep) and, over a store holding only the instance's own blocks, the same outcomes — the defect's child passes, a child of a parent admitted here passes, a funding tm_demo alone declined is refused" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    {
        var ms = c.store.MemStore.init(std.testing.allocator);
        defer ms.deinit();
        var inst = try servedInstance(a, &ms, .both);
        const x = try O3.make(a, &inst);
        var st = try state.State.load(a, ms.store(), inst.ov_root, null);
        try std.testing.expectError(error.NoChainInStep, st.chainRead());
        _ = try inst.ingest(x.bP);
        try std.testing.expect((try inst.gateIn(.{ .bytes = x.bC }, ms.store())) == .pass);
        _ = try inst.take(x.bP);
        try std.testing.expect((try inst.gateIn(.{ .bytes = x.bC }, ms.store())) == .pass);
    }
    {
        var ms = c.store.MemStore.init(std.testing.allocator);
        defer ms.deinit();
        var inst = try servedInstance(a, &ms, .demo);
        const x = try O3.make(a, &inst);
        const g = try inst.gateIn(.{ .bytes = x.bF }, ms.store());
        try std.testing.expect(g == .refused);
        try std.testing.expectEqual(@as(u64, 422), g.refused.status);
    }
}
