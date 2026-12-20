//! skein-overlay, natively, the kernel mocked: the door, the check `admits`, the handler `submit`,
//! the registrations, the lookup service calls and the reads, the topic and lookup contracts, the
//! demos and the manifest. The mock answers fact queries as the kernel does (a name: every version,
//! oldest first, or the latest; a prefix with `latest`: the latest of each name in name order),
//! lands statements at once, and runs a call of `<app>.<program>.<fn>` in process (its error the
//! kernel's text, `call <ref>: <its text>`). The chain's check `chain.beef` is played by the harness:
//! on the overlay check's pass it states `chain/tx/<txid>` = the transaction for each raw transaction
//! of the BEEF when that changes, as the kernel does; the chain app's later news (`chain/tx` zeros or
//! the transaction again, `chain/proof` a BUMP record or zeros, `chain/spend`) is stated by the
//! harness and delivered to the class subscribed.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const c = @import("chain");
const topic = @import("topic");
const lookup = @import("lookup");
const app_json = @import("app_json");
const beef_wasm = @import("beef_wasm");
const beef_name = @import("beef_name");
const dagjson = @import("dagjson");
const demo = @import("src/topic_demo.zig");
const chain_demo = @import("src/topic_chain_demo.zig");
const ls = @import("src/lookup_demo.zig");
const guest_json = @import("guest_json");
const guest_topic = @import("test/guest/src/topic.zig");
const guest_lookup = @import("test/guest/src/lookup.zig");
const state = @import("src/state.zig");
const submit = @import("src/submit.zig");
const registry = @import("src/registry.zig");
const routes = @import("src/routes.zig");
const engine = @import("src/engine.zig");

const testing = std.testing;
const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const bsvz = c.bsvz;
const hdr = c.header;
const record = c.record;
const MerklePath = bsvz.spv.MerklePath;
const PE = std.meta.Elem(std.meta.Elem(@FieldType(MerklePath, "path")));

// ---------------------------------------------------------------- the mocked kernel

const Row = struct { name: []const u8, tick: i64, i: i64, record: Value, id: []const u8 };
const Called = struct { ref: []const u8, arg: Value };
const Sub = struct { name: []const u8, class: []const u8 };

/// How the topic programs judge in this test (tm_demo's shipped rule, its strict rule, or answers
/// that do not fit the transaction).
const Rule = enum { shipped, strict, bad };

/// A name query as the mock got it: the name, `latest`, and `after` ({tick, i}) when given.
const Query = struct { name: []const u8, latest: bool, after: ?[2]i64 };

const Kernel = struct {
    a: Allocator,
    rows: std.ArrayList(Row) = .empty,
    tick: i64 = 100,
    i: i64 = 0,
    calls: std.ArrayList(Called) = .empty,
    subs: std.ArrayList(Sub) = .empty,
    rule: Rule = .shipped,
    /// Every name query: the name and whether it asked for the latest alone.
    queries: std.ArrayList(Query) = .empty,

    fn rowValue(k: *Kernel, r: Row) !Value {
        var v = cbor.MapBuilder.init(k.a);
        try v.put("tick", cbor.int(r.tick));
        try v.put("i", cbor.int(r.i));
        var m = cbor.MapBuilder.init(k.a);
        try m.put("name", cbor.string(r.name));
        try m.put("version", v.value());
        try m.put("record", r.record);
        try m.put("id", cbor.cidv(r.id));
        return m.value();
    }

    pub fn facts(k: *Kernel, q: Value) !Value {
        var out: std.ArrayList(Value) = .empty;
        const only_latest = if (q.get("latest")) |l| l == .bool and l.bool else false;
        if (Value.str(q.get("name"))) |n| {
            const after: ?[2]i64 = if (q.get("after")) |x| .{ @intCast(Value.intOf(x.get("tick")).?), @intCast(Value.intOf(x.get("i")).?) } else null;
            try k.queries.append(k.a, .{ .name = try k.a.dupe(u8, n), .latest = only_latest, .after = after });
            var last: ?Row = null;
            for (k.rows.items) |r| if (eql(u8, r.name, n)) {
                if (after) |v| if (r.tick < v[0] or (r.tick == v[0] and r.i <= v[1])) continue;
                if (only_latest) last = r else try out.append(k.a, try k.rowValue(r));
            };
            if (last) |r| try out.append(k.a, try k.rowValue(r));
        } else if (Value.str(q.get("prefix"))) |p| {
            var names: std.ArrayList([]const u8) = .empty;
            for (k.rows.items) |r| if (std.mem.startsWith(u8, r.name, p)) {
                for (names.items) |x| {
                    if (eql(u8, x, r.name)) break;
                } else try names.append(k.a, r.name);
            };
            std.mem.sort([]const u8, names.items, {}, struct {
                fn lt(_: void, x: []const u8, y: []const u8) bool {
                    return std.mem.order(u8, x, y) == .lt;
                }
            }.lt);
            for (names.items) |n| {
                var last: ?Row = null;
                for (k.rows.items) |r| if (eql(u8, r.name, n)) {
                    last = r;
                };
                try out.append(k.a, try k.rowValue(last.?));
            }
        }
        return .{ .array = out.items };
    }

    fn land(k: *Kernel, name: []const u8, rec: Value, id: []const u8) !void {
        k.i += 1;
        try k.rows.append(k.a, .{ .name = try k.a.dupe(u8, name), .tick = k.tick, .i = k.i, .record = rec, .id = try k.a.dupe(u8, id) });
    }

    pub fn state(k: *Kernel, fact: Value) !sk.Id {
        const content = try cbor.without(k.a, fact, "event");
        const id = try cbor.cidOfValue(k.a, content);
        try k.land(Value.str(fact.get("event")).?, content, id);
        return sk.Id.fromCid(id).?;
    }

    /// As the kernel: the record an ID names when it is one (a row stated with it), else null.
    pub fn stateId(k: *Kernel, name: []const u8, id: sk.Id) !void {
        var rec: Value = .null;
        if (!id.isZero()) for (k.rows.items) |r| if (eql(u8, r.id, id.cid()) and r.record != .null) {
            rec = r.record;
        };
        try k.land(name, rec, id.cid());
    }

    pub fn read(k: *Kernel, path: []const u8) !?[]u8 {
        if (eql(u8, path, "overlay/app/etc/app.json")) return try k.a.dupe(u8, app_json.text);
        if (eql(u8, path, "guest/app/etc/app.json")) return try k.a.dupe(u8, guest_json.text);
        return null;
    }

    pub fn on(k: *Kernel, name: []const u8, class: []const u8) !void {
        try k.subs.append(k.a, .{ .name = try k.a.dupe(u8, name), .class = class });
    }

    pub fn call(k: *Kernel, ref: []const u8, arg: Value) !Value {
        try k.calls.append(k.a, .{ .ref = try k.a.dupe(u8, ref), .arg = arg });
        return k.run(ref, arg) catch |e| {
            if (e == error.OutOfMemory) return e;
            return sk.report(try std.fmt.allocPrint(k.a, "call {s}: {s}", .{ ref, sk.errorText(e) }));
        };
    }

    /// `<app>.<program>.<fn>`: the overlay app's programs and the test app guest's.
    fn run(k: *Kernel, ref: []const u8, arg: Value) !Value {
        const dot = std.mem.lastIndexOfScalar(u8, ref, '.') orelse return error.UnknownCallee;
        const program = ref[0..dot];
        const func = ref[dot + 1 ..];
        if (eql(u8, program, "overlay.topic-demo")) return switch (k.rule) {
            .shipped => topic.handle(k, demo, func, arg),
            .strict => topic.handle(k, Strict, func, arg),
            .bad => topic.handle(k, Bad, func, arg),
        };
        if (eql(u8, program, "overlay.topic-chain-demo")) return topic.handle(k, chain_demo, func, arg);
        if (eql(u8, program, "overlay.lookup-demo")) return lookup.handle(k, ls, func, arg);
        if (eql(u8, program, "guest.topic")) return topic.handle(k, guest_topic, func, arg);
        if (eql(u8, program, "guest.lookup")) return lookup.handle(k, guest_lookup, func, arg);
        return error.UnknownCallee;
    }

    /// The calls made of `func` (any program).
    fn callsOf(k: *Kernel, func: []const u8) ![]const Called {
        var out: std.ArrayList(Called) = .empty;
        for (k.calls.items) |x| if (std.mem.endsWith(u8, x.ref, func) and x.ref[x.ref.len - func.len - 1] == '.') try out.append(k.a, x);
        return out.items;
    }

    /// The latest row of `name`, or null.
    fn latest(k: *Kernel, name: []const u8) ?Row {
        var last: ?Row = null;
        for (k.rows.items) |r| if (eql(u8, r.name, name)) {
            last = r;
        };
        return last;
    }

    fn versions(k: *Kernel, name: []const u8) usize {
        var n: usize = 0;
        for (k.rows.items) |r| if (eql(u8, r.name, name)) {
            n += 1;
        };
        return n;
    }
};

const Strict = struct {
    pub fn identify(a: Allocator, call: topic.Call) anyerror!topic.Instructions {
        return demo.identifyStrict(a, call);
    }
};

const Bad = struct {
    pub fn identify(_: Allocator, _: topic.Call) anyerror!topic.Instructions {
        return .{ .outputs_to_admit = &.{99} };
    }
};

/// A topic program with only `identify` (the defaults for metadata and documentation).
const Bare = struct {
    pub fn identify(_: Allocator, _: topic.Call) anyerror!topic.Instructions {
        return .{};
    }
};

const T = struct {
    arena: std.heap.ArenaAllocator,
    fn init() T {
        return .{ .arena = std.heap.ArenaAllocator.init(testing.allocator) };
    }
    fn deinit(t: *T) void {
        t.arena.deinit();
    }
    fn a(t: *T) Allocator {
        return t.arena.allocator();
    }
};

// ---------------------------------------------------------------- transactions, BUMPs, BEEFs

const Tx = struct { raw: []const u8, txid: [32]u8 };
const Out = struct { txid: [32]u8, vout: u32 };

/// tm_demo's token: `"tm_demo" OP_DROP OP_TRUE`.
const token = demo.tag ++ "\x51";
/// A plain output: `OP_TRUE`.
const plain = "\x51";

/// A transaction spending `ins`, its outputs locked by `outs` (1000 satoshis each), `salt` its
/// lock time (to tell transactions apart).
fn mk(a: Allocator, ins: []const Out, outs: []const []const u8, salt: u32) !Tx {
    var o: std.ArrayList(u8) = .empty;
    try o.appendSlice(a, &.{ 1, 0, 0, 0, @intCast(ins.len) });
    for (ins) |in| {
        try o.appendSlice(a, &in.txid);
        try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, in.vout)));
        try o.appendSlice(a, &.{ 0, 0xff, 0xff, 0xff, 0xff });
    }
    try o.append(a, @intCast(outs.len));
    for (outs) |s| {
        try o.appendSlice(a, &.{ 0xe8, 0x03, 0, 0, 0, 0, 0, 0, @intCast(s.len) });
        try o.appendSlice(a, s);
    }
    try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, salt)));
    return .{ .raw = o.items, .txid = c.beef.txidOf(o.items) };
}

/// A funding transaction from nowhere (its input a made-up outpoint).
fn fund(a: Allocator, outs: []const []const u8, salt: u32) !Tx {
    return mk(a, &.{.{ .txid = @splat(@intCast(salt % 251 + 1)), .vout = 0 }}, outs, salt);
}

/// A BUMP of a two-transaction block at `height`: `txid` (flagged) and `other`.
fn bumpWire(a: Allocator, height: u32, txid: [32]u8, other: [32]u8) ![]const u8 {
    const lv = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = txid }, .txid = true }, .{ .offset = 1, .hash = .{ .bytes = other } } });
    const mp = MerklePath{ .block_height = height, .path = try a.dupe([]PE, &.{lv}) };
    return mp.bytes(a);
}

/// A BUMP of a four-transaction block at `height`: `x` at 0 and `y` at 1 flagged, `z`, `w` beside.
fn bump4(a: Allocator, height: u32, x: [32]u8, y: [32]u8, z: [32]u8, w: [32]u8) ![]const u8 {
    const l0 = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = x }, .txid = true }, .{ .offset = 1, .hash = .{ .bytes = y }, .txid = true } });
    const l1 = try a.dupe(PE, &.{.{ .offset = 1, .hash = .{ .bytes = rootOf(z, w) } }});
    const mp = MerklePath{ .block_height = height, .path = try a.dupe([]PE, &.{ l0, l1 }) };
    return mp.bytes(a);
}

fn rootOf(txid: [32]u8, other: [32]u8) [32]u8 {
    return bsvz.crypto.hash.hash256(&(txid ++ other)).bytes;
}

/// A BEEF V2: `bumps`, then each entry raw (with its BUMP's index, or none), or its txid alone.
const E = struct { tx: Tx, bump: ?u8 = null, txid_only: bool = false };
fn beefWire(a: Allocator, bumps: []const []const u8, entries: []const E) ![]const u8 {
    var o: std.ArrayList(u8) = .empty;
    try o.appendSlice(a, &.{ 2, 0, 0xbe, 0xef, @intCast(bumps.len) });
    for (bumps) |b| try o.appendSlice(a, b);
    try o.append(a, @intCast(entries.len));
    for (entries) |e| {
        if (e.txid_only) {
            try o.append(a, 2);
            try o.appendSlice(a, &e.tx.txid);
            continue;
        }
        if (e.bump) |i| try o.appendSlice(a, &.{ 1, i }) else try o.append(a, 0);
        try o.appendSlice(a, e.tx.raw);
    }
    return o.items;
}

/// A BEEF of `x` alone, unproven.
fn alone(a: Allocator, x: Tx) ![]const u8 {
    return beefWire(a, &.{}, &.{.{ .tx = x }});
}

fn toLib(a: Allocator, v: c.cbor.Value) !Value {
    return cbor.decode(a, try c.cbor.encode(a, v));
}

/// A BEEF's object and ids, as a row of the BEEF type hands them.
const Handed = struct { object: Value, ids: []const sk.Id, id: []const u8 };
fn handed(a: Allocator, wire: []const u8) !Handed {
    const t = switch (try record.take(a, wire)) {
        .ok => |x| x,
        .refused => |r| {
            std.debug.print("refused: {s}\n", .{r.reason});
            return error.TestBadBeef;
        },
    };
    var ids: std.ArrayList(sk.Id) = .empty;
    try ids.append(a, sk.Id.fromCid(t.stored.pointer).?);
    for (t.beef.entries) |e| if (e.raw != null) try ids.append(a, sk.Id.fromCid(&c.store.hashCid(.tx, e.txid)).?);
    return .{
        .object = try toLib(a, (try record.Object.fromStored(a, t.stored)).value),
        .ids = ids.items,
        .id = try a.dupe(u8, &c.cbor.cidOf(try c.cbor.encode(a, t.stored.envelope))),
    };
}

/// The bitcoin-tx ID of a transaction.
fn txCid(a: Allocator, txid: [32]u8) ![]const u8 {
    return a.dupe(u8, &c.store.hashCid(.tx, txid));
}

/// State `chain/tx/<txid>` = the transaction (its bytes the record, its bitcoin-tx ID), as the kernel
/// does on a passing submit, when that changes. Whether it was stated.
fn putTx(k: *Kernel, x: Tx) !bool {
    const name = try state.txName(k.a, x.txid);
    const id = try txCid(k.a, x.txid);
    if (k.latest(name)) |r| if (eql(u8, r.id, id)) return false;
    try k.land(name, .{ .bytes = x.raw }, id);
    return true;
}

/// State `chain/tx/<txid>` as the bitcoin-tx zero hash (a rejection).
fn zeroTx(k: *Kernel, txid: [32]u8) !void {
    try k.stateId(try state.txName(k.a, txid), sk.Id.zero(.bitcoin_tx));
}

/// State `chain/proof/<txid>` = the BUMP record of `bump` (BUMP wire bytes), as the chain app does
/// (only when it changes). Whether it was stated.
fn putProof(k: *Kernel, txid: [32]u8, bump: []const u8) !bool {
    const a = k.a;
    const st = try record.bumpStored(a, try MerklePath.parse(a, bump));
    const name = try state.proofName(a, txid);
    if (k.latest(name)) |r| if (eql(u8, r.id, st.cid)) return false;
    try k.land(name, try toLib(a, st.record), st.cid);
    return true;
}

/// State `chain/proof/<txid>` as the dag-cbor zero hash (its block no longer on our best chain), when
/// a proof is held. Whether it was stated.
fn zeroProof(k: *Kernel, txid: [32]u8) !bool {
    const name = try state.proofName(k.a, txid);
    const r = k.latest(name) orelse return false;
    if (r.record == .null) return false;
    try k.stateId(name, sk.Id.zero(.dag_cbor));
    return true;
}

/// State what the chain app holds of a BEEF's subject: the transaction, and its BUMP when the BEEF
/// carries one.
fn putHeld(k: *Kernel, wire: []const u8) !void {
    const b = try c.beef.parse(k.a, wire);
    const e = b.entries[b.entries.len - 1];
    _ = try putTx(k, .{ .raw = e.raw.?, .txid = e.txid });
    if (e.bump) |i| _ = try putProof(k, e.txid, try b.bumps[i].bytes(k.a));
}

fn hexOf(txid: [32]u8) [64]u8 {
    return hdr.toHex(txid);
}

// ---------------------------------------------------------------- a node: the routes played through

const Sent = union(enum) { refused: sk.Refuse, response: Value, done: Value };

const Node = struct {
    k: Kernel,

    fn init(a: Allocator) Node {
        return .{ .k = .{ .a = a } };
    }

    fn reg(n: *Node, func: registry.Func, body: Value) !Value {
        n.k.tick += 1;
        return registry.handle(&n.k, func, try cbor.encode(n.k.a, body));
    }

    fn host(n: *Node, t: []const u8, program: []const u8) !void {
        var m = cbor.MapBuilder.init(n.k.a);
        try m.put("topic", cbor.string(t));
        try m.put("program", cbor.string(program));
        const ans = try n.reg(.register, m.value());
        try testing.expectEqual(@as(i128, 200), Value.intOf(ans.get("status")).?);
    }

    fn hostLookup(n: *Node, s: []const u8, program: []const u8) !void {
        var m = cbor.MapBuilder.init(n.k.a);
        try m.put("service", cbor.string(s));
        try m.put("program", cbor.string(program));
        const ans = try n.reg(.registerLookup, m.value());
        try testing.expectEqual(@as(i128, 200), Value.intOf(ans.get("status")).?);
    }

    /// The demo node: tm_demo, tm_chain_demo and ls_demo hosted.
    fn demoNode(a: Allocator) !Node {
        var n = Node.init(a);
        try n.host("tm_demo", "overlay.topic-demo");
        try n.host("tm_chain_demo", "overlay.topic-chain-demo");
        try n.hostLookup("ls_demo", "overlay.lookup-demo");
        return n;
    }

    /// `POST /overlay/submit` with `x-topics: topics` (null: none) and the BEEF `wire`: the door, the
    /// check `admits`, the chain's check (its statement), the handler in its own step.
    fn send(n: *Node, topics: ?[]const u8, wire: []const u8) !Sent {
        const ck = try n.check(topics, wire);
        const pass = switch (ck.verdict) {
            .refuse => |r| return .{ .refused = r },
            .response => |r| return .{ .response = r },
            .pass => |p| p.?,
        };
        return n.handle(pass, wire);
    }

    /// The admitting step alone: the door, the type, the check `admits`.
    fn check(n: *Node, topics: ?[]const u8, wire: []const u8) !struct { verdict: sk.Verdict } {
        const a = n.k.a;
        var hs: std.ArrayList(sk.Header) = .empty;
        try hs.append(a, .{ .name = "content-type", .value = "application/octet-stream" });
        if (topics) |t| try hs.append(a, .{ .name = "x-topics", .value = t });
        const door = try submit.door(a, .{ .request = .{ .method = "POST", .path = "/overlay/submit", .query = "", .headers = hs.items, .body = wire }, .row = .null });
        const req = door.admit.request;
        const h = try handed(a, wire);
        n.k.tick += 1;
        return .{ .verdict = try submit.admits(&n.k, req.headers, h.object) };
    }

    /// The rest of the admitting step (`chain.beef`'s pass: chain/tx stated) and the handler's step.
    fn handle(n: *Node, pass: Value, wire: []const u8) !Sent {
        const a = n.k.a;
        const h = try handed(a, wire);
        const b = try c.beef.parse(a, wire);
        for (b.entries) |e| if (e.raw) |raw| {
            _ = try putTx(&n.k, .{ .raw = raw, .txid = e.txid });
        };
        n.k.tick += 1;
        const done = try submit.submit(&n.k, pass, h.object, h.ids);
        return .{ .done = done.answer };
    }
};

fn steakOf(a: Allocator, sent: Sent) !std.json.Value {
    const ans = switch (sent) {
        .done => |v| v,
        .response => |v| v,
        .refused => |r| {
            std.debug.print("refused: {d} {s}\n", .{ r.status, r.reason });
            return error.TestRefused;
        },
    };
    try testing.expectEqual(@as(i128, 200), Value.intOf(ans.get("status")).?);
    try testing.expectEqualStrings("application/json", Value.str(ans.get("type")).?);
    return std.json.parseFromSliceLeaky(std.json.Value, a, Value.bytesOf(ans.get("body")).?, .{});
}

fn expectIndices(want: []const i64, got: std.json.Value) !void {
    try testing.expectEqual(want.len, got.array.items.len);
    for (want, got.array.items) |w, g| try testing.expectEqual(w, g.integer);
}

fn expectEntry(steak: std.json.Value, t: []const u8, outs: []const i64, retain: []const i64, removed: []const i64) !void {
    const e = steak.object.get(t) orelse return error.TestNoEntry;
    try expectIndices(outs, e.object.get("outputsToAdmit").?);
    try expectIndices(retain, e.object.get("coinsToRetain").?);
    try expectIndices(removed, e.object.get("coinsRemoved").?);
}

fn admitRow(n: *Node, t: []const u8, txid: [32]u8) ?Row {
    return n.k.latest(state.admitName(n.k.a, t, txid) catch unreachable);
}

fn expectAdmit(n: *Node, t: []const u8, txid: [32]u8, outs: []const u32, retain: []const u32, removed: []const u32) !void {
    const r = admitRow(n, t, txid) orelse return error.TestNotAdmitted;
    const ad = (try state.admitOf(n.k.a, try n.k.rowValue(r))) orelse return error.TestNotAdmitted;
    try testing.expectEqualSlices(u32, outs, ad.outputs);
    try testing.expectEqualSlices(u32, retain, ad.retained);
    try testing.expectEqualSlices(u32, removed, ad.removed);
}

fn spentRow(n: *Node, t: []const u8, txid: [32]u8, vout: u32) ?Row {
    return n.k.latest(state.spentName(n.k.a, t, txid, vout) catch unreachable);
}

/// ls_demo's fact of an output: its state.
fn demoState(n: *Node, t: []const u8, txid: [32]u8, vout: u32) ?[]const u8 {
    const name = std.fmt.allocPrint(n.k.a, "overlay/demo/{s}/{s}.{d:0>10}", .{ t, &hexOf(txid), vout }) catch unreachable;
    const r = n.k.latest(name) orelse return null;
    return Value.str(r.record.get("state"));
}

fn rowsStated(n: *Node) usize {
    return n.k.rows.items.len;
}

// ---------------------------------------------------------------- the chain's news delivered

fn subscribed(n: *Node, name: []const u8, class: []const u8) bool {
    for (n.k.subs.items) |x| if (eql(u8, x.name, name) and eql(u8, x.class, class)) return true;
    return false;
}

/// The latest statement of `name` delivered to `class` (when subscribed), as the kernel's `on` does.
fn fire(n: *Node, name: []const u8, class: []const u8, txid: [32]u8) !void {
    if (!subscribed(n, name, class)) return;
    const r = n.k.latest(name).?;
    const rec: ?Value = if (r.record == .null) null else r.record;
    n.k.tick += 1;
    if (eql(u8, class, "overlay.status")) try submit.status(&n.k, txid, rec) else try submit.proof(&n.k, txid, rec);
}

fn fireTx(n: *Node, txid: [32]u8) !void {
    try fire(n, try state.txName(n.k.a, txid), "overlay.status", txid);
}

fn fireProof(n: *Node, txid: [32]u8) !void {
    try fire(n, try state.proofName(n.k.a, txid), "overlay.proof", txid);
}

/// The chain's news of x from a BEEF `wire` of it: carrying a BUMP, a proof (chain/tx stated again
/// first when it is zeros: a later proof shows the rejection wrong); carrying none, the proof lost
/// (chain/proof zeros; the transaction stays). Each change delivered.
fn chainSays(n: *Node, txid: [32]u8, wire: []const u8) !void {
    const a = n.k.a;
    const b = try c.beef.parse(a, wire);
    const e = b.find(txid).?;
    n.k.tick += 1;
    const restated = try putTx(&n.k, .{ .raw = e.raw.?, .txid = txid });
    const proved = if (e.bump) |i| try putProof(&n.k, txid, try b.bumps[i].bytes(a)) else try zeroProof(&n.k, txid);
    if (restated) try fireTx(n, txid);
    if (proved) try fireProof(n, txid);
}

/// The chain states the zero hash for x (a rejection).
fn chainRejects(n: *Node, txid: [32]u8) !void {
    n.k.tick += 1;
    try zeroTx(&n.k, txid);
    try fireTx(n, txid);
}

/// The chain states `chain/spend/<txid>.<vout>` = the spender's ID (zero: none), delivered to `spend`.
fn chainSpends(n: *Node, txid: [32]u8, vout: u32, spender: ?[32]u8) !void {
    const a = n.k.a;
    n.k.tick += 1;
    const name = try state.chainSpendName(a, txid, vout);
    const id = if (spender) |s| sk.Id.fromCid(&c.store.hashCid(.tx, s)).? else sk.Id.zero(.bitcoin_tx);
    try n.k.stateId(name, id);
    if (!subscribed(n, name, "overlay.spend")) return;
    n.k.tick += 1;
    try submit.spend(&n.k, txid, vout, id);
}

fn proven(a: Allocator, x: Tx, height: u32, other: [32]u8) ![]const u8 {
    return beefWire(a, &.{try bumpWire(a, height, x.txid, other)}, &.{.{ .tx = x, .bump = 0 }});
}

fn isZeroRow(r: ?Row) bool {
    const row = r orelse return false;
    return std.mem.allEqual(u8, row.id[row.id.len - 32 ..], 0);
}

fn blockVersions(n: *Node, t: []const u8, root: [32]u8) ![]state.BlockVersion {
    var out: std.ArrayList(state.BlockVersion) = .empty;
    const name = try state.blockName(n.k.a, t, root);
    for (n.k.rows.items) |r| if (eql(u8, r.name, name)) try out.append(n.k.a, state.blockOf(try n.k.rowValue(r)).?);
    return out.items;
}

// ================================================================= the door and x-topics

test "the door: method, path, query and body as they arrived, headers only x-topics, no identity" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    const hs = [_]sk.Header{ .{ .name = "x-bsv-auth-identity-key", .value = "02ab" }, .{ .name = "x-topics", .value = "tm_demo" }, .{ .name = "content-type", .value = "application/octet-stream" } };
    const ans = try submit.door(a, .{ .request = .{ .method = "POST", .path = "/overlay/submit", .query = "?x=1", .headers = &hs, .body = "BEEF" }, .row = .null });
    const r = ans.admit.request;
    try testing.expectEqualStrings("POST", r.method);
    try testing.expectEqualStrings("/overlay/submit", r.path);
    try testing.expectEqualStrings("?x=1", r.query);
    try testing.expectEqualStrings("BEEF", r.body);
    try testing.expectEqual(@as(usize, 1), r.headers.len);
    try testing.expectEqualStrings("x-topics", r.headers[0].name);
    try testing.expectEqualStrings("tm_demo", r.headers[0].value);
    try testing.expect(ans.admit.identity == null);
    const none = try submit.door(a, .{ .request = .{ .method = "POST", .path = "/overlay/submit", .query = "", .headers = hs[0..1], .body = "" }, .row = .null });
    try testing.expectEqual(@as(usize, 0), none.admit.request.headers.len);
}

test "x-topics: a comma list or a JSON array of strings; trimmed; empty names and repeats dropped; in order" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    const want = [_][]const u8{ "tm_demo", "tm_chain_demo" };
    for ([_][]const u8{ "tm_demo,tm_chain_demo", " tm_demo , ,tm_chain_demo,tm_demo", "[\"tm_demo\",\"tm_chain_demo\",\"tm_demo\",\"\"]" }) |h| {
        const got = try submit.topicsOf(a, h);
        try testing.expectEqual(want.len, got.len);
        for (want, got) |w, g| try testing.expectEqualStrings(w, g);
    }
    try testing.expectEqual(@as(usize, 0), (try submit.topicsOf(a, null)).len);
    try testing.expectEqual(@as(usize, 0), (try submit.topicsOf(a, "")).len);
    // Not a JSON array of strings: read as a comma list.
    const odd = try submit.topicsOf(a, "[1,2]");
    try testing.expectEqual(@as(usize, 2), odd.len);
}

// ================================================================= the check and the handler

test "no named topic hosted (or no x-topics): the check answers 200 {} itself; nothing passes, nothing is stated" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{token}, 1);
    const before = rowsStated(&n);
    for ([_]?[]const u8{ null, "", "tm_elsewhere", "tm_elsewhere, other" }) |h| {
        const s = try n.send(h, try alone(a, x));
        try testing.expect(s == .response);
        try testing.expectEqualStrings("{}", Value.bytesOf(s.response.get("body")).?);
    }
    try testing.expectEqual(before, rowsStated(&n));
    try testing.expectEqual(@as(usize, 0), (try n.k.callsOf("identify")).len);
}

test "an unhosted named topic is passed over: no STEAK key, never judged; the hosted one judges" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{ token, plain }, 2);
    const steak = try steakOf(a, try n.send("tm_elsewhere,tm_demo", try alone(a, x)));
    try testing.expectEqual(@as(usize, 1), steak.object.count());
    try expectEntry(steak, "tm_demo", &.{0}, &.{}, &.{});
    try testing.expectEqual(@as(usize, 1), (try n.k.callsOf("identify")).len);
}

test "the submission: the topic that takes it gets overlay/admit/<t>/<txid>; every registered lookup service is told each output admitted, the topic a field; the STEAK one key per judge" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    try n.hostLookup("ls_other", "overlay.lookup-demo");
    const x = try fund(a, &.{ token, plain, token }, 3);
    const steak = try steakOf(a, try n.send("tm_demo, tm_chain_demo", try alone(a, x)));
    // tm_demo admits its tokens; tm_chain_demo all outputs of a root (its output 0 a token).
    try expectEntry(steak, "tm_demo", &.{ 0, 2 }, &.{}, &.{});
    try expectEntry(steak, "tm_chain_demo", &.{ 0, 1, 2 }, &.{}, &.{});
    try expectAdmit(&n, "tm_demo", x.txid, &.{ 0, 2 }, &.{}, &.{});
    try expectAdmit(&n, "tm_chain_demo", x.txid, &.{ 0, 1, 2 }, &.{}, &.{});
    // The admit fact's name: the topic, the txid in display order.
    try testing.expect(n.k.latest(try std.fmt.allocPrint(a, "overlay/admit/tm_demo/{s}", .{&hexOf(x.txid)})) != null);
    // Every registered service, for every output of every topic: 2 services x (2 + 3) outputs.
    const told = try n.k.callsOf("outputAdmittedByTopic");
    try testing.expectEqual(@as(usize, 10), told.len);
    for (told) |call| {
        try testing.expectEqualStrings("overlay.lookup-demo.outputAdmittedByTopic", call.ref);
        try testing.expectEqualStrings(&hexOf(x.txid), Value.str(call.arg.get("txid")).?);
        try testing.expect(call.arg.get("beef") != null);
    }
    try testing.expectEqualStrings("ls_demo", Value.str(told[0].arg.get("service")).?);
    try testing.expectEqualStrings("tm_demo", Value.str(told[0].arg.get("topic")).?);
    // ls_demo's own facts landed with the engine's step, under the app's name.
    try testing.expectEqualStrings("admitted", demoState(&n, "tm_demo", x.txid, 0).?);
    try testing.expectEqualStrings("admitted", demoState(&n, "tm_chain_demo", x.txid, 1).?);
    try testing.expect(demoState(&n, "tm_demo", x.txid, 1) == null);
    // No spent fact: no previous coin.
    try testing.expect(spentRow(&n, "tm_demo", @splat(4), 0) == null);
    try testing.expectEqual(@as(usize, 0), (try n.k.callsOf("outputSpent")).len);
}

test "a spend of a held coin: coinsToRetain; overlay/spent/<t>/<coin> = the spender's bitcoin-tx ID; outputSpent told; ls_demo marks it spent by the spender" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{ token, token }, 4);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{ .{ .txid = p.txid, .vout = 1 }, .{ .txid = @splat(9), .vout = 0 } }, &.{token}, 5);
    const steak = try steakOf(a, try n.send("tm_demo", try beefWire(a, &.{}, &.{ .{ .tx = p }, .{ .tx = x } })));
    try expectEntry(steak, "tm_demo", &.{0}, &.{0}, &.{});
    try expectAdmit(&n, "tm_demo", x.txid, &.{0}, &.{0}, &.{});
    const sp = spentRow(&n, "tm_demo", p.txid, 1).?;
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, x.txid), sp.id);
    try testing.expect(spentRow(&n, "tm_demo", p.txid, 0) == null);
    const told = try n.k.callsOf("outputSpent");
    try testing.expectEqual(@as(usize, 1), told.len);
    try testing.expectEqualStrings(&hexOf(p.txid), Value.str(told[0].arg.get("txid")).?);
    try testing.expectEqual(@as(i128, 1), Value.intOf(told[0].arg.get("outputIndex")).?);
    try testing.expectEqualStrings(&hexOf(x.txid), Value.str(told[0].arg.get("spendingTxid")).?);
    try testing.expectEqual(@as(i128, 0), Value.intOf(told[0].arg.get("inputIndex")).?);
    try testing.expectEqualStrings("spent", demoState(&n, "tm_demo", p.txid, 1).?);
    try testing.expectEqualStrings("admitted", demoState(&n, "tm_demo", p.txid, 0).?);
}

test "takes = an output admitted or a held coin spent: a spend-only transaction is admitted with coinsRemoved" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 6);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{plain}, 7);
    const steak = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    try expectEntry(steak, "tm_demo", &.{}, &.{}, &.{0});
    try expectAdmit(&n, "tm_demo", x.txid, &.{}, &.{}, &.{0});
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, x.txid), spentRow(&n, "tm_demo", p.txid, 0).?.id);
}

test "nothing taken: the check answers the STEAK with empty entries itself; nothing passes, nothing is stated" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    // A plain transaction: no token, no held coin; tm_chain_demo lacks its source: use tm_demo alone.
    const x = try fund(a, &.{plain}, 8);
    const before = rowsStated(&n);
    const s = try n.send("tm_demo", try alone(a, x));
    try testing.expect(s == .response);
    const steak = try steakOf(a, s);
    try expectEntry(steak, "tm_demo", &.{}, &.{}, &.{});
    try testing.expectEqual(before, rowsStated(&n));
}

test "an admitted subject handed in again (another BEEF): not committed; the STEAK from the admit fact" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 10);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{ token, token }, 11);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    const before = rowsStated(&n);
    const judged = (try n.k.callsOf("identify")).len;
    const s = try n.send("tm_demo", try beefWire(a, &.{}, &.{ .{ .tx = p }, .{ .tx = x } }));
    try testing.expect(s == .response);
    try expectEntry(try steakOf(a, s), "tm_demo", &.{ 0, 1 }, &.{0}, &.{});
    try testing.expectEqual(before, rowsStated(&n));
    try testing.expectEqual(judged, (try n.k.callsOf("identify")).len);
}

test "a topic named later judges at its own submission: the first topic's admit unchanged, its STEAK entry from its fact" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{ token, plain }, 12);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    const v = n.k.versions(try state.admitName(a, "tm_demo", x.txid));
    const steak = try steakOf(a, try n.send("tm_demo,tm_chain_demo", try alone(a, x)));
    try expectEntry(steak, "tm_demo", &.{0}, &.{}, &.{});
    try expectEntry(steak, "tm_chain_demo", &.{ 0, 1 }, &.{}, &.{});
    try testing.expectEqual(v, n.k.versions(try state.admitName(a, "tm_demo", x.txid)));
    try expectAdmit(&n, "tm_chain_demo", x.txid, &.{ 0, 1 }, &.{}, &.{});
    // chain/tx stated once: followed already.
    try testing.expectEqual(@as(usize, 1), n.k.versions(try state.txName(a, x.txid)));
}

test "one transaction per submission: only the BEEF's subject is judged; a parent carried in it is evidence only" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 13);
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 14);
    _ = try steakOf(a, try n.send("tm_demo", try beefWire(a, &.{}, &.{ .{ .tx = p }, .{ .tx = x } })));
    try expectAdmit(&n, "tm_demo", x.txid, &.{0}, &.{}, &.{});
    try testing.expect(admitRow(&n, "tm_demo", p.txid) == null);
    try testing.expectEqual(@as(usize, 1), (try n.k.callsOf("identify")).len);
}

test "a topic that cannot judge (MissingParents) refuses the whole submission: 422 ERR_NOT_ADMITTED `Unknown: <t>: MissingParents: <hex>`; nothing stated; parent first, then it passes" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const root = try fund(a, &.{ token, plain }, 15);
    const child = try mk(a, &.{.{ .txid = root.txid, .vout = 1 }}, &.{plain}, 16);
    const before = rowsStated(&n);
    const s = try n.send("tm_demo,tm_chain_demo", try alone(a, child));
    try testing.expect(s == .refused);
    try testing.expectEqual(@as(u16, 422), s.refused.status);
    try testing.expectEqualStrings(submit.NOT_ADMITTED, s.refused.code.?);
    const want = try std.fmt.allocPrint(a, "Unknown: tm_chain_demo: MissingParents: {s}", .{&hexOf(root.txid)});
    try testing.expectEqualStrings(want, s.refused.reason);
    try testing.expectEqual(before, rowsStated(&n));
    // The parent first: a root.
    _ = try steakOf(a, try n.send("tm_chain_demo", try alone(a, root)));
    const steak = try steakOf(a, try n.send("tm_chain_demo", try alone(a, child)));
    try expectEntry(steak, "tm_chain_demo", &.{0}, &.{0}, &.{});
}

test "a topic's source read from the instance's chain/tx when the BEEF lacks it (held here); not held: lacking" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    n.k.rule = .strict;
    const p = try fund(a, &.{plain}, 17);
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 18);
    const s = try n.send("tm_demo", try alone(a, x));
    try testing.expect(s == .refused);
    try testing.expect(std.mem.indexOf(u8, s.refused.reason, "MissingParents") != null);
    _ = try putTx(&n.k, p);
    try expectEntry(try steakOf(a, try n.send("tm_demo", try alone(a, x))), "tm_demo", &.{0}, &.{}, &.{});
}

test "a topic that fails otherwise, or answers instructions that do not fit: 422 ERR_NOT_ADMITTED `<t>: …`; nothing stated" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const before = rowsStated(&n);
    // Strict tm_demo: a token spending a token that is no coin of the topic.
    n.k.rule = .strict;
    const p = try fund(a, &.{token}, 19);
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 20);
    const s = try n.send("tm_demo", try beefWire(a, &.{}, &.{ .{ .tx = p }, .{ .tx = x } }));
    try testing.expectEqual(@as(u16, 422), s.refused.status);
    try testing.expect(std.mem.startsWith(u8, s.refused.reason, "tm_demo: "));
    try testing.expect(std.mem.indexOf(u8, s.refused.reason, "SpendsNoCoin") != null);
    n.k.rule = .bad;
    const s2 = try n.send("tm_demo", try alone(a, p));
    try testing.expectEqual(@as(u16, 422), s2.refused.status);
    try testing.expectEqualStrings("tm_demo: the topic's instructions do not fit the transaction", s2.refused.reason);
    try testing.expectEqual(before, rowsStated(&n));
}

test "the handler judges again only when the previous coins moved since the check" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 21);
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 22);
    // The check on x before p is admitted: no previous coin.
    const h = try handed(a, try alone(a, x));
    const hs = [_]sk.Header{.{ .name = "x-topics", .value = "tm_demo" }};
    const v = try submit.admits(&n.k, &hs, h.object);
    const pass = v.pass.?;
    try testing.expectEqual(@as(usize, 0), pass.get("took").?.get("tm_demo").?.get("previousCoins").?.array.len);
    // p admitted between the check and the handler.
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const judged = (try n.k.callsOf("identify")).len;
    _ = try putTx(&n.k, x);
    const done = try submit.submit(&n.k, pass, h.object, h.ids);
    try testing.expectEqual(judged + 1, (try n.k.callsOf("identify")).len);
    try expectEntry(try steakOf(a, .{ .done = done.answer }), "tm_demo", &.{0}, &.{0}, &.{});
    try expectAdmit(&n, "tm_demo", x.txid, &.{0}, &.{0}, &.{});
    try testing.expect(spentRow(&n, "tm_demo", p.txid, 0) != null);
    // Unmoved: the check's instructions, no second judgement.
    const y = try fund(a, &.{token}, 23);
    const hy = try handed(a, try alone(a, y));
    const vy = try submit.admits(&n.k, &hs, hy.object);
    const before = (try n.k.callsOf("identify")).len;
    _ = try submit.submit(&n.k, vy.pass.?, hy.object, hy.ids);
    try testing.expectEqual(before, (try n.k.callsOf("identify")).len);
}

test "the spent-ness of a coin is not the topic's: a coin spent outside the topic is still a previous coin of its next spender" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 24);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    // The chain says p:0 is spent by some other transaction (outside the topic).
    try n.k.stateId(try state.chainSpendName(a, p.txid, 0), sk.Id.fromCid(&c.store.hashCid(.tx, @splat(0x55))).?);
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 25);
    try expectEntry(try steakOf(a, try n.send("tm_demo", try alone(a, x))), "tm_demo", &.{0}, &.{0}, &.{});
}

// ================================================================= the chain's news (WP3)

test "the handler subscribes chain/tx/<txid> (overlay.status), chain/proof/<txid> (overlay.proof) and chain/spend/<txid>.<vout> (overlay.spend) per output admitted in any topic" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{ token, plain, token }, 60);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    try testing.expect(subscribed(&n, try state.txName(a, x.txid), "overlay.status"));
    try testing.expect(subscribed(&n, try state.proofName(a, x.txid), "overlay.proof"));
    try testing.expect(subscribed(&n, try state.chainSpendName(a, x.txid, 0), "overlay.spend"));
    try testing.expect(!subscribed(&n, try state.chainSpendName(a, x.txid, 1), "overlay.spend"));
    try testing.expect(subscribed(&n, try state.chainSpendName(a, x.txid, 2), "overlay.spend"));
    // Nothing taken: nothing subscribed.
    const y = try fund(a, &.{plain}, 61);
    _ = try n.send("tm_demo", try alone(a, y));
    try testing.expect(!subscribed(&n, try state.txName(a, y.txid), "overlay.status"));
    try testing.expect(!subscribed(&n, try state.proofName(a, y.txid), "overlay.proof"));
}

test "a proof adds one version {count, xor, txid} to overlay/block/<t>/<root> in each topic holding the transaction; a reorg's proof adds to the other block, the first unchanged" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{ token, plain }, 62);
    _ = try steakOf(a, try n.send("tm_demo,tm_chain_demo", try alone(a, x)));
    const other: [32]u8 = @splat(0x77);
    try chainSays(&n, x.txid, try proven(a, x, 9, other));
    const root = rootOf(x.txid, other);
    for ([_][]const u8{ "tm_demo", "tm_chain_demo" }) |tp| {
        const vs = try blockVersions(&n, tp, root);
        try testing.expectEqual(@as(usize, 1), vs.len);
        try testing.expectEqual(@as(u64, 1), vs[0].count);
        try testing.expectEqualSlices(u8, &x.txid, &vs[0].xor);
        try testing.expectEqualSlices(u8, &x.txid, &vs[0].txid);
    }
    // The block fact's name: the root in display order.
    try testing.expect(n.k.latest(try std.fmt.allocPrint(a, "overlay/block/tm_demo/{s}", .{&hexOf(root)})) != null);
    // A reorg: a proof in another block.
    const other2: [32]u8 = @splat(0x78);
    try chainSays(&n, x.txid, try proven(a, x, 9, other2));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", rootOf(x.txid, other2))).len);
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", root)).len);
}

test "the block fact's count and XOR do not depend on the order the proofs arrive" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    const x = try fund(a, &.{token}, 63);
    const y = try fund(a, &.{token}, 64);
    const z: [32]u8 = @splat(0x21);
    const w: [32]u8 = @splat(0x22);
    const bw = try bump4(a, 11, x.txid, y.txid, z, w);
    const px = try beefWire(a, &.{bw}, &.{.{ .tx = x, .bump = 0 }});
    const py = try beefWire(a, &.{bw}, &.{.{ .tx = y, .bump = 0 }});
    const root = c.beef.rootFor(a, (try c.beef.parse(a, px)).bumps[0], x.txid).?;
    var finals: [2]state.BlockVersion = undefined;
    for ([_]bool{ false, true }, 0..) |swap, i| {
        var n = try Node.demoNode(a);
        _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
        _ = try steakOf(a, try n.send("tm_demo", try alone(a, y)));
        if (swap) {
            try chainSays(&n, y.txid, py);
            try chainSays(&n, x.txid, px);
        } else {
            try chainSays(&n, x.txid, px);
            try chainSays(&n, y.txid, py);
        }
        const vs = try blockVersions(&n, "tm_demo", root);
        try testing.expectEqual(@as(usize, 2), vs.len);
        finals[i] = vs[1];
    }
    try testing.expectEqual(@as(u64, 2), finals[0].count);
    try testing.expectEqual(finals[0].count, finals[1].count);
    try testing.expectEqualSlices(u8, &finals[0].xor, &finals[1].xor);
    var want = x.txid;
    for (&want, y.txid) |*b, v| b.* ^= v;
    try testing.expectEqualSlices(u8, &want, &finals[0].xor);
}

test "a proof for a transaction the block fact already lists adds nothing (a lost proof, then the same block again; zeros and a restore, then the same block again)" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{token}, 65);
    const first = try alone(a, x);
    _ = try steakOf(a, try n.send("tm_demo", first));
    const other: [32]u8 = @splat(0x31);
    const root = rootOf(x.txid, other);
    try chainSays(&n, x.txid, try proven(a, x, 12, other));
    // A lost proof (chain/proof zeros; chain/tx unchanged): no overlay fact changes, x stays admitted.
    const rows_before = rowsStated(&n);
    try chainSays(&n, x.txid, first);
    try testing.expectEqual(rows_before + 1, rowsStated(&n)); // the chain's own statement only
    try testing.expect(isZeroRow(n.k.latest(try state.proofName(a, x.txid))));
    try testing.expect(!isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try chainSays(&n, x.txid, try proven(a, x, 12, other));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", root)).len);
    // Zeros (rolled back), then the same proof (restored): still listed once.
    try chainRejects(&n, x.txid);
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try chainSays(&n, x.txid, try proven(a, x, 12, other));
    try testing.expect(!isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", root)).len);
}

/// V0 of x under root in n: the version of the earliest chain/proof statement whose BUMP record's
/// root is root.
fn v0Of(n: *Node, x: Tx, root: [32]u8) ![2]i64 {
    for (n.k.rows.items) |r| if (eql(u8, r.name, try state.proofName(n.k.a, x.txid)) and r.record != .null) {
        if (state.proofRoot(r.record)) |rr| if (eql(u8, &rr, &root)) return .{ r.tick, r.i };
    };
    return error.TestNoProof;
}

test "the common path reads no version of the block fact older than V0: the versions after V0, then the latest alone" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{token}, 90);
    const y = try fund(a, &.{token}, 91);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, y)));
    const bw = try bump4(a, 15, x.txid, y.txid, @splat(0x61), @splat(0x62));
    const px = try beefWire(a, &.{bw}, &.{.{ .tx = x, .bump = 0 }});
    const root = c.beef.rootFor(a, (try c.beef.parse(a, px)).bumps[0], x.txid).?;
    const bn = try state.blockName(a, "tm_demo", root);
    try chainSays(&n, x.txid, px);
    const before = n.k.queries.items.len;
    try chainSays(&n, y.txid, try beefWire(a, &.{bw}, &.{.{ .tx = y, .bump = 0 }}));
    try testing.expectEqual(@as(usize, 2), (try blockVersions(&n, "tm_demo", root)).len);
    const v0 = try v0Of(&n, y, root);
    var after_read = false;
    for (n.k.queries.items[before..]) |q| if (eql(u8, q.name, bn)) {
        if (q.after) |v| {
            try testing.expectEqual(v0, v);
            after_read = true;
        } else try testing.expect(q.latest);
    };
    try testing.expect(after_read);
}

test "a transaction listed in its block, rolled back without its chain/tx changing (its parent's rollback), then admitted again: the block fact gains no version" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 92);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 93);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    const other: [32]u8 = @splat(0x63);
    const root = rootOf(x.txid, other);
    try chainSays(&n, x.txid, try proven(a, x, 16, other));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", root)).len);
    // p rejected: x rolled back with it; chain/tx/x unchanged (still its proof).
    const xv = n.k.versions(try state.txName(a, x.txid));
    try chainRejects(&n, p.txid);
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try testing.expectEqual(xv, n.k.versions(try state.txName(a, x.txid)));
    // x admitted again (no previous coin now): its handler applies chain/tx/x as it stands, a proof in B.
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    try testing.expect(!isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    const vs = try blockVersions(&n, "tm_demo", root);
    try testing.expectEqual(@as(usize, 1), vs.len);
    try testing.expectEqualSlices(u8, &x.txid, &vs[0].xor);
}

test "a later submission admits an already-proven transaction to a second topic, then the status firing for that same proven version runs: the second topic's block fact lists it once" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{ token, plain }, 94);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    const other: [32]u8 = @splat(0x64);
    const root = rootOf(x.txid, other);
    // The chain states the proof; its firing has not run yet.
    n.k.tick += 1;
    try putHeld(&n.k, try proven(a, x, 17, other));
    // A later submission names tm_chain_demo: its handler lists x for it from that proven version.
    _ = try steakOf(a, try n.send("tm_chain_demo", try alone(a, x)));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_chain_demo", root)).len);
    // The firing for that same version: tm_demo listed, tm_chain_demo not again.
    try fireTx(&n, x.txid);
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_chain_demo", root)).len);
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", root)).len);
}

test "zeros roll back: what was built on it first; the admit facts to the zero hash; spent facts to zeros; the rollback call carries the coins given back" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{ token, token }, 66);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 67);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    const y = try mk(a, &.{.{ .txid = x.txid, .vout = 0 }}, &.{token}, 68);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, y)));
    const judged = (try n.k.callsOf("identify")).len;
    try chainRejects(&n, p.txid);
    try testing.expectEqual(judged, (try n.k.callsOf("identify")).len);
    for ([_][32]u8{ p.txid, x.txid, y.txid }) |id| try testing.expect(isZeroRow(admitRow(&n, "tm_demo", id)));
    try testing.expect(isZeroRow(spentRow(&n, "tm_demo", p.txid, 0)));
    try testing.expect(isZeroRow(spentRow(&n, "tm_demo", x.txid, 0)));
    const rb = try n.k.callsOf("transactionRolledBack");
    try testing.expectEqual(@as(usize, 3), rb.len);
    // Built on it first: y, then x, then p.
    try testing.expectEqualStrings(&hexOf(y.txid), Value.str(rb[0].arg.get("txid")).?);
    try testing.expectEqualStrings(&hexOf(x.txid), Value.str(rb[1].arg.get("txid")).?);
    try testing.expectEqualStrings(&hexOf(p.txid), Value.str(rb[2].arg.get("txid")).?);
    const gb = rb[0].arg.get("givenBack").?.array;
    try testing.expectEqual(@as(usize, 1), gb.len);
    try testing.expectEqualStrings(&hexOf(x.txid), Value.str(gb[0].get("txid")).?);
    try testing.expectEqual(@as(i128, 0), Value.intOf(gb[0].get("outputIndex")).?);
    try testing.expectEqual(@as(usize, 2), rb[2].arg.get("outputs").?.array.len);
    try testing.expectEqual(@as(usize, 0), rb[2].arg.get("givenBack").?.array.len);
    for ([_][32]u8{ p.txid, x.txid, y.txid }) |id| try testing.expectEqualStrings("reverted", demoState(&n, "tm_demo", id, 0).?);
    // A second rejection: nothing more.
    const rows = rowsStated(&n);
    try chainRejects(&n, p.txid);
    try testing.expectEqual(rows + 1, rowsStated(&n));
}

test "two unproven rivals that both got in (the second's check before the first's handler): a rollback restates the coin's spent fact to the newest other live spender; not given back" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 69);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x1 = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 70);
    const x2 = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 71);
    // Two unproven rivals both get in: x2's check runs before x1's handler.
    const w1 = try alone(a, x1);
    const w2 = try alone(a, x2);
    const c1 = try n.check("tm_demo", w1);
    const c2 = try n.check("tm_demo", w2);
    _ = try steakOf(a, try n.handle(c1.verdict.pass.?, w1));
    _ = try steakOf(a, try n.handle(c2.verdict.pass.?, w2));
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, x2.txid), spentRow(&n, "tm_demo", p.txid, 0).?.id);
    try chainRejects(&n, x2.txid);
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, x1.txid), spentRow(&n, "tm_demo", p.txid, 0).?.id);
    const rb = try n.k.callsOf("transactionRolledBack");
    try testing.expectEqual(@as(usize, 0), rb[0].arg.get("givenBack").?.array.len);
}

/// p admitted to tm_demo, x1 spending p:0 admitted there (unproven); x2 a rival spending p:0.
const Rivals = struct { p: Tx, x1: Tx, x2: Tx };

fn rivals(a: Allocator, n: *Node, salt: u32) !Rivals {
    const p = try fund(a, &.{token}, salt);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x1 = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, salt + 1);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x1)));
    const x2 = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, salt + 2);
    return .{ .p = p, .x1 = x1, .x2 = x2 };
}

test "an unproven spend of a coin the topic's live unproven spender holds is refused 409 ERR_SPENT and nothing is stated" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const r = try rivals(a, &n, 200);
    const rows = rowsStated(&n);
    const sent = try n.send("tm_demo", try alone(a, r.x2));
    const no = sent.refused;
    try testing.expectEqual(@as(u16, 409), no.status);
    try testing.expectEqualStrings("ERR_SPENT", no.code.?);
    const want = try std.fmt.allocPrint(a, "InputSpent: input {s}.0 is already spent by {s}", .{ &state.hex(r.p.txid), &state.hex(r.x1.txid) });
    try testing.expectEqualStrings(want, no.reason);
    try testing.expectEqual(rows, rowsStated(&n));
    try testing.expect(n.k.latest(try state.txName(a, r.x2.txid)) == null);
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, r.x1.txid), spentRow(&n, "tm_demo", r.p.txid, 0).?.id);
}

test "an unproven spend of a coin whose spender was rolled back is admitted" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const r = try rivals(a, &n, 210);
    try chainRejects(&n, r.x1.txid);
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", r.x1.txid)));
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, r.x2)));
    try expectAdmit(&n, "tm_demo", r.x2.txid, &.{0}, &.{0}, &.{});
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, r.x2.txid), spentRow(&n, "tm_demo", r.p.txid, 0).?.id);
}

test "a proven rival is admitted and the held spender is rolled back in the same step (admit zeros, the lookup told transactionRolledBack)" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const r = try rivals(a, &n, 220);
    const y = try mk(a, &.{.{ .txid = r.x1.txid, .vout = 0 }}, &.{token}, 223);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, y)));
    const rb = (try n.k.callsOf("transactionRolledBack")).len;
    _ = try steakOf(a, try n.send("tm_demo", try proven(a, r.x2, 18, @splat(0x71))));
    try expectAdmit(&n, "tm_demo", r.x2.txid, &.{0}, &.{0}, &.{});
    const tick = admitRow(&n, "tm_demo", r.x2.txid).?.tick;
    // x1 rolled back, and y built on it first, in the handler's own step.
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", r.x1.txid)));
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", y.txid)));
    try testing.expectEqual(tick, admitRow(&n, "tm_demo", r.x1.txid).?.tick);
    try testing.expectEqual(tick, admitRow(&n, "tm_demo", y.txid).?.tick);
    const calls_rb = try n.k.callsOf("transactionRolledBack");
    try testing.expectEqual(rb + 2, calls_rb.len);
    var told = false;
    for (calls_rb[rb..]) |x| {
        const txid = Value.str(x.arg.get("txid")) orelse continue;
        if (eql(u8, txid, &state.hex(r.x1.txid))) told = true;
    }
    try testing.expect(told);
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, r.x2.txid), spentRow(&n, "tm_demo", r.p.txid, 0).?.id);
}

test "a spend of the same coin in another topic that does not hold it is untouched" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const r = try rivals(a, &n, 230);
    _ = try steakOf(a, try n.send("tm_chain_demo", try alone(a, r.x2)));
    try expectAdmit(&n, "tm_chain_demo", r.x2.txid, &.{0}, &.{}, &.{});
    try testing.expect(spentRow(&n, "tm_chain_demo", r.p.txid, 0) == null);
    try expectAdmit(&n, "tm_demo", r.x1.txid, &.{0}, &.{0}, &.{});
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, r.x1.txid), spentRow(&n, "tm_demo", r.p.txid, 0).?.id);
}

test "a later proof restores: the admit fact with its earlier content, the spent facts, the lookup services told as an admission again; then the block fact" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{token}, 72);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{ token, token }, 73);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    try chainRejects(&n, x.txid);
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try testing.expect(isZeroRow(spentRow(&n, "tm_demo", p.txid, 0)));
    const admitted = (try n.k.callsOf("outputAdmittedByTopic")).len;
    const spentCalls = (try n.k.callsOf("outputSpent")).len;
    const judged = (try n.k.callsOf("identify")).len;
    const other: [32]u8 = @splat(0x41);
    try chainSays(&n, x.txid, try proven(a, x, 13, other));
    try expectAdmit(&n, "tm_demo", x.txid, &.{ 0, 1 }, &.{0}, &.{});
    try testing.expectEqualSlices(u8, &c.store.hashCid(.tx, x.txid), spentRow(&n, "tm_demo", p.txid, 0).?.id);
    try testing.expectEqual(admitted + 2, (try n.k.callsOf("outputAdmittedByTopic")).len);
    try testing.expectEqual(spentCalls + 1, (try n.k.callsOf("outputSpent")).len);
    try testing.expectEqual(judged, (try n.k.callsOf("identify")).len);
    try testing.expectEqualStrings("admitted", demoState(&n, "tm_demo", x.txid, 1).?);
    try testing.expectEqualStrings("spent", demoState(&n, "tm_demo", p.txid, 0).?);
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", rootOf(x.txid, other))).len);
}

test "a proven spend by other than the admitted spender rolls the admitted spender back (and what was built on it); one by the admitted spender, or with none admitted, changes nothing" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{ token, token }, 74);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, p)));
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 75);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    const y = try mk(a, &.{.{ .txid = x.txid, .vout = 0 }}, &.{token}, 76);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, y)));
    const judged = (try n.k.callsOf("identify")).len;
    var rows = rowsStated(&n);
    // The admitted spender proven: nothing.
    try chainSpends(&n, p.txid, 0, x.txid);
    try testing.expectEqual(rows + 1, rowsStated(&n));
    // A lost proof of a spend (zeros): nothing.
    try chainSpends(&n, p.txid, 0, null);
    // No spender admitted of p:1: nothing.
    rows = rowsStated(&n);
    try chainSpends(&n, p.txid, 1, @splat(0x99));
    try testing.expectEqual(rows + 1, rowsStated(&n));
    // A rival proven: x rolled back, y first.
    try chainSpends(&n, p.txid, 0, @splat(0x98));
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", y.txid)));
    try testing.expect(!isZeroRow(admitRow(&n, "tm_demo", p.txid)));
    try testing.expect(isZeroRow(spentRow(&n, "tm_demo", p.txid, 0)));
    try testing.expectEqual(judged, (try n.k.callsOf("identify")).len);
}

test "the handler applies the chain as it stands at its own step: chain/tx zeros landed after the check roll it back; a chain/proof landed adds it to the block fact" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const hs = [_]sk.Header{.{ .name = "x-topics", .value = "tm_demo" }};
    // Zeros between the admitting step and the handler.
    const x = try fund(a, &.{token}, 77);
    const hx = try handed(a, try alone(a, x));
    const vx = try submit.admits(&n.k, &hs, hx.object);
    _ = try putTx(&n.k, x);
    try zeroTx(&n.k, x.txid);
    _ = try submit.submit(&n.k, vx.pass.?, hx.object, hx.ids);
    try testing.expect(isZeroRow(admitRow(&n, "tm_demo", x.txid)));
    try testing.expectEqual(@as(usize, 1), (try n.k.callsOf("transactionRolledBack")).len);
    // A proof between them.
    const y = try fund(a, &.{token}, 78);
    const hy = try handed(a, try alone(a, y));
    const vy = try submit.admits(&n.k, &hs, hy.object);
    _ = try putTx(&n.k, y);
    const other: [32]u8 = @splat(0x51);
    try putHeld(&n.k, try proven(a, y, 14, other));
    _ = try submit.submit(&n.k, vy.pass.?, hy.object, hy.ids);
    try testing.expect(!isZeroRow(admitRow(&n, "tm_demo", y.txid)));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", rootOf(y.txid, other))).len);
    // A topic named later at a proven transaction: its block fact at its own submission.
    _ = try steakOf(a, try n.send("tm_chain_demo", try alone(a, y)));
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_chain_demo", rootOf(y.txid, other))).len);
    try testing.expectEqual(@as(usize, 1), (try blockVersions(&n, "tm_demo", rootOf(y.txid, other))).len);
}

// ================================================================= registrations

fn bodyOf(a: Allocator, ans: Value) !Value {
    try testing.expectEqualStrings("application/cbor", Value.str(ans.get("type")).?);
    return cbor.decode(a, Value.bytesOf(ans.get("body")).?);
}

fn args(a: Allocator, kvs: []const [2][]const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    for (kvs) |kv| try m.put(kv[0], cbor.string(kv[1]));
    return m.value();
}

test "register / deregister: overlay/topic/registered/<t> {active, program}, stated only on a change; refusals state nothing" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = Node.init(a);
    const ans = try n.reg(.register, try args(a, &.{ .{ "topic", "tm_demo" }, .{ "program", "overlay.topic-demo" } }));
    try testing.expectEqual(@as(i128, 200), Value.intOf(ans.get("status")).?);
    const b = try bodyOf(a, ans);
    try testing.expectEqualStrings("register", Value.str(b.get("fn")).?);
    try testing.expectEqualStrings("tm_demo", Value.str(b.get("result").?.get("topic")).?);
    try testing.expect(b.get("result").?.get("active").?.bool);
    const r = n.k.latest("overlay/topic/registered/tm_demo").?;
    try testing.expectEqualStrings("overlay.topic-demo", Value.str(r.record.get("program")).?);
    // Again: nothing stated.
    _ = try n.reg(.register, try args(a, &.{ .{ "topic", "tm_demo" }, .{ "program", "overlay.topic-demo" } }));
    try testing.expectEqual(@as(usize, 1), n.k.versions("overlay/topic/registered/tm_demo"));
    const before = rowsStated(&n);
    for ([_][]const [2][]const u8{
        &.{ .{ "topic", "tm_demo" }, .{ "program", "overlay.topic-chain-demo" } }, // registered with another program
        &.{ .{ "topic", "tm_x" }, .{ "program", "topic-demo" } }, // not <app>.<program>
        &.{ .{ "topic", "tm_x" }, .{ "program", "overlay.no-such" } }, // not a program of the app
        &.{ .{ "topic", "tm_x" }, .{ "program", "absent.topic" } }, // the app is not installed
        &.{ .{ "topic", "" }, .{ "program", "overlay.topic-demo" } },
        &.{.{ "topic", "tm_x" }},
        &.{ .{ "topic", "tm_x" }, .{ "program", "overlay.topic-demo" }, .{ "seed", "00" } },
    }) |kv| {
        const x = try n.reg(.register, try args(a, kv));
        try testing.expectEqual(@as(i128, 400), Value.intOf(x.get("status")).?);
        const e = (try bodyOf(a, x)).get("error").?;
        try testing.expectEqualStrings("bad-args", Value.str(e.get("code")).?);
    }
    try testing.expectEqual(before, rowsStated(&n));
    // Deregister: inactive, the program kept; again: nothing.
    const d = try bodyOf(a, try n.reg(.deregister, try args(a, &.{.{ "topic", "tm_demo" }})));
    try testing.expect(!d.get("result").?.get("active").?.bool);
    try testing.expect(!n.k.latest("overlay/topic/registered/tm_demo").?.record.get("active").?.bool);
    _ = try n.reg(.deregister, try args(a, &.{.{ "topic", "tm_demo" }}));
    _ = try n.reg(.deregister, try args(a, &.{.{ "topic", "never" }}));
    try testing.expectEqual(@as(usize, 2), n.k.versions("overlay/topic/registered/tm_demo"));
    try testing.expect(n.k.latest("overlay/topic/registered/never") == null);
    // A deregistered topic is not hosted.
    const x = try fund(a, &.{token}, 30);
    try testing.expect((try n.send("tm_demo", try alone(a, x))) == .response);
}

test "registerLookup / deregisterLookup: overlay/lookup/registered/<s> {active, program}; `topics` is an unknown argument" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = Node.init(a);
    const ok = try bodyOf(a, try n.reg(.registerLookup, try args(a, &.{ .{ "service", "ls_demo" }, .{ "program", "overlay.lookup-demo" } })));
    try testing.expectEqualStrings("ls_demo", Value.str(ok.get("result").?.get("service")).?);
    const r = n.k.latest("overlay/lookup/registered/ls_demo").?;
    try testing.expectEqualStrings("overlay.lookup-demo", Value.str(r.record.get("program")).?);
    try testing.expect(r.record.get("topics") == null);
    const x = try n.reg(.registerLookup, try args(a, &.{ .{ "service", "ls_2" }, .{ "program", "overlay.lookup-demo" }, .{ "topics", "tm_demo" } }));
    try testing.expectEqual(@as(i128, 400), Value.intOf(x.get("status")).?);
    try testing.expect(n.k.latest("overlay/lookup/registered/ls_2") == null);
    _ = try n.reg(.deregisterLookup, try args(a, &.{.{ "service", "ls_demo" }}));
    try testing.expect(!n.k.latest("overlay/lookup/registered/ls_demo").?.record.get("active").?.bool);
    // A deregistered service is not called.
    try n.host("tm_demo", "overlay.topic-demo");
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, try fund(a, &.{token}, 31))));
    try testing.expectEqual(@as(usize, 0), (try n.k.callsOf("outputAdmittedByTopic")).len);
}

test "registration names a program of any installed app as <app>.<program>: refused for an app that is not installed, a program its manifest does not list, a bare name" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = Node.init(a);
    try n.host("tm_guest", "guest.topic");
    try n.hostLookup("ls_guest", "guest.lookup");
    try testing.expectEqualStrings("guest.topic", Value.str(n.k.latest("overlay/topic/registered/tm_guest").?.record.get("program")).?);
    try testing.expectEqualStrings("guest.lookup", Value.str(n.k.latest("overlay/lookup/registered/ls_guest").?.record.get("program")).?);
    const before = rowsStated(&n);
    const cases = [_]struct { func: registry.Func, key: []const u8, program: []const u8, why: []const u8 }{
        .{ .func = .register, .key = "topic", .program = "absent.topic", .why = "register: program absent.topic: the app absent is not installed" },
        .{ .func = .register, .key = "topic", .program = "guest.nothing", .why = "register: program guest.nothing: nothing is not a program of the app guest" },
        .{ .func = .register, .key = "topic", .program = "topic", .why = "register: program topic: want <app>.<program>" },
        .{ .func = .register, .key = "topic", .program = ".topic", .why = "register: program .topic: want <app>.<program>" },
        .{ .func = .registerLookup, .key = "service", .program = "absent.lookup", .why = "registerLookup: program absent.lookup: the app absent is not installed" },
        .{ .func = .registerLookup, .key = "service", .program = "guest.nothing", .why = "registerLookup: program guest.nothing: nothing is not a program of the app guest" },
        .{ .func = .registerLookup, .key = "service", .program = "lookup-demo", .why = "registerLookup: program lookup-demo: want <app>.<program>" },
    };
    for (cases) |x| {
        const ans = try n.reg(x.func, try args(a, &.{ .{ x.key, "tm_new" }, .{ "program", x.program } }));
        try testing.expectEqual(@as(i128, 400), Value.intOf(ans.get("status")).?);
        try testing.expectEqualStrings(x.why, Value.str((try bodyOf(a, ans)).get("error").?.get("message")).?);
    }
    try testing.expectEqual(before, rowsStated(&n));
}

test "every call is built from the registered value: another app's topic manager judges and its lookup service is told and answers, its facts under its own app's name" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = Node.init(a);
    try n.host("tm_guest", "guest.topic");
    try n.hostLookup("ls_guest", "guest.lookup");
    const x = try fund(a, &.{plain}, 240);
    const xw = try proven(a, x, 5, @splat(0x55));
    const steak = try steakOf(a, try n.send("tm_guest", xw));
    try putHeld(&n.k, xw); // its proof, as the chain's proof route states it
    try testing.expectEqual(@as(usize, 1), steak.object.get("tm_guest").?.object.get("outputsToAdmit").?.array.items.len);
    try expectAdmit(&n, "tm_guest", x.txid, &.{0}, &.{}, &.{});
    for (n.k.calls.items) |call| try testing.expect(std.mem.startsWith(u8, call.ref, "guest.topic.") or std.mem.startsWith(u8, call.ref, "guest.lookup."));
    try testing.expectEqualStrings("guest.topic.identify", (try n.k.callsOf("identify"))[0].ref);
    try testing.expectEqualStrings("guest.lookup.outputAdmittedByTopic", (try n.k.callsOf("outputAdmittedByTopic"))[0].ref);
    const seen = try std.fmt.allocPrint(a, "guest/seen/tm_guest/{s}.0000000000", .{&state.hex(x.txid)});
    try testing.expectEqualStrings("admitted", Value.str(n.k.latest(seen).?.record.get("state")).?);
    const out = try routes.lookup(&n.k, try readReq(a, "", "{\"service\":\"ls_guest\",\"query\":{\"topic\":\"tm_guest\"}}", false));
    try testing.expectEqualStrings("guest.lookup.lookup", (try n.k.callsOf("lookup"))[0].ref);
    try testing.expectEqual(@as(i128, 200), Value.intOf(out.get("status")).?);
    const j = try jsonBody(a, out);
    try testing.expectEqualStrings("output-list", j.object.get("type").?.string);
    const outs = j.object.get("outputs").?.array.items;
    try testing.expectEqual(@as(usize, 1), outs.len);
    try testing.expectEqual(@as(i64, 0), outs[0].object.get("outputIndex").?.integer);
}

// ================================================================= the reads

fn readReq(a: Allocator, query: []const u8, body: []const u8, aggregate: bool) !sk.Request {
    const hs: []const sk.Header = if (aggregate) try a.dupe(sk.Header, &.{.{ .name = "x-aggregation", .value = "yes" }}) else &.{};
    return .{ .method = "POST", .path = "/overlay/lookup", .query = query, .headers = hs, .body = body, .sender = null, .passed = &.{} };
}

fn jsonBody(a: Allocator, ans: Value) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, a, Value.bytesOf(ans.get("body")).?, .{});
}

/// The BEEF of a lookup answer's output, parsed.
fn answerBeef(a: Allocator, out: std.json.Value) !c.beef.Beef {
    const items = out.object.get("beef").?.array.items;
    const bytes = try a.alloc(u8, items.len);
    for (items, bytes) |x, *b| b.* = @intCast(x.integer);
    return c.beef.parse(a, bytes);
}

test "lookup: the registered service's answer, each output's BEEF built by the engine from what the instance holds (chain/tx, chain/proof); x-aggregation the compact form; errors" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const x = try fund(a, &.{ token, plain, token }, 40);
    const pw = try proven(a, x, 7, @splat(0x77));
    _ = try steakOf(a, try n.send("tm_demo", pw));
    // Before its proof is stated, x is held unproven and its parent is not: no BEEF can be built.
    const early = try routes.lookup(&n.k, try readReq(a, "", "{\"service\":\"ls_demo\",\"query\":{\"topic\":\"tm_demo\"}}", false));
    try testing.expectEqual(@as(i128, 500), Value.intOf(early.get("status")).?);
    try putHeld(&n.k, pw); // the chain's proof route: chain/proof/x
    const ans = try routes.lookup(&n.k, try readReq(a, "", "{\"service\":\"ls_demo\",\"query\":{\"topic\":\"tm_demo\"}}", false));
    try testing.expectEqual(@as(i128, 200), Value.intOf(ans.get("status")).?);
    const j = try jsonBody(a, ans);
    try testing.expectEqualStrings("output-list", j.object.get("type").?.string);
    const outs = j.object.get("outputs").?.array.items;
    try testing.expectEqual(@as(usize, 2), outs.len);
    try testing.expectEqual(@as(i64, 0), outs[0].object.get("outputIndex").?.integer);
    try testing.expectEqual(@as(i64, 2), outs[1].object.get("outputIndex").?.integer);
    const held = try answerBeef(a, outs[0]);
    try testing.expectEqual(@as(usize, 1), held.entries.len);
    try testing.expectEqualSlices(u8, x.raw, held.find(x.txid).?.raw.?);
    try testing.expectEqualSlices(u8, try (try c.beef.parse(a, pw)).bumps[0].bytes(a), try held.bumps[held.find(x.txid).?.bump.?].bytes(a));
    // The compact form: count, [display txid, index, context], one BEEF.
    const agg = try routes.lookup(&n.k, try readReq(a, "", "{\"service\":\"ls_demo\",\"query\":{\"topic\":\"tm_demo\"}}", true));
    const body = Value.bytesOf(agg.get("body")).?;
    try testing.expectEqual(@as(u8, 2), body[0]);
    var display = x.txid;
    std.mem.reverse(u8, &display);
    try testing.expectEqualSlices(u8, &display, body[1..33]);
    try testing.expectEqual(@as(u8, 0), body[33]);
    try testing.expectEqual(@as(u8, 0), body[34]);
    try testing.expectEqualSlices(u8, &display, body[35..67]);
    try testing.expectEqual(@as(u8, 2), body[67]);
    const merged = try c.beef.parse(a, body[69..]);
    try testing.expectEqual(@as(usize, 1), merged.entries.len);
    try testing.expectEqual(@as(usize, 1), merged.bumps.len);
    // Errors.
    const unk = try routes.lookup(&n.k, try readReq(a, "", "{\"service\":\"ls_none\",\"query\":{}}", false));
    try testing.expectEqual(@as(i128, 400), Value.intOf(unk.get("status")).?);
    try testing.expectEqualStrings("Lookup service not supported: ls_none", (try jsonBody(a, unk)).object.get("message").?.string);
    try testing.expectEqual(@as(i128, 400), Value.intOf((try routes.lookup(&n.k, try readReq(a, "", "nope", false))).get("status")).?);
    try zeroTx(&n.k, x.txid);
    const gone = try routes.lookup(&n.k, try readReq(a, "", "{\"service\":\"ls_demo\",\"query\":{\"topic\":\"tm_demo\"}}", false));
    try testing.expectEqual(@as(i128, 500), Value.intOf(gone.get("status")).?);
    try testing.expect(std.mem.startsWith(u8, (try jsonBody(a, gone)).object.get("message").?.string, "UnknownTransaction: "));
}

test "a BEEF with a txid-only entry the instance holds (seen earlier): only its raw transactions recorded; a lookup answers one transaction per output, its BEEF built from what is held (the parent with its proof)" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{ token, token }, 45);
    const pw = try proven(a, p, 8, @splat(0x58));
    _ = try steakOf(a, try n.send("tm_demo", pw));
    try putHeld(&n.k, pw); // its proof, as the chain's proof route states it
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 46);
    const ptx = try state.txName(a, p.txid);
    const before = n.k.versions(ptx);
    _ = try steakOf(a, try n.send("tm_demo", try beefWire(a, &.{}, &.{ .{ .tx = p, .txid_only = true }, .{ .tx = x } })));
    try expectAdmit(&n, "tm_demo", x.txid, &.{0}, &.{0}, &.{});
    try testing.expectEqual(before, n.k.versions(ptx));
    try testing.expectEqual(@as(usize, 1), n.k.versions(try state.txName(a, x.txid)));
    const q = try std.fmt.allocPrint(a, "{{\"service\":\"ls_demo\",\"query\":{{\"txid\":\"{s}\",\"outputIndex\":0,\"topic\":\"tm_demo\"}}}}", .{&hexOf(x.txid)});
    const outs = (try jsonBody(a, try routes.lookup(&n.k, try readReq(a, "", q, false)))).object.get("outputs").?.array.items;
    try testing.expectEqual(@as(usize, 1), outs.len);
    const b = try answerBeef(a, outs[0]);
    try testing.expectEqual(@as(usize, 2), b.entries.len);
    try testing.expectEqualSlices(u8, x.raw, b.find(x.txid).?.raw.?);
    try testing.expect(b.find(x.txid).?.bump == null);
    try testing.expectEqualSlices(u8, p.raw, b.find(p.txid).?.raw.?);
    try testing.expect(b.find(p.txid).?.bump != null);
}

test "lookup merges several transactions' BEEFs into one (each transaction once, each BUMP once)" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    const x = try fund(a, &.{token}, 41);
    const y = try fund(a, &.{token}, 42);
    const bp = try bumpWire(a, 3, x.txid, y.txid);
    const bx = try c.beef.parse(a, try beefWire(a, &.{bp}, &.{.{ .tx = x, .bump = 0 }}));
    const by = try c.beef.parse(a, try beefWire(a, &.{try bumpWire(a, 3, y.txid, x.txid)}, &.{.{ .tx = y, .bump = 0 }}));
    const one = try c.beef.parse(a, try routes.merged(a, &.{ bx, bx, by }));
    try testing.expectEqual(@as(usize, 2), one.entries.len);
    try testing.expectEqual(@as(usize, 2), one.bumps.len);
    try testing.expectEqual(@as(usize, 1), one.find(y.txid).?.bump.?);
}

test "ls_demo's queries: by script hash, by outpoint, includeSpent; its facts under the app's name" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const p = try fund(a, &.{ token, token }, 43);
    const pw = try proven(a, p, 6, @splat(0x66));
    _ = try steakOf(a, try n.send("tm_demo", pw));
    try putHeld(&n.k, pw);
    const x = try mk(a, &.{.{ .txid = p.txid, .vout = 0 }}, &.{token}, 44);
    _ = try steakOf(a, try n.send("tm_demo", try alone(a, x)));
    var sh: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &sh, .{});
    const q = try std.fmt.allocPrint(a, "{{\"service\":\"ls_demo\",\"query\":{{\"scriptHash\":\"{s}\",\"topic\":\"tm_demo\"}}}}", .{&std.fmt.bytesToHex(sh, .lower)});
    try testing.expectEqual(@as(usize, 2), (try jsonBody(a, try routes.lookup(&n.k, try readReq(a, "", q, false)))).object.get("outputs").?.array.items.len);
    const qs = try std.fmt.allocPrint(a, "{{\"service\":\"ls_demo\",\"query\":{{\"topic\":\"tm_demo\",\"includeSpent\":true}}}}", .{});
    try testing.expectEqual(@as(usize, 3), (try jsonBody(a, try routes.lookup(&n.k, try readReq(a, "", qs, false)))).object.get("outputs").?.array.items.len);
    const qo = try std.fmt.allocPrint(a, "{{\"service\":\"ls_demo\",\"query\":{{\"txid\":\"{s}\",\"outputIndex\":0,\"topic\":\"tm_demo\"}}}}", .{&hexOf(p.txid)});
    try testing.expectEqual(@as(usize, 0), (try jsonBody(a, try routes.lookup(&n.k, try readReq(a, "", qo, false)))).object.get("outputs").?.array.items.len);
    for (n.k.rows.items) |r| try testing.expect(std.mem.startsWith(u8, r.name, "overlay/") or std.mem.startsWith(u8, r.name, "chain/"));
}

test "listings and documentation: the registered programs' own answers (metadata, documentation), else the defaults" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    const tl = try jsonBody(a, try routes.listing(&n.k, .topic));
    try testing.expectEqual(@as(usize, 2), tl.object.count());
    const e = tl.object.get("tm_demo").?.object;
    try testing.expectEqualStrings("tm_demo", e.get("name").?.string);
    try testing.expect(std.mem.startsWith(u8, e.get("shortDescription").?.string, "Example tokens"));
    const ll = try jsonBody(a, try routes.listing(&n.k, .lookup));
    try testing.expect(ll.object.get("ls_demo") != null);
    const req = try readReq(a, "?manager=tm_demo", "", false);
    const d = try routes.documentation(&n.k, .topic, req);
    try testing.expectEqualStrings("text/markdown", Value.str(d.get("type")).?);
    try testing.expect(std.mem.startsWith(u8, Value.bytesOf(d.get("body")).?, "# tm_demo"));
    const dl = try routes.documentation(&n.k, .lookup, try readReq(a, "?lookupService=ls_demo", "", false));
    try testing.expect(std.mem.startsWith(u8, Value.bytesOf(dl.get("body")).?, "# ls_demo"));
    const nf = try routes.documentation(&n.k, .topic, try readReq(a, "?manager=nope", "", false));
    try testing.expectEqual(@as(i128, 400), Value.intOf(nf.get("status")).?);
    try testing.expectEqualStrings("Topic manager not found: nope", (try jsonBody(a, nf)).object.get("message").?.string);
    // The defaults: a program with identify alone.
    const md = try topic.handle(&n.k, Bare, "metadata", try args(a, &.{.{ "topic", "tm_bare" }}));
    try testing.expectEqualStrings("tm_bare", Value.str(md.get("name")).?);
    try testing.expectEqualStrings("", Value.str(md.get("shortDescription")).?);
    const doc = try topic.handle(&n.k, Bare, "documentation", try args(a, &.{.{ "topic", "tm_bare" }}));
    try testing.expectEqualStrings("", Value.str(doc.get("documentation")).?);
}

// ================================================================= the contracts

test "the topic contract: identify on {topic, beef, previousCoins} → {outputsToAdmit, coinsToRetain}; bad arguments refused" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var k: Kernel = .{ .a = a };
    const x = try fund(a, &.{ plain, token }, 50);
    const h = try handed(a, try alone(a, x));
    var m = cbor.MapBuilder.init(a);
    try m.put("topic", cbor.string("tm_demo"));
    try m.put("beef", h.object);
    try m.put("previousCoins", .{ .array = &.{} });
    const ans = try topic.handle(&k, demo, "identify", m.value());
    try testing.expectEqualSlices(u32, &.{1}, try topic.uintList(a, ans.get("outputsToAdmit")));
    try testing.expectEqual(@as(usize, 0), ans.get("coinsToRetain").?.array.len);
    try testing.expectError(error.BadArgs, topic.handle(&k, demo, "identify", try args(a, &.{.{ "topic", "tm_demo" }})));
    var bad = cbor.MapBuilder.init(a);
    try bad.put("topic", cbor.string("tm_demo"));
    try bad.put("beef", cbor.string("not a beef"));
    try testing.expectError(error.BadArgs, topic.handle(&k, demo, "identify", bad.value()));
}

test "a topic reads its own record: Call.admitted(txid) is the live admit fact (outputs, retained, removed); null when never admitted, rolled back (zeros), or in another topic" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var k: Kernel = .{ .a = a };
    const x = try fund(a, &.{ plain, token }, 51);
    const held = try fund(a, &.{plain}, 52);
    const h = try handed(a, try alone(a, x));
    var m = cbor.MapBuilder.init(a);
    try m.put("topic", cbor.string("tm_demo"));
    try m.put("beef", h.object);
    try m.put("previousCoins", .{ .array = &.{} });
    const call = try topic.callOf(&k, a, m.value());
    try testing.expect((try call.admitted(held.txid)) == null);
    _ = try k.state(try state.admitFact(a, "tm_demo", held.txid, .{ .outputs = &.{ 0, 2 }, .retained = &.{1}, .removed = &.{ 0, 3 } }));
    _ = try k.state(try state.admitFact(a, "tm_other", x.txid, .{ .outputs = &.{0} }));
    const got = (try call.admitted(held.txid)).?;
    try testing.expectEqualSlices(u32, &.{ 0, 2 }, got.outputs);
    try testing.expectEqualSlices(u32, &.{1}, got.retained);
    try testing.expectEqualSlices(u32, &.{ 0, 3 }, got.removed);
    // Another topic's admit fact is not this topic's record.
    try testing.expect((try call.admitted(x.txid)) == null);
    // Rolled back: the admit fact's latest version is the zero hash.
    try k.stateId(try state.admitName(a, "tm_demo", held.txid), sk.Id.zero(.dag_cbor));
    try testing.expect((try call.admitted(held.txid)) == null);
    // Restored: its earlier content again.
    _ = try k.state(try state.admitFact(a, "tm_demo", held.txid, .{ .outputs = &.{0} }));
    try testing.expectEqualSlices(u32, &.{0}, (try call.admitted(held.txid)).?.outputs);
}

test "MissingParents: the error text names every source lacking; the engine reads it back anywhere in a call's error" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    const n1: [32]u8 = @splat(1);
    const n2: [32]u8 = @splat(2);
    const text = try topic.missingText(a, &.{ n1, n2 });
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "MissingParents: {s},{s}", .{ &hexOf(n1), &hexOf(n2) }), text);
    const back = (try topic.needsOf(a, try std.fmt.allocPrint(a, "call overlay.x.identify: {s}", .{text}))).?;
    try testing.expectEqual(@as(usize, 2), back.len);
    try testing.expectEqualSlices(u8, &n2, &back[1]);
    try testing.expect((try topic.needsOf(a, "call overlay.x.identify: SpendsNoCoin")) == null);
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Unknown: tm: {s}", .{text}), try submit.failureReason(a, "tm", text));
    try testing.expectEqualStrings("tm: Boom", try submit.failureReason(a, "tm", "Boom"));
}

test "tm_demo decides with what is here: a funding-only transaction takes nothing; a mint with its parent in the BEEF is admitted (strict)" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    var n = try Node.demoNode(a);
    n.k.rule = .strict;
    const f = try fund(a, &.{plain}, 51);
    try testing.expect((try n.send("tm_demo", try alone(a, f))) == .response);
    const m = try mk(a, &.{.{ .txid = f.txid, .vout = 0 }}, &.{token}, 52);
    try expectEntry(try steakOf(a, try n.send("tm_demo", try beefWire(a, &.{}, &.{ .{ .tx = f }, .{ .tx = m } }))), "tm_demo", &.{0}, &.{}, &.{});
}

// ================================================================= the manifest

test "the manifest: name overlay, 0.31.0, the four programs, types [beef] by its hash, ten rows, no services; every handler and check is the engine's" {
    var t = T.init();
    defer t.deinit();
    const a = t.a();
    const m = try dagjson.decode(a, app_json.text);
    try testing.expectEqualStrings("app", Value.str(m.get("kind")).?);
    try testing.expectEqualStrings("overlay", Value.str(m.get("name")).?);
    try testing.expectEqualStrings("0.31.0", Value.str(m.get("version")).?);
    try testing.expect(m.get("services") == null);
    try testing.expectEqual(@as(usize, 1), m.get("types").?.array.len);
    try testing.expectEqualStrings("beef", Value.str(m.get("types").?.array[0]).?);
    const progs = m.get("programs").?;
    for ([_][]const u8{ "overlay", "topic-demo", "topic-chain-demo", "lookup-demo" }) |p| try testing.expect(progs.get(p) != null);
    // bin/beef.wasm is the SDK's module: its sha256 is the type's name.
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(beef_wasm.bytes, &h, .{});
    try testing.expectEqualSlices(u8, &h, beef_name.cid[beef_name.cid.len - 32 ..]);
    const rows = m.get("routes").?.array;
    try testing.expectEqual(@as(usize, 10), rows.len);
    const submit_row = rows[0];
    try testing.expectEqualStrings("/overlay/submit", Value.str(submit_row.get("path")).?);
    try testing.expectEqualStrings("anyone", Value.str(submit_row.get("role")).?);
    try testing.expectEqualStrings("overlay.overlay.submission", Value.str(submit_row.get("door")).?);
    try testing.expectEqualStrings(beef_name.text, Value.str(submit_row.get("type")).?);
    try testing.expectEqualStrings("overlay.overlay.admits", Value.str(submit_row.get("checks").?.array[0]).?);
    try testing.expectEqualStrings("chain.beef", Value.str(submit_row.get("checks").?.array[1]).?);
    const spec = engine.spec;
    for (rows) |r| {
        const handler = Value.str(r.get("handler")).?;
        try testing.expect(std.mem.startsWith(u8, handler, "overlay.overlay."));
        const f = handler["overlay.overlay.".len..];
        const kind = Value.str(r.get("kind")).?;
        if (eql(u8, kind, "request")) {
            try testing.expect(inTable(spec.classes, f));
            if (!eql(u8, Value.str(r.get("path")).?, "/overlay/submit")) {
                try testing.expectEqualStrings("root", Value.str(r.get("role")).?);
                try testing.expectEqualStrings("kernel.brc104", Value.str(r.get("door")).?);
            }
        } else {
            try testing.expectEqualStrings("read", kind);
            try testing.expectEqualStrings("anyone", Value.str(r.get("role")).?);
            try testing.expect(inTable(spec.functions, f));
        }
    }
    try testing.expect(inTable(spec.functions, "admits"));
    try testing.expect(inTable(spec.functions, "submission"));
}

fn inTable(comptime tbl: anytype, name: []const u8) bool {
    inline for (@typeInfo(@TypeOf(tbl)).@"struct".fields) |f| if (eql(u8, f.name, name)) return true;
    return false;
}

test {
    _ = state;
}
