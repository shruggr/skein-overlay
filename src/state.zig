//! The overlay's facts, their names and their reads (skein next: every searchable value is an indexed
//! fact; nothing else is kept). Four kinds, under the app's name `overlay`:
//!
//!   overlay/topic/registered/<topic>      {active, program}            (topics.zig)
//!   overlay/lookup/registered/<service>   {active, program}            (lookups.zig)
//!   overlay/admit/<topic>/<txid>          {outputsToAdmit, coinsToRetain, coinsRemoved}: what the
//!                                         topic took of the transaction; the dag-cbor ZERO HASH on a
//!                                         rollback; restated with its earlier content when a later
//!                                         proof restores it
//!   overlay/spent/<topic>/<txid>.<vout>   the ID (bitcoin-tx CID) of the admitted transaction of the
//!                                         topic that spent the coin; the bitcoin-tx ZERO HASH when
//!                                         none holds it
//!   overlay/block/<topic>/<merkle root>   each VERSION {count, xor, txid}: the count so far, the XOR
//!                                         of the txids so far, the one transaction it adds; stated
//!                                         when a proof arrives, never changed on a lost proof or a
//!                                         reorg; its history is the block's list
//!
//! `<txid>` and `<merkle root>` are 64 hex in display order (as the chain app's `chain/tx/<txid>`);
//! `<vout>` decimal. The XOR is over the txids in internal byte order. What the chain says of a
//! transaction is the chain app's (`chain/tx/<txid>` the transaction or zeros, `chain/proof/<txid>`
//! its BUMP record or zeros, `chain/spend/<txid>.<vout>`): read, never copied. A BEEF is built from
//! them where one is asked for (the SDK's `held.beefOf`): none is stored.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const app = @import("app");
const c = @import("chain");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const hdr = c.header;
pub const Transaction = c.bsvz.transaction.Transaction;
pub const Beef = c.beef.Beef;

/// The engine's app: its facts' names start with it.
pub const APP = "overlay";

// ---------------------------------------------------------------- names

pub fn hex(txid: [32]u8) [64]u8 {
    return hdr.toHex(txid);
}

pub fn topicRegisteredPrefix() []const u8 {
    return APP ++ "/topic/registered/";
}

pub fn lookupRegisteredPrefix() []const u8 {
    return APP ++ "/lookup/registered/";
}

pub fn topicRegisteredName(a: Allocator, topic: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}{s}", .{ topicRegisteredPrefix(), topic });
}

pub fn lookupRegisteredName(a: Allocator, service: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}{s}", .{ lookupRegisteredPrefix(), service });
}

/// `overlay/admit/<topic>/<txid hex>`.
pub fn admitName(a: Allocator, topic: []const u8, txid: [32]u8) ![]u8 {
    return std.fmt.allocPrint(a, APP ++ "/admit/{s}/{s}", .{ topic, &hex(txid) });
}

/// `overlay/spent/<topic>/<txid hex>.<vout>`.
pub fn spentName(a: Allocator, topic: []const u8, txid: [32]u8, vout: u32) ![]u8 {
    return std.fmt.allocPrint(a, APP ++ "/spent/{s}/{s}.{d}", .{ topic, &hex(txid), vout });
}

/// `overlay/block/<topic>/<merkle root hex>`.
pub fn blockName(a: Allocator, topic: []const u8, root: [32]u8) ![]u8 {
    return std.fmt.allocPrint(a, APP ++ "/block/{s}/{s}", .{ topic, &hex(root) });
}

/// The chain app's `chain/tx/<txid hex>`.
pub fn txName(a: Allocator, txid: [32]u8) ![]u8 {
    return std.fmt.allocPrint(a, "chain/tx/{s}", .{&hex(txid)});
}

/// The chain app's `chain/proof/<txid hex>`.
pub fn proofName(a: Allocator, txid: [32]u8) ![]u8 {
    return std.fmt.allocPrint(a, "chain/proof/{s}", .{&hex(txid)});
}

/// The chain app's `chain/spend/<txid hex>.<vout>`.
pub fn chainSpendName(a: Allocator, txid: [32]u8, vout: u32) ![]const u8 {
    return c.facts.spendName(a, txid, vout);
}

/// A transaction's `bitcoin-tx` CID.
pub fn txCid(txid: [32]u8) [37]u8 {
    return c.store.hashCid(.tx, txid);
}

// ---------------------------------------------------------------- reading facts

/// The rows a fact query answers.
pub fn rows(cx: anytype, q: Value) ![]const Value {
    const v = try cx.facts(q);
    if (v != .array) return sk.report("overlay: the facts answer is not a list");
    return v.array;
}

/// Every version of `name`, oldest first.
pub fn history(cx: anytype, name: []const u8) ![]const Value {
    var q = cbor.MapBuilder.init(cx.a);
    try q.put("name", cbor.string(name));
    return rows(cx, q.value());
}

/// The latest version of `name`, or null (never stated).
pub fn latest(cx: anytype, name: []const u8) !?Value {
    var q = cbor.MapBuilder.init(cx.a);
    try q.put("name", cbor.string(name));
    try q.put("latest", .{ .bool = true });
    const rs = try rows(cx, q.value());
    return if (rs.len == 0) null else rs[rs.len - 1];
}

/// The latest version of each name `prefix` starts.
pub fn latestUnder(cx: anytype, prefix: []const u8) ![]const Value {
    var q = cbor.MapBuilder.init(cx.a);
    try q.put("prefix", cbor.string(prefix));
    try q.put("latest", .{ .bool = true });
    return rows(cx, q.value());
}

/// A row's content ID.
pub fn rowId(row: Value) ?sk.Id {
    return sk.Id.fromValue(row.get("id"));
}

/// Whether a row states the zero hash (nothing is there).
pub fn isZero(row: Value) bool {
    const id = rowId(row) orelse return true;
    return id.isZero();
}

/// The transaction a row's bitcoin-tx ID names (a spent fact's), or null (zeros, or another ID).
pub fn rowTxid(row: Value) ?[32]u8 {
    if (isZero(row)) return null;
    return c.store.bitcoinHash(Value.cidOf(row.get("id")) orelse return null);
}

pub fn rowRecord(row: Value) ?Value {
    const r = row.get("record") orelse return null;
    return if (r == .null) null else r;
}

// ---------------------------------------------------------------- the admit fact

/// What a topic took of a transaction: output indices admitted, input indices retained and removed.
pub const Admit = struct {
    outputs: []const u32 = &.{},
    retained: []const u32 = &.{},
    removed: []const u32 = &.{},

    /// The previous coins it consumed (retained and removed), as input indices, in order.
    pub fn previous(self: Admit, a: Allocator) ![]u32 {
        const out = try a.alloc(u32, self.retained.len + self.removed.len);
        @memcpy(out[0..self.retained.len], self.retained);
        @memcpy(out[self.retained.len..], self.removed);
        std.mem.sort(u32, out, {}, std.sort.asc(u32));
        return out;
    }

    /// Whether it took anything: an output admitted or a previous coin consumed.
    pub fn takes(self: Admit) bool {
        return self.outputs.len > 0 or self.retained.len > 0 or self.removed.len > 0;
    }
};

pub fn uints(a: Allocator, v: ?Value) ![]u32 {
    const x = v orelse return &.{};
    if (x != .array) return sk.report("overlay: a list of indices is not a list");
    const out = try a.alloc(u32, x.array.len);
    for (x.array, out) |it, *o| o.* = std.math.cast(u32, Value.intOf(it) orelse return sk.report("overlay: an index is not an integer")) orelse return sk.report("overlay: an index is out of range");
    return out;
}

pub fn uintValues(a: Allocator, xs: []const u32) !Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = cbor.int(x);
    return .{ .array = out };
}

/// An admit fact's content; null for zeros.
pub fn admitOf(a: Allocator, row: Value) !?Admit {
    if (isZero(row)) return null;
    const r = rowRecord(row) orelse return null;
    return .{ .outputs = try uints(a, r.get("outputsToAdmit")), .retained = try uints(a, r.get("coinsToRetain")), .removed = try uints(a, r.get("coinsRemoved")) };
}

/// The admit fact's content as stated: {outputsToAdmit, coinsToRetain, coinsRemoved}.
pub fn admitValue(a: Allocator, ad: Admit) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("outputsToAdmit", try uintValues(a, ad.outputs));
    try m.put("coinsToRetain", try uintValues(a, ad.retained));
    try m.put("coinsRemoved", try uintValues(a, ad.removed));
    return m.value();
}

/// The fact `overlay/admit/<topic>/<txid>`, ready to state.
pub fn admitFact(a: Allocator, topic: []const u8, txid: [32]u8, ad: Admit) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try admitName(a, topic, txid)));
    const v = try admitValue(a, ad);
    for (v.map) |e| try m.put(e.key, e.value);
    return m.value();
}

/// What the topic holds of the transaction now (its latest admit fact, not zeros), or null.
pub fn liveAdmit(cx: anytype, topic: []const u8, txid: [32]u8) !?Admit {
    const row = (try latest(cx, try admitName(cx.a, topic, txid))) orelse return null;
    return admitOf(cx.a, row);
}

// ---------------------------------------------------------------- the block fact

pub const BlockVersion = struct { count: u64, xor: [32]u8, txid: [32]u8 };

pub fn blockOf(row: Value) ?BlockVersion {
    const r = rowRecord(row) orelse return null;
    const x = Value.bytesOf(r.get("xor")) orelse return null;
    const t = Value.bytesOf(r.get("txid")) orelse return null;
    if (x.len != 32 or t.len != 32) return null;
    return .{ .count = std.math.cast(u64, Value.intOf(r.get("count")) orelse return null) orelse return null, .xor = x[0..32].*, .txid = t[0..32].* };
}

/// The next version after `last` (none: the first) adding `txid`.
pub fn nextBlock(last: ?BlockVersion, txid: [32]u8) BlockVersion {
    const l = last orelse return .{ .count = 1, .xor = txid, .txid = txid };
    var x = l.xor;
    for (&x, txid) |*b, t| b.* ^= t;
    return .{ .count = l.count + 1, .xor = x, .txid = txid };
}

pub fn blockFact(a: Allocator, topic: []const u8, root: [32]u8, v: BlockVersion) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try blockName(a, topic, root)));
    try m.put("count", cbor.int(v.count));
    try m.put("xor", .{ .bytes = try a.dupe(u8, &v.xor) });
    try m.put("txid", .{ .bytes = try a.dupe(u8, &v.txid) });
    return m.value();
}

// ---------------------------------------------------------------- registrations

pub const Registered = struct { name: []const u8, program: []const u8, active: bool };

/// Every registration under `prefix` (each name's latest), in version order (oldest first);
/// `active_only` the active.
pub fn registrations(cx: anytype, prefix: []const u8, active_only: bool) ![]const Registered {
    var out: std.ArrayList(Registered) = .empty;
    for (try latestUnder(cx, prefix)) |r| {
        const name = Value.str(r.get("name")) orelse continue;
        if (name.len <= prefix.len) continue;
        const rec = rowRecord(r) orelse continue;
        const act = rec.get("active") orelse continue;
        const active = act == .bool and act.bool;
        if (active_only and !active) continue;
        try out.append(cx.a, .{ .name = name[prefix.len..], .program = Value.str(rec.get("program")) orelse continue, .active = active });
    }
    return out.items;
}

/// A registration by name: its program when active, else null.
pub fn activeProgram(cx: anytype, prefix: []const u8, name: []const u8) !?[]const u8 {
    const full = try std.fmt.allocPrint(cx.a, "{s}{s}", .{ prefix, name });
    const row = (try latest(cx, full)) orelse return null;
    const rec = rowRecord(row) orelse return null;
    const act = rec.get("active") orelse return null;
    if (act != .bool or !act.bool) return null;
    return Value.str(rec.get("program"));
}

/// A registered program's function: `<program as registered>.<fn>` (the program `<app>.<program>`).
pub fn ref(a: Allocator, program: []const u8, func: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}.{s}", .{ program, func });
}

/// Why `program` cannot be registered, or null: it is `<app>.<program>`, the app is installed (its
/// manifest `<app>/app/etc/app.json` read), and its manifest's `programs` lists the program.
pub fn programRefusal(cx: anytype, program: []const u8) !?[]const u8 {
    const a = cx.a;
    const dot = std.mem.indexOfScalar(u8, program, '.') orelse return try std.fmt.allocPrint(a, "program {s}: want <app>.<program>", .{program});
    const owner = program[0..dot];
    const name = program[dot + 1 ..];
    if (owner.len == 0 or name.len == 0) return try std.fmt.allocPrint(a, "program {s}: want <app>.<program>", .{program});
    const path = try app.manifestPath(a, owner);
    const bytes = (try cx.read(path)) orelse return try std.fmt.allocPrint(a, "program {s}: the app {s} is not installed", .{ program, owner });
    const m = try app.manifestFrom(a, path, bytes);
    const ps = m.get("programs") orelse Value{ .map = &.{} };
    if (ps != .map or ps.get(name) == null) return try std.fmt.allocPrint(a, "program {s}: {s} is not a program of the app {s}", .{ program, name, owner });
    return null;
}

// ---------------------------------------------------------------- BEEFs

/// The SDK's dag-cbor value as the chain package's (by its bytes).
pub fn toChain(a: Allocator, v: Value) !c.cbor.Value {
    return c.cbor.decode(a, try cbor.encode(a, v));
}

/// The chain package's dag-cbor value as the SDK's (by its bytes).
pub fn toLib(a: Allocator, v: c.cbor.Value) !Value {
    return cbor.decode(a, try c.cbor.encode(a, v));
}

/// A BEEF object parsed. error.NotAnObject: not one.
pub fn parsedObject(a: Allocator, object: Value) !Beef {
    return c.record.parseObject(a, toChain(a, object) catch return error.NotAnObject);
}

/// The merkle root of the BUMP a BEEF carries for `txid`; null when it carries none.
pub fn subjectRoot(a: Allocator, b: Beef, txid: [32]u8) ?[32]u8 {
    const e = b.find(txid) orelse return null;
    const i = e.bump orelse return null;
    if (i >= b.bumps.len) return null;
    return c.beef.rootFor(a, b.bumps[i], txid);
}

/// The merkle root a `chain/proof/<txid>` record (a BUMP record) names; null for zeros or another
/// record.
pub fn proofRoot(rec: ?Value) ?[32]u8 {
    const r = rec orelse return null;
    if (r != .map) return null;
    return c.store.bitcoinHash(Value.cidOf(r.get("root")) orelse return null);
}

/// The transaction from the instance's `chain/tx/<txid>` (its first statement: the transaction; a
/// later one is zeros or the transaction again), or null (never stated).
pub fn followedTx(cx: anytype, txid: [32]u8) !?Transaction {
    for (try history(cx, try txName(cx.a, txid))) |r| {
        const raw = Value.bytesOf(r.get("record")) orelse continue;
        return try Transaction.parse(cx.a, raw);
    }
    return null;
}

/// What the instance holds of its transactions, as the SDK's `held.beefOf` reads it: a transaction's
/// bytes (its latest `chain/tx/<txid>`; zeros or none: not held) and its proof (its latest
/// `chain/proof/<txid>`, a BUMP record; zeros or none: no proof).
pub fn heldOf(cx: anytype) c.held.Held {
    const C = @TypeOf(cx);
    const H = struct {
        fn tx(p: *anyopaque, _: Allocator, txid: [32]u8) anyerror!?[]const u8 {
            const k: C = @ptrCast(@alignCast(p));
            const row = (try latest(k, try txName(k.a, txid))) orelse return null;
            return Value.bytesOf(row.get("record"));
        }
        fn proof(p: *anyopaque, a: Allocator, txid: [32]u8) anyerror!?c.bsvz.spv.MerklePath {
            const k: C = @ptrCast(@alignCast(p));
            const row = (try latest(k, try proofName(k.a, txid))) orelse return null;
            const rec = rowRecord(row) orelse return null;
            if (rec != .map) return null;
            return try c.record.bumpOf(a, try c.record.bumpObject(a, try toChain(a, rec)));
        }
    };
    return .{ .ptr = @ptrCast(@constCast(cx)), .txFn = H.tx, .proofFn = H.proof };
}

/// The BEEF (V1 wire bytes) of a transaction from what the instance holds (`heldOf`): proven, it
/// with its BUMP; unproven, its parents back to proven ones. null: the transaction is not held, or an
/// unproven one's parent is not.
pub fn heldBeef(cx: anytype, txid: [32]u8) !?[]u8 {
    return c.held.beefOf(cx.a, heldOf(cx), txid) catch |e| switch (e) {
        error.MissingAncestor => null,
        else => e,
    };
}

/// `heldBeef` as a BEEF object (what the lookup services are handed).
pub fn heldObject(cx: anytype, txid: [32]u8) !?Value {
    const wire = (try heldBeef(cx, txid)) orelse return null;
    return switch (try c.record.Object.fromWire(cx.a, wire)) {
        .ok => |o| try toLib(cx.a, o.value),
        .refused => |r| sk.report(try std.fmt.allocPrint(cx.a, "overlay: a held BEEF the BEEF type refuses: {s}", .{r.reason})),
    };
}

test "names: the four facts, the chain's" {
    const a = std.testing.allocator;
    const t: [32]u8 = @splat(0xab);
    const n = try admitName(a, "tm_demo", t);
    defer a.free(n);
    try std.testing.expectEqualStrings("overlay/admit/tm_demo/abababababababababababababababababababababababababababababababab", n);
    const s = try spentName(a, "tm_demo", t, 7);
    defer a.free(s);
    try std.testing.expect(std.mem.endsWith(u8, s, ".7"));
    const b = nextBlock(nextBlock(null, t), t);
    try std.testing.expectEqual(@as(u64, 2), b.count);
    try std.testing.expectEqual(@as([32]u8, @splat(0)), b.xor);
}
