//! The topic contract (BRC-22 TopicManager): a topic manager is a program of any installed app, named
//! by root's registration as `<app>.<program>` (`/overlay/register {topic, program}`), whose call
//! functions the engine calls (`<app>.<program>.<fn>`):
//!
//!   identify       {topic, beef: <the BEEF object>, previousCoins: [input index]}
//!                  → {outputsToAdmit: [output index], coinsToRetain: [input index]}
//!   metadata       {topic} → {name, shortDescription, iconURL?, version?, informationURL?}
//!   documentation  {topic} → {documentation: <markdown>}
//!
//! `identify` judges ONE transaction, the BEEF's subject; the rest of the BEEF is there for the
//! proofs and the sources. `previousCoins` are the subject's inputs whose source outputs the topic
//! admitted (its admit facts); spent or not is the chain's, not the topic's. The engine calls it in
//! its check `admits` (where nothing is written) and again in its handler only when the previous
//! coins moved since the check.
//!
//! **Missing parents**: a topic manager that cannot decide because it cannot read an input's source
//! fails with `missingParents(needs)` (every source it lacks); the call's error is the line
//! `MissingParents: <txid hex>[,<txid hex>…]`, which the engine reads back (`needsOf`) and refuses
//! the submission with (422 `Unknown: <topic>: MissingParents: …`): nothing enters the state, the
//! named parents included (a submission no topic takes commits nothing, so `chain.beef` records no
//! `chain/tx` for them). The sender sends the transaction again in a BEEF that carries those parents
//! raw.
//!
//! **The topic's own record**: `Call.admitted(txid)` reads what this topic took of a transaction, its
//! live admit fact `overlay/admit/<topic>/<txid>` (the latest version, not the zero hash), or null.
//!
//! A program is `pub fn main() u8 { return topic.program(@This()); }` with
//!
//!   pub fn identify(a, call: topic.Call) !topic.Instructions
//!
//! and, when it has its own, `metadata(a, topic) !topic.Metadata` and `documentation(a, topic)
//! ![]const u8` (else the defaults: name the topic, empty text). `handle` is the same dispatch over
//! any context (the tests call it natively).
//!
//! This file is the module `topic` of the skein-overlay package (`@import("topic")`).
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const c = @import("chain");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const hdr = c.header;
pub const Transaction = c.bsvz.transaction.Transaction;
pub const Output = c.bsvz.transaction.Output;
pub const Beef = c.beef.Beef;

/// A topic's decision on one transaction (BRC-22 AdmittanceInstructions): the output indices it
/// admits, and the input indices of its previous coins it retains.
pub const Instructions = struct {
    outputs_to_admit: []const u32 = &.{},
    coins_to_retain: []const u32 = &.{},
};

/// A transaction this instance follows, read by txid (the chain app's `chain/tx/<txid>`): what
/// `Call.transaction` falls back on when the BEEF does not carry one.
pub const Reader = struct {
    ctx: *anyopaque,
    read: *const fn (ctx: *anyopaque, a: Allocator, txid: [32]u8) anyerror!?Transaction,
};

/// What this topic took of a transaction: its live admit fact `overlay/admit/<topic>/<txid>`
/// ({outputsToAdmit, coinsToRetain, coinsRemoved}: output indices admitted, input indices retained
/// and removed).
pub const Admit = struct {
    outputs: []const u32 = &.{},
    retained: []const u32 = &.{},
    removed: []const u32 = &.{},
};

/// A topic's record of a transaction, read by topic and txid (`admitOf`): what `Call.admitted` reads.
pub const Admits = struct {
    ctx: *anyopaque,
    read: *const fn (ctx: *anyopaque, a: Allocator, topic: []const u8, txid: [32]u8) anyerror!?Admit,
};

/// What a topic judges: the BEEF's subject, the BEEF itself, the previous coins.
pub const Call = struct {
    arena: Allocator,
    topic: []const u8,
    txid: [32]u8,
    tx: Transaction,
    beef: Beef,
    previous_coins: []const u32,
    reader: ?Reader = null,
    admits: ?Admits = null,

    /// What this topic took of `txid`: its live admit fact, or null (never admitted, or rolled back).
    pub fn admitted(self: Call, txid: [32]u8) !?Admit {
        const r = self.admits orelse return null;
        return r.read(r.ctx, self.arena, self.topic, txid);
    }

    /// A transaction by txid: carried raw in the BEEF, else one this instance holds (its
    /// `chain/tx/<txid>`), else null.
    pub fn transaction(self: Call, txid: [32]u8) !?Transaction {
        if (self.beef.find(txid)) |e| if (e.tx) |t| return t;
        const r = self.reader orelse return null;
        return r.read(r.ctx, self.arena, txid);
    }

    /// The input sources this call cannot read (`transaction` null), each once, in input order:
    /// what a topic manager that cannot decide without them names (`missingParents`).
    pub fn lacking(self: Call) ![][32]u8 {
        var out: std.ArrayList([32]u8) = .empty;
        outer: for (self.tx.inputs) |in| {
            const t = in.previous_outpoint.txid.bytes;
            for (out.items) |x| if (eql(u8, &x, &t)) continue :outer;
            if ((try self.transaction(t)) != null) continue;
            try out.append(self.arena, t);
        }
        return out.items;
    }

    /// The output an input spends, when its source transaction is readable.
    pub fn sourceOutput(self: Call, input_index: usize) !?Output {
        if (input_index >= self.tx.inputs.len) return null;
        const in = self.tx.inputs[input_index];
        const src = (try self.transaction(in.previous_outpoint.txid.bytes)) orelse return null;
        if (in.previous_outpoint.index >= src.outputs.len) return null;
        return src.outputs[in.previous_outpoint.index];
    }
};

/// A topic manager's metadata (BRC-22/24's listing entry). `name` null: the topic's name.
pub const Metadata = struct {
    name: ?[]const u8 = null,
    short_description: []const u8 = "",
    icon_url: ?[]const u8 = null,
    version: ?[]const u8 = null,
    information_url: ?[]const u8 = null,
};

/// The error a topic manager that cannot decide fails with.
pub const missing_parents = "MissingParents";

var needs_buf: std.ArrayList([32]u8) = .empty;

/// Fail the call as unable to judge: `needs` the input sources it could not read (all of them).
pub fn missingParents(needs: []const [32]u8) error{MissingParents} {
    needs_buf.clearRetainingCapacity();
    needs_buf.appendSlice(std.heap.page_allocator, needs) catch {};
    return error.MissingParents;
}

/// The error text of a call that failed with `MissingParents`: `MissingParents: <hex>,<hex>…`.
pub fn missingText(a: Allocator, needs: []const [32]u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, missing_parents ++ ": ");
    for (needs, 0..) |n, i| {
        if (i > 0) try out.append(a, ',');
        try out.appendSlice(a, &hdr.toHex(n));
    }
    return out.items;
}

/// The transactions a failed call's error text names as missing parents (`MissingParents: <hex>,…`
/// anywhere in it, as the kernel prefixes it: `call <app>.<program>.identify: MissingParents: …`),
/// or null when the error is another.
pub fn needsOf(a: Allocator, text: []const u8) !?[][32]u8 {
    const tag = missing_parents ++ ": ";
    const at = std.mem.indexOf(u8, text, tag) orelse return null;
    var rest = std.mem.trim(u8, text[at + tag.len ..], " \r\n");
    var out: std.ArrayList([32]u8) = .empty;
    while (rest.len > 0) {
        const end = std.mem.indexOfScalar(u8, rest, ',') orelse rest.len;
        const h = std.mem.trim(u8, rest[0..end], " ");
        try out.append(a, hdr.fromHex(h) catch return null);
        rest = if (end < rest.len) rest[end + 1 ..] else "";
    }
    if (out.items.len == 0) return null;
    return out.items;
}

// ---------------------------------------------------------------- values

/// The SDK's dag-cbor value as the chain package's (by its bytes).
pub fn toChain(a: Allocator, v: Value) !c.cbor.Value {
    return c.cbor.decode(a, try cbor.encode(a, v));
}

/// A BEEF object parsed. error.NotAnObject: not one.
pub fn parsedObject(a: Allocator, object: Value) !Beef {
    return c.record.parseObject(a, toChain(a, object) catch return error.NotAnObject);
}

/// A list of unsigned 32-bit integers (absent: empty). error.BadArgs: anything else.
pub fn uintList(a: Allocator, v: ?Value) ![]u32 {
    const x = v orelse return &.{};
    if (x == .null) return &.{};
    if (x != .array) return error.BadArgs;
    const out = try a.alloc(u32, x.array.len);
    for (x.array, out) |it, *o| o.* = std.math.cast(u32, Value.intOf(it) orelse return error.BadArgs) orelse return error.BadArgs;
    return out;
}

pub fn uintValues(a: Allocator, xs: []const u32) !Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = cbor.int(x);
    return .{ .array = out };
}

/// The transaction of the instance's `chain/tx/<txid>` (its first statement: the transaction's
/// bytes), or null.
pub fn followed(cx: anytype, a: Allocator, txid: [32]u8) !?Transaction {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(try std.fmt.allocPrint(a, "chain/tx/{s}", .{&hdr.toHex(txid)})));
    const rows = try cx.facts(q.value());
    if (rows != .array) return null;
    for (rows.array) |r| {
        const raw = Value.bytesOf(r.get("record")) orelse continue;
        return try Transaction.parse(a, raw);
    }
    return null;
}

/// The live admit fact of `txid` in `topic` (`overlay/admit/<topic>/<txid hex>`, its latest version
/// when that is not the zero hash), or null.
pub fn admitOf(cx: anytype, a: Allocator, topic: []const u8, txid: [32]u8) !?Admit {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(try std.fmt.allocPrint(a, "overlay/admit/{s}/{s}", .{ topic, &hdr.toHex(txid) })));
    try q.put("latest", .{ .bool = true });
    const rows = try cx.facts(q.value());
    if (rows != .array or rows.array.len == 0) return null;
    const row = rows.array[rows.array.len - 1];
    const id = sk.Id.fromValue(row.get("id")) orelse return null;
    if (id.isZero()) return null;
    const r = row.get("record") orelse return null;
    if (r == .null) return null;
    return .{
        .outputs = try uintList(a, r.get("outputsToAdmit")),
        .retained = try uintList(a, r.get("coinsToRetain")),
        .removed = try uintList(a, r.get("coinsRemoved")),
    };
}

fn admitsOf(cx: anytype) Admits {
    const C = @TypeOf(cx);
    const R = struct {
        fn read(p: *anyopaque, a: Allocator, topic: []const u8, txid: [32]u8) anyerror!?Admit {
            const k: C = @ptrCast(@alignCast(p));
            return admitOf(k, a, topic, txid);
        }
    };
    return .{ .ctx = @ptrCast(@constCast(cx)), .read = R.read };
}

fn readerOf(cx: anytype) Reader {
    const C = @TypeOf(cx);
    const R = struct {
        fn read(p: *anyopaque, a: Allocator, txid: [32]u8) anyerror!?Transaction {
            const k: C = @ptrCast(@alignCast(p));
            return followed(k, a, txid);
        }
    };
    return .{ .ctx = @ptrCast(@constCast(cx)), .read = R.read };
}

/// The call `identify`'s argument as a Call. error.BadArgs: not {topic, beef, previousCoins}.
pub fn callOf(cx: anytype, a: Allocator, arg: Value) !Call {
    const topic = Value.str(arg.get("topic")) orelse return error.BadArgs;
    const b = parsedObject(a, arg.get("beef") orelse return error.BadArgs) catch |e| return if (e == error.OutOfMemory) e else error.BadArgs;
    const txid = b.subject() orelse return error.BadArgs;
    const e = b.find(txid) orelse return error.BadArgs;
    return .{
        .arena = a,
        .topic = topic,
        .txid = txid,
        .tx = e.tx orelse return error.BadArgs,
        .beef = b,
        .previous_coins = try uintList(a, arg.get("previousCoins")),
        .reader = readerOf(cx),
        .admits = admitsOf(cx),
    };
}

/// One call of the topic program `Program` (its `identify`, its own `metadata` / `documentation`
/// or the defaults), over the context `cx` (an `*sk.Call`, or a test's). A `MissingParents` failure
/// is the error text `MissingParents: <hex>,…` (sk.report).
pub fn handle(cx: anytype, comptime Program: type, func: []const u8, arg: Value) !Value {
    const a = cx.a;
    if (eql(u8, func, "identify")) {
        const call = try callOf(cx, a, arg);
        const ins = Program.identify(a, call) catch |e| {
            if (e == error.MissingParents) return sk.report(try missingText(a, needs_buf.items));
            return e;
        };
        var m = cbor.MapBuilder.init(a);
        try m.put("outputsToAdmit", try uintValues(a, ins.outputs_to_admit));
        try m.put("coinsToRetain", try uintValues(a, ins.coins_to_retain));
        return m.value();
    }
    const topic = Value.str(arg.get("topic")) orelse return error.BadArgs;
    if (eql(u8, func, "metadata")) {
        const md: Metadata = if (@hasDecl(Program, "metadata")) try Program.metadata(a, topic) else .{};
        return metadataValue(a, topic, md);
    }
    if (eql(u8, func, "documentation")) {
        const d: []const u8 = if (@hasDecl(Program, "documentation")) try Program.documentation(a, topic) else "";
        var m = cbor.MapBuilder.init(a);
        try m.put("documentation", cbor.string(d));
        return m.value();
    }
    return error.UnknownFunction;
}

/// A listing entry {name, shortDescription, iconURL?, version?, informationURL?}.
pub fn metadataValue(a: Allocator, name: []const u8, md: anytype) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("name", cbor.string(md.name orelse name));
    try m.put("shortDescription", cbor.string(md.short_description));
    try m.put("iconURL", cbor.optStr(md.icon_url));
    try m.put("version", cbor.optStr(md.version));
    try m.put("informationURL", cbor.optStr(md.information_url));
    return m.value();
}

/// The program's entry: the call functions `identify`, `metadata`, `documentation` (sk.program).
pub fn program(comptime Program: type) u8 {
    const S = struct {
        fn identify(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "identify", arg);
        }
        fn metadata(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "metadata", arg);
        }
        fn documentation(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "documentation", arg);
        }
    };
    return sk.program(.{ .functions = .{ .identify = S.identify, .metadata = S.metadata, .documentation = S.documentation } });
}
