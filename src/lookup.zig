//! The lookup contract (BRC-24 LookupService): a lookup service is a program of any installed app,
//! named by root's registration as `<app>.<program>` (`/overlay/registerLookup {service, program}`).
//! The engine CALLS it (`<app>.<program>.<fn>`), each registered service for every topic event, the
//! topic a field, in the engine's own step — what the service states lands with that step, under its
//! OWN app's name (the program names its app where a name needs one):
//!
//!   outputAdmittedByTopic  {service, topic, txid (hex), outputIndex, beef: <the BEEF object>}
//!   outputSpent            {service, topic, txid (hex), outputIndex, spendingTxid (hex), inputIndex,
//!                           beef: <the spender's BEEF object>}
//!   transactionRolledBack  {service, topic, txid (hex), outputs: [output index admitted],
//!                           givenBack: [{txid (hex), outputIndex}]}  (the coins the topic holds again)
//!
//! each answered `{}`. A restored transaction (a proof after a rollback) is told as an admission
//! again: `outputAdmittedByTopic` per output, `outputSpent` per previous coin. The service answers
//! queries in a read (it writes nothing there):
//!
//!   lookup                 {service, query} (the client's JSON as dag-cbor)
//!                          → {type: "output-list", outputs: [{txid (hex), outputIndex, context?: bytes}]}
//!                          | {type: "freeform", result}
//!   metadata               {service} → {name, shortDescription, iconURL?, version?, informationURL?}
//!   documentation          {service} → {documentation: <markdown>}
//!
//! The engine adds each output's BEEF (the chain app's `chain/tx/<txid>`) to an output-list.
//!
//! A program is `pub fn main() u8 { return lookup.program(@This()); }` with `pub const spec:
//! lookup.Spec` and, when it has its own, `metadata(a, service)` and `documentation(a, service)`.
//! Its storage is its own facts: `Service.state`, `latest`, `latestUnder`. `handle` is the same
//! dispatch over any context (the tests call it natively).
//!
//! This file is the module `lookup` of the skein-overlay package (`@import("lookup")`).
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const c = @import("chain");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const hdr = c.header;
pub const Transaction = c.bsvz.transaction.Transaction;
pub const Beef = c.beef.Beef;

pub const Outpoint = struct { txid: [32]u8, vout: u32 };
pub const Output = struct { txid: [32]u8, vout: u32, context: ?[]const u8 = null };

pub const Answer = union(enum) {
    output_list: []const Output,
    freeform: Value,
};

/// `outputAdmittedByTopic`: the output, its transaction and the BEEF it came in.
pub const Admitted = struct { topic: []const u8, txid: [32]u8, vout: u32, tx: Transaction, beef: Beef };
/// `outputSpent`: the coin, and the transaction spending it (its input) and its BEEF.
pub const Spent = struct { topic: []const u8, txid: [32]u8, vout: u32, spending_txid: [32]u8, input_index: u32, spending: Transaction, beef: Beef };
/// `transactionRolledBack`: the transaction, the outputs it had admitted, the coins given back.
pub const RolledBack = struct { topic: []const u8, txid: [32]u8, outputs: []const u32, given_back: []const Outpoint };

/// What a service states and reads its facts with: the context of the call it runs in.
pub const Kernel = struct {
    ctx: *anyopaque,
    stateFn: *const fn (ctx: *anyopaque, fact: Value) anyerror!void,
    factsFn: *const fn (ctx: *anyopaque, query: Value) anyerror!Value,
};

/// A lookup service in one call: the name it was called as, its facts through the kernel.
pub const Service = struct {
    arena: Allocator,
    name: []const u8,
    kernel: Kernel,

    /// State a fact `{event: "<app>/…", …}` (the service's own app's name), landing with the engine's step.
    pub fn state(self: *Service, fact: Value) !void {
        return self.kernel.stateFn(self.kernel.ctx, fact);
    }

    /// The fact index read (`{name | prefix, after?, limit?, latest?}` → rows).
    pub fn facts(self: *Service, query: Value) !Value {
        return self.kernel.factsFn(self.kernel.ctx, query);
    }

    /// The latest record under exactly `name`, or null (none, or the zero hash).
    pub fn latest(self: *Service, name: []const u8) !?Value {
        var q = cbor.MapBuilder.init(self.arena);
        try q.put("name", cbor.string(name));
        try q.put("latest", .{ .bool = true });
        const got = try self.facts(q.value());
        if (got != .array or got.array.len == 0) return null;
        const r = got.array[got.array.len - 1].get("record") orelse return null;
        return if (r == .null) null else r;
    }

    pub const Row = struct { name: []const u8, record: Value };

    /// The latest record of every name `prefix` starts, in version order (the kernel's prefix read:
    /// each name's latest version, oldest first), not name order.
    pub fn latestUnder(self: *Service, prefix: []const u8) ![]const Row {
        var q = cbor.MapBuilder.init(self.arena);
        try q.put("prefix", cbor.string(prefix));
        try q.put("latest", .{ .bool = true });
        const got = try self.facts(q.value());
        if (got != .array) return error.BadFacts;
        var out: std.ArrayList(Row) = .empty;
        for (got.array) |r| {
            const rec = r.get("record") orelse continue;
            if (rec == .null) continue;
            try out.append(self.arena, .{ .name = Value.str(r.get("name")) orelse return error.BadFacts, .record = rec });
        }
        return out.items;
    }
};

/// A lookup service's metadata (BRC-24's listing entry). `name` null: the service's name.
pub const Metadata = struct {
    name: ?[]const u8 = null,
    short_description: []const u8 = "",
    icon_url: ?[]const u8 = null,
    version: ?[]const u8 = null,
    information_url: ?[]const u8 = null,
};

pub const Spec = struct {
    answer: *const fn (a: Allocator, svc: *Service, query: Value) anyerror!Answer,
    admitted: ?*const fn (a: Allocator, svc: *Service, ev: Admitted) anyerror!void = null,
    spent: ?*const fn (a: Allocator, svc: *Service, ev: Spent) anyerror!void = null,
    rolled_back: ?*const fn (a: Allocator, svc: *Service, ev: RolledBack) anyerror!void = null,
};

// ---------------------------------------------------------------- values

fn toChain(a: Allocator, v: Value) !c.cbor.Value {
    return c.cbor.decode(a, try cbor.encode(a, v));
}

/// A BEEF object parsed. error.BadArgs: not one.
fn beefOf(a: Allocator, v: ?Value) !Beef {
    const x = v orelse return error.BadArgs;
    return c.record.parseObject(a, toChain(a, x) catch return error.BadArgs) catch |e| if (e == error.OutOfMemory) e else error.BadArgs;
}

fn txOf(b: Beef, txid: [32]u8) !Transaction {
    const e = b.find(txid) orelse return error.BadArgs;
    return e.tx orelse error.BadArgs;
}

fn hexArg(arg: Value, key: []const u8) ![32]u8 {
    return hdr.fromHex(Value.str(arg.get(key)) orelse return error.BadArgs) catch error.BadArgs;
}

fn u32Arg(arg: Value, key: []const u8) !u32 {
    return std.math.cast(u32, Value.intOf(arg.get(key)) orelse return error.BadArgs) orelse error.BadArgs;
}

fn hexText(a: Allocator, txid: [32]u8) !Value {
    return cbor.string(try a.dupe(u8, &hdr.toHex(txid)));
}

/// An outpoint as the calls carry it: {txid (hex), outputIndex}.
pub fn outpointValue(a: Allocator, o: Outpoint) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("txid", try hexText(a, o.txid));
    try m.put("outputIndex", cbor.int(o.vout));
    return m.value();
}

fn kernelOf(cx: anytype) Kernel {
    const C = @TypeOf(cx);
    const K = struct {
        fn state(p: *anyopaque, fact: Value) anyerror!void {
            const k: C = @ptrCast(@alignCast(p));
            _ = try k.state(fact);
        }
        fn facts(p: *anyopaque, q: Value) anyerror!Value {
            const k: C = @ptrCast(@alignCast(p));
            return k.facts(q);
        }
    };
    return .{ .ctx = @ptrCast(@constCast(cx)), .stateFn = K.state, .factsFn = K.facts };
}

fn empty() Value {
    return .{ .map = &.{} };
}

/// The answer of `lookup` as the engine takes it.
pub fn answerValue(a: Allocator, ans: Answer) !Value {
    var m = cbor.MapBuilder.init(a);
    switch (ans) {
        .freeform => |v| {
            try m.put("type", cbor.string("freeform"));
            try m.put("result", v);
        },
        .output_list => |outs| {
            const items = try a.alloc(Value, outs.len);
            for (outs, items) |o, *it| {
                var e = cbor.MapBuilder.init(a);
                try e.put("txid", try hexText(a, o.txid));
                try e.put("outputIndex", cbor.int(o.vout));
                if (o.context) |x| try e.put("context", .{ .bytes = x });
                it.* = e.value();
            }
            try m.put("type", cbor.string("output-list"));
            try m.put("outputs", .{ .array = items });
        },
    }
    return m.value();
}

/// One call of the lookup program `Program` (its `spec`, its own `metadata` / `documentation` or the
/// defaults), over the context `cx` (an `*sk.Call`, or a test's).
pub fn handle(cx: anytype, comptime Program: type, func: []const u8, arg: Value) !Value {
    const a = cx.a;
    const spec: Spec = Program.spec;
    const service = Value.str(arg.get("service")) orelse return error.BadArgs;
    var svc: Service = .{ .arena = a, .name = service, .kernel = kernelOf(cx) };
    if (eql(u8, func, "lookup")) return answerValue(a, try spec.answer(a, &svc, arg.get("query") orelse .null));
    if (eql(u8, func, "outputAdmittedByTopic")) {
        const f = spec.admitted orelse return empty();
        const b = try beefOf(a, arg.get("beef"));
        const txid = try hexArg(arg, "txid");
        try f(a, &svc, .{ .topic = Value.str(arg.get("topic")) orelse return error.BadArgs, .txid = txid, .vout = try u32Arg(arg, "outputIndex"), .tx = try txOf(b, txid), .beef = b });
        return empty();
    }
    if (eql(u8, func, "outputSpent")) {
        const f = spec.spent orelse return empty();
        const b = try beefOf(a, arg.get("beef"));
        const by = try hexArg(arg, "spendingTxid");
        try f(a, &svc, .{
            .topic = Value.str(arg.get("topic")) orelse return error.BadArgs,
            .txid = try hexArg(arg, "txid"),
            .vout = try u32Arg(arg, "outputIndex"),
            .spending_txid = by,
            .input_index = try u32Arg(arg, "inputIndex"),
            .spending = try txOf(b, by),
            .beef = b,
        });
        return empty();
    }
    if (eql(u8, func, "transactionRolledBack")) {
        const f = spec.rolled_back orelse return empty();
        const outs = arg.get("outputs") orelse return error.BadArgs;
        const gb = arg.get("givenBack") orelse return error.BadArgs;
        if (outs != .array or gb != .array) return error.BadArgs;
        const outputs = try a.alloc(u32, outs.array.len);
        for (outs.array, outputs) |x, *o| o.* = std.math.cast(u32, Value.intOf(x) orelse return error.BadArgs) orelse return error.BadArgs;
        const given = try a.alloc(Outpoint, gb.array.len);
        for (gb.array, given) |x, *o| o.* = .{ .txid = try hexArg(x, "txid"), .vout = try u32Arg(x, "outputIndex") };
        try f(a, &svc, .{ .topic = Value.str(arg.get("topic")) orelse return error.BadArgs, .txid = try hexArg(arg, "txid"), .outputs = outputs, .given_back = given });
        return empty();
    }
    if (eql(u8, func, "metadata")) {
        const md: Metadata = if (@hasDecl(Program, "metadata")) try Program.metadata(a, service) else .{};
        var m = cbor.MapBuilder.init(a);
        try m.put("name", cbor.string(md.name orelse service));
        try m.put("shortDescription", cbor.string(md.short_description));
        try m.put("iconURL", cbor.optStr(md.icon_url));
        try m.put("version", cbor.optStr(md.version));
        try m.put("informationURL", cbor.optStr(md.information_url));
        return m.value();
    }
    if (eql(u8, func, "documentation")) {
        const d: []const u8 = if (@hasDecl(Program, "documentation")) try Program.documentation(a, service) else "";
        var m = cbor.MapBuilder.init(a);
        try m.put("documentation", cbor.string(d));
        return m.value();
    }
    return error.UnknownFunction;
}

/// The program's entry: the call functions (sk.program).
pub fn program(comptime Program: type) u8 {
    const S = struct {
        fn lookup(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "lookup", arg);
        }
        fn outputAdmittedByTopic(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "outputAdmittedByTopic", arg);
        }
        fn outputSpent(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "outputSpent", arg);
        }
        fn transactionRolledBack(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "transactionRolledBack", arg);
        }
        fn metadata(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "metadata", arg);
        }
        fn documentation(cx: *sk.Call, arg: Value) anyerror!Value {
            return handle(cx, Program, "documentation", arg);
        }
    };
    return sk.program(.{ .functions = .{
        .lookup = S.lookup,
        .outputAdmittedByTopic = S.outputAdmittedByTopic,
        .outputSpent = S.outputSpent,
        .transactionRolledBack = S.transactionRolledBack,
        .metadata = S.metadata,
        .documentation = S.documentation,
    } });
}
