//! The engine's calls of the registered lookup services, in its own step (`c.call`): every registered
//! service (an active `overlay/lookup/registered/<service>`) for every topic event, the topic a field
//! (lookup.zig has the contract):
//!
//!   an output admitted         `outputAdmittedByTopic` {service, topic, txid, outputIndex, beef}
//!   a previous coin spent      `outputSpent` {service, topic, txid, outputIndex, spendingTxid,
//!                              inputIndex, beef}
//!   a transaction rolled back  `transactionRolledBack` {service, topic, txid, outputs, givenBack}
//!
//! A callee's error fails the engine's step.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const state = @import("state.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

fn hexValue(a: Allocator, txid: [32]u8) !Value {
    return cbor.string(try a.dupe(u8, &state.hex(txid)));
}

fn each(cx: anytype, func: []const u8, args: []const Value) !void {
    const a = cx.a;
    for (try state.registrations(cx, state.lookupRegisteredPrefix(), true)) |s| {
        const ref = try state.ref(a, s.program, func);
        for (args) |arg| {
            var m = cbor.MapBuilder.init(a);
            try m.put("service", cbor.string(s.name));
            for (arg.map) |e| try m.put(e.key, e.value);
            _ = cx.call(ref, m.value()) catch |e| {
                if (e == error.OutOfMemory) return e;
                return sk.report(try std.fmt.allocPrint(a, "lookup service {s}: {s}: {s}", .{ s.name, func, sk.errorText(e) }));
            };
        }
    }
}

/// A transaction the topic took (the subject `sub`, its BEEF object `beef`): each output admitted,
/// each previous coin spent (input indices).
pub fn admitted(cx: anytype, topic: []const u8, sub: anytype, outputs: []const u32, previous: []const u32, beef: Value) !void {
    const a = cx.a;
    var outs: std.ArrayList(Value) = .empty;
    for (outputs) |v| {
        var m = cbor.MapBuilder.init(a);
        try m.put("topic", cbor.string(topic));
        try m.put("txid", try hexValue(a, sub.txid));
        try m.put("outputIndex", cbor.int(v));
        try m.put("beef", beef);
        try outs.append(a, m.value());
    }
    try each(cx, "outputAdmittedByTopic", outs.items);
    var spends: std.ArrayList(Value) = .empty;
    for (previous) |i| {
        const op = sub.tx.inputs[i].previous_outpoint;
        var m = cbor.MapBuilder.init(a);
        try m.put("topic", cbor.string(topic));
        try m.put("txid", try hexValue(a, op.txid.bytes));
        try m.put("outputIndex", cbor.int(op.index));
        try m.put("spendingTxid", try hexValue(a, sub.txid));
        try m.put("inputIndex", cbor.int(i));
        try m.put("beef", beef);
        try spends.append(a, m.value());
    }
    try each(cx, "outputSpent", spends.items);
}

pub const Outpoint = struct { txid: [32]u8, vout: u32 };

/// A transaction the topic rolled back: the outputs it had admitted, the coins given back.
pub fn rolledBack(cx: anytype, topic: []const u8, txid: [32]u8, outputs: []const u32, given_back: []const Outpoint) !void {
    const a = cx.a;
    const gb = try a.alloc(Value, given_back.len);
    for (given_back, gb) |o, *x| {
        var m = cbor.MapBuilder.init(a);
        try m.put("txid", try hexValue(a, o.txid));
        try m.put("outputIndex", cbor.int(o.vout));
        x.* = m.value();
    }
    var m = cbor.MapBuilder.init(a);
    try m.put("topic", cbor.string(topic));
    try m.put("txid", try hexValue(a, txid));
    try m.put("outputs", try state.uintValues(a, outputs));
    try m.put("givenBack", .{ .array = gb });
    try each(cx, "transactionRolledBack", &.{m.value()});
}
