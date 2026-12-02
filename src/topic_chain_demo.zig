//! tm_chain_demo (skein next, build C, CF4): an example topic manager with the dependency a token
//! has, and no token logic — so a topic that cannot judge a child before its parent is here (the
//! overlay's check refuses it, naming the parent; WP-O4) can be shown with what ships beside the engine.
//!
//! The rule, on one transaction:
//!   - it spends at least one output this topic admitted (its previous coins are not empty):
//!     every output admitted, the previous coins retained;
//!   - else it is a ROOT — its first output's locking script carries tm_demo's marker (the push
//!     "tm_demo" then OP_DROP, at least 1 satoshi: topic_demo.zig `isToken` on output 0): every
//!     output admitted;
//!   - else, when an input's source cannot be read here (the contract's `lacking()`: not held, not
//!     in the BEEF, or named unheld by the engine), it fails MissingParents
//!     naming them (the shape skein-mandala's color topic uses, src/color_topic.zig:55-66);
//!   - else nothing is admitted.
const std = @import("std");
const topic = @import("topic");
const demo = @import("topic_demo.zig");

/// Whether the transaction is a root: its first output carries tm_demo's marker.
pub fn isRoot(call: topic.Call) bool {
    if (call.tx.outputs.len == 0) return false;
    const o = call.tx.outputs[0];
    return demo.isToken(o.locking_script.bytes, o.satoshis);
}

pub fn identify(a: std.mem.Allocator, call: topic.Call) anyerror!topic.Instructions {
    const all = try a.alloc(u32, call.tx.outputs.len);
    for (all, 0..) |*o, i| o.* = @intCast(i);
    if (call.previous_coins.len > 0) return .{ .outputs_to_admit = all, .coins_to_retain = call.previous_coins };
    if (isRoot(call)) return .{ .outputs_to_admit = all };
    const lacking = try call.lacking();
    if (lacking.len > 0) return topic.missingParents(lacking);
    return .{};
}

pub fn metadata(_: std.mem.Allocator, _: []const u8) anyerror!topic.Metadata {
    return .{ .short_description = "Example chains: a root (its first output tm_demo's marker) and every transaction spending what the topic admitted; a child whose parent is not here cannot be judged yet." };
}

pub fn documentation(_: std.mem.Allocator, _: []const u8) anyerror![]const u8 {
    return
    \\# tm_chain_demo
    \\
    \\An example topic manager with a parent dependency. A root is a transaction whose first
    \\output carries tm_demo's marker (`"tm_demo"` `OP_DROP`, at least one satoshi): all its
    \\outputs are admitted. A transaction spending an output this topic admitted has all its
    \\outputs admitted and its previous coins retained. A transaction that is neither, one of whose
    \\inputs' sources cannot be read here, cannot be judged yet (MissingParents): the overlay
    \\refuses it, naming those sources, and records nothing; send its parents first, then send it
    \\again.
    \\
    ;
}

pub fn main() u8 {
    return topic.main(identify);
}
