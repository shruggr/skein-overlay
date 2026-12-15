//! tm_guest: the topic manager of the test app `guest` (an app other than the overlay, built on the
//! overlay's module `topic`). Every output carrying at least one satoshi is admitted; the coins it
//! spends are retained.
const std = @import("std");
const topic = @import("topic");

pub fn identify(a: std.mem.Allocator, call: topic.Call) anyerror!topic.Instructions {
    var admit: std.ArrayList(u32) = .empty;
    for (call.tx.outputs, 0..) |o, i| if (o.satoshis >= 1) try admit.append(a, @intCast(i));
    return .{ .outputs_to_admit = admit.items, .coins_to_retain = call.previous_coins };
}

pub fn metadata(_: std.mem.Allocator, _: []const u8) anyerror!topic.Metadata {
    return .{ .short_description = "The guest app's topic: every output with at least one satoshi." };
}

pub fn main() u8 {
    return topic.program(@This());
}
