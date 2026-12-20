//! ls_guest: the lookup service of the test app `guest` (an app other than the overlay, built on the
//! overlay's module `lookup`). Its facts are its OWN app's, under `guest` (what a callee states lands
//! under the callee's name):
//!
//!   guest/seen/<t>/<txid>.<v10>   {state: admitted | spent | reverted}
//!
//! The query `{topic}` answers the topic's outputs in state admitted, in version order (oldest first).
const std = @import("std");
const cbor = @import("cbor");
const c = @import("chain");
const lookup = @import("lookup");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const Service = lookup.Service;
const hdr = c.header;

/// The app the facts are stated under (this program's).
pub const APP = "guest";

pub const spec: lookup.Spec = .{
    .answer = answer,
    .admitted = admitted,
    .spent = spent,
    .rolled_back = rolledBack,
};

fn prefix(a: Allocator, topic: []const u8) ![]const u8 {
    if (topic.len == 0) return error.BadTopic;
    return std.fmt.allocPrint(a, "{s}/seen/{s}/", .{ APP, topic });
}

fn name(a: Allocator, topic: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}{s}.{d:0>10}", .{ try prefix(a, topic), &hdr.toHex(txid), vout });
}

fn put(a: Allocator, svc: *Service, topic: []const u8, txid: [32]u8, vout: u32, state: []const u8) !void {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try name(a, topic, txid, vout)));
    try m.put("state", cbor.string(state));
    try svc.state(m.value());
}

fn admitted(a: Allocator, svc: *Service, ev: lookup.Admitted) anyerror!void {
    try put(a, svc, ev.topic, ev.txid, ev.vout, "admitted");
}

fn spent(a: Allocator, svc: *Service, ev: lookup.Spent) anyerror!void {
    try put(a, svc, ev.topic, ev.txid, ev.vout, "spent");
}

fn rolledBack(a: Allocator, svc: *Service, ev: lookup.RolledBack) anyerror!void {
    for (ev.outputs) |v| try put(a, svc, ev.topic, ev.txid, v, "reverted");
    for (ev.given_back) |o| try put(a, svc, ev.topic, o.txid, o.vout, "admitted");
}

pub fn answer(a: Allocator, svc: *Service, query: Value) anyerror!lookup.Answer {
    const topic = Value.str(query.get("topic")) orelse return error.BadQuery;
    const p = try prefix(a, topic);
    var out: std.ArrayList(lookup.Output) = .empty;
    for (try svc.latestUnder(p)) |r| {
        if (!std.mem.eql(u8, Value.str(r.record.get("state")) orelse "", "admitted")) continue;
        const tail = r.name[p.len..];
        if (tail.len != 64 + 1 + 10 or tail[64] != '.') continue;
        const txid = hdr.fromHex(tail[0..64]) catch continue;
        const vout = std.fmt.parseInt(u32, tail[65..], 10) catch continue;
        try out.append(a, .{ .txid = txid, .vout = vout });
    }
    return .{ .output_list = out.items };
}

pub fn main() u8 {
    return lookup.program(@This());
}
