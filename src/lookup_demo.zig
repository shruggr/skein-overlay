//! ls_demo: an example lookup service that keeps its own index as its own FACTS, told by the
//! engine's calls. Names under the app's name (`overlay`); txids hex (display order); vouts 10 digits;
//! the script hash the sha256 of the locking script, hex as written (not reversed):
//!
//!   overlay/demo/<t>/<txid>.<v10>                  {state: admitted | spent | reverted, script: <sha256 hex>, spentBy?}
//!       what it was told of the output in topic t (`spentBy` the spender's txid, with `spent`)
//!   overlay/demo/script/<sha256 hex>/<t>/<txid>.<v10>   {state}
//!       the same output by its script (the second lookup is a second fact)
//!
//! `outputAdmittedByTopic` says an output is admitted (unspent), `outputSpent` says one is spent
//! (naming its spender), `transactionRolledBack` says a rolled-back transaction's outputs are reverted
//! and the coins given back are admitted again. Queries (JSON on the wire, dag-cbor here), answered
//! from these facts alone (the latest of each name):
//!   {topic}                             every unspent output admitted into the topic
//!   {scriptHash (hex sha256 of the locking script), topic?}   unspent outputs with that script
//!   {txid (hex), outputIndex, topic}    that output, if admitted and unspent
//! Spent outputs too with `includeSpent: true`. Answers are output-lists: the unspent first, then the
//! spent, each in version order (the kernel's prefix read: oldest first).
const std = @import("std");
const cbor = @import("cbor");
const c = @import("chain");
const lookup = @import("lookup");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const Service = lookup.Service;
const hdr = c.header;

/// The app the facts are stated under (this program's).
pub const APP = "overlay";

pub const spec: lookup.Spec = .{
    .answer = answer,
    .admitted = admitted,
    .spent = spent,
    .rolled_back = rolledBack,
};

const State = enum { admitted, spent, reverted };

fn scriptHash(script: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(script, &h, .{});
    return h;
}

fn checkTopic(topic: []const u8) !void {
    if (topic.len == 0) return error.BadTopic;
}

/// `<app>/demo/<t>/`: every output of topic t.
fn topicPrefix(a: Allocator, topic: []const u8) ![]const u8 {
    try checkTopic(topic);
    return std.fmt.allocPrint(a, "{s}/demo/{s}/", .{ APP, topic });
}

/// `<app>/demo/<t>/<txid>.<v10>`.
fn outputName(a: Allocator, topic: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}{s}.{d:0>10}", .{ try topicPrefix(a, topic), &hdr.toHex(txid), vout });
}

/// `<app>/demo/script/<sh>/` (and `<t>/` when a topic is named).
fn scriptPrefix(a: Allocator, sh: []const u8, topic: ?[]const u8) ![]const u8 {
    if (topic) |t| {
        try checkTopic(t);
        return std.fmt.allocPrint(a, "{s}/demo/script/{s}/{s}/", .{ APP, sh, t });
    }
    return std.fmt.allocPrint(a, "{s}/demo/script/{s}/", .{ APP, sh });
}

/// The outpoint a name ends with (`…/<txid hex>.<v10>`), or null (a name of another shape: a topic
/// whose own name runs on with `/`).
fn outpointOf(name: []const u8, prefix_len: usize, any_topic: bool) ?lookup.Outpoint {
    const tail_len = 64 + 1 + 10;
    if (name.len < prefix_len + tail_len) return null;
    if (!any_topic and name.len != prefix_len + tail_len) return null;
    if (any_topic and name.len > prefix_len + tail_len and name[name.len - tail_len - 1] != '/') return null;
    const tail = name[name.len - tail_len ..];
    if (tail[64] != '.') return null;
    const txid = hdr.fromHex(tail[0..64]) catch return null;
    for (tail[65..]) |ch| if (!std.ascii.isDigit(ch)) return null;
    return .{ .txid = txid, .vout = std.fmt.parseInt(u32, tail[65..], 10) catch return null };
}

fn stateOf(v: Value) !State {
    return std.meta.stringToEnum(State, Value.str(v.get("state")) orelse return error.BadIndex) orelse error.BadIndex;
}

/// The two facts of an output in topic t: by topic (with its script and spender) and by script.
fn put(a: Allocator, svc: *Service, topic: []const u8, txid: [32]u8, vout: u32, sh: []const u8, state: State, spent_by: ?[32]u8) !void {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try outputName(a, topic, txid, vout)));
    try m.put("state", cbor.string(@tagName(state)));
    try m.put("script", cbor.string(sh));
    if (spent_by) |by| try m.put("spentBy", cbor.string(try a.dupe(u8, &hdr.toHex(by))));
    try svc.state(m.value());
    var s2 = cbor.MapBuilder.init(a);
    try s2.put("event", cbor.string(try std.fmt.allocPrint(a, "{s}{s}.{d:0>10}", .{ try scriptPrefix(a, sh, topic), &hdr.toHex(txid), vout })));
    try s2.put("state", cbor.string(@tagName(state)));
    try svc.state(s2.value());
}

fn admitted(a: Allocator, svc: *Service, ev: lookup.Admitted) anyerror!void {
    try checkTopic(ev.topic);
    if (ev.vout >= ev.tx.outputs.len) return error.BadArgs;
    const sh = std.fmt.bytesToHex(scriptHash(ev.tx.outputs[ev.vout].locking_script.bytes), .lower);
    try put(a, svc, ev.topic, ev.txid, ev.vout, try a.dupe(u8, &sh), .admitted, null);
}

fn spent(a: Allocator, svc: *Service, ev: lookup.Spent) anyerror!void {
    const was = (try svc.latest(try outputName(a, ev.topic, ev.txid, ev.vout))) orelse return; // not one it was told of
    if (try stateOf(was) == .reverted) return;
    const sh = Value.str(was.get("script")) orelse return error.BadIndex;
    try put(a, svc, ev.topic, ev.txid, ev.vout, sh, .spent, ev.spending_txid);
}

fn rolledBack(a: Allocator, svc: *Service, ev: lookup.RolledBack) anyerror!void {
    // The outputs it admitted are reverted.
    for (ev.outputs) |vout| {
        const was = (try svc.latest(try outputName(a, ev.topic, ev.txid, vout))) orelse continue;
        if (try stateOf(was) == .reverted) continue;
        try put(a, svc, ev.topic, ev.txid, vout, Value.str(was.get("script")) orelse return error.BadIndex, .reverted, null);
    }
    // The coins given back are unspent again.
    for (ev.given_back) |o| {
        const was = (try svc.latest(try outputName(a, ev.topic, o.txid, o.vout))) orelse continue;
        if (try stateOf(was) != .spent) continue;
        try put(a, svc, ev.topic, o.txid, o.vout, Value.str(was.get("script")) orelse return error.BadIndex, .admitted, null);
    }
}

/// The outputs of `rows` (latest facts under a prefix `prefix_len` long) in state admitted, then (with
/// `include_spent`) spent.
fn listed(a: Allocator, rows: []const Service.Row, prefix_len: usize, any_topic: bool, include_spent: bool) ![]const lookup.Output {
    var out: std.ArrayList(lookup.Output) = .empty;
    for ([_]State{ .admitted, .spent }) |want| {
        if (want == .spent and !include_spent) continue;
        for (rows) |r| {
            const o = outpointOf(r.name, prefix_len, any_topic) orelse continue;
            if (try stateOf(r.record) != want) continue;
            try out.append(a, .{ .txid = o.txid, .vout = o.vout });
        }
    }
    return out.items;
}

pub fn answer(a: Allocator, svc: *Service, query: Value) anyerror!lookup.Answer {
    if (!std.mem.eql(u8, svc.name, "ls_demo")) return error.UnknownService;
    if (query != .map) return error.BadQuery;
    const ib = query.get("includeSpent");
    const include_spent = if (ib) |x| (x == .bool and x.bool) else false;
    const t = Value.str(query.get("topic"));
    if (Value.str(query.get("scriptHash"))) |hex| {
        var hash: [32]u8 = undefined;
        if (hex.len != 64) return error.BadQuery;
        _ = std.fmt.hexToBytes(&hash, hex) catch return error.BadQuery;
        const sh = std.fmt.bytesToHex(hash, .lower);
        const prefix = try scriptPrefix(a, &sh, t);
        return .{ .output_list = try listed(a, try svc.latestUnder(prefix), prefix.len, t == null, include_spent) };
    }
    const topic = t orelse return error.BadQuery;
    if (Value.str(query.get("txid"))) |hex| {
        const txid = hdr.fromHex(hex) catch return error.BadQuery;
        const vout = std.math.cast(u32, Value.intOf(query.get("outputIndex")) orelse return error.BadQuery) orelse return error.BadQuery;
        const v = (try svc.latest(try outputName(a, topic, txid, vout))) orelse return .{ .output_list = &.{} };
        switch (try stateOf(v)) {
            .admitted => {},
            .spent => if (!include_spent) return .{ .output_list = &.{} },
            .reverted => return .{ .output_list = &.{} },
        }
        return .{ .output_list = try a.dupe(lookup.Output, &.{.{ .txid = txid, .vout = vout }}) };
    }
    const prefix = try topicPrefix(a, topic);
    return .{ .output_list = try listed(a, try svc.latestUnder(prefix), prefix.len, false, include_spent) };
}

pub fn metadata(_: Allocator, _: []const u8) anyerror!lookup.Metadata {
    return .{ .short_description = "Example index of tm_demo tokens: by topic, by script hash, or by outpoint." };
}

pub fn documentation(_: Allocator, _: []const u8) anyerror![]const u8 {
    return
    \\# ls_demo
    \\
    \\An example lookup service. It indexes the outputs its topics admit, through the engine's
    \\`outputAdmittedByTopic`, `outputSpent` and `transactionRolledBack` calls, and answers
    \\output-lists. Queries:
    \\
    \\- `{"topic": "tm_demo"}`: every unspent output admitted into the topic
    \\- `{"scriptHash": "<hex sha256 of the locking script>", "topic"?: …}`: unspent outputs with that script
    \\- `{"txid": "<hex>", "outputIndex": n, "topic": "tm_demo"}`: that output, if admitted and unspent
    \\
    \\Add `"includeSpent": true` for spent outputs too.
    \\
    ;
}

pub fn main() u8 {
    return lookup.program(@This());
}
