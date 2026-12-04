//! ls_demo: an example lookup service (issues #36, #50) that keeps its own index through the hooks,
//! as its own FACTS (skein next, the overlay on facts, OV-2: no maps, no head). Names under the app's
//! name; txids hex (display order); vouts 10 digits; the script hash the sha256 of the locking script,
//! hex as written (not reversed):
//!
//!   <app>/demo/<t>/<txid>.<v10>                  {state: admitted | spent | reverted, script: <sha256 hex>, spentBy?}
//!       what it was told of the output in topic t (`spentBy` the spender's txid, with `spent`)
//!   <app>/demo/script/<sha256 hex>/<t>/<txid>.<v10>   {state}
//!       the same output by its script (the second lookup is a second fact)
//!
//! `admitted` says a topic's admitted outputs are admitted (unspent), `spent` says one is spent
//! (naming its spender), `rejected` says a rejected transaction's outputs are reverted and gives back
//! the ones it had spent (admitted again). Queries (JSON on the wire, dag-cbor here), answered from
//! these facts alone (the latest of each name):
//!   {topic}                             every unspent output admitted into the topic
//!   {scriptHash (hex sha256 of the locking script), topic?}   unspent outputs with that script
//!   {txid (hex), outputIndex, topic}    that output, if admitted and unspent
//! Spent outputs too with `includeSpent: true`. Answers are output-lists: the unspent first, then the
//! spent, each in the order their facts were raised.
//!
//! And, for the tests (0.27.0: a lookup raises its own events, `Service.emit`, in its hook's execution):
//!   <app>/demo/output/<txid>.<vout>   {state: "admitted"} at `admitted`;
//!                                     {state: "spent", spentBy, sawAdmitted} at `spent` —
//!                                     `sawAdmitted` whether its own `admitted` fact for the output was
//!                                     readable then (`Service.latest`; skein 0.8.0: also when raised
//!                                     earlier in the same step); {state: "reverted"} at `rejected`.
const std = @import("std");
const c = @import("chain");
const lookup = @import("lookup");

const Value = c.cbor.Value;
const Entry = c.cbor.Entry;
const Allocator = std.mem.Allocator;
const Service = lookup.Service;
const hdr = c.header;

pub const spec: lookup.Spec = .{
    .answer = answer,
    .admitted = admitted,
    .spent = spent,
    .rejected = rejected,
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
fn topicPrefix(a: Allocator, svc: *Service, topic: []const u8) ![]const u8 {
    try checkTopic(topic);
    return std.fmt.allocPrint(a, "{s}/demo/{s}/", .{ svc.app, topic });
}

/// `<app>/demo/<t>/<txid>.<v10>`.
fn outputName(a: Allocator, svc: *Service, topic: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}{s}.{d:0>10}", .{ try topicPrefix(a, svc, topic), &hdr.toHex(txid), vout });
}

/// `<app>/demo/script/<sh>/` (and `<t>/` when a topic is named).
fn scriptPrefix(a: Allocator, svc: *Service, sh: []const u8, topic: ?[]const u8) ![]const u8 {
    if (topic) |t| {
        try checkTopic(t);
        return std.fmt.allocPrint(a, "{s}/demo/script/{s}/{s}/", .{ svc.app, sh, t });
    }
    return std.fmt.allocPrint(a, "{s}/demo/script/{s}/", .{ svc.app, sh });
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
    return std.meta.stringToEnum(State, v.getText("state") orelse return error.BadIndex) orelse error.BadIndex;
}

/// The two facts of an output in topic t: by topic (with its script and spender) and by script.
fn put(a: Allocator, svc: *Service, topic: []const u8, txid: [32]u8, vout: u32, sh: []const u8, state: State, spent_by: ?[32]u8) !void {
    var es: std.ArrayList(Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "event", .value = .{ .text = try outputName(a, svc, topic, txid, vout) } },
        .{ .key = "state", .value = .{ .text = @tagName(state) } },
        .{ .key = "script", .value = .{ .text = sh } },
    });
    if (spent_by) |by| try es.append(a, .{ .key = "spentBy", .value = .{ .text = try a.dupe(u8, &hdr.toHex(by)) } });
    try svc.emit(.{ .map = es.items });
    try svc.emit(.{ .map = try a.dupe(Entry, &.{
        .{ .key = "event", .value = .{ .text = try std.fmt.allocPrint(a, "{s}{s}.{d:0>10}", .{ try scriptPrefix(a, svc, sh, topic), &hdr.toHex(txid), vout }) } },
        .{ .key = "state", .value = .{ .text = @tagName(state) } },
    }) });
}

/// Its test fact's name: `<app>/demo/output/<txid hex>.<vout>`.
fn factName(a: Allocator, svc: *Service, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/demo/output/{s}.{d}", .{ svc.app, &hdr.toHex(txid), vout });
}

fn fact(a: Allocator, svc: *Service, txid: [32]u8, vout: u32, fields: []const Entry) !void {
    try svc.emit(.{ .map = try std.mem.concat(a, Entry, &.{ &.{.{ .key = "event", .value = .{ .text = try factName(a, svc, txid, vout) } }}, fields }) });
}

fn admitted(a: Allocator, svc: *Service, topic: []const u8, tx: lookup.Tx, outputs_to_admit: []const u32, _: []const u32) anyerror!void {
    try checkTopic(topic);
    for (outputs_to_admit) |vout| {
        if (vout >= tx.tx.outputs.len) return error.BadArgs;
        const sh = std.fmt.bytesToHex(scriptHash(tx.tx.outputs[vout].locking_script.bytes), .lower);
        try put(a, svc, topic, tx.txid, vout, try a.dupe(u8, &sh), .admitted, null);
        try fact(a, svc, tx.txid, vout, &.{.{ .key = "state", .value = .{ .text = "admitted" } }});
    }
}

fn spent(a: Allocator, svc: *Service, topic: []const u8, outpoint: lookup.Outpoint, spending: lookup.Tx) anyerror!void {
    const was = (try svc.latest(try outputName(a, svc, topic, outpoint.txid, outpoint.vout))) orelse return; // not one it was told of
    if (try stateOf(was) == .reverted) return;
    const sh = was.getText("script") orelse return error.BadIndex;
    try put(a, svc, topic, outpoint.txid, outpoint.vout, sh, .spent, spending.txid);
    const saw = if (try svc.latest(try factName(a, svc, outpoint.txid, outpoint.vout))) |r| std.mem.eql(u8, r.getText("state") orelse "", "admitted") else false;
    try fact(a, svc, outpoint.txid, outpoint.vout, &.{
        .{ .key = "state", .value = .{ .text = "spent" } },
        .{ .key = "spentBy", .value = .{ .text = try a.dupe(u8, &hdr.toHex(spending.txid)) } },
        .{ .key = "sawAdmitted", .value = .{ .boolean = saw } },
    });
}

fn rejected(a: Allocator, svc: *Service, topic: []const u8, tx: lookup.Tx) anyerror!void {
    // Its outputs are reverted.
    for (0..tx.tx.outputs.len) |i| {
        const vout: u32 = @intCast(i);
        const was = (try svc.latest(try outputName(a, svc, topic, tx.txid, vout))) orelse continue;
        if (try stateOf(was) == .reverted) continue;
        try put(a, svc, topic, tx.txid, vout, was.getText("script") orelse return error.BadIndex, .reverted, null);
        try fact(a, svc, tx.txid, vout, &.{.{ .key = "state", .value = .{ .text = "reverted" } }});
    }
    // What it spent is unspent again — 0.26.0: only the coins the engine gives back (`givenBack`);
    // one another admitted transaction consumes stays spent. Only an output this transaction spent
    // (its fact's `spentBy`).
    for (tx.tx.inputs, 0..) |in, i| {
        if (svc.given_back) |gb| if (std.mem.indexOfScalar(u32, gb, @intCast(i)) == null) continue;
        const prev = in.previous_outpoint;
        const was = (try svc.latest(try outputName(a, svc, topic, prev.txid.bytes, prev.index))) orelse continue;
        if (try stateOf(was) != .spent) continue;
        if (!std.mem.eql(u8, was.getText("spentBy") orelse "", &hdr.toHex(tx.txid))) continue;
        try put(a, svc, topic, prev.txid.bytes, prev.index, was.getText("script") orelse return error.BadIndex, .admitted, null);
        try fact(a, svc, prev.txid.bytes, prev.index, &.{.{ .key = "state", .value = .{ .text = "admitted" } }});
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

pub fn answer(a: Allocator, svc: *Service, _: *lookup.Chain, query: Value) anyerror!lookup.Answer {
    if (!std.mem.eql(u8, svc.name, "ls_demo")) return error.UnknownService;
    if (query != .map) return error.BadQuery;
    const include_spent = query.getBool("includeSpent") orelse false;
    const t = query.getText("topic");
    if (query.getText("scriptHash")) |hex| {
        var hash: [32]u8 = undefined;
        if (hex.len != 64) return error.BadQuery;
        _ = std.fmt.hexToBytes(&hash, hex) catch return error.BadQuery;
        const sh = std.fmt.bytesToHex(hash, .lower);
        const prefix = try scriptPrefix(a, svc, &sh, t);
        return .{ .output_list = try listed(a, try svc.latestUnder(prefix), prefix.len, t == null, include_spent) };
    }
    const topic = t orelse return error.BadQuery;
    if (query.getText("txid")) |hex| {
        const txid = hdr.fromHex(hex) catch return error.BadQuery;
        const vout = query.getUint("outputIndex") orelse return error.BadQuery;
        if (vout > std.math.maxInt(u32)) return error.BadQuery;
        const v = (try svc.latest(try outputName(a, svc, topic, txid, @intCast(vout)))) orelse return .{ .output_list = &.{} };
        switch (try stateOf(v)) {
            .admitted => {},
            .spent => if (!include_spent) return .{ .output_list = &.{} },
            .reverted => return .{ .output_list = &.{} },
        }
        return .{ .output_list = try a.dupe(lookup.Output, &.{.{ .txid = txid, .vout = @intCast(vout) }}) };
    }
    const prefix = try topicPrefix(a, svc, topic);
    return .{ .output_list = try listed(a, try svc.latestUnder(prefix), prefix.len, false, include_spent) };
}

pub fn metadata(_: Allocator, _: []const u8) anyerror!lookup.Metadata {
    return .{ .short_description = "Example index of tm_demo tokens: by topic, by script hash, or by outpoint." };
}

pub fn documentation(_: Allocator, _: []const u8) anyerror![]const u8 {
    return
    \\# ls_demo
    \\
    \\An example lookup service. It indexes the outputs its topics admit, through the
    \\`admitted`, `spent` and `rejected` hooks, and answers output-lists. Queries:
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
    return lookup.main(spec);
}
