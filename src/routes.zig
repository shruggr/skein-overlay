//! The overlay's read rows (BRC-24 and the listings):
//!
//!   /overlay/lookup                    POST JSON {service, query} → the registered service's answer
//!                                      (`overlay.<program>.lookup`): an output-list, each output's
//!                                      BEEF added by the engine from `chain/tx/<txid>` (its latest
//!                                      statement), as JSON {type, outputs: [{beef, outputIndex,
//!                                      context?}]}; `x-aggregation: yes`: the compact form (the
//!                                      count, each [txid, index, context], then one BEEF of them all);
//!                                      a freeform answer as JSON {type, result}
//!   /overlay/listTopicManagers         {<topic>: {name, shortDescription, …}} over the registered topics
//!   /overlay/listLookupServiceProviders  the same over the registered services
//!   /overlay/getDocumentationForTopicManager?manager=<topic>              text/markdown
//!   /overlay/getDocumentationForLookupServiceProvider?lookupService=<s>   text/markdown
//!
//! A read writes nothing. Listings and documentation are the programs' own answers (their
//! `metadata` / `documentation` calls).
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const c = @import("chain");
const state = @import("state.zig");
const submit = @import("submit.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
const hdr = c.header;

/// overlay-express's error form: {status: "error", message}.
pub fn failure(a: Allocator, status: u16, message: []const u8) !Value {
    var out: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(.{ .status = "error", .message = message }, .{}, &out.writer);
    return submit.answer(a, status, "application/json", out.written());
}

/// A dag-cbor value as JSON (bytes as a number array).
fn writeJson(jw: *std.json.Stringify, v: Value) !void {
    switch (v) {
        .null => try jw.write(null),
        .bool => |b| try jw.write(b),
        .int => |n| try jw.write(n),
        .float => |f| try jw.write(f),
        .string => |s| try jw.write(s),
        .bytes => |b| {
            try jw.beginArray();
            for (b) |x| try jw.write(x);
            try jw.endArray();
        },
        .cid => |x| try jw.write(x),
        .array => |xs| {
            try jw.beginArray();
            for (xs) |x| try writeJson(jw, x);
            try jw.endArray();
        },
        .map => |es| {
            try jw.beginObject();
            for (es) |e| {
                try jw.objectField(e.key);
                try writeJson(jw, e.value);
            }
            try jw.endObject();
        },
    }
}

pub fn toJson(a: Allocator, v: Value) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try writeJson(&jw, v);
    return out.written();
}

/// Client JSON → dag-cbor: integers stay integers; a non-integral number is refused.
fn fromJson(a: Allocator, j: std.json.Value) !Value {
    return switch (j) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |i| cbor.int(i),
        .float, .number_string => error.NonIntegralNumber,
        .string => |s| cbor.string(s),
        .array => |arr| blk: {
            const out = try a.alloc(Value, arr.items.len);
            for (arr.items, out) |x, *o| o.* = try fromJson(a, x);
            break :blk .{ .array = out };
        },
        .object => |o| blk: {
            var m = cbor.MapBuilder.init(a);
            var it = o.iterator();
            while (it.next()) |e| try m.put(e.key_ptr.*, try fromJson(a, e.value_ptr.*));
            break :blk m.value();
        },
    };
}

/// A query parameter, percent-decoded; null when absent.
pub fn param(a: Allocator, query: []const u8, key: []const u8) !?[]const u8 {
    const q = if (std.mem.startsWith(u8, query, "?")) query[1..] else query;
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse kv.len;
        if (!eql(u8, kv[0..eq], key)) continue;
        const raw = if (eq < kv.len) kv[eq + 1 ..] else "";
        const out = try a.dupe(u8, raw);
        for (out) |*ch| if (ch.* == '+') {
            ch.* = ' ';
        };
        return std.Uri.percentDecodeInPlace(out);
    }
    return null;
}

// ---------------------------------------------------------------- lookup

/// A transaction's BEEF from its latest `chain/tx/<txid>`: the parsed BEEF; null when the instance
/// holds none (not followed, or the zero hash).
const Held = struct { beef: c.beef.Beef, wire: []const u8 };

fn beefOf(cx: anytype, txid: [32]u8) !?Held {
    const a = cx.a;
    const row = (try state.latest(cx, try state.txName(a, txid))) orelse return null;
    const rec = state.rowRecord(row) orelse return null;
    const b = state.parsedObject(a, rec) catch |e| return if (e == error.OutOfMemory) e else null;
    return .{ .beef = b, .wire = try state.wireOf(a, rec) };
}

pub fn lookup(cx: anytype, req: sk.Request) !Value {
    const a = cx.a;
    const j = std.json.parseFromSliceLeaky(std.json.Value, a, req.body, .{}) catch return failure(a, 400, "Invalid request: the body is not JSON");
    const service = if (j == .object) j.object.get("service") else null;
    const q = if (j == .object) j.object.get("query") else null;
    if (service == null or service.? != .string or q == null) return failure(a, 400, "Invalid request: body must contain \"service\" (string) and \"query\" fields");
    const name = service.?.string;
    const program = (try state.activeProgram(cx, state.lookupRegisteredPrefix(), name)) orelse
        return failure(a, 400, try std.fmt.allocPrint(a, "Lookup service not supported: {s}", .{name}));
    const query = fromJson(a, q.?) catch |e| return if (e == error.OutOfMemory) e else failure(a, 400, "the query has a non-integral number");
    var arg = cbor.MapBuilder.init(a);
    try arg.put("service", cbor.string(name));
    try arg.put("query", query);
    const ans = cx.call(try state.ref(a, program, "lookup"), arg.value()) catch |e| {
        if (e == error.OutOfMemory) return e;
        return failure(a, 400, sk.errorText(e));
    };
    const typ = Value.str(ans.get("type")) orelse return failure(a, 500, "the lookup service's answer names no type");
    if (!eql(u8, typ, "output-list")) {
        var m = cbor.MapBuilder.init(a);
        try m.put("type", cbor.string(typ));
        try m.put("result", ans.get("result") orelse .null);
        return submit.answer(a, 200, "application/json", try toJson(a, m.value()));
    }
    const outs = ans.get("outputs") orelse Value{ .array = &.{} };
    if (outs != .array) return failure(a, 500, "the lookup service's outputs are not a list");
    const Out = struct { txid: [32]u8, vout: u64, context: ?[]const u8, held: Held };
    const items = try a.alloc(Out, outs.array.len);
    for (outs.array, items) |o, *it| {
        const txid = hdr.fromHex(Value.str(o.get("txid")) orelse "") catch return failure(a, 500, "the lookup service named an output with no txid");
        const vout = std.math.cast(u64, Value.intOf(o.get("outputIndex")) orelse return failure(a, 500, "the lookup service named an output with no index")) orelse return failure(a, 500, "the lookup service named an output with no index");
        const b = (try beefOf(cx, txid)) orelse return failure(a, 500, try std.fmt.allocPrint(a, "UnknownTransaction: {s}", .{&state.hex(txid)}));
        it.* = .{ .txid = txid, .vout = vout, .context = Value.bytesOf(o.get("context")), .held = b };
    }
    if (!std.ascii.eqlIgnoreCase(sk.header(req.headers, "x-aggregation") orelse "", "yes")) {
        const vs = try a.alloc(Value, items.len);
        for (items, vs) |it, *v| {
            var m = cbor.MapBuilder.init(a);
            try m.put("beef", .{ .bytes = it.held.wire });
            try m.put("outputIndex", cbor.int(it.vout));
            if (it.context) |x| try m.put("context", .{ .bytes = x });
            v.* = m.value();
        }
        var m = cbor.MapBuilder.init(a);
        try m.put("type", cbor.string("output-list"));
        try m.put("outputs", .{ .array = vs });
        return submit.answer(a, 200, "application/json", try toJson(a, m.value()));
    }
    // The compact form (overlay-express): the count, each [txid, index, context], then one BEEF of them all.
    var out: std.ArrayList(u8) = .empty;
    try varint(a, &out, items.len);
    var all: std.ArrayList(c.beef.Beef) = .empty;
    for (items) |it| {
        var display = it.txid;
        std.mem.reverse(u8, &display);
        try out.appendSlice(a, &display);
        try varint(a, &out, it.vout);
        const ctx = it.context orelse "";
        try varint(a, &out, ctx.len);
        try out.appendSlice(a, ctx);
        try all.append(a, it.held.beef);
    }
    try out.appendSlice(a, try merged(a, all.items));
    return submit.answer(a, 200, "application/octet-stream", out.items);
}

/// A Bitcoin varint.
fn varint(a: Allocator, out: *std.ArrayList(u8), n: u64) !void {
    var buf: [9]u8 = undefined;
    const len: usize = if (n < 0xfd) blk: {
        buf[0] = @intCast(n);
        break :blk 1;
    } else if (n <= 0xffff) blk: {
        buf[0] = 0xfd;
        std.mem.writeInt(u16, buf[1..3], @intCast(n), .little);
        break :blk 3;
    } else if (n <= 0xffff_ffff) blk: {
        buf[0] = 0xfe;
        std.mem.writeInt(u32, buf[1..5], @intCast(n), .little);
        break :blk 5;
    } else blk: {
        buf[0] = 0xff;
        std.mem.writeInt(u64, buf[1..9], n, .little);
        break :blk 9;
    };
    try out.appendSlice(a, buf[0..len]);
}

/// One BEEF (V2) of several: each transaction once (one carried raw kept over one by txid alone),
/// each BUMP once, parents first.
pub fn merged(a: Allocator, beefs: []const c.beef.Beef) ![]u8 {
    var bumps: std.ArrayList(c.bsvz.spv.MerklePath) = .empty;
    var bump_bytes: std.ArrayList([]const u8) = .empty;
    var entries: std.ArrayList(c.beef.Entry) = .empty;
    for (beefs) |b| {
        const map = try a.alloc(usize, b.bumps.len);
        for (b.bumps, map) |*p, *m| {
            const bytes = p.bytes(a) catch return error.InvalidBeef;
            m.* = for (bump_bytes.items, 0..) |x, i| {
                if (eql(u8, x, bytes)) break i;
            } else blk: {
                try bumps.append(a, p.*);
                try bump_bytes.append(a, bytes);
                break :blk bumps.items.len - 1;
            };
        }
        for (b.entries) |e| {
            var x = e;
            if (x.bump) |i| x.bump = map[i];
            const at = for (entries.items, 0..) |y, i| {
                if (eql(u8, &y.txid, &x.txid)) break i;
            } else null;
            if (at) |i| {
                if (entries.items[i].raw == null and x.raw != null) entries.items[i] = x;
            } else try entries.append(a, x);
        }
    }
    const one: c.beef.Beef = .{ .version = c.beef.V2, .bumps = bumps.items, .entries = entries.items };
    return c.beef.serialize(a, try c.beef.sorted(a, one));
}

// ---------------------------------------------------------------- listings and documentation

pub const Kind = enum { topic, lookup };

fn prefixOf(k: Kind) []const u8 {
    return switch (k) {
        .topic => state.topicRegisteredPrefix(),
        .lookup => state.lookupRegisteredPrefix(),
    };
}

fn describeArg(a: Allocator, k: Kind, name: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put(if (k == .topic) "topic" else "service", cbor.string(name));
    return m.value();
}

/// `listTopicManagers` / `listLookupServiceProviders`: each registered name's metadata.
pub fn listing(cx: anytype, k: Kind) !Value {
    const a = cx.a;
    var m = cbor.MapBuilder.init(a);
    for (try state.registrations(cx, prefixOf(k), true)) |r| {
        const md = cx.call(try state.ref(a, r.program, "metadata"), try describeArg(a, k, r.name)) catch |e| {
            if (e == error.OutOfMemory) return e;
            return failure(a, 500, sk.errorText(e));
        };
        var f = cbor.MapBuilder.init(a);
        try f.put("name", cbor.string(Value.str(md.get("name")) orelse r.name));
        try f.put("shortDescription", cbor.string(Value.str(md.get("shortDescription")) orelse ""));
        for ([_][]const u8{ "iconURL", "version", "informationURL" }) |key| try f.put(key, cbor.optStr(Value.str(md.get(key))));
        try m.put(r.name, f.value());
    }
    return submit.answer(a, 200, "application/json", try toJson(a, m.value()));
}

/// `getDocumentationForTopicManager?manager=` / `getDocumentationForLookupServiceProvider?lookupService=`.
pub fn documentation(cx: anytype, k: Kind, req: sk.Request) !Value {
    const a = cx.a;
    const name = (try param(a, req.query, if (k == .topic) "manager" else "lookupService")) orelse "";
    const what = if (k == .topic) "Topic manager" else "Lookup service";
    const program = (try state.activeProgram(cx, prefixOf(k), name)) orelse return failure(a, 400, try std.fmt.allocPrint(a, "{s} not found: {s}", .{ what, name }));
    const d = cx.call(try state.ref(a, program, "documentation"), try describeArg(a, k, name)) catch |e| {
        if (e == error.OutOfMemory) return e;
        return failure(a, 500, sk.errorText(e));
    };
    return submit.answer(a, 200, "text/markdown", Value.str(d.get("documentation")) orelse "");
}
