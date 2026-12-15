//! The registrations: request rows `/overlay/register`, `/overlay/deregister`,
//! `/overlay/registerLookup`, `/overlay/deregisterLookup` (role root, the door `kernel.brc104`), the
//! body dag-cbor `{topic, program}` / `{topic}` / `{service, program}` / `{service}` (no BEEF). The
//! handler states the registration fact when the set changes (topics.zig, lookups.zig) and answers
//! `{fn, result: {topic | service, active}}` (200) or `{fn, error: {code: "bad-args", message}}` (400),
//! dag-cbor.
const std = @import("std");
const cbor = @import("cbor");
const app = @import("app");
const state = @import("state.zig");
const topics = @import("topics.zig");
const lookups = @import("lookups.zig");
const submit = @import("submit.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const Func = enum { register, deregister, registerLookup, deregisterLookup };

/// The handler of `func` over the request's body: its answer {status, type, body}.
pub fn handle(cx: anytype, func: Func, body: []const u8) !Value {
    const a = cx.a;
    const decoded = cbor.decode(a, body) catch Value.null;
    const args: Value = if (decoded == .map) decoded else .{ .map = &.{} };
    const programs = (try app.manifestOf(cx, state.APP)).get("programs") orelse Value{ .map = &.{} };
    const change: topics.Change = switch (func) {
        .register => try topics.register(cx, args, programs),
        .deregister => try topics.deregister(cx, args),
        .registerLookup => as(try lookups.register(cx, args, programs)),
        .deregisterLookup => as(try lookups.deregister(cx, args)),
    };
    var m = cbor.MapBuilder.init(a);
    try m.put("fn", cbor.string(@tagName(func)));
    switch (change) {
        .refused => |why| {
            var e = cbor.MapBuilder.init(a);
            try e.put("code", cbor.string("bad-args"));
            try e.put("message", cbor.string(why));
            try m.put("error", e.value());
            return submit.answer(a, 400, "application/cbor", try cbor.encode(a, m.value()));
        },
        .done => |d| {
            if (d.fact) |f| _ = try cx.state(f);
            try m.put("result", d.answer);
            return submit.answer(a, 200, "application/cbor", try cbor.encode(a, m.value()));
        },
    }
}

fn as(x: lookups.Change) topics.Change {
    return switch (x) {
        .refused => |r| .{ .refused = r },
        .done => |d| .{ .done = .{ .fact = d.fact, .answer = d.answer } },
    };
}
