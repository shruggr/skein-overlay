//! Registered lookup services: the services this node hosts. A service is hosted ONLY when root's
//! `registerLookup` request registered it; `deregisterLookup` ends it. The set is the facts
//!
//!   overlay/lookup/registered/<service>  {active: true | false, program}
//!
//! stated by the step that changes it; `program` the lookup service that answers it, as
//! `<app>.<program>`: a program of any installed app.
//! Every registered service is called for every topic event (calls.zig). Both are idempotent; a
//! refusal states nothing.
const std = @import("std");
const cbor = @import("cbor");
const state = @import("state.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const Change = union(enum) {
    refused: []const u8,
    done: struct { fact: ?Value, answer: Value },
};

fn answerOf(a: Allocator, service: []const u8, active: bool) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("service", cbor.string(service));
    try m.put("active", .{ .bool = active });
    return m.value();
}

fn refused(a: Allocator, comptime fmt: []const u8, args: anytype) !Change {
    return .{ .refused = try std.fmt.allocPrint(a, fmt, args) };
}

/// The fact `overlay/lookup/registered/<service>` {active, program}.
pub fn registeredFact(a: Allocator, service: []const u8, active: bool, program: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try state.lookupRegisteredName(a, service)));
    try m.put("active", .{ .bool = active });
    try m.put("program", cbor.string(program));
    return m.value();
}

/// `registerLookup {service, program}`: `program` is `<app>.<program>`, a program of an installed
/// app (state.programRefusal). Refused: any other argument, no service or program, an empty
/// service, a program that is not `<app>.<program>` of an installed app whose manifest lists it, a
/// service registered already with another program (deregisterLookup it first).
pub fn register(cx: anytype, args: Value) !Change {
    const a = cx.a;
    if (args == .map) for (args.map) |e| {
        if (!eql(u8, e.key, "service") and !eql(u8, e.key, "program")) return refused(a, "registerLookup: unknown argument {s}: want {{service, program}}", .{e.key});
    };
    const service = Value.str(args.get("service")) orelse return refused(a, "registerLookup: want {{service, program}}", .{});
    const program = Value.str(args.get("program")) orelse return refused(a, "registerLookup: want {{service, program}}", .{});
    if (service.len == 0) return refused(a, "registerLookup: the service is empty", .{});
    if (try state.programRefusal(cx, program)) |why| return refused(a, "registerLookup: {s}", .{why});
    if (try state.activeProgram(cx, state.lookupRegisteredPrefix(), service)) |p| {
        if (!eql(u8, p, program)) return refused(a, "registerLookup: {s} is registered with program {s}: deregisterLookup it first", .{ service, p });
        return .{ .done = .{ .fact = null, .answer = try answerOf(a, service, true) } };
    }
    return .{ .done = .{ .fact = try registeredFact(a, service, true, program), .answer = try answerOf(a, service, true) } };
}

/// `deregisterLookup {service}`. Not registered: nothing changes.
pub fn deregister(cx: anytype, args: Value) !Change {
    const a = cx.a;
    const service = Value.str(args.get("service")) orelse return refused(a, "deregisterLookup: want {{service}}", .{});
    const p = (try state.activeProgram(cx, state.lookupRegisteredPrefix(), service)) orelse return .{ .done = .{ .fact = null, .answer = try answerOf(a, service, false) } };
    return .{ .done = .{ .fact = try registeredFact(a, service, false, p), .answer = try answerOf(a, service, false) } };
}
