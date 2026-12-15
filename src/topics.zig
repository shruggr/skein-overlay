//! Registered topics: the topics this node hosts. A topic is hosted ONLY when root's `register`
//! request registered it; `deregister` ends it. The set is the facts
//!
//!   overlay/topic/registered/<topic>  {active: true | false, program}
//!
//! stated by the step that changes it; `program` the topic manager that judges the topic, as
//! `<app>.<program>`: a program of any installed app. Both are idempotent: a topic registered already with the same program, or not
//! registered, changes nothing. A refusal states nothing.
const std = @import("std");
const cbor = @import("cbor");
const state = @import("state.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// What a register or deregister comes to: the fact to state (null: nothing changes) and the answer
/// `{topic, active}`; or why it is refused.
pub const Change = union(enum) {
    refused: []const u8,
    done: struct { fact: ?Value, answer: Value },
};

fn answerOf(a: Allocator, topic: []const u8, active: bool) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("topic", cbor.string(topic));
    try m.put("active", .{ .bool = active });
    return m.value();
}

fn refused(a: Allocator, comptime fmt: []const u8, args: anytype) !Change {
    return .{ .refused = try std.fmt.allocPrint(a, fmt, args) };
}

/// The fact `overlay/topic/registered/<topic>` {active, program}.
pub fn registeredFact(a: Allocator, topic: []const u8, active: bool, program: []const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("event", cbor.string(try state.topicRegisteredName(a, topic)));
    try m.put("active", .{ .bool = active });
    try m.put("program", cbor.string(program));
    return m.value();
}

/// `register {topic, program}`: `program` is `<app>.<program>`, a program of an installed app
/// (state.programRefusal). Refused: any other argument, no topic or program, an empty topic, a
/// program that is not `<app>.<program>` of an installed app whose manifest lists it, a topic
/// registered already with another program (deregister it first).
pub fn register(cx: anytype, args: Value) !Change {
    const a = cx.a;
    if (args == .map) for (args.map) |e| {
        if (!eql(u8, e.key, "topic") and !eql(u8, e.key, "program")) return refused(a, "register: unknown argument {s}: want {{topic, program}}", .{e.key});
    };
    const topic = Value.str(args.get("topic")) orelse return refused(a, "register: want {{topic, program}}", .{});
    const program = Value.str(args.get("program")) orelse return refused(a, "register: want {{topic, program}}", .{});
    if (topic.len == 0) return refused(a, "register: the topic is empty", .{});
    if (try state.programRefusal(cx, program)) |why| return refused(a, "register: {s}", .{why});
    if (try state.activeProgram(cx, state.topicRegisteredPrefix(), topic)) |p| {
        if (!eql(u8, p, program)) return refused(a, "register: {s} is registered with program {s}: deregister it first", .{ topic, p });
        return .{ .done = .{ .fact = null, .answer = try answerOf(a, topic, true) } };
    }
    return .{ .done = .{ .fact = try registeredFact(a, topic, true, program), .answer = try answerOf(a, topic, true) } };
}

/// `deregister {topic}`. Not registered: nothing changes.
pub fn deregister(cx: anytype, args: Value) !Change {
    const a = cx.a;
    const topic = Value.str(args.get("topic")) orelse return refused(a, "deregister: want {{topic}}", .{});
    const p = (try state.activeProgram(cx, state.topicRegisteredPrefix(), topic)) orelse return .{ .done = .{ .fact = null, .answer = try answerOf(a, topic, false) } };
    return .{ .done = .{ .fact = try registeredFact(a, topic, false, p), .answer = try answerOf(a, topic, false) } };
}
