//! Registered topics (shruggr/skein#120, David 2026-10-05: "Topic
//! registration is a one call. Register this topic, deregister this
//! topic."): the topics the engine serves. skein-overlay 0.29.0 (skein next, the
//! host's network side N2, David 2026-12-03): a topic is served ONLY when root's
//! signed `register` request (or an in-VM call from a program of the instance)
//! registered it — naming a topic in configuration no longer serves it ("A
//! set-up step at creation and a register request are the same thing: every
//! request is signed by someone").
//!
//! The set is the engine's own FACTS (skein next, overlay on facts, plan 2.11: no head, no record):
//! each topic's latest `<app>/topic/registered/<topic>` {active, program}; the served set is the
//! active ones, sorted by topic (`registered`). `program` is the role in `programs` (the app's) whose
//! topic manager judges the topic. config.zig reads the set at every step and call.
//!
//! What the host learns, it learns from FACTS (David, 2026-12-03: "Skein next is
//! all about standardizing communication to events"; "The instance itself should
//! be simple and deterministic. The host makes that happen, whatever it is"):
//!
//!   <app>/topic/registered/<topic>  {active: true | false, program}
//!       raised by the step that changes the set: `register` (true), `deregister`
//!       (false); `program` the role that judges it. The set itself (plan 2.11). The
//!       host joins the topic on its network, announces presence and admissions,
//!       fetches and syncs; none of that is the instance's.
//!   <app>/topic/state/<topic>       {view: {count, digest}, mined: {count, total}, tailDigest, tailCount}
//!       the topic's state (state.zig `stateFields`, plan 4.2): its VIEW (state.zig
//!       `View`: its admitted-and-unspent outputs, counted and summed:
//!       order-independent), the running total of its mined history (`mined`: how
//!       many of the transactions it applied are mined, and their XOR) and its tail
//!       (the outputs it admitted in transactions not mined, as a view). It is also
//!       where the overlay keeps that state: a step reads it back. Raised by the
//!       register step and by every step that changes it (state.zig `emitStates`).
//!       The host announces it on its own clock; the interval and the liveness
//!       window are the host's settings, not the instance's.
//!
//! Gone in 0.29.0: the intentions `subscribe`, `unsubscribe`, `liveness`,
//! `unliveness`, `beacon`, `unbeacon`; the market's window and the validator's
//! beat (`config.overlay.market`, `config.overlay.validator`); the beat's terms
//! (`config.overlay.terms`, the head `<app>/terms`, the `rebeat` subscription).
//! An app's own announcements (Open Exchange's terms) are its own facts.
//!
//! skein next (build C, CF1): `register` takes NO BEEF — `{topic, program}` only; any other
//! argument (a `seed` included) is refused, nothing written. A registrant that wants to seed a
//! topic delivers the BEEF afterward like any other delivery (the host's choice of row: `/<app>/sync`).
//!
//! Both are idempotent: a topic already registered with the same program, or
//! not registered, changes nothing and raises nothing. The answer is
//! `{topic, active}` (whether the topic is in the registered set now).
//!
//! The logic, natively testable; engine.zig runs it in a step.
const std = @import("std");
const c = @import("chain");
const st_mod = @import("state.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const Store = c.store.Store;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// One registered topic and the role whose topic manager judges it.
pub const Entry = struct { topic: []const u8, program: []const u8 };

/// `<app>/topic/registered/`: every topic's registration.
pub fn registeredPrefix(a: Allocator, app: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/registered/", .{app});
}

/// The registered set (plan 2.11): the topics whose latest registration fact is active, with their
/// program, sorted by topic.
pub fn registered(a: Allocator, s: Store, app: []const u8) ![]const Entry {
    const prefix = try registeredPrefix(a, app);
    var out: std.ArrayList(Entry) = .empty;
    for (try s.facts(a, .{ .name = prefix, .prefix = true, .latest = true })) |r| {
        if (r.name.len <= prefix.len) continue;
        if (!(r.record.getBool("active") orelse return error.BadTopicSet)) continue;
        try out.append(a, .{ .topic = r.name[prefix.len..], .program = r.record.getText("program") orelse return error.BadTopicSet });
    }
    std.mem.sort(Entry, out.items, {}, lessThan);
    return out.items;
}

fn find(list: []const Entry, topic: []const u8) ?Entry {
    for (list) |e| if (eql(u8, e.topic, topic)) return e;
    return null;
}

fn lessThan(_: void, x: Entry, y: Entry) bool {
    return std.mem.order(u8, x.topic, y.topic) == .lt;
}

/// The fact name of a topic's registration: `<app>/topic/registered/<topic>`.
pub fn registeredName(a: Allocator, app: []const u8, topic: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/registered/{s}", .{ app, topic });
}

/// The fact name of a topic's state: `<app>/topic/state/<topic>`.
pub const stateName = st_mod.names.state;
/// A topic's state as the fact carries it (state.zig, plan 4.2).
pub const stateFields = st_mod.stateFields;
/// The fact `<app>/topic/state/<topic>` {view, mined, tailDigest, tailCount}.
pub const stateFact = st_mod.stateFact;

/// The fact `<app>/topic/registered/<topic>` {active, program}.
pub fn registeredFact(a: Allocator, app: []const u8, topic: []const u8, active: bool, program: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "event", .value = .{ .text = try registeredName(a, app, topic) } },
        .{ .key = "active", .value = .{ .boolean = active } },
        .{ .key = "program", .value = .{ .text = program } },
    }) };
}

/// What a register or deregister does: the set it leaves (null: unchanged), the facts to emit (the
/// set's change: plan 2.11), the answer. Or why it is refused (nothing written, nothing emitted).
pub const Change = union(enum) {
    refused: []const u8,
    done: struct { list: ?[]const Entry, events: []const Value, answer: Value },
};

fn answerOf(a: Allocator, topic: []const u8, active: bool) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "topic", .value = .{ .text = topic } },
        .{ .key = "active", .value = .{ .boolean = active } },
    }) };
}

fn refused(a: Allocator, comptime fmt: []const u8, args: anytype) !Change {
    return .{ .refused = try std.fmt.allocPrint(a, fmt, args) };
}

/// `register {topic, program}`: `program` a role in `programs` (the app's roles, or the genesis's);
/// `app` the engine's app (the facts' name). An unknown role is refused; so is a topic registered already with
/// another program (deregister it first), and any argument but `topic` and `program` (skein next,
/// CF1: a `seed` too — register takes no BEEF).
pub fn register(a: Allocator, list: []const Entry, args: Value, programs: Value, app: []const u8) !Change {
    if (args == .map) for (args.map) |e| {
        if (!eql(u8, e.key, "topic") and !eql(u8, e.key, "program")) return refused(a, "register: unknown argument {s}: want {{topic, program}}", .{e.key});
    };
    const topic = args.getText("topic") orelse return refused(a, "register: want {{topic, program}}", .{});
    const program = args.getText("program") orelse return refused(a, "register: want {{topic, program}}", .{});
    if (topic.len == 0) return refused(a, "register: the topic is empty", .{});
    if (programs.getCid(program) == null) return refused(a, "register: program {s} is not a role in programs", .{program});
    if (find(list, topic)) |e| {
        if (!eql(u8, e.program, program)) return refused(a, "register: {s} is registered with program {s}: deregister it first", .{ topic, e.program });
        return .{ .done = .{ .list = null, .events = &.{}, .answer = try answerOf(a, topic, true) } };
    }
    const out = try a.alloc(Entry, list.len + 1);
    @memcpy(out[0..list.len], list);
    out[list.len] = .{ .topic = topic, .program = program };
    std.mem.sort(Entry, out, {}, lessThan);
    return .{ .done = .{ .list = out, .events = try a.dupe(Value, &.{try registeredFact(a, app, topic, true, program)}), .answer = try answerOf(a, topic, true) } };
}

/// `deregister {topic}`; `app` the engine's app.
pub fn deregister(a: Allocator, list: []const Entry, args: Value, app: []const u8) !Change {
    const topic = args.getText("topic") orelse return refused(a, "deregister: want {{topic}}", .{});
    const was = find(list, topic) orelse return .{ .done = .{ .list = null, .events = &.{}, .answer = try answerOf(a, topic, false) } };
    var out: std.ArrayList(Entry) = .empty;
    for (list) |e| if (!eql(u8, e.topic, topic)) try out.append(a, e);
    return .{ .done = .{ .list = out.items, .events = try a.dupe(Value, &.{try registeredFact(a, app, topic, false, was.program)}), .answer = try answerOf(a, topic, false) } };
}
