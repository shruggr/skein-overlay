//! Registered topics (shruggr/skein#120, David 2026-10-05: "Topic
//! registration is a one call. Register this topic, deregister this
//! topic."): the topics the engine serves. skein-overlay 0.29.0 (skein next, the
//! host's network side N2, David 2026-12-03): a topic is served ONLY when root's
//! signed `register` request (or an in-VM call from a program of the instance)
//! registered it — naming a topic in configuration no longer serves it ("A
//! set-up step at creation and a register request are the same thing: every
//! request is signed by someone").
//!
//! The set is the engine's own, the root record of the head `<app>/topics`:
//!
//!   {kind: "overlay-topics", topics: [{topic, program}, …]}     sorted by topic, each once
//!
//! `program` is the role in `programs` (the app's) whose topic manager
//! judges the topic. config.zig reads the set at every step and call.
//!
//! What the host learns, it learns from FACTS (David, 2026-12-03: "Skein next is
//! all about standardizing communication to events"; "The instance itself should
//! be simple and deterministic. The host makes that happen, whatever it is"):
//!
//!   <app>/topic/registered/<topic>  {active: true | false}
//!       raised by the step that changes the set: `register` (true), `deregister`
//!       (false). The host joins the topic on its network, announces presence and
//!       admissions, fetches and syncs; none of that is the instance's.
//!   <app>/topic/state/<topic>       {view: {count, digest}, tipHeight?, tipAnchor?, tailDigest}
//!       the topic's state (`stateValue`): its VIEW (state.zig `View`: its
//!       admitted-and-unspent outputs, counted and summed: order-independent), its
//!       anchor at its tip once a transaction it judged is mined (shruggr/skein#150),
//!       and the digest of its tail (admitted, not mined). Raised by the register
//!       step and by every step that changes it (engine.zig `emitStates`). The host
//!       announces it on its own clock; the interval and the liveness window are
//!       the host's settings, not the instance's.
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
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// The head the set lives under, after the app's name: `<app>/topics`.
pub const head_suffix = "topics";
pub const record_kind = "overlay-topics";

/// One registered topic and the role whose topic manager judges it.
pub const Entry = struct { topic: []const u8, program: []const u8 };

/// The head of the set for app `app`.
pub fn headName(a: Allocator, app: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/{s}", .{ app, head_suffix });
}

/// The entries a set record holds (null: no set yet, none).
pub fn entriesOf(a: Allocator, rec: ?Value) ![]const Entry {
    const r = rec orelse return &.{};
    if (!eql(u8, r.getText("kind") orelse "", record_kind)) return error.BadTopicSet;
    const ts = r.getArray("topics") orelse return error.BadTopicSet;
    const out = try a.alloc(Entry, ts.len);
    for (ts, out) |t, *o| o.* = .{
        .topic = t.getText("topic") orelse return error.BadTopicSet,
        .program = t.getText("program") orelse return error.BadTopicSet,
    };
    return out;
}

/// The set's record.
pub fn recordOf(a: Allocator, list: []const Entry) !Value {
    const ts = try a.alloc(Value, list.len);
    for (list, ts) |e, *v| v.* = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "topic", .value = .{ .text = e.topic } },
        .{ .key = "program", .value = .{ .text = e.program } },
    }) };
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = record_kind } },
        .{ .key = "topics", .value = .{ .array = ts } },
    });
    return .{ .map = es.items };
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
pub fn stateName(a: Allocator, app: []const u8, topic: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/topic/state/{s}", .{ app, topic });
}

/// The fact `<app>/topic/registered/<topic>` {active}.
pub fn registeredFact(a: Allocator, app: []const u8, topic: []const u8, active: bool) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "event", .value = .{ .text = try registeredName(a, app, topic) } },
        .{ .key = "active", .value = .{ .boolean = active } },
    }) };
}

/// A topic's state as the fact carries it: `{view: {count, digest}, tipHeight?, tipAnchor?,
/// tailDigest}` — its view digest (0.12.0), the anchor at its tip once a transaction it judged is
/// mined, and the digest of its tail (0.14.0, shruggr/skein#150).
pub fn stateFields(a: Allocator, b: st_mod.Beat) ![]const cbor.Entry {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.append(a, .{ .key = "view", .value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "count", .value = .{ .uint = b.view.count } },
        .{ .key = "digest", .value = .{ .bytes = try a.dupe(u8, &b.view.digest) } },
    }) } });
    if (b.tip) |tip| try es.appendSlice(a, &.{
        .{ .key = "tipHeight", .value = .{ .uint = tip.height } },
        .{ .key = "tipAnchor", .value = .{ .bytes = try a.dupe(u8, &tip.anchor) } },
    });
    try es.append(a, .{ .key = "tailDigest", .value = .{ .bytes = try a.dupe(u8, &b.tail.digest) } });
    return es.items;
}

/// The fact `<app>/topic/state/<topic>` {view, tipHeight?, tipAnchor?, tailDigest}.
pub fn stateFact(a: Allocator, app: []const u8, topic: []const u8, b: st_mod.Beat) !Value {
    return .{ .map = try std.mem.concat(a, cbor.Entry, &.{
        &.{.{ .key = "event", .value = .{ .text = try stateName(a, app, topic) } }},
        try stateFields(a, b),
    }) };
}

/// The state facts of a step (engine.zig `emitStates`): one per served topic (`topics`) whose state
/// the step changed (`changes`, state.zig `beatChanges`), over its state now.
pub fn stateEvents(a: Allocator, app: []const u8, topics: []const Entry, changes: []const st_mod.BeatChange) ![]const Value {
    var out: std.ArrayList(Value) = .empty;
    for (changes) |ch| {
        if (find(topics, ch.topic) == null) continue;
        try out.append(a, try stateFact(a, app, ch.topic, ch.now));
    }
    return out.items;
}

/// What a register or deregister does: the set to write (null: unchanged), the events to emit, the
/// answer. Or why it is refused (nothing written, nothing emitted).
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
    return .{ .done = .{ .list = out, .events = try a.dupe(Value, &.{try registeredFact(a, app, topic, true)}), .answer = try answerOf(a, topic, true) } };
}

/// `deregister {topic}`; `app` the engine's app.
pub fn deregister(a: Allocator, list: []const Entry, args: Value, app: []const u8) !Change {
    const topic = args.getText("topic") orelse return refused(a, "deregister: want {{topic}}", .{});
    if (find(list, topic) == null) return .{ .done = .{ .list = null, .events = &.{}, .answer = try answerOf(a, topic, false) } };
    var out: std.ArrayList(Entry) = .empty;
    for (list) |e| if (!eql(u8, e.topic, topic)) try out.append(a, e);
    return .{ .done = .{ .list = out.items, .events = try a.dupe(Value, &.{try registeredFact(a, app, topic, false)}), .answer = try answerOf(a, topic, false) } };
}
