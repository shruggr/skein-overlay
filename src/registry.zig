//! register / deregister / registerLookup / deregisterLookup (topics.zig, lookups.zig): what a
//! registration does, taken two ways —
//!
//!   a request   skein next (SPEC 7 [P]): a request row each (`/<app>/register`, …), `role: "root"`,
//!               the body dag-cbor `{topic, program}` (CF1: no BEEF, no seed); answered by the
//!               handler's own answer.
//!   a call      (0.18.0, skein-overlay#10) fn "register" | "deregister" | "registerLookup" |
//!               "deregisterLookup", `arg` what the message's `args` is, from a program of the
//!               instance in a step (an in-VM call, skein docs/VM.md "Calls"; routes.zig `call`):
//!               no box, no role or grant check — only a program of the instance can call in a
//!               step. The engine's app is the calling step's: the program of its thread
//!               (`step.thread`), whose app record names the engine (its role `overlay`). Answered
//!               `{fn, result}` or `{fn, error: {code: "bad-args", message}}` (the message form's
//!               answer without `request` / `replyTo`: there is no message); the result record kept
//!               on the step, with the call's `caller` (the kernel's: the calling step's thread). A
//!               kernel call (no `step`: it writes nothing) is answered `bad-args`, nothing kept.
//!
//! Either way the same: the set is its FACTS (skein next, overlay on facts, plan 2.11: no head, no
//! record), raised when it changes and followed by the host: `<app>/topic/registered/<topic>`
//! {active, program} and, on a register, `<app>/topic/state/<topic>` (topics.zig);
//! `<app>/lookup/registered/<service>` {active, program, topics?} and, on a registerLookup whose
//! program supplies a beat body, `<app>/lookup/state/<service>` {body} (lookups.zig). No intention
//! (`subscribe`, `liveness`, `beacon`, …) and no subscription; the effects through `Fx`
//! (engine_vm.zig `effects`: the `skein` imports; test.zig: in memory).
const std = @import("std");
const c = @import("chain");
const config = @import("config.zig");
const calls = @import("calls.zig");
const state = @import("state.zig");
const topics = @import("topics.zig");
const lookups = @import("lookups.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const Store = c.store.Store;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// What a registration reads and writes: the store (its blocks and facts) and heads (the kernel's
/// `<app>/app`), the calls of topic and lookup programs, facts, kept records, the overlay's state
/// (a step's: engine_vm.zig `load`, no node).
pub const Fx = struct {
    ctx: *anyopaque,
    store: Store,
    heads: config.Heads,
    caller: calls.Caller,
    emitFn: *const fn (ctx: *anyopaque, a: Allocator, ev: Value) anyerror![]const u8,
    keepFn: *const fn (ctx: *anyopaque, cid: []const u8) anyerror!void,
    loadFn: *const fn (ctx: *anyopaque, a: Allocator, in: Value) anyerror!state.State,

    pub fn emit(self: Fx, a: Allocator, ev: Value) ![]const u8 {
        return self.emitFn(self.ctx, a, ev);
    }
    pub fn keep(self: Fx, cid: []const u8) !void {
        return self.keepFn(self.ctx, cid);
    }
    pub fn load(self: Fx, a: Allocator, in: Value) !state.State {
        return self.loadFn(self.ctx, a, in);
    }
};

// ---------------------------------------------------------------- shared helpers

pub fn uints(a: Allocator, xs: []const u32) ![]Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = .{ .uint = x };
    return out;
}

pub fn resultRecord(a: Allocator, op: []const u8, fields: []const cbor.Entry) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "overlay-result" } },
        .{ .key = "op", .value = .{ .text = op } },
    });
    try es.appendSlice(a, fields);
    return .{ .map = es.items };
}

pub fn cids(a: Allocator, xs: []const []const u8) ![]Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = .{ .cid = x };
    return out;
}

pub fn hexes(a: Allocator, xs: []const [32]u8) ![]Value {
    const out = try a.alloc(Value, xs.len);
    for (xs, out) |x, *o| o.* = .{ .text = try a.dupe(u8, &c.header.toHex(x)) };
    return out;
}

pub fn steakOf(a: Allocator, topics_: []const []const u8, applied: []const state.Applied) !Value {
    var steak: std.ArrayList(cbor.Entry) = .empty;
    for (topics_, applied) |t, ap| try steak.append(a, .{ .key = t, .value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "outputsToAdmit", .value = .{ .array = try uints(a, ap.outputs_to_admit) } },
        .{ .key = "coinsToRetain", .value = .{ .array = try uints(a, ap.coins_to_retain) } },
        .{ .key = "coinsRemoved", .value = .{ .array = try uints(a, ap.coins_removed) } },
    }) } });
    return .{ .map = steak.items };
}

/// The registered lookup services' names (their facts, lookups.zig `registered`).
pub fn lookupNames(a: Allocator, fx: Fx, step: Value) ![]const []const u8 {
    const ll = try lookups.registered(a, fx.store, calls.appOf(step));
    const out = try a.alloc([]const u8, ll.len);
    for (ll, out) |l, *o| o.* = l.service;
    return out;
}

/// A topic's state as the state holds it now (topics.zig `stateFact`): the register's `topic`.
fn topicState(a: Allocator, fx: Fx, step: Value, topic_: []const u8) !state.Beat {
    var st = try fx.load(a, step);
    return st.beat(topic_);
}

/// A registration's outcome: its result (`{topic | service, active}`)
/// or why it was refused (nothing written, nothing emitted); the result record's fields either way.
pub const Done = struct {
    result: ?Value = null,
    refused: ?[]const u8 = null,
    fields: []const cbor.Entry,
};

// ---------------------------------------------------------------- the registrations

/// `register {topic, program}` / `deregister {topic}` (`func`), `fargs` its arguments; `gate`
/// a refusal decided before (the message form's box). The set's facts emitted when it changes.
pub fn topic(a: Allocator, fx: Fx, step: Value, fargs: Value, func: []const u8, gate: ?[]const u8) !Done {
    const app = calls.appOf(step);
    const list = try topics.registered(a, fx.store, app);
    const change: topics.Change = if (gate) |why|
        .{ .refused = why }
    else if (eql(u8, func, "register"))
        try topics.register(a, list, fargs, step.get("programs") orelse return error.BadConfig, app)
    else
        try topics.deregister(a, list, fargs, app);
    var fields: std.ArrayList(cbor.Entry) = .empty;
    switch (change) {
        .refused => |why| {
            try fields.append(a, .{ .key = "error", .value = .{ .text = why } });
            return .{ .refused = why, .fields = fields.items };
        },
        .done => |d| {
            for (d.events) |ev| _ = try fx.emit(a, ev);
            // 0.29.0: a topic newly registered raises its state too (the host announces it).
            if (d.list != null and eql(u8, func, "register")) {
                const t = d.answer.getText("topic").?;
                _ = try fx.emit(a, try topics.stateFact(a, app, t, try topicState(a, fx, step, t)));
            }
            try fields.appendSlice(a, &.{
                .{ .key = "topic", .value = d.answer.get("topic").? },
                .{ .key = "active", .value = d.answer.get("active").? },
                .{ .key = "changed", .value = .{ .boolean = d.list != null } },
            });
            return .{ .result = d.answer, .fields = fields.items };
        },
    }
}

/// `registerLookup {service, program, topics?}` / `deregisterLookup {service}` (0.11.0, lookups.zig),
/// `gate` as `topic`'s. The set's fact emitted when it changes, and the service's state (its body the
/// program's fn "beat", calls.zig `lookupBeat`) when it has one.
pub fn lookup(a: Allocator, fx: Fx, step: Value, fargs: Value, func: []const u8, gate: ?[]const u8) !Done {
    const list = try lookups.registered(a, fx.store, calls.appOf(step));
    const change: lookups.Change = if (gate) |why|
        .{ .refused = why }
    else if (eql(u8, func, "registerLookup"))
        try lookups.register(a, list, fargs, step.get("programs") orelse return error.BadConfig)
    else
        try lookups.deregister(a, list, fargs);
    var fields: std.ArrayList(cbor.Entry) = .empty;
    switch (change) {
        .refused => |why| {
            try fields.append(a, .{ .key = "error", .value = .{ .text = why } });
            return .{ .refused = why, .fields = fields.items };
        },
        .done => |d| {
            if (d.list) |l| {
                // 0.29.0: the facts the host follows, as a topic's: the registration (the set itself,
                // plan 2.11), and the state its program supplies (fn "beat"; none: no state fact).
                const service = d.answer.getText("service").?;
                const reg = eql(u8, func, "registerLookup");
                const app = calls.appOf(step);
                _ = try fx.emit(a, try lookups.registeredFact(a, app, d.entry.?, reg));
                if (reg) {
                    const body = try calls.lookupBeat(a, fx.caller, try config.withLookups(a, step, l), service, fargs.getText("program") orelse "");
                    if (body.len > 0) _ = try fx.emit(a, try lookups.stateFact(a, app, service, body));
                }
            }
            try fields.appendSlice(a, &.{
                .{ .key = "service", .value = d.answer.get("service").? },
                .{ .key = "active", .value = d.answer.get("active").? },
                .{ .key = "changed", .value = .{ .boolean = d.list != null } },
            });
            return .{ .result = d.answer, .fields = fields.items };
        },
    }
}

// ---------------------------------------------------------------- by call (0.18.0)

/// Whether `func` is a registration's (taken by call as by message).
pub fn isRegistration(func: []const u8) bool {
    return eql(u8, func, "register") or eql(u8, func, "deregister") or
        eql(u8, func, "registerLookup") or eql(u8, func, "deregisterLookup");
}

/// A call's input as a registration reads it: the engine of the calling step's app — its thread's
/// program's app record (`<app>/app`), its role `overlay` — configured as a step of that engine is
/// (config.zig `fromApp`, the registered sets from its facts), with the step's `at`. Null: no `step` (a kernel
/// call), or the thread's program is of no app with an overlay engine.
pub fn callStep(a: Allocator, s: Store, heads: config.Heads, call_in: Value) !?Value {
    const sv = call_in.get("step") orelse return null;
    const thread = sv.getCid("thread") orelse return error.BadInput;
    const program = (try s.getValue(a, thread)).getCid("program") orelse return null;
    const app = (try config.appRecord(a, s, heads, program)) orelse return null;
    const engine = (app.get("programs") orelse return null).getCid(config.engine_role) orelse return null;
    const name = try config.appName(a, s, program);
    var es: std.ArrayList(cbor.Entry) = .empty;
    if (call_in == .map) for (call_in.map) |e| {
        if (!eql(u8, e.key, "at")) try es.append(a, e);
    };
    try es.append(a, .{ .key = "at", .value = .{ .uint = sv.getUint("at") orelse 0 } });
    return try config.withApp(a, try config.withRegistered(a, s, try config.fromApp(a, .{ .map = es.items }, app, engine), name), name);
}

fn errorAnswer(a: Allocator, func: []const u8, why: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "error", .value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "code", .value = .{ .text = "bad-args" } },
            .{ .key = "message", .value = .{ .text = why } },
        }) } },
    }) };
}

/// A registration by call (0.18.0, skein-overlay#10): `func` on `arg` (the message form's `args`)
/// from a program of the instance in a step. → the call's answer `{fn, result}` or `{fn, error:
/// {code: "bad-args", message}}`; the result record (op `func`, `caller` the call's) kept.
pub fn byCall(a: Allocator, fx: Fx, call_in: Value, func: []const u8, arg: Value) !Value {
    if (call_in.get("step") == null)
        return errorAnswer(a, func, try std.fmt.allocPrint(a, "{s}: by call only from a step (a kernel call writes nothing)", .{func}));
    var done: Done = undefined;
    if (try callStep(a, fx.store, fx.heads, call_in)) |step| {
        done = if (eql(u8, func, "register") or eql(u8, func, "deregister"))
            try topic(a, fx, step, arg, func, null)
        else
            try lookup(a, fx, step, arg, func, null);
    } else {
        const why = try std.fmt.allocPrint(a, "{s}: by call, the calling thread's program is of no app with an overlay engine (role `{s}`)", .{ func, config.engine_role });
        done = .{ .refused = why, .fields = try a.dupe(cbor.Entry, &.{.{ .key = "error", .value = .{ .text = why } }}) };
    }
    var fields: std.ArrayList(cbor.Entry) = .empty;
    try fields.appendSlice(a, done.fields);
    if (call_in.getBytes("caller")) |by| try fields.append(a, .{ .key = "caller", .value = .{ .bytes = by } });
    try fx.keep(try fx.store.putValue(a, try resultRecord(a, func, fields.items)));
    if (done.refused) |why| return errorAnswer(a, func, why);
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "result", .value = done.result.? },
    }) };
}
