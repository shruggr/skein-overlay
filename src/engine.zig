//! The overlay engine (BRC-22 / BRC-24), a skein app, its program `overlay` (etc/app.json):
//!
//!   door     submission        `/overlay/submit`'s: the request as it arrived, headers only x-topics
//!   check    admits            `/overlay/submit`'s, before `chain.beef` (submit.zig)
//!   classes  submit            `/overlay/submit`'s handler: the admit and spent facts, the lookup
//!                              calls, the STEAK
//!            register, deregister, registerLookup, deregisterLookup   the registration rows' handlers
//!   reads    lookup, listTopicManagers, listLookupServiceProviders, topicDocumentation,
//!            lookupDocumentation (routes.zig)
//!
//! Every decision is a plain function over a context (`cx`: the kernel's, or a test's): the facts it
//! reads, the calls it makes, the facts it states.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const submit = @import("submit.zig");
const routes = @import("routes.zig");
const registry = @import("registry.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

pub fn main() u8 {
    return sk.program(spec);
}

pub const None = struct {};

pub const spec = .{
    .classes = .{
        .submit = sk.Class(None, .{ .start = submitStart }),
        .register = sk.Class(None, .{ .start = registerStart }),
        .deregister = sk.Class(None, .{ .start = deregisterStart }),
        .registerLookup = sk.Class(None, .{ .start = registerLookupStart }),
        .deregisterLookup = sk.Class(None, .{ .start = deregisterLookupStart }),
    },
    .checks = .{ .admits = admitsCheck },
    .doors = .{ .submission = submissionDoor },
    .reads = .{
        .lookup = lookupRead,
        .listTopicManagers = listTopicManagersRead,
        .listLookupServiceProviders = listLookupServiceProvidersRead,
        .topicDocumentation = topicDocumentationRead,
        .lookupDocumentation = lookupDocumentationRead,
    },
};

/// A step's context as the engine's functions take it: the kernel's step, and `on`.
pub const StepCx = struct {
    a: Allocator,
    s: *sk.Step,

    pub fn facts(x: StepCx, q: Value) !Value {
        return x.s.facts(q);
    }
    pub fn call(x: StepCx, ref: []const u8, arg: Value) !Value {
        return x.s.call(ref, arg);
    }
    pub fn state(x: StepCx, fact: Value) !sk.Id {
        return x.s.state(fact);
    }
    pub fn stateId(x: StepCx, name: []const u8, id: sk.Id) !void {
        return x.s.stateId(name, id);
    }
    pub fn read(x: StepCx, path: []const u8) !?[]u8 {
        return x.s.read(path);
    }
    pub fn on(_: StepCx, name: []const u8, class: []const u8) !void {
        return sk.on(name, class);
    }
};

fn cxOf(s: *sk.Step) *const StepCx {
    const p = s.a.create(StepCx) catch @panic("out of memory");
    p.* = .{ .a = s.a, .s = s };
    return p;
}

// ---------------------------------------------------------------- the submission

fn submissionDoor(d: *sk.Door, in: sk.DoorInput) anyerror!sk.DoorAnswer {
    return submit.door(d.a, in);
}

fn admitsCheck(c: *sk.Check, in: sk.CheckInputOf(Value)) anyerror!sk.Verdict {
    return submit.admits(c, in.headers, in.body);
}

fn submitStart(_: *None, in: sk.ArrivalOf(Value), s: *sk.Step) anyerror!sk.Next {
    const r = switch (in.kind) {
        .request => |r| r,
        else => return sk.report("overlay.submit: this handler starts on a request"),
    };
    if (r.passed.len == 0) return sk.report("overlay.submit: the check admits passed nothing");
    const done = try submit.submit(cxOf(s), r.passed[0] orelse return sk.report("overlay.submit: the check admits passed nothing"), r.body, r.ids);
    return s.done(done.answer);
}

// ---------------------------------------------------------------- the registrations

fn registration(s: *sk.Step, in: sk.Arrival, func: registry.Func) !sk.Next {
    const r = switch (in.kind) {
        .request => |r| r,
        else => return sk.report("overlay: a registration starts on a request"),
    };
    return s.done(try registry.handle(cxOf(s), func, r.body));
}

fn registerStart(_: *None, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    return registration(s, in, .register);
}
fn deregisterStart(_: *None, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    return registration(s, in, .deregister);
}
fn registerLookupStart(_: *None, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    return registration(s, in, .registerLookup);
}
fn deregisterLookupStart(_: *None, in: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    return registration(s, in, .deregisterLookup);
}

// ---------------------------------------------------------------- the reads

fn lookupRead(r: *sk.Read, req: sk.Request) anyerror!Value {
    return routes.lookup(r, req);
}
fn listTopicManagersRead(r: *sk.Read, _: sk.Request) anyerror!Value {
    return routes.listing(r, .topic);
}
fn listLookupServiceProvidersRead(r: *sk.Read, _: sk.Request) anyerror!Value {
    return routes.listing(r, .lookup);
}
fn topicDocumentationRead(r: *sk.Read, req: sk.Request) anyerror!Value {
    return routes.documentation(r, .topic, req);
}
fn lookupDocumentationRead(r: *sk.Read, req: sk.Request) anyerror!Value {
    return routes.documentation(r, .lookup, req);
}
