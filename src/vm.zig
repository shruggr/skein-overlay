//! The skein calls as an overlay program sees them (preview1 `skein` imports,
//! kernel-zig program.zig), and the few helpers every overlay program needs:
//! the step's (or call's) input, the store as the SDK chain library's
//! `Store`, keep-and-print of a result record, in-VM calls and a call's
//! answer, `emit` (a fact), `launch`, `on`. skein next: no messages to a key, no
//! `await` on a record, no `deadline`, no rest on a name. The
//! module `sk` of this package: the topic and lookup contracts import it, and
//! so may an app's own programs. The engine's own wiring (its configuration,
//! its calls of topics and services) is src/engine_vm.zig.
//! wasm32-wasi only.
const std = @import("std");
const c = @import("chain");

const cbor = c.cbor;
const Value = cbor.Value;
pub const sk = struct {
    pub extern "skein" fn input(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn get(cid: [*]const u8, cid_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn put(data: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn putblock(cid: [*]const u8, cid_len: u32, data: [*]const u8, len: u32) i32;
    pub extern "skein" fn keep(cid: [*]const u8, cid_len: u32) i32;
    pub extern "skein" fn launch(prog: [*]const u8, prog_len: u32, args: [*]const u8, args_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn head(name: [*]const u8, name_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn advance(name: [*]const u8, name_len: u32, tree: [*]const u8, tree_len: u32) i32;
    pub extern "skein" fn call(prog: [*]const u8, prog_len: u32, func: [*]const u8, func_len: u32, arg: [*]const u8, arg_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn take(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn @"error"(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn edges(to: [*]const u8, to_len: u32, rel: [*]const u8, rel_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn emit(msg: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn on(name: [*]const u8, name_len: u32, func: [*]const u8, func_len: u32) i32;
    /// The event index read (skein 0.5.0): `{name | prefix, after?, limit?, latest?}` → `[{name, place, cid, record}]`.
    pub extern "skein" fn events(q: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    /// The `chain` import (skein next, overlay-facts step 1): the node's facts, frame dag-cbor
    /// `{op: "events", name | prefix (under "chain/"), after?, limit?, latest?}` → the rows `events`
    /// answers. Refused in a step and a recheck.
    pub extern "skein" fn chain(frame: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
};

/// The last failed import's error (a failed call's: its callee's last stderr line). 64 KiB: a
/// topic manager's `MissingParents` line names every source it lacks (0.19.0).
var last_error: [65536]u8 = undefined;
var last_error_len: usize = 0;

pub fn failed() error{ImportFailed} {
    const n = sk.@"error"(&last_error, last_error.len);
    last_error_len = if (n < 0) 0 else @min(@as(usize, @intCast(n)), last_error.len);
    return error.ImportFailed;
}

pub fn lastError() []const u8 {
    return last_error[0..last_error_len];
}

/// Run an import that writes (out, cap), taking the held result when it did not fit.
pub fn result(arena: std.mem.Allocator, import: anytype, args: anytype) ![]u8 {
    var buf = try arena.alloc(u8, 4096);
    const n = @call(.auto, import, args ++ .{ buf.ptr, @as(u32, @intCast(buf.len)) });
    if (n < 0) return failed();
    const len: usize = @intCast(n);
    if (len <= buf.len) return buf[0..len];
    buf = try arena.alloc(u8, len);
    if (sk.take(buf.ptr, @intCast(len)) != n) return failed();
    return buf;
}

fn getImpl(_: *anyopaque, arena: std.mem.Allocator, cid: []const u8) anyerror![]const u8 {
    return result(arena, sk.get, .{ cid.ptr, @as(u32, @intCast(cid.len)) });
}
fn putImpl(_: *anyopaque, arena: std.mem.Allocator, bytes: []const u8) anyerror![]const u8 {
    return result(arena, sk.put, .{ bytes.ptr, @as(u32, @intCast(bytes.len)) });
}
fn putBlockImpl(_: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
    if (sk.putblock(cid.ptr, @intCast(cid.len), bytes.ptr, @intCast(bytes.len)) < 0) return failed();
}
fn keepImpl(_: *anyopaque, cid: []const u8) anyerror!void {
    if (sk.keep(cid.ptr, @intCast(cid.len)) < 0) return failed();
}
fn edgesImpl(_: *anyopaque, arena: std.mem.Allocator, to: []const u8, rel: ?[]const u8) anyerror![]const c.store.Edge {
    const r = rel orelse "";
    return c.store.decodeEdges(arena, try result(arena, sk.edges, .{ to.ptr, @as(u32, @intCast(to.len)), r.ptr, @as(u32, @intCast(r.len)) }));
}
/// A fact query as the kernel's `events` and `chain` imports take it: `{name | prefix, latest}`.
fn factQuery(arena: std.mem.Allocator, q: c.store.FactQuery) ![]u8 {
    return cbor.encode(arena, .{ .map = try arena.dupe(cbor.Entry, &.{
        .{ .key = if (q.prefix) "prefix" else "name", .value = .{ .text = q.name } },
        .{ .key = "latest", .value = .{ .boolean = q.latest } },
    }) });
}

/// The rows an `events` (or `chain`) answer carries: `[{name, place, cid, record}]` → each name and record.
fn factRows(arena: std.mem.Allocator, bytes: []const u8) ![]const c.store.Fact {
    const rows = try cbor.decode(arena, bytes);
    if (rows != .array) return error.BadEvents;
    const out = try arena.alloc(c.store.Fact, rows.array.len);
    for (rows.array, out) |r, *f| f.* = .{ .name = r.getText("name") orelse return error.BadEvents, .record = r.get("record") orelse return error.BadEvents };
    return out;
}

/// The instance's facts (the kernel's `events`): in a step the step's own facts too, in a call what is committed.
fn eventsImpl(_: *anyopaque, arena: std.mem.Allocator, q: c.store.FactQuery) anyerror![]const c.store.Fact {
    const qb = try factQuery(arena, q);
    return factRows(arena, try result(arena, sk.events, .{ qb.ptr, @as(u32, @intCast(qb.len)) }));
}
fn emitImpl(_: *anyopaque, arena: std.mem.Allocator, fact: Value) anyerror!void {
    _ = try emitEvent(arena, fact);
}
var dummy: u8 = 0;

/// The record store through the `skein` get/put/putblock/keep imports: the
/// bitcoin blocks held are kept, so their links are the kernel's edges (#42); the instance's facts
/// through `events` and `emit`.
pub fn store() c.store.Store {
    return .{ .ptr = &dummy, .getFn = getImpl, .putFn = putImpl, .putBlockFn = putBlockImpl, .keepFn = keepImpl, .edgesFn = edgesImpl, .eventsFn = eventsImpl, .emitFn = emitImpl };
}

/// The node's facts through the `chain` import (a query under `chain/`).
fn chainEventsImpl(_: *anyopaque, arena: std.mem.Allocator, q: c.store.FactQuery) anyerror![]const c.store.Fact {
    return factRows(arena, try chainEvents(arena, try factQuery(arena, q)));
}

/// The NODE's store, for a view (plan 3.2 item 3): its facts through the `chain` import, its blocks
/// through `get` (in a call the instance's, then the node's set); what a view puts stays in the
/// call. No edges, no keeping, no emit. skein-sdk `chain.state.State.init(a, nodeStore(), network,
/// "chain")` reads the node over it. Never in a step (the import is refused there).
pub fn nodeStore() c.store.Store {
    return .{ .ptr = &dummy, .getFn = getImpl, .putFn = putImpl, .putBlockFn = putBlockImpl, .eventsFn = chainEventsImpl };
}

/// The step's input record (kernel-zig scheduler.zig stepBody).
pub fn input(a: std.mem.Allocator) !Value {
    return cbor.decode(a, try result(a, sk.input, .{}));
}

/// The record a head names, or null.
pub fn head(a: std.mem.Allocator, name: []const u8) !?[]const u8 {
    const r = try result(a, sk.head, .{ name.ptr, @as(u32, @intCast(name.len)) });
    return if (r.len > 0) r else null;
}

pub fn advance(name: []const u8, cid: []const u8) !void {
    if (sk.advance(name.ptr, @intCast(name.len), cid.ptr, @intCast(cid.len)) < 0) return failed();
}

pub fn keep(cid: []const u8) !void {
    if (sk.keep(cid.ptr, @intCast(cid.len)) < 0) return failed();
}

/// Launch `program` (a program record's CID) on `args` (a record's CID): a child thread (skein next:
/// the launcher does not wait on it) → the thread's CID.
pub fn launch(a: std.mem.Allocator, program: []const u8, args: []const u8) ![]u8 {
    return result(a, sk.launch, .{ program.ptr, @as(u32, @intCast(program.len)), args.ptr, @as(u32, @intCast(args.len)) });
}

/// An in-VM call (#40): `program`'s function `func` on `arg` (dag-cbor) → its answer (dag-cbor), or the callee's error (`lastError`).
pub fn call(a: std.mem.Allocator, program: []const u8, func: []const u8, arg: Value) !Value {
    const bytes = try cbor.encode(a, arg);
    return cbor.decode(a, try result(a, sk.call, .{ program.ptr, @as(u32, @intCast(program.len)), func.ptr, @as(u32, @intCast(func.len)), bytes.ptr, @as(u32, @intCast(bytes.len)) }));
}

/// Subscribe the calling app's `func` (`"<role>.<fn>"`) to a fact's name (skein 0.5.0 `on(name, fn)`):
/// every fact emitted under it after this step steps that function (its args `{event, box: <the
/// name>, fn, place}`), a thread of its own; no thread rests. The kernel keeps one per (name, fn).
pub fn on(name: []const u8, func: []const u8) !void {
    if (sk.on(name.ptr, @intCast(name.len), func.ptr, @intCast(func.len)) < 0) return failed();
}

/// The program's Io: one single-threaded WASI process, no concurrency.
pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

/// The answer of a call: dag-cbor on stdout.
pub fn answer(a: std.mem.Allocator, v: Value) !void {
    try std.Io.File.stdout().writeStreamingAll(io(), try cbor.encode(a, v));
}

/// A call's argument: the input's `arg` bytes as dag-cbor.
pub fn callArg(a: std.mem.Allocator, in: Value) !Value {
    return cbor.decode(a, in.getBytes("arg") orelse return error.BadInput);
}

pub fn hexAlloc(a: std.mem.Allocator, b: []const u8) ![]u8 {
    const out = try a.alloc(u8, b.len * 2);
    const digits = "0123456789abcdef";
    for (b, 0..) |x, i| {
        out[2 * i] = digits[x >> 4];
        out[2 * i + 1] = digits[x & 15];
    }
    return out;
}

/// Put a result record, keep it in the thread, and print its CID (hex) on
/// stdout: what the thread's parent (or the router) reads.
pub fn finish(a: std.mem.Allocator, s: c.store.Store, rec: Value) ![]const u8 {
    const rc = try s.putValue(a, rec);
    try keep(rc);
    try std.Io.File.stdout().writeStreamingAll(io(), try std.mem.concat(a, u8, &.{ try hexAlloc(a, rc), "\n" }));
    return rc;
}

/// A program's main around `run`: an error ends the step with exit 1 and a line on stderr.
pub fn main(comptime name: []const u8, comptime run: fn (std.mem.Allocator) anyerror!void) u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.wasm_allocator);
    defer arena_state.deinit();
    run(arena_state.allocator()) catch |e| {
        var buf: [1400]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, name ++ ": {s}{s}{s}\n", .{ @errorName(e), if (last_error_len > 0) ": " else "", last_error[0..@min(last_error_len, 1024)] }) catch name ++ ": error\n";
        std.Io.File.stderr().writeStreamingAll(io(), msg) catch {};
        return 1;
    };
    return 0;
}

/// `main`, except that `quiet` (an error `run` returns after writing its own last stderr line, as
/// topic.zig's `MissingParents`) ends the step with exit 1 and nothing more on stderr.
pub fn mainQuiet(comptime name: []const u8, comptime run: fn (std.mem.Allocator) anyerror!void, comptime quiet: anyerror) u8 {
    const S = struct {
        fn wrapped(a: std.mem.Allocator) anyerror!void {
            return run(a);
        }
    };
    var arena_state = std.heap.ArenaAllocator.init(std.heap.wasm_allocator);
    defer arena_state.deinit();
    S.wrapped(arena_state.allocator()) catch |e| {
        if (e == quiet) return 1;
        var buf: [1400]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, name ++ ": {s}{s}{s}\n", .{ @errorName(e), if (last_error_len > 0) ": " else "", last_error[0..@min(last_error_len, 1024)] }) catch name ++ ": error\n";
        std.Io.File.stderr().writeStreamingAll(io(), msg) catch {};
        return 1;
    };
    return 0;
}

/// The instance's own identity key (the input's `self.identity`): a message to it is looped back
/// into the instance (skein #79: to another app of its own, as the instance).
pub fn selfKey(in: Value) ?[]const u8 {
    const s = in.get("self") orelse return null;
    return s.getBytes("identity");
}

/// An event (skein #119, docs/VM.md "emit"): `{event: <name>, …fields}`, recorded by the kernel as
/// `{kind: "event", event, app?, …fields}` and handed to the host after the step → the record's CID.
/// The event index read (skein 0.5.0 `events`; 0.27.0, a lookup's own reads, lookup.zig `Service.events`).
pub fn events(a: std.mem.Allocator, query: Value) !Value {
    const q = try cbor.encode(a, query);
    return cbor.decode(a, try result(a, sk.events, .{ q.ptr, @as(u32, @intCast(q.len)) }));
}

/// The node's facts (skein next, overlay-facts step 1): the `chain` import with the dag-cbor query
/// `q` (`{name | prefix, after?, limit?, latest?}`, names under `chain/`), sent as `{op: "events",
/// …q}` → the answer's bytes (the rows `events` answers). In an instance with no app `chain` the
/// kernel's chain service answers it (the install's node); with one, its own facts. Allowed in a
/// row's check at CHECK, a read row's handler and calls nested in either; refused in a step and a
/// recheck (a step reads only what its instance holds). Not recorded.
pub fn chainEvents(a: std.mem.Allocator, q: []const u8) ![]u8 {
    const qv = try cbor.decode(a, q);
    if (qv != .map) return badChainAnswer("chain: a query is a map");
    const frame = try cbor.encode(a, .{ .map = try std.mem.concat(a, cbor.Entry, &.{ &.{.{ .key = "op", .value = .{ .text = "events" } }}, qv.map }) });
    return result(a, sk.chain, .{ frame.ptr, @as(u32, @intCast(frame.len)) });
}

fn badChainAnswer(text: []const u8) error{ImportFailed} {
    noteError(text);
    return error.ImportFailed;
}

/// A line for the step's error (the engine's `main` writes it after the error's name), e.g. the
/// lookup whose answer the engine refused (0.27.0).
pub fn noteError(text: []const u8) void {
    const n = @min(text.len, last_error.len);
    @memcpy(last_error[0..n], text[0..n]);
    last_error_len = n;
}

pub fn emitEvent(a: std.mem.Allocator, ev: Value) ![]const u8 {
    const bytes = try cbor.encode(a, ev);
    return result(a, sk.emit, .{ bytes.ptr, @as(u32, @intCast(bytes.len)) });
}
