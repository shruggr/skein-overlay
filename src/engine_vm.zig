//! The engine's wiring over the `skein` imports (the `sk` module, vm.zig):
//! its configuration (config.zig, through the `head` import), its calls of
//! topics and lookup services (`call`), the facts, the launched re-judge steps (skein next:
//! `launch`, not awaited), and the overlay's state as a step loads it (`loadStep`: no chain state —
//! WP-O1, a step reads only what its instance holds — and the header map at a given root) or a read
//! loads it (`load`: over the node's current chain state, the `chain` import's root, read only — WP-O2;
//! `loadOwn`: a read that reads no chain state). skein next: no messages to the instance
//! itself, no answers to a submitter, no address book, no gossip out, no subscription, no in-VM call
//! of a chain app. wasm32-wasi only.
const std = @import("std");
const c = @import("chain");
const vm = @import("sk");
const config = @import("config.zig");
const calls = @import("calls.zig");
const state = @import("state.zig");
const submit = @import("submit.zig");
const registry = @import("registry.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const Allocator = std.mem.Allocator;

var dummy: u8 = 0;

fn headImpl(_: *anyopaque, a: Allocator, name: []const u8) anyerror!?[]const u8 {
    return vm.head(a, name);
}

/// The heads through the `head` import (config.zig reads the engine's app record).
pub fn heads() config.Heads {
    return .{ .ctx = &dummy, .headFn = headImpl };
}

/// The input as the engine reads its configuration (#72, config.zig): from the app record it was
/// installed as (a call's `arg` names its dispatch row), else the genesis's; `app` set.
pub fn configured(a: Allocator, in: Value, arg: ?Value) !Value {
    return config.resolve(a, vm.store(), heads(), in, arg);
}

fn callerImpl(_: *anyopaque, a: Allocator, program: []const u8, func: []const u8, arg: Value) anyerror!Value {
    return vm.call(a, program, func, arg);
}

fn errorImpl(_: *anyopaque) []const u8 {
    return vm.lastError();
}

/// The overlay's calls of topics and lookup services (#50), over the `call` import; a failed call's
/// text is the `error` import's (0.19.0: a topic's `MissingParents` line).
pub fn caller() calls.Caller {
    return .{ .ctx = &dummy, .callFn = callerImpl, .errorFn = errorImpl };
}

fn emitImpl2(_: *anyopaque, a: Allocator, ev: Value) anyerror!void {
    _ = try vm.emitEvent(a, ev);
}
var step_in: Value = .null;

/// skein next (SPEC 7): a step of the engine's own program launched on `args` (put as a record), not
/// awaited — the engine's program the configuration names (`engine`: an in-VM call's, the app's role
/// `overlay`), else the step's own.
fn launchImpl(_: *anyopaque, a: Allocator, args: Value) anyerror!void {
    const s = vm.store();
    const program = step_in.getCid("engine") orelse (try config.selfProgram(a, s, step_in, null)) orelse return error.NoEngineProgram;
    _ = try vm.launch(a, program, try s.putValue(a, args));
}

/// The step's wire: the facts and the launches.
pub fn wire(in: Value) !submit.Wire {
    step_in = in;
    return .{ .ctx = &dummy, .emitFn = emitImpl2, .launchFn = launchImpl };
}

/// The network a chain state not yet written is on (genesis defaults.walletNetwork, else main).
pub fn network(in: Value) !c.chain.Network {
    const name = if (in.get("defaults")) |d| d.getText("walletNetwork") orelse "main" else "main";
    return c.chain.Network.parse(name) orelse error.BadConfig;
}

/// The head the overlay's state lives under: `<app>/state`.
pub fn stateHead(a: Allocator, in: Value) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/state", .{calls.appOf(in)});
}

/// A READ's overlay state (`<app>/state`) over the node's chain state as it is NOW (WP-O2: the root the
/// `chain` import answers, `vm.chainRoot` — the install's node through the kernel's chain service, the
/// instance holding no chain state of its own), read only (`state.openRead`); `head` the overlay state's
/// CID it loaded. Never in a step (`loadStep`), where the import is refused, nor in the gate (WP-O3:
/// `loadOwn`).
pub fn load(a: Allocator, in: Value) !struct { st: state.State, head: ?[]const u8 } {
    const s = vm.store();
    const h = try vm.head(a, try stateHead(a, in));
    return .{ .st = try state.openRead(a, s, h, try vm.chainRoot(a), try network(in)), .head = h };
}

/// A READ that reads no chain state (WP-O2: `/anchors`, `submitted`, `synced`): the overlay's own
/// state alone; the chain service is not asked (a chain read fails `NoChainInStep`).
pub fn loadOwn(a: Allocator, in: Value) !state.State {
    return state.State.load(a, vm.store(), try vm.head(a, try stateHead(a, in)), null);
}

/// A STEP's overlay state (WP-O1): no chain state (a step reads only what its instance holds; a
/// chain read refuses, `State.chainRead`), and the header map at `headers` (the root the node's
/// event names, or a launched re-judge's args carry; null: none) for the anchors.
pub fn loadStep(a: Allocator, in: Value, headers: ?[]const u8) !struct { st: state.State, head: ?[]const u8 } {
    const s = vm.store();
    const h = try vm.head(a, try stateHead(a, in));
    var st = try state.State.load(a, s, h, null);
    try st.useHeaders(headers, try network(in));
    return .{ .st = st, .head = h };
}

fn advanceImpl(_: *anyopaque, name: []const u8, cid: []const u8) anyerror!void {
    return vm.advance(name, cid);
}
fn emitImpl(_: *anyopaque, a: Allocator, ev: Value) anyerror![]const u8 {
    return vm.emitEvent(a, ev);
}
fn keepImpl(_: *anyopaque, cid: []const u8) anyerror!void {
    return vm.keep(cid);
}
fn loadImpl(_: *anyopaque, a: Allocator, in: Value) anyerror!registry.Loaded {
    const l = try loadStep(a, in, null);
    return .{ .st = l.st, .head = l.head };
}
fn onImpl(_: *anyopaque, name: []const u8, func: []const u8) anyerror!void {
    return vm.on(name, func);
}

/// A registration's effects (registry.zig), over the `skein` imports: the step's (or, by call, the
/// calling step's) head moves, events and kept records.
pub fn effects() registry.Fx {
    return .{ .ctx = &dummy, .store = vm.store(), .heads = heads(), .caller = caller(), .advanceFn = advanceImpl, .emitFn = emitImpl, .keepFn = keepImpl, .loadFn = loadImpl, .onFn = onImpl };
}
