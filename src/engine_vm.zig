//! The engine's wiring over the `skein` imports (the `sk` module, vm.zig):
//! its configuration (config.zig, through the `head` import), its calls of
//! topics and lookup services (`call`), the facts (WP-O4: no launched step), and the overlay's
//! state (state.zig: its own facts through `events` and `emit`) as a step reads it (`loadStep`: no
//! node — WP-O1, a step reads only what its instance holds) or a read (`load`: with the node's chain
//! reader over the `chain` import, for the three things a view reads of the node, plan 3.1;
//! `loadOwn`: a read that reads nothing of the node). skein next: no messages to the instance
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
/// The step's wire: the facts.
pub fn wire() !submit.Wire {
    return .{ .ctx = &dummy, .emitFn = emitImpl2 };
}

/// The network a chain state not yet written is on (genesis defaults.walletNetwork, else main).
pub fn network(in: Value) !c.chain.Network {
    const name = if (in.get("defaults")) |d| d.getText("walletNetwork") orelse "main" else "main";
    return c.chain.Network.parse(name) orelse error.BadConfig;
}

/// A READ's overlay state with the node's chain reader (skein-sdk `chain.state.State` over
/// `vm.nodeStore()`, the `chain` import: the install's node through the kernel's chain service), read
/// only, for a BEEF's merkle paths, `/admitted`'s BUMPs and outside spends (plan 3.1). Never in a step
/// (`loadStep`), where the import is refused, nor in the gate (WP-O3: `loadOwn`).
pub fn load(a: Allocator, in: Value) !state.State {
    var st = state.State.init(a, vm.store(), calls.appOf(in));
    const ch = try a.create(state.Chain);
    ch.* = state.Chain.init(a, vm.nodeStore(), try network(in), "chain");
    st.ch = ch;
    return st;
}

/// A READ that reads nothing of the node (WP-O2: `/totals`, `submitted`, `synced`, the gate): the
/// overlay's own facts alone (a node read fails `NoChainInStep`).
pub fn loadOwn(a: Allocator, in: Value) !state.State {
    return state.State.init(a, vm.store(), calls.appOf(in));
}

/// A STEP's overlay state (WP-O1): its own facts, the step's included; no node (a step reads only
/// what its instance holds; a node read refuses, `State.chainRead`).
pub fn loadStep(a: Allocator, in: Value) !state.State {
    return state.State.init(a, vm.store(), calls.appOf(in));
}

fn emitImpl(_: *anyopaque, a: Allocator, ev: Value) anyerror![]const u8 {
    return vm.emitEvent(a, ev);
}
fn keepImpl(_: *anyopaque, cid: []const u8) anyerror!void {
    return vm.keep(cid);
}
fn loadImpl(_: *anyopaque, a: Allocator, in: Value) anyerror!state.State {
    return loadStep(a, in);
}

/// A registration's effects (registry.zig), over the `skein` imports: the step's (or, by call, the
/// calling step's) facts and kept records.
pub fn effects() registry.Fx {
    return .{ .ctx = &dummy, .store = vm.store(), .heads = heads(), .caller = caller(), .emitFn = emitImpl, .keepFn = keepImpl, .loadFn = loadImpl };
}
