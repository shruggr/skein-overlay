//! The engine's wiring over the `skein` imports (the `sk` module, vm.zig):
//! its configuration (config.zig, through the `head` import), its calls of
//! topics and lookup services (`call`), the chain app's ingest (an in-VM call), the facts, the
//! subscriptions (0.28.0, `on(name, fn)`), the launched re-judge steps (skein next: `launch`, not
//! awaited), and the chain state and the overlay's state as a step or a call loads them. skein
//! next: no messages to the instance itself, no answers to a submitter, no address book, no gossip
//! out. wasm32-wasi only.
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
/// 0.28.0: the engine's app subscribes its fn `chainTx` (`<its role>.chainTx`) to `name`.
fn subscribeImpl(_: *anyopaque, a: Allocator, name: []const u8) anyerror!void {
    const role = try config.selfRole(a, vm.store(), step_in, null);
    try vm.on(name, try std.fmt.allocPrint(a, "{s}.{s}", .{ role, submit.chain_tx_fn }));
}

/// The chain app's `ingest`, an in-VM call (0.26.0, skein-chain 0.10.0): its program is the one the
/// chain app's record names (`chain/app` `programs.chain`).
fn ingestImpl(_: *anyopaque, a: Allocator, arg: Value) anyerror!Value {
    const rc = (try vm.head(a, chain_app_head)) orelse return error.NoChainApp;
    const app = try vm.store().getValue(a, rc);
    const program = (app.get("programs") orelse return error.NoChainApp).getCid(submit.chain_app) orelse return error.NoChainApp;
    return vm.call(a, program, "ingest", arg);
}
fn ingestErrorImpl(_: *anyopaque, _: anyerror) []const u8 {
    return vm.lastError();
}
fn chainHeadImpl(_: *anyopaque, a: Allocator) anyerror!?[]const u8 {
    return vm.head(a, state.chain_head);
}

/// skein next (SPEC 7): a step of the engine's own program launched on `args` (put as a record), not
/// awaited — the engine's program the configuration names (`engine`: an in-VM call's, the app's role
/// `overlay`), else the step's own.
fn launchImpl(_: *anyopaque, a: Allocator, args: Value) anyerror!void {
    const s = vm.store();
    const program = step_in.getCid("engine") orelse (try config.selfProgram(a, s, step_in, null)) orelse return error.NoEngineProgram;
    _ = try vm.launch(a, program, try s.putValue(a, args));
}

/// The chain app's record: `chain/app`.
const chain_app_head = submit.chain_app ++ "/app";

/// The step's wire: the facts, the subscriptions, the launches, the chain app's ingest and head.
pub fn wire(in: Value) !submit.Wire {
    step_in = in;
    return .{ .ctx = &dummy, .emitFn = emitImpl2, .subscribeFn = subscribeImpl, .launchFn = launchImpl, .ingestFn = ingestImpl, .ingestErrorFn = ingestErrorImpl, .chainHeadFn = chainHeadImpl };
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

/// The overlay's state (`<app>/state`) over the chain app's (`chain/state`, read only), as the store
/// sees them now; `head` the overlay state's CID it loaded.
pub fn load(a: Allocator, in: Value) !struct { st: state.State, head: ?[]const u8 } {
    const s = vm.store();
    // The chain app's state, read only, through the SDK's one opener (shruggr/skein-sdk#1).
    const ch = try a.create(state.Chain);
    ch.* = try c.open(a, s, try vm.head(a, state.chain_head), try network(in));
    const h = try vm.head(a, try stateHead(a, in));
    return .{ .st = try state.State.load(a, s, h, ch), .head = h };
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
    const l = try load(a, in);
    return .{ .st = l.st, .head = l.head };
}
/// A register's seed taken in in this step (registry.zig `seeding`): the intake over the overlay's
/// state, judged by `topic` alone; the state saved, the records kept, the beats re-declared.
fn seedImpl(_: *anyopaque, a: Allocator, in: Value, topic: []const u8, seed: Value) anyerror!Value {
    const beef = submit.Input.of(seed) orelse return error.BadSeed;
    var loaded = try load(a, in);
    loaded.st.now = @intCast(in.getUint("at") orelse (if (in.get("step")) |sv| sv.getUint("at") else null) orelse 0);
    const cx = submit.Ctx{ .a = a, .caller = caller(), .wire = try wire(in), .st = &loaded.st, .in = in };
    const t = try submit.take(cx, beef, &.{topic}, null);
    for (t.stepped.records) |r| try vm.keep(r);
    _ = try @import("engine.zig").emitBeats(a, in, &loaded.st);
    const new_state = try loaded.st.save();
    if (loaded.head == null or !std.mem.eql(u8, loaded.head.?, new_state)) try vm.advance(try stateHead(a, in), new_state);
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(t.txid)) } },
        .{ .key = "outcome", .value = .{ .text = @tagName(t.outcome) } },
    });
    if (t.reason) |r| try es.append(a, .{ .key = "reason", .value = .{ .text = r } });
    return .{ .map = es.items };
}

/// A registration's effects (registry.zig), over the `skein` imports: the step's (or, by call, the
/// calling step's) head moves, events and kept records.
pub fn effects() registry.Fx {
    return .{ .ctx = &dummy, .store = vm.store(), .heads = heads(), .caller = caller(), .advanceFn = advanceImpl, .emitFn = emitImpl, .keepFn = keepImpl, .loadFn = loadImpl, .seedFn = seedImpl };
}
