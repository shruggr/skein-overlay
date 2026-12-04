//! The lookup contract (BRC-24 LookupService, issues #36, #50): a lookup
//! service is a program, pluggable in the submission flow as topic managers
//! are. It keeps its own storage — named maps (the shared MST module,
//! the SDK chain library's store.zig) under its own head `<app>/ls_<service>`
//! (the app it is part of: the engine names it, `app`, in every call), a record
//!
//!   {kind: "lookup-state", service, maps: {name: root | null}}
//!
//! — written only through its hooks, which the overlay engine calls (in-VM
//! calls, in the step that admits a submission or applies a rejection) with
//! CIDs, never bytes; the service reads the transactions through `get`:
//!
//!   fn "admitted"  {kind: "lookup-hook", app, service, topic, tx: <bitcoin-tx CID>, outputsToAdmit: [vout], coinsRetained: [input index]}
//!   fn "spent"     {kind: "lookup-hook", app, service, topic, outpoint: {tx: <CID>, vout}, spendingTx: <CID>}
//!   fn "rejected"  {kind: "lookup-hook", app, service, topic, tx: <CID>, givenBack: [input index]}
//!                  (0.26.0: `givenBack` the inputs whose coins are live in the topic again — a coin
//!                  another admitted transaction consumes, a proven winner, is not among them; a
//!                  native hook reads it as `svc.given_back`, null from an engine before 0.26.0)
//!
//! (each may be a no-op). A hook answers `{kind: "lookup-hooked", fn, beats?:
//! {<service>: bytes}}`: `beats` (0.12.0), when the hook changed what a
//! service it serves says on its beat (`Service.beat`), the new body per
//! service name — the engine re-declares that service's beacon on
//! `<service>-live` with it (a registered service; topics.zig `beatEvents`).
//! **Events are the lookup's own** (0.27.0, David 2026-11-10: "The Lookup is what handles its own
//! storage and events. The overlay is completely ignorant to it"): `Service.emit` raises the event
//! with the kernel right there, in the hook's own execution (an in-VM callee of the engine's step,
//! as the chain app emits from its `ingest`); nothing is collected or handed back. `Service.events`
//! reads the event index the same way. A hook answer that still carries `events` (a lookup built
//! for the 0.20.4 contract) fails the step: `error.LookupHandsBackEvents`, the lookup named.
//! The body at the declaration (`registerLookup`) is fn "beat"'s:
//!
//!   fn "beat"      {kind: "lookup-beat", app, service, program}  →  {kind: "lookup-beat", body: bytes}
//!
//! (`Spec.beat`; none: an empty body). What the body says is the service's
//! own (David, 2026-10-09: "A lookup's beat body is the lookup program's
//! own"). The service answers queries from its maps — a read (#40): the
//! `/lookup` route calls fn "lookup" with
//!
//!   {kind: "lookup-call", app, service, query}          (query: the client's JSON as dag-cbor)
//!
//! and the answer is the call's answer (dag-cbor on stdout), one of
//!
//!   {kind: "lookup-answer", type: "output-list", outputs: [{beef, outputIndex, context?}]}
//!   {kind: "lookup-answer", type: "freeform", result}
//!
//! Each output's `beef` is the Atomic BEEF of its transaction, built from the
//! chain app's records (its head `chain/state`, read only: ancestry back to
//! proven transactions, with their BUMPs).
//!
//! A lookup service answers its own metadata and documentation (the
//! LookupService's getMetaData and getDocumentation): the engine's listing
//! and documentation routes call fn "metadata" or fn "documentation" with
//!
//!   {kind: "lookup-describe", app, service}
//!
//! and the answer is
//!
//!   {kind: "metadata", name, shortDescription, iconURL?, version?, informationURL?}
//!   {kind: "documentation", documentation: <markdown>}
//!
//! A service is `pub fn main() u8 { return lookup.main(spec); }` with a
//! `Spec`: its map names, `answer`, and the hooks it implements. It may
//! define, beside `main`,
//!
//!   pub fn metadata(a, service: []const u8) !lookup.Metadata
//!   pub fn documentation(a, service: []const u8) ![]const u8
//!
//! and `main` finds them. One it does not define answers the default: name
//! the configured service name, shortDescription "", documentation "". How a
//! service answers is its own: a literal, or a file it reads from its tree.
//! This file is the module `lookup` of the skein-overlay package
//! (`@import("lookup")`).
const std = @import("std");
const c = @import("chain");

const cbor = c.cbor;
const Value = cbor.Value;
/// The chain app's state (shruggr/skein-chain), read only.
pub const Chain = c.state.State;
const Store = c.store.Store;
const Map = c.store.Map;
const Transaction = c.bsvz.transaction.Transaction;
const Allocator = std.mem.Allocator;

/// The head the chain state lives under in an instance with its own chain app. WP-O2: no lookup reads
/// it any more (`main` asks the `chain` import); kept for the apps whose sources name it.
pub const chain_head = "chain/state";

pub const Output = struct { txid: [32]u8, vout: u32, context: ?[]const u8 = null };

pub const Answer = union(enum) {
    output_list: []const Output,
    freeform: Value,
};

/// A transaction a hook is about: its CID, txid, and the transaction its block decodes to.
pub const Tx = struct { cid: []const u8, txid: [32]u8, tx: Transaction };

pub const Outpoint = struct { txid: [32]u8, vout: u32 };

/// The head an index lives under: `<app>/ls_<name>` — a head under its app's name (a name
/// `ls_x` is `<app>/ls_x`).
pub fn headName(a: Allocator, app: []const u8, service: []const u8) ![]u8 {
    if (std.mem.startsWith(u8, service, "ls_")) return std.mem.concat(a, u8, &.{ app, "/", service });
    return std.mem.concat(a, u8, &.{ app, "/ls_", service });
}

/// The app a call names (`app`; none: "overlay").
pub fn appOf(arg: Value) []const u8 {
    return arg.getText("app") orelse "overlay";
}

/// The program's index (skein-overlay 0.11.0): one for every service name it serves — the
/// program's own `Spec.index`, else `ls_<role>` after the role the engine calls it as (the
/// call's `program`), else (an engine before 0.11.0, which names no role) the called name.
pub fn indexOf(a: Allocator, spec: Spec, arg: Value) ![]const u8 {
    if (spec.index) |x| return x;
    if (arg.getText("program")) |role| return if (std.mem.startsWith(u8, role, "ls_")) role else std.mem.concat(a, u8, &.{ "ls_", role });
    return arg.getText("service") orelse error.BadArgs;
}

/// A lookup service's own storage: its named maps, loaded from its index's state record (null:
/// new). `name` is the service name it was called as; `index` the index every name of the
/// program shares (`indexOf`), what the state record names.
pub const Service = struct {
    arena: Allocator,
    store: Store,
    name: []const u8,
    index: []const u8,
    names: []const []const u8,
    maps: *c.store.Maps,
    m: []Map,
    /// The beat bodies a hook set (`beat`), in order: the hook's answer carries them (0.12.0).
    beats: std.ArrayList(Beat) = .empty,

    /// The kernel the service raises and reads events with (0.27.0): `main`'s is the VM's (the
    /// `emit` and `events` imports, in the hook's own execution); a native caller passes its own
    /// (`handleWith`), or none (`handle`: an emit is refused, `error.NoKernel`).
    kernel: ?Kernel = null,
    /// The app the call names (`appOf`): what a service's event names start with.
    app: []const u8 = "overlay",

    /// In a `rejected` hook (0.26.0): the input indices of the rejected transaction whose coins are
    /// live in the topic again (`givenBack`); a coin another admitted transaction consumes is not
    /// among them. Null: the argument carries none (an engine before 0.26.0).
    given_back: ?[]const u32 = null,

    pub const Beat = struct { service: []const u8, body: []const u8 };

    /// Raise `event` (`{event: <name>, …fields}`, the name under the app's own name) with the kernel,
    /// now, in this hook's execution (0.27.0): the kernel stamps the emitting program's app. Nothing
    /// goes back to the engine.
    pub fn emit(self: *Service, event: Value) !void {
        const k = self.kernel orelse return error.NoKernel;
        try k.emitFn(k.ctx, self.arena, event);
    }

    /// The event index read (skein 0.5.0 `events`: `{name | prefix, after?, limit?, latest?}` →
    /// `[{name, place, cid, record}]`), with the kernel the service was given.
    pub fn events(self: *Service, query: Value) !Value {
        const k = self.kernel orelse return error.NoKernel;
        return k.eventsFn(k.ctx, self.arena, query);
    }

    /// The latest record under exactly `name`, or null.
    pub fn latest(self: *Service, name: []const u8) !?Value {
        const got = try self.events(.{ .map = try self.arena.dupe(cbor.Entry, &.{
            .{ .key = "name", .value = .{ .text = name } },
            .{ .key = "latest", .value = .{ .boolean = true } },
        }) });
        if (got != .array or got.array.len == 0) return null;
        return got.array[got.array.len - 1].get("record");
    }

    /// A hook's word that `service` (a name this program serves) now beats `body` on
    /// `<service>-live` (0.12.0): the engine re-declares its beacon (a later one for the same name
    /// replaces it).
    pub fn beat(self: *Service, service: []const u8, body: []const u8) !void {
        try self.beats.append(self.arena, .{ .service = try self.arena.dupe(u8, service), .body = try self.arena.dupe(u8, body) });
    }

    /// `name` both the called name and the index (one name, one index).
    pub fn load(a: Allocator, s: Store, name: []const u8, names: []const []const u8, state: ?[]const u8) !Service {
        return loadIndex(a, s, name, name, names, state);
    }

    pub fn loadIndex(a: Allocator, s: Store, name: []const u8, index: []const u8, names: []const []const u8, state: ?[]const u8) !Service {
        const maps = try c.store.Maps.create(a, s);
        var roots: ?Value = null;
        if (state) |sc| {
            const v = try s.getValue(a, sc);
            if (!std.mem.eql(u8, v.getText("kind") orelse "", "lookup-state")) return error.BadState;
            if (!std.mem.eql(u8, v.getText("service") orelse "", index)) return error.BadState;
            roots = v.get("maps") orelse return error.BadState;
        }
        const m = try a.alloc(Map, names.len);
        for (names, m) |n, *x| x.* = maps.map(if (roots) |r| r.getCid(n) else null);
        return .{ .arena = a, .store = s, .name = name, .index = index, .names = names, .maps = maps, .m = m };
    }

    pub fn map(self: *Service, name: []const u8) *Map {
        for (self.names, self.m) |n, *x| if (std.mem.eql(u8, n, name)) return x;
        std.debug.panic("lookup service {s}: no map {s}", .{ self.name, name });
    }

    pub fn dirty(self: *const Service) bool {
        for (self.m) |x| if (x.dirty) return true;
        return false;
    }

    /// Flush the maps' new nodes and put the state record naming their roots; → its CID.
    pub fn save(self: *Service) ![]const u8 {
        const es = try self.arena.alloc(cbor.Entry, self.names.len);
        for (self.names, self.m, es) |n, *x, *e| {
            try x.flush();
            e.* = .{ .key = n, .value = if (x.root) |r| .{ .cid = r } else .null };
        }
        return self.store.putValue(self.arena, .{ .map = try self.arena.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "lookup-state" } },
            .{ .key = "service", .value = .{ .text = self.index } },
            .{ .key = "maps", .value = .{ .map = es } },
        }) });
    }

    /// A transaction by CID, read through `get` and decoded.
    pub fn tx(self: *Service, tc: []const u8) !Tx {
        const txid = c.store.bitcoinHash(tc) orelse return error.BadArgs;
        const raw = self.store.get(self.arena, tc) catch return error.UnknownTransaction;
        return .{ .cid = tc, .txid = txid, .tx = Transaction.parse(self.arena, raw) catch return error.BadTransaction };
    }
};

/// A lookup service's metadata (BRC-24's listing entry). `name` null: the configured service name.
pub const Metadata = struct {
    name: ?[]const u8 = null,
    short_description: []const u8 = "",
    icon_url: ?[]const u8 = null,
    version: ?[]const u8 = null,
    information_url: ?[]const u8 = null,
};

/// Answer fn "metadata" or fn "documentation" from `Program`'s own (a namespace: the program's
/// root; `main` passes it), else the default.
pub fn describe(a: Allocator, comptime Program: type, func: []const u8, args: Value) !Value {
    if (!std.mem.eql(u8, args.getText("kind") orelse "", "lookup-describe")) return error.BadArgs;
    const name = args.getText("service") orelse return error.BadArgs;
    if (std.mem.eql(u8, func, "metadata")) {
        const m: Metadata = if (@hasDecl(Program, "metadata")) try Program.metadata(a, name) else .{};
        var es: std.ArrayList(cbor.Entry) = .empty;
        try es.appendSlice(a, &.{
            .{ .key = "kind", .value = .{ .text = "metadata" } },
            .{ .key = "name", .value = .{ .text = m.name orelse name } },
            .{ .key = "shortDescription", .value = .{ .text = m.short_description } },
        });
        if (m.icon_url) |x| try es.append(a, .{ .key = "iconURL", .value = .{ .text = x } });
        if (m.version) |x| try es.append(a, .{ .key = "version", .value = .{ .text = x } });
        if (m.information_url) |x| try es.append(a, .{ .key = "informationURL", .value = .{ .text = x } });
        return .{ .map = es.items };
    }
    if (std.mem.eql(u8, func, "documentation")) {
        const d: []const u8 = if (@hasDecl(Program, "documentation")) try Program.documentation(a, name) else "";
        return .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "documentation" } },
            .{ .key = "documentation", .value = .{ .text = d } },
        }) };
    }
    return error.UnknownFunction;
}

/// What a service raises and reads events with (0.27.0): the VM's imports in a program, a test's own natively.
pub const Kernel = struct {
    ctx: *anyopaque,
    emitFn: *const fn (ctx: *anyopaque, a: Allocator, event: Value) anyerror!void,
    eventsFn: *const fn (ctx: *anyopaque, a: Allocator, query: Value) anyerror!Value,
};

pub const Spec = struct {
    /// The names of the service's maps (its state record's `maps`).
    maps: []const []const u8,
    /// The index every service name of the program shares, its head `<app>/<index>` (`indexOf`);
    /// null: `ls_<role>` after the role the engine calls it as.
    index: ?[]const u8 = null,
    /// `ch`: the chain state, read only (an output's spender, its BEEF).
    answer: *const fn (a: Allocator, svc: *Service, ch: *Chain, query: Value) anyerror!Answer,
    admitted: ?*const fn (a: Allocator, svc: *Service, topic: []const u8, tx: Tx, outputs_to_admit: []const u32, coins_retained: []const u32) anyerror!void = null,
    spent: ?*const fn (a: Allocator, svc: *Service, topic: []const u8, outpoint: Outpoint, spending: Tx) anyerror!void = null,
    rejected: ?*const fn (a: Allocator, svc: *Service, topic: []const u8, tx: Tx) anyerror!void = null,
    /// fn "beat" (0.12.0): the body the service (`svc.name`) beats on `<service>-live` when its beacon
    /// is declared. Null: an empty body.
    beat: ?*const fn (a: Allocator, svc: *Service) anyerror![]const u8 = null,
};

fn uintList(a: Allocator, v: ?Value) ![]u32 {
    const items = if (v) |x| (if (x == .array) x.array else return error.BadArgs) else return &.{};
    const out = try a.alloc(u32, items.len);
    for (items, out) |it, *o| o.* = if (it == .uint and it.uint <= std.math.maxInt(u32)) @intCast(it.uint) else return error.BadArgs;
    return out;
}

/// Run one hook (fn "admitted" / "spent" / "rejected") on the service's storage.
pub fn hook(a: Allocator, spec: Spec, svc: *Service, func: []const u8, arg: Value) !void {
    if (!std.mem.eql(u8, arg.getText("kind") orelse "", "lookup-hook")) return error.BadArgs;
    const topic = arg.getText("topic") orelse return error.BadArgs;
    if (std.mem.eql(u8, func, "admitted")) {
        const f = spec.admitted orelse return;
        return f(a, svc, topic, try svc.tx(arg.getCid("tx") orelse return error.BadArgs), try uintList(a, arg.get("outputsToAdmit")), try uintList(a, arg.get("coinsRetained")));
    } else if (std.mem.eql(u8, func, "spent")) {
        const f = spec.spent orelse return;
        const op = arg.get("outpoint") orelse return error.BadArgs;
        const src = c.store.bitcoinHash(op.getCid("tx") orelse return error.BadArgs) orelse return error.BadArgs;
        const vout = op.getUint("vout") orelse return error.BadArgs;
        return f(a, svc, topic, .{ .txid = src, .vout = @intCast(vout) }, try svc.tx(arg.getCid("spendingTx") orelse return error.BadArgs));
    } else if (std.mem.eql(u8, func, "rejected")) {
        const f = spec.rejected orelse return;
        svc.given_back = if (arg.get("givenBack") != null) try uintList(a, arg.get("givenBack")) else null;
        return f(a, svc, topic, try svc.tx(arg.getCid("tx") orelse return error.BadArgs));
    } else return error.UnknownFunction;
}

/// The answer record for a lookup-call: outputs with their transactions' BEEF.
pub fn answerRecord(a: Allocator, spec: Spec, svc: *Service, ch: *Chain, args: Value) !Value {
    if (!std.mem.eql(u8, args.getText("kind") orelse "", "lookup-call")) return error.BadArgs;
    const ans = try spec.answer(a, svc, ch, args.get("query") orelse .null);
    switch (ans) {
        .freeform => |v| return .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "lookup-answer" } },
            .{ .key = "type", .value = .{ .text = "freeform" } },
            .{ .key = "result", .value = v },
        }) },
        .output_list => |outs| {
            // One BEEF per transaction, shared by its outputs.
            var beefs = std.AutoHashMap([32]u8, []const u8).init(a);
            const items = try a.alloc(Value, outs.len);
            for (outs, items) |o, *it| {
                const gop = try beefs.getOrPut(o.txid);
                if (!gop.found_existing) gop.value_ptr.* = (try ch.beefOf(o.txid)) orelse return error.UnknownTransaction;
                var es: std.ArrayList(cbor.Entry) = .empty;
                try es.appendSlice(a, &.{
                    .{ .key = "beef", .value = .{ .bytes = gop.value_ptr.* } },
                    .{ .key = "outputIndex", .value = .{ .uint = o.vout } },
                });
                if (o.context) |cx| try es.append(a, .{ .key = "context", .value = .{ .bytes = cx } });
                it.* = .{ .map = es.items };
            }
            return .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "kind", .value = .{ .text = "lookup-answer" } },
                .{ .key = "type", .value = .{ .text = "output-list" } },
                .{ .key = "outputs", .value = .{ .array = items } },
            }) };
        },
    }
}

/// What a call of the service comes to: its answer, and its state record if a hook changed it.
pub const Handled = struct { answer: Value, state: ?[]const u8 = null };

/// One call of the service (fn "lookup" or a hook) over its storage (`state`:
/// its head's record) and, for a lookup, the node (`node`: the node's store — in `main` the `chain`
/// import's facts, vm.zig `nodeStore`, WP-O2 — read by skein-sdk `chain.state.State` on `network`).
/// What `main` runs; the tests call it directly.
pub fn handle(a: Allocator, spec: Spec, s: Store, network: c.chain.Network, state: ?[]const u8, node: ?Store, func: []const u8, arg: Value) !Handled {
    return handleWith(a, spec, s, network, state, node, func, arg, null);
}

/// `handle` with the kernel the service raises and reads events with (0.27.0; null: none).
pub fn handleWith(a: Allocator, spec: Spec, s: Store, network: c.chain.Network, state: ?[]const u8, node: ?Store, func: []const u8, arg: Value, kernel: ?Kernel) !Handled {
    const service = arg.getText("service") orelse return error.BadArgs;
    var svc = try Service.loadIndex(a, s, service, try indexOf(a, spec, arg), spec.maps, state);
    svc.kernel = kernel;
    svc.app = appOf(arg);
    if (std.mem.eql(u8, func, "lookup")) {
        var ch = Chain.init(a, node orelse return error.NoChainRead, network, "chain");
        return .{ .answer = try answerRecord(a, spec, &svc, &ch, arg) };
    }
    if (std.mem.eql(u8, func, "beat")) {
        if (!std.mem.eql(u8, arg.getText("kind") orelse "", "lookup-beat")) return error.BadArgs;
        const body: []const u8 = if (spec.beat) |f| try f(a, &svc) else "";
        return .{ .answer = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "lookup-beat" } },
            .{ .key = "body", .value = .{ .bytes = body } },
        }) } };
    }
    try hook(a, spec, &svc, func, arg);
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "kind", .value = .{ .text = "lookup-hooked" } },
        .{ .key = "fn", .value = .{ .text = func } },
    });
    if (svc.beats.items.len > 0) {
        const bs = try a.alloc(cbor.Entry, svc.beats.items.len);
        for (svc.beats.items, bs) |b, *o| o.* = .{ .key = b.service, .value = .{ .bytes = b.body } };
        try es.append(a, .{ .key = "beats", .value = .{ .map = bs } });
    }
    return .{ .answer = .{ .map = es.items }, .state = if (svc.dirty()) try svc.save() else null };
}

/// The program's main: a call — fn "lookup" (a read), fn "metadata" or
/// "documentation" (the service's own, else the default), fn "beat" (its beat body), or a hook (in a
/// step: the program's index `<app>/<index>` advances when its maps changed
/// — a head under its own app's name, so the kernel lets it).
pub fn main(comptime spec: Spec) u8 {
    const vm = @import("sk");
    const K = struct {
        var dummy: u8 = 0;
        fn emit(_: *anyopaque, a: Allocator, ev: Value) anyerror!void {
            _ = try vm.emitEvent(a, ev);
        }
        fn events(_: *anyopaque, a: Allocator, q: Value) anyerror!Value {
            return vm.events(a, q);
        }
    };
    const vm_kernel: Kernel = .{ .ctx = &K.dummy, .emitFn = K.emit, .eventsFn = K.events };
    const S = struct {
        fn run(a: Allocator) anyerror!void {
            const in = try vm.input(a);
            if (!std.mem.eql(u8, in.getText("kind") orelse "", "call")) return error.CalledOnly;
            const func = in.getText("fn") orelse return error.BadInput;
            const arg = try vm.callArg(a, in);
            if (std.mem.eql(u8, func, "metadata") or std.mem.eql(u8, func, "documentation"))
                return vm.answer(a, try describe(a, @import("root"), func, arg));
            const head = try headName(a, appOf(arg), try indexOf(a, spec, arg));
            // WP-O2: a lookup reads the node (its facts through the `chain` import; the instance
            // holds none of its own); nothing else here reads the node (a hook runs in a step).
            const node: ?c.store.Store = if (std.mem.eql(u8, func, "lookup")) vm.nodeStore() else null;
            const net_name = if (in.get("defaults")) |d| d.getText("walletNetwork") orelse "main" else "main";
            const network = c.chain.Network.parse(net_name) orelse return error.BadConfig;
            const h = try handleWith(a, spec, vm.store(), network, try vm.head(a, head), node, func, arg, vm_kernel);
            if (h.state) |sc| try vm.advance(head, sc);
            try vm.answer(a, h.answer);
        }
    };
    return vm.main("lookup", S.run);
}
