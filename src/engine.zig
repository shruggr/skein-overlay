//! overlay: the overlay engine (issues #36, #50, #57; re-split by skein #79; skein next, SPEC.md
//! section 7). Called, it is the overlay's checks and reads (routes.zig: `admits`, the listings and
//! documentation, `holds`, `anchors`, `admitted`, the sync read, `lookup`) and its in-VM entries
//! (`intake`, the registrations by call); stepped, it is:
//!
//!   request /<app>/submit     handler `submit` (role anyone, checks chain.beef + <app>.admits; no
//!                             recheck: the chain stage's recheck): the body is the envelope chain.beef wrote — the
//!                             intake (submit.zig `take`): the chain stage recorded it before this
//!                             handler (no `ingest` here); judged once, at the door: the check's
//!                             verdict record found in the entry's door.blocks, admitted from it
//!                             (O2-1); answered BRC-22's STEAK from the verdict
//!   request /<app>/sync       handler `syncIntake` (role anyone, checks chain.beef; recheck <app>.unjudged:
//!                             a delivery judged already refused 409 ERR_JUDGED, F1): what the
//!                             host fetched from a peer, the same intake, and
//!                             it may be left undecided; answered {txid, verdict}
//!   request /<app>/register,  handlers `register`, `deregister`, `registerLookup`, `deregisterLookup`
//!   …                         (role root): body dag-cbor {topic, program} / {topic} / {service,
//!                             program, topics?} / {service} (registry.zig; CF1: no BEEF, no seed);
//!                             a register subscribes `rebeat` to `<app>/terms` (CF2); answered
//!                             {fn, result} | {fn, error}
//!   fn `chainTx`              the step of the app's subscription to a transaction's `chain/tx/<txid>`,
//!                             made at its intake (args {event, box: <the name>, fn}): the chain state
//!                             read, the same work the intake ran directly (submit.zig `alignWithChain`)
//!   fn `rejudge`              a launched step `{fn: "rejudge", txid}` (submit.zig `rejudge`): one
//!                             transaction recorded as undecided judged again, when a transaction it
//!                             spends from was admitted
//!   fn `rebeat`               the step of the subscription a register makes on the app's fact
//!                             `<app>/terms` (CF2): every registered topic's liveness and beacon
//!                             re-declared (0.16.0; the head `<app>/terms` read again; nothing in the
//!                             overlay raises the fact — the app's program that writes the head does)
//!
//!   configured topics and    (0.17.0, configured.zig) every step first declares the topics and
//!   lookups                  lookup services `config.overlay` names (not registered) — liveness and
//!                            a beacon on `<name>-live`, as a registration's — when the configuration
//!                            differs from what the head `<app>/configured` says was declared; a
//!                            dropped name gets unliveness / unbeacon.
//!
//! The state is the overlay's own, under its app's name (state.zig: `<app>/state`), over the
//! chain app's (`chain/state`), read only. The topics and lookup services are the app's (#72,
//! config.zig): `config.overlay` of the app record `<app>/app`, the topics registered under
//! `<app>/topics` and the lookup services registered under `<app>/lookups`, read at every step
//! and call.
//!
//! Every step keeps its result record; a request handler prints its answer, the others the record's CID:
//!
//!   {kind: "overlay-result", op: "submit" | "syncIntake" | "heard" | "rejudge" | "intake", txid,
//!    outcome?, heard?, admitted?, steak?, admissions?, unapplied?, launched?, beats?, refs, state}
//!   {kind: "overlay-result", op: "register" | "deregister", topic, active, changed, topics?}
//!   {kind: "overlay-result", op: "registerLookup" | "deregisterLookup", service, active, changed,
//!    lookups?}
//!   {kind: "overlay-result", op, error}                         refused
const std = @import("std");
const c = @import("chain");
const vm = @import("sk");
const ev_ = @import("engine_vm.zig");
const routes = @import("routes.zig");
const submit = @import("submit.zig");
const calls = @import("calls.zig");
const config = @import("config.zig");
const topics = @import("topics.zig");
const lookups = @import("lookups.zig");
const configured = @import("configured.zig");
const registry = @import("registry.zig");

const cbor = c.cbor;
const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub fn main() u8 {
    return vm.main("overlay", runNamed);
}

/// `run`, the lookup the engine refused named on the step's error line (0.27.0: a hook answer that
/// still hands back `events`).
fn runNamed(a: Allocator) anyerror!void {
    run(a) catch |e| {
        if (e == error.LookupHandsBackEvents) vm.noteError(std.fmt.allocPrint(a, "lookup program {s} handed back `events` (built for the 0.20.4 contract): rebuild it against skein-overlay 0.27.0, where a lookup raises its own events", .{calls.refused_by}) catch "a lookup handed back `events`");
        return e;
    };
}

const resultRecord = registry.resultRecord;
const cids = registry.cids;
const hexes = registry.hexes;
const steakOf = registry.steakOf;

/// The beacons the step re-declares (0.12.0, topics.zig `beatEvents`): each registered topic whose beat
/// (view digest, tip anchor, tail) it changed, each registered lookup service its hooks gave a new body; emitted. → how
/// many.
pub fn emitBeats(a: Allocator, step: Value, st: *@import("state.zig").State) !usize {
    const changes = try st.beatChanges();
    if (changes.len == 0 and st.lookup_beats.items.len == 0) return 0;
    const s = vm.store();
    const app = calls.appOf(step);
    const troot = try vm.head(a, try topics.headName(a, app));
    const tl = try topics.entriesOf(a, if (troot) |r| try s.getValue(a, r) else null);
    const services = try lookupNames(a, step);
    const roles = (try rolesNow(a, step)) orelse return 0; // a bad configuration: registering is refused
    // 0.17.0: the configured topics and services beat as the registered ones (configured.zig).
    const conf = try configuredNow(a, step, tl, services);
    const evs = try topics.beatEvents(a, roles, try std.mem.concat(a, topics.Entry, &.{ tl, conf.topics }), try std.mem.concat(a, []const u8, &.{ services, try configured.lookupNames(a, conf) }), changes, st.lookup_beats.items);
    for (evs) |e| _ = try vm.emitEvent(a, e);
    return evs.len;
}

/// The engine's roles (config.zig `rolesOf`; null: a bad configuration, error.BadRoles) with the
/// beat's terms (0.16.0): the record of the head `<app>/terms` the app writes (config.zig `termsOf`),
/// read now, at each beacon declaration.
fn rolesNow(a: Allocator, step: Value) !?topics.Roles {
    return registry.roles(a, ev_.effects(), step);
}

/// `rebeat` (0.16.0; skein next: a fact's subscription step — no message from the instance itself):
/// the app's program that wrote the head `<app>/terms` (skein-amm's amm-validator, on root's
/// `terms`) raises the fact; the engine sees no other program's head change in a step of its own.
/// Every registered topic's liveness and beacon are re-declared (0.20.1: the liveness too, the pair a
/// register declares, `topics.rebeatEvents`): the market's window now, the beat body now (the terms the
/// head's, or none). Each registered and (0.20.2) configured lookup service's liveness is re-declared
/// with the window now; its
/// beacon is its program's (the body its fn "beat" answers, not at hand here) and stays. Nothing is
/// written. Result `{op: "rebeat", beats, windows}` (beacons and liveness windows re-declared), or
/// `{op, error}` on a bad configuration.
fn rebeatStep(a: Allocator, step: Value) !void {
    const s = vm.store();
    var fields: std.ArrayList(cbor.Entry) = .empty;
    if (try rolesNow(a, step)) |roles| {
        const troot = try vm.head(a, try topics.headName(a, calls.appOf(step)));
        const registered = try topics.entriesOf(a, if (troot) |r| try s.getValue(a, r) else null);
        const services = try lookupNames(a, step);
        // 0.17.0: the configured topics' beacons too (configured.zig); 0.20.2: the configured lookups' liveness.
        const conf = try configuredNow(a, step, registered, services);
        const tl = try std.mem.concat(a, topics.Entry, &.{ registered, conf.topics });
        var loaded = try ev_.load(a, step);
        const beats = try a.alloc(@import("state.zig").Beat, tl.len);
        for (tl, beats) |e, *b| b.* = try loaded.st.beat(e.topic);
        const evs = try topics.rebeatEvents(a, roles, tl, beats);
        for (evs) |e| _ = try vm.emitEvent(a, e);
        const lev = try topics.rebeatLookupEvents(a, roles, services, try configured.lookupNames(a, conf));
        for (lev) |e| _ = try vm.emitEvent(a, e);
        try fields.append(a, .{ .key = "beats", .value = .{ .uint = tl.len } });
        try fields.append(a, .{ .key = "windows", .value = .{ .uint = tl.len + lev.len } });
    } else try fields.append(a, .{ .key = "error", .value = .{ .text = "rebeat: the configuration's roles are config.overlay.market {window: <ms>} and config.overlay.validator {every: <ms>}, each from 1000 ms to a day" } });
    _ = try vm.finish(a, s, try resultRecord(a, "rebeat", fields.items));
}

/// What the configuration beats now (configured.zig `of`): its topics and lookup services beside the
/// registered ones (`registered`, `services`), and its terms. No app record (a genesis-wired engine): nothing.
fn configuredNow(a: Allocator, step: Value, registered: []const topics.Entry, services: []const []const u8) !configured.Now {
    const s = vm.store();
    const app = (try config.appRecord(a, s, ev_.heads(), try config.selfProgram(a, s, step, null))) orelse return .{};
    return configured.of(a, app, registered, services);
}

/// 0.17.0 (shruggr/skein-amm#4): the configured topics and lookup services declared — liveness and a
/// beacon on `<name>-live`, as a registration's (topics.zig `roleEvents`) — on the engine's first
/// step after it sees the configuration, and again whenever it changes (configured.zig: the head
/// `<app>/configured` keeps what was declared; a name dropped from the configuration gets unliveness
/// and unbeacon). A change of `config.overlay.terms` re-declares the registered topics' beacons too
/// (their bodies carry the terms while the head `<app>/terms` is unset). Nothing configured and
/// nothing declared before: nothing written. → the events emitted.
fn declareConfigured(a: Allocator, step: Value) !usize {
    const s = vm.store();
    const app = calls.appOf(step);
    const troot = try vm.head(a, try topics.headName(a, app));
    const registered = try topics.entriesOf(a, if (troot) |r| try s.getValue(a, r) else null);
    const now = try configuredNow(a, step, registered, try lookupNames(a, step));
    const head = try configured.headName(a, app);
    const proot = try vm.head(a, head);
    const prev: ?Value = if (proot) |r| try s.getValue(a, r) else null;
    const rec = try configured.recordOf(a, now);
    if (prev == null and now.topics.len == 0 and now.lookups.len == 0 and now.terms == null) return 0;
    if (try configured.same(a, prev, rec)) return 0;
    const roles = (try rolesNow(a, step)) orelse return 0; // a bad configuration: as a register, nothing declared
    var evs: std.ArrayList(Value) = .empty;
    for (try configured.dropped(a, try configured.namesOf(a, prev, "topics"), try configured.topicNames(a, now))) |t|
        try evs.appendSlice(a, try topics.roleEvents(a, false, t, roles, ""));
    for (try configured.dropped(a, try configured.namesOf(a, prev, "lookups"), try configured.lookupNames(a, now))) |l|
        try evs.appendSlice(a, try topics.roleEvents(a, false, l, roles, ""));
    var loaded = try ev_.load(a, step);
    for (now.topics) |e| try evs.appendSlice(a, try topics.roleEvents(a, true, e.topic, roles, try topics.beatBody(a, try loaded.st.beat(e.topic), roles.terms)));
    for (now.lookups) |e| try evs.appendSlice(a, try topics.roleEvents(a, true, e.service, roles, try calls.lookupBeat(a, ev_.caller(), step, e.service, e.program)));
    if (try configured.termsChanged(a, prev, rec)) {
        const beats = try a.alloc(@import("state.zig").Beat, registered.len);
        for (registered, beats) |e, *b| b.* = try loaded.st.beat(e.topic);
        try evs.appendSlice(a, try topics.rebeatEvents(a, roles, registered, beats));
    }
    for (evs.items) |e| _ = try vm.emitEvent(a, e);
    try vm.advance(head, try s.putValue(a, rec));
    return evs.items.len;
}

/// The registered lookup services' names (`<app>/lookups`).
fn lookupNames(a: Allocator, step: Value) ![]const []const u8 {
    return registry.lookupNames(a, ev_.effects(), step);
}

fn run(a: Allocator) anyerror!void {
    const in = try vm.input(a);
    if (eql(u8, in.getText("kind") orelse "", "call")) return routes.call(a, in);
    // The topics, lookup services, programs and the app's name: the app record's (config.zig), else the genesis's.
    const step = try ev_.configured(a, in, null);
    // 0.17.0: the configured topics and lookups beat, declared on the first step that sees them.
    _ = try declareConfigured(a, step);
    const args = step.get("args") orelse return error.BadInput;
    const func = args.getText("fn") orelse "";
    // 0.28.0: the app's subscription to a transaction's `chain/tx/<txid>` (fn `chainTx`), stepped by the fact.
    if (eql(u8, func, submit.chain_tx_fn) and args.getCid("event") != null) return chainTxStep(a, step, args);
    // skein next (SPEC 7): a launched re-judge of one undecided transaction.
    if (eql(u8, func, submit.rejudge_fn)) return rejudgeStep(a, step, args);
    // 0.16.0: a rebeat — CF2: the step of the subscription a register made on `<app>/terms`.
    if (eql(u8, func, registry.rebeat_fn) and args.getCid("event") != null) return rebeatStep(a, step);
    // The request rows' handlers (SPEC 7).
    if (eql(u8, func, "submit") or eql(u8, func, "syncIntake")) return intakeStep(a, step, args, func);
    if (registry.isRegistration(func)) return registrationStep(a, step, args, func);
    return error.BadInput;
}

/// `/<app>/submit` (`submit`) or `/<app>/sync` (`syncIntake`): the body is the envelope chain.beef
/// wrote; the chain stage recorded the BEEF before this handler (the chain stage, 2026-11-30: no
/// `ingest` of the arrival here); the intake (submit.zig `take`) by every served topic; answered
/// from the state.
fn intakeStep(a: Allocator, step: Value, args: Value, op: []const u8) !void {
    const beef = submit.Input.of(args.get("body")) orelse return answerOnly(a, op, try routes.failure(a, 400, "the body is no BEEF envelope (the row's check chain.beef writes one)"));
    var loaded = try ev_.load(a, step);
    loaded.st.now = @intCast(step.getUint("at") orelse return error.BadInput);
    const cx = submit.Ctx{ .a = a, .caller = ev_.caller(), .wire = try ev_.wire(step), .st = &loaded.st, .in = step };
    const served = try calls.servedTopics(a, step);
    const public = eql(u8, op, "submit");
    // The public row was judged once, at its door (O2-1): the verdict is among the entry's door.blocks.
    const arrival: submit.Arrival = if (public) .{ .door = try doorBlocks(a, step) } else .recorded;
    const t = try submit.take(cx, beef, served, null, arrival);
    var fields: std.ArrayList(cbor.Entry) = .empty;
    try fields.append(a, .{ .key = "outcome", .value = .{ .text = @tagName(t.outcome) } });
    if (t.submission) |sc| try fields.append(a, .{ .key = "submission", .value = .{ .cid = sc } });
    const verdict: ?Value = if (public and t.submission != null) try vm.store().getValue(a, t.submission.?) else null;
    const answer = if (public) try routes.submitAnswer(a, &loaded.st, t, verdict, served) else try routes.syncIntakeAnswer(a, t);
    try steppedFields(a, t.stepped, &fields);
    return answeredTail(a, step, &loaded, op, &fields, answer);
}

/// The blocks the entry's door lists (`door.blocks`: what the row's checks put — the chain app's and,
/// on the public row, the overlay's verdict record), from the step's `entry`.
fn doorBlocks(a: Allocator, step: Value) ![]const []const u8 {
    const ec = step.getCid("entry") orelse return error.BadInput;
    const entry = try vm.store().getValue(a, ec);
    const door = entry.get("door") orelse return &.{};
    const bs = door.getArray("blocks") orelse return &.{};
    const out = try a.alloc([]const u8, bs.len);
    for (bs, out) |b, *o| o.* = if (b == .cid) b.cid else return error.BadInput;
    return out;
}

/// A launched re-judge step (`{fn: "rejudge", txid}`; submit.zig `rejudge`).
fn rejudgeStep(a: Allocator, step: Value, args: Value) !void {
    const txid = c.header.fromHex(args.getText("txid") orelse return error.BadInput) catch return error.BadInput;
    var loaded = try ev_.load(a, step);
    loaded.st.now = @intCast(step.getUint("at") orelse return error.BadInput);
    const cx = submit.Ctx{ .a = a, .caller = ev_.caller(), .wire = try ev_.wire(step), .st = &loaded.st, .in = step };
    const done = try submit.rejudge(cx, txid);
    var fields: std.ArrayList(cbor.Entry) = .empty;
    return steppedTail(a, step, &loaded, "rejudge", done, &fields);
}

/// A registration's request (role root): body dag-cbor `{topic, program}`, `{topic}`, `{service,
/// program, topics?}`,
/// `{service}` (registry.zig). Answered `{fn, result}` (200) or `{fn, error: {code: "bad-args",
/// message}}` (400). A refusal writes and emits nothing.
fn registrationStep(a: Allocator, step: Value, args: Value, func: []const u8) !void {
    const body: Value = switch (args.get("body") orelse Value.null) {
        .map => |m| .{ .map = m },
        .bytes => |b| cbor.decode(a, b) catch .null,
        else => .null,
    };
    const fargs: Value = if (body == .map) body else .{ .map = &.{} };
    const done = if (eql(u8, func, "register") or eql(u8, func, "deregister"))
        try registry.topic(a, ev_.effects(), step, fargs, func, null)
    else
        try registry.lookup(a, ev_.effects(), step, fargs, func, null);
    const ans: Value = if (done.refused) |why| .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "error", .value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "code", .value = .{ .text = "bad-args" } },
            .{ .key = "message", .value = .{ .text = why } },
        }) } },
    }) } else .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "fn", .value = .{ .text = func } },
        .{ .key = "result", .value = done.result.? },
    }) };
    try vm.keep(try vm.store().putValue(a, try resultRecord(a, func, done.fields)));
    return vm.answer(a, try routes.cborAnswer(a, if (done.refused != null) 400 else 200, ans));
}

/// A request handler's answer with no state touched (the body refused): the result record kept.
fn answerOnly(a: Allocator, op: []const u8, answer: Value) !void {
    try vm.keep(try vm.store().putValue(a, try resultRecord(a, op, &.{.{ .key = "error", .value = .{ .text = "refused" } }})));
    return vm.answer(a, answer);
}

/// A request handler's step ended: the beats, the state saved, the result kept, the answer printed.
fn answeredTail(a: Allocator, step: Value, loaded: anytype, op: []const u8, fields: *std.ArrayList(cbor.Entry), answer: Value) !void {
    const beats = try emitBeats(a, step, &loaded.st);
    if (beats > 0) try fields.append(a, .{ .key = "beats", .value = .{ .uint = beats } });
    const new_state = try loaded.st.save();
    if (loaded.head == null or !eql(u8, loaded.head.?, new_state)) try vm.advance(try ev_.stateHead(a, step), new_state);
    try fields.append(a, .{ .key = "state", .value = .{ .cid = new_state } });
    try vm.keep(try vm.store().putValue(a, try resultRecord(a, op, fields.items)));
    return vm.answer(a, answer);
}

/// 0.28.0: an item's `chain/tx/<txid>` subscription's step (fn `chainTx`, made at its intake;
/// args `{event: <the fact's record>, box: <the name>, fn}`): its context read from state — the
/// item's `pending` record names the submit event it came in — and the overlay's records brought in
/// line with the chain state (submit.zig `alignWithChain`, the work the intake ran directly; the
/// fact's record is not read). No record (a transaction this engine never took in): nothing.
fn chainTxStep(a: Allocator, step: Value, args: Value) !void {
    const s = vm.store();
    const name = args.getText("box") orelse return error.BadInput;
    const txid = submit.txidOfName(name) orelse return error.BadInput;
    var loaded = try ev_.load(a, step);
    const st = &loaded.st;
    st.now = @intCast(step.getUint("at") orelse return error.BadInput);
    var fields: std.ArrayList(cbor.Entry) = .empty;
    try fields.append(a, .{ .key = "woken", .value = .{ .text = name } });
    const rec = (try st.pendingRecord(txid)) orelse return savedTail(a, step, &loaded, "heard", &fields);
    const current = rec.getCid("event") orelse return savedTail(a, step, &loaded, "heard", &fields);
    const ev = try s.getValue(a, current);
    try fields.append(a, .{ .key = "submission", .value = .{ .cid = current } });
    const cx = submit.Ctx{ .a = a, .caller = ev_.caller(), .wire = try ev_.wire(step), .st = st, .in = step };
    const done = try submit.alignWithChain(cx, ev, &.{txid}, false);
    return steppedTail(a, step, &loaded, "heard", done, &fields);
}

/// A step that admitted (or acted on a fact) ended: the records kept, the result record, the facts of
/// the lookup hooks, the beats, the state saved.
fn steppedTail(a: Allocator, step: Value, loaded: anytype, op: []const u8, done: submit.Stepped, fields: *std.ArrayList(cbor.Entry)) !void {
    try steppedFields(a, done, fields);
    return savedTail(a, step, loaded, op, fields);
}

/// What a step admitted, for its result record — the records it wrote kept (0.28.0: shared with
/// the calls that admit, POST /submit's handler and the in-VM `intake`).
pub fn steppedFields(a: Allocator, done: submit.Stepped, fields: *std.ArrayList(cbor.Entry)) !void {
    for (done.records) |r| try vm.keep(r);
    const tx_cid = try a.dupe(u8, &c.store.hashCid(.tx, done.txid));
    try fields.appendSlice(a, &.{
        .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(done.txid)) } },
        .{ .key = "refs", .value = .{ .array = try a.dupe(Value, &.{.{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "to", .value = .{ .cid = tx_cid } },
            .{ .key = "rel", .value = .{ .text = "mentions" } },
        }) }}) } },
    });
    if (done.heard.len > 0) try fields.append(a, .{ .key = "heard", .value = .{ .text = done.heard } });
    if (done.admitted) {
        try fields.appendSlice(a, &.{
            .{ .key = "admitted", .value = .{ .boolean = true } },
            .{ .key = "steak", .value = try steakOf(a, done.topics, done.applied) },
        });
        // skein-overlay#1: every transaction this step admitted, oldest first.
        if (done.admissions.len > 1) {
            const xs = try a.alloc(Value, done.admissions.len);
            for (done.admissions, xs) |adm, *x| x.* = .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &c.header.toHex(adm.txid)) } },
                .{ .key = "steak", .value = try steakOf(a, adm.topics, adm.applied) },
            }) };
            try fields.append(a, .{ .key = "admissions", .value = .{ .array = xs } });
        }
    }
    if (done.unapplied.len > 0) {
        const gone = try a.alloc(Value, done.unapplied.len);
        for (done.unapplied, gone) |u, *g| g.* = .{ .text = u.topic };
        try fields.append(a, .{ .key = "unapplied", .value = .{ .array = gone } });
    }
    if (done.launched > 0) try fields.append(a, .{ .key = "launched", .value = .{ .uint = done.launched } });
}

/// The step's lookup hook events and beats emitted, the answers listed, the state saved, the result kept.
fn savedTail(a: Allocator, step: Value, loaded: anytype, op: []const u8, fields: *std.ArrayList(cbor.Entry)) !void {
    const s = vm.store();
    const beats = try emitBeats(a, step, &loaded.st);
    if (beats > 0) try fields.append(a, .{ .key = "beats", .value = .{ .uint = beats } });
    const new_state = try loaded.st.save();
    if (loaded.head == null or !eql(u8, loaded.head.?, new_state)) try vm.advance(try ev_.stateHead(a, step), new_state);
    try fields.append(a, .{ .key = "state", .value = .{ .cid = new_state } });
    _ = try vm.finish(a, s, try resultRecord(a, op, fields.items));
}

