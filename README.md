# skein-overlay

> **0.30.0 (skein next, the overlay on facts, 2026-12-04).** This note supersedes what follows where they
> differ (the state record, its maps, the heads, the anchors).
>
> - **No maps, no heads.** The overlay keeps no `<app>/state`, `<app>/topics` or `<app>/lookups` (the
>   kernel's `<app>/app` is still read). Every write is a fact under the app's name; every read is the
>   kernel's `events` (by name or prefix, the latest of each; a step sees its own facts). A later fact
>   replaces the earlier one; nothing is taken away. The registered sets are the facts
>   `<app>/topic/registered/<topic>` `{active, program}` and `<app>/lookup/registered/<service>`
>   `{active, program, topics?}`. The full list of facts: docs/OVERLAY.md's top note, `src/state.zig`.
> - **Own copy of the node's word.** `<app>/heard/<txid>` (the change as the node sent it) and
>   `<app>/mined/<topic>/<height>/<txid>`; every fold is decided from the own fact's previous value and
>   the change. A step never reads the node; a view reads the node's facts through the `chain` import
>   only for a BEEF's merkle paths, `/admitted`'s BUMP and outside spends.
> - **Anchors → totals.** Per topic and block `<app>/sync/<topic>/block/<height>` `{height, block,
>   count, xor}`; the state fact is `<app>/topic/state/<topic>` `{view: {count, digest}, mined: {count,
>   total}, tailDigest, tailCount}` (no `tipHeight` / `tipAnchor`). The read `/overlay/anchors` is now
>   `/overlay/totals` (`?topic=&heights=` → `{topic, genesisHeight?, tipHeight?, totals: [{height,
>   count, total (hex)}]}`); the sync `locator` frame carries `[{height, count, total: bytes(32)}]` and
>   the answer's `agreedHeight` is the highest height whose (count, total) equals ours.
> - **The lookup contract on facts (OV-2).** A lookup program keeps no maps and no head (`Spec.maps`,
>   `Spec.index`, `Service.map`/`save`, `headName`, `indexOf`, the `<app>/ls_<index>` head are gone): it
>   emits its own facts and reads them with `Service.latest` / `latestUnder`. `ls_demo`'s facts:
>   `<app>/demo/<t>/<txid>.<v10>` `{state: admitted | spent | reverted, script, spentBy?}` and
>   `<app>/demo/script/<sh>/<t>/<txid>.<v10>` `{state}`. Lookups built on the maps must be rewritten.

> **0.29.0 (skein next, the host's network side N2, David 2026-12-03): facts, not declarations.**
> This note supersedes what follows where they differ ("Beats", "Register a topic", the configured
> topics and lookups, `config.overlay.market` / `.validator` / `.terms`).
>
> - **Served = registered.** A topic or a lookup service is served ONLY when root's signed request
>   (`/overlay/register`, `/overlay/registerLookup`) or an in-VM call from a program of the instance
>   registered it. The configuration serves nothing: `config.overlay.topics` / `.lookups` (and the
>   genesis's `defaults.overlayTopics` / `overlayLookups`) are not read ("A set-up step at creation and a
>   register request are the same thing: every request is signed by someone"). The demo manifest
>   names no topic: register `{topic: "tm_demo", program: "topic-demo"}`, `{topic: "tm_chain_demo",
>   program: "topic-chain-demo"}`, `{service: "ls_demo", program: "lookup-demo", topics: ["tm_demo"]}`.
> - **The facts the host follows** ("Skein next is all about standardizing communication to events"):
>   `<app>/topic/registered/<topic>` `{active}` (register / deregister, when the set changes);
>   `<app>/topic/state/<topic>` `{view: {count, digest}, tipHeight?, tipAnchor?, tailDigest}` (0.30.0: `{view, mined, tailDigest, tailCount}`; the
>   register step, then every step that changes it); `<app>/lookup/registered/<service>` `{active}`;
>   `<app>/lookup/state/<service>` `{body}` (only when its program supplies a body: fn `beat` at the
>   register, a hook's answer later); and, as before, the admission verdict `<app>/topic/tx/<txid>`.
> - **Gone:** the intentions `subscribe`, `unsubscribe`, `liveness`, `unliveness`, `beacon`,
>   `unbeacon`; `config.overlay.market` (the window), `config.overlay.validator` (the beat),
>   `config.overlay.terms` and the head `<app>/terms`'s place in the state; the `rebeat` subscription and
>   step; the configured declarations (`configured.zig`, the head `<app>/configured`). Joining the
>   network, announcing presence and admissions, the interval and the liveness window, fetching and
>   syncing are the HOST's ("The instance itself should be simple and deterministic. The host makes
>   that happen, whatever it is"). An app's own announcements (Open Exchange's terms) are its own facts.

> **skein next, step 1 (WP-O1, WP-O2, WP-O4, 2026-12-01: the overlay judges at the callback; its rows;
> unknown is a check, not a state).** What follows
> below describes earlier shapes where it differs from this note; this note is the current shape.
>
> - The overlay instance holds no chain app. A BEEF reaches the install's chain node through the
>   instance's own check (`chain.beef`, the kernel's chain service, WP-K5); the node proves it,
>   claims its inputs, records and broadcasts it. Then the node's EVENT reaches the overlay, in the
>   node's order, as an entry of the overlay's own log: the event row `overlay/chain` (service
>   `chain`), handler fn `heard`. The event (skein-chain WP-C1) lists what changed — per
>   transaction its status (`pending`, `seen`, `mined` with height, block and offset, `rejected`
>   with reason and cause) — and carries the transactions' blocks; the kernel lists them as the
>   instance's own.
> - **The rows (WP-O2, `etc/app.json`)**: `services: ["chain"]` (no `requires`). `/overlay/submit`
>   and `/overlay/sync` have NO handler: the checks of both are `overlay.overlay.admits` (the
>   overlay's check) then `chain.beef`; both name the callback `overlay/chain` (the event
>   row, `service: "chain"`, handler `heard`) and the read row the host answers the submitter from
>   after the callback's commit: `/overlay/submitted` (BRC-22's STEAK from the overlay's own records;
>   400 with the node's reason when the node rejected it; 404 when not heard here yet) and
>   `/overlay/synced` (`{txid, verdict?, reason?}`: no verdict when a served topic recorded nothing
>   for it).
> - **The check** (`overlay.overlay.admits`, WP-O4: "unknown becomes only a check, not a state in
>   the overlay"): refused (`ERR_NOT_ADMITTED`) when the body is not a BEEF (400 / 422), no topic is
>   served (422), a served topic CANNOT JUDGE the subject yet (422 `Unknown: <topic>:
>   MissingParents: <txid hex>,…`, what that topic reports lacking: send the parents first, then
>   send it again), or every served topic has judged the subject and took nothing (422). Anything
>   else passes; a chain status is the node's to judge. It writes nothing and keeps no verdict. It
>   judges by the callback's own rule over the overlay's own records only (WP-O3) — a source is held
>   when heard here or carried raw by the BEEF; "judged" as the callback says (applied, declined, or
>   carried by its `pending` context).
> - **The topic manager runs once per (topic, transaction), at the first event naming it** that the
>   overlay's own record says that topic has not judged (applied, declined, or carried by its
>   `pending` context). A topic that cannot judge a transaction there (its `MissingParents`)
>   records NOTHING for it — no decline, no verdict; it walks it again at a later event naming it.
>   The verdict `rejected` only when every served topic judged it and none took it. Later events only align: mined places, a reorg puts it back
>   in the tail, rejected unwinds, a proof after a rejection admits again. A first change that is
>   `rejected` is the verdict `rejected` and nothing else (no context, no `declined`), so a later
>   proof is its first judgement.
> - **A step reads only what its instance holds**: its own records and the blocks the node's events
>   carried — never the node's state. New maps: `heard` (txid → the node's last word on it: what
>   "held", "mined where" and "rejected" mean to a step), `consumed` (topic ‖ outpoint ‖ spender: one
>   row per input of every transaction the topic applied — `counted`). The header exception (11-30)
>   stays for the anchors: the header map and headers at the root the event names (`headers`).
>   Reads (unlogged) read the node's CURRENT state: the `chain` import (`{op: "state"}` → its root;
>   the lookup program and the compact form's BEEF, `/holds`, `/admitted`, `/syncFrame`).
>   `/anchors`, `submitted`, `synced` and the gate (WP-O3) read none and do not ask.
> - **No undecided state** (WP-O4): no `undecided` verdict or mark, no `waiting` map, no launched
>   re-judge. Handling the unknown is the host's, before it submits. KNOWN LIMIT: a transaction this
>   instance first heard while a topic could not judge it is not judged by that topic afterwards —
>   only a later node event naming it (a status change: a proof, a reorg) walks it again; a
>   resubmission brings none (the node does not tell a watcher twice: `ERR_KNOWN`). Closing that
>   belongs to the sync work.
> - Gone: `chainTx` and every `on("chain/tx/<txid>")` subscription; the in-VM `intake` and the
>   overlay's `ingest` wiring (a validator registers at the node, step 3); the request handlers
>   `submit` / `syncIntake` and their answers (WP-O2's `submitted` / `synced` read rows answer from
>   the overlay's records); the door verdict path (`walkedOf`, `verdictIn`); F1 (`unjudged`,
>   ERR_JUDGED: a repeated registration is the node's `ERR_KNOWN`); the applied record's `beef` and
>   the context's `beef` / `offChainValues` (the overlay is handed no BEEF; a record names only blocks
>   the instance holds; a lookup's BEEF is assembled from the node's state).
> - The `admitted` verdict fact carries `topics: {<topic>: {outputsToAdmit, coinsToRetain}}`; the
>   host announces. Commands are request rows with `role: "root"`; reads are read rows with `role:
>   "anyone"`.


The overlay services engine for a [skein](https://github.com/shruggr/skein),
as an app: BRC-22 submit and BRC-24 lookup, served by the instance's own
front door, with topic managers and lookup services as programs the engine
calls. It is also a Zig package: an overlay of your own depends on it for
the topic and lookup contracts. Version **0.30.0** (see the notes at the top).

## What it is

- **The engine** (`bin/overlay.wasm`): two ways to submit. `POST /submit`
  is BRC-22: the request waits on the submission's thread and answers the
  STEAK (0.9.1). A submission by message, `{fn: "submit", args: {beef,
  topics}}`, into the app's box `<app>/submit`, is answered by message. The engine decodes
  the BEEF once, asks the topic managers to judge it by CID, and hands it to
  the chain app ([shruggr/skein-chain](https://github.com/shruggr/skein-chain),
  required as `chain/1`) with `ingest`. It is admitted on the chain app's
  first `accepted` or `proven` answer. A message's submitter is answered by message,
  in its own box: **admitted** (status `pending`, the STEAK per topic), then
  **every proof**, or **rejected**. 0.25.0 (D6): a transaction the walk
  comes to that no topic takes is ingested all the same while the chain app
  does not hold it (its verdict the fact `rejected`). `/lookup` is a read.
- **State under its own name.** The engine and its lookup services write
  only `<app>/state`, `<app>/topics`, `<app>/lookups`, `<app>/configured` and
  each lookup program's index `<app>/ls_<…>`; the app record is `<app>/app`. The chain state is the chain app's `chain/state`, read by
  CID. Two overlay apps on one instance share the chain and nothing else.
- **Gossip** over libp2p, per topic: announce, then fetch (0.20.0, David
  2026-10-30). `<topic>` carries `{kind: "admit", txid, topics}` (the
  verdict, no BEEF), published once by the step that admits a transaction;
  the host reads it and fetches the BEEF from the announcing peer (the sync
  protocol's `tx`), so bytes spread one hop at a time and each node fetches
  once. (0.25.0: `<topic>-proof` is gone: proofs come by the host's Arcade
  feed and its pull of mined history, as `proof` events in box `chain`.)
  `<topic>-live` the beats, the runtime's liveness tool (unlogged).
- **Beats** (0.12.0): every skein is a market and a validator, always. Each
  registered or (0.17.0) configured topic beats on `<topic>-live` with its view digest (and the
  app's terms: the head `<app>/terms` when it has written them, else
  `config.overlay.terms`), and each registered or configured lookup service on `<service>-live`
  with a body its program gives; the skein keeps liveness on both ("Beats"
  below).
- **The examples**: `tm_demo` (`bin/topic-demo.wasm`) and `ls_demo`
  (`bin/lookup-demo.wasm`).

Exported Zig modules:

| module | file | what |
|---|---|---|
| `topic` | `src/topic.zig` | the topic manager contract: `pub fn main() u8 { return topic.main(identify); }` |
| `lookup` | `src/lookup.zig` | the lookup service contract: `pub fn main() u8 { return lookup.main(spec); }` |
| `sk` | `src/vm.zig` | the `skein` imports as an overlay program sees them |

They pull in the SDK's `chain` module only.

**What is built and where it goes.** Submit walks the whole BEEF oldest
first and judges every transaction of the requested topics before the
subject; each one a topic takes is ingested through the chain app on its
own and (0.28.0) admitted, in order, in that same step (skein-overlay#1). A
submission whose parent is neither in the BEEF nor held pauses, however it
came: it is noted pending, waiting on those parents, and its thread rests
on each one's verdict (0.24.0: no `waits` index).
Nothing is asked of anyone for them (0.20.0: the `want` / `unwant` events
are gone): a parent arrives by any path — a later submission, a BEEF the
host fetched on a peer's admit or from a peer's tail list, a pull of mined
history, or inside a later BEEF — and when it is in, the paused one is
routed again. (0.28.0: nothing is in flight — skein-overlay#6's pause on a
parent handed to the chain app but not yet admitted is gone; a parent paused
here is waited on.) A transaction a
topic manager cannot decide — it fails `MissingParents`, naming the input
sources it cannot read — pauses the same way on those (0.19.0): no
verdict, nothing rejected, judged again as each arrives; one whose sources
exist nowhere stays one undecided record (David: "not a big deal"). The
pause is internal: the submitter hears nothing of it.

0.24.0 (David 2026-11-09): every status of a transaction is the chain app's
fact `chain/tx/<txid>` (skein-chain 0.8.0). 0.28.0 (David 2026-11-11): no
thread rests on it; the engine's app subscribes fn `chainTx` to it at the
transaction's intake, and each fact steps that fn — it reads the state and
updates it: unwinds on rejected, places it on a proof (relayed to a
submitter), moves it back to the tail on a reorg, admits again once the
chain state no longer rejects it. No watch message, no watch thread. The overlay's verdicts are
facts too: `<app>/topic/tx/<txid>` `{verdict: undecided | admitted |
rejected | reverted}` and `<app>/topic/output/<txid>.<vout>` `{state:
admitted | spent | reverted, spentBy?}`; a paused submission's thread rests
on its parents' `<app>/topic/tx/<txid>` and is routed again when one is
decided. Not built: the rest of shruggr/skein#31 ("Decided 2026-10-02
(night)"): a judgement re-run when the chain state it depended on changes.

## Use it

Install the chain app, then the overlay:

```
skein-host install https://github.com/shruggr/skein-chain --instance <handle>
skein-host install https://github.com/shruggr/skein-overlay --instance <handle>
```

The chain app proves nothing without the host's headers feed and broadcasts
nothing without its broadcaster; shruggr/skein-chain's README, "Use it",
has what the host must provide.

Its BRC-23 base URL is `https://<handle>.<host>/<app>`; on a host without
wildcard DNS (local dev) the router also serves it as `/@<handle>/<app>` on
the host's origin. Its endpoints are under it: `POST <base>/submit`
(`POST https://alice.skein.nexus/overlay/submit`, or
`POST http://127.0.0.1:8100/@alice/overlay/submit`), a route that takes a
signed request (BRC-104) from any key, or an unsigned one whose BEEF
validates (skein's front door, shruggr/skein#135); and the
reads, open to anyone, signed or not: `POST <base>/lookup` and the listing
and documentation paths (shruggr/skein#135). The @bsv/sdk
`TopicBroadcaster` and `LookupResolver` reject a base URL with a path, so
call the endpoints directly (`POST <base>/submit` with the BEEF and
`X-Topics`), or have root add the two root routes that answer them at
the origin's root ("Root routes", below). `/submit` answers BRC-22's STEAK once the submission is
decided (503 + `Retry-After` when nothing is decided within the host's
bound; resubmit to poll the same flow): docs/OVERLAY.md, "Submitting".

### Write an overlay of your own

An overlay app is a tree with the engine's module, your topic managers and
lookup services, and `etc/app.json` naming them in `config.overlay`.

`build.zig.zon`:

```zig
.dependencies = .{
    .skein_overlay = .{
        .url = "https://github.com/shruggr/skein-overlay/archive/refs/tags/v0.4.0.tar.gz",
        .hash = "skein_overlay-0.4.0-IMuNgRwfFADMLyxiAIDkDNkH4RwJT5SRmG5rqnV1RSXE",
    },
},
```

`build.zig`:

```zig
const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
const ov = b.dependency("skein_overlay", .{ .target = wasi, .optimize = .ReleaseSafe });
const exe = b.addExecutable(.{
    .name = "topic-mine",
    .root_module = b.createModule(.{
        .root_source_file = b.path("src/topic_mine.zig"),
        .target = wasi,
        .optimize = .ReleaseSafe,
        .strip = true,
        .imports = &.{.{ .name = "topic", .module = ov.module("topic") }},
    }),
});
b.installArtifact(exe);
```

A topic manager is its identify function. `tm_demo` in full
(`src/topic_demo.zig`):

```zig
const std = @import("std");
const topic = @import("topic");

pub const tag = "\x07tm_demo\x75"; // push "tm_demo", OP_DROP

pub fn isToken(script: []const u8, satoshis: i64) bool {
    return satoshis >= 1 and script.len > tag.len and std.mem.startsWith(u8, script, tag);
}

pub fn identify(a: std.mem.Allocator, call: topic.Call) anyerror!topic.Instructions {
    var admit: std.ArrayList(u32) = .empty;
    for (call.tx.outputs, 0..) |o, i| if (isToken(o.locking_script.bytes, o.satoshis)) try admit.append(a, @intCast(i));
    return .{ .outputs_to_admit = admit.items, .coins_to_retain = if (admit.items.len > 0) call.previous_coins else &.{} };
}

pub fn main() u8 {
    return topic.main(identify);
}
```

`topic.Instructions` also has `ancillary_txids` (skein-overlay#4, the
shape of go-overlay-services' `AdmittanceInstructions.AncillaryTxids`): the
transactions the topic read and relied on that it does not admit, such as
the funding parents that fix a 1Sat ordinal's satoshi offset on a transfer.
The answer carries them as `ancillaryTxids: [<txid hex>]` (omitted when
empty). Each must be in the submitted BEEF or held, or the engine refuses
the judgement (`UnknownAncillary`). The engine keeps them on the
admittance (`ancillary`, a `mentions` ref each), and the read
`GET /holds?txid=` answers `{txid, tx, via: "admitted" | "retained" |
"ancillary" | "judged", outpoint?: {txid, vout}, beef?}` (or `{}`) for a
peer's `tx` request: `judged` is a transaction the topic took that admitted no
output of it, and `beef` the chain state's Atomic BEEF of it, hex
(docs/OVERLAY.md "Holds").

A lookup service is a `lookup.Spec` (its map names, `answer`, and the
`admitted` / `spent` / `rejected` hooks); `src/lookup_demo.zig` is a complete
one with its own index.

Either may also define `pub fn metadata(a, name) !topic.Metadata` (or
`lookup.Metadata`: name, shortDescription, iconURL?, version?,
informationURL?) and `pub fn documentation(a, name) ![]const u8`
(markdown); the listing and documentation reads call them. Without them it
lists under its configured name with an empty description. Where the text
comes from (a literal, a file in the tree) is the program's own.

The manifest (`etc/app.json`, this repo's own, description left out):

```json
{
  "kind": "app",
  "name": "overlay",
  "version": "0.16.1",
  "programs": {
    "overlay": "bin/overlay.wasm",
    "topic-demo": "bin/topic-demo.wasm",
    "lookup-demo": "bin/lookup-demo.wasm"
  },
  "config": {
    "overlay": {
      "topics": { "tm_demo": "topic-demo" },
      "lookups": { "ls_demo": { "program": "lookup-demo", "topics": ["tm_demo"] } },
      "gossip": { "tm_demo": true }
    }
  },
  "requires": ["chain/1"],
  "filters": {
    "listTopicManagers": "overlay.listTopicManagers",
    "listLookupServiceProviders": "overlay.listLookupServiceProviders",
    "topicDocumentation": "overlay.topicDocumentation",
    "lookupDocumentation": "overlay.lookupDocumentation",
    "holds": "overlay.holds",
    "anchors": "overlay.anchors",
    "admitted": "overlay.admitted",
    "sync": "overlay.sync"
  },
  "roles": { "root": ["register", "registerLookup", "deregisterLookup"] },
  "routes": [
    {"address": "register", "handler": "overlay.register"},
    {"address": "submit", "filters": ["kernel.beef"], "handler": "overlay.submit"},
    {"transport": "http", "address": "/listTopicManagers", "filters": ["listTopicManagers"]},
    {"transport": "http", "address": "/listLookupServiceProviders", "filters": ["listLookupServiceProviders"]},
    {"transport": "http", "address": "/getDocumentationForTopicManager", "filters": ["topicDocumentation"]},
    {"transport": "http", "address": "/getDocumentationForLookupServiceProvider", "filters": ["lookupDocumentation"]},
    {"transport": "http", "address": "/holds", "filters": ["holds"]},
    {"transport": "http", "address": "/anchors", "filters": ["anchors"]},
    {"transport": "http", "address": "/admitted", "filters": ["admitted"]},
    {"transport": "libp2p", "address": "/skein/overlay/sync/1.0.0", "filters": ["sync"]}
  ]
}
```

The format is skein's routes, filters and roles (shruggr/skein#143,
docs/APPS.md §2): a route names a transport, an address, its filters and a
handler, and no sender; who may run a function is `roles`.

- `programs.overlay` is the engine: copy `bin/overlay.wasm` from this repo
  into your tree (or `bin/overlay.cid` when the instance already holds it).
  The engine is the role `overlay`.
- The rest of the wiring is derived from `config.overlay` by the install:
  the http route `/submit` (`kernel.beef`, handler `overlay.submit`), the
  read route `/lookup` (its filter `lookup`, which the install adds to
  `filters` as `overlay.lookup` unless the manifest names its own), the
  libp2p routes `<topic>` (`kernel.beef`), `<topic>-admit`, `<topic>-proof`,
  and the app's box `<app>` twice, an `event` route and a `mailbox` route.
  (skein's install still derives `<topic>-admit` for a declared topic; since
  0.12.0 nothing publishes there — the verdicts are `admit` messages on
  `<topic>` — and a message that arrives there is read as one.)
  The install prompt reads them all aloud, marked derived.
- Read routes (shruggr/skein#143). An http route with no handler is a
  **read**: its filters answer and nothing is logged. The overlay's reads
  are `/lookup` (derived), the four listing and documentation paths,
  `/holds`, `/anchors` and `/admitted` above, each with the engine's function as its filter. Called as a filter
  (the input's `filter: true`), the engine answers `{answer: {status,
  type, body}}`, the same http answer as before inside it; anyone, signed
  or not. A read route names no program, so the engine finds its app by
  the route's `app` (src/config.zig `matchedApp`). The libp2p row
  `/skein/overlay/sync/1.0.0` is a read too: its filter `sync` answers each
  frame (0.15.0, "Anchors" below).
- One box per function class (shruggr/skein#128), three boxes:
  `<app>/submit` for submissions, `<app>/register` for registration, `<app>`
  for the engine's own events and messages.
- The route `submit` (`<app>/submit`, `kernel.beef`: anyone whose BEEF
  validates) is where submissions by message arrive (`{fn: "submit", args:
  {beef, topics}}`; the door decodes the BEEF). The answers go to the
  sender in that box. `POST /submit` (the derived http route) runs in the
  request's step and waits; its threads and `wait` messages use the derived
  `<app>` routes.
- The route `register` (`<app>/register`, handler `overlay.register`) takes
  `register` / `deregister` and `registerLookup` / `deregisterLookup`; they
  are refused in any other box. (The `market` / `validator` switches of
  0.9.2 are gone, 0.12.0.) `roles: {root: ["register", …]}` gates it:
  only a key holding root runs it (a message from any other key is
  recorded and runs nothing). Root may grant the function to others with
  an app role of its own; the manifest declares none.
- The derived routes on `<app>` take POST /submit's admitted
  submit event (0.24.0) and the engine's own `wait` and `rebeat` (the
  `mailbox` route, by the host's loopback). The engine takes only the instance's
  own messages there (`NotFromThisInstance` otherwise). An app that puts
  another program on its box `<app>` overrides the derived mailbox route
  and breaks those: keep `<app>` the engine's.
- No receive row (0.25.1): the host submits each BEEF it fetched (on a peer's
  admit, from a peer's tail list, in a pull of mined history) as the submit
  message `{fn: "submit", args: {beef, topics: [<the topic it fetched it
  for>]}}` in the box `<app>/submit`, signed as the instance itself (skein
  0.6.1): the same route (`kernel.beef`, then `submit`) as every submission
  by message, judged only under that topic.
- The name rule: every head your programs write is under your app's name.
  Install under another name (`amm`, say) and its state is `amm/state`,
  `amm/ls_<service>`.
- `config.overlay` is read from the app record at every step: a reinstall
  with a changed configuration takes effect at the next step.

### Register a topic

Topics may be declared in `config.overlay.topics` (an overlay with fixed
topics, e.g. OpNS's one global topic) or registered at runtime: one call
per topic. A dynamic overlay (one topic per token, `tm_<txid>`) declares
none and registers the ones the operator runs. The engine's two functions:
root sends them to the app's `register` box (the manifest's route
`{"address": "register", "handler": "overlay.register"}`, gated by `roles:
{root: ["register", …]}`, shruggr/skein#143; a mailbox address is relative
to the app, so installed it is `<app>/register`, shruggr/skein#128):

```
{fn: "register",   args: {topic, program}}   program: the role in `programs` that judges it
{fn: "deregister", args: {topic}}
```

Both are idempotent and answer `{topic, active}`; an unknown role is
refused. The set is the engine's own head `<app>/topics` (`{kind:
"overlay-topics", topics: [{topic, program}]}`), served beside the declared
topics from the next step or call. `register` emits `subscribe {topic,
program, fn}` for `<topic>` (`submit`: the announcements mesh, whose
`admit` messages the host reads and does not deliver; the engine ignores
anything that reaches it there, 0.20.0) and `<topic>-proof` (`peerProof`),
`program` the engine's own role, no door filter; `deregister` emits
`unsubscribe {topic}` for the two (skein #119): the host subscribes and
routes by them. Who may call is your manifest's
`roles` for the route's handler `register` (the function the engine runs
is the body's `fn`). The engine takes
them only in the box `register` (`<app>/register`, one box per function
class, shruggr/skein#128, 0.7.5, 0.7.7); in any other box — `<app>`,
`<app>/submit` — they are refused with `bad-args` (`register: not taken in
box <box>; send it in <app>/register`), writing and emitting nothing. The
answer goes back in the box they came in. A lookup service without a `topics`
list listens to every topic, declared or registered. Every skein is a
market and a validator, always (0.12.0, David 2026-10-09): a register also
emits `liveness {topic: "<topic>-live", window}` and `beacon {topic:
"<topic>-live", every, body}` (the body below); a deregister emits
`unliveness` and `unbeacon`. `window` and `every` are
`config.overlay.market: {window}` and `config.overlay.validator: {every}`,
else 300 000 and 120 000 ms (0.20.0: a beat about every two minutes, a
window of a few beats; the host publishes on its timer only, a re-declared
body is what the next beat carries); neither can be turned off (the owner's switch
of 0.9.2, `{fn: "market" | "validator"}`, is gone, and with it the switch
kept in `<app>/topics`). docs/OVERLAY.md "Register a topic" has the rest.

**By call** (0.18.0, skein-overlay#10): a registration is also taken as a
call from a program of the instance, in its step (an in-VM call, skein
docs/VM.md "Calls") — `call(<the engine>, "register", {topic, program,
seed?})`, likewise `deregister`, `registerLookup`, `deregisterLookup`, the
`arg` what the message's `args` is. So an app's own program registers the
topics it derives (skein-amm: a token's `tm_color_<id>`, `ls_color_<id>`,
`ls_amm_<id>` from its deploy) in the step that derives them, without a
message from root. It does what the message does — the set, the events
emitted on the calling step, `seed` judged, the records kept on it — with
no box and no role check: only a program of the instance can call in a
step. The engine's app is the calling step's: its thread's program's app
record, whose role `overlay` is the engine. Answered `{fn, result: {topic |
service, active, seeded?, missing?, untaken?}}`, or `{fn, error: {code:
"bad-args", message}}` with the message form's words; the result record
(op the fn) carries the call's `caller`. A kernel call (no step: it writes
nothing), or a thread whose program is of no app with an overlay engine,
is answered `bad-args`.

### Beats

(Gone in 0.29.0: see the note at the top. Kept for the history.) Beats are libp2p service discovery (David, 2026-10-09: they replace
SHIP/SLAP on the libp2p network; they are not SHIP/SLAP, and no SHIP/SLAP ad
is published p2p). Every topic manager and every lookup service the engine
runs, registered or (0.17.0) configured, beats on its own topic, named after itself:
`<topic>-live`, `<service>-live`.

- **A topic's body** is dag-cbor `{view: {count, digest}, terms?,
  tipHeight?, tipAnchor?, tailDigest}` (the last three 0.14.0, "Anchors"
  below):
  `terms` (0.16.0) is the root record of the head `<app>/terms`, a
  dag-cbor record the app writes at runtime (skein-amm: root's `terms`
  message), opaque to the engine and copied as is; the record `null`
  (cleared), no field: a market only. No head: `config.overlay.terms`
  (0.17.0), the INITIAL value (the admin's, given at a create's config —
  a token instance beats its default terms before any program of its app
  has stepped); neither, no field. A change of the head
  re-declares every registered and configured topic's liveness and beacon
  (0.20.1: the same pair a register declares, the market's window now) and
  each registered (0.20.2: and configured) lookup service's liveness, on the message `{fn:
  "rebeat"}` the writer sends the instance itself in box `<app>`. `view` is the topic's
  **view digest**: `count` the topic's admitted-and-unspent outputs, and
  `digest` (32 bytes) the sum mod 2^256 of `sha256(txid ‖ vout)` over them
  (txid 32 bytes in internal byte order, vout 4 bytes little-endian, each
  hash read as a big-endian number; written big-endian). Order-independent:
  folded in when the topic admits an output, out when it is spent (a
  previous coin a transaction the topic admits consumes); a rejection takes
  its transaction's outputs out and gives the coins it consumed back. Kept
  incrementally in the topic's state record (`<app>/state`, map `views`),
  read in one lookup: no sort, no log read. An empty topic: count 0, 32
  zero bytes. Two peers holding the same outputs in a topic beat the same
  view.
- **Updating a beat** is re-declaring the beacon: the host publishes the
  declared body and reads no state at beat time, and an app's new `beacon
  {topic, every, body}` for the same topic replaces its previous one (skein
  `src/host/p2p.ts`); a receiver's liveness tool keeps the latest beat per
  sender. So a step that changes a registered topic's beat (an admission, a
  rejection, a proof, a register's seeds) emits `beacon` again with the new
  body: one logged event per change.
- **A lookup service's body** is the lookup program's own. `registerLookup`
  declares the beacon on `<service>-live` with the body its program's fn
  `beat` answers (`Spec.beat`; a program without one beats an empty body),
  and liveness on it with the market's window (0.12.1: a skein keeps the
  other peers' lookup beats as it keeps topic beats); `deregisterLookup`
  ends both (`unliveness`, `unbeacon`). A hook (`admitted`, `spent`, `rejected`)
  updates it by answering `{beats: {<service>: bytes}}` (`Service.beat` in
  the hook): the engine re-declares that registered service's beacon.
- `origin` is the host's, not the engine's. What goes in `terms` is the
  app's (the engine never reads it).
- "Spent" in the view is the topic's own reading: a previous coin a
  transaction the topic admits consumes. A spend the chain app records of a
  transaction never submitted to the topic is not folded out: the engine
  hears of no such spend (the chain app answers an ingest's caller about
  that transaction only), so `inTopic` and a lookup, which read the chain's
  `spent`, can count fewer outputs than the view. Not built (stopped, 0.12.1).
- A topic or service declared in `config.overlay` (not registered) does not
  beat, as before.

### Anchors (0.14.0, shruggr/skein#150)

Per topic the engine keeps BRC-136's anchor chain, in `<app>/state`:

- `root(H)`: the merkle root over the txids the topic judged that are mined
  at height H, in block order (32 zero bytes when none; the txid itself when
  one; else Bitcoin's tree, sha256d, the odd last node paired with itself).
- `anchor(H) = sha256d(anchor(H-1) ‖ blockhash(H) ‖ root(H))`, from the
  topic's genesis height (`anchor(genesis-1)` is 32 zero bytes), all in
  internal byte order.
- The genesis height is the lowest height a transaction the topic judged is
  mined at; the tip, the highest. Every height between is in the chain, but
  a row is kept only at a height with a mined transaction the topic judged
  (0.22.0): the heights between are folded from the chain's headers.
- The tail is the outputs the topic admitted in transactions not mined, as
  a view digest (count and sum).

A transaction is placed when the engine learns its proof: admitted at its
proof, or its submission's thread hearing the chain app's `mined` (a reorg's
proof moves it; `reorged` puts it back in the tail). A rejection
removes it. The anchors from the lowest height touched to the tip are
computed again at the end of the step, and the beacon is declared again
when the beat changed. The beat carries `tipHeight` and `tipAnchor` (absent
before anything is mined) and `tailDigest`.

Three http reads give the same answers to an app that chooses to publish
them:

- `GET /anchors?topic=&heights=h1,h2,…` → `{topic, genesisHeight,
  tipHeight, anchors: [{height, anchor}]}` for the heights named where a row
  is kept (anchor hex, internal byte order). Without `heights`: the locator's
  — tip, tip-1, tip-2, tip-4, tip-8 … then genesis, each taken down to the
  nearest kept row (0.22.0). Before anything is mined:
  `{topic, anchors: []}`.
- `GET /admitted?topic=&fromHeight=&toHeight=&limit=` → `{topic, blocks:
  [{height, blockHash, txids, bump}], nextHeight}`: only heights with
  transactions the topic judged, txids in block order (hex, display order),
  `bump` a compound BUMP over them (BRC-74, hex). At most 1 000 blocks and
  10 000 heights per read; `nextHeight` is where to go on, or `null`.

The sync protocol (0.15.0, skein-overlay#5, shruggr/skein#154): libp2p
`/skein/overlay/sync/1.0.0` is answered through the front door, by the
engine's filter `sync` on the libp2p row of that address an app declares
(the manifest above; an app that declares no such row does not serve sync).
Each frame is one front-door call; the filter decodes it (the package's
`body`) and answers one dag-cbor frame (the filter's answer body, type
`application/vnd.ipld.dag-cbor`), which the host writes back on the
stream. A read: the current state only, nothing written, nothing logged.

```
{kind: "locator", topic, locator: [{height, anchor: bytes(32)}]}
    → {kind: "locator", topic, genesisHeight?, agreedHeight?, tipHeight?}
{kind: "admitted", topic, fromHeight, toHeight, limit}
    → {kind: "admitted", topic, blocks: [{height, blockHash, txids, bump}], nextHeight}   (hex, as /admitted)
{kind: "tx", topic, txid}
    → {kind: "tx", txid, beef?: bytes}                                                   (absent: not held)
{kind: "tail", topic}                                                                    (0.20.0)
    → {kind: "tail", topic, txids: [hex, display order]}
anything else, a topic not served here, a frame that is not dag-cbor → {kind: "error", message}
```

`agreedHeight` is the highest height in the peer's locator where our anchor
equals theirs (absent: none; an empty locator asks for none). The ranges
take `/admitted`'s defaults and bounds; `tx` is `/holds` over the served
topics, with the chain state's Atomic BEEF as bytes. `tail` is the topic's
admitted transactions it does not have mined — the set the beat's
`tailDigest` is over — in admission order (the applied record's time, then
the txid); it is read by scanning the topic's judgements, no index kept.

The host's half (skein `src/host/sync.ts`; 0.20.0, David 2026-10-30), with
no timer, retry or backoff anywhere:

- **Announce, then fetch.** A peer's `admit` on `<topic>`: unless the
  instance holds the txid or a fetch of it is under way, the host asks that
  peer `{kind: "tx"}` and submits the BEEF as the submit message in
  `<app>/submit` from the instance itself (0.25.1). Per txid it
  keeps the set of peers that announced it: on a failure the next; set
  exhausted, it waits for a new admit. Admitted, the node publishes its own
  admit. Nothing of a peer's admit is logged in the instance.
- **Mined history.** A peer's beat whose tip anchor is not ours starts a
  catch-up from it (the locator, ranged pulls checked against our headers,
  each lacking transaction fetched): one per (topic, peer) at a time,
  restarted only when that peer's beat changes.
- **The unmined tail.** A peer's beat whose mined side equals ours and
  whose `tailDigest` is not ours: the host asks its `tail` and fetches what
  it lacks the same way. Same guard.
- **Restarts.** The host keeps a per-topic peer list (host.db) and asks
  those peers at once on start, without waiting for a beat.

Not built: a reorg that replaces a block the engine hears no proof for (a
block with nothing of the topic's in it, or a proof never re-sent) leaves
the anchors at that height until a proof at or below it lands.

### Register a lookup service

Lookup services have their own pair of calls (0.11.0; David Case,
2026-10-08: separate from the topics'), in the same box `<app>/register`,
gated the same way (or, 0.18.0, as a call from a program of the instance,
as `register`):

```
{fn: "registerLookup",   args: {service, program, topics?}}   program: the role in `programs` that answers it
{fn: "deregisterLookup", args: {service}}
```

Idempotent, answered `{service, active}`; another program or other
topics for a registered service, or an unknown role, are refused. The set
is the head `<app>/lookups` (`{kind: "overlay-lookups", lookups:
[{service, program, topics?}]}`), served as if `config.overlay.lookups`
named each: `/lookup` routes it, `/listLookupServiceProviders` lists it,
the hooks reach it. A name neither declared nor registered answers 400
"Lookup service not supported" (no wildcard). The hooks reach each lookup
**program** once per admitted transaction and topic, not once per name,
and a program serving many names keeps one index: its `Spec.index`
(`ls_demo`), else `ls_<role>`; each call names the service it was called
as (`Service.name`). docs/OVERLAY.md "Register a lookup service".

### Root routes

The @bsv/sdk clients take a bare origin and call `<origin>/submit` and
`<origin>/lookup`. One overlay app per skein, so root may answer both at
the origin's root with two root routes (shruggr/skein#143) to the app's
`submit` handler and `lookup` filter (an app installed as `mandala`):

```
skein routes add --transport http --filters kernel.beef --fn submit /submit mandala.overlay <origin>
skein routes add --transport http --filters mandala.lookup /lookup <origin>
```

The engine finds its app from either (the handler's program record; the
filter `<app>.lookup`). An install that asks for them is not built: the
manifest format has no such request (a skein change; docs/OVERLAY.md
"Root routes" sketches one).

## Build and test

Zig 0.16.0 (`mise.toml`).

```
zig build          # zig-out/bin/{overlay,topic-demo,lookup-demo}.wasm
zig build bin      # the same, into bin/ (committed; the build is reproducible)
zig build test     # the submission flow and the contracts, natively
```

With a local SDK checkout: `zig build --fork=../skein-sdk`. skein runs this
app end to end in `kernel-zig/equiv/overlay.ts` and `install-overlay.ts`,
which clone this repo at a pinned commit (or take `$SKEIN_OVERLAY_DIR`).

`equiv/overlay-events.ts` (0.25.0; 0.26.1) runs this app and skein-chain 0.11.0 on a
real kernel — the facts, the resting threads, a reorg, a rejection, a child
woken by its parent's verdict, the store replayed exactly. It runs from a
skein checkout (0.5.4 or later): copy it into `kernel-zig/equiv/`, then
`SKEIN_OVERLAY_DIR=<this repo> SKEIN_CHAIN_DIR=<skein-chain>
[SKEIN_EQUIV_STORE=rocksdb|wasm] node --experimental-strip-types
--no-warnings kernel-zig/equiv/overlay-events.ts`.

## Docs

| what | where |
|---|---|
| the overlay in full: submission, state, contracts, the wire, gossip, two overlays, a system tree | [docs/OVERLAY.md](docs/OVERLAY.md) |
| the chain app's contract | shruggr/skein-chain `docs/CHAIN.md` |
| apps, manifests, install; an overlay as an app | skein `docs/APPS.md` §6 |

Not built: BRC-88 SHIP/SLAP (decided 2026-10-08, stopped: revoking an ad
spends it, and the skein's wallet program takes no caller-supplied inputs;
docs/OVERLAY.md "Not built"), GASP, the `historical-tx` modes. Catch-up
from a peer is pulled by the host (shruggr/skein#150): the engine keeps
the anchors and answers the sync protocol's frames (0.15.0).

## Versions

| | |
|---|---|
| this app and package | 0.30.0 (local `next`; not tagged) |
| skein-sdk | v0.22.1, by tag URL and hash in `build.zig.zon` (modules `chain` and, for the engine, `sk`; bsvz comes through it) |
| requires | `chain/1` (shruggr/skein-chain 0.12.1: its `ingest` as an in-VM call; its facts `chain/tx/<txid>` {pending, mined, rejected; seen only after a reorg}; a proof after a rejection is `mined`) |
| skein | 0.6.1 or later (the host submits fetched BEEFs as the submit message; 0.25.1) (the event index, 0.5.0; a thread resting on a name, 0.5.4); the engine and the chain app installed as apps (a genesis program's record names no app, and emits no fact); skein's equivs pin this repo by commit |

0.3.0 moved the state under `<app>/…`, made the chain app's answer the gate
and exported the modules (shruggr/skein#79).

0.4.0 gave the topic and lookup contracts `metadata` and `documentation`,
answered by the programs on the listing and documentation routes (#2), and
made submit take the BEEF as its pointer record, with no re-proof at submit
and the CID carried by ingest and gossip (shruggr/skein#121).

0.4.1 keeps the submission as handed over on the `applied` record (`beef`,
for internalizing) and serves lookups by the chain state's `beefOf` on
skein-sdk v0.5.1, which stops at a proven transaction's own path (#3).

0.5.0 added `config.overlay.prefixes` (topics an app activated live under
a prefix); 0.6.0 removes it — no topic prefixes anywhere — and adds the
engine's `register {topic, program}` / `deregister {topic}`: the topics
registered at runtime under `<app>/topics`, served beside the declared
ones, with the `subscribe` / `unsubscribe` events the host routes by
(shruggr/skein#119, #120).

0.6.1 puts `filter: "beef"` on the `<topic>` subscribe, so the door
decodes a gossiped submission's BEEF as it does for `/submit`.

0.6.2 takes `register` / `deregister` in any box a row routes to the
engine, and the manifest routes the owner's to the app's `overlay` box
(`<app>/overlay`, shruggr/skein#128).

0.7.0 walks the submission's BEEF oldest first (skein-overlay#1): every
transaction before the subject is judged, each one taken is ingested and
admitted on its own answer, in order; a submission missing a parent pauses
(`pending` with `waiting`, a `want` event per parent, a `resume` to itself
when a later submission brings one). The submit event gains `earlier`,
`wanted`, `requested` and `waiting`; the state gains the map `wants`.

0.7.1 (shruggr/skein#112, revised): the want is `{event: "want", txid,
peer}` — one per (parent, peer), the peer that announced the submission or
something needing it; no topic. The map `wants` is `parent ‖ peer →
[subject]`; all of a subject's wants clear when it resumes and are recorded
again for what it still lacks. Only a submission from a libp2p peer
pauses; over HTTP a BEEF lacking parents is refused, 400, naming them. The
manifest gains the stream row `/skein/overlay/beef/1.0.0` (filter `beef`,
fn `submit`), where a peer answers a want with one Atomic BEEF per frame.

0.7.2 (shruggr/skein#112, settled 2026-10-05): a submission is a message,
`{fn: "submit", args: {beef, topics, offChainValues?}}`, into the app's box
`<app>` (a new row, open to anyone, `filter: "beef"`); `POST /submit`
carries the same message and answers delivery only, `200 {id}` (the request
record's CID) — no STEAK on the connection, no 503. The submitter is
answered by message in the box it wrote to (`{fn: "submit", request,
replyTo, result}`): `admitted` with status `pending` and the STEAK, then
each `proven` (a reorg's too), or `rejected`. Every submission missing a
parent pauses (no 400 over HTTP). The want is `{event: "want", txid, topic,
peer?}`, one per (txid, topic, peer?): a gossip pause's peers are the
publisher and every peer whose `-admit` for it was seen (the peer-admit
record gains `peer`), more as admits arrive; a pause by message or HTTP
wants with no peer. Each want's end is the event `{event: "unwant", txid,
topic, peer?}` (the builder's smallest option, David to review). The map
`wants` is `txid ‖ tp ‖ peer? → [subject]`. A `register` / `deregister` in
`<app>` is taken from the instance itself only.

0.7.3: `POST /submit` launches nothing (a step that launches a thread waits
on it, so the request did not end: 500 `ERR_FRONT_DOOR`). It answers `200
{id}` (still the request record's CID) with `admit: [{event, box: <app>}]`,
the event `{kind: "submission", body: {fn: "submit", args}, request,
transport: "http", sender?}`, routed into the app's box as the libp2p route
admits its submit event; the engine's step on it is the message step's.

0.7.4, on skein-sdk v0.7.1 (the address book has no roles, shruggr/skein#126):
the libp2p provider is the address book's entry at (`local`, `libp2p`)
(the SDK's `peerAt`), so gossip out publishes again. A submission by
message is answered once per state change: the message step's wake at the
end of the thread it launched (`resolved` in its input) routes nothing and
answers nothing (outcome `woke`) — before, it answered `admitted` a second
time, from the state.

0.7.5: one box per function class (shruggr/skein#128, as decided for
0.6.2): `register` / `deregister` are taken only in the box the manifest
names `overlay` (`<app>/overlay`); in any other box, the app's own
included and whoever sent them, they are refused with `bad-args`. `submit`
is taken in any box a row routes to the engine, so an app may open
`{"address": "submit", "sender": "*", "program": "overlay", "filter":
"beef"}` when its own box belongs to another program.

0.7.6: one box per function class, completed (shruggr/skein#128): the
submission box is `<app>/submit` everywhere. The stock manifest's
submission row is `{"address": "submit", "sender": "*", "program":
"overlay", "filter": "beef"}` (was `""`, the app's own box), and `POST
/submit` admits its `submission` event into `<app>/submit` (was `<app>`),
so an app whose own box belongs to another program gets HTTP and message
submissions in one box; the answers go to the sender in that box. The
skein install's derived http row `/<app>/submit` is unchanged (only where
its handler admits moved). The libp2p routes still admit their routed
`submit` event (and `peer-admit`) into `<app>` through the derived `event`
row, and the engine's `watch` / `resume` stay there; registration stays in
`<app>/overlay` (renamed in 0.7.7).

0.7.7: the registration box is `register` (`<app>/register`; was
`overlay`): the manifest row is `{"address": "register", "sender":
"$owner", "program": "overlay"}`, named for its function class like
`submit`. Why: a manifest row whose address equals the app's name is the
app's own box (shruggr/skein#128), so for an app named `overlay` the row
`overlay` resolved to `overlay`, not `overlay/overlay`, and 0.7.5's
register-only-in-`<app>/overlay` refused the owner. An app embedding the
engine renames its row `overlay` → `register`; the owner sends to
`<app>/register`.

0.7.8: `register {topic, program, seed?: [txid…]}` seeds the topic from
what the chain state already holds: each held seed is judged under the new
topic only, oldest first over its held ancestry, and admitted from the
state as a submission of it would be (no resubmission, no wallet); the
answer adds `seeded` and `missing` (and `untaken` when a held seed is taken
by nothing). Idempotent: a seed already admitted under the topic is not
judged again. docs/OVERLAY.md "Register a topic" has the rest. The manifest's
rows are unchanged.

0.8.0: the listings and the documentation are reads (shruggr/skein#135,
two doors): the manifest declares `/listTopicManagers`,
`/listLookupServiceProviders`, `/getDocumentationForTopicManager` and
`/getDocumentationForLookupServiceProvider` in `reads[]` (`{address,
program: "overlay", fn}`) and drops the four `http` rows that served them.
The host serves each as a call over the current state: any method, signed
or not, no entry, nothing logged. `/lookup` stays derived (a read);
`/submit` stays a derived http row (a message route: a signed request), and
the rows `submit` and `register` are unchanged. The engine is unchanged:
its four functions only ever read (the configured programs' `metadata` /
`documentation`), as `/lookup` did. An app that embeds the engine moves the
same four rows into its `reads`.

0.9.0: market and validator (shruggr/skein#120, David 2026-10-06 evening:
"a skein runs as a market and/or a validator by two settings in the engine's configuration (`config.overlay.market: {window}`, `config.overlay.validator: {every}`), and registering a token's topic is the one act that drives both"). Two optional settings: `config.overlay.market: {window: <ms>}` and
`config.overlay.validator: {every: <ms>}`. A `register` that changes the
set emits, after its three subscribes, `liveness {topic: "<topic>-live",
window}` when a market and `beacon {topic: "<topic>-live", every, body:
<empty>}` when a validator; a `deregister` emits `unliveness` / `unbeacon`
likewise. Nothing extra at a start or re-read. A value that is not an
integer from 1 000 ms to a day refuses the registration (`bad-args`).
docs/OVERLAY.md "Market and validator". The manifest's rows are unchanged.

0.9.1: `POST /submit` is BRC-22 and synchronous again (shruggr/skein#112;
David, 2026-10-07: "the HTTP `/submit` route is BRC-22 or it does not exist; it never returns a different shape").
The route launches the submission's thread and waits on it (skein's
wait-on-thread, as 0.7.1 did), answering the STEAK; 400 for a BEEF that
does not verify or a transaction the chain app rejected; 200 with the empty
STEAK when no topic takes it; 503 + `Retry-After` when nothing is decided.
A resubmission is a poll on the same flow: in progress, it waits on the
same thread; judged, the first submission's STEAK from the state, nothing
run again. A submission lacking a parent pauses as before, and its requests
wait for the pause to end (the engine's `wait` message, answered when the
pause ends); several waiters are all answered. A submission by message into
`<app>/submit` is unchanged, answered by messages. 0.7.3–0.9.0's
`submission` event is still stepped (a log written then).
docs/OVERLAY.md "Submitting". The manifest's rows are unchanged.

0.9.2: the roles are the owner's switch (David, 2026-10-07: "this
shouldn't have been a config in the manifest. This should be a setting
that the user is configuring"). The owner sends, in `<app>/register` (the
`register` row), `{fn: "market", args: {window: <ms>}}` or `{fn: "market",
args: {off: true}}`, and `{fn: "validator", args: {every: <ms>}}` or `{fn:
"validator", args: {off: true}}`; no reinstall. The answer is the roles in
effect, `{market?: {window}, validator?: {every}}`. The switch is kept in
the set's record `<app>/topics` beside `topics` and has precedence over
`config.overlay.market` / `.validator` from then on (the manifest sets the
initial value; never switched, the manifest's). On emits `liveness` /
`beacon` for every registered topic, off `unliveness` / `unbeacon`;
`register` / `deregister` emit by the roles in effect. Idempotent.
docs/OVERLAY.md "Market and validator". The manifest's rows are unchanged.

0.10.0: skein's routes, filters and roles (shruggr/skein#143). The
manifest's `dispatch` and `reads` are `routes`: the box `register` is the
handler `overlay.register`, gated by `roles: {root: ["register", "market",
"validator"]}` (was the row from `$owner`); the box `submit` and the libp2p
stream `/skein/overlay/beef/1.0.0` list `kernel.beef` (was `filter:
"beef"`, sender `*`); the four listing and documentation reads are read
routes, each with the engine's function as its filter (`filters`). The
engine: a read called as a filter (`filter: true` in the call's input)
answers `{answer: <the http answer>}` (src/routes.zig); a read route's
call names no program, so the engine's configuration comes from the app
the route names (`match.app`, src/config.zig `matchedApp`). Nothing else
changed; the engine never read an `owner` input.

0.11.0: lookup registration and root routes (David Case, 2026-10-08). The
engine's own pair of calls for lookup services, separate from the topics'
`register` / `deregister` (unchanged): `registerLookup {service, program,
topics?}` / `deregisterLookup {service}` in `<app>/register`, idempotent,
answered `{service, active}`, the set under the head `<app>/lookups`
(src/lookups.zig), served as `config.overlay.lookups` is (src/config.zig
`withRegistered`); an unregistered name still answers "Lookup service not
supported". The admitted-output hooks reach each lookup program once, not
once per name (src/calls.zig `hookTargets`), and a program keeps one index
whatever names it serves: `Spec.index`, else `ls_<role>` (src/lookup.zig
`indexOf`; the calls carry `program`, the role; `Service.name` is the
called name, `Service.index` the index) — before, `lookup.main` read
`<app>/ls_<called name>` while the hooks wrote under each configured
name. `ls_demo` keeps `<app>/ls_demo` (`.index = "ls_demo"`). Root routes:
the engine finds its app from a root read route's filter `<app>.lookup`
(src/config.zig `filterApp`), so `/submit` and `/lookup` work at the
origin's root (README "Root routes"). The manifest's roles list the two
new functions. BRC-88 SHIP/SLAP ads: not built (stopped; docs/OVERLAY.md
"Not built").

0.12.0: on skein-sdk v0.11.0 (shruggr/skein#146, log format 10), gossip
topics and beats (David, 2026-10-09). The door puts the BEEF's envelope
`{form, beef: <pointer record>, subject?, vout?}` where the bytes were, the
pointer record the BEEF alone: `submit.Input` is the envelope or bytes, a
submission's subject the envelope's (`record.subjectOf`), the bytes as
received `record.wireOf` (gossip, the cut Atomic BEEFs), and the
`applied` record's `beef` the envelope as a block of its own (it links the
record; `wireOf` gives the bytes). Gossip: `<topic>` carries submit and
admit as two message kinds (one mesh), `<topic>-proof` and `<topic>-live`
stay separate; a register subscribes `<topic>` and `<topic>-proof` (no
`-admit`, no door filter). Every skein is a market and a validator,
always: the `market` / `validator` switch functions and their stored state
are removed; a register starts liveness and the beacon at
`config.overlay.market` / `.validator`'s ms, else 40 000 / 30 000. Beats:
the topic's view digest in the state (`views`), its beat body re-declared
when it changes; lookup services beat on `<service>-live` with their
program's body (fn `beat`; a hook's `beats`). README "Beats".

0.12.1 (David, 2026-10-09): `registerLookup` keeps liveness on
`<service>-live` beside its beacon (the market's window), and
`deregisterLookup` ends it (`unliveness`); `config.overlay.terms`, opaque,
is copied into each topic's beat body as `terms` (absent: no field;
config.zig `rolesOf`, topics.zig `beatBody`). Not built: folding out spends
the chain app records of transactions never submitted to the topic
(README "Beats").

0.13.0 (David, 2026-10-15; skein-overlay#4): ancillary txids. A topic's
answer may name `ancillaryTxids` (`topic.Instructions.ancillary_txids`);
the route refuses a judgement naming one that does not resolve to a
`bitcoin-tx` block (`UnknownAncillary`) or naming one twice; the
admittance record keeps them as `ancillary: [<tx CID>]` with a `mentions`
ref each, and `<app>/state` indexes them (`ancillary`: txid ‖ tp ‖
outpoint → admittance, removed with it). The read `/holds` (filter
`overlay.holds`, `State.holds`) answers whether the state reaches a
transaction: admitted, retained, or ancillary.

0.14.0 (shruggr/skein#150, David, 2026-10-15): anchors. `<app>/state`
gains `mined`, `placed`, `anchors` and `tips`; the beat body gains
`tipHeight`, `tipAnchor` and `tailDigest`; the reads `/anchors` and
`/admitted`; `/holds` answers `judged` for a transaction a topic took that
admitted no output, and carries the chain state's Atomic BEEF (`beef`).
A BEEF on `/skein/overlay/beef/1.0.0` that no one here waits on is taken
when it proves its subject mined (a pull), judged by every served topic.
README "Anchors".

0.14.1 (David, 2026-10-22): a BEEF out of order (a child before its
parent; ts-sdk's writer puts a proven child before its proven parent) is
sorted parents-first, not refused `NotParentsFirst`: `decode` (bytes,
skein-sdk v0.11.1 `beef.sorted`), `decodeRecord` (the door's envelope;
the pointer record keeps the wire's order) and `atomicFor`. The walk, the
ingests and the checks then go oldest first as before; a cycle is the one
order refused.

0.15.0 (skein-overlay#5, David, 2026-10-23): the sync protocol
`/skein/overlay/sync/1.0.0` is answered by the engine through the front
door, not by the host (shruggr/skein#154): fn `sync`, a filter on a libp2p
row (`filters.sync: "overlay.sync"`, the row `{transport: "libp2p",
address: "/skein/overlay/sync/1.0.0", filters: ["sync"]}`), decodes the
frame and answers one frame — the locator (the comparison moved in from
the host's `OverlaySync.answer`), a range of the admitted lists, a
transaction's BEEF, or an error. An app serves sync only when it declares
the row (skein-amm's and skein-1color's manifests each carry it, pinned on
this release). The http reads `/anchors`, `/admitted` and `/holds` are
unchanged. README "Anchors".

0.15.1 (skein-overlay#6, David, 2026-10-23): a submission whose parent is
held but not yet admitted (in flight: its own submission ingested, the
chain app's answer not in) pauses on that parent as on a missing one, with
no want, and the parent's thread resumes it when the chain app answers
(accepted or proven: admitted; rejected; an error answer). Before, it was
judged at once against a parent whose outputs were not admitted yet and
refused `NotAdmitted` (a block's transactions delivered back to back by the
topic catch-up admitted one dependency level per beat, shruggr/skein#154).
The paused event carries the parents in flight as `held`; a parent
answered for between the route and the pause is resumed by the pause step
itself. No wire, host or kernel change; the missing-parent pause and its
wants are as they were.

0.16.0 (shruggr/skein-overlay#7, David, 2026-10-23: "The configs should
not be published in the image. This will be a dynamic, competitive
marketplace."): a topic's beat carries `terms` from the head `<app>/terms`
(the root record the app writes at runtime, opaque; config.zig `termsOf`),
read at each beacon declaration; no head, or the record `null`, no
`terms`: terms set, a validator; unset, a market only, the beat itself
kept for the sync. `config.overlay.terms` (0.12.1) is removed (no longer
read; `defaults.overlayTerms` gone). A terms change re-declares every
registered topic's beacon: the message `{fn: "rebeat"}` in box `<app>` from
the instance itself, sent by the program that wrote the head (engine.zig
`rebeatStep`, topics.zig `rebeatEvents`). No wire, host or kernel change.

0.16.1 (shruggr/skein-sdk#1, shruggr/skein#156): the chain app's state is
read through the SDK's one opener, skein-sdk v0.12.0 `chain.open` (network
from the record; none yet, an empty state on the configured network):
`state.chainView` is gone, the engine and the lookup handler call it. No
behaviour change. (skein-chain 0.7.0's chain state names the host chain's
`headers` and `heights` roots, read through the host/chain exception: the
same layout, nothing here changes.)

0.17.0 (shruggr/skein-overlay#8, for shruggr/skein-amm#4: one token
instance per token id, its topic from its config at birth): a topic in
`config.overlay.topics` and a lookup service in `config.overlay.lookups`
beat as a registered one does — liveness and a beacon on `<name>-live`,
the same bodies — declared on the engine's first step after it sees the
configuration (src/configured.zig; the head `<app>/configured`, `{kind:
"overlay-configured", topics, lookups, terms?}`, keeps what was declared:
the same configuration again declares nothing; a changed one declares
every configured name again and undeclares a dropped one), re-declared on a
view change and by `rebeat` as a registered one, and kept across a restart
as every beacon is (the host folds them from the log). A name registered
too is the registration's. `config.overlay.terms` is accepted again, as
the beat's INITIAL terms: the head `<app>/terms` wins once written (its
`null` too); a change of the configured terms re-declares the registered
topics' beacons too. skein's install check accepts the field (`terms`: a
map; shruggr/skein, the same build). No wire or kernel change.

0.18.0 (shruggr/skein-overlay#10, for shruggr/skein-amm#5): `register`,
`deregister`, `registerLookup` and `deregisterLookup` are also taken as a
call from a program of the instance in its step ("Register a topic", "By
call"): the same code as the message in `<app>/register` (src/registry.zig,
the box path unchanged), the engine's app the calling thread's, answered
`{fn, result}` or `{fn, error}`. No wire, manifest, host or kernel change.

0.19.0 (David 2026-10-30: "we don't mark items which are undecided as
invalid"): **undecided is not rejected.** Admitted and rejected stay the
only verdicts. A topic manager that cannot decide because it cannot read
an input's source (not in the BEEF, not held) fails as a refusal fails,
with the error `MissingParents` naming every source it lacks (topic.zig
`missingParents`, `Call.lacking`; the line `topic: MissingParents:
<hex>,…`). The engine catches that error: the whole submission pauses
(the existing pause, `waiting` the named sources minus what is in the BEEF
or held), wants them from the peers that announced it, and is judged again
from the start of the walk as each arrives (a `resume`, never a
resubmission); paused again with what it still lacks; no timeout. Nothing
is recorded or answered as rejected while it is undecided. A topic that
decides with the BEEF and what is held asks for nothing (a mined funding
parent is never wanted). A submission spending a transaction that is
itself paused here waits on it, with no want (`held`, as a parent in
flight), and is routed again when that one is decided. The want's answer
path is unchanged: the host asks the announcing peer on
`/skein/overlay/sync/1.0.0` (`{kind: "tx"}`), the peer's engine answers
its chain state's Atomic BEEF of a transaction its state reaches, and the
host hands it to `/skein/overlay/beef/1.0.0` through `kernel.beef`. The
pre-SPV `missingParents` scan stays for BEEF bytes the door does not see
(a gossip `submit {beef}`); the door makes it unreachable for an envelope.
The topic-call carries `unheld` (a field the brief did not foresee): the
input sources neither in the BEEF nor held by the chain app, which
`Call.transaction` treats as unreadable whatever the store holds — reads
are global by CID, and a replay's store holds blocks that came later, so
"can the topic read it" must be the instance's chain state, the same live
and in a replay. The caller's error buffer (`sk`) holds 64 KiB. No wire,
manifest, host or kernel change.

0.20.0 (David 2026-10-30, "announce, then fetch"; shruggr/skein-overlay
sync issue): the `<topic>` mesh carries only `admit {kind, txid, topics}`,
published once by the admitting step; the `submit {beef}` message is gone
(never published; one that arrives is ignored). A received admit is the
host's: the `peer-admit` event, its record, the head `<app>/gossip` and
the `<topic>-admit` route (`peerAdmit`) are gone, and the engine ignores
whatever reaches its `<topic>` route. The `want` / `unwant` events are
gone, with the state's `wants` map (`txid ‖ tp ‖ peer?`): a paused
submission is indexed by the map `waits` (`parent ‖ subject`) and resumed
when its parent arrives by any path; the pause itself, `held`, undecided
and `unheld` are unchanged. The receive row `/skein/overlay/beef/1.0.0`
is the host's own entry (not served to peers); a BEEF there is judged by
every served topic. Every proof the chain app takes is published on
`<topic>-proof`, a reorg's new one too (each watch hands over to one for
the next proof, with or without a submitter); one that came by gossip is
not. The sync protocol gains `{kind: "tail", topic}`. The beat defaults
are 120 000 ms (beat) and 300 000 ms (window). The manifest's routes are
unchanged; its description says the above.

0.20.1 (2026-11-04): `rebeat` re-declares the liveness window too. A
topic's window was declared once, at registration, so an instance
registered before 0.20.0 kept the old 40 000 ms window under 0.20.0's
120 000 ms beats (a peer's beat listed for 40 s of every 120). On `{fn:
"rebeat"}` every registered and configured topic now gets `liveness
{topic: <topic>-live, window}` with the market's window now beside its
beacon — one helper (topics.zig `livePair`) for the register and the
rebeat — and each registered lookup service gets its `liveness` (its
beacon body is its program's: left as it stands). The result is `{op:
"rebeat", beats, windows}`. No wire, manifest, host or kernel change.

0.20.2 (2026-11-04): `rebeat` re-declares the liveness of the CONFIGURED
lookup services too (`config.overlay.lookups`, registered by nobody — the
rack's discovery keeps `ls_color` from the 1Color manifest), with the same
window as the registered ones (topics.zig `rebeatLookupEvents`); their
beacons are still their programs'. No wire, manifest, host or kernel change.

0.20.3 (2026-11-05): a re-pin on skein-sdk 0.13.0 (the tree's `floor`,
`Map.floor`, `Map.range`); nothing in the engine changes. No wire,
manifest, host or kernel change.

0.20.4 (2026-11-05): a lookup hook may hand back EVENTS as it hands back
beats. The hook's answer `{kind: "lookup-hooked", fn, beats?, events?}`:
`events` is an array of maps, each an event the hook asks to be emitted
(`{event: <name>, topic: <text>, …fields}`), collected by
`lookup.Service.emit(event)` as `Service.beat` collects beats. The engine
emits each with `emitEvent`, in order, in the same step, for the
`admitted`, `spent` and `rejected` hooks (and a register's seeds); an entry
that is not a map with a text `event` is passed over. No wire, manifest,
host or kernel change. (Withdrawn in 0.27.0: a lookup raises its own events.)

0.20.5 (2026-11-06): ONE HELD SPENDER PER COIN (David 2026-11-06). An
unproven submission is refused at intake (`DoubleSpend`, as for a proven
competitor before) when any of its inputs already has another spender that
is held and not rejected: held by the chain app, or in flight in another
submission of this engine (handed to the chain app, not yet answered; the
outpoints it spends are kept on its pending record as `spends`). A
rejection of the first frees the coin; a proven submission is not refused
(it displaces the unmined one). And a TRUTHFUL ANSWER: a submission whose
admission applied nothing in any topic is answered `rejected` (`NotAdmitted:
…`, the reason the route gives a transaction no topic takes), with no watch;
nothing it holds is touched. No wire, manifest, host or kernel change.

0.21.0 (2026-11-07): ONE BUMP PER BLOCK, SELECTED, NO MERGES (David
2026-11-07). A BEEF out (`beefOfMany`, an aggregated lookup answer's; and
`beefFor` through the chain state's `beefOf`) walks the ancestry first,
noting each proven ancestor by its block (skein-sdk 0.14.0
`State.bumps()`), then builds each block's BUMP once from the chain's tree
nodes (`merkle.pathsFor`: one descent for all of the block's leaves, each
node read once). The sync's per-block BUMP (`minedBlocks`) is built the same
way. `MerklePath.combine` is no longer called: it rebuilt and sorted every
level per merge, O(K²) and worse for K ancestors in one block, and reads ran
out of fuel near 800 KB. skein-sdk v0.14.0.

0.21.1 (2026-11-07): a re-pin on skein-sdk v0.15.0 (its store map's `rangeBack`, a
window read greatest first and stopped at a limit, for the lookups built on this
engine). The engine and the demo modules are the same bytes as 0.21.0's.

0.22.0 (2026-11-07): THE DATA MODEL, THINNER (David 2026-11-07). `anchors`
keeps a row only at a height where the topic has a mined transaction (the
proof is the trigger, as before); the chain still runs through every height,
the heights between folded from the chain's headers with a zero root, so the
anchor at a kept height is BRC-136's as before. `/anchors` answers the heights
named where a row is kept; the locator's heights (tip, tip-1, tip-2, tip-4 …
genesis) are each taken down to the nearest kept row. The admittance record
no longer copies the output's `script` and `satoshis` (the transaction it
links holds them; nothing read them). `placed` stays (without it a reorg's new
proof leaves the engine no way to find the `mined` row it wrote for the
transaction, short of a scan of the topic's `mined`).

0.23.0 (reindex v1, a stopped design) is reverted: 0.24.0's tree starts from
0.22.0's.

0.24.0 (2026-11-09): FACTS AND THREADS RESTING ON THEM (David 2026-11-09).
The submission's thread rests on each item's `chain/tx/<txid>` (skein 0.5.4
`on(name)`; skein-chain 0.8.0 emits every status) for the transaction's
life; each wake runs one path (`submit.heard`): accepted or mined noted and
admitted in order, rejected resolved, a later mined placed (published,
relayed once per place), reorged moved back to the tail, a later rejection
unwound; an error answer to an ingest is the one answer acted on. The
`watch` message and the watch thread go; the pending record keeps its
in-flight job (its thread, its ingest, its inputs, the subject's HTTP
waiters). The verdicts are facts: `<app>/topic/tx/<txid>` {verdict:
undecided | admitted | rejected | reverted} and
`<app>/topic/output/<txid>.<vout>` {state: admitted | spent | reverted,
spentBy?}. A paused submission's thread rests on each parent's
`<app>/topic/tx/<txid>` and routes it again when woken (`wokeOn`): the
`waits` map and the `resume` message go. POST /submit no longer launches the
submission's thread (it never finishes, and a step waits on threads or on
replies, not both): it admits the submit event into `<app>` and waits on
the subject with a `wait` message, answered when the subject is decided. An
unproven seed of a registration is admitted and handed to the chain app;
nothing follows its later statuses (open). skein-sdk v0.17.2.

0.25.0 (2026-11-09): ONE FLOW, THE STATE READ (David 2026-11-09: "There is
no deciding. There is reading the state"). D2: no proofs by gossip —
`<topic>-proof`, its subscription, `peerProof`, `gossip.proven`, `proofBody`
/ `parseProof` / `checkProof`, `proof_suffix` are gone; proofs reach the
chain app by the host's Arcade feed and its pull (skein 0.6.0). D4: the
receive row judges a fetched BEEF only under the ONE topic the frame names
(the TaggedBEEF rule; none named, or one not served, refused). D5: paused and
pending are one submission at two stages — a copy of a subject in flight is
a duplicate, ignored (the route's `not isPaused` exception goes); a paused
submission goes on in its OWN thread when routed whole (no fresh thread from
`settle`); every wake reads the chain state (accepted or proven admits, oldest
first); a rejection or a failed ingest deletes nothing (the record stays, not
in flight; a later `mined` admits it on the same thread); the pending record
names no thread. The thread's current submit event is its last result's
`submission`, its awaited ingests its last result's `awaiting`. D6: the facts
are the wake-ups, emitted for every transaction a submission walks — one no
topic takes is an item while the chain app does not hold it (`wantedHere`,
`isWaitedOn` and `pausedOn`'s scan of `pending` go). D7: a register's `seed`
is the deploy's BEEF (the door's envelope, or bytes), submitted as an
ordinary submission (a message into `<app>/submit`); `seeded` / `missing` /
`untaken`, `submit.seed` and `heldAncestry` go; register answers `{topic,
active}`. The chain state's `rejected` map no longer overrides a proof here
either (route, `chainPlace`, spenders). skein-sdk v0.18.0.

0.25.1 (D10, David 2026-11-09: the host submits through the one submit path):
the receive row goes — the libp2p protocol `/skein/overlay/beef/1.0.0`, its
manifest row, and `stream` / `libp2pRouted` / `receiveTopics` and the protocol
branch of `submit`. The host submits each BEEF it fetched as the submit
message `{fn: "submit", args: {beef, topics: [<the topic it fetched it
for>]}}` in `<app>/submit`, signed as the instance itself (skein 0.6.1): the
existing route, filter and source form. Case f (judged only under the named
topic) goes through it.

0.26.0 (David 2026-11-09: spent-ness is chain state, not topic state; double
spends; skein-chain 0.10.0): the engine hands each transaction to the chain
app by an in-VM call of its `ingest` in its own step — no ingest message, no
error answer awaited (`answered`, `awaiting` go; the pending record's
`ingested: true`) — and reads the chain state in that step (an item that
arrived proven is admitted in it). Status words `pending | seen | mined |
rejected` (`seen` with reason "reorged" after a reorg); a rejection's
`by` reaches the submitter. `previousCoins` is the topic's judgement alone
(`spentByOther` goes): a proven transaction spending a coin an unmined held
one spends is judged with it and admitted; the chain app rejects the loser
(double-spent, by the winner) and its thread unwinds it. Every unproven
transaction a submission would ingest whose input a held transaction (the
chain state's, not rejected, or one in flight here) already spends refuses
the submission, `InputSpent: input <txid>.<vout> is already spent by
<txid>`; a proven one never is, and a chain-rejected subject whose BEEF
proves it is judged again. The `spent` hook, the `topic/output` spent state
and the view digest are unchanged; an unwound transaction's coin is
re-stated `admitted` only when no other judgement consumes it, and the
`rejected` lookup hook's argument gains `givenBack: [input index]` (the coins
live again; a native hook reads `svc.given_back`, null from an older engine).

Re-pin notes (lookups, validators): `Wire` needs `ingestFn` and
`chainHeadFn`; `submit.answered`, `answerOf`, `ingestBody`, `Ctx.awaiting`,
`Stepped.awaiting` and `Begun.ingests` are gone (`Begun.ingested`,
`Begun.stepped`); `Answer` is `pending | seen | mined | rejected | failed |
other`; `chain_box` is `chain_app`; the refusal `DoubleSpend` is `InputSpent:
…`; `previousCoins` no longer drops a coin another held transaction spends
(a validator's "still live" must read the chain state); a `rejected` hook
gives back only `givenBack` (a `spent` hook may hear a second spender of a
coin — the proven winner — after the loser). Hook signatures are unchanged.
Requires skein-chain v0.10.0.

0.26.1 (re-pin): skein-sdk v0.21.0 (a saved merkle path links every
transaction it covers; a proof overrides a rejection everywhere; what a proof
settles — double spends, inputs' spent, the broadcast — is the chain app's own
`proof` step, after the ingest call) and skein-chain v0.11.0. Forced change:
POST /submit called again reads a rejection from the chain state's status, not
from `settlementCid` (which still returns the settlement a proof overrode).
Tests follow the chain app's later `proof` step; a transaction a sibling's path
linked before its submission is admitted in its thread's first step.

0.27.0 (David 2026-11-10: "The Lookup is what handles its own storage and
events. The overlay is completely ignorant to it. It just knows once items
are admitted it fires the lookup and the lookup takes care of itself"): the
0.20.4 hand-back goes. `lookup.Service.emit(event)` raises the event with the
kernel in the hook's own execution (the `emit` import; the kernel stamps the
lookup program's app); `Service.events(query)` / `Service.latest(name)` read
the event index. The hook answer is `{kind: "lookup-hooked", fn, beats?}`;
`calls.eventsOf`, `State.lookup_events` and the engine's end-of-step emit go.
An answer still carrying `events` fails the step, `LookupHandsBackEvents`,
the lookup program named. For lookup authors: `svc.emit` keeps its name and
signature (it now fails `NoKernel` with no kernel); a native caller passes one
with `lookup.handleWith(…, kernel)` (`lookup.handle` passes none); a test that
read `answer.events` reads the facts its kernel received instead. A lookup's
events now come while its hook runs: before the overlay's `topic/output` /
`topic/tx` facts of that admission (and, on a rejection, before `reverted`),
where they came after them, at the step's end. ls_demo raises its own facts
`<app>/demo/output/<txid>.<vout>`.

0.27.1 (re-pin): skein-sdk v0.21.3 (`spv.verify` does not script-check again a
transaction the instance holds that a BEEF carries raw) and skein-chain v0.11.1.
The overlay's own check (`verifyDecoded`) is unchanged.

0.28.1 (David 2026-11-11: "if it's not just a TXID, we calculate what the TXID is and we look it
up the same way"; skein-sdk 0.22.1, skein-chain 0.12.1): reading a submission (`decode`,
`decodeRecord`), every transaction it carries raw that the chain state holds (`txs`), except its
subject, is read as its txid-only entry: its block is not read or put, its scripts are not run
(`verifyDecoded`), no topic judges it (`identify`), it is no item. A BUMP that proves only held,
proven transactions is dropped (`decode`); one proving a held transaction with no proof yet stays,
checked against our header, and the chain app's ingest saves it (the transaction linked, its
`chain/proof` fact raised). The state's shape is unchanged.

0.28.0 (David 2026-11-11: one rule for every submission; skein-sdk 0.22.0, skein-chain 0.12.0):
a submission is admitted in the step that hands it to the chain app — every path (a message,
POST /submit's handler, the new in-VM `intake`, the host's sync and fetches, a paused one taken
whole): validated, ingested (the chain app emits its broadcast), and every item the chain state
holds and does not reject admitted, in that step. No thread rests on `chain/tx/<txid>`: the
engine records each item's context (`pending` `{submission, event}`) and its app subscribes fn
`chainTx` to the item's `chain/tx/<txid>`; that step unwinds on a rejection, places on a proof,
moves on a reorg, and admits again once the chain state no longer rejects it. The in-flight state
goes (`ingested`/`heard`/`spends` on pending records, `inFlight`, `isPending`, `isUnsettled`,
`inFlightSpender`, the in-flight HTTP wait, the submission thread's launch, skein-overlay#6's
pause on an in-flight parent). New: fn `intake` (`{app, beef, topics, offChainValues?}`) — a program of the instance's in-VM
submission in its own step, answered with the verdict (`admitted` with the STEAK, `rejected` with the reason,
or `undecided` with nothing recorded when it lacks parents). POST /submit answers at admission.
The paused path is unchanged (its thread rests on its parents' verdicts). Release notes: a FRESH
HOME is required — a submission thread a 0.27.x engine left resting on `chain/tx/<txid>` runs its
launch-time program, which is no longer installed after the upgrade, so its first state write is
refused and it ends in error; transactions admitted before have no `chainTx` subscription and no
context record.

## Contributing

Work is tracked in shruggr/skein; start at issue
[#31](https://github.com/shruggr/skein/issues/31). MIT, as skein.
