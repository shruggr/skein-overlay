# Overlay services in the VM (0.30.0)

> **skein-overlay 0.30.0 (skein next, the overlay on facts, 2026-12-04).** The overlay keeps NO maps and
> NO heads of its own: `<app>/state`, `<app>/topics`, `<app>/lookups` are gone (`<app>/ls_<index>` goes with
> the lookup step). Every write is a FACT the step emits under the app's name; every read is the
> kernel's `events` (one name, or every name a prefix starts; the latest of each), which in a step sees
> the step's own facts too. A later fact of a name replaces the earlier one; nothing is taken away.
> Heights and vouts in names are 10 digits; txids hex, display order. The lookup contract is on facts
> too (OV-2: no `Spec.maps`, no index head; "The lookup contract", below). The facts (`src/state.zig`):
>
> | fact | record | what |
> |---|---|---|
> | `<app>/topic/registered/<t>` | `{active, program}` | the served topics: the set itself |
> | `<app>/lookup/registered/<s>` | `{active, program, topics?}` | the served lookup services |
> | `<app>/judged/<t>/<txid>` | `{verdict: applied \| declined, outputsToAdmit?, coinsToRetain?, coinsRemoved?, at?, tx?}` | topic t's judgement; a rejection unwound is one `declined` |
> | `<app>/consumed/<t>/<txid>.<vout>/<spender>` | `{by: true \| false}` | an input of a transaction t applied (`false`: no longer) |
> | `<app>/ancillary/<x>/<t>/<txid>` | `{}` | t's judgement of txid named x ancillary |
> | `<app>/context/<txid>` | `{submission: <txid hex>, record: <CID>}` | the walk that judged it (`record` the context record) |
> | `<app>/heard/<txid>` | the node's change as sent: `{status, reason?, by?, height?, block?, offset?}` | the overlay's one copy of what the node last told |
> | `<app>/mined/<t>/<height>/<txid>` | `{in: true, block, offset}` \| `{in: false}` | t's transaction folded into (out of) its block |
> | `<app>/sync/<t>/block/<height>` | `{height, block?, count, xor: bytes(32)}` | per block: how many of t's transactions and the XOR of their txids (internal order) |
> | `<app>/topic/state/<t>` | `{view: {count, digest}, mined: {count, total}, tailDigest, tailCount}` | the topic's state, emitted at the end of a step that changed it |
>
> Every fold is decided from the own `heard` fact's previous value and the change; a reorg's `seen`
> carries no height or block, so the unfold reads the block from the own fact. A STEP never reads the
> node (no header, no chain state; `chainRead` refuses `NoChainInStep`). A VIEW reads the node's facts
> through the `chain` import (skein-sdk `chain.state.State` over it) for three things only: a BEEF's
> merkle paths (lookup answers, `/holds`, the sync `tx` frame), the BUMP of `/admitted`, and outside
> spends (`spender`, `inTopic`).
>
> **Anchors → totals.** The anchors and BRC-136's fold are gone (and `tipHeight` / `tipAnchor` in the
> state fact). The read row `/overlay/anchors` is now `/overlay/totals`: `?topic=` (served), `?heights=` a
> comma list (none: the locator's heights — tip, tip-1, tip-2, tip-4 … genesis, each taken down to
> the nearest height with a non-empty block value) → `{topic, genesisHeight?, tipHeight?, totals:
> [{height, count, total}]}`, in the order asked: `count` the topic's transactions mined at heights up
> to it, `total` the XOR of their txids, hex of 32 bytes (internal order; zero for count 0). The sync
> frame `locator` is `{kind: "locator", topic, locator: [{height, count, total: bytes(32)}]}` →
> `{kind: "locator", topic, genesisHeight?, tipHeight?, agreedHeight?}`: agreed is the highest
> height whose (count, total) equals ours. Where this file below speaks of the state record, its maps,
> heads or the anchors, it describes what is gone.

> **skein-overlay 0.29.0 (skein next N2, 2026-12-03):** served = registered (the configuration names no
> topic or lookup); the host follows the facts `<app>/topic/registered/<topic>`, `<app>/topic/state/<topic>`,
> `<app>/lookup/registered/<service>`, `<app>/lookup/state/<service>`; no `subscribe` / `liveness` /
> `beacon` intentions, no `config.overlay.market` / `.validator` / `.terms`, no `rebeat`. Where this file
> describes those, it describes what is gone (the README's top note is current).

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


An overlay is an app (skein docs/APPS.md §6). It judges transactions with
its topic managers and indexes them with its lookup services; it does not
keep the chain. The chain state — headers, transactions, proofs, spends,
settlement, broadcasts — is global to an instance and has one writer, the
chain app ([shruggr/skein-chain](https://github.com/shruggr/skein-chain),
its docs/CHAIN.md), under `chain/state`. The overlay reads it by CID and
asks the chain app to take a transaction; what the chain app says about it
(accepted, mined, rejected, reorged: its fact `chain/tx/<txid>`, skein-chain
0.8.0) is the overlay's gate.

**0.28.0 (David 2026-11-11: one rule for every submission; "We have events and we have
subscriptions. That is all we need")**, over everything below that says otherwise:

- **Admitted at intake.** Every path — a message submission (`received`), POST /submit (its
  handler, an in-VM call from the front door's step, runs the intake itself), the in-VM
  `intake` of a program of the instance (below), the host's sync and fetches (submit
  messages), a paused submission taken whole — validates, hands each item to the chain app
  (its in-VM `ingest`, which records it and emits its broadcast), and in that SAME step admits
  every item the chain state holds and does not reject (topics judge, records, the lookups'
  `admitted` hooks, the verdict `admitted`, the outputs' facts, the gossip). Nothing waits on a
  status: the chain app no longer marks a transaction "accepted" (skein-chain 0.12.0), and an
  instance hears only REJECTED or a proof.
- **No thread per transaction.** No thread rests on `chain/tx/<txid>`. At intake, for each item
  the chain app holds, the engine records its context (`pending`: `{submission, event}`, the
  submit event it came in) and its app subscribes fn `chainTx` to the item's `chain/tx/<txid>`
  (`on(name, fn)`). That subscription's step (`heard`) reads the state as the thread's wake did:
  admitted — mined placed (the submitter's proof), seen (only a reorg's now) back in the tail,
  rejected unwound (`reverted`, the lookups' `rejected`); not admitted (rejected at intake, or
  unwound) — admitted again once the chain state no longer rejects it (a proof overrides a
  rejection; a revived input). The record is kept for the transaction's life (the thread was).
- **Gone:** the in-flight state (`ingested`, `heard`, `spends` on a pending record;
  `State.inFlight`, `isInFlight`, `isPending`, `isUnsettled`, `inFlightSpender`); the
  submission thread's launch (`Resumed.launch`); the HTTP wait on a subject in flight (the wait
  on a pause stays); skein-overlay#6's pause on an in-flight parent (a parent paused here is
  still waited on). `InputSpent` is the chain state's spender alone.
- **The in-VM entry**: fn `intake` (`{app, beef, topics, offChainValues?}`), a call from a step of
  a program of the instance — `app` the app whose overlay it is, its configuration resolved as a
  read route's (its record, its engine the role `overlay`; the caller may run in the front door's
  request thread, which names no app); the writes are the engine's own scope's: the same
  intake, in the caller's step; it returns the verdict — `{txid, state: "admitted", status,
  steak}`, `{txid?, state: "rejected", reason}` (`InputSpent: …`, a bad BEEF, no topic took it,
  the chain app rejected it, its ingest failed), or `{txid, state: "undecided", waiting}` (it
  lacks parents: nothing recorded — a pause rests a thread, and the caller's thread is its own).
- **POST /submit** answers at admission, in its own call: the STEAK; 400 when its ingest failed
  or the chain app rejects it; 200 with the empty STEAK when no topic took it. Only a pause
  still admits its event into `<app>` and waits (`wait`).

**0.26.0 (David 2026-11-09: "spent-ness is chain state, not topic state";
double spends; skein-chain 0.10.0)**, over everything below that says
otherwise:

- **The chain app is called, not sent a message.** A submission's thread
  hands each item to the chain app by an in-VM call of its `ingest`
  (`{beef}` → `{txid, status, …}`) in its own step; the box `chain`, the
  ingest messages, their error answers (`submit.answered`, `awaiting`) and the
  pending record's `ingest` CID go (the record says `ingested: true`). A call
  that fails fails the item as an error answer did. The thread still rests on
  each item's `chain/tx/<txid>`; the same step then reads the chain state (a
  step does not see its own emits) and admits what it admits — an item that
  arrived proven is admitted in that step.
- **Status words** (skein-chain 0.10.0): `chain/tx/<txid>` `{status: pending
  | seen | mined (height) | rejected (reason, by?)}`; `accepted` is `seen`,
  and after a reorg a transaction is `seen` with reason "reorged" (acted on
  as today's reorged: placed where the chain state has it). A rejection's
  reason reaches the submitter as `<reason>`, or `<reason> by <txid>` (a
  double spend's winner, an input's rejected root).
- **Previous coins are the topic's judgement only**: the inputs spending an
  output the topic admitted. Another held spender of that output no longer
  takes it out (`spentByOther` goes): a PROVEN transaction is judged with the
  coin even while an unmined one spends it — the proof wins; the chain app
  then rejects the loser (double-spent, by the winner) and the loser's own
  thread unwinds it, as on any rejection.
- **The intake refuses an unmined spend of a held coin.** Every UNPROVEN
  transaction the submission would ingest (the subject and every earlier
  item) whose input a transaction held here already spends — the chain
  state's spender that is not rejected, or one in flight in another
  submission of this engine (`inFlightSpender`) — refuses the whole
  submission: `InputSpent: input <txid>.<vout> is already spent by <txid>`.
  Nothing of it is stored by the overlay or the chain app, nothing broadcast.
  A PROVEN transaction is never refused as a double spend, and a subject the
  chain state has rejected is judged again when its BEEF carries a valid
  proof (`TransactionRejected` only without one).
- **Unchanged:** the `spent` lookup hook and the `topic/output` `spent`
  state (lookups hear spends from the engine's walk, in the admission's
  step), the view digest, verdict facts, sync, seeds, registration, threads.
  One fix with it: an unwound transaction's given-back coin is re-stated
  `admitted` only when no other judgement of the topic consumes it
  (`State.counted`), so a winner's `spent` stays the coin's latest fact; the
  `rejected` lookup hook says the same in its new field `givenBack` (the
  input indices given back; signature unchanged).

**0.25.0 (David 2026-11-09: "There is no deciding. There is reading the
state")**, over everything below that says otherwise: every wake of a
submission's thread reads the chain state (an item accepted or proven and
not applied by its topics is admitted, oldest first); a rejection or a failed
ingest deletes nothing (the pending record stays, not in flight; a later
`mined` — skein-chain 0.9.0: a proof is the latest fact, over a rejection —
admits it on the same thread); paused and pending are one submission at two
stages, a copy of a subject in flight is a duplicate, ignored; a paused
submission routed whole goes on in its own thread (its current submit event
is its last result's `submission`); the pending record names no thread; a
transaction the walk comes to that no topic takes is an item while the chain
app does not hold it (its verdict fact `rejected`), whoever listens (no scan
for waiters); no proofs by gossip (`<topic>-proof`, `peerProof` gone: the
host's Arcade feed and its pull deliver `proof` events in box `chain`); no
receive row (0.25.1): the host submits a fetched BEEF as the submit message in
`<app>/submit` from the instance itself, judged only under the one topic it
names; a register's
`seed` is the deploy's BEEF, submitted as an ordinary submission (a message
into `<app>/submit`), the answer `{topic, active}`.

**Facts, and threads resting on them** (0.24.0, David 2026-11-09). The
chain app records every status of a transaction and emits it as the fact
`chain/tx/<txid>` `{status: accepted | mined (height) | rejected |
reorged}` (skein 0.5.0's event index). A submission's thread hands each
item to the chain app and **rests on its fact** (skein 0.5.4, `on(name)`)
for the transaction's life: every status wakes it, and each wake runs one
path — read the status, update the state (admit on accepted or mined,
unwind on rejected, place it on a proof, move it on a reorg), answer a
submitter still waiting. There is no watch message, no watch thread, no
watchers list in the chain app: the resting submission thread is the watch.
The overlay's own verdicts are facts too, under its app's name:

| fact | fields | when |
|---|---|---|
| `<app>/topic/tx/<txid>` | `{verdict: undecided \| admitted \| rejected \| reverted}` | a submission paused (undecided, the first time); admitted (a topic recorded a judgement); rejected (the chain app's rejection or an error answer before admission, an admission that applied nothing, a paused submission dropped as refused or taken by nothing); reverted (an admitted transaction the chain app later rejects: unwound) |
| `<app>/topic/output/<txid>.<vout>` | `{state: admitted \| spent \| reverted, spentBy?}` | admitted (a topic admitted the output; again when the spend of it is reverted); spent (a transaction a topic admitted consumed it as a previous coin, retained or not: `spentBy` its txid); reverted (the transaction that admitted it was unwound) |

A paused submission's thread **rests on each parent's verdict**
(`<app>/topic/tx/<parent>`): the parent's admission or rejection wakes it
and it is routed again (the `waits` index and the `resume` message are
gone). The topic keeps its own coin set for judgement (`admitted`,
`applied`, below); the facts are in addition, read by anyone (skein's
`GET /@<handle>/events/<name>`, an in-step `events` read).

**Two ways to submit** (shruggr/skein#112): `POST /submit` is BRC-22 —
the request waits on its subject being decided and answers the STEAK (0.9.1,
as 0.7.1 had it); a submission by message, `{fn: "submit", args: {beef,
topics}}` into the overlay's submission box `<app>/submit`, hears the
verdict later, by message to its own box — **admitted** (status
`pending`), then **every proof**, or **rejected** — as Arcade answers a
broadcast ("Submitting", below).

A submitted transaction is decoded once into records (by the kernel's door, skein #121), checked against the
chain app's headers, then judged by topic managers. Topic managers are
programs. Lookup services are programs too, and they are pluggable in the
submission flow as topic managers are: the engine calls their hooks when a
topic admits a transaction, when a previous coin is spent, and when a
judgement is removed by a rejection, and each keeps its own indexes under
its own head. A lookup answers from those indexes.

**Everything the overlay writes is under its app's name** (skein #77: an app
writes only heads under its own name): `<app>/state` (what its topics
admitted), `<app>/ls_<…>` (each
lookup program's index, one per program however many names it serves,
"The lookup contract", below), `<app>/topics` (the topics registered at runtime,
"Register a topic", below), `<app>/lookups` (the lookup services
registered at runtime, "Register a lookup service", below); its app record is `<app>/app`. Two overlay apps on
one instance — `overlay` and `amm`, say — therefore keep two sets of heads
and share the one chain: they coexist by construction.

Only the wire contract is taken from the standard libraries. That contract is
BRC-22 submit, BRC-24 lookup, and overlay-express's listing and documentation
routes. The go-sdk `overlay/` engine and ts-stack `packages/overlays`
storage are not ported.

**Not built:**

- BRC-88 SHIP/SLAP advertisement. Clients reach an instance through the
  `hostOverrides` / `facilitator` options of the @bsv/sdk clients, or at
  its origin's root once root adds the two root routes ("Root routes",
  below). Decided 2026-10-08 (David Case): registering a topic publishes a
  SHIP ad and registering a lookup a SLAP ad, made and signed by the
  skein's own wallet, each deregister spending its ad. Stopped in 0.11.0:
  the skein's wallet program (skein `programs/wallet`) builds only from its
  own P2PKH coins and takes no caller-supplied inputs, so the engine can
  have it fund and sign the PushDrop ad but not spend the ad to revoke it
  without a change to skein's wallet (an open question for skein).
- GASP. Sync between overlay nodes is shruggr/skein#150 (0.20.0, David
  2026-10-30): the push half — admits announced, BEEFs fetched by the host,
  proofs as they happen — is the gossip (#74, below). The engine's half of
  catch-up is the anchors and their reads ("Anchors", below), the sync
  protocol's frames (`tail` among them); the host submits each BEEF it
  fetched as the submit message in `<app>/submit` (0.25.1); the fetching,
  the locator exchange and the ranged pulls are the host's.
- The `historical-tx` modes.
- BRC-64 history queries beyond "spent too" (`includeSpent`).

## Pieces

| where | what |
|---|---|
| `src/engine.zig` → `overlay.wasm` | The engine: called, the front door's route handlers (`routes.zig`); stepped, a submission by message, the submission's thread, its wakes (a fact under a name it rests on). |
| `src/submit.zig` | A submission from the wire to the state: the route's half (decode, missing parents, verify, judge oldest first), a submission by message (`received`), the submission's thread (one ingest per item to the chain app, resting on each item's `chain/tx/<txid>`; each admitted, in order, on its status, `heard`), a pause resting on its parents' verdicts (`wokeOn`), the facts (`<app>/topic/tx`, `<app>/topic/output`), the answers to the submitter. |
| `src/state.zig` | The overlay's state (`<app>/state`) over the chain state (read only): the maps, the previous coins, recording a judgement (`apply`), removing one (`unapply`), `inTopic`, `spender`; whether a transaction is reachable (`holds`, the `ancillary` index); the paused submissions waiting on a transaction (`pausedOn`, 0.24.0: a scan, no index); the tail as transactions (`tailTxids`, 0.20.0); the parents a BEEF lacks (`missingParents`) and an item's Atomic BEEF cut from a submission's (`atomicFor`); the door's envelope and pointer record read (`decodeRecord`, #121, #146); the view digest (`views`, `View`, `viewChanges`, 0.12.0) or the one BEEF parse of bytes (`decode`), SPV over the records (`verifyDecoded`; BUMPs only for bytes); the bytes of a BEEF that came as bytes kept as a raw block (`putRaw`), which the `applied` record names; BEEF out for a lookup (`beefFor`, `beefOfMany`); the anchors (0.14.0: `place`, `settleAnchors`, `beat`, `minedBlocks`). |
| `src/calls.zig` | The configuration as the engine reads it (`configObject`, `listeners`, the app's name) and its calls of topics and lookup services (`Caller`, `hookAdmitted`, `hookRejected`). |
| `src/registry.zig` | The registrations (`register`, `deregister`, `registerLookup`, `deregisterLookup`): what they write, emit and seed, taken as a message in `<app>/register` (engine.zig) or, 0.18.0, as a call from a program of the instance in its step (`byCall`); the effects through `Fx`. |
| `src/routes.zig` | The route handlers (#40): the overlay-express wire contract (`/submit` BRC-22, synchronous: `httpFirst`, `httpAgain`, 0.9.1), the gossip's inbound route (#74), and the sync frames (`syncAnswer`; `tail` 0.20.0). |
| `src/gossip.zig` | The gossip topics (#74; 0.20.0: `admit` on `<topic>`, no BEEF): message shapes, what an admission and a proof publish, a peer's proof checked. |
| `src/config.zig` | Where the engine's configuration comes from: its app record (`<app>/app`), else the genesis. |
| `src/engine_vm.zig` | The engine's wiring over the `skein` imports. |
| `src/topic.zig` | The topic contract — the module `topic`. |
| `src/lookup.zig` | The lookup contract: hooks, own storage, answers — the module `lookup`. |
| `src/vm.zig` | The `skein` imports as an overlay program sees them — the module `sk`. |
| `src/topic_demo.zig` → `topic-demo.wasm` | `tm_demo`, an example topic. |
| `src/lookup_demo.zig` → `lookup-demo.wasm` | `ls_demo`, an example lookup service with its own index. |
| skein's `kernel-zig/equiv/overlay.ts`, `install-overlay.ts` | End to end, with the `@bsv/sdk` clients (against a system-tree instance served at its origin root), over this repo's `bin/` (cloned at a pinned commit, or `$SKEIN_OVERLAY_DIR`). Part of skein's `equiv/run.sh`. |

Build and test (Zig 0.16.0, `mise.toml`):

```
zig build        # zig-out/bin/{overlay,topic-demo,lookup-demo}.wasm
zig build bin    # the same, into bin/ (committed)
zig build test   # the submission flow and the contracts, natively
```

The SDK (shruggr/skein-sdk v0.11.0) is a URL+hash dependency in
`build.zig.zon`; the overlay uses its `chain` module only (BEEF, SPV,
merkle paths, the store and its maps, and `state`: the chain app's
records), and bsvz comes through it. No chain tracker and no wallet
library are linked.

**The contract as Zig modules.** This package exports `topic`, `lookup`
and `sk`. An overlay app of its own — its topic managers and lookup
services — depends on skein-overlay by URL+hash, as on the SDK:

```zig
// build.zig.zon: .skein_overlay = .{ .url = "https://github.com/shruggr/skein-overlay/archive/refs/tags/v0.4.0.tar.gz",
//                                    .hash = "skein_overlay-0.4.0-IMuNgRwfFADMLyxiAIDkDNkH4RwJT5SRmG5rqnV1RSXE" }
const ov = b.dependency("skein_overlay", .{ .target = wasi, .optimize = .ReleaseSafe });
exe.root_module.addImport("topic", ov.module("topic"));   // pub fn main() u8 { return topic.main(identify); }
exe.root_module.addImport("lookup", ov.module("lookup")); // pub fn main() u8 { return lookup.main(spec); }
```

and ships the engine's module (`bin/overlay.wasm`, or `bin/overlay.cid`
for a module the instance holds) beside its own programs.

Paths below that are not this repo's (`docs/*.md`, `programs/frontdoor`,
`src/host/*`, `wasm/`, `equiv/*.ts`) are shruggr/skein's.

## Submitting (shruggr/skein#112)

Two paths (0.9.1; David, 2026-10-07: "the HTTP `/submit` route is BRC-22 or it does not exist; it never returns a different shape"):

- **POST /submit is BRC-22, synchronous** (below, "POST /submit"): the
  request waits on its subject being decided and answers the STEAK.
- **A submission by message** into `<app>/submit`, answered by messages to
  the sender's box: admitted (pending), every proof, rejected.

A submission by message is a function call as any app's (skein
docs/APPS.md §4):

```
box:  <app>/submit   (the manifest's row {"address": "submit", "sender": "*", "program": "overlay", "filter": "beef"})
body: {fn: "submit", args: {beef: <the BEEF>, topics: [<topic>, …], offChainValues?: bytes}}
```

**One box per function class** (shruggr/skein#128; 0.7.5 register, 0.7.6
submit, 0.7.7 the registration box named `register`). An overlay app has three boxes, each for one class:

| box | route (stock manifest, shruggr/skein#143) | takes |
|---|---|---|
| `<app>/submit` | `{"address": "submit", "filters": ["kernel.beef"], "handler": "overlay.submit"}` | **submissions by message**: the `submit` message from anyone whose BEEF validates (and the `submission` event 0.7.3–0.9.0's `POST /submit` admitted, still stepped as one) |
| `<app>/register` | `{"address": "register", "handler": "overlay.register"}`, gated by `roles: {root: ["register", "registerLookup", "deregisterLookup"]}` | **registration**: `register` / `deregister`, `registerLookup` / `deregisterLookup` from root; refused (`bad-args`) in any other box ("Register a topic", below) |
| `<app>` | derived by the install: an `event` route and a `mailbox` route (the engine takes only the instance's own messages) | **the engine's own traffic**: POST /submit's admitted submit event (0.24.0), its own `wait` (0.9.1) and `rebeat` |

Since shruggr/skein#143 a box has one mailbox route (no sender to tell
two apart): the app's own box `<app>` is the engine's (its derived mailbox
route; an explicit route on `<app>` would override it and the engine's own
wait and rebeat would go elsewhere). Another program of the app
takes a box of its own (skein-amm 0.7.0: `amm/amm-p2p`); submissions by
message go to `<app>/submit` as in this repo. The engine still takes a
`submit` in any box a row routes to it, from whoever that row admits; the
answer goes back in the box the message came in. Before 0.7.6 the stock
manifest's submission row was `""` (the app's own box) and `POST /submit`
admitted into `<app>`.

The door decodes `args.beef` into its envelope beside the pointer record (`kernel.beef`,
shruggr/skein#121, #146). Delivery is the only acknowledgement: nothing answers
until there is a verdict, and no request stays open. The engine routes the
submission in its step on the message (`submit.received`, the same route's
half as below): whole, it launches the submission's thread; lacking a
parent, or with a parent held but not yet admitted (0.15.1, skein-overlay#6:
routed again on its answer), it pauses — internally: the submitter hears nothing of the pause or
the parents; refused (a BEEF that does not decode or verify), taken by no
topic, or for no topic served here, it answers `rejected` at once.

**POST /submit** (BRC-22; 0.9.1 restores 0.7.1's route; 0.7.3–0.9.0 answered
`200 {id}` and admitted a `submission` event). The route reads `X-Topics`
and the BEEF (the door's envelope, or bytes framed with off-chain
values; else 400) and runs the route's half (below) in its call:

| what it comes to | the answer |
|---|---|
| a BEEF that does not decode or verify | 400 |
| valid, taken by no topic | 200, the empty STEAK `{<topic>: {outputsToAdmit: [], coinsToRetain: [], coinsRemoved: []}}` |
| only transactions before the subject taken | 200, the empty STEAK, at once; the submit event admitted into `<app>` for their thread |
| whole | the submit event **admitted** into `<app>` (the handler's answer `{wait: true, admit}`: routed in this entry, before the step's messages go out, so its thread there begins at once); the request waits on its subject (`wait`, below). 0.24.0: the request does not launch the thread — the thread rests on its facts for the transaction's life and never finishes, and a step waits on threads or on replies, not both |
| lacking a parent | paused, as any submission (the paused event admitted the same way; its thread records the pause); the request waits on it (`wait`, below) |
| in progress (a resubmission) | the request waits on its subject (`wait`) |
| paused already (a resubmission) | the request waits on it (`wait`) |
| judged before | 200, the first submission's STEAK from the state; nothing run again |

Called again — the answer to its `wait` (`reply`) — the handler answers
from the state: the **STEAK** (each requested topic's `applied` record;
empty for a topic that took nothing); in flight or paused, it waits again;
rejected by the chain app, 400; held but taken by no topic, the empty STEAK;
nothing decided, **503 with `Retry-After: 30`**. Nothing is admitted again.
Several requests for one submission each wait with their own `wait` and
are all answered from the same state. A wait past the host's
bound (`answerWaitMs`) is the host's 503 + `Retry-After`; the thread goes
on, and a resubmission is a poll on the same flow.

**Waiting on the subject** (0.9.1 a pause; 0.24.0 a subject in flight too).
The request sends the instance itself `{fn: "wait", args: {txid}}` in box
`<app>` and awaits that message. The engine's step on it adds it to the
subject's waiters (its pending record's `wakes`: the subject in flight, or
the pause); they are answered when it is decided — admitted, rejected or
failed in flight; a pause routed to nothing or judged before, at once;
resumed whole, the waiters go with the launched event (`wakes`) onto the
subject in flight; paused again, they wait on — each `wait` answered
`{fn: "wait", request, replyTo: <the wait>, result: {txid}}`, which wakes
its request: it reads the state again (judged → the STEAK). A `wait` about
a subject neither in flight nor paused is answered at once.

A plain POST (no BRC-104 session) is admitted because the BEEF validates
(skein's front door, shruggr/skein#135); no submitter identity is involved,
and the HTTP path answers no messages.

**The answers** to a submission by message go to the sender, in the box it wrote to, when a message can reach it (the instance itself, an
address-book entry); otherwise they are in the step's result record only
(`answers: [{to, box, body | message, sent}]`). Each is

```
{fn: "submit", request: <the message's (or request record's) CID>, replyTo: <the same>, result}
{fn: "submit", request, replyTo, error: {code: "bad-args", message}}     a body not that shape
```

| result | when |
|---|---|
| `{txid, state: "admitted", status: "pending", steak: {<topic>: {outputsToAdmit, coinsToRetain, coinsRemoved}}}` | the chain app's `accepted` answer for the subject (its broadcast succeeded): admitted under each topic, the STEAK per topic |
| `{txid, state: "admitted", status: "proven", steak}`, then a proof | admitted at its proof (no status provider, or proven before accepted) |
| `{txid, state: "proven", block: <the header's CID>, height}` | **every proof** of the transaction the overlay hears: the chain app's `proven` answer, relayed; a reorg's proof is another, a different block |
| `{txid?, state: "rejected", reason}` | the chain app's `rejected` (a status, a competing proof, a rejected input) or its error answer to the ingest; a BEEF refused (no `txid` when it did not decode); `NotAdmitted: …` when no topic took the subject |
| `admitted` (and its proof if proven), from the state | a resubmission every requested topic judged before |

A submission's answers are about its subject. A subject no topic takes
(only transactions before it in the BEEF, or one only waited on by a paused
submission) is answered `rejected`, `NotAdmitted`, at once; the
transactions before it go on as items (below). A resubmission while the
first is with the chain app is not answered (open, below). A BEEF the host
fetched is a submission by message from the instance itself (0.25.1): its answers
go to the instance, where no thread awaits them (recorded, nothing runs).

**The proofs and a reorg** (0.24.0). The submission's thread rests on each
item's `chain/tx/<txid>` for its life, so every later status is heard by
the thread that admitted it: `mined` places it where the chain state has
it (the topic's `mined` and anchors) and, when that moved it, publishes the
proof on `<topic>-proof` and relays it to the subject's submitter as
another `proven` (a status heard again — the chain app restates it at each
ingest of the transaction — moves nothing and answers nothing); `reorged`
puts it back in the topic's tail; a later `rejected` unwinds it (the facts
`reverted`) and answers the submitter `rejected`.

## A submission, from the wire to the state (#50)

**Decoded at the door** (shruggr/skein#121). The submit rows (`/<app>/submit`,
the submission box `<app>/submit`, and the libp2p `<topic>`) name `filter: "beef"`. Before the request's
entry is written, the kernel's door decodes the BEEF in its body (V1, V2,
Atomic or Outpoint; the subject is the Atomic or Outpoint one's, or else
the last) — each transaction stored once as its `bitcoin-tx` block (its
CID is its txid), each BUMP as the raw block of its bytes and the merkle
nodes it reveals — checks every BUMP against the headers in `chain/state`,
and puts the BEEF's **envelope** where the bytes were (shruggr/skein#146,
log format 10): `{form: "beef" | "atomic" | "outpoint" | "subject", beef:
<pointer record CID>, subject?: <bitcoin-tx CID>, vout?}`, beside the
**pointer record** it links, the BEEF alone (`{kind: "beef", version, txs,
marks, bumps}`): the handler's `body` is the envelope (skein-sdk
`chain.record`; a bad BUMP is a rejection and the handler never runs). The
submit reads the envelope and the record (`state.decodeRecord`; the
subject is the envelope's, else the record's last transaction,
`record.subjectOf`) and does **not** prove the BUMPs again; the bytes as
received are `record.wireOf` of the envelope. A body the
door did not take as a BEEF — framed with off-chain values (`VarInt(len) ‖
BEEF ‖ values`: no BEEF pattern leads it) — is decoded here once, into
records in the step's write cache (`state.decode`), and its BUMPs checked
here as before.

**Missing parents pause** (skein-overlay#1). Before SPV, the route lists
the parents the BEEF lacks (`state.missingParents`): for every transaction
its BUMPs do not prove, each input's source that is neither a transaction
before it in the BEEF nor held by the chain app, and each txid-only entry
the chain app does not hold. Any → the submission **pauses** (below,
"Paused on a missing parent"), however it came: a message (the host's
fetched BEEFs among them, 0.25.1) or `/submit`. "There never is a
missing parent; the status is pending." Nothing is judged.

SPV for the rest (`state.verifyDecoded`), the previous coins and the topic
managers read typed records through `get` (the store, and the step's
write cache), and the chain state, read only (`head("chain/state")`):

- (bytes only) every BUMP's root is the chain app's header's merkle root at
  its height (an unknown height is refused), and each transaction a BUMP
  proves is reached from that root through the merkle nodes;
- every other transaction's inputs come from a transaction decoded before it
  or held by the chain app, with their scripts verified;
- a subject the chain app has rejected is refused (`TransactionRejected`)
  unless the BEEF proves it (0.26.0: the proof wins);
- one spender per coin (0.20.5; 0.26.0 the route, every unproven item): an
  UNPROVEN transaction the submission would ingest is refused
  (`InputSpent: input <txid>.<vout> is already spent by <txid>`) when an
  input already has another spender that is held and not rejected — held by
  the chain app (its `spendersOf`, any status but rejected: unmined or
  mined), or in flight here (the `spends` a pending record of this engine
  keeps, `State.inFlightSpender`). The same transaction again is never its
  own competitor. A PROVEN transaction is never refused by this: its proof
  wins (the chain state rejects the loser, double-spent, by it).

In a test build the SDK's `chain/src/beef.zig` counts its parses
(`beef.parses`); this repo's test.zig asserts one parse per submit of bytes (a pointer record is read, not parsed).

**Judge in the step, oldest first** (skein-overlay#1). The handler walks
the BEEF's transactions in order, up to and including the subject. Each one
that is not pending in a submission of its own is judged by each requested
topic this overlay serves that has not judged it before (its `applied`
record): the topic's program (fn `identify`, below) is called with the
transaction's CID and its previous coins. The topic reads the transaction
and its inputs' sources through the same cache. The previous coins of a
transaction in the walk are the inputs spending an output live in the topic
**or an output the same topic took earlier in the walk**
(`State.previousCoinsWith`): those are not admitted yet — nothing is until
the chain app answers — but will be before this one is (below). Off-chain
values go with the subject's call only.

Every transaction a topic takes is an **item** of the submission, and so is
one another paused submission waits on (its pending record's `waiting`,
below) and no topic admitted yet, taken or not, so that the chain app holds
it and its verdict is a fact the waiting thread hears.

**Nothing moves until admitted.** If there is no item (no topic takes
anything in the walk — no output admitted and no previous coin consumed —
or every such topic's program fails, and no transaction is waited on), or the
subject is one the chain app rejected, the submission is answered
`rejected` (the reasons in `reason`) and starts nothing: no head moves. So
is a BEEF that does not decode or verify. A resubmission of a transaction
every served topic judged before (a dupe) is answered `admitted` from the
state at once; one of a transaction pending (below) is not answered.

**The submission's thread.** Otherwise the submission's step launches the
submission's thread — the engine on the submit event (args `{event, box:
"submit"}`). (POST /submit admits the
same event into the app's box `<app>` instead, and the app's row from
`event` starts the same engine.) The thread holds the submission's context
(the event, its args) for its life: it never finishes.

```
{kind: "submit", txid (hex: the subject), beef: <the door's envelope {form, beef: <pointer record>, subject?, vout?}> | bytes (the BEEF as received, off-chain framing taken off),
 topics: [{topic, previousCoins, outputsToAdmit, coinsToRetain, ancillaryTxids?}],     the subject's judgements ([] when no topic took it)
 earlier?: [{txid (hex), topics: [{topic, previousCoins, outputsToAdmit, coinsToRetain, ancillaryTxids?}]}],
                                       the items before the subject, oldest first (topics [] for one only waited on)
 wanted?: true,                        no topic took the subject, but a paused submission waits on it: it is an item all the same
 offChainValues?: bytes,
 source?: {transport: "mailbox" | "http" | "libp2p", topic?, protocol?, from?, box?, sender?, request}}
                                       where it came from; `sender` and `box`: whom its answers go to
```

The items are `earlier`, then the subject when a topic took it (or it is
`wanted`).

1. **To the chain app, one ingest per item.** Its first step sends the
   instance itself (skein #79: a message to the instance's own key is looped
   back, from the instance) the chain app's ingest, box `chain`, for each
   item, oldest first:

   ```
   {fn: "ingest", args: {beef}}     the subject's: the door's envelope (#121, #146), or the bytes, as handed;
                                    an earlier item's: its Atomic BEEF cut from the submission's (`state.atomicFor`:
                                    it and its ancestors in that BEEF back to the ones its BUMPs prove, those BUMPs) — bytes
   ```

   notes each item `pending` (`<app>/state` map `pending`: `{kind:
   "submission", txid, submission: <the subject, hex>, thread, ingest: <its
   message>, spends}` — its in-flight job only) and **rests on each item's
   fact** `chain/tx/<txid>` (skein 0.5.4 `on(name)`; it also awaits the
   ingest messages, for an error answer). The chain app records each BEEF
   (SPV against its headers), and — unproven — registers its broadcast and
   broadcasts it: the overlay never broadcasts. Every status it comes to
   for a transaction is its fact `chain/tx/<txid>` (skein-chain 0.8.0), its
   ingest's included (the status as it stands), so a thread resting on the
   name hears it.
2. **The gate is the chain app's fact, per item** (#73). Each wake carries
   the fact (input `event`: `{event: <the record>, box: <the name>,
   place}`), about the item its name names; one path for every status
   (`submit.heard`):
   - `accepted` (a status provider's first word that is not a rejection) or
     `mined` (its proof, validated by the chain app against its headers) —
     noted on the item's pending record (`heard`; a later proof replaces
     `accepted`);
   - `rejected` (a status provider's rejection, a competing proof, a
     rejected input) — the item resolved, nothing admitted, its verdict the
     fact `rejected`;
   - `reorged` before its admission — an earlier `mined` noted as `accepted`;
   - an error answer to its ingest (the chain app refused it: the only
     answer to the ingest acted on; `submit.answered`) — the item resolved,
     nothing admitted, its verdict `rejected`.

   A pending record is the thread's own only when it names the thread: a
   later submission of the same subject, in a thread of its own, rests on
   the same facts.

   Then, oldest first, each item whose status admits it is **admitted**, up
   to the first item not yet heard of: an item is never admitted before the
   ones before it in the BEEF are resolved, so its previous coins are the
   ones it was judged with. Admitting one: each judgement recorded (`apply`:
   the admittances and the `applied` record, naming the submission's BEEF;
   the previous coins are taken again and, if they moved since the call, the
   topic is asked again), then each listening lookup service's hooks
   (`admitted`, then `spent` for each previous coin consumed), then its
   facts (`<app>/topic/tx/<txid>` admitted, `<app>/topic/output/…` admitted
   and spent), then the gossip out (an `admit` message on `<topic>` for every
   item; 0.20.0: never the BEEF; and its proof on `<topic>-proof` when it
   was admitted mined). An item that applied nothing (only waited on, or its
   previous coins moved and no topic takes it now) records nothing; its
   verdict is `rejected`. The subject's admission is answered to the
   submitter (`admitted`, above) and wakes the HTTP requests waiting on it;
   its rejection or an error answer, `rejected`.

   With no status provider, no status ever accepts an item: it is admitted
   at its proof. Admission on validation alone is not a mode.
3. **It rests on for the transaction's life** (0.24.0: what the watch did
   before). Each later fact of an admitted item — `mined` (a reorg's new
   proof too) places it where the chain state has it and, when that moved
   it, publishes `<topic>-proof` and relays the proof to the submitter;
   `reorged` puts it back in the topic's tail; `rejected` **unwinds** it —
   each served topic's judgement removed (`State.unapply`: its `applied`
   record and its admittances), each listening lookup service told
   (`rejected`), the facts `reverted` (the transaction and the outputs it
   admitted; the coins it consumed `admitted` again), the submitter answered
   `rejected`. A status heard again (the chain app restates it at each ingest
   of the transaction) moves nothing and answers nothing. No deadline.

### Undecided: a topic manager's MissingParents (0.19.0)

David 2026-10-30: "My only real concern is that we don't mark items which
are undecided as invalid, which would be a persistent state." A verdict is
admitted or rejected; nothing else. A topic manager that cannot decide —
it cannot read an input's source: not in the BEEF, not held — **fails**,
as a refusal fails (the call exits 1; its last stderr line is the caller's
error), with the error `MissingParents` and the sources it lacks:

```
topic: MissingParents: <txid hex>[,<txid hex>…]
```

(topic.zig: `return topic.missingParents(try call.lacking())`; `needsOf`
reads the list back out of `call <program>.identify: topic: …`.) What the
topic can read is what the instance has: the topic-call's `unheld` names
the input sources neither in the BEEF nor held by the chain app, and
`Call.transaction` returns null for them whatever the store holds (reads
are global by CID; a replay's store holds blocks that came later — without
it, a replay judged a transaction the live run found undecided). It names
all of them; it need not classify them. The engine catches that error
alone: in the walk, every transaction's `MissingParents` sources are
gathered; after the walk, those neither in the BEEF nor held by the chain
app make the **whole submission pause** — the paused event of "Paused on a
missing parent" below, `waiting` them. Nothing is asked of anyone (0.20.0).
Each such transaction arrives by any path as its own proven BEEF (the
door), is judged (and itself may be undecided: it pauses on its own
parents), and when its verdict is a fact (admitted, rejected), the paused
submission's thread, resting on it, wakes and the submission is **routed
again** (never resubmitted) and judged again from the start of the walk:
still undecided → paused again with what it still lacks; decided →
admitted or rejected as any submission. No timeout, no expiry. Nothing is
recorded or answered as rejected while undecided.

A topic that decides with the BEEF and what the instance holds waits for
nothing: a mined funding parent is never waited on. A submission whose
sources exist nowhere stays one undecided record (David 2026-10-30: "not a
big deal"): never admitted, never beats, judged the moment they arrive. A
submission one of whose inputs spends a transaction that is itself paused
here (undecided, or waiting on its own parents) waits on it (`held`, as a parent
in flight, skein-overlay#6: judged now its topic would read that parent's
outputs as no coins) and is routed again when that transaction is decided:
admitted (its fact), or dropped (taken by nothing or refused: its verdict
the fact `rejected`, which wakes those holding on it).

How a parent arrives (0.20.0, David 2026-10-30): the engine asks nobody.
The host (skein src/host/sync.ts) fetches what peers announce (a peer's
`admit` on `<topic>`), what a peer's tail list names that we lack, and
what a pull of mined history lists, each by `{kind: "tx", topic, txid}` on
`/skein/overlay/sync/1.0.0`; the peer's engine answers from `holds` with
its chain state's Atomic BEEF (`beefFor`); the host submits that as the
submit message `{fn: "submit", args: {beef, topics: [<the topic it fetched it
for>]}}` in `<app>/submit`, signed as the instance itself (0.25.1; filter
`kernel.beef` → `submit`). A parent also arrives inside a later submission's BEEF.

### Paused on a missing parent (skein-overlay#1)

A submission whose BEEF lacks a parent (above, "Missing parents pause") is
not judged and goes nowhere yet. **Which inputs pause it: every input** of
every transaction its BUMPs do not prove. Not only the inputs spending an
output live in a topic: such an output is always held (it was admitted on
the chain app's answer), so that rule would never pause; and an input whose
source is missing cannot have its script verified, and the chain app's
ingest refuses the BEEF (`MissingInput`) — no topic could judge it either.

**Every submission lacking a parent pauses** (shruggr/skein#112, 0.7.2):
from a message (a BEEF the host fetched among them), over HTTP. The pause is internal: the
submitter hears nothing until the verdict.

By message or HTTP, the submission's step pauses it itself —

```
{kind: "submit", txid (hex), beef, topics: [], requested: [<topic>, …] (the topics requested this overlay serves),
 waiting: [<txid hex>, …] (the parents, in BEEF order), offChainValues?,
 source: {transport: "mailbox" | "http", box, sender?, request}}
```

— a step that notes it pending and rests:

- the pending record of the subject: `{kind: "submission", txid,
  submission, thread, waiting: [<txid hex>, …], event: <the paused event>}`
  (no `ingest`);
- **the thread rests on each parent's verdict** (0.24.0, David 2026-11-09:
  the `waits` index goes): `<app>/topic/tx/<parent>` for every parent it
  waits on, missing or not settled here; the subject's verdict is the fact
  `undecided` (the first time). Nothing is asked of anyone and no peer is
  recorded (0.20.0: no `want`, no timed retry anywhere). A parent settled
  between the route and this step (in flight then; missing then and held
  now) brings no fact the thread would hear: the submission is routed again
  at once. A later submission of the same subject is a duplicate (in flight).

**No receive row** (0.25.1, David 2026-11-09). Until 0.25.0 the host wrote each
BEEF it fetched into the libp2p row `/skein/overlay/beef/1.0.0`; it goes. The
host submits the BEEF through the one submit path: the submit message, signed
as the instance itself, in `<app>/submit` — judged only under the one topic it
names (the TaggedBEEF rule). It is an item even if no topic takes it when a
paused submission waits on it (below), and it may itself pause.

**Woken** (0.24.0). A submission whose BEEF carries a waited-on parent
makes it an item (above), ingested even if no topic takes it. Its verdict —
admitted, or rejected (by the chain app, or taken by no topic) — is the
fact `<app>/topic/tx/<parent>`, and every thread resting on it wakes
(`submit.wokeOn`): each submission that thread paused waiting on the parent
is routed again — its BEEF, the topics requested, its off-chain values, its
source — as the route does. Whole now, it **launches** the submission's
thread on the new event (args `{event, box: "submit"}`) and drops the
pause; still missing a parent, it pauses again and rests on what it still
lacks; routed to nothing (refused, taken by no topic, judged before), the
pause is dropped and its submitter answered (`rejected`, or `admitted` for
one judged before). A wake for a submission no longer paused does nothing
(the thread rests on the name for good: a later fact of the parent wakes it
again, and nothing is to do). A submission of the subject that is whole
(by message or HTTP too) replaces the pause.

**Not woken: a parent fed to the chain app's ingest directly.** A paused
thread rests on the parent's overlay verdict, which the engine emits only
when the parent comes through a submission to this overlay (`/submit`, a
message — the host's fetched BEEFs among them). A BEEF the host feeds to the chain app's
`ingest` itself emits `chain/tx/<parent>`, which no paused thread rests on.

**Next (not built).** The rest of the decided direction of shruggr/skein#31
("Decided 2026-10-02 (night)"): no unwind as an action (whether an
admission counts is a read of the chain state), and a judgement re-run
when the chain state it depended on changes.

**Open (David to review).** A resubmission of a transaction already with
the chain app (pending in another submission) is not answered: the first
submission's thread answers only its own submitter.

## The state: `<app>/state` (gone in 0.30.0: the overlay's own facts, top note)

```
{kind: "overlay-state", maps: {admitted, applied, pending, views, ancillary, mined, placed, anchors, tips}}
```

`tp` is len ‖ topic. The outpoint is txid (internal order) ‖ vout (u32 BE).

| map | key → value | |
|---|---|---|
| `admitted` | tp ‖ outpoint → admittance record | an output a topic admitted |
| `applied` | tp ‖ txid → applied record | the topic's judgement of this transaction: a later submission is a dupe; which previous coins it retained |
| `pending` | txid → submission record | 0.28.0: for each transaction a submission handed to the chain app and the chain app holds, the context its `chainTx` subscription's step reads (`submission`, `event`), kept for its life; or a paused submission (skein-overlay#1) with its event, the parents it waits on, its HTTP waiters and the thread resting on them. (0.24.0: the `waits` map is gone; a paused thread rests on each parent's verdict fact.) |
| `ancillary` | ancillary txid ‖ tp ‖ outpoint → admittance record | a transaction an admittance names in `ancillary`, by the admitted output naming it (skein-overlay#4); removed with the admittance |
| `mined` | tp ‖ height (u32 BE) ‖ offset (u64 BE) → txid | a transaction the topic judged, mined at that height and offset in its block (0.14.0, "Anchors") |
| `placed` | tp ‖ txid → height (u32 BE) ‖ offset (u64 BE) ‖ block hash | where the topic has it mined |
| `anchors` | tp ‖ height (u32 BE) → root ‖ anchor (32 + 32 bytes) | the heights from the topic's genesis to its tip with a mined transaction it judged (0.22.0; before, every height) |
| `tips` | tp → tail (40 bytes: count ‖ digest, as a view) ‖ [genesis (u32 BE) ‖ tip (u32 BE)] | the topic's tail and span (no span before anything it judged is mined) |

**Records.**

- **Admittance:** `{kind: "admitted", topic, txid, vout,
  admittedAt, tx: <tx CID>, ancillary?: [<tx CID>], refs: [{to: <tx CID>,
  rel: "admits"}, {to: <ancillary tx CID>, rel: "mentions"}, …]}`.
  `ancillary` is the transactions the topic named in `ancillaryTxids`
  (below, "The topic contract"), absent when it named none; each is a
  `mentions` ref. The output's script and satoshis are read from that
  transaction (0.22.0: no longer copied into the record). A rejection of an ancillary transaction does not reach the
  admittance: it is evidence, not a dependency (skein docs/VM.md "relation
  kinds").
- **Applied:** `{kind: "applied", topic, txid, outputsToAdmit,
  coinsToRetain, coinsRemoved, at, tx, beef, refs}`. `beef` is the
  submission's BEEF as the overlay was handed it: the door's envelope as a
  block of its own (shruggr/skein#121, #146; it links the pointer record,
  and `record.wireOf` gives the bytes back), or, for a BEEF that came as
  bytes (framed with off-chain values, or a host with no door), the raw
  block of those bytes. It is kept for internalizing the transaction as
  handed over; a lookup does not serve it (below).
- **Submission:** `{kind: "submission", txid, submission, thread?, ingest,
  heard?, via?}` for a transaction of a submission handed to the chain app
  (`submission` the subject, hex — the transaction itself, or a later one of
  the same BEEF; `heard` the admitting answer heard while an item before it
  is unanswered, `via` a proof's); `{kind: "submission", txid, submission,
  thread?, waiting: [txid hex], event}` for a paused one (skein-overlay#1).
  A record without `submission` (before 0.7.0) is its own.

The step keeps the admittance and applied records; their `refs` give the
kernel `admits` edges (docs/VM.md, "Edges"). Indexes for answering queries
are not here: each lookup service keeps its own (below).

**Nothing is derived from the chain, and nothing of the chain is copied.**
Whether an admitted output is spent is the chain state's `spent[outpoint]`
— the first transaction the chain app holds that spends it and is not
rejected (the kernel's `spends` edges) — read when asked: `inTopic`
(unspent first, then spent with `includeSpent`), `previousCoins`,
`spender`. A rejected spend gives the coins it consumed back by itself: the
chain's `spent` no longer counts it. The one bit a consumed table would
carry — whether the topic kept the coin for history — is the topic's
judgement of the *spending* transaction, its `applied` record
(`coinsToRetain`). `spender(topic, txid, vout)` gives both.

**Previous coins** (BRC-22's `previousCoins`) are the inputs that spend an
output the topic admitted (0.26.0: the topic's judgement alone; whether
another transaction spends it is the chain's, settled at intake and by
proofs).

**Retained and removed coins.** Both are spent. `coinsToRetain` keeps the
old output queryable for history (`includeSpent`). overlay-express deletes
the removed ones; here nothing is deleted, so a rejected spend gives them
back.

**Rejections.** The chain app rejects (a status provider's `REJECTED`,
`DOUBLE_SPEND_ATTEMPTED`, …; a competing proof; abandonment; an input
rejected) and emits its fact `rejected`; the overlay's submission thread
resting on it removes the judgements of that transaction, tells the lookup
services and emits `reverted`. A spender of a rejected transaction is
rejected by the chain app in turn (`input-rejected`), its own fact — heard
by the thread that admitted that spender.

**Sync note.** Other overlay engines answer history / `consumedBy` from
per-topic tables. Here the answer is the chain's spends joined to
`applied`; the sync reads (0.14.0) are the anchors and the admitted lists
by height ("Anchors", below).

**Holds** (skein-overlay#4; the sync protocol's `tx` answer, shruggr/skein#150).
`holds(topics, txid)` says whether the state reaches a transaction, over the
served topics in order: **admitted**, an output of it admitted and not taken
out by a judgement of the topic (unspent, or spent by a transaction the
topic did not judge); else **retained**, an output of it admitted and
retained by the topic's judgement of its spender; else **ancillary**, named
in an admittance's `ancillary` (the `ancillary` index); else **judged**
(0.14.0), a transaction the topic took that admitted no output of it (a
spend in its admitted lists). A coin the topic removed does not count. The
read `/holds` answers it, with the chain state's Atomic BEEF of the
transaction ("The wire", below).

### Anchors (0.14.0, shruggr/skein#150; gone in 0.30.0: the totals, top note)

BRC-136's construction, per topic. `root(H)` is the merkle root over the
txids the topic judged (an `applied` record) that the chain state has
mined at height H, in block order (their proofs' offsets): 32 zero bytes
for none, the txid for one, else Bitcoin's tree (sha256d, the odd last
node paired with itself). `anchor(H) = sha256d(anchor(H-1) ‖ blockhash(H) ‖
root(H))`, internal byte order, `anchor(genesis-1)` 32 zero bytes. The
genesis is the lowest height a transaction the topic judged is mined at,
the tip the highest; the chain runs over every height between, and a row
(`anchors`) is kept only at a height with a mined transaction the topic
judged (0.22.0), the heights between folded from the chain's headers. The
**tail** is the outputs the topic admitted in transactions not mined
(`tips`, as a view digest).

A transaction is **placed** (`State.place`, `settleMined`) where the chain
state has it — proven, its proof's block on the best chain — when the
engine judges it (`apply`) and when its submission's thread hears the chain
app's fact (`heard`: `mined`, `reorged`): mined (`mined`, `placed`; out of
the tail), moved (a reorg's proof), or back in the tail (`reorged`). A rejection (`unapply`) takes it out. The
step notes the lowest height it touched per topic; `settleAnchors`
(called by `beat` and `save`) computes the anchors again from there to the
tip and removes those outside the span. The beat carries the tip's height
and anchor and the tail's digest ("Beats", below).

Not built: a reorg the engine hears no proof for (a replaced block with
nothing of the topic's in it, or a proof never re-sent) leaves the anchors
at that height until a proof at or below it lands.

## The engine (`overlay`)

Called (#40), the engine is the front door's route handlers (below, "The
wire"). Stepped:

| launched by | input | does |
|---|---|---|
| a message in box `<app>/submit` from anyone (the manifest's route `submit`, `kernel.beef`), or the `submission` event 0.7.3–0.9.0's POST /submit admitted there (a log written then) | `{fn: "submit", args: {beef, topics, offChainValues?}}`, or `{kind: "submission", body: <that message>, request, transport: "http", sender?}` | a submission (shruggr/skein#112): routed — its thread launched, paused, or answered (`rejected`, or `admitted` for one judged before); the step's wake at the end of the thread it launched (`resolved`) answers nothing (0.7.4: the submitter is answered once per state change) |
| a submission's launch (a message's, a parent's verdict routing a pause again), or the submit event in box `<app>` (POST /submit's admit, the derived event route) | `{kind: "submit", …}` | the submission's thread: the ingest messages, pending, resting on each item's `chain/tx/<txid>` (a paused event: the pause recorded, resting on each parent's `<app>/topic/tx/<txid>`); an error answer to an ingest (`reply`): the item failed |
| the app's subscription to an item's `chain/tx/<txid>` (0.28.0: args `{event, box: <the name>, fn: "chainTx"}`) | `chain/tx/<txid>` {status} (skein-chain 0.12.0) | the item's context from its `pending` record: the status heard (`heard`) — place, move, unwind, admit again; the submitter answered |
| a fact under a name the thread rests on | `<app>/topic/tx/<txid>` {verdict} | a thread that paused submissions on that parent: each routed again (`wokeOn`) — its thread launched, paused again, or dropped (0.24.0: no `resume` message, no `waits` index) |
| a message in box `<app>` from the instance itself (row from `$self`) | `{fn: "wait", args: {txid}}` (0.9.1) | an HTTP request waiting on a subject paused or in flight (0.24.0): added to its waiters, or answered at once ("POST /submit", above); a late answer to a `wait`, nothing |
| a message in box `<app>` from the instance itself (row from `$self`) | `{fn: "rebeat"}` (0.16.0) | the app's program that wrote the head `<app>/terms` says so: every registered and configured topic's liveness (0.20.1: the market's window now) and beacon re-declared, its body over its beat now with the new terms, and each registered and configured (0.20.2) lookup service's liveness ("Beats", below); nothing written |
| a message in box `register`, i.e. `<app>/register` (the manifest's row, from `$owner`; 0.7.7) | `{fn: "register", args: {topic, program}}` or `{fn: "deregister", args: {topic}}` | the registered set under `<app>/topics` and its events ("Register a topic", below); in any other box, refused (`bad-args`) |
| a call from a program of the instance in its step (0.18.0, skein-overlay#10) | fn `register` / `deregister` / `registerLookup` / `deregisterLookup`, `arg` the message's `args` | the same as the message in `<app>/register`, the effects the calling step's; the engine's app the calling thread's program's; answered `{fn, result}` or `{fn, error: {code: "bad-args", message}}` (README "By call") |

One box per function class (shruggr/skein#128, 0.7.5, 0.7.6, 0.7.7): submissions by message in `<app>/submit` (the engine takes a `submit` in any box a row routes to it, from anyone that row admits), registration in `<app>/register`, the engine's own traffic in `<app>`; `register` / `deregister` only in `<app>/register`, and refused with `bad-args` in every other box, whoever sent them (the instance itself too); any other message from anyone but the instance itself is refused; from the instance itself, only `wait` and `rebeat` (0.24.0: `watch` and `resume` are gone). There is no `lookup`
box: a lookup is a read (shruggr/skein#135): a call over the current state, no entry, and it moves nothing ("The wire", below).

**Config.** An installed engine reads its configuration from its app
record (skein #72, #77; `src/config.zig`), at every step and call: the root
of the head `<app>/app`, `{kind: "app", programs: {<role>: <program
record>}, config: {overlay: {topics, lookups, gossip?}}, …}`, that
`skein-host install` wrote. It finds it through its own program record,
which the install gives `app: <name>`: in a step, the thread's `program`;
in a route's call, the matched route's `program` (`match`); in a read
route's filter (shruggr/skein#143: a read route names no program), the
app the route names (`match.app`), the engine its role `overlay`. The same
name is where its heads are (`<name>/state`, …). A reinstall with a changed
`config.overlay` is read at the next step or call; nothing restarts.

- `config.overlay.topics = {"tm_demo": "topic-demo"}` maps each topic to a
  role in `programs`: the topics declared at install. It may be empty or
  absent (a dynamic overlay); the topics registered at runtime are served
  beside them ("Register a topic", below).
- `config.overlay.lookups = {"ls_demo": {"program": "lookup-demo",
  "topics": ["tm_demo"]}}` maps each lookup service to a role and the
  topics it listens to. Without `topics` — `{"ls_demo": {"program":
  "lookup-demo"}}`, or the short form `{"ls_demo": "lookup-demo"}` — it
  listens to every topic the overlay serves, declared or registered: a
  dynamic overlay's lookup service needs no topic list.
- `config.overlay.gossip = {"tm_demo": false}` turns a topic's gossip
  publishing off (#74; default on).
There is no `status` (statuses are the chain app's) and no admission
setting (#73).

**The fallback: a genesis-wired engine.** An engine whose program record
names no app (a system tree's `bin/overlay.wasm`, booted with the
instance), or a host's call with no row, reads the genesis `defaults`
(`etc/config.json`) instead, the same mappings as JSON in strings, the
program names the genesis's: `overlayTopics = '{"tm_demo":"topic-demo"}'`,
`overlayLookups = '{"ls_demo":{"program":"lookup-demo","topics":["tm_demo"]}}'`,
`overlayGossip = '{"tm_demo": false}'`. Its heads are under its program's
name (`overlay/…`), which the tree's `scopes` must grant. `walletNetwork`
is the network of a chain state not written yet (the chain app's record
says its own).

**The wiring is derived from `config.overlay`** (skein docs/APPS.md §6,
shruggr/skein#143): `skein install` adds, for each topic, the libp2p
routes `<topic>` (`kernel.beef`) → `overlay.submit`, `<topic>-admit` →
`overlay.peerAdmit` (since 0.12.0 nothing publishes there: the verdicts
are `admit` messages on `<topic>`; the door finds no BEEF in a dag-cbor
body, and a skein peer's message passes `kernel.beef` by its publisher's
key), `<topic>-proof` → `overlay.peerProof`; the http route
`/submit` (`kernel.beef`: anyone whose BEEF validates) → `overlay.submit`
and the read route `/lookup` (the filter `lookup`, `overlay.lookup`;
anyone, signed or not), under `/<app>/`; and the app's box `<app>` as an
`event` route (the libp2p routes' admitted events) and a `mailbox` route
(its own wait and rebeat, by the host's loopback; the engine takes
only the instance's own messages there) — all to the role `overlay`. The
manifest's own routes: the submission box `submit` (`kernel.beef`), the
registration box `register` (handler `overlay.register`, gated by `roles:
{root: ["register", "registerLookup", "deregisterLookup"]}`), the stream route, the
listing and documentation **read routes** (each with the engine's function
as its filter, declared in `filters`), and `requires: ["chain/1"]`: the
chain app must be installed. A read called as a filter (the call's input
`filter: true`) answers `{answer: {status, type, body}}` (0.10.0).
`POST /submit` is a call of the engine in the request's step (0.9.1); the
threads it launches and its `wait` messages go through the derived `<app>`
routes.

### Register a topic (shruggr/skein#120)

Registering a topic is one call: register this topic, deregister this
topic. A dynamic overlay — one topic per token, `tm_<txid>`, the topics
the operator chooses to run (Mandala, the AMM) — declares no topics in
its manifest and registers each at runtime. An overlay may still
pre-configure topics in `config.overlay.topics` (OpNS: one global topic,
nothing to choose); both kinds are served alike. There are no topic
prefixes anywhere: not in the configuration, not in the rows.

The engine's two functions, a message `{fn, args}` (skein docs/APPS.md §4)
root sends to the app's `register` box — installed, `<app>/register`: a
manifest's mailbox address is relative to the app, like its http paths and
heads (shruggr/skein#128). One box per function class (#128, 0.7.5): the
engine takes them only in that box, the one the manifest names `register`;
in any other box a row routes to it — the app's own `<app>`, the submission
box `<app>/submit` — they are refused, whoever sent them, with `error:
{code: "bad-args", message: "register: not taken in box <box>; send it in
<app>/register"}`, writing and emitting nothing. The app is the step's,
never the box's:

- `register {topic, program, seed?}` adds `topic` to the registered set, judged by
  the topic manager `program` (a role in `programs`: the manifest of a
  dynamic overlay lists no topic, so the call names it; an unknown role is
  refused); `seed` (0.7.8, optional) is a list of txids (hex) to seed the
  topic with from what the chain state already holds (below);
- `deregister {topic}` removes it.

Both are idempotent: a topic registered already with the same program, or
not registered, changes nothing and emits nothing. A topic registered with
another program is refused (deregister it first). The answer is `{topic,
active}`, `active` whether the topic is in the registered set now, sent to
the sender, in the box the message came in, as `{fn, request, replyTo, result}` (or `error: {code:
"bad-args", message}` for a refusal, which writes nothing) when a message
can reach it (the instance itself, or an address-book entry); the step's
result record says the same.

**Seeding (0.7.8).** A topic registered after its transactions were made —
a token's topic `tm_<deploy txid>`, registered once someone wants it served —
starts empty; `seed` fills it from discovery instead of a resubmission. After
the set is written (or found with the same program: a repeated register
seeds too), for each seed txid the chain state holds (`chain/state` `txs`,
not rejected) the engine runs the same judgement a submission of that
transaction would get, under the new topic only: oldest first over what is
held — the seed's held ancestors, then the seed — each with the previous
coins the ones before it left (`src/submit.zig` `seed`). The chain app's gate
is passed already (it holds the transaction, accepted or proven), so each
one a topic takes is admitted at once, from the state, as the "judged
before" path answers from it: the judgement recorded (`applied`, naming the
chain state's Atomic BEEF of the transaction, kept as a raw block), the
listening lookup services' `admitted` / `spent` hooks called. One still
unproven is handed to the chain app again (an ingest message). Its facts
are emitted (admitted, its outputs). 0.24.0: nothing follows a seed's later
statuses — the watch message is gone, and a registration (a message, or a
call from another program's step) has no thread of its own to rest on its
`chain/tx/<txid>` (open, David to review). Seeded admissions are not
gossiped. A transaction the topic admitted before is not
judged again, nor walked past, so a second register with the same seed
changes nothing. The answer adds:

```
{topic, active, seeded: [txid…], missing: [txid…], untaken?: [txid…]}
```

`seeded` the seeds the topic holds now (this time or before), `missing` the
seeds the chain state does not hold (or holds rejected) — not an error: the
caller submits those the usual way — and `untaken` the held seeds the topic
takes nothing of (only when there is one). A `seed` that is not a list of
txids is refused (`bad-args`), nothing written. The step's result record
says the same, with `admissions` (each `{txid, steak}`, oldest first)
and the overlay's `state`.

Who may call them is the embedding app's manifest: a row for a box of its
own to the engine, for the sender it chooses; this repo's manifest has the
owner's:

```json
{"address": "register", "sender": "$owner", "program": "overlay"}
```

The install resolves the address to `<app>/register`; the engine takes
registrations in that resolved box only (`src/topics.zig` `mayRegister`).

The function is the body's `fn`: a mailbox row's own `fn` is not handed to
the program (the kernel launches the row's program on the message), and
one row per sender takes both functions. Another program of the same app
reaches them through the instance's own row (`$self`), which the install
derives.

**The set** is the engine's own head, `<app>/topics`:

```
{kind: "overlay-topics", topics: [{topic, program}, …]}     sorted by topic, each once
```

(0.9.2 to 0.11.0 kept the owner's `market` / `validator` switches beside
`topics`; 0.12.0 neither writes nor reads them.)

read at every step and call with `config.overlay` (`src/config.zig`): each
registered topic is served as if `config.overlay.topics` named it, judged
by its `program` (a declared topic keeps its own). Submit, lookup listening,
the listings, gossip publishing and the gossip routes all see the one
set.

**The events** (skein docs/MESSAGES.md "Topics an app asks for", #119),
emitted when the set changes:

| call | events |
|---|---|
| `register` | `{event: "subscribe", topic: "<topic>", program: <engine's role>, fn: "submit"}` (0.12.0: no `<topic>-admit`, no `filter`; 0.25.0: no `<topic>-proof`) |
| `deregister` | `{event: "unsubscribe", topic}` for `<topic>` |
| `register` | then `{event: "liveness", topic: "<topic>-live", window}` (the market) and `{event: "beacon", topic: "<topic>-live", every, body}` (the validator; `body` the topic's beat body, "Beats", below) — always (0.12.0) |
| `deregister` | then `{event: "unliveness", topic: "<topic>-live"}` and `{event: "unbeacon", topic: "<topic>-live"}` |
| an admission, a rejection, a register's seeds (0.12.0) | `{event: "beacon", topic: "<topic>-live", every, body}` again for each registered topic whose view digest the step changed |
| `registerLookup` / `deregisterLookup` (0.12.0, 0.12.1) | `{event: "liveness", topic: "<service>-live", window}` then `{event: "beacon", topic: "<service>-live", every, body}` (the program's fn `beat`) / `unliveness` then `unbeacon` on `<service>-live` |
| a step whose lookup hooks answered `beats` (0.12.0) | `{event: "beacon", topic: "<service>-live", every, body}` for each registered service named |

A lookup's own events are not the engine's (0.27.0): the lookup raises them itself
(`Service.emit`), in its hook's execution — "Lookup services", below.

`program` is the engine's own role in `programs` (`overlay` in this repo's
manifest) and `fn` its function for that topic: the handler the host routes
the topic's messages to (the kernel records the event as `{kind: "event",
event, app, topic, program, fn, filter?}`). No `filter` (0.12.0): both
bodies are dag-cbor, handed over as received; a `submit` message's BEEF is
a field inside its body, where the kernel's door does not look (it decodes
a byte string that starts with a BEEF pattern, and a libp2p body is one
byte string), so `submit` decodes and checks it itself, as for a body
framed with off-chain values. (Until 0.12.0 `<topic>` carried the raw BEEF
with `filter: "beef"`, and the verdicts had `<topic>-admit`.) The install derives no rows for a
registered topic: the host subscribes it and routes its messages by these
events. A message arriving on a registered topic is handled as on a
declared one: the routes take the topic from the message and look it up in
the served set (`<topic>` → `submit`, which reads the message's `kind`;
`<topic>-proof` → `peerProof`; a declared topic's derived `<topic>-admit`
→ `peerAdmit`, read as an `admit` message is).

**Market and validator, always (0.12.0).** David, 2026-10-09: "every skein
is marketplace AND validator from install, always". (0.9.0 made them two
optional settings, 0.9.2 an owner's switch; both are gone.) The engine, on
`register`: subscribes the topic and seeds; emits `liveness
{<topic>-live, window}` and `beacon {<topic>-live, every, body}`.
"Deregister reverses both." The ms, in the app's configuration beside
`topics` and `lookups`, each optional:

```json
"config": {"overlay": {"market": {"window": 40000}, "validator": {"every": 30000}}}
```

- `market: {window: <ms>}` (default 300 000, 0.20.0) — this skein keeps who is
  beating on each registered topic: the runtime's liveness tool keeps the
  beats newer than `window`, served at `GET /<app>/.live/<topic>-live`
  (skein docs/MESSAGES.md "Liveness (#138)").
- `validator: {every: <ms>}` (default 120 000, 0.20.0) — this skein beats on each
  registered topic: the node publishes a signed frame every `every` ms
  with the declared body (skein docs/MESSAGES.md "Beacons (#126)").

Neither can be turned off. Only a register or deregister that changes the
set emits them (an idempotent one emits nothing); a start or a re-read of
the configuration emits nothing extra — the intents stand in the log, so a
value changed later applies to the topics registered after it. Each value
is an integer from 1 000 ms to a day (the kernel's bounds); another shape
refuses the register or deregister (`bad-args`), writing and emitting
nothing (`src/config.zig` `rolesOf`, `src/topics.zig` `withRoles`). A
message `{fn: "market" | "validator"}` is no function of the engine.

**Beats (0.12.0).** David, 2026-10-09: beats are libp2p service discovery;
they replace SHIP/SLAP on the libp2p network (they are not SHIP/SLAP, and
no SHIP/SLAP ad is published p2p). Every registered topic beats on
`<topic>-live`, every registered lookup service on `<service>-live`; and
(0.17.0, skein-overlay#8) so does every topic and lookup service
`config.overlay` names, declared on the engine's first step that sees the
configuration (src/configured.zig: the head `<app>/configured` records what
was declared; a name the configuration drops is undeclared).

A topic's beat body is dag-cbor `{view: {count, digest}, terms?,
tipHeight?, tipAnchor?, tailDigest}` (0.14.0: the tip's height and anchor,
absent before anything the topic judged is mined, and the tail's digest;
"Anchors", above):
`terms` (0.16.0, David 2026-10-23: "The configs should not be published in
the image. This will be a dynamic, competitive marketplace.") is the root
record of the head `<app>/terms` (config.zig `termsOf`), a dag-cbor record
the app writes at runtime (skein-amm: root's `terms` message to
amm-validator), opaque to the engine and copied as is, read at each beacon
declaration; a root that is not a map (the app's cleared terms: the record
`null`), no field; no head: `config.overlay.terms` (0.17.0, the initial
value: the admin's, given at a create's config), else no field. Terms set: a validator; unset: a market only.
The beat itself stays for every node either way (the sync needs the view
digest). A change of the terms re-declares every registered topic's beacon:
the engine sees no other program's head change in a step of its own, so the
writer sends the instance itself `{fn: "rebeat"}` in box `<app>` (topics.zig
`rebeatEvents`). (0.12.1 to 0.15.1 copied `config.overlay.terms` whatever
the head; 0.16.x did not read it.) `view` is its **view
digest** (`src/state.zig` `View`): `count`, the topic's admitted-and-unspent
outputs; `digest`, 32 bytes, the sum mod 2^256 of each such outpoint's hash
`sha256(txid (32 bytes, internal byte order) ‖ vout (4 bytes,
little-endian))`, read as a big-endian number, written big-endian. It is
order-independent (a sum, not a sort), folded in when the topic admits an
output and out when the output is spent — a previous coin a transaction the
topic admits consumes, retained or not; a rejection (`unapply`) takes its
transaction's outputs out and gives back the coins it consumed (those still
admitted and consumed by no other judgement of the topic). It is kept
incrementally in the topic's state record (`<app>/state`, the map `views`:
`tp → count (8 bytes, big-endian) ‖ digest`), read in one lookup: no sort,
no log read. Spends the topic never judges (a spend of its output
submitted under no topic of this overlay) are not seen, as BRC-22's
previous coins are not; `inTopic` and lookups read the chain's `spent`.

The host publishes the declared body and reads no state at beat time; an
app's new `beacon {topic, every, body}` for the same topic replaces its
previous one (skein `src/host/p2p.ts`), and a receiver's liveness tool
keeps the latest beat per sender. So the engine re-declares the beacon
when the beat changes: at the end of a step that admitted, rejected,
placed a proof or seeded, one `beacon` per registered topic whose beat
differs from the step's start (`State.beatChanges`, `src/topics.zig`
`beatEvents`) — one logged event per change.

A lookup service's body is its program's own. `registerLookup` declares
its beacon on `<service>-live` with the body the program's fn `beat`
answers (`{kind: "lookup-beat", app, service, program}` → `{kind:
"lookup-beat", body}`, `Spec.beat`; none, or a program built before
0.12.0: the empty body), and (0.12.1) liveness on `<service>-live` with
the market's window, as for a topic — a skein keeps the other peers' lookup
beats as it keeps topic beats; `deregisterLookup` ends both (`unliveness`,
`unbeacon`). A hook
updates it: `Service.beat(service, body)` in the hook, and the hook's
answer carries `beats: {<service>: bytes}`; the engine re-declares each
registered service named (the last body per service in a step).

`origin` is the host's, not the engine's. Declared topics and
services (`config.overlay`) do not beat, as before.

Not built (stopped, 0.12.1): a spend the chain app records of an output in
the view by a transaction never submitted to the topic. The engine hears
of none — the chain app answers an ingest's caller about that one
transaction (accepted, proven, rejected) and nothing about who later
spends its outputs (skein-chain README: "a reference is a subscription" is
not built) — so the view counts the output until a spend of it is judged
by the topic.

### Register a lookup service (0.11.0)

David Case, 2026-10-08: lookup services get their own registration calls,
separate from the topics'. A lookup service may be declared in
`config.overlay.lookups` or registered at runtime, one call per service
name, in the same box as `register` (`<app>/register`, the same root
gating; refused `bad-args` in any other box):

```
{fn: "registerLookup",   args: {service, program, topics?}}   program: the role in `programs` that answers it
{fn: "deregisterLookup", args: {service}}
```

`topics` (optional) is the list of topics whose admissions the service
hears; without it, every topic the engine serves (as a declared service
without `topics`). Both are idempotent: a service registered already with
the same program and topics, or not registered, changes nothing. A service
registered with another program or other topics is refused (deregister it
first); so are an unknown role, an empty service and a `topics` that is
not a list of topic names. The answer is `{service, active}`, sent as
register's is (`{fn, request, replyTo, result}` or `error: {code:
"bad-args", message}`). No events: a lookup service subscribes to nothing
(the topics' messages are the topics' registration's). The topics'
`register` / `deregister` are unchanged.

**The set** is the engine's own head, `<app>/lookups` (beside
`<app>/topics`):

```
{kind: "overlay-lookups", lookups: [{service, program, topics?}, …]}     sorted by service, each once
```

read at every step and call with `config.overlay` (`src/config.zig`
`withRegistered`): each registered service is served as if
`config.overlay.lookups` named it (`{program, topics?}`; a declared service
keeps its own). So `POST /lookup` routes it, `/listLookupServiceProviders`
lists it, `/getDocumentationForLookupServiceProvider` documents it, and the
admitted-output hooks reach its program. A name neither declared nor
registered answers 400 `Lookup service not supported: <name>`; there is no
wildcard (under BRC-207 an empty answer means "not spendable", so an
unregistered name never answers an empty list).

**Hooks once per program.** The reference engine (@bsv/overlay) notifies
every lookup service of every admitted output. Here the hooks reach each
lookup **program** once per admitted transaction and topic, however many
of its names listen (`src/calls.zig` `hookTargets`): the hook names the
first of them (`service`) and the role (`program`). A program serving many
names keeps one index ("The lookup contract", below).

**Result.** Each step keeps a result record and prints its CID:

- `{kind: "overlay-result", op: "submit" | "answer" | "heard", woken?
  (op heard: the fact's name), txid, ingest? (op answer), ingests? (op
  submit: one per item), waiting? (the parents), event?, launched? (a pause
  routed again at once), heard?, admitted?,
  steak?: {topic: {outputsToAdmit, coinsToRetain, coinsRemoved}} (the last
  transaction admitted), admissions?: [{txid, steak}] (more than one
  admitted in the step), unapplied?: [topic], published?,
  awaiting? (the ingests whose error answer is awaited), answers?, refs
  (mentions), state}` (0.24.0: no `watch`, `watched`, `resumes`);
- `{kind: "overlay-result", op: "woke", woken: <the fact's name>,
  resumed?: [{txid, outcome, waiting?, event?, launched?, why?}], state}`
  (0.24.0: a thread resting on a parent's verdict woken);
- `{kind: "overlay-result", op: "received", outcome: "none" | "paused" |
  "launched" | "dropped", waiting?, event?, launched?, why?, answers?,
  state}`;
- `answers`: the answers to submitters the step made, `[{to, box, message
  (sent) | body (no message reaches `to`: the log only), sent}]`;
- `{kind: "overlay-result", op: "register" | "deregister", topic, active,
  changed, topics?}` (`topics`: the set's new record), or `{op, error}`
  for a refusal;
- `{kind: "overlay-result", op: "registerLookup" | "deregisterLookup",
  service, active, changed, lookups?}` (`lookups`: the set's new record),
  or `{op, error}` for a refusal;
- `{op, error}` when the step fails.

A topic whose instructions do not fit the transaction admits nothing.

## The topic contract

A topic manager is a program called, not launched: an in-VM call of fn
`identify`, in the `/submit` call (and, only if its previous coins moved, in
the admitting step), with the argument

```
{kind: "topic-call", topic, tx: <bitcoin-tx CID>, previousCoins: [input index], offChainValues?}
```

It answers (dag-cbor on stdout)

```
{kind: "admittance", topic, txid, outputsToAdmit: [output index], coinsToRetain: [input index], ancillaryTxids?: [<txid hex>]}
```

That is `identify(tx: cid, previousCoins, offChain?) → {outputsToAdmit,
coinsToRetain, ancillaryTxids}`, BRC-22's `identifyAdmissibleOutputs` on a CID instead of a
BEEF.

**`ancillaryTxids`** (skein-overlay#4; go-overlay-services'
`AdmittanceInstructions.AncillaryTxids`) names the transactions the topic
read and relied on that it does not admit: for a 1Sat ordinal transfer, the
funding parents whose outputs fix the satoshi's offset. A peer judging the
transfer again needs them. In `topic.Instructions` it is `ancillary_txids:
[]const [32]u8` (default empty; omitted from the answer when empty). Each
must be a transaction the topic could read (in the submitted BEEF, or held):
the engine resolves each to its `bitcoin-tx` block and refuses the
judgement if one does not resolve (`UnknownAncillary`) or one is named twice
(`BadInstructions`). The admittances keep them (`ancillary`, "The state"
above). They do not travel with the output in any delivery, and the
`applied` record's `beef` is unchanged. With the module `topic`, a topic is only its identify function:

```zig
const topic = @import("topic");
pub fn identify(a: std.mem.Allocator, call: topic.Call) anyerror!topic.Instructions { … }
pub fn main() u8 { return topic.main(identify); }
```

`Call` carries the transaction (decoded from its block, read through `get`),
its CID, the previous coins, the off-chain values, and `sourceOutput(i)` /
`transaction(txid)`, which read other transactions through `get` as well.

**Metadata and documentation** are the program's own (the TopicManager's
`getMetaData` and `getDocumentation`, as in the Go and TypeScript engines).
The listing and documentation routes call fn `metadata` or fn
`documentation` with `{kind: "topic-describe", topic}`; the answers are

```
{kind: "metadata", name, shortDescription, iconURL?, version?, informationURL?}
{kind: "documentation", documentation: <markdown>}
```

A program may define, beside `main`,

```zig
pub fn metadata(a: std.mem.Allocator, topic_name: []const u8) anyerror!topic.Metadata { … }
pub fn documentation(a: std.mem.Allocator, topic_name: []const u8) anyerror![]const u8 { … }
```

and `topic.main` finds them. One it does not define answers the default:
`name` the configured topic name, `shortDescription` and the documentation
empty. How a program answers is its own: a literal in the code, or a file
it reads from its tree. The engine reads no file.

**`tm_demo`.** An output whose script starts `<"tm_demo"> OP_DROP` and
carries at least 1 satoshi is a token, and every token is admitted. A
transaction that admits a token retains the tokens it spends. One that admits
none removes them. It answers its metadata and documentation with literals.

## The lookup contract (#50)

A lookup service is a program with its own storage and four functions, all
in-VM calls. The hooks are called by the engine in the step that admits a
submission or removes a judgement, once per program (0.11.0: not once per
service name); they receive CIDs, never bytes, and read
the transactions through `get`. Every call names `app`, the app the engine
runs as, `service`, the name it is called as (for a hook, the first of the
program's names that listens to the topic), and `program`, the role in
`programs` it is called as (0.11.0):

| fn | argument | when |
|---|---|---|
| `admitted` | `{kind: "lookup-hook", app, service, program, topic, tx: <CID>, outputsToAdmit: [vout], coinsRetained: [input index]}` | a topic it listens to admitted a transaction (or consumed previous coins) |
| `spent` | `{kind: "lookup-hook", app, service, program, topic, outpoint: {tx: <CID>, vout}, spendingTx: <CID>}` | for each previous coin that transaction consumed (retained or removed) |
| `rejected` | `{kind: "lookup-hook", app, service, program, topic, tx: <CID>, givenBack: [input index]}` | a judgement of that topic was removed by a rejection; `givenBack` (0.26.0) the inputs whose coins are live in the topic again — a coin another admitted transaction consumes (a proven winner) is not among them, so a lookup never revives it (a native hook: `svc.given_back`; null from an older engine) |
| `lookup` | `{kind: "lookup-call", app, service, program, query}` | `POST /lookup`: a read |

A hook may be a no-op. It answers `{kind: "lookup-hooked", fn, beats?:
{<service>: bytes}}`: `beats` the new beat bodies it set (`Service.beat`,
"Beats" above). **Its events are its own** (0.27.0, David 2026-11-10: "The
Lookup is what handles its own storage and events. The overlay is completely
ignorant to it"): `Service.emit(event)` raises `{event: <name>, …fields}`
with the kernel there and then, in the hook's own execution (an in-VM callee
of the engine's step, as the chain app emits from its `ingest`); the kernel
stamps the lookup program's app, and the name is under that app's name.
`Service.events` / `Service.latest` read the event index the same way.
Nothing is collected or handed back. An answer that still carries `events`
(a lookup built for the 0.20.4 contract) fails the step,
`LookupHandsBackEvents`, the program named on the error line — the engine
neither emits those events nor drops them. Natively (tests),
`lookup.handleWith(…, kernel)` passes the kernel; `lookup.handle` passes
none (an emit is then `NoKernel`). **Own storage** (skein next OV-2, 0.30.0:
no maps, no head, no index): a program's storage is its own FACTS, emitted
under its app's name with `Service.emit` and read back with
`Service.events` / `Service.latest` (one name) / `Service.latestUnder` (every
name a prefix starts, the latest of each, in place order); a hook sees the
facts its own step raised. A later fact of a name replaces the earlier one;
nothing is taken away; a second lookup is a second fact. Every name a
program serves reads the same facts and knows the name it was called as
(`Service.name`). Only the hooks write; `lookup` reads its facts (and the
node's facts, read only, for the BEEF: the node store the `chain` import
reads; none given → `NoChainRead`) and writes nothing. Gone: `Spec.maps`,
`Spec.index`, `Service.map` / `dirty` / `save` / `load` / `loadIndex`,
`lookup.headName`, `lookup.indexOf`, `lookup.chain_head`, the
`lookup-state` record and the head `<app>/ls_<index>`; `lookup.handle` /
`handleWith` take no state and answer the call's answer. Every lookup program
built on the maps (skein-opns' `ls_opns`, 1Color's, the AMM's) must be
rewritten on facts.

The `lookup` answer (dag-cbor on stdout) is one of:

```
{kind: "lookup-answer", type: "output-list", outputs: [{beef, outputIndex, context?}]}
{kind: "lookup-answer", type: "freeform", result}
```

**BEEF out for a lookup** (skein-overlay#3): a lookup returns, for one
transaction, the BEEF that proves it exists on chain — its merkle path if
it is proven, else its parents handled the same way, back to proven ones.
That is the chain state's `chain.state.State.beefOf` (skein-sdk), read
only; each `beef` is that Atomic BEEF of the output's transaction. Any BEEF
handed out is built this way; anything else is not a valid BEEF. That is
the least a BEEF carries: one may carry more transactions when there is a
reason (a proof packet for a token's history, say), each built by the same
rule. Token provenance is the topic manager's, judged at submission; history across
overlays is GASP's (not built). The submission as handed over (the
`applied` record's `beef`) is not what a lookup serves.


The query is the client's JSON as dag-cbor; integers only.

With the module `lookup`, a service is a `Spec`:

```zig
const lookup = @import("lookup");
pub const spec: lookup.Spec = .{
    .answer = answer,       // (arena, *Service, *lookup.Chain, query) !Answer
    .admitted = admitted,   // (arena, *Service, topic, Tx, outputs_to_admit, coins_retained) !void
    .spent = spent,         // (arena, *Service, topic, Outpoint, spending: Tx) !void
    .rejected = rejected,   // (arena, *Service, topic, Tx) !void
};
pub fn main() u8 { return lookup.main(spec); }
```

`lookup.handle` / `handleWith(…, kernel)` run one call over a given store (and
node store, for `lookup`); the tests call them directly.

**Metadata and documentation** are the service's own, as for a topic
manager (the LookupService's `getMetaData` and `getDocumentation`): fn
`metadata` or fn `documentation` with `{kind: "lookup-describe", app,
service}`, answered from `pub fn metadata(a, service) !lookup.Metadata` and
`pub fn documentation(a, service) ![]const u8` if the program defines them,
else the default (`name` the configured service name, the rest empty). The
same answers as a topic's; no state is loaded for them.

**`ls_demo`** keeps its own index through the hooks, as two facts per output
(0.30.0; txid hex display order, vout 10 digits, the script hash the sha256 of
the locking script, hex as written):

| fact | record |
|---|---|
| `<app>/demo/<t>/<txid>.<v10>` | `{state: admitted \| spent \| reverted, script: <sha256 hex>, spentBy?: <txid hex>}` |
| `<app>/demo/script/<sha256 hex>/<t>/<txid>.<v10>` | `{state}` |

`admitted` says the admitted outputs are admitted (unspent); `spent` says an
output is spent and names its spender (only one it was told of and not
reverted); `rejected` says the rejected transaction's outputs are reverted
and gives back the ones it had spent (the coins in `givenBack` whose fact
names it as spender: admitted again). It answers from these facts alone:
`{topic}` (the latest under `<app>/demo/<t>/`), `{scriptHash, topic?}` (under
`<app>/demo/script/<sh>/[<t>/]`), `{txid, outputIndex, topic}` (that name),
each with `includeSpent` for spent outputs too; the unspent first, then the
spent, each in the order their facts were raised. Its test fact
`<app>/demo/output/<txid>.<vout>` (`{state}`, `spentBy`, `sawAdmitted`) is
kept as it was. It answers its metadata and documentation with literals.

## The wire: the instance's own front door (#40)

The overlay is served by the instance itself, through its routes
(shruggr/skein#143; skein docs/APPS.md §2):

| route | what it is | the overlay's |
|---|---|---|
| **read route** (http, no handler) | its filters run over the request and the last one answers: the engine's function, called as a filter (input `filter: true`, the deterministic profile) over the current state, answering `{answer: {status, type, body}}`; any method, signed or not, **no entry, nothing logged**; a function that writes fails inside the call | `/lookup` (derived from `config.overlay`, filter `overlay.lookup`), `/listTopicManagers`, `/listLookupServiceProviders`, `/getDocumentationForTopicManager`, `/getDocumentationForLookupServiceProvider`, `/holds` (the manifest's, each with its filter) |
| **route with a handler** | its filters run (`kernel.beef`: the BEEF decoded and checked, its envelope handed on), the gate checks the handler's function against `roles`, then the request is an entry, stepped | `/submit` (derived, `kernel.beef`: anyone whose BEEF validates); the boxes `<app>/submit` (`kernel.beef`), `<app>/register` (root), `<app>` (derived event and mailbox routes; "Submitting", above: the three boxes); the libp2p routes |

The same path twice is refused at install.
Before 0.8.0 the listings and documentation were http rows (sender `*`);
they always only read, so the engine runs them unchanged as reads (0.8.0)
and as read routes' filters (0.10.0, shruggr/skein#143). The
paths are under the app's prefix: the app's BRC-23
base URL is `https://<handle>.<host>/<app>` (on a host without wildcard
DNS, `/@<handle>/<app>` on the host's origin), and a client calls
`${baseUrl}/submit` (`POST https://alice.skein.nexus/overlay/submit`). The
@bsv/sdk `TopicBroadcaster` and `LookupResolver` reject a base URL with a
path, so they work only against an overlay served
at an origin's root (a system tree, below); skein does not use them for
overlay apps.

| path | route | fn | | answer |
|---|---|---|---|---|
| `POST /submit` | handler | `submit` | body BEEF (`application/octet-stream`); `X-Topics` a comma list (the SDK's form) or a JSON array; `x-includes-off-chain-values: true` → VarInt(len) ‖ BEEF ‖ values | **200, the STEAK** `{<topic>: {outputsToAdmit, coinsToRetain, coinsRemoved}}` once decided (the request waits on its subject, 0.24.0); 400 `{status: "error", message}` for a request that is not a submission or a BEEF that does not verify, or a transaction the chain app rejected; 503 + `Retry-After` when nothing is decided ("POST /submit", above; 0.9.1) |
| `POST /lookup` | read | `lookup` | `{service, query}` JSON; `X-Aggregation: yes` | `{type: "output-list", outputs: [{beef: [bytes], outputIndex, context?}]}`, or the compact octet-stream (count, per output txid ‖ index ‖ context, then one BEEF of them all, `state.beefOfMany`); a freeform answer as `{type, result}` |
| `GET /listTopicManagers`, `/listLookupServiceProviders` | read | `listTopicManagers`, `listLookupServiceProviders` | | `{name: {name, shortDescription, iconURL?, version?, informationURL?}}`: each configured topic's or service's fn `metadata` |
| `GET /getDocumentationForTopicManager?manager=`, `/getDocumentationForLookupServiceProvider?lookupService=` | read | `topicDocumentation`, `lookupDocumentation` | | `text/markdown`: its fn `documentation`; 400 if not configured |
| `GET /holds?txid=` | read | `holds` | `txid` hex | `{txid, tx: {"/": <tx CID hex>}, via: "admitted" \| "retained" \| "ancillary" \| "judged", outpoint?: {txid, vout}, beef?: hex}` ("Holds", above; for `ancillary` the outpoint is the admitted output naming it, for `judged` none; `beef` the chain state's Atomic BEEF of the transaction, absent when it cannot be built), or `{}`; 400 for a txid that is not hex (skein-overlay#4) |
| `GET /totals?topic=&heights=` | read | `totals` | a served topic; `heights` a comma list (none: the locator's — tip, tip-1, tip-2, tip-4, tip-8 … then genesis, each down to the nearest height with a block value) | `{topic, genesisHeight?, tipHeight?, totals: [{height, count, total (hex, internal order)}]}` in the order named; `{topic, totals: []}` before anything is mined; 400 for a topic not served or a height that is not one (0.30.0; was `/anchors`, 0.14.0) |
| `GET /admitted?topic=&fromHeight=&toHeight=&limit=` | read | `admitted` | a served topic; heights (default genesis, tip); `limit` blocks (default and most 1 000) | `{topic, blocks: [{height, blockHash, txids, bump}], nextHeight}`: the heights with transactions the topic judged, txids in block order (hex, display order), `bump` a compound BUMP over them (BRC-74, hex); at most 10 000 heights looked at; `nextHeight` where to go on, `null` when none is left (0.14.0) |

**A submit is the one write**, and only when a topic takes the transaction
(above). Over HTTP it is BRC-22: the route admits the submit event for its
thread and the request waits on its subject, answering the STEAK (0.9.1,
shruggr/skein#112; 0.24.0 the admit);
by message, the verdict comes to the sender's box.

**Nothing on `<topic>` is the instance's** (0.20.0). The libp2p row
`<topic>` names fn `submit`; its `admit` messages are the host's, which
does not deliver them; whatever reaches the engine there is answered
**ignore**, nothing admitted (before 0.20.0 it carried `{kind: "submit",
beef}`, judged as a submission, and `admit`, recorded).

**No receive row** (0.25.1). The libp2p route `/skein/overlay/beef/1.0.0`
(0.20.0 to 0.25.0, the host's own entry for the BEEFs it fetched) is gone: the
host submits each as the submit message in `<app>/submit` from the instance
itself. An admission publishes its `admit` verdict on `<topic>`, never the BEEF.

**A lookup writes nothing**, and leaves no entry: it is a read. The
handler calls the service's program and shapes its answer for the wire.
Listings and documentation call the programs too (fn `metadata`, fn
`documentation`) and read no file; a call that fails answers 500. Each
finds the engine's app from the read's `program` (its `match`), as a
route's call does.

**The STEAK.** It is the `steak` of an `admitted` answer, per topic, with
exactly the three fields the @bsv/sdk client accepts (`outputsToAdmit`,
`coinsToRetain`, `coinsRemoved`).

### Root routes (0.11.0)

The @bsv/sdk clients take only a bare origin (`https://<handle>.<host>`)
and call `<origin>/submit` and `<origin>/lookup`; an SDK client (and a
BRC-88 ad, once built) reaches the overlay there. The overlay is one app
per skein, so there is no routing by name: the skein answers the two paths
at its origin's root with two plain **root routes** (shruggr/skein#143:
root's own routes, no `app`, outside `/<app>/`), to the app's existing
`submit` handler and `lookup` filter. Nothing else changes: the app's own
`/<app>/submit` and `/<app>/lookup` stay.

The engine works from either. `POST /submit` at the root names its handler
as the app's engine program record (`match.program`), which names its app,
as the app's own route does. The read route `/lookup` at the root names no
program and no app: the engine takes its app from the route's filter,
`<app>.lookup` (`src/config.zig` `matchedApp` / `filterApp`: the first
filter `<app>.<filter>` whose app record lists that filter).

Whether root adds the two routes by hand or the install asks for them is
not decided. Both ways:

**By hand** (works today; for an app installed as `mandala`):

```
skein routes add --transport http --filters kernel.beef --fn submit /submit mandala.overlay <origin>
skein routes add --transport http --filters mandala.lookup /lookup <origin>
```

— the rows `{transport: "http", address: "/submit", filters:
["kernel.beef"], program: <mandala's overlay record>, fn: "submit"}` and
`{transport: "http", address: "/lookup", filters: ["mandala.lookup"]}` (a
read route: anyone, signed or not, nothing logged). An upgrade or uninstall
of the app leaves them (they are root's); after a reinstall that changes
the engine's record, root adds `/submit` again.

**Asked by the install** (not built: it needs a skein change). The
manifest format has no way for an app to ask for a route outside
`/<app>/`; a request might read

```json
"rootRoutes": [
  {"transport": "http", "address": "/submit", "filters": ["kernel.beef"], "handler": "overlay.submit"},
  {"transport": "http", "address": "/lookup", "filters": ["lookup"]}
]
```

with the install prompt reading them aloud as root routes for root to
approve (refused when the path is taken), the rows carrying the app so an
uninstall removes them. That is skein's install and manifest format
(src/host/manifest.ts), not this repo's.

## Gossip: the topics (#74; 0.20.0)

For each overlay topic `<topic>` it runs, an overlay speaks two GossipSub
topics (`src/gossip.zig`; `-live` separate, unlogged, the liveness tool;
0.25.0: `<topic>-proof` is gone, and the `-proof` row and "Receiving `-proof`"
below are history).
0.20.0 (David 2026-10-30, "announce, then fetch"): the BEEF never travels
the mesh. Bodies are dag-cbor; a txid and a block hash are hex in display
order.

| topic | body | published | received |
|---|---|---|---|
| `<topic>` | `{kind: "admit", txid, topics: {<topic>: {outputsToAdmit: [vout], coinsToRetain: [input index]}}}` — the STEAK and the txid, **no BEEF** | once, by the step that **admits** a transaction, whatever path it came by: an admit is that peer's judgement | **by the host** (skein src/host/sync.ts), never delivered to the instance: unless the instance holds the txid or a fetch of it is under way, the host asks the announcing peer `{kind: "tx", topic, txid}` on the sync protocol and submits the BEEF as the submit message in `<app>/submit` from the instance itself (0.25.1); per txid it keeps the set of announcing peers (on a failure the next; exhausted, it waits for a new admit); GossipSub's verdict is ignore (not forwarded: each node announces its own admission, so bytes spread one hop at a time) |
| ~~`<topic>-proof`~~ | (0.20.0 to 0.24.0; gone in 0.25.0) | never | not subscribed |
| `<topic>-live` | the runtime's beacon frame over the topic's beat body ("Beats", above) | on the host's timer only, every `every` ms (a re-declared body is what the next beat carries) | the runtime's liveness tool (unlogged), never this engine |

Anything that reaches the engine's `<topic>` route (an `admit` from a host
before 0.20.0, the gone `submit {beef}` kind from a peer before 0.20.0,
anything else) is `ignore`d, nothing admitted. The `peer-admit` record,
the head `<app>/gossip` and the `<topic>-admit` route are gone (0.20.0):
a received admit is not the instance's state (reputation, later, is the
host's judgement of peers).

**Publishing.** A message to the libp2p provider, box `publish`, body
`{topic, body}` (docs/MESSAGES.md, "The providers"), emitted from the step
and not awaited. The libp2p provider is the address book's entry at
(`local`, `libp2p`) (skein-sdk `peerAt`; the address book has no roles,
shruggr/skein#126); with none, nothing is published. 0.24.0: a proof that
arrived on `<topic>-proof` is published again by each instance that admits
or places by it — the chain app's fact `mined` carries no `via` (open,
David to review). The proof is the chain app's: the BUMP rebuilt from its
merkle nodes (`State.proofFor`), one txid's path, no compound BUMP; the
submission's thread rests on the transaction's fact for its life, so every
later proof (a reorg's) is heard and published. **Statuses never
propagate.**

**Receiving `-proof`** (`peerProof`): the proof-in wiring of #65 for the
topics this overlay runs. In the call (read only), against the chain state:
the topic is served; the transaction is admitted under it, or pending here;
the chain app holds it and has not proven it in that block; the BUMP parses,
is at `blockHeight` and flags the txid; the chain's header at `blockHeight`
has the hash `blockHash`, and its merkle root is the BUMP's root. Then
accept, admitting the proof event into box `chain` — the chain app's event
row, as the host's broadcaster admits one — plus `via`:

```
event (box "chain")  {kind: "proof", subject: <tx CID>, txid, path: <the bump>, blockHash, blockHeight, via: "libp2p:<topic>-proof"}
```

The chain app records it and emits its fact `mined` (skein-chain 0.8.0:
`via` stays on its result record only): a pending submission is admitted at
it (#73). Anything else is **`ignore`, never `reject`**.

**Late duplicates.** The same BEEF fetched again is decoded once, looked
up, and answered `ignore` "already judged" (or "already submitted: awaiting
the chain app" while pending): no topic manager runs.

**Config.** `config.overlay.gossip` (genesis-wired: `defaults.overlayGossip`):
`{"<topic>": false}` turns a topic's publishing off; the default is on.

Catch-up — the admitted lists by height and the unmined tail, pulled by
the host when a peer's beat differs — is shruggr/skein#150 ("Anchors",
above; the reads `/anchors`, `/admitted`; the sync protocol's `tail`).

## Two overlays on one instance

Each overlay app is its own name: its heads (`<name>/state`,
`<name>/ls_<service>`, `<name>/app`), its box (`<name>`),
its http rows (`/<name>/submit`, …). They share the chain (both read
`chain/state`, both ingest through the chain app) and nothing else. A
transaction both judge is ingested twice — the chain app records it once and
answers both — and each admits it on its own answer. Two overlays that run
the same overlay topic on one instance would both claim its libp2p rows
(the same key): give them different topics, or different instances.


## A system tree for an overlay node

Installed as an app (`skein-host install https://github.com/shruggr/skein-overlay
--instance <h>`, beside the chain app), the overlay needs none of this. A
system tree wires the engine and the chain app into an instance's genesis
instead (the fallback above; skein docs/BOOTSTRAP.md has the file formats):

```
bin/frontdoor.wasm, bin/chain.wasm (shruggr/skein-chain), bin/overlay.wasm, bin/topic-demo.wasm, bin/lookup-demo.wasm
etc/config.json     {"defaults": {"walletNetwork": "regtest", "overlayTopics": "{\"tm_demo\":\"topic-demo\"}",
                                  "overlayLookups": "{\"ls_demo\":{\"program\":\"lookup-demo\",\"topics\":[\"tm_demo\"]}}"},
                     "scopes": {"overlay": ["overlay/"], "lookup-demo": ["overlay/"]}}
                     (+ "libp2p": {"topics": ["tm_demo", "tm_demo-proof"]} to take part in the gossip, #74; 0.12.0: no -admit)
etc/dispatch.json   the chain app's routes, and the engine's (#143: no senders): the box overlay as an event
                    route and a mailbox route, http /submit (kernel.beef), the read routes /lookup and the
                    listings (the engine's functions as their filters), the libp2p routes tm_demo
                    (kernel.beef), tm_demo-admit, tm_demo-proof, to the program overlay with their fn
```

The front door must be in `bin/` (a tree's programs are its own). The
lookup service's program writes `overlay/ls_demo`, so the tree grants it
the prefix too. The config names no broadcaster and no status provider: they
are the chain app's.
