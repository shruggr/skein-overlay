# The overlay (0.31.0)

skein-overlay is a skein app, `overlay`: overlay services (BRC-22 submit, BRC-24 lookup) for topics and
lookup services in general. Its state is its own facts; what the chain says of a transaction is the
chain app's facts (`chain/tx/<txid>` the transaction or zeros, `chain/proof/<txid>` its BUMP record or
zeros, `chain/spend/<txid>.<vout>`), read and never copied; a BEEF is built from them where one is
needed, none is stored. An instance
installs the chain app before the overlay (the submit row names the chain app's check `chain.beef`).
The host's sync code (peers, announcements) is not part of this version.

## The rows (`etc/app.json`)

| Row | Role | Door | Type | Checks | Handler |
|---|---|---|---|---|---|
| request `/overlay/submit` | anyone | `overlay.overlay.submission` | the BEEF type (`bin/beef.wasm`, by its hash) | `overlay.overlay.admits`, `chain.beef` | `overlay.overlay.submit` |
| request `/overlay/register` | root | `kernel.brc104` | | | `overlay.overlay.register` |
| request `/overlay/deregister` | root | `kernel.brc104` | | | `overlay.overlay.deregister` |
| request `/overlay/registerLookup` | root | `kernel.brc104` | | | `overlay.overlay.registerLookup` |
| request `/overlay/deregisterLookup` | root | `kernel.brc104` | | | `overlay.overlay.deregisterLookup` |
| read `/overlay/lookup` | anyone | | | | `overlay.overlay.lookup` |
| read `/overlay/listTopicManagers` | anyone | | | | `overlay.overlay.listTopicManagers` |
| read `/overlay/listLookupServiceProviders` | anyone | | | | `overlay.overlay.listLookupServiceProviders` |
| read `/overlay/getDocumentationForTopicManager?manager=` | anyone | | | | `overlay.overlay.topicDocumentation` |
| read `/overlay/getDocumentationForLookupServiceProvider?lookupService=` | anyone | | | | `overlay.overlay.lookupDocumentation` |

The programs: `overlay` (the engine, `src/engine.zig`), and the examples `topic-demo` (`tm_demo`),
`topic-chain-demo` (`tm_chain_demo`), `lookup-demo` (`ls_demo`). A topic manager or lookup service is a
program of ANY installed app; root registers it as `<app>.<program>` (the examples as
`overlay.topic-demo`, `overlay.topic-chain-demo`, `overlay.lookup-demo`; another app's, for example,
`opns.topic`). The engine calls `<program as registered>.<fn>`.

## The facts

All under the app's name. `<txid>` and `<root>` are 64 hex in display order (as the chain app's names);
`<vout>` decimal.

| Fact | Content | Stated by |
|---|---|---|
| `overlay/topic/registered/<topic>` | `{active, program}` | register, deregister |
| `overlay/lookup/registered/<service>` | `{active, program}` | registerLookup, deregisterLookup |
| `overlay/admit/<topic>/<txid>` | `{outputsToAdmit, coinsToRetain, coinsRemoved}` (indices); the dag-cbor zero hash on a rollback; its earlier content again on a restore | submit, status, spend |
| `overlay/spent/<topic>/<txid>.<vout>` | the ID (bitcoin-tx CID) of the topic's admitted transaction that spent the coin; the bitcoin-tx zero hash when none holds it | submit, status, spend |
| `overlay/block/<topic>/<root>` | each version `{count, xor, txid}`: the count so far, the XOR of the txids so far (internal byte order), the one transaction it adds | submit, status |

The block fact is stated when a proof arrives and never changed on a lost proof or a reorg: its history
is the block's list of the topic's transactions. A lookup service's own facts land with the engine's
step, under the app's name (`ls_demo`: `overlay/demo/<topic>/<txid>.<v10>`
`{state: admitted | spent | reverted, script, spentBy?}` and `overlay/demo/script/<sha256>/<topic>/<txid>.<v10>`).

## A submission

1. **The door `submission`** keeps the method, path, query and body, and of the headers only
   `x-topics`. It does no key work and names no identity. The same request sent again is the same thread
   with the same answer.
2. **The BEEF type** maps the body; a body that is no BEEF is its refusal (400 `ERR_BEEF`).
3. **The check `admits`.** The topics named in `x-topics` (a JSON array of strings, else a comma list;
   trimmed; empty names and repeats dropped) that this node hosts (an active registration), in the
   header's order, are the judges. An unhosted named topic is passed over (no STEAK key). No judge: the
   check answers `200 {}` itself. Only the BEEF's subject is judged; the rest of the BEEF is evidence.
   Per judge: a topic that holds the subject already is not asked; else its previous coins (the inputs
   whose source outputs its admit fact of the source lists, spent or not). A subject the BEEF does not
   prove (no BUMP for the subject itself) whose previous coin's latest `overlay/spent/<topic>/<coin>`
   names another transaction whose admit in the topic is live is refused whole: 409 `ERR_SPENT`,
   `InputSpent: input <txid>.<vout> is already spent by <txid>` (the chain module's shape); nothing is
   committed and nothing broadcast. A proven subject is never refused as a double spend. Then the call
   `<program>.identify {topic, beef, previousCoins}` (`<program>` as registered, `<app>.<program>`). Any error (MissingParents included) or
   instructions that do not fit (an output out of range or repeated, a retained coin not a previous
   coin) refuse the whole submission: 422 `ERR_NOT_ADMITTED`, `Unknown: <topic>: MissingParents:
   <hex>,…` or `<topic>: <error>`. A topic takes the subject when it admits an output or consumes a
   previous coin. None takes it newly: the check answers the STEAK itself (an entry from the admit fact
   of a topic that holds it, else empty); nothing is committed. Else it passes `{judges, took}`.
4. **The check `chain.beef`** (the chain app's): the chain's pass or refusal; on its pass the admitting
   step states `chain/tx/<txid>` = the transaction for every raw transaction of the BEEF (when that
   changes); every later update to them flows back into the instance.
5. **The handler `submit`**, in its own step. Per judge the check saw take it: its previous coins read
   again; moved since the check, the topic judges again (an error then takes nothing for it); a topic
   that holds it by now is passed over. Per topic that takes it: a proven subject first rolls back
   (ROLLBACK) every live other spender of its previous coins in that topic; then `overlay/admit/<topic>/<txid>`,
   `overlay/spent/<topic>/<coin>` = the subject's ID per previous coin, and every registered lookup
   service called. Then it subscribes `chain/tx/<txid>` (class `status`), `chain/proof/<txid>` (class
   `proof`) and `chain/spend/<txid>.<vout>` per output admitted (class `spend`), and applies the chain
   as it stands now (`chain/tx` zeros: a rollback; `chain/proof` a BUMP record: the block fact). Its answer is the STEAK: `{<topic>: {outputsToAdmit,
   coinsToRetain, coinsRemoved}}`, one key per judge. The handler refuses nothing: an unproven rival
   that got in between a check and its handler stays until the chain's facts settle it.

## The chain's news

No topic manager is called on the chain's news.

- **`status`** (on `chain/tx/<txid>`). The zero hash (a rejection): ROLLBACK in every topic that holds
  the transaction. The transaction stated again (a later proof showed the rejection wrong): RESTORE in
  every topic that held it before a rollback, then, when `chain/proof/<txid>` is a BUMP record, BLOCK in
  every topic that holds it.
- **`proof`** (on `chain/proof/<txid>`). A BUMP record: BLOCK in every topic that holds the
  transaction. The zero hash (its block no longer on the chain's best chain): nothing; the transaction
  stays.
- **`spend`** (on `chain/spend/<txid>.<vout>`). The zero hash: nothing. A proven spender P: in every
  topic that admitted the output, every live spender named in the history of its spent fact other than
  P is rolled back. A spend outside the topic changes nothing.

**ROLLBACK(t, x)**: what the topic built on x first (each live spender of an output x admitted, from
the spent facts' history), then x's admit fact to the zero hash, then each previous coin's spent fact to
the newest other live spender in its history, else to the zero hash (the coin is given back); every
registered lookup service is called with `transactionRolledBack`.

**RESTORE(t, x)**: a topic whose admit fact is the zero hash and held x before gets that earlier content
again; each previous coin's spent fact names x again; every registered lookup service is told as an
admission (`outputAdmittedByTopic` per output, `outputSpent` per previous coin; `beef` built from what
the instance holds). A transaction rolled back because its parent was is restored only by its own
proof.

**BLOCK(t, x, root)**: the next version of `overlay/block/<t>/<root>`. V0 is the version of the
earliest statement in the history of `chain/proof/<x>` whose BUMP record's root is this root (the
statement being applied included). x can be listed in the block fact only by a statement made after V0, so the
block fact's versions after V0 are read (`facts` with `name` and `after: V0`): one carrying x, and
nothing is stated. Otherwise the latest version alone is read and the next one stated. The handler and
the classes `status` and `proof` use this one rule.

## The lookup services

The engine calls every registered lookup service for every topic event, the topic a field, in its own
step (`<program>.<fn>`, the program as registered); each answers `{}`. A callee's error fails the step.
What a service states lands with the engine's step under the service's OWN app's name (a callee writes
only under its own name): a service of the app `opns` states `opns/…`.

| Call | Argument |
|---|---|
| `outputAdmittedByTopic` | `{service, topic, txid, outputIndex, beef}` |
| `outputSpent` | `{service, topic, txid, outputIndex, spendingTxid, inputIndex, beef}` (the spender's BEEF) |
| `transactionRolledBack` | `{service, topic, txid, outputs, givenBack: [{txid, outputIndex}]}` |

Txids hex (display order); `beef` the BEEF object.

**The read `/overlay/lookup`**: JSON `{service, query}`; an unregistered service is 400 `Lookup service
not supported: <name>`. The service's `lookup {service, query}` answers `{type: "output-list", outputs:
[{txid, outputIndex, context?}]}` or `{type: "freeform", result}`. For an output-list the engine adds
each output's BEEF, built from what the instance holds: the transaction (its latest `chain/tx`) with
its BUMP (its latest `chain/proof`), or unproven with its parents back to proven ones; one it cannot
build (a transaction not held or zeros, or an unproven ancestor's parent not held): 500
`UnknownTransaction: <txid>`; answered as JSON `{type, outputs: [{beef, outputIndex, context?}]}`, or
with `x-aggregation: yes` as the compact form: the count, each output's txid (32 bytes), index and
context, then one BEEF of them all. Errors are `{status: "error", message}`.

**Listings and documentation**: each registered program's `metadata {topic | service}` (`{name,
shortDescription, iconURL?, version?, informationURL?}`) and `documentation` (`{documentation}`, served
as text/markdown; an unregistered name is 400 `Topic manager not found: <name>` / `Lookup service not
found: <name>`).

## Registration

Root's requests (door `kernel.brc104`), the body dag-cbor: `register {topic, program}`, `deregister
{topic}`, `registerLookup {service, program}`, `deregisterLookup {service}`. `program` is
`<app>.<program>`: the app installed in the instance (its manifest `<app>/app/etc/app.json` read) and
its manifest's `programs` listing the program. Refused (400, `{fn, error: {code: "bad-args",
message}}`): an unknown argument, a missing or empty name, a program not `<app>.<program>`
(`program <p>: want <app>.<program>`), an app not installed (`program <p>: the app <app> is not
installed`), a program its manifest does not list (`program <p>: <program> is not a program of the app
<app>`), a name registered already with another program. Idempotent: the fact is stated only when the set changes. The answer is `{fn, result: {topic |
service, active}}` (dag-cbor).

## Writing a topic manager

```zig
const topic = @import("topic");
pub fn identify(a: std.mem.Allocator, call: topic.Call) !topic.Instructions { ... }
pub fn metadata(a: std.mem.Allocator, name: []const u8) !topic.Metadata { ... }      // optional
pub fn documentation(a: std.mem.Allocator, name: []const u8) ![]const u8 { ... }     // optional
pub fn main() u8 { return topic.program(@This()); }
```

`topic.Call` carries the subject (`txid`, `tx`), the parsed BEEF and `previous_coins`.
`call.transaction(txid)` reads a transaction from the BEEF, else the instance's `chain/tx/<txid>`;
`call.lacking()` names the sources it cannot read and `call.sourceOutput(i)` an input's source output;
`call.admitted(txid)` reads what this topic took of a transaction (its live admit fact: outputs admitted,
coins retained and removed), or null. A manager that cannot decide without its parents returns
`topic.missingParents(lacking)`; the submission is refused and nothing is recorded, the parents included,
so the sender sends it again in a BEEF that carries them raw.

## Writing a lookup service

```zig
const lookup = @import("lookup");
pub const spec: lookup.Spec = .{ .answer = answer, .admitted = admitted, .spent = spent, .rolled_back = rolledBack };
pub fn main() u8 { return lookup.program(@This()); }
```

A topic manager or lookup service may live in any app: the modules `topic` and `lookup` assume no app
name. A lookup service states and reads its OWN app's facts, its program naming its app where a name
needs one (as `lookup-demo` names `overlay`, and the test app `test/guest` names `guest`). The hooks get
a `*lookup.Service` (`state` a fact under its app's name, `facts`, `latest`, `latestUnder`) and the
event; `answer` gets the query and returns an output-list or a freeform value. A hook left out
answers `{}`.
