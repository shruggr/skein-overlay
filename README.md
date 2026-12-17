# skein-overlay

Overlay services (BRC-22 submit, BRC-24 lookup) as a skein app, `overlay` (0.31.0), for topic managers
and lookup services in general. Its state is its own facts; what the chain says of a transaction is the
chain app's (`chain/tx/<txid>`, `chain/proof/<txid>`, `chain/spend/<txid>.<vout>`), so an instance installs the chain app
before the overlay. The host's sync code is not part of this version.

- `POST /overlay/submit` with a BEEF body and the topics in `x-topics`: the hosted topics named judge the
  BEEF's subject; the answer is the STEAK.
- Root registers topic managers and lookup services as `<app>.<program>`, a program of any installed
  app (`/overlay/register`, `/overlay/registerLookup`, and their `deregister`s; BRC-104).
- `/overlay/lookup`, `/overlay/listTopicManagers`, `/overlay/listLookupServiceProviders`,
  `/overlay/getDocumentationForTopicManager`, `/overlay/getDocumentationForLookupServiceProvider`.

The facts: `overlay/topic/registered/<topic>`, `overlay/lookup/registered/<service>`,
`overlay/admit/<topic>/<txid>`, `overlay/spent/<topic>/<txid>.<vout>`, `overlay/block/<topic>/<merkle
root>`. A rejection rolls a transaction back, a later proof restores it, and a proof adds it to its
block's fact. A lookup's BEEFs are built from what the instance holds. The whole design: [docs/OVERLAY.md](docs/OVERLAY.md).

## Layout

| Path | What |
|---|---|
| `etc/app.json` | the manifest: the rows, the programs, the BEEF type |
| `bin/*.wasm` | the built programs (`overlay`, `topic-demo`, `topic-chain-demo`, `lookup-demo`) and the SDK's BEEF type module (`beef`); committed |
| `src/engine.zig` | the engine's program: door, check, classes, reads |
| `src/submit.zig` | the door, the check `admits`, the handler `submit`, the chain's news (rollback, restore, block) |
| `src/state.zig` | the facts' names, reads and contents |
| `src/calls.zig` | the lookup service calls |
| `src/routes.zig` | the reads |
| `src/registry.zig`, `src/topics.zig`, `src/lookups.zig` | the registrations |
| `src/topic.zig`, `src/lookup.zig` | the contracts (the modules `topic`, `lookup`) |
| `src/topic_demo.zig`, `src/topic_chain_demo.zig`, `src/lookup_demo.zig` | the examples |
| `test.zig` | the native tests, the kernel mocked |
| `test/guest/` | the test app `guest` (its manifest, `src/`, built `bin/{topic,lookup}.wasm`, committed): a topic manager and a lookup service of an app other than the overlay, on the modules `topic` and `lookup` |

## Build

Zig 0.16.0 (`mise.toml`), over the local skein-sdk `next` worktree (`../wt-skein-sdk-next`, a path
dependency).

```
zig build bin    # bin/*.wasm, test/guest/bin/*.wasm
zig build test   # the native tests
zig build dist   # zig-out/dist/overlay/: the install folder
```

The Go host's end-to-end tests run it with `SKEIN_OVERLAY_DIR` naming this folder.
