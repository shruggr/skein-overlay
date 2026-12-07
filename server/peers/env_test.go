package peers

// The test env (the tree's precedent: skein-messagebox server/live/env_test.go, Open Exchange oxtest): a
// whole host as host.Start makes it, the overlay engine's demo app (apptest.Overlay, which skips the test
// until the overlay is ported to the host's chain service: apptest.NotPorted), its instances set up as a
// product's set-up does it, a regtest chain made in the test. Taken from gohost/slice's harness, only what
// these tests use.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/engine/enginetest"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/pool"
	"github.com/shruggr/skein/gohost/testsupport/apptest"
	"github.com/shruggr/skein/gohost/testsupport/chaintest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// eachBackend: f on every engine backend of this build (wazero; + wasmtime under the tag).
func eachBackend(t *testing.T, f func(t *testing.T, b enginetest.Backend)) {
	for _, b := range enginetest.Backends() {
		t.Run(b.Name, func(t *testing.T) { f(t, b) })
	}
}

// imageRows: the stock default image's rows (skein images/default/etc/routes.json): the kernel's,
// root's, and the claim from anyone.
const imageRows = `[
  { "kind": "request", "path": "/kernel/objects", "role": "root", "handler": "kernel.objects" },
  { "kind": "request", "path": "/kernel/head", "role": "root", "handler": "kernel.head" },
  { "kind": "request", "path": "/kernel/route", "role": "root", "handler": "kernel.route" },
  { "kind": "request", "path": "/kernel/grant", "role": "root", "handler": "kernel.grant" },
  { "kind": "request", "path": "/kernel/claim", "role": "user", "handler": "kernel.claim" }
]`

// image: a folder of etc/config.json ({}), etc/routes.json (imageRows) and etc/apps.json installing the
// app folder.
func image(t testing.TB, dir, app string) string {
	t.Helper()
	abs, err := filepath.Abs(app)
	if err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string]string{"config.json": "{}", "routes.json": imageRows, "apps.json": fmt.Sprintf(`{"install": [%q]}`, abs)} {
		if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "etc", f), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// env: a whole host started by host.Start, its chain builder.
type env struct {
	t       testing.TB
	cfg     host.Config
	h       *host.Host
	c       *chaintest.Chain
	ovImage string
	root    *wallet.CompletedProtoWallet
	handles []string // the instances this env made: its program starts them at each start
}

// prepare: the env with its Config, image and chain builder, the host not started.
func prepare(t testing.TB, b enginetest.Backend) *env {
	t.Helper()
	ovApp := apptest.Overlay(t)
	e := &env{t: t, c: chaintest.New(t), root: apptest.Root(t),
		ovImage: image(t, filepath.Join(t.TempDir(), "ov"), ovApp)}
	e.cfg = host.Config{Home: filepath.Join(t.TempDir(), "home"), Network: host.Regtest, Listen: "127.0.0.1:0",
		Runtime: b.New, Log: quiet}
	t.Cleanup(e.stop)
	return e
}

// start: the host started, then the instances this env made started (a product's program decides what
// runs: after a restart nothing runs until it starts it).
func (e *env) start() {
	e.t.Helper()
	h, err := host.Start(context.Background(), e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.h = h
	e.cfg.Network = "" // the home has its chain now
	for _, hd := range e.handles {
		if err := h.StartInstance(context.Background(), hd); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) stop() {
	if e.h == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.h.Stop(ctx); err != nil {
		e.t.Errorf("stop: %v", err)
	}
	e.h = nil
}

// overlays: overlay instances made through the Maker, each claimed by root and its demo topics and
// lookup registered (apptest.SetUpDemo).
func (e *env) overlays(handles ...string) {
	e.t.Helper()
	for _, hd := range handles {
		if _, err := e.h.Maker().Create(context.Background(), hd, e.ovImage); err != nil {
			e.t.Fatalf("%s: %v", hd, err)
		}
		e.handles = append(e.handles, hd)
		if err := apptest.SetUpDemo(context.Background(), e.root, e.identity(hd), serveTo(e.h, hd)); err != nil {
			e.t.Fatal(err)
		}
	}
}

// serveTo: apptest's Send through h's Front.ServeRecord to the instance handle.
func serveTo(h *host.Host, handle string) apptest.Send {
	return func(path string, hs map[string]string, body []byte, sig dagcbor.Raw) (int, []byte, error) {
		rw := httptest.NewRecorder()
		h.Front().ServeRecord(context.Background(), rw, handle, 0, front.Record{Method: http.MethodPost, Path: path, Headers: hs, Body: body, Signature: sig})
		return rw.Code, rw.Body.Bytes(), nil
	}
}

// identity: instance h's identity key (33 bytes).
func (e *env) identity(h string) []byte {
	w, err := e.h.Keys().Wallet(h)
	if err != nil {
		panic(err)
	}
	r, err := w.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if err != nil {
		panic(err)
	}
	return r.PublicKey.Compressed()
}

// reply: one answer.
type reply struct {
	status int
	body   []byte
}

func (r reply) String() string { return fmt.Sprintf("%d %s", r.status, r.body) }

// submit: the BEEF handed to h's `/overlay/submit` through the front.
func (e *env) submit(h string, beef []byte) reply {
	e.t.Helper()
	rw := httptest.NewRecorder()
	e.h.Front().ServeRecord(context.Background(), rw, h, 0, front.Record{Method: http.MethodPost, Path: "/overlay/submit",
		Headers: map[string]string{"content-type": "application/octet-stream"}, Body: beef})
	return reply{rw.Code, rw.Body.Bytes()}
}

// mine: the next header over a block holding tx (its merkle path set).
func (e *env) mine(tx *transaction.Transaction) []byte { return e.c.Mine(tx) }

// headers: TakeHeaders of raws on the host's chain service.
func (e *env) headers(raws ...[]byte) {
	e.t.Helper()
	if _, err := e.h.Chain().TakeHeaders(context.Background(), 0, raws); err != nil {
		e.t.Fatal(err)
	}
}

// token: a tm_demo token spending f:vout (output 0 carries tm_demo's marker: also a tm_chain_demo root).
func (e *env) token(f *transaction.Transaction, vout uint32) *transaction.Transaction {
	return e.c.Spend(f, vout, 900, e.c.DemoLock())
}

// child: a p2pkh spend of p:0 (only tm_chain_demo can admit it, by its previous coin).
func (e *env) child(p *transaction.Transaction) *transaction.Transaction {
	return e.c.Spend(p, 0, 800, nil)
}

// beef: tx's BEEF as go-sdk writes it.
func (e *env) beef(tx *transaction.Transaction) []byte {
	e.t.Helper()
	b, err := tx.BEEF()
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// fact: the latest event of name in h's index (nil: none).
func (e *env) fact(h, name string) *row {
	e.t.Helper()
	var out *row
	err := e.h.Pool().View(context.Background(), h, func(c *pool.Call) error {
		r, err := c.Op("events", map[string]any{"name": name, "latest": true})
		if err != nil {
			return err
		}
		v, err := r.Value()
		if err != nil {
			return err
		}
		list, _ := v.([]any)
		if len(list) == 0 {
			return nil
		}
		m, _ := list[len(list)-1].(map[string]any)
		p, _ := placeOf(m["place"])
		rec, _ := m["record"].(map[string]any)
		out = &row{name: name, place: p, record: rec}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// verdict: the overlay's latest verdict on tx in h ("" none).
func (e *env) verdict(h string, tx *transaction.Transaction) string {
	e.t.Helper()
	r := e.fact(h, "overlay/topic/tx/"+tx.TxID().String())
	if r == nil {
		return ""
	}
	v, _ := r.record["verdict"].(string)
	return v
}

// eventually: f within d, polled.
func eventually(t testing.TB, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("not within %v: %s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
