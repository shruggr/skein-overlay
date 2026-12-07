package peers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/engine/enginetest"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/p2p"
	"github.com/shruggr/skein/gohost/signed"
)

// The overlay's network side, step N2 (plans/skein-next/plan-host-network.md, the N2 addendum; moved from
// gohost/slice with the package, plan-host-cleanups.md stage 1): two or three whole hosts in one process,
// their libp2p nodes on loopback dialled directly (no DHT), the overlay engine's demo app (skein-overlay
// 0.29.0: its topics registered by root's signed requests).

// netHost: one host of a test network: its env, its libp2p nodes, its overlay service.
type netHost struct {
	*env
	p  *p2p.Service
	ov *Service
}

// peers: the host's nodes and the overlay service for the env, its Notices given to the env's Config
// (start the host, then startPeers); closed at the test's end, before the host stops.
func (e *env) peers() (*p2p.Service, *Service) {
	e.t.Helper()
	log := quiet
	if os.Getenv("SKEIN_P2P_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	p, err := p2p.New(p2p.Config{Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Log: log})
	if err != nil {
		e.t.Fatal(err)
	}
	ov, err := New(Config{Peers: p, Announce: 200 * time.Millisecond, Window: 2 * time.Second, Log: log})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(p.Close)
	e.t.Cleanup(ov.Close) // runs first (cleanups run last first)
	e.cfg.Notices = ov.Notices
	return p, ov
}

func (e *env) startPeers(p *p2p.Service, ov *Service) {
	e.t.Helper()
	if err := p.Start(e.h); err != nil {
		e.t.Fatal(err)
	}
	if err := ov.Start(e.h); err != nil {
		e.t.Fatal(err)
	}
}

// closePeers: x's overlay service and nodes closed.
func (x *netHost) closePeers() {
	x.ov.Close()
	x.p.Close()
}

// joined: the GossipSub topics of the node carrying handle.
func (x *netHost) joined(handle string) []string {
	n := x.p.NodeOf(handle)
	if n == nil {
		return nil
	}
	return n.Topics()
}

// network: n hosts, their homes apart, ONE regtest chain (the first env's builder: every header
// made is taken by every host), each with ov made and set up.
func network(t *testing.T, b enginetest.Backend, n int) []*netHost {
	t.Helper()
	var hs []*netHost
	for i := 0; i < n; i++ {
		e := prepare(t, b)
		if i > 0 {
			e.c = hs[0].c
		}
		p, ov := e.peers()
		e.start()
		e.startPeers(p, ov)
		e.overlays("ov")
		hs = append(hs, &netHost{e, p, ov})
	}
	return hs
}

// everyHeader: raws taken by every host.
func everyHeader(t *testing.T, hs []*netHost, raws ...[]byte) {
	t.Helper()
	for _, x := range hs {
		x.headers(raws...)
	}
}

// fundAll: a funding transaction of n outputs mined, its header taken by every host.
func fundAll(t *testing.T, hs []*netHost, n int) *transaction.Transaction {
	t.Helper()
	f := hs[0].c.Fund(n)
	everyHeader(t, hs, hs[0].mine(f))
	return f
}

// link: x's node dialled to y's, and both see each other on every topic of the demo.
func link(t *testing.T, x, y *netHost) {
	t.Helper()
	ai, ok := y.p.AddrInfo("ov")
	if !ok {
		t.Fatal("no node at the peer")
	}
	if err := x.p.Connect(context.Background(), "ov", ai); err != nil {
		t.Fatal(err)
	}
	xi, _ := x.p.PeerID("ov")
	for _, topic := range []string{"tm_demo", "tm_chain_demo", "tm_demo-live"} {
		eventually(t, time.Minute, "both on "+topic, func() bool {
			return slices.Contains(x.p.NodeOf("ov").TopicPeers(topic), ai.ID) && slices.Contains(y.p.NodeOf("ov").TopicPeers(topic), xi)
		})
	}
	// GossipSub grafts its mesh at its heartbeat (1 s): a message published before that may reach no
	// one (what is lost then is block sync's and catch-up's to recover, a later step).
	time.Sleep(2 * time.Second)
}

// signedTo: a signed POST from the env's root to h through the front (the root that set it up).
func (e *env) signedTo(h, path string, body map[string]any) reply {
	e.t.Helper()
	b := dagcbor.MustEncode(body)
	hs := map[string]string{"content-type": "application/cbor"}
	rec := front.Record{Method: http.MethodPost, Path: path, Headers: hs, Body: b}
	sig, err := signed.Signature(context.Background(), e.root, e.identity(h), rec.Payload())
	if err != nil {
		e.t.Fatal(err)
	}
	rec.Signature = sig
	rw := httptest.NewRecorder()
	e.h.Front().ServeRecord(context.Background(), rw, h, 0, rec)
	return reply{status: rw.Code, body: rw.Body.Bytes()}
}

func admitted(e *env, tx *transaction.Transaction) bool { return e.verdict("ov", tx) == "admitted" }

// N2: a registration fact puts the instance on the network — its node on `<topic>` and `<topic>-live`
// for each registered topic, `<service>-live` for the lookup; each host's state announced and seen in
// the other's liveness table (the body the other's state fact, the sender its identity, the peer its
// node); a beat older than the window drops out.
func TestPeersRegisteredAndLive(t *testing.T) {
	eachBackend(t, func(t *testing.T, b enginetest.Backend) {
		hs := network(t, b, 2)
		a, bb := hs[0], hs[1]
		for _, x := range hs {
			eventually(t, time.Minute, "joined", func() bool {
				j := x.joined("ov")
				for _, want := range []string{"tm_demo", "tm_demo-live", "tm_chain_demo", "tm_chain_demo-live", "ls_demo-live"} {
					if !slices.Contains(j, want) {
						return false
					}
				}
				return true
			})
		}
		link(t, bb, a)
		aPeer, _ := a.p.PeerID("ov")
		aID := a.identity("ov")
		var seen Live
		eventually(t, time.Minute, "a's state in b's table", func() bool {
			for _, l := range bb.ov.LiveOn("ov", "tm_demo") {
				if string(l.Sender) == string(aID) {
					seen = l
					return true
				}
			}
			return false
		})
		if seen.Peer != aPeer {
			t.Fatalf("the beat's peer %s, a's node %s", seen.Peer, aPeer)
		}
		st := a.fact("ov", "overlay/topic/state/tm_demo")
		if st == nil {
			t.Fatal("a has no state fact")
		}
		body, err := dagcbor.Map(seen.Body)
		if err != nil {
			t.Fatal(err)
		}
		view, _ := body["view"].(map[string]any)
		sview, _ := st.record["view"].(map[string]any)
		if view["count"] != sview["count"] || string(view["digest"].([]byte)) != string(sview["digest"].([]byte)) || body["tailDigest"] == nil || body["terms"] != nil {
			t.Fatalf("the beat's body %v, a's state %v", body, st.record)
		}
		// a stops announcing: its beat leaves b's table after the window.
		a.closePeers()
		eventually(t, time.Minute, "a's beat gone", func() bool {
			for _, l := range bb.ov.LiveOn("ov", "tm_demo") {
				if string(l.Sender) == string(aID) {
					return false
				}
			}
			return true
		})
	})
}

// N2: a transaction submitted at A is announced, fetched from A over libp2phttp and admitted at B, and
// B announces it in turn (C, linked to B alone, has it from B).
func TestPeersAdmission(t *testing.T) {
	eachBackend(t, func(t *testing.T, b enginetest.Backend) {
		hs := network(t, b, 3)
		a, bb, c := hs[0], hs[1], hs[2]
		link(t, bb, a)
		link(t, c, bb)
		f := fundAll(t, hs, 4)
		tk := a.token(f, 0)
		if r := a.submit("ov", a.beef(tk)); r.status != 200 {
			t.Fatalf("submit at a: %s", r)
		}
		eventually(t, time.Minute, "admitted at b", func() bool { return admitted(bb.env, tk) })
		eventually(t, time.Minute, "admitted at c (from b)", func() bool { return admitted(c.env, tk) })
	})
}

// N2: a child whose parent B lacks — the parent admitted at A while B was not linked to it — is
// announced; B fetches the child, whose BEEF from A carries the unmined parent, and admits both
// (tm_chain_demo: the child's input 0 is the parent's coin).
func TestPeersChildOfUnheardParent(t *testing.T) {
	eachBackend(t, func(t *testing.T, b enginetest.Backend) {
		hs := network(t, b, 2)
		a, bb := hs[0], hs[1]
		f := fundAll(t, hs, 4)
		parent := a.token(f, 0)
		if r := a.submit("ov", a.beef(parent)); r.status != 200 {
			t.Fatalf("submit the parent at a: %s", r)
		}
		time.Sleep(500 * time.Millisecond)
		if v := bb.verdict("ov", parent); v != "" {
			t.Fatalf("b heard the parent before it was linked: %q", v)
		}
		link(t, bb, a)
		child := a.child(parent)
		if r := a.submit("ov", a.beef(child)); r.status != 200 {
			t.Fatalf("submit the child at a: %s", r)
		}
		eventually(t, time.Minute, "the child admitted at b", func() bool { return admitted(bb.env, child) })
		if !admitted(bb.env, parent) {
			t.Fatal("the parent not admitted at b")
		}
	})
}

// N2: B restarted — its topics rejoined from its registration facts, nothing asked of a row. (A's next
// admission reaching it: TestPeersAdmittedAfterRestart, set aside — plan-facts-index step 4, R5.) B's
// root deregisters tm_demo: B leaves `tm_demo` and `tm_demo-live` and
// stays on tm_chain_demo; deregistered from both, B leaves them and A's next admission is not fetched.
func TestPeersRestartAndLeave(t *testing.T) {
	eachBackend(t, func(t *testing.T, b enginetest.Backend) {
		hs := network(t, b, 2)
		a, bb := hs[0], hs[1]
		link(t, bb, a)
		f := fundAll(t, hs, 4)

		bb.closePeers()
		bb.stop()
		bb.p, bb.ov = bb.peers()
		bb.start()
		bb.startPeers(bb.p, bb.ov)
		eventually(t, time.Minute, "b rejoined from its facts", func() bool {
			j := bb.joined("ov")
			return slices.Contains(j, "tm_demo") && slices.Contains(j, "tm_demo-live") && slices.Contains(j, "tm_chain_demo")
		})
		link(t, bb, a)

		if r := bb.signedTo("ov", "/overlay/deregister", map[string]any{"topic": "tm_demo"}); r.status != 200 {
			t.Fatalf("deregister: %s", r)
		}
		if r := bb.fact("ov", "overlay/topic/registered/tm_demo"); r == nil || r.record["active"] != false {
			t.Fatalf("the registration fact: %v", r)
		}
		eventually(t, time.Minute, "b left tm_demo", func() bool {
			j := bb.joined("ov")
			return !slices.Contains(j, "tm_demo") && !slices.Contains(j, "tm_demo-live") && slices.Contains(j, "tm_chain_demo")
		})
		if r := bb.signedTo("ov", "/overlay/deregister", map[string]any{"topic": "tm_chain_demo"}); r.status != 200 {
			t.Fatalf("deregister: %s", r)
		}
		eventually(t, time.Minute, "b left tm_chain_demo", func() bool {
			j := bb.joined("ov")
			return !slices.Contains(j, "tm_chain_demo") && !slices.Contains(j, "tm_chain_demo-live")
		})
		t2 := a.token(f, 1)
		if r := a.submit("ov", a.beef(t2)); r.status != 200 {
			t.Fatalf("submit: %s", r)
		}
		time.Sleep(time.Second)
		if v := bb.verdict("ov", t2); v != "" {
			t.Fatalf("b fetched an admission of topics it left: %q", v)
		}
	})
}

// N2, split from TestPeersRestartAndLeave (plan-facts-index step 4, R5): after B's restart, A's next
// admission is fetched from A and admitted at B. A's answer to the fetch (`tx` frame, skein-overlay
// routes.zig syncTx) is a BEEF built from the node's chain state record, which the old overlay loads
// through the `chain` import — both gone in step 4. Set aside until the overlay is rebuilt on facts.
func TestPeersAdmittedAfterRestart(t *testing.T) {
	eachBackend(t, func(t *testing.T, b enginetest.Backend) {
		hs := network(t, b, 2)
		a, bb := hs[0], hs[1]
		link(t, bb, a)
		f := fundAll(t, hs, 4)
		bb.closePeers()
		bb.stop()
		bb.p, bb.ov = bb.peers()
		bb.start()
		bb.startPeers(bb.p, bb.ov)
		link(t, bb, a)
		t1 := a.token(f, 0)
		if r := a.submit("ov", a.beef(t1)); r.status != 200 {
			t.Fatalf("submit: %s", r)
		}
		eventually(t, time.Minute, "admitted at b after its restart", func() bool { return admitted(bb.env, t1) })
	})
}
