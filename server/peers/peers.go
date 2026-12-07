// Package peers is the overlay's communication between hosts (moved out of the stock host's gohost/p2p,
// plans/skein-next/plan-host-cleanups.md stage 1; the design: plan-host-network.md, "ADDENDUM 2026-12-03: N2
// as settled" and "ADDENDUM 2026-12-04: N3 as settled"): what an overlay instance serves, it says by FACTS;
// this package follows them and makes it happen on the network over the host's libp2p nodes (gohost/p2p,
// which stays general: one node per peer key, requests between hosts over libp2phttp). It decides nothing
// about a transaction: the instance's check and the node's do.
//
//   - It follows each instance's registrations, `<app>/topic/registered/<topic>` and
//     `<app>/lookup/registered/<service>` {active} (skein-overlay 0.29.0), read back from the instance's
//     event index at start (`latest`), then woken by the notices.
//   - A served name puts the instance on the network through the node of its peer key (p2p.Service.NodeFor):
//     instances that share a key share a node. A topic joins two GossipSub topics, `<topic>` (admissions)
//     and `<topic>-live` (its state); a lookup service `<service>-live`.
//   - Every Announce it publishes each served name's state — the latest `<app>/topic/state/<topic>` (or
//     `<app>/lookup/state/<service>`) fact — on `<name>-live` as a beat signed by the instance's key, and
//     keeps every peer's latest beat per sender within Window in its liveness table (LiveOn: Open Exchange
//     lists a token's validators from it).
//   - It follows each instance's admission verdicts `<app>/topic/tx/<txid>` from a marker kept per
//     (instance, app) and publishes each `admitted` one on its `<topic>` as `{kind: "admit", txid,
//     topics}`.
//   - A peer's `admit` is handled before anything reaches the instance: held here → done; else the
//     transaction fetched from the announcer over libp2phttp (SyncProtocol, one frame `{kind: "tx", topic,
//     txid}`, the topic named in X-Topics), its parents worked out from the transaction and the
//     announcement, then handed to the instance's sync row `/<app>/sync` (unsigned, as any arrival of
//     bytes). A parent mined and not held is block sync's (a later step): logged; the instance's check
//     refuses the child.
//   - A peer's announced topic state that differs from ours starts one sync with it (sync.go): mined
//     history by the overlay's `locator` and `admitted` frames, the unmined tail by its `tail` frame, each
//     transaction we lack fetched with `tx` and handed in at `/<app>/sync`.
//   - A STOPPED instance (the host's notices `stopped` and `started`) serves nothing: its topics and
//     lookups are left; its start reads its registrations again.
//   - A peer's fetch is answered on the node: X-Topics names the topic, the instance on this node that
//     serves it answers the frame through its read row `/<app>/syncFrame` (a read of its state).
//
// Stored (host records): 'a' ‖ handle ‖ 0x00 ‖ app → the announcer's marker (dag-cbor {s, i, thread}).
package peers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/p2p"
	"github.com/shruggr/skein/gohost/pool"
)

// Defaults: the released overlay's beat and liveness window (skein-overlay before 0.29.0,
// topics.zig default_every_ms / default_window_ms).
const (
	DefaultAnnounce = 120 * time.Second
	DefaultWindow   = 300 * time.Second
	DefaultPage     = 500
)

// Config of a Service. Peers is required: the host's libp2p nodes.
type Config struct {
	Peers    *p2p.Service
	Announce time.Duration // the state's interval; 0 → DefaultAnnounce
	Window   time.Duration // a beat counts this long in the liveness table; 0 → DefaultWindow
	Page     int           // facts per events page; 0 → DefaultPage
	Fetch    time.Duration // a fetch's limit; 0 → 30 s
	Log      *slog.Logger
}

// served: one name an instance's app serves (a topic, or a lookup service).
type served struct {
	handle, app, name string
	lookup            bool
}

func (x served) key() string {
	k := "t"
	if x.lookup {
		k = "l"
	}
	return x.handle + "\x00" + x.app + "\x00" + k + "\x00" + x.name
}

// Live: one peer's latest beat on a name's `-live` channel within the window.
type Live struct {
	Sender []byte  // the instance's identity key
	Peer   peer.ID // the peer that published it
	Body   []byte  // the state (the fact's fields, dag-cbor)
	At     time.Time
	Seen   time.Time
}

// liveBeat: a beat kept in the liveness table.
type liveBeat struct {
	Beat
	From peer.ID
	Seen time.Time
}

// Service: see the package comment. Safe for concurrent use.
type Service struct {
	c   Config
	log *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	wakes chan wakeUp

	mu       sync.Mutex
	h        *host.Host
	closed   bool
	nodes    map[string]*p2p.Node                         // handle → the node this service serves it on
	answered map[*p2p.Node]bool                           // the nodes SyncProtocol is answered on
	live     map[*p2p.Node]map[string]map[string]liveBeat // node → channel → sender hex → its latest beat
	served   map[string]served
	pending  map[string]*fetching // handle ‖ txid → an announced transaction being fetched
	syncing  map[string]bool      // handle ‖ topic → a sync with a peer under way
	tried    map[string]string    // handle ‖ topic ‖ peer → the last attempt's key (its beat, our state, our header tip)
}

type wakeUp struct {
	handle string
	regs   bool // the registrations
	admits bool // the admission verdicts
}

// New: a Service that does nothing until Start; give its Notices to host.Config.Notices.
func New(c Config) (*Service, error) {
	if c.Peers == nil {
		return nil, errors.New("peers: Config.Peers is required")
	}
	if c.Announce <= 0 {
		c.Announce = DefaultAnnounce
	}
	if c.Window <= 0 {
		c.Window = DefaultWindow
	}
	if c.Page <= 0 {
		c.Page = DefaultPage
	}
	if c.Fetch <= 0 {
		c.Fetch = 30 * time.Second
	}
	log := c.Log
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{c: c, log: log, ctx: ctx, cancel: cancel, wakes: make(chan wakeUp, 1024),
		nodes: map[string]*p2p.Node{}, answered: map[*p2p.Node]bool{}, live: map[*p2p.Node]map[string]map[string]liveBeat{},
		served: map[string]served{}, pending: map[string]*fetching{}, syncing: map[string]bool{}, tried: map[string]string{}}, nil
}

// Notices: the service's part of the host's one notice sink (host.Config.Notices). A wake-up only:
// an instance's registration fact wakes its registrations, an admission verdict its announcer; a
// `failed` notice both. Never blocks, never calls the pool.
func (s *Service) Notices(handle string, ns []pool.Notice) {
	var w wakeUp
	for _, n := range ns {
		switch n.Op {
		case "failed", host.NoticeStarted:
			w.regs, w.admits = true, true
		case host.NoticeStopped: // off the network
			w.regs = true
		case "emit":
			e, err := pool.DecodeEmit(n.V)
			if err != nil {
				continue
			}
			if strings.Contains(e.Address, "/topic/registered/") || strings.Contains(e.Address, "/lookup/registered/") {
				w.regs = true
			}
			if strings.Contains(e.Address, "/topic/tx/") {
				w.admits = true
			}
		}
	}
	if !w.regs && !w.admits {
		return
	}
	w.handle = handle
	select {
	case s.wakes <- w:
	default:
		s.log.Warn("peers: the wake-up queue is full; the next tick reads again", "handle", handle)
	}
}

// Start: the service over the started host h (whose nodes Config.Peers makes, started first): the
// registrations of every instance the host runs read (one started later: its NoticeStarted), the loops
// (the wake-ups, the announce clock).
func (s *Service) Start(h *host.Host) error {
	if h == nil {
		return errors.New("peers: no host")
	}
	s.mu.Lock()
	if s.closed || s.h != nil {
		s.mu.Unlock()
		return errors.New("peers: closed or started already")
	}
	s.h = h
	s.mu.Unlock()
	for _, in := range h.Instances() {
		s.registrations(in.Handle)
		s.announceAdmitted(in.Handle)
	}
	s.wg.Add(2)
	go s.wakeLoop()
	go s.clock()
	s.log.Info("peers: started", "served", len(s.served))
	return nil
}

// Close: every loop stopped; every name served left. The nodes are the host's (Config.Peers): closed
// there, after this.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
	s.mu.Lock()
	xs := make([]served, 0, len(s.served))
	for _, x := range s.served {
		xs = append(xs, x)
	}
	s.mu.Unlock()
	for _, x := range xs {
		s.unserve(x)
	}
}

func (s *Service) wakeLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		case w := <-s.wakes:
			if w.regs {
				s.registrations(w.handle)
			}
			if w.admits {
				s.announceAdmitted(w.handle)
			}
		}
	}
}

// clock: every Announce, every served name's state announced; every tick also reads the
// registrations and verdicts of every instance this service gave a node again (a lost wake-up).
func (s *Service) clock() {
	defer s.wg.Done()
	t := time.NewTicker(s.c.Announce)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		handles := make([]string, 0, len(s.nodes))
		for h := range s.nodes {
			handles = append(handles, h)
		}
		s.mu.Unlock()
		for _, h := range handles {
			s.registrations(h)
			s.announceAdmitted(h)
		}
		s.announceAll()
	}
}

// ------------------------------------------------------------------ the liveness table

// keep: a beat in node n's liveness table (the latest per sender).
func (s *Service) keep(n *p2p.Node, channel string, b Beat, from peer.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byChannel := s.live[n]
	if byChannel == nil {
		byChannel = map[string]map[string]liveBeat{}
		s.live[n] = byChannel
	}
	m := byChannel[channel]
	if m == nil {
		m = map[string]liveBeat{}
		byChannel[channel] = m
	}
	key := fmt.Sprintf("%x", b.Sender)
	if old, ok := m[key]; ok && old.At > b.At {
		return
	}
	m[key] = liveBeat{Beat: b, From: from, Seen: time.Now()}
}

// forget: node n's table of channel dropped (the channel left).
func (s *Service) forget(n *p2p.Node, channel string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.live[n], channel)
}

// LiveOn: the liveness table of handle's node for name's `-live` channel (the beats within Window, the
// stale ones dropped).
func (s *Service) LiveOn(handle, name string) []Live {
	n := s.c.Peers.NodeOf(handle)
	if n == nil {
		return nil
	}
	channel := name + LiveSuffix
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Live
	for k, b := range s.live[n][channel] {
		if time.Since(b.Seen) > s.c.Window {
			delete(s.live[n][channel], k)
			continue
		}
		out = append(out, Live{Sender: b.Sender, Peer: b.From, Body: b.Body, At: time.UnixMilli(b.At), Seen: b.Seen})
	}
	return out
}
