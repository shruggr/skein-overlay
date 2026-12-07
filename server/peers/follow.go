package peers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	"github.com/ipfs/go-cid"
	pubsub "github.com/libp2p/go-libp2p-pubsub"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/p2p"
	"github.com/shruggr/skein/gohost/pool"
	"github.com/shruggr/skein/gohost/store"
)

// The facts followed (skein-overlay 0.29.0), after the app's name.
const (
	topicRegistered  = "/topic/registered/"
	lookupRegistered = "/lookup/registered/"
	topicState       = "/topic/state/"
	lookupState      = "/lookup/state/"
	topicTx          = "/topic/tx/"
)

// row: one row of an `events` answer.
type row struct {
	name   string
	place  pool.Place
	record map[string]any
}

// events: handle's event index for q, on a view of it.
func (s *Service) events(handle string, q map[string]any) ([]row, error) {
	var out []row
	err := s.h.Pool().View(s.ctx, handle, func(c *pool.Call) error {
		r, err := c.Op("events", q)
		if err != nil {
			return err
		}
		if r.Error != "" {
			return fmt.Errorf("events: %s", r.Error)
		}
		v, err := r.Value()
		if err != nil {
			return err
		}
		list, _ := v.([]any)
		for _, x := range list {
			m, _ := x.(map[string]any)
			name, _ := m["name"].(string)
			p, okp := placeOf(m["place"])
			rec, okr := m["record"].(map[string]any)
			if !okp || !okr {
				return errors.New("events: a row that is not {name, place, record}")
			}
			out = append(out, row{name: name, place: p, record: rec})
		}
		return nil
	})
	if errors.Is(err, pool.ErrNoState) {
		return nil, nil
	}
	return out, err
}

// registrations: handle's served names read from its facts now (the latest `registered` fact per name,
// each app's), and the network made to match: a new one joined, one no longer active left. An instance
// the host does not run serves nothing (its names left; read again at its start).
func (s *Service) registrations(handle string) {
	now := map[string]served{}
	for _, app := range s.appsOf(handle) {
		for _, kind := range []string{topicRegistered, lookupRegistered} {
			prefix := app + kind
			rows, err := s.events(handle, map[string]any{"prefix": prefix, "latest": true})
			if err != nil {
				if s.ctx.Err() == nil {
					s.log.Warn("peers: reading the registrations", "handle", handle, "app", app, "error", err)
				}
				return
			}
			for _, r := range rows {
				if r.record["active"] != true {
					continue
				}
				x := served{handle: handle, app: app, name: strings.TrimPrefix(r.name, prefix), lookup: kind == lookupRegistered}
				now[x.key()] = x
			}
		}
	}
	s.mu.Lock()
	var gone, added []served
	for k, x := range s.served {
		if x.handle == handle && now[k] == (served{}) {
			gone = append(gone, x)
		}
	}
	for k, x := range now {
		if _, ok := s.served[k]; !ok {
			added = append(added, x)
		}
	}
	s.mu.Unlock()
	for _, x := range gone {
		s.unserve(x)
	}
	for _, x := range added {
		if err := s.serve(x); err != nil && s.ctx.Err() == nil {
			s.log.Warn("peers: joining", "handle", x.handle, "name", x.name, "error", err)
		}
	}
}

// appsOf: the apps of handle when the host runs it (host.Host.Instances); none when it does not.
func (s *Service) appsOf(handle string) []string {
	for _, in := range s.h.Instances() {
		if in.Handle == handle {
			return in.Apps
		}
	}
	return nil
}

// serve: x on the network — the host's node (p2p.Service.Node), its channels — and its state announced at
// once.
func (s *Service) serve(x served) error {
	n := s.c.Peers.Node()
	if n == nil {
		return errors.New("peers: the host's node is not up")
	}
	s.answerOn(n)
	live := x.name + LiveSuffix
	if err := n.Join(live, validateBeat(live), func(m *pubsub.Message) {
		if b, err := readBeat(s.ctx, live, m.Data); err == nil {
			s.keep(live, b, m.ReceivedFrom)
			if !x.lookup {
				s.compare(n, x.name, b, m.ReceivedFrom) // N3: behind this peer?
			}
		}
	}); err != nil {
		return err
	}
	if !x.lookup {
		if err := n.Join(x.name, validateAdmit(x.name), func(m *pubsub.Message) { s.onAdmit(n, x.name, m) }); err != nil {
			s.leave(n, live)
			return err
		}
	}
	s.mu.Lock()
	s.served[x.key()] = x
	s.on[x.handle] = true
	s.mu.Unlock()
	s.log.Info("peers: on the network", "handle", x.handle, "app", x.app, "name", x.name, "lookup", x.lookup, "peer", n.ID())
	go s.announce(x)
	return nil
}

// answerOn: SyncProtocol answered on the host's node n (once).
func (s *Service) answerOn(n *p2p.Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answering {
		return
	}
	s.answering = true
	n.Handle(SyncProtocol, SyncPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.answer(n, w, r) }))
}

// leave: node n off channel name (one user less); its liveness table of the channel dropped when the node
// left it.
func (s *Service) leave(n *p2p.Node, name string) {
	n.Leave(name)
	if !slices.Contains(n.Topics(), name) {
		s.forget(name)
	}
}

// unserve: x off the network.
func (s *Service) unserve(x served) {
	s.mu.Lock()
	delete(s.served, x.key())
	on := s.on[x.handle]
	s.mu.Unlock()
	n := s.c.Peers.Node()
	if !on || n == nil {
		return
	}
	s.leave(n, x.name+LiveSuffix)
	if !x.lookup {
		s.leave(n, x.name)
	}
	s.log.Info("peers: off the network", "handle", x.handle, "app", x.app, "name", x.name)
}

// servedOn: the served names (not lookups) of the host's instances called topic.
func (s *Service) servedOn(topic string) []served {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []served
	for _, x := range s.served {
		if !x.lookup && x.name == topic {
			out = append(out, x)
		}
	}
	return out
}

// isServed: whether handle's app serves topic.
func (s *Service) isServed(handle, app, topic string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.served[served{handle: handle, app: app, name: topic}.key()]
	return ok
}

// ------------------------------------------------------------------ announcing

// announceAll: every served name's state, now.
func (s *Service) announceAll() {
	s.mu.Lock()
	xs := make([]served, 0, len(s.served))
	for _, x := range s.served {
		xs = append(xs, x)
	}
	s.mu.Unlock()
	for _, x := range xs {
		s.announce(x)
	}
}

// announce: x's latest state fact as a beat on `<name>-live`, signed by the instance; kept in this
// node's own liveness table too (gossip does not echo a node's own messages). No state fact yet:
// nothing.
func (s *Service) announce(x served) {
	kind := topicState
	if x.lookup {
		kind = lookupState
	}
	rows, err := s.events(x.handle, map[string]any{"name": x.app + kind + x.name, "latest": true})
	if err != nil || len(rows) == 0 {
		return
	}
	rec := rows[len(rows)-1].record
	var body []byte
	if x.lookup {
		body, _ = rec["body"].([]byte)
	} else {
		fields := map[string]any{}
		for k, v := range rec {
			if k != "kind" && k != "event" && k != "app" {
				fields[k] = v
			}
		}
		if body, err = dagcbor.Encode(fields); err != nil {
			return
		}
	}
	w, err := s.h.Keys().Wallet(x.handle)
	if err != nil {
		return
	}
	live := x.name + LiveSuffix
	at := time.Now().UnixMilli()
	frame, err := signBeat(s.ctx, w, live, body, at)
	if err != nil {
		return
	}
	s.mu.Lock()
	on := s.on[x.handle]
	s.mu.Unlock()
	n := s.c.Peers.Node()
	if !on || n == nil {
		return
	}
	if b, err := readBeat(s.ctx, live, frame); err == nil {
		s.keep(live, b, n.ID())
	}
	if err := n.Publish(s.ctx, live, frame); err != nil && s.ctx.Err() == nil {
		s.log.Info("peers: a beat not published", "handle", x.handle, "name", x.name, "error", err)
	}
}

// markerKey: the announcer's marker of handle's app: 'a' ‖ handle ‖ 0x00 ‖ app.
func markerKey(handle, app string) []byte { return []byte("a" + handle + "\x00" + app) }

// announceAdmitted: handle's admission verdicts after each app's marker, page by page: each
// `admitted` one published on each of its topics this instance serves, then the marker moved past
// it. An instance serving nothing is not read (its marker stays).
func (s *Service) announceAdmitted(handle string) {
	s.mu.Lock()
	on := s.on[handle]
	apps := map[string]bool{}
	for _, x := range s.served {
		if x.handle == handle && !x.lookup {
			apps[x.app] = true
		}
	}
	s.mu.Unlock()
	n := s.c.Peers.Node()
	if !on || n == nil {
		return
	}
	for app := range apps {
		if err := s.announceApp(n, handle, app); err != nil && s.ctx.Err() == nil {
			s.log.Warn("peers: announcing admissions", "handle", handle, "app", app, "error", err)
		}
	}
}

func (s *Service) announceApp(n *p2p.Node, handle, app string) error {
	st := s.h.Store()
	var after *pool.Place
	if v, ok, err := st.Record(markerKey(handle, app)); err != nil {
		return err
	} else if ok {
		m, err := dagcbor.Map(v)
		if err != nil {
			return err
		}
		p, ok := placeOf(m)
		if !ok {
			return errors.New("the marker is not {s, i, thread}")
		}
		after = &p
	}
	prefix := app + topicTx
	for {
		q := map[string]any{"prefix": prefix, "limit": s.c.Page}
		if after != nil {
			q["after"] = placeValue(*after)
		}
		rows, err := s.events(handle, q)
		if err != nil || len(rows) == 0 {
			return err
		}
		for _, r := range rows {
			if r.record["verdict"] != "admitted" {
				continue
			}
			txid := strings.TrimPrefix(r.name, prefix)
			ts, _ := r.record["topics"].(map[string]any)
			for topic, entry := range ts {
				if !s.isServed(handle, app, topic) {
					continue
				}
				body, err := admitBody(txid, topic, entry)
				if err != nil {
					return err
				}
				if err := n.Publish(s.ctx, topic, body); err != nil {
					return err // the marker stays before it: published at the next wake-up
				}
				s.log.Info("peers: admission announced", "handle", handle, "topic", topic, "txid", txid)
			}
			p := r.place
			after = &p
			v, err := dagcbor.Encode(placeValue(p))
			if err != nil {
				return err
			}
			if err := st.PutRecords(store.KV{Key: markerKey(handle, app), Value: v}); err != nil {
				return err
			}
		}
	}
}

// ------------------------------------------------------------------ hand-ins

// serveRecord: rec through the host's Front.ServeRecord to handle: its status, content type and body.
func (s *Service) serveRecord(ctx context.Context, handle string, rec front.Record) (int, string, []byte) {
	rw := httptest.NewRecorder()
	s.h.Front().ServeRecord(ctx, rw, handle, 0, rec)
	return rw.Code, rw.Header().Get("Content-Type"), rw.Body.Bytes()
}

// holds: whether handle's app holds txid (its read row `/<app>/holds`: `{}` when not).
func (s *Service) holds(ctx context.Context, handle, app, txid string) bool {
	st, _, body := s.serveRecord(ctx, handle, front.Record{Method: http.MethodGet, Path: "/" + app + "/holds", Query: "?txid=" + txid})
	return st == http.StatusOK && strings.Contains(string(body), `"txid"`)
}

func placeValue(p pool.Place) map[string]any {
	return map[string]any{"s": p.S, "i": p.I, "thread": p.Thread}
}

func placeOf(v any) (pool.Place, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return pool.Place{}, false
	}
	si, oks := m["s"].(int64)
	ii, oki := m["i"].(int64)
	th, okt := m["thread"].(cid.Cid)
	if !oks || !oki || !okt {
		return pool.Place{}, false
	}
	return pool.Place{S: si, I: ii, Thread: th}, true
}
