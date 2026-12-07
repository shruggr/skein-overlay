package peers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/bsv-blockchain/go-sdk/transaction"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/p2p"
)

// maxFrame: the largest sync frame a node takes in a fetch's request or answer (a BEEF with a long
// unconfirmed chain fits).
const maxFrame = 32 << 20

// fetching: an announced transaction being fetched for one instance: the peers whose announcement
// named it, tried in turn (the released host's per-(instance, txid) set of announcers).
type fetching struct {
	peers []peer.ID
}

// onAdmit: a peer's `admit` on topic, for each instance on node n that serves it.
func (s *Service) onAdmit(n *p2p.Node, topic string, m *pubsub.Message) {
	a, err := readAdmit(topic, m.Data)
	if err != nil {
		return
	}
	s.log.Debug("peers: an admission heard", "topic", topic, "txid", a.txid, "from", m.ReceivedFrom)
	for _, x := range s.servedOn(n, topic) {
		s.admission(n, x, a, m.ReceivedFrom)
	}
}

// admission: the announcement handled for x (the design's words, B3): held here → nothing; else
// fetched from the announcer, its parents worked out, handed in through the sync row. Under way for
// this (instance, txid) already: the announcer added to its peers.
func (s *Service) admission(n *p2p.Node, x served, a admit, from peer.ID) {
	key := x.handle + "\x00" + a.txid
	s.mu.Lock()
	if f := s.pending[key]; f != nil {
		f.peers = append(f.peers, from)
		s.mu.Unlock()
		return
	}
	f := &fetching{peers: []peer.ID{from}}
	s.pending[key] = f
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.pending, key)
			s.mu.Unlock()
		}()
		if s.holds(s.ctx, x.handle, x.app, a.txid) {
			s.log.Debug("peers: an announced transaction held here already", "handle", x.handle, "txid", a.txid)
			return
		}
		for {
			s.mu.Lock()
			if len(f.peers) == 0 {
				s.mu.Unlock()
				s.log.Info("peers: an announced transaction not fetched from any announcer (a new announcement tries again)", "handle", x.handle, "txid", a.txid)
				return
			}
			p := f.peers[0]
			f.peers = f.peers[1:]
			s.mu.Unlock()
			beef, err := s.fetch(n, p, x.name, a.txid)
			if err != nil {
				if s.ctx.Err() != nil {
					return
				}
				s.log.Info("peers: a fetch failed; the next announcer", "handle", x.handle, "txid", a.txid, "peer", p, "error", err)
				continue
			}
			s.parents(x, a, beef)
			st, _, body := s.serveRecord(s.ctx, x.handle, front.Record{Method: http.MethodPost, Path: "/" + x.app + "/sync",
				Headers: map[string]string{"content-type": "application/octet-stream"}, Body: beef})
			if st == http.StatusOK {
				s.log.Info("peers: an announced transaction handed in", "handle", x.handle, "txid", a.txid, "from", p)
			} else {
				s.log.Info("peers: an announced transaction not taken by the instance", "handle", x.handle, "txid", a.txid, "status", st, "answer", string(body))
			}
			return
		}
	}()
}

// fetch: one `{kind: "tx", topic, txid}` frame to peer p → its BEEF.
func (s *Service) fetch(n *p2p.Node, p peer.ID, topic, txid string) ([]byte, error) {
	m, err := s.frame(n, p, topic, map[string]any{"kind": "tx", "topic": topic, "txid": txid})
	if err != nil {
		return nil, err
	}
	beef, ok := m["beef"].([]byte)
	if !ok || len(beef) == 0 {
		return nil, errors.New("the peer does not hold it")
	}
	return beef, nil
}

// ask: one sync frame f to peer p over libp2phttp (SyncProtocol; X-Topics names the topic; a deadline of
// Fetch) → the answer's bytes.
func (s *Service) ask(n *p2p.Node, p peer.ID, topic string, f map[string]any) ([]byte, error) {
	frame, err := dagcbor.Encode(f)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.c.Fetch)
	defer cancel()
	client, err := n.NamespacedClient(SyncProtocol, peer.AddrInfo{ID: p})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/", bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	req.Header.Set("X-Topics", topic)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFrame))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %d: %s", resp.StatusCode, b)
	}
	return b, nil
}

// parents: from the transaction and the announcement, the parents that matter (its inputs at
// coinsToRetain): held here, or carried unmined in the BEEF → had; mined and not held here → block
// sync's (a later step): logged, and the instance's check will refuse the child until that parent is
// in. Nothing is decided here: the instance judges what it is handed.
func (s *Service) parents(x served, a admit, beef []byte) {
	b, err := transaction.NewBeefFromBytes(beef)
	if err != nil {
		return
	}
	tx := b.FindTransaction(a.txid)
	if tx == nil {
		return
	}
	for _, i := range a.retain {
		if i < 0 || int(i) >= len(tx.Inputs) {
			continue
		}
		parent := tx.Inputs[i].SourceTXID
		if parent == nil {
			continue
		}
		if bt := b.Transactions[*parent]; bt != nil && bt.DataFormat != transaction.RawTxAndBumpIndex && bt.Transaction != nil && bt.Transaction.MerklePath == nil {
			continue // unmined, carried by the BEEF
		}
		if s.holds(s.ctx, x.handle, x.app, parent.String()) {
			continue
		}
		s.log.Info("peers: a mined parent not held here (block sync's, not built): the instance will not judge the child yet", "handle", x.handle, "txid", a.txid, "parent", parent.String())
	}
}

// answer: a peer's sync frame on node n (libp2phttp, SyncProtocol): the instance on this node serving the
// topic X-Topics names answers it through its read row `/<app>/syncFrame` (a read of its state).
func (s *Service) answer(n *p2p.Node, w http.ResponseWriter, r *http.Request) {
	topic := r.Header.Get("X-Topics")
	xs := s.servedOn(n, topic)
	if len(xs) == 0 {
		http.Error(w, errNoServer.Error(), http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxFrame))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	x := xs[0] // two instances on one node (one shared key) serving one topic: the first found
	st, ct, ans := s.serveRecord(r.Context(), x.handle, front.Record{Method: http.MethodPost, Path: "/" + x.app + "/syncFrame",
		Headers: map[string]string{"content-type": "application/cbor"}, Body: body})
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(st)
	w.Write(ans)
}
