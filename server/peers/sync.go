package peers

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/shruggr/skein/gohost/dagcbor"
	"github.com/shruggr/skein/gohost/front"
	"github.com/shruggr/skein/gohost/p2p"
)

// N3 (plans/skein-next/plan-host-network.md, "ADDENDUM 2026-12-04: N3 as settled"): a host acts on a
// peer's announced state. Peers come and go and miss messages; ONE mechanism covers a host that joined
// late, was offline or missed an announcement: it sees that a peer's announced topic state differs from
// its own and fetches what it lacks, through the overlay's own sync frames (`locator`, `admitted`, `tx`,
// `tail` at the peer's `/<app>/syncFrame`), handing each transaction in at `/<app>/sync`. Which
// transactions are missing and in what order they land is the overlay's and the node's; the host moves
// bytes.
//
//   - Compared: our latest `<app>/topic/state/<topic>` fact with the peer's beat body. `mined` ({count,
//     total}: the topic's mined history, overlay-facts) different → block sync when the peer has any;
//     `tailDigest` different → tail sync; `view` is not acted on. Equal mined and tail: nothing.
//   - Bounded: one sync per (instance, topic) at a time; a peer is tried again only when something
//     changed since its last attempt — its beat body, our state, or our header holder's tip. No timer of
//     its own: the announce clock is the only clock.
//   - A refused hand-in is logged and the sync goes on; nothing is fetched because of a refusal's text.

// maxBlocks: the most blocks asked in one `admitted` frame (the overlay's own most, routes.zig
// admitted_limit).
const maxBlocks = 1000

// stateOf: a topic state's fields as compared (the state fact's, or a beat body's).
type stateOf struct {
	minedCount int64
	minedTotal []byte
	tail       []byte
}

func readState(m map[string]any) stateOf {
	var s stateOf
	if mined, ok := m["mined"].(map[string]any); ok {
		s.minedCount, _ = mined["count"].(int64)
		s.minedTotal, _ = mined["total"].([]byte)
	}
	s.tail, _ = m["tailDigest"].([]byte)
	return s
}

// compare: a peer's beat on `<topic>-live`, kept: for each instance of this host serving topic, our state
// compared with it and, when different and not tried as it stands, one sync started.
func (s *Service) compare(n *p2p.Node, topic string, b Beat, from peer.ID) {
	if from == n.ID() {
		return
	}
	peerMap, err := dagcbor.Map(b.Body)
	if err != nil {
		return
	}
	theirs := readState(peerMap)
	for _, x := range s.servedOn(topic) {
		rows, err := s.events(x.handle, map[string]any{"name": x.app + topicState + topic, "latest": true})
		if err != nil || len(rows) == 0 {
			continue
		}
		rec := rows[len(rows)-1]
		ours := readState(rec.record)
		minedDiff := ours.minedCount != theirs.minedCount || !bytes.Equal(ours.minedTotal, theirs.minedTotal)
		tailDiff := !bytes.Equal(ours.tail, theirs.tail)
		if !minedDiff && !tailDiff {
			continue
		}
		var holder uint32
		if tip, err := s.h.Chain().Tip(s.ctx); err == nil {
			holder = tip.Height
		}
		attempt := fmt.Sprintf("%x|%v|%d", b.Body, rec.place, holder)
		key := x.handle + "\x00" + topic
		tried := key + "\x00" + string(from)
		s.mu.Lock()
		if s.syncing[key] || s.tried[tried] == attempt {
			s.mu.Unlock()
			continue
		}
		s.syncing[key] = true
		s.tried[tried] = attempt
		s.mu.Unlock()
		s.wg.Add(1)
		go func(x served) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.syncing, key)
				s.mu.Unlock()
			}()
			got := 0
			if minedDiff && theirs.minedCount > 0 {
				got += s.blockSync(n, x, from, int64(holder))
			}
			if tailDiff {
				got += s.tailSync(n, x, from)
			}
			s.log.Info("peers: a sync with a peer ended", "handle", x.handle, "topic", topic, "peer", from, "handedIn", got)
		}(x)
	}
}

// frame: one sync frame to peer p for topic (X-Topics names it) → its answer frame.
func (s *Service) frame(n *p2p.Node, p peer.ID, topic string, f map[string]any) (map[string]any, error) {
	b, err := s.ask(n, p, topic, f)
	if err != nil {
		return nil, err
	}
	m, err := dagcbor.Map(b)
	if err != nil {
		return nil, fmt.Errorf("the answer is not a frame: %w", err)
	}
	if m["kind"] == "error" {
		return nil, fmt.Errorf("the peer: %v", m["message"])
	}
	return m, nil
}

// readJSON: handle's read row GET path?query answered 200, its JSON decoded into v.
func (s *Service) readJSON(handle, path, query string, v any) error {
	st, _, body := s.serveRecord(s.ctx, handle, front.Record{Method: http.MethodGet, Path: path, Query: query})
	if st != http.StatusOK {
		return fmt.Errorf("%s: %d %s", path, st, body)
	}
	return json.Unmarshal(body, v)
}

// blockSync: mined history from peer p (B1): our locator (our running totals at the locator's heights,
// the overlay's `/<app>/totals`), the peer's agreed height, its admitted blocks
// from there up to the lower of its tip and our header holder's, and each transaction it lists that we
// do not list at that height fetched and handed in, heights ascending, block order within. → how many
// were handed in.
func (s *Service) blockSync(n *p2p.Node, x served, p peer.ID, holder int64) int {
	var ours struct {
		Totals []struct {
			Height int64  `json:"height"`
			Count  int64  `json:"count"`
			Total  string `json:"total"`
		} `json:"totals"`
	}
	if err := s.readJSON(x.handle, "/"+x.app+"/totals", "?topic="+url.QueryEscape(x.name), &ours); err != nil {
		s.log.Warn("peers: our locator", "handle", x.handle, "topic", x.name, "error", err)
		return 0
	}
	loc := make([]any, 0, len(ours.Totals))
	for _, a := range ours.Totals {
		b, err := hex.DecodeString(a.Total)
		if err != nil {
			continue
		}
		loc = append(loc, map[string]any{"height": a.Height, "count": a.Count, "total": b})
	}
	ans, err := s.frame(n, p, x.name, map[string]any{"kind": "locator", "topic": x.name, "locator": loc})
	if err != nil {
		s.log.Info("peers: a peer's locator not had", "handle", x.handle, "topic", x.name, "peer", p, "error", err)
		return 0
	}
	from, ok := ans["agreedHeight"].(int64)
	if ok {
		from++
	} else if from, ok = ans["genesisHeight"].(int64); !ok {
		return 0 // the peer has nothing mined
	}
	to, _ := ans["tipHeight"].(int64)
	if holder < to {
		to = holder
	}
	got := 0
	for from <= to && s.ctx.Err() == nil {
		page, err := s.frame(n, p, x.name, map[string]any{"kind": "admitted", "topic": x.name, "fromHeight": from, "toHeight": to, "limit": int64(maxBlocks)})
		if err != nil {
			s.log.Info("peers: a peer's admitted lists not had", "handle", x.handle, "topic", x.name, "peer", p, "error", err)
			return got
		}
		blocks, _ := page["blocks"].([]any)
		for _, bv := range blocks {
			bm, _ := bv.(map[string]any)
			h, ok := bm["height"].(int64)
			if !ok {
				continue
			}
			have, err := s.ourMined(x, h)
			if err != nil {
				s.log.Warn("peers: our admitted list", "handle", x.handle, "topic", x.name, "height", h, "error", err)
				return got
			}
			txids, _ := bm["txids"].([]any)
			for _, tv := range txids {
				txid, _ := tv.(string)
				if !validTxid(txid) || have[txid] {
					continue
				}
				if s.fetchAndHandIn(n, x, p, txid) {
					got++
				}
			}
		}
		next, ok := page["nextHeight"].(int64)
		if !ok || next <= from {
			break
		}
		from = next
	}
	return got
}

// ourMined: the txids our instance lists mined at height h for the topic (its read `/<app>/admitted`).
func (s *Service) ourMined(x served, h int64) (map[string]bool, error) {
	var ours struct {
		Blocks []struct {
			Height int64    `json:"height"`
			Txids  []string `json:"txids"`
		} `json:"blocks"`
	}
	hs := strconv.FormatInt(h, 10)
	if err := s.readJSON(x.handle, "/"+x.app+"/admitted", "?topic="+url.QueryEscape(x.name)+"&fromHeight="+hs+"&toHeight="+hs, &ours); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, b := range ours.Blocks {
		if b.Height == h {
			for _, t := range b.Txids {
				out[t] = true
			}
		}
	}
	return out, nil
}

// tailSync: the peer's unmined tail (B2): each txid it lists that our instance does not hold fetched and
// handed in, in the peer's admission order. → how many were handed in.
func (s *Service) tailSync(n *p2p.Node, x served, p peer.ID) int {
	ans, err := s.frame(n, p, x.name, map[string]any{"kind": "tail", "topic": x.name})
	if err != nil {
		s.log.Info("peers: a peer's tail not had", "handle", x.handle, "topic", x.name, "peer", p, "error", err)
		return 0
	}
	txids, _ := ans["txids"].([]any)
	got := 0
	for _, tv := range txids {
		txid, _ := tv.(string)
		if !validTxid(txid) || s.holds(s.ctx, x.handle, x.app, txid) {
			continue
		}
		if s.fetchAndHandIn(n, x, p, txid) {
			got++
		}
	}
	return got
}

// fetchAndHandIn: txid's BEEF from peer p, handed in at our `/<app>/sync`. A refusal is logged and the
// sync goes on (the design's backstop: "cannot judge yet" is the instance's answer, not a host state).
// → whether it was taken.
func (s *Service) fetchAndHandIn(n *p2p.Node, x served, p peer.ID, txid string) bool {
	beef, err := s.fetch(n, p, x.name, txid)
	if err != nil {
		s.log.Info("peers: a transaction a peer lists not fetched", "handle", x.handle, "topic", x.name, "txid", txid, "peer", p, "error", err)
		return false
	}
	st, _, body := s.serveRecord(s.ctx, x.handle, front.Record{Method: http.MethodPost, Path: "/" + x.app + "/sync",
		Headers: map[string]string{"content-type": "application/octet-stream"}, Body: beef})
	if st == http.StatusOK {
		return true
	}
	s.log.Info("peers: a transaction from a peer not taken by the instance", "handle", x.handle, "topic", x.name, "txid", txid, "status", st, "answer", string(body))
	return false
}
