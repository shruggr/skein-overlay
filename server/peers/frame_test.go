package peers

import (
	"context"
	"fmt"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/shruggr/skein/gohost/dagcbor"
)

// A beat signed by an instance verifies on its channel only, and not with another body or sender; an
// `admit` is read back for its topic only.
func TestFrames(t *testing.T) {
	ctx := context.Background()
	k, _ := ec.NewPrivateKey()
	w, _ := wallet.NewCompletedProtoWallet(k)
	body := dagcbor.MustEncode(map[string]any{"view": map[string]any{"count": int64(1), "digest": make([]byte, 32)}, "tailDigest": make([]byte, 32)})
	frame, err := signBeat(ctx, w, "tm_x-live", body, 1700000000000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := readBeat(ctx, "tm_x-live", frame)
	if err != nil || string(b.Sender) != string(k.PubKey().Compressed()) || string(b.Body) != string(body) || b.At != 1700000000000 {
		t.Fatalf("%+v %v", b, err)
	}
	if _, err := readBeat(ctx, "tm_y-live", frame); err == nil {
		t.Fatal("a beat verified on another channel")
	}
	m, _ := dagcbor.Map(frame)
	m["body"] = []byte("other")
	if _, err := readBeat(ctx, "tm_x-live", dagcbor.MustEncode(m)); err == nil {
		t.Fatal("a beat verified with another body")
	}
	other, _ := ec.NewPrivateKey()
	m["body"], m["sender"] = body, other.PubKey().Compressed()
	if _, err := readBeat(ctx, "tm_x-live", dagcbor.MustEncode(m)); err == nil {
		t.Fatal("a beat verified with another sender")
	}

	txid := fmt.Sprintf("%064x", 7)
	ab, err := admitBody(txid, "tm_x", map[string]any{"outputsToAdmit": []any{int64(0)}, "coinsToRetain": []any{int64(0), int64(2)}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := readAdmit("tm_x", ab)
	if err != nil || a.txid != txid || len(a.retain) != 2 || a.retain[1] != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := readAdmit("tm_y", ab); err == nil {
		t.Fatal("an admit read for another topic")
	}
}
