package peers

import (
	"context"
	"errors"
	"fmt"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"github.com/shruggr/skein/gohost/dagcbor"
)

// SyncProtocol and SyncPath: the libp2phttp protocol a node answers a peer's sync frame on, and its
// path. One frame per request (POST, header X-Topics: <topic>, body one dag-cbor frame); the answer
// one frame (skein-overlay's read row `/<app>/syncFrame`).
const (
	SyncProtocol = protocol.ID("/skein/sync/1")
	SyncPath     = "/skein/sync/"
)

// LiveSuffix: the channel a name's state is announced on, `<name>-live` (the released host's
// liveness topic; skein-overlay before 0.29.0 named the same).
const LiveSuffix = "-live"

// The beat's signature: the instance key's, as a `signed` request's (the released host's
// beaconFrame, src/host/p2p.ts): [2, "metanet handles envelope"], key "send", counterparty anyone.
var (
	beatProtocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "metanet handles envelope"}
	beatKeyID    = "send"
)

// Beat: one announcement of a name's state on `<name>-live`, as published: dag-cbor {body, at,
// sender, signature} — body the state (the fact's fields, dag-cbor), at the host's clock (ms),
// sender the instance's identity key, signature over dag-cbor {kind: "beacon", topic, body, at,
// sender} (the channel is signed, not carried). The released host's beat frame.
type Beat struct {
	Body      []byte
	At        int64
	Sender    []byte
	Signature []byte
}

func beatPreimage(channel string, body []byte, at int64, sender []byte) ([]byte, error) {
	return dagcbor.Encode(map[string]any{"kind": "beacon", "topic": channel, "body": body, "at": at, "sender": sender})
}

// signBeat: the frame for channel, signed by the instance's wallet.
func signBeat(ctx context.Context, w wallet.Interface, channel string, body []byte, at int64) ([]byte, error) {
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "")
	if err != nil {
		return nil, err
	}
	sender := id.PublicKey.Compressed()
	pre, err := beatPreimage(channel, body, at, sender)
	if err != nil {
		return nil, err
	}
	sig, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: beatProtocol, KeyID: beatKeyID, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeAnyone}}, Data: pre}, "")
	if err != nil {
		return nil, err
	}
	return dagcbor.Encode(map[string]any{"body": body, "at": at, "sender": sender, "signature": sig.Signature.Serialize()})
}

var anyone = func() *wallet.CompletedProtoWallet {
	k, _ := wallet.AnyoneKey()
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		panic(err)
	}
	return w
}()

// readBeat: a frame on channel, its signature checked against its sender; or why not.
func readBeat(ctx context.Context, channel string, frame []byte) (Beat, error) {
	m, err := dagcbor.Map(frame)
	if err != nil {
		return Beat{}, errors.New("not a dag-cbor map")
	}
	body, okb := m["body"].([]byte)
	at, oka := m["at"].(int64)
	sender, oks := m["sender"].([]byte)
	sigb, okg := m["signature"].([]byte)
	if !okb || !oka || !oks || len(sender) != 33 || !okg {
		return Beat{}, errors.New("want {body: bytes, at: int, sender: bytes(33), signature: bytes}")
	}
	pub, err := ec.PublicKeyFromBytes(sender)
	if err != nil {
		return Beat{}, fmt.Errorf("the sender: %w", err)
	}
	sig, err := ec.ParseDERSignature(sigb)
	if err != nil {
		return Beat{}, fmt.Errorf("the signature: %w", err)
	}
	pre, err := beatPreimage(channel, body, at, sender)
	if err != nil {
		return Beat{}, err
	}
	r, err := anyone.VerifySignature(ctx, wallet.VerifySignatureArgs{EncryptionArgs: wallet.EncryptionArgs{
		ProtocolID: beatProtocol, KeyID: beatKeyID, Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: pub}},
		Data: pre, Signature: sig}, "")
	if err != nil || !r.Valid {
		return Beat{}, errors.New("the signature is not the sender's")
	}
	return Beat{Body: body, At: at, Sender: sender, Signature: sigb}, nil
}

// admitBody: the announcement of an admission on `<topic>` (the released host's admitBody, src/host/
// sync.ts): dag-cbor {kind: "admit", txid, topics: {<topic>: {outputsToAdmit, coinsToRetain}}}.
func admitBody(txid, topic string, entry any) ([]byte, error) {
	return dagcbor.Encode(map[string]any{"kind": "admit", "txid": txid, "topics": map[string]any{topic: entry}})
}

// admit: an announcement read.
type admit struct {
	txid   string
	retain []int64 // coinsToRetain: the transaction's input indices whose sources belong to the topic
}

// readAdmit: an `admit` naming topic; or why not.
func readAdmit(topic string, body []byte) (admit, error) {
	m, err := dagcbor.Map(body)
	if err != nil {
		return admit{}, errors.New("not a dag-cbor map")
	}
	if m["kind"] != "admit" {
		return admit{}, errors.New("not an admit")
	}
	txid, _ := m["txid"].(string)
	if !validTxid(txid) {
		return admit{}, errors.New("no txid")
	}
	ts, _ := m["topics"].(map[string]any)
	e, ok := ts[topic].(map[string]any)
	if !ok {
		return admit{}, fmt.Errorf("names no %s", topic)
	}
	var retain []int64
	if xs, ok := e["coinsToRetain"].([]any); ok {
		for _, x := range xs {
			if n, ok := x.(int64); ok {
				retain = append(retain, n)
			}
		}
	}
	return admit{txid: txid, retain: retain}, nil
}

// validTxid: 64 lower-case hex digits.
func validTxid(t string) bool {
	if len(t) != 64 {
		return false
	}
	for _, c := range t {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// validateBeat: a `-live` message whose frame does not verify is rejected (the released host's
// liveness tool: a bad beat rejected to GossipSub).
func validateBeat(channel string) pubsub.ValidatorEx {
	return func(ctx context.Context, _ peer.ID, m *pubsub.Message) pubsub.ValidationResult {
		if _, err := readBeat(ctx, channel, m.Data); err != nil {
			return pubsub.ValidationReject
		}
		return pubsub.ValidationAccept
	}
}

// validateAdmit: a message on `<topic>` that is not an `admit` naming topic is rejected.
func validateAdmit(topic string) pubsub.ValidatorEx {
	return func(_ context.Context, _ peer.ID, m *pubsub.Message) pubsub.ValidationResult {
		if _, err := readAdmit(topic, m.Data); err != nil {
			return pubsub.ValidationReject
		}
		return pubsub.ValidationAccept
	}
}

var errNoServer = errors.New("peers: no instance on this host serves the topic")
