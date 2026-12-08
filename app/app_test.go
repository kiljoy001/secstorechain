package app

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/tendermint/tendermint/abci/types"
)

func mkkey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func mktx(t *testing.T, priv ed25519.PrivateKey, op, user, name string, epoch, rev uint32, blob []byte) []byte {
	t.Helper()
	tx := &Tx{V: 1, Op: op, User: user, Name: name, Epoch: epoch, Revision: rev,
		Digest: blobHash(blob), // already hex; 96 chars like an SC3 digest
		Blob:   base64.StdEncoding.EncodeToString(blob)}
	if err := tx.Sign(priv); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newApp(t *testing.T, pubs ...string) *Application {
	t.Helper()
	a, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pubs {
		if err := a.Enroll(p); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func pubhex(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func TestPutQueryCAS(t *testing.T) {
	priv := mkkey(t)
	a := newApp(t, pubhex(priv))
	blob := []byte("SC2\x00ciphertext")

	raw := mktx(t, priv, "put", "alice", "factotum", 2, 1, blob)
	if r := a.CheckTx(types.RequestCheckTx{Tx: raw}); r.Code != CodeOK {
		t.Fatalf("check: code %d log %s", r.Code, r.Log)
	}
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeOK {
		t.Fatalf("deliver: code %d log %s", r.Code, r.Log)
	}
	a.Commit()

	q := a.Query(types.RequestQuery{Data: []byte("/blob/alice/factotum")})
	if q.Code != CodeOK {
		t.Fatalf("query: code %d log %s", q.Code, q.Log)
	}
	var rec Record
	if err := json.Unmarshal(q.Value, &rec); err != nil {
		t.Fatal(err)
	}
	got, _ := base64.StdEncoding.DecodeString(rec.Blob)
	if string(got) != string(blob) || rec.Epoch != 2 || rec.Revision != 1 {
		t.Fatalf("record = %+v", rec)
	}

	// Same version again is stale, in Check and in Deliver.
	if r := a.CheckTx(types.RequestCheckTx{Tx: raw}); r.Code != CodeStale {
		t.Fatalf("replay check: code %d", r.Code)
	}
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeStale {
		t.Fatalf("replay deliver: code %d", r.Code)
	}
	// Lower epoch with a higher revision is still stale.
	old := mktx(t, priv, "put", "alice", "factotum", 1, 99, blob)
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: old}); r.Code != CodeStale {
		t.Fatalf("old epoch: code %d", r.Code)
	}
	// Next revision applies; a remove at the next revision deletes.
	next := mktx(t, priv, "put", "alice", "factotum", 2, 2, []byte("SC2\x00v2"))
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: next}); r.Code != CodeOK {
		t.Fatalf("next rev: code %d log %s", r.Code, r.Log)
	}
	rm := mktx(t, priv, "rm", "alice", "factotum", 2, 3, nil)
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: rm}); r.Code != CodeOK {
		t.Fatalf("rm: code %d log %s", r.Code, r.Log)
	}
	if q := a.Query(types.RequestQuery{Data: []byte("/blob/alice/factotum")}); q.Code == CodeOK {
		t.Fatal("query after rm still exists")
	}
}

func TestUnknownDeviceAndBadSig(t *testing.T) {
	priv, other := mkkey(t), mkkey(t)
	a := newApp(t, pubhex(priv))

	raw := mktx(t, other, "put", "alice", "factotum", 1, 1, []byte("x"))
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeDevice {
		t.Fatalf("unknown device: code %d log %s", r.Code, r.Log)
	}

	// Enroll the device but corrupt the signature.
	bad := mktx(t, priv, "put", "alice", "factotum", 1, 1, []byte("x"))
	var tx Tx
	if err := json.Unmarshal(bad, &tx); err != nil {
		t.Fatal(err)
	}
	tx.Blob = base64.StdEncoding.EncodeToString([]byte("tampered"))
	raw, _ = json.Marshal(&tx)
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeSignature {
		t.Fatalf("tampered blob: code %d log %s", r.Code, r.Log)
	}
	if r := a.CheckTx(types.RequestCheckTx{Tx: []byte("{nope")}); r.Code != CodeBadFormat {
		t.Fatalf("garbage: code %d", r.Code)
	}
}

func TestInitChainDevices(t *testing.T) {
	priv := mkkey(t)
	a := newApp(t)
	raw := mktx(t, priv, "put", "alice", "factotum", 1, 1, []byte("x"))
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeDevice {
		t.Fatalf("before genesis: code %d", r.Code)
	}
	g, _ := json.Marshal(map[string][]string{"devices": {pubhex(priv)}})
	a.InitChain(types.RequestInitChain{AppStateBytes: g})
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeOK {
		t.Fatalf("after genesis: code %d log %s", r.Code, r.Log)
	}
}

func TestList(t *testing.T) {
	priv := mkkey(t)
	a := newApp(t, pubhex(priv))
	for _, name := range []string{"factotum", "notes"} {
		raw := mktx(t, priv, "put", "alice", name, 1, 1, []byte("blob-"+name))
		if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeOK {
			t.Fatalf("put %s: code %d", name, r.Code)
		}
	}
	q := a.Query(types.RequestQuery{Data: []byte("/list/alice")})
	var names []string
	if err := json.Unmarshal(q.Value, &names); err != nil || len(names) != 2 {
		t.Fatalf("list = %s err %v", q.Value, err)
	}
}
