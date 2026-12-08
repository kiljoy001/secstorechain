package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/tendermint/tendermint/abci/types"
)

func mustHybridKeyPair(t *testing.T) *HybridKeyPair {
	t.Helper()
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func testDIDDocument(t *testing.T, id string, kp *HybridKeyPair, epoch, rev uint32) *DIDDocument {
	t.Helper()
	edPub, mlPub := kp.PublicHex()
	did := DIDForID(id)
	return &DIDDocument{
		Context: []string{DIDContext},
		ID:      did,
		AlsoKnownAs: []string{
			"acct:" + id + "@mastodon.eu",
			"did:plc:" + id,
			"@" + id + ":matrix.eu",
		},
		VerificationMethod: []DIDVerificationMethod{{
			ID:                  did + "#key-1",
			Type:                HybridVerificationMethodType,
			Controller:          did,
			PublicKeyHex:        edPub,
			PublicKeyMLDSA65Hex: mlPub,
		}},
		Authentication:  []string{did + "#key-1"},
		AssertionMethod: []string{did + "#key-1"},
		Service: []DIDService{{
			ID:   did + "#vault",
			Type: "SecStoreVault",
			ServiceEndpoint: []string{
				"https://" + id + ".example/did",
				"http://[200::1]/did",
			},
		}},
		Epoch:    epoch,
		Revision: rev,
	}
}

func marshalTx(t *testing.T, tx *Tx) []byte {
	t.Helper()
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signDIDTx(t *testing.T, kp *HybridKeyPair, op, id string, epoch, rev uint32, doc *DIDDocument) []byte {
	t.Helper()
	tx := &Tx{V: 2, Op: op, DID: DIDForID(id), Epoch: epoch, Revision: rev, Document: doc}
	if err := tx.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	return marshalTx(t, tx)
}

func signHybridPutTx(t *testing.T, kp *HybridKeyPair, user, name string, epoch, rev uint32, blob []byte) []byte {
	t.Helper()
	tx := &Tx{
		V: 2, Op: "put", User: user, Name: name,
		Epoch: epoch, Revision: rev,
		Digest: blobHash(blob),
		Blob:   base64.StdEncoding.EncodeToString(blob),
	}
	if err := tx.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	return marshalTx(t, tx)
}

func checkOK(t *testing.T, a *Application, raw []byte) {
	t.Helper()
	if r := a.CheckTx(types.RequestCheckTx{Tx: raw}); r.Code != CodeOK {
		t.Fatalf("CheckTx: code %d log %s", r.Code, r.Log)
	}
}

func deliverOK(t *testing.T, a *Application, raw []byte) {
	t.Helper()
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != CodeOK {
		t.Fatalf("DeliverTx: code %d log %s", r.Code, r.Log)
	}
}

func checkCode(t *testing.T, a *Application, raw []byte, want uint32, what string) {
	t.Helper()
	if r := a.CheckTx(types.RequestCheckTx{Tx: raw}); r.Code != want {
		t.Fatalf("%s CheckTx: code %d want %d log %s", what, r.Code, want, r.Log)
	}
}

func deliverCode(t *testing.T, a *Application, raw []byte, want uint32, what string) {
	t.Helper()
	if r := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); r.Code != want {
		t.Fatalf("%s DeliverTx: code %d want %d log %s", what, r.Code, want, r.Log)
	}
}

func queryDID(t *testing.T, a *Application, id string) *DIDDocument {
	t.Helper()
	q := a.Query(types.RequestQuery{Data: []byte("/did/" + id)})
	if q.Code != CodeOK {
		t.Fatalf("query %s: code %d log %s", id, q.Code, q.Log)
	}
	if q.Log != DIDContentType {
		t.Fatalf("query %s content type = %q", id, q.Log)
	}
	var doc DIDDocument
	if err := json.Unmarshal(q.Value, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

func cloneDIDDocument(t *testing.T, doc *DIDDocument) *DIDDocument {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out DIDDocument
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestHybridSignatureAndKEM(t *testing.T) {
	kp := mustHybridKeyPair(t)
	edPub, mlPub := kp.PublicHex()
	if edPub == "" || mlPub == "" {
		t.Fatal("empty public key hex")
	}

	edPrivHex, mlPrivHex := kp.PrivateHex()
	kp2, err := HybridKeyPairFromPrivateHex(edPrivHex, mlPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	edPub2, mlPub2 := kp2.PublicHex()
	if edPub2 != edPub || mlPub2 != mlPub {
		t.Fatal("hex keypair roundtrip changed public keys")
	}

	edPrivB64, mlPrivB64 := kp.PrivateBase64()
	kp3, err := HybridKeyPairFromPrivateBase64(edPrivB64, mlPrivB64)
	if err != nil {
		t.Fatal(err)
	}
	edPub3, mlPub3 := kp3.PublicHex()
	if edPub3 != edPub || mlPub3 != mlPub {
		t.Fatal("base64 keypair roundtrip changed public keys")
	}

	payload := []byte("hybrid payload")
	edSig, mlSig, err := kp.HybridSign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := HybridVerify(edPub, mlPub, payload, edSig, mlSig); err != nil {
		t.Fatalf("valid hybrid signature rejected: %v", err)
	}
	if err := HybridVerify(edPub, mlPub, []byte("other"), edSig, mlSig); err == nil {
		t.Fatal("signature accepted for different payload")
	}

	other := mustHybridKeyPair(t)
	otherEd, otherML := other.PublicHex()
	if err := HybridVerify(otherEd, mlPub, payload, edSig, mlSig); err == nil {
		t.Fatal("Ed25519 key substitution accepted")
	}
	if err := HybridVerify(edPub, otherML, payload, edSig, mlSig); err == nil {
		t.Fatal("ML-DSA-65 key substitution accepted")
	}

	kem, err := GenerateHybridKEMKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	xPub, mlkemPub := kem.PublicHex()
	dek := []byte("0123456789abcdef0123456789abcdef")
	env, err := HybridKEMWrap(xPub, mlkemPub, dek)
	if err != nil {
		t.Fatal(err)
	}
	if env.V != hybridKEMVersion {
		t.Fatalf("envelope version = %d", env.V)
	}
	got, err := HybridKEMUnwrap(kem, env)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatalf("unwrapped key = %x", got)
	}

	otherKEM, err := GenerateHybridKEMKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := HybridKEMUnwrap(otherKEM, env); err == nil {
		t.Fatal("KEM unwrap with wrong key succeeded")
	}
	bad := *env
	bad.Wrapped = base64.StdEncoding.EncodeToString([]byte("tampered"))
	if _, err := HybridKEMUnwrap(kem, &bad); err == nil {
		t.Fatal("tampered KEM envelope accepted")
	}

	xPrivHex, mlkemPrivHex := kem.PrivateHex()
	kem2, err := HybridKEMKeyPairFromPrivateHex(xPrivHex, mlkemPrivHex)
	if err != nil {
		t.Fatal(err)
	}
	xPub2, mlkemPub2 := kem2.PublicHex()
	if xPub2 != xPub || mlkemPub2 != mlkemPub {
		t.Fatal("KEM private key roundtrip changed public keys")
	}
}

func TestDIDPutAndQuery(t *testing.T) {
	a := newApp(t)
	kp := mustHybridKeyPair(t)
	doc := testDIDDocument(t, "alice", kp, 1, 1)
	raw := signDIDTx(t, kp, "did_put", "alice", 1, 1, doc)

	checkOK(t, a, raw)
	deliverOK(t, a, raw)
	a.Commit()

	got := queryDID(t, a, "alice")
	if got.ID != DIDForID("alice") {
		t.Fatalf("id = %s", got.ID)
	}
	if got.Epoch != 1 || got.Revision != 1 || got.Revoked {
		t.Fatalf("version/revocation = %d/%d/%v", got.Epoch, got.Revision, got.Revoked)
	}
	edPub, mlPub := kp.PublicHex()
	if len(got.VerificationMethod) != 1 {
		t.Fatalf("verification methods = %d", len(got.VerificationMethod))
	}
	vm := got.VerificationMethod[0]
	if vm.PublicKeyHex != edPub || vm.PublicKeyMLDSA65Hex != mlPub {
		t.Fatal("query did not return hybrid verification keys")
	}
	if len(got.AlsoKnownAs) != 3 {
		t.Fatalf("alsoKnownAs = %v", got.AlsoKnownAs)
	}
	if len(got.Service) != 1 || len(got.Service[0].ServiceEndpoint) != 2 {
		t.Fatalf("service = %+v", got.Service)
	}
	if got.Service[0].ServiceEndpoint[0] != "https://alice.example/did" ||
		got.Service[0].ServiceEndpoint[1] != "http://[200::1]/did" {
		t.Fatalf("endpoints = %v", got.Service[0].ServiceEndpoint)
	}

	// The query also accepts the full DID form.
	q := a.Query(types.RequestQuery{Data: []byte("/did/did:9mint:alice")})
	if q.Code != CodeOK {
		t.Fatalf("full did query: code %d log %s", q.Code, q.Log)
	}
	if string(q.Key) != DIDForID("alice") {
		t.Fatalf("query key = %s", q.Key)
	}

	// Unknown DID and malformed id are rejected.
	if q := a.Query(types.RequestQuery{Data: []byte("/did/bob")}); q.Code == CodeOK {
		t.Fatal("unknown DID query succeeded")
	}
	if q := a.Query(types.RequestQuery{Data: []byte("/did/../etc")}); q.Code == CodeOK {
		t.Fatal("malformed DID query succeeded")
	}
}

func TestDIDRotateRejectsOldKey(t *testing.T) {
	a := newApp(t)
	oldKP := mustHybridKeyPair(t)
	newKP := mustHybridKeyPair(t)
	thirdKP := mustHybridKeyPair(t)

	deliverOK(t, a, signDIDTx(t, oldKP, "did_put", "alice", 1, 1,
		testDIDDocument(t, "alice", oldKP, 1, 1)))

	// A not-yet-authorized new key cannot rotate the DID by itself.
	newBefore := signDIDTx(t, newKP, "did_rotate", "alice", 2, 1,
		testDIDDocument(t, "alice", newKP, 2, 1))
	checkCode(t, a, newBefore, CodeDevice, "unauthorized rotate")
	deliverCode(t, a, newBefore, CodeDevice, "unauthorized rotate")

	// The current key rotates to the new keypair.
	rotate := signDIDTx(t, oldKP, "did_rotate", "alice", 2, 1,
		testDIDDocument(t, "alice", newKP, 2, 1))
	checkOK(t, a, rotate)
	deliverOK(t, a, rotate)

	got := queryDID(t, a, "alice")
	edNew, mlNew := newKP.PublicHex()
	if got.VerificationMethod[0].PublicKeyHex != edNew ||
		got.VerificationMethod[0].PublicKeyMLDSA65Hex != mlNew {
		t.Fatal("rotation did not install the new hybrid key")
	}

	// The old key is no longer authorized for any DID operation.
	oldPut := signDIDTx(t, oldKP, "did_put", "alice", 2, 2,
		testDIDDocument(t, "alice", oldKP, 2, 2))
	checkCode(t, a, oldPut, CodeDevice, "old key put")
	deliverCode(t, a, oldPut, CodeDevice, "old key put")

	oldRotate := signDIDTx(t, oldKP, "did_rotate", "alice", 2, 2,
		testDIDDocument(t, "alice", thirdKP, 2, 2))
	checkCode(t, a, oldRotate, CodeDevice, "old key rotate")
	deliverCode(t, a, oldRotate, CodeDevice, "old key rotate")

	oldRevoke := signDIDTx(t, oldKP, "did_revoke", "alice", 2, 2, nil)
	checkCode(t, a, oldRevoke, CodeDevice, "old key revoke")
	deliverCode(t, a, oldRevoke, CodeDevice, "old key revoke")

	// The new key is accepted for a normal document update.
	newPut := signDIDTx(t, newKP, "did_put", "alice", 2, 2,
		testDIDDocument(t, "alice", newKP, 2, 2))
	checkOK(t, a, newPut)
	deliverOK(t, a, newPut)

	// And it can rotate again; the previous new key is then rejected.
	rotate2 := signDIDTx(t, newKP, "did_rotate", "alice", 3, 1,
		testDIDDocument(t, "alice", thirdKP, 3, 1))
	checkOK(t, a, rotate2)
	deliverOK(t, a, rotate2)

	staleNew := signDIDTx(t, newKP, "did_put", "alice", 3, 2,
		testDIDDocument(t, "alice", newKP, 3, 2))
	checkCode(t, a, staleNew, CodeDevice, "rotated-away key")
	deliverCode(t, a, staleNew, CodeDevice, "rotated-away key")
}

func TestDIDRevoke(t *testing.T) {
	a := newApp(t)
	kp := mustHybridKeyPair(t)
	newKP := mustHybridKeyPair(t)

	deliverOK(t, a, signDIDTx(t, kp, "did_put", "alice", 1, 1,
		testDIDDocument(t, "alice", kp, 1, 1)))

	revoke := signDIDTx(t, kp, "did_revoke", "alice", 1, 2, nil)
	checkOK(t, a, revoke)
	deliverOK(t, a, revoke)
	a.Commit()

	got := queryDID(t, a, "alice")
	if !got.Revoked {
		t.Fatal("revoked flag not set")
	}
	if got.Epoch != 1 || got.Revision != 2 {
		t.Fatalf("revoked version = %d/%d", got.Epoch, got.Revision)
	}

	put := signDIDTx(t, kp, "did_put", "alice", 1, 3,
		testDIDDocument(t, "alice", kp, 1, 3))
	checkCode(t, a, put, CodeRevoked, "put after revoke")
	deliverCode(t, a, put, CodeRevoked, "put after revoke")

	rotate := signDIDTx(t, kp, "did_rotate", "alice", 2, 1,
		testDIDDocument(t, "alice", newKP, 2, 1))
	checkCode(t, a, rotate, CodeRevoked, "rotate after revoke")
	deliverCode(t, a, rotate, CodeRevoked, "rotate after revoke")

	again := signDIDTx(t, kp, "did_revoke", "alice", 1, 3, nil)
	checkCode(t, a, again, CodeRevoked, "second revoke")
	deliverCode(t, a, again, CodeRevoked, "second revoke")

	if got := queryDID(t, a, "alice"); !got.Revoked {
		t.Fatal("document became unrevoked")
	}
}

func TestDIDHybridSignatureBothRequired(t *testing.T) {
	a := newApp(t)
	kp := mustHybridKeyPair(t)
	tx := &Tx{V: 2, Op: "did_put", DID: DIDForID("alice"),
		Epoch: 1, Revision: 1, Document: testDIDDocument(t, "alice", kp, 1, 1)}
	if err := tx.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	good := marshalTx(t, tx)
	checkOK(t, a, good)

	// A valid Ed25519 signature with a valid ML-DSA-65 signature over a
	// different payload is still forged.
	edWrong, mlWrong, err := kp.HybridSign([]byte("different payload"))
	if err != nil {
		t.Fatal(err)
	}
	mlBad := *tx
	mlBad.SigMLDSA = mlWrong
	checkCode(t, a, marshalTx(t, &mlBad), CodeSignature, "ed25519-only forgery")
	deliverCode(t, a, marshalTx(t, &mlBad), CodeSignature, "ed25519-only forgery")

	edBad := *tx
	edBad.Sig = edWrong
	checkCode(t, a, marshalTx(t, &edBad), CodeSignature, "mldsa-only forgery")
	deliverCode(t, a, marshalTx(t, &edBad), CodeSignature, "mldsa-only forgery")

	// Dropping either half is a malformed hybrid envelope.
	missingML := *tx
	missingML.SigMLDSA = ""
	checkCode(t, a, marshalTx(t, &missingML), CodeBadFormat, "missing mldsa signature")

	missingEd := *tx
	missingEd.Sig = ""
	checkCode(t, a, marshalTx(t, &missingEd), CodeBadFormat, "missing ed25519 signature")

	// The untouched transaction still applies exactly once.
	deliverOK(t, a, good)
	deliverCode(t, a, good, CodeStale, "replayed did_put")
}

func TestDIDStaleCAS(t *testing.T) {
	a := newApp(t)
	kp := mustHybridKeyPair(t)
	newKP := mustHybridKeyPair(t)

	deliverOK(t, a, signDIDTx(t, kp, "did_put", "alice", 2, 2,
		testDIDDocument(t, "alice", kp, 2, 2)))

	same := signDIDTx(t, kp, "did_put", "alice", 2, 2,
		testDIDDocument(t, "alice", kp, 2, 2))
	checkCode(t, a, same, CodeStale, "same revision")
	deliverCode(t, a, same, CodeStale, "same revision")

	lower := signDIDTx(t, kp, "did_put", "alice", 2, 1,
		testDIDDocument(t, "alice", kp, 2, 1))
	checkCode(t, a, lower, CodeStale, "lower revision")
	deliverCode(t, a, lower, CodeStale, "lower revision")

	oldEpoch := signDIDTx(t, kp, "did_put", "alice", 1, 99,
		testDIDDocument(t, "alice", kp, 1, 99))
	checkCode(t, a, oldEpoch, CodeStale, "old epoch")
	deliverCode(t, a, oldEpoch, CodeStale, "old epoch")

	staleRotate := signDIDTx(t, kp, "did_rotate", "alice", 2, 2,
		testDIDDocument(t, "alice", newKP, 2, 2))
	checkCode(t, a, staleRotate, CodeStale, "stale rotate")
	deliverCode(t, a, staleRotate, CodeStale, "stale rotate")

	staleRevoke := signDIDTx(t, kp, "did_revoke", "alice", 2, 2, nil)
	checkCode(t, a, staleRevoke, CodeStale, "stale revoke")
	deliverCode(t, a, staleRevoke, CodeStale, "stale revoke")

	next := signDIDTx(t, kp, "did_put", "alice", 2, 3,
		testDIDDocument(t, "alice", kp, 2, 3))
	checkOK(t, a, next)
	deliverOK(t, a, next)

	// The previous revision is now stale forever.
	checkCode(t, a, same, CodeStale, "old revision after update")
}

func TestV2HybridPut(t *testing.T) {
	kp := mustHybridKeyPair(t)
	edPub, _ := kp.PublicHex()
	a := newApp(t, edPub)

	blob := []byte("SC2\x00hybrid ciphertext")
	raw := signHybridPutTx(t, kp, "alice", "factotum", 1, 1, blob)
	checkOK(t, a, raw)
	deliverOK(t, a, raw)
	a.Commit()

	q := a.Query(types.RequestQuery{Data: []byte("/blob/alice/factotum")})
	if q.Code != CodeOK {
		t.Fatalf("blob query: code %d log %s", q.Code, q.Log)
	}
	var rec Record
	if err := json.Unmarshal(q.Value, &rec); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(rec.Blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, blob) || rec.Epoch != 1 || rec.Revision != 1 {
		t.Fatalf("record = %+v", rec)
	}

	// Replays are stale in both ABCI paths.
	checkCode(t, a, raw, CodeStale, "v2 put replay")
	deliverCode(t, a, raw, CodeStale, "v2 put replay")

	// A valid Ed25519 half with a bad ML-DSA-65 half is rejected.
	var tx Tx
	if err := json.Unmarshal(raw, &tx); err != nil {
		t.Fatal(err)
	}
	_, mlWrong, err := kp.HybridSign([]byte("different"))
	if err != nil {
		t.Fatal(err)
	}
	bad := tx
	bad.SigMLDSA = mlWrong
	bad.Epoch = 1
	bad.Revision = 2
	checkCode(t, a, marshalTx(t, &bad), CodeSignature, "v2 put mldsa forgery")
	deliverCode(t, a, marshalTx(t, &bad), CodeSignature, "v2 put mldsa forgery")

	// An unenrolled hybrid device is rejected even with valid signatures.
	other := mustHybridKeyPair(t)
	otherRaw := signHybridPutTx(t, other, "alice", "factotum", 1, 2, blob)
	checkCode(t, a, otherRaw, CodeDevice, "v2 unenrolled device")
	deliverCode(t, a, otherRaw, CodeDevice, "v2 unenrolled device")

	// Version 2 also allows a hybrid-signed remove.
	rm := &Tx{
		V: 2, Op: "rm", User: "alice", Name: "factotum",
		Epoch: 1, Revision: 2, Digest: blobHash(nil),
	}
	if err := rm.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	raw = marshalTx(t, rm)
	checkOK(t, a, raw)
	deliverOK(t, a, raw)
	if q := a.Query(types.RequestQuery{Data: []byte("/blob/alice/factotum")}); q.Code == CodeOK {
		t.Fatal("blob still exists after v2 rm")
	}
}

func TestDIDDocumentValidation(t *testing.T) {
	kp := mustHybridKeyPair(t)
	good := testDIDDocument(t, "alice", kp, 1, 1)
	if err := good.Validate("alice", 1, 1); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*DIDDocument)
	}{
		{"wrong id", func(d *DIDDocument) { d.ID = DIDForID("bob") }},
		{"wrong epoch", func(d *DIDDocument) { d.Epoch = 2 }},
		{"wrong revision", func(d *DIDDocument) { d.Revision = 2 }},
		{"missing context", func(d *DIDDocument) { d.Context = nil }},
		{"missing w3c context", func(d *DIDDocument) { d.Context = []string{"https://example.com"} }},
		{"empty methods", func(d *DIDDocument) { d.VerificationMethod = nil }},
		{"bad method type", func(d *DIDDocument) { d.VerificationMethod[0].Type = "Ed25519VerificationKey2020" }},
		{"wrong controller", func(d *DIDDocument) { d.VerificationMethod[0].Controller = DIDForID("bob") }},
		{"missing ed key", func(d *DIDDocument) { d.VerificationMethod[0].PublicKeyHex = "" }},
		{"missing mldsa key", func(d *DIDDocument) { d.VerificationMethod[0].PublicKeyMLDSA65Hex = "" }},
		{"empty alsoKnownAs", func(d *DIDDocument) { d.AlsoKnownAs = []string{""} }},
		{"service no endpoints", func(d *DIDDocument) { d.Service[0].ServiceEndpoint = nil }},
		{"service not dual homed", func(d *DIDDocument) {
			d.Service[0].ServiceEndpoint = []string{"https://alice.example/did"}
		}},
		{"service bad url", func(d *DIDDocument) {
			d.Service[0].ServiceEndpoint = []string{"://bad", "http://[200::1]/did"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := cloneDIDDocument(t, good)
			tc.mutate(doc)
			if err := doc.Validate("alice", 1, 1); err == nil {
				t.Fatalf("%s: invalid document accepted", tc.name)
			}
		})
	}
}

func TestHybridDeviceBinding(t *testing.T) {
	kp := mustHybridKeyPair(t)
	other := mustHybridKeyPair(t)
	edPub, mlPub := kp.PublicHex()

	a, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.EnrollHybrid(edPub, mlPub); err != nil {
		t.Fatal(err)
	}
	if err := a.EnrollHybrid(edPub, "not-a-key"); err == nil {
		t.Fatal("EnrollHybrid accepted a malformed ML-DSA key")
	}

	blob := []byte("SC2\x00bound")
	raw := signHybridPutTx(t, kp, "alice", "factotum", 1, 1, blob)
	checkOK(t, a, raw)
	deliverOK(t, a, raw)

	// Same Ed25519 device key, attacker-chosen ML-DSA key: both
	// signatures are valid, but the ML-DSA key is not the bound one.
	mixed := &HybridKeyPair{
		Ed25519Public:  kp.Ed25519Public,
		Ed25519Private: kp.Ed25519Private,
		MLDSAPublic:    other.MLDSAPublic,
		MLDSAPrivate:   other.MLDSAPrivate,
	}
	raw = signHybridPutTx(t, mixed, "alice", "factotum", 1, 2, blob)
	checkCode(t, a, raw, CodeDevice, "bound mldsa mismatch")
	deliverCode(t, a, raw, CodeDevice, "bound mldsa mismatch")

	// Legacy Ed25519-only enrollment pins the ML-DSA key on first v2
	// use, then rejects a later substitution.
	b := newApp(t, edPub)
	first := signHybridPutTx(t, kp, "alice", "factotum", 1, 1, blob)
	checkOK(t, b, first)
	deliverOK(t, b, first)

	substitute := signHybridPutTx(t, mixed, "alice", "factotum", 1, 2, blob)
	checkCode(t, b, substitute, CodeDevice, "tofu mldsa mismatch")
	deliverCode(t, b, substitute, CodeDevice, "tofu mldsa mismatch")
}

func TestDIDRejectsForgedDocuments(t *testing.T) {
	a := newApp(t)
	signer := mustHybridKeyPair(t)
	other := mustHybridKeyPair(t)

	// The document names another keypair than the one that signed it.
	doc := testDIDDocument(t, "alice", other, 1, 1)
	raw := signDIDTx(t, signer, "did_put", "alice", 1, 1, doc)
	checkCode(t, a, raw, CodeDevice, "document key mismatch")
	deliverCode(t, a, raw, CodeDevice, "document key mismatch")

	// A document claiming to be revoked cannot be installed via did_put.
	revokedDoc := testDIDDocument(t, "alice", signer, 1, 1)
	revokedDoc.Revoked = true
	raw = signDIDTx(t, signer, "did_put", "alice", 1, 1, revokedDoc)
	checkCode(t, a, raw, CodeBadFormat, "revoked document put")

	// Unknown DID rotate/revoke are rejected.
	raw = signDIDTx(t, signer, "did_rotate", "nobody", 1, 1,
		testDIDDocument(t, "nobody", signer, 1, 1))
	checkCode(t, a, raw, CodeBadFormat, "rotate unknown")
	deliverCode(t, a, raw, CodeBadFormat, "rotate unknown")

	raw = signDIDTx(t, signer, "did_revoke", "nobody", 1, 1, nil)
	checkCode(t, a, raw, CodeBadFormat, "revoke unknown")
	deliverCode(t, a, raw, CodeBadFormat, "revoke unknown")

	// did_revoke with a document that is not marked revoked is rejected.
	deliverOK(t, a, signDIDTx(t, signer, "did_put", "alice", 1, 1,
		testDIDDocument(t, "alice", signer, 1, 1)))
	raw = signDIDTx(t, signer, "did_revoke", "alice", 1, 2,
		testDIDDocument(t, "alice", signer, 1, 2))
	checkCode(t, a, raw, CodeBadFormat, "revoke with non-revoked document")

	// A revoke document marked revoked is accepted.
	revokeDoc := testDIDDocument(t, "alice", signer, 1, 2)
	revokeDoc.Revoked = true
	raw = signDIDTx(t, signer, "did_revoke", "alice", 1, 2, revokeDoc)
	checkOK(t, a, raw)
	deliverOK(t, a, raw)
	if got := queryDID(t, a, "alice"); !got.Revoked {
		t.Fatal("revoke with document did not set revoked")
	}
}

func TestDIDCanonicalIDFallback(t *testing.T) {
	a := newApp(t)
	kp := mustHybridKeyPair(t)

	// did_put may omit Tx.DID and take the id from Document.ID.
	tx := &Tx{V: 2, Op: "did_put", Epoch: 1, Revision: 1,
		Document: testDIDDocument(t, "carol", kp, 1, 1)}
	if err := tx.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	if tx.DID != DIDForID("carol") {
		t.Fatalf("DID = %q", tx.DID)
	}
	raw := marshalTx(t, tx)
	checkOK(t, a, raw)
	deliverOK(t, a, raw)
	if got := queryDID(t, a, "carol"); got.ID != DIDForID("carol") {
		t.Fatalf("id = %s", got.ID)
	}

	// did_revoke may omit Tx.DID and take the id from User.
	revoke := &Tx{V: 2, Op: "did_revoke", User: "carol", Epoch: 1, Revision: 2}
	if err := revoke.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	if revoke.DID != DIDForID("carol") {
		t.Fatalf("revoke DID = %q", revoke.DID)
	}
	raw = marshalTx(t, revoke)
	checkOK(t, a, raw)
	deliverOK(t, a, raw)
	if got := queryDID(t, a, "carol"); !got.Revoked {
		t.Fatal("revoke via User fallback did not set revoked")
	}
}
