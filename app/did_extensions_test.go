package app_test

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tendermint/tendermint/abci/types"

	"secstorechain/app"
)

func newKey(t *testing.T) *app.HybridKeyPair {
	t.Helper()
	kp, err := app.GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func newDoc(t *testing.T, id string, kp *app.HybridKeyPair, serviceType, endpoint string) *app.DIDDocument {
	t.Helper()
	ed, ml := kp.PublicHex()
	did := app.DIDForID(id)
	return &app.DIDDocument{
		Context: []string{app.DIDContext},
		ID:      did,
		VerificationMethod: []app.DIDVerificationMethod{{
			ID:                  did + "#key-1",
			Type:                app.HybridVerificationMethodType,
			Controller:          did,
			PublicKeyHex:        ed,
			PublicKeyMLDSA65Hex: ml,
		}},
		Service: []app.DIDService{{
			ID:   did + "#svc",
			Type: serviceType,
			ServiceEndpoint: []string{
				"https://" + id + ".example/did",
				endpoint,
			},
		}},
		Epoch:    1,
		Revision: 1,
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "did-extensions.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadConfig(t *testing.T, body string) *app.DIDExtensions {
	t.Helper()
	cfg, err := app.LoadDIDExtensions(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func didTx(t *testing.T, kp *app.HybridKeyPair, op, id string, epoch, rev uint32, doc *app.DIDDocument) []byte {
	t.Helper()
	tx := &app.Tx{V: 2, Op: op, DID: app.DIDForID(id), Epoch: epoch, Revision: rev, Document: doc}
	if err := tx.SignHybrid(kp); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func checkDID(t *testing.T, a *app.Application, kp *app.HybridKeyPair, op, id string, epoch, rev uint32, doc *app.DIDDocument) (uint32, string) {
	t.Helper()
	resp := a.CheckTx(types.RequestCheckTx{Tx: didTx(t, kp, op, id, epoch, rev, doc)})
	return resp.Code, resp.Log
}

func deliverDID(t *testing.T, a *app.Application, kp *app.HybridKeyPair, op, id string, epoch, rev uint32, doc *app.DIDDocument) {
	t.Helper()
	raw := didTx(t, kp, op, id, epoch, rev, doc)
	if resp := a.CheckTx(types.RequestCheckTx{Tx: raw}); resp.Code != app.CodeOK {
		t.Fatalf("check %s: %d %s", id, resp.Code, resp.Log)
	}
	if resp := a.DeliverTx(types.RequestDeliverTx{Tx: raw}); resp.Code != app.CodeOK {
		t.Fatalf("deliver %s: %d %s", id, resp.Code, resp.Log)
	}
}

func queryDID(t *testing.T, a *app.Application, id string) *app.DIDDocument {
	t.Helper()
	resp := a.Query(types.RequestQuery{Path: "/did/" + id})
	if resp.Code != app.CodeOK {
		t.Fatalf("query %s: %d %s", id, resp.Code, resp.Log)
	}
	var doc app.DIDDocument
	if err := json.Unmarshal(resp.Value, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func stringExtension(value string) map[string]json.RawMessage {
	return map[string]json.RawMessage{"x": json.RawMessage(`"` + value + `"`)}
}

func TestLegacyModeDropsExtraMembers(t *testing.T) {
	if _, err := app.LoadDIDExtensions(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("loading a missing configuration must fail")
	}

	kp := newKey(t)
	withExtra := newDoc(t, "legacy-extra", kp, "SecStoreVault", "tcp://[200::1]:11111")
	withExtra.Extensions = map[string]json.RawMessage{"x": json.RawMessage(`{"a":1}`)}

	a, err := app.New("")
	if err != nil {
		t.Fatal(err)
	}
	deliverDID(t, a, kp, "did_put", "legacy-extra", 1, 1, withExtra)
	stored := queryDID(t, a, "legacy-extra")
	if len(stored.Extensions) != 0 {
		t.Fatalf("legacy mode kept a non-core member: %v", stored.Extensions)
	}

	// The app hash must be the same as a document that never had the member.
	b, err := app.New("")
	if err != nil {
		t.Fatal(err)
	}
	plain := newDoc(t, "legacy-extra", kp, "SecStoreVault", "tcp://[200::1]:11111")
	deliverDID(t, b, kp, "did_put", "legacy-extra", 1, 1, plain)
	if !bytes.Equal(a.Commit().Data, b.Commit().Data) {
		t.Fatal("legacy mode changed the app hash for a dropped member")
	}
}

func TestConfiguredExtensionIsInertBeforeActivation(t *testing.T) {
	cfg := loadConfig(t, `{"version":1,"activation_height":2,"extensions":{"x":{"kind":"string","max_encoded_bytes":32,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	kp := newKey(t)

	a.Commit() // height 1
	pre := newDoc(t, "pre", kp, "SecStoreVault", "tcp://[200::1]:11111")
	pre.Extensions = stringExtension("hello")
	deliverDID(t, a, kp, "did_put", "pre", 1, 1, pre)
	if got := queryDID(t, a, "pre"); len(got.Extensions) != 0 {
		t.Fatalf("pre-activation member was kept: %v", got.Extensions)
	}

	a.Commit() // height 2
	post := newDoc(t, "post", kp, "SecStoreVault", "tcp://[200::1]:11111")
	post.Extensions = stringExtension("hello")
	deliverDID(t, a, kp, "did_put", "post", 1, 1, post)
	got := queryDID(t, a, "post")
	if string(got.Extensions["x"]) != `"hello"` {
		t.Fatalf("post-activation member was not kept: %v", got.Extensions)
	}
}

func TestUnknownExtensionIsRejectedAfterActivation(t *testing.T) {
	cfg := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":32,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit()
	kp := newKey(t)
	doc := newDoc(t, "unknown", kp, "SecStoreVault", "tcp://[200::1]:11111")
	doc.Extensions = map[string]json.RawMessage{"y": json.RawMessage(`"hello"`)}
	code, log := checkDID(t, a, kp, "did_put", "unknown", 1, 1, doc)
	if code != app.CodeBadFormat {
		t.Fatalf("code = %d, want %d (%s)", code, app.CodeBadFormat, log)
	}
	if !strings.Contains(log, "y") {
		t.Fatalf("error does not name the member: %q", log)
	}
}

func TestExtensionKindAndBounds(t *testing.T) {
	cfg := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit()
	kp := newKey(t)

	ok := newDoc(t, "kind-ok", kp, "SecStoreVault", "tcp://[200::1]:11111")
	ok.Extensions = stringExtension("hello")
	if code, log := checkDID(t, a, kp, "did_put", "kind-ok", 1, 1, ok); code != app.CodeOK {
		t.Fatalf("valid string rejected: %d %s", code, log)
	}

	wrongKind := newDoc(t, "kind-wrong", kp, "SecStoreVault", "tcp://[200::1]:11111")
	wrongKind.Extensions = map[string]json.RawMessage{"x": json.RawMessage(`{"a":1}`)}
	if code, _ := checkDID(t, a, kp, "did_put", "kind-wrong", 1, 1, wrongKind); code != app.CodeBadFormat {
		t.Fatalf("wrong kind code = %d", code)
	}

	tooLong := newDoc(t, "kind-long", kp, "SecStoreVault", "tcp://[200::1]:11111")
	tooLong.Extensions = stringExtension("toolongvalue")
	if code, _ := checkDID(t, a, kp, "did_put", "kind-long", 1, 1, tooLong); code != app.CodeBadFormat {
		t.Fatalf("oversized value code = %d", code)
	}
}

func TestConfigHashIsCanonicalAndCoversActivation(t *testing.T) {
	one := loadConfig(t, `{"version":1,"activation_height":10,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	two := loadConfig(t, `{
		"extensions": {"x": {"validator": "none", "max_encoded_bytes": 8, "kind": "string"}},
		"activation_height": 10,
		"version": 1
	}`)
	if one.Hash() != two.Hash() {
		t.Fatalf("hash depends on file layout: %s vs %s", one.Hash(), two.Hash())
	}
	three := loadConfig(t, `{"version":1,"activation_height":11,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	if one.Hash() == three.Hash() {
		t.Fatal("hash does not cover activation_height")
	}
	four := loadConfig(t, `{"version":1,"activation_height":10,"extensions":{"x":{"kind":"string","max_encoded_bytes":9,"validator":"none"}}}`)
	if one.Hash() == four.Hash() {
		t.Fatal("hash does not cover the extension rule")
	}
}

func TestInfoReportsConfigHash(t *testing.T) {
	cfg := loadConfig(t, `{"version":1,"activation_height":7,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(a.Info(types.RequestInfo{}).Data), &data); err != nil {
		t.Fatal(err)
	}
	if data["did_extensions_hash"] != cfg.Hash() {
		t.Fatalf("Info hash = %v, want %s", data["did_extensions_hash"], cfg.Hash())
	}
	if data["did_extensions_activation"] != float64(cfg.ActivationHeight) {
		t.Fatalf("Info activation = %v, want %d", data["did_extensions_activation"], cfg.ActivationHeight)
	}
}

func TestAppHashCoversConfigAtActivation(t *testing.T) {
	one := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	two := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":9,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", one)
	if err != nil {
		t.Fatal(err)
	}
	b, err := app.NewWithDIDExtensions("", two)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Commit().Data, b.Commit().Data) {
		t.Fatal("different configurations produced the same app hash at activation")
	}
}

// --- credentials validator -------------------------------------------------

func credentialSubject(subjectID, address string) map[string]any {
	return map[string]any{
		"id":      app.DIDForID(subjectID),
		"address": address,
	}
}

func signedCredential(t *testing.T, owner *app.HybridKeyPair, issuerID, subjectID, address string, mutate func(map[string]any)) map[string]any {
	t.Helper()
	cred := map[string]any{
		"@context":          []string{"https://www.w3.org/2018/credentials/v1"},
		"id":                "urn:uuid:1e6a3b1e-5a6e-4f3e-9d3f-0b1a2c3d4e5f",
		"type":              []string{"VerifiableCredential", "FogSiloMembershipCredential"},
		"issuer":            app.DIDForID(issuerID),
		"issuanceDate":      "2026-12-10T00:00:00Z",
		"credentialSubject": credentialSubject(subjectID, address),
	}
	if mutate != nil {
		mutate(cred)
	}
	unsigned := make(map[string]any, len(cred))
	for k, v := range cred {
		if k != "proof" {
			unsigned[k] = v
		}
	}
	payload, err := app.JCSBytes(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	edSig, mlSig, err := owner.HybridSign(payload)
	if err != nil {
		t.Fatal(err)
	}
	cred["proof"] = map[string]any{
		"type":               app.HybridVerificationMethodType,
		"verificationMethod": app.DIDForID(issuerID) + "#key-1",
		"proofValue":         edSig,
		"proofValueMlDsa65":  mlSig,
		"proofPurpose":       "assertionMethod",
	}
	return cred
}

func credentialConfig(t *testing.T, maxItems int) *app.DIDExtensions {
	t.Helper()
	body := `{"version":1,"activation_height":1,"extensions":{
		"verifiableCredential":{"kind":"array","max_encoded_bytes":1048576,"max_array_items":` +
		strconv.Itoa(maxItems) + `,"validator":"credentials",
		"issuer_service_type":"FogClusterOwner","subject_service_type":"FogSilo9P","match_address":true}}}`
	return loadConfig(t, body)
}

func credentialApp(t *testing.T, maxItems int) (*app.Application, *app.HybridKeyPair, *app.HybridKeyPair) {
	t.Helper()
	cfg := credentialConfig(t, maxItems)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit()
	owner, subject := newKey(t), newKey(t)
	deliverDID(t, a, owner, "did_put", "owner", 1, 1, newDoc(t, "owner", owner, "FogClusterOwner", "tcp://[200::2]:11111"))
	deliverDID(t, a, subject, "did_put", "silo", 1, 1, newDoc(t, "silo", subject, "FogSilo9P", "tcp://[200::1]:11111"))
	return a, owner, subject
}

func ownerWithCredential(t *testing.T, owner *app.HybridKeyPair, cred map[string]any) *app.DIDDocument {
	t.Helper()
	doc := newDoc(t, "owner", owner, "FogClusterOwner", "tcp://[200::2]:11111")
	doc.Epoch, doc.Revision = 2, 2
	doc.Extensions = map[string]json.RawMessage{"verifiableCredential": mustJSON(t, []any{cred})}
	return doc
}

func TestCredentialsValidatorAcceptsAdmission(t *testing.T) {
	a, owner, _ := credentialApp(t, 4)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", nil)
	if code, log := checkDID(t, a, owner, "did_put", "owner", 2, 2, ownerWithCredential(t, owner, cred)); code != app.CodeOK {
		t.Fatalf("valid credential rejected: %d %s", code, log)
	}
}

func TestCredentialsValidatorRejectsBadProof(t *testing.T) {
	a, owner, _ := credentialApp(t, 4)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", func(c map[string]any) {
		c["credentialSubject"].(map[string]any)["address"] = "tcp://[200::1]:11112"
	})
	if code, _ := checkDID(t, a, owner, "did_put", "owner", 2, 2, ownerWithCredential(t, owner, cred)); code != app.CodeBadFormat {
		t.Fatalf("tampered credential code = %d", code)
	}
}

func TestCredentialsValidatorRejectsMissingIssuerService(t *testing.T) {
	a, owner, _ := credentialApp(t, 4)
	// Replace the owner document with one that has no FogClusterOwner entry.
	replaced := newDoc(t, "owner", owner, "SecStoreVault", "tcp://[200::2]:11111")
	replaced.Epoch, replaced.Revision = 2, 2
	deliverDID(t, a, owner, "did_put", "owner", 2, 2, replaced)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", nil)
	doc := newDoc(t, "owner", owner, "SecStoreVault", "tcp://[200::2]:11111")
	doc.Epoch, doc.Revision = 3, 3
	doc.Extensions = map[string]json.RawMessage{"verifiableCredential": mustJSON(t, []any{cred})}
	if code, _ := checkDID(t, a, owner, "did_put", "owner", 3, 3, doc); code != app.CodeBadFormat {
		t.Fatalf("missing issuer service code = %d", code)
	}
}

func TestCredentialsValidatorRejectsRevokedSubject(t *testing.T) {
	a, owner, subject := credentialApp(t, 4)
	deliverDID(t, a, subject, "did_revoke", "silo", 2, 2, nil)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", nil)
	if code, _ := checkDID(t, a, owner, "did_put", "owner", 2, 2, ownerWithCredential(t, owner, cred)); code != app.CodeBadFormat {
		t.Fatalf("revoked subject code = %d", code)
	}
}

func TestCredentialsValidatorRejectsAddressMismatch(t *testing.T) {
	a, owner, _ := credentialApp(t, 4)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11112", nil)
	if code, _ := checkDID(t, a, owner, "did_put", "owner", 2, 2, ownerWithCredential(t, owner, cred)); code != app.CodeBadFormat {
		t.Fatalf("address mismatch code = %d", code)
	}
}

func TestCredentialsValidatorAcceptsMaxExactInteger(t *testing.T) {
	a, owner, _ := credentialApp(t, 4)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", func(c map[string]any) {
		c["credentialSubject"].(map[string]any)["generation"] = int64(1<<53 - 1)
	})
	if code, log := checkDID(t, a, owner, "did_put", "owner", 2, 2, ownerWithCredential(t, owner, cred)); code != app.CodeOK {
		t.Fatalf("2^53-1 rejected: %d %s", code, log)
	}
}

func TestCredentialsValidatorRejectsOutOfRangeNumber(t *testing.T) {
	a, owner, _ := credentialApp(t, 4)
	cred := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", nil)
	// 2^53+1 is not exactly representable as a JCS double; it must be a string.
	cred["credentialSubject"].(map[string]any)["generation"] = json.Number("9007199254740993")
	code, log := checkDID(t, a, owner, "did_put", "owner", 2, 2, ownerWithCredential(t, owner, cred))
	if code != app.CodeBadFormat {
		t.Fatalf("out-of-range number code = %d", code)
	}
	if !strings.Contains(log, "2^53") {
		t.Fatalf("error does not explain the integer bound: %q", log)
	}
}

func TestCredentialsValidatorRejectsTooManyItems(t *testing.T) {
	a, owner, _ := credentialApp(t, 1)
	first := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", nil)
	second := signedCredential(t, owner, "owner", "silo", "tcp://[200::1]:11111", func(c map[string]any) {
		c["id"] = "urn:uuid:2"
	})
	doc := newDoc(t, "owner", owner, "FogClusterOwner", "tcp://[200::2]:11111")
	doc.Epoch, doc.Revision = 2, 2
	doc.Extensions = map[string]json.RawMessage{"verifiableCredential": mustJSON(t, []any{first, second})}
	if code, _ := checkDID(t, a, owner, "did_put", "owner", 2, 2, doc); code != app.CodeBadFormat {
		t.Fatalf("too many items code = %d", code)
	}
}

// --- JCS cross-language vector --------------------------------------------

func TestJCSFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "jcs", "credential.json"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "jcs", "canonical.json"))
	if err != nil {
		t.Fatal(err)
	}
	var credential any
	if err := json.Unmarshal(raw, &credential); err != nil {
		t.Fatal(err)
	}
	got, err := app.JCSBytes(credential)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("JCS bytes differ:\n got %s\nwant %s", got, want)
	}
	sum := sha512.Sum384(got)
	wantSum, err := os.ReadFile(filepath.Join("testdata", "jcs", "sha384.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if gotSum := hex.EncodeToString(sum[:]); gotSum != strings.TrimSpace(string(wantSum)) {
		t.Fatalf("SHA-384 = %s, want %s", gotSum, strings.TrimSpace(string(wantSum)))
	}
}
