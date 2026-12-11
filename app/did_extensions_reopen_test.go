package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tendermint/tendermint/abci/types"
)

func reopenConfig(t *testing.T, body string) *DIDExtensions {
	t.Helper()
	path := filepath.Join(t.TempDir(), "did-extensions.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadDIDExtensions(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestFailClosedReopen(t *testing.T) {
	cfgA := reopenConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	cfgB := reopenConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":9,"validator":"none"}}}`)

	dir := t.TempDir()
	a, err := NewWithDIDExtensions(dir, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit() // height 1, configuration hash A recorded
	if err := a.db.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := NewWithDIDExtensions(dir, cfgB); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("different config did not fail closed: %v", err)
	}
	if _, err := New(dir); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing config did not fail closed: %v", err)
	}
	a2, err := NewWithDIDExtensions(dir, cfgA)
	if err != nil {
		t.Fatalf("matching config did not reopen: %v", err)
	}
	if err := a2.db.Close(); err != nil {
		t.Fatal(err)
	}

	// A state at/after activation with no recorded configuration hash is not
	// "configuration required": the node has a configuration, the state is the
	// one that is wrong.
	dir2 := t.TempDir()
	b, err := New(dir2)
	if err != nil {
		t.Fatal(err)
	}
	b.Commit() // height 1, no configuration hash
	if err := b.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithDIDExtensions(dir2, cfgA); err == nil || strings.Contains(err.Error(), "required") {
		t.Fatalf("misleading required message for a state without a hash: %v", err)
	}
}

func TestExtensionInvalidJSON(t *testing.T) {
	cfg := reopenConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	a, err := NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	doc := &DIDDocument{Extensions: map[string]json.RawMessage{"x": json.RawMessage(`{`)}}
	if err := a.validateExtensions(doc); err == nil {
		t.Fatal("invalid extension JSON was accepted")
	}
}

func TestCanonicalExtensionsShape(t *testing.T) {
	cfg := &DIDExtensions{Version: 1, ActivationHeight: 1, Extensions: map[string]ExtensionRule{
		"a": {Kind: "array", MaxEncodedBytes: 1, MaxArrayItems: 2, Validator: "none"},
		"s": {Kind: "string", MaxEncodedBytes: 1, Validator: "none"},
		"c": {Kind: "array", MaxEncodedBytes: 1, MaxArrayItems: 2, Validator: "credentials", IssuerServiceType: "I", SubjectServiceType: "S", MatchAddress: true},
		"d": {Kind: "array", MaxEncodedBytes: 1, MaxArrayItems: 2, Validator: "credentials", IssuerServiceType: "I"},
	}}
	m := cfg.canonicalExtensions()
	if got := m["a"].(map[string]any)["max_array_items"]; got != 2 {
		t.Fatalf("array max_array_items = %v", got)
	}
	if _, ok := m["s"].(map[string]any)["max_array_items"]; ok {
		t.Fatal("non-array got max_array_items")
	}
	if got := m["c"].(map[string]any)["subject_service_type"]; got != "S" {
		t.Fatalf("subject_service_type = %v", got)
	}
	if got := m["c"].(map[string]any)["match_address"]; got != true {
		t.Fatalf("match_address = %v", got)
	}
	if _, ok := m["d"].(map[string]any)["subject_service_type"]; ok {
		t.Fatal("empty subject_service_type was included")
	}
	if _, ok := m["d"].(map[string]any)["match_address"]; ok {
		t.Fatal("false match_address was included")
	}
}

func TestDecodeJSON(t *testing.T) {
	var value any
	if err := decodeJSON([]byte(`{`), &value); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
	if err := decodeJSON([]byte(`1`), &value); err != nil {
		t.Fatal(err)
	}
	if n, ok := value.(json.Number); !ok || string(n) != "1" {
		t.Fatalf("number was not kept as json.Number: %T %v", value, value)
	}
}

func TestCheckCredentialNumbersDirect(t *testing.T) {
	const max = int64(1<<53 - 1)
	for _, value := range []any{int64(max), int64(-max), float64(max), float64(-max), map[string]any{"n": int64(max)}, map[string]any{"n": int64(-max)}, []any{int64(max)}, []any{float64(-max)}} {
		if err := checkCredentialNumbers(value, 0); err != nil {
			t.Fatalf("accepted bound rejected: %v", err)
		}
	}
	for _, value := range []any{int64(max + 1), int64(-max - 1), float64(max + 1), float64(-max - 1), map[string]any{"n": int64(max + 1)}, []any{float64(max + 1)}} {
		if err := checkCredentialNumbers(value, 0); err == nil {
			t.Fatalf("out-of-range value accepted: %v", value)
		}
	}
}

func TestLessUTF16(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"a", "ab", true},
		{"ab", "a", false},
		{"a", "a", false},
		{"", "a", true},
		{"a", "", false},
		{"😀", "￿", true},
		{"￿", "😀", false},
	}
	for _, tc := range cases {
		if got := lessUTF16(tc.a, tc.b); got != tc.want {
			t.Fatalf("lessUTF16(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestInitChainRecordsExtensionHash(t *testing.T) {
	cfg := reopenConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	a, err := NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.InitChain(types.RequestInitChain{})
	if a.state.DIDExtensionsHash != cfg.Hash() || a.state.DIDExtensionsActivation != 1 {
		t.Fatalf("InitChain did not record the configuration: %q/%d", a.state.DIDExtensionsHash, a.state.DIDExtensionsActivation)
	}

	future := reopenConfig(t, `{"version":1,"activation_height":2,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	b, err := NewWithDIDExtensions("", future)
	if err != nil {
		t.Fatal(err)
	}
	b.InitChain(types.RequestInitChain{})
	if b.state.DIDExtensionsHash != "" || b.state.DIDExtensionsActivation != 0 {
		t.Fatal("InitChain recorded a future configuration")
	}
}
