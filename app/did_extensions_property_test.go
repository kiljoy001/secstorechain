package app_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/quick"

	"secstorechain/app"
)

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "did-extensions.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Property: a configured extension value round-trips byte-for-byte through the
// DID document JSON, without depending on map iteration order.
func TestPropertyExtensionRoundTrip(t *testing.T) {
	f := func(value string) bool {
		raw, err := json.Marshal(value)
		if err != nil {
			return false
		}
		doc := &app.DIDDocument{
			Context:  []string{app.DIDContext},
			ID:       app.DIDForID("property"),
			Epoch:    1,
			Revision: 1,
			Extensions: map[string]json.RawMessage{
				"x": raw,
			},
		}
		first, err := json.Marshal(doc)
		if err != nil {
			return false
		}
		var out app.DIDDocument
		if err := json.Unmarshal(first, &out); err != nil {
			return false
		}
		second, err := json.Marshal(&out)
		if err != nil {
			return false
		}
		return bytes.Equal(first, second) && bytes.Equal(out.Extensions["x"], raw)
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

// Property: two configurations with the same parsed meaning but different key
// order and whitespace hash identically.
func TestPropertyConfigHashIgnoresKeyOrder(t *testing.T) {
	f := func(maxBytes uint16, activation uint16) bool {
		if maxBytes == 0 {
			maxBytes = 1
		}
		if activation == 0 {
			activation = 1
		}
		first := fmt.Sprintf(
			`{"version":1,"activation_height":%d,"extensions":{"x":{"kind":"string","max_encoded_bytes":%d,"validator":"none"}}}`,
			activation, maxBytes)
		second := fmt.Sprintf(
			`{"extensions":{"x":{"validator":"none","max_encoded_bytes":%d,"kind":"string"}},"activation_height":%d,"version":1}`,
			maxBytes, activation)
		a, err := app.LoadDIDExtensions(writeTempConfig(t, first))
		if err != nil {
			return false
		}
		b, err := app.LoadDIDExtensions(writeTempConfig(t, second))
		if err != nil {
			return false
		}
		return a.Hash() == b.Hash()
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 50}); err != nil {
		t.Fatal(err)
	}
}

// FuzzDIDExtensionParse feeds arbitrary documents and configuration bytes
// through the parser. It must never panic: the result is a bounded error or a
// stored value. The seed is the JCS test credential.
func FuzzDIDExtensionParse(f *testing.F) {
	seed, err := os.ReadFile(filepath.Join("testdata", "jcs", "credential.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(seed))
	f.Add(`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	f.Fuzz(func(t *testing.T, input string) {
		var doc app.DIDDocument
		if err := json.Unmarshal([]byte(input), &doc); err == nil {
			if _, err := json.Marshal(&doc); err != nil {
				t.Fatalf("marshal after successful unmarshal: %v", err)
			}
		}
		// Arbitrary input may fail; it must fail with an error, not a panic.
		if _, err := app.JCSBytes(input); err != nil {
			_ = err
		}
		path := filepath.Join(t.TempDir(), "did-extensions.json")
		if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}
		if _, err := app.LoadDIDExtensions(path); err != nil {
			_ = err
		}
	})
}
