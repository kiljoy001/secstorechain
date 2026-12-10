package app_test

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"secstorechain/app"
)

func tryLoadConfig(t *testing.T, body string) (*app.DIDExtensions, error) {
	t.Helper()
	return app.LoadDIDExtensions(writeConfig(t, body))
}

func TestConfigValidation(t *testing.T) {
	const rule = `"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}`
	cases := []struct {
		name string
		body string
		ok   bool
	}{
		{"valid none", `{"version":1,"activation_height":1,"extensions":{` + rule + `}}`, true},
		{"empty extensions", `{"version":1,"activation_height":1}`, true},
		{"version 2", `{"version":2,"activation_height":1,"extensions":{` + rule + `}}`, false},
		{"activation zero", `{"version":1,"activation_height":0,"extensions":{` + rule + `}}`, false},
		{"activation negative", `{"version":1,"activation_height":-1,"extensions":{` + rule + `}}`, false},
		{"trailing data", `{"version":1,"activation_height":1,"extensions":{` + rule + `}}{}`, false},
		{"unknown top key", `{"version":1,"activation_height":1,"extra":1,"extensions":{` + rule + `}}`, false},
		{"unknown rule key", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none","extra":1}}}`, false},
		{"unknown kind", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"float","max_encoded_bytes":8,"validator":"none"}}}`, false},
		{"bytes zero", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":0,"validator":"none"}}}`, false},
		{"bytes negative", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":-1,"validator":"none"}}}`, false},
		{"array items zero", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":0,"validator":"none"}}}`, false},
		{"array items negative", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":-1,"validator":"none"}}}`, false},
		{"items on string", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"max_array_items":1,"validator":"none"}}}`, false},
		{"unknown validator", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"other"}}}`, false},
		{"none with issuer", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none","issuer_service_type":"FogClusterOwner"}}}`, false},
		{"none with subject", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none","subject_service_type":"FogSilo9P"}}}`, false},
		{"none with match", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none","match_address":true}}}`, false},
		{"credentials no issuer", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials"}}}`, false},
		{"match without subject", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials","issuer_service_type":"FogClusterOwner","match_address":true}}}`, false},
		{"valid credentials", `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials","issuer_service_type":"FogClusterOwner","subject_service_type":"FogSilo9P","match_address":true}}}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tryLoadConfig(t, tc.body)
			if tc.ok && err != nil {
				t.Fatalf("valid config rejected: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

func TestExtensionNameValidation(t *testing.T) {
	names := []string{
		"x", "A", "a1", "a_-", "a.b", "z", "Z", "aZ", "a9", "a0",
		"", "1a", "_a", ".a", "-a", "@x", "id", "@context",
		"ID", "iD", "Revision", "REVISION", "SERVICE", "Service",
		"AlsoKnownAs", "alsoKnownAs", "Epoch", "Revoked",
		"Authentication", "VerificationMethod", "AssertionMethod",
		strings.Repeat("a", 64), strings.Repeat("a", 65),
		"a b", "a/b", "ä", "a!", "a{", "a[", "a:", "a`", "a@", "a/", "a~",
	}
	coreFields := []string{
		"@context", "id", "alsoKnownAs", "verificationMethod", "authentication",
		"assertionMethod", "service", "epoch", "revision", "revoked",
	}
	for _, name := range names {
		t.Run(strconv.Quote(name), func(t *testing.T) {
			body := fmt.Sprintf(`{"version":1,"activation_height":1,"extensions":{%s:{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`, strconv.Quote(name))
			_, err := tryLoadConfig(t, body)
			coreName := false
			for _, core := range coreFields {
				if strings.EqualFold(name, core) {
					coreName = true
				}
			}
			ok := name != "" && len(name) <= 64 && !strings.HasPrefix(name, "@") && !coreName &&
				isName(name)
			if ok && err != nil {
				t.Fatalf("valid name rejected: %v", err)
			}
			if !ok && err == nil {
				t.Fatal("invalid name accepted")
			}
		})
	}
}

func isName(name string) bool {
	for i, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-'
		if !ok || i == 0 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

func TestConfigHashCoversEveryRule(t *testing.T) {
	const base = `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`
	baseHash := loadConfig(t, base).Hash()
	if baseHash == "" {
		t.Fatal("empty configuration hash")
	}
	variants := []string{
		`{"version":1,"activation_height":2,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`,
		`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":9,"validator":"none"}}}`,
		`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":2,"validator":"none"}}}`,
		`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"object","max_encoded_bytes":8,"validator":"none"}}}`,
		`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"number","max_encoded_bytes":8,"validator":"none"}}}`,
		`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"bool","max_encoded_bytes":8,"validator":"none"}}}`,
		`{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials","issuer_service_type":"FogClusterOwner"}}}`,
	}
	for _, body := range variants {
		if loadConfig(t, body).Hash() == baseHash {
			t.Fatalf("hash does not cover a rule change: %s", body)
		}
	}
	creds := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials","issuer_service_type":"FogClusterOwner"}}}`)
	credsSubject := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials","issuer_service_type":"FogClusterOwner","subject_service_type":"FogSilo9P"}}}`)
	credsMatch := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":1,"validator":"credentials","issuer_service_type":"FogClusterOwner","subject_service_type":"FogSilo9P","match_address":true}}}`)
	if creds.Hash() == credsSubject.Hash() {
		t.Fatal("hash does not cover subject_service_type")
	}
	if credsSubject.Hash() == credsMatch.Hash() {
		t.Fatal("hash does not cover match_address")
	}
	arrayTwo := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":2,"validator":"none"}}}`)
	arrayThree := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":3,"validator":"none"}}}`)
	if arrayTwo.Hash() == arrayThree.Hash() {
		t.Fatal("hash does not cover max_array_items")
	}
	if loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":2,"validator":"none"}}}`).Hash() == loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"array","max_encoded_bytes":8,"max_array_items":2,"validator":"credentials","issuer_service_type":"FogClusterOwner"}}}`).Hash() {
		t.Fatal("hash does not cover validator")
	}
}

func TestJCSNumbers(t *testing.T) {
	const max = int64(9007199254740991)
	good := []any{
		max, -max, float64(max), float64(-max),
		json.Number("9007199254740991"), json.Number("-9007199254740991"),
		uint64(max), uint64(0), 0,
	}
	for _, v := range good {
		if _, err := app.JCSBytes(v); err != nil {
			t.Fatalf("JCS rejected %v: %v", v, err)
		}
	}
	bad := []any{
		max + 1, -max - 1,
		float64(max + 1), float64(-max - 1),
		json.Number("9007199254740992"), json.Number("-9007199254740992"),
		json.Number("1.0"), 1.5,
		uint64(max) + 1,
	}
	for _, v := range bad {
		if _, err := app.JCSBytes(v); err == nil {
			t.Fatalf("JCS accepted %v", v)
		}
	}
}

func TestJCSContainers(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{[]string{"a", "b"}, `["a","b"]`},
		{map[string]any{"a": 1, "ab": 2}, `{"a":1,"ab":2}`},
		{map[string]json.RawMessage{"a": json.RawMessage(`1`)}, `{"a":1}`},
		{json.RawMessage(`{"b":2,"a":1}`), `{"a":1,"b":2}`},
		{map[string]any{"😀": "emoji", "￿": "max"}, `{"😀":"emoji","￿":"max"}`},
	}
	for _, tc := range cases {
		got, err := app.JCSBytes(tc.value)
		if err != nil {
			t.Fatalf("JCS(%v): %v", tc.value, err)
		}
		if string(got) != tc.want {
			t.Fatalf("JCS(%v) = %s, want %s", tc.value, got, tc.want)
		}
	}
}

func TestExtensionKinds(t *testing.T) {
	cfg := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{
		"a":{"kind":"array","max_encoded_bytes":64,"max_array_items":2,"validator":"none"},
		"o":{"kind":"object","max_encoded_bytes":64,"validator":"none"},
		"s":{"kind":"string","max_encoded_bytes":8,"validator":"none"},
		"n":{"kind":"number","max_encoded_bytes":8,"validator":"none"},
		"b":{"kind":"bool","max_encoded_bytes":8,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit()
	kp := newKey(t)
	good := map[string]json.RawMessage{
		"a": json.RawMessage(`[1,2]`),
		"o": json.RawMessage(`{"k":1}`),
		"s": json.RawMessage(`"hi"`),
		"n": json.RawMessage(`1`),
		"b": json.RawMessage(`true`),
	}
	doc := newDoc(t, "kinds", kp, "SecStoreVault", "tcp://[200::1]:11111")
	doc.Extensions = good
	if code, log := checkDID(t, a, kp, "did_put", "kinds", 1, 1, doc); code != app.CodeOK {
		t.Fatalf("valid kinds rejected: %d %s", code, log)
	}
	bad := []map[string]json.RawMessage{
		{"a": json.RawMessage(`{}`)},
		{"o": json.RawMessage(`[]`)},
		{"s": json.RawMessage(`1`)},
		{"n": json.RawMessage(`"x"`)},
		{"b": json.RawMessage(`1`)},
		{"a": json.RawMessage(`[1,2,3]`)},
	}
	for i, extensions := range bad {
		doc := newDoc(t, fmt.Sprintf("kinds-bad-%d", i), kp, "SecStoreVault", "tcp://[200::1]:11111")
		doc.Extensions = extensions
		if code, _ := checkDID(t, a, kp, "did_put", fmt.Sprintf("kinds-bad-%d", i), 1, 1, doc); code != app.CodeBadFormat {
			t.Fatalf("bad kind %d code = %d", i, code)
		}
	}
}

func TestExtensionByteBoundary(t *testing.T) {
	cfg := loadConfig(t, `{"version":1,"activation_height":1,"extensions":{"x":{"kind":"string","max_encoded_bytes":8,"validator":"none"}}}`)
	a, err := app.NewWithDIDExtensions("", cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit()
	kp := newKey(t)
	exact := newDoc(t, "bytes-exact", kp, "SecStoreVault", "tcp://[200::1]:11111")
	exact.Extensions = stringExtension("hello!")
	if code, log := checkDID(t, a, kp, "did_put", "bytes-exact", 1, 1, exact); code != app.CodeOK {
		t.Fatalf("exact bound rejected: %d %s", code, log)
	}
	over := newDoc(t, "bytes-over", kp, "SecStoreVault", "tcp://[200::1]:11111")
	over.Extensions = stringExtension("hello!!")
	if code, _ := checkDID(t, a, kp, "did_put", "bytes-over", 1, 1, over); code != app.CodeBadFormat {
		t.Fatalf("over bound code = %d", code)
	}
}
