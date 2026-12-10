package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const maxExactInteger = int64(1<<53 - 1)

// ExtensionRule is one configured top-level DID document extension.
type ExtensionRule struct {
	Kind               string `json:"kind"`
	MaxEncodedBytes    int    `json:"max_encoded_bytes"`
	MaxArrayItems      int    `json:"max_array_items,omitempty"`
	Validator          string `json:"validator"`
	IssuerServiceType  string `json:"issuer_service_type,omitempty"`
	SubjectServiceType string `json:"subject_service_type,omitempty"`
	MatchAddress       bool   `json:"match_address,omitempty"`
}

// DIDExtensions is the parsed did-extensions.json configuration.
type DIDExtensions struct {
	Version          int
	ActivationHeight int64
	Extensions       map[string]ExtensionRule
}

type didExtensionsFile struct {
	Version          int                      `json:"version"`
	ActivationHeight int64                    `json:"activation_height"`
	Extensions       map[string]ExtensionRule `json:"extensions"`
}

var didCoreFields = map[string]bool{
	"@context": true, "id": true, "alsoKnownAs": true,
	"verificationMethod": true, "authentication": true, "assertionMethod": true,
	"service": true, "epoch": true, "revision": true, "revoked": true,
}

// LoadDIDExtensions parses and strictly validates the configuration file.
func LoadDIDExtensions(path string) (*DIDExtensions, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f didExtensionsFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("did-extensions: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("did-extensions: trailing data")
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("did-extensions: unsupported version %d", f.Version)
	}
	if f.ActivationHeight <= 0 {
		return nil, fmt.Errorf("did-extensions: activation_height must be positive")
	}
	if f.Extensions == nil {
		f.Extensions = map[string]ExtensionRule{}
	}
	for name, rule := range f.Extensions {
		if err := validateExtensionRule(name, rule); err != nil {
			return nil, err
		}
	}
	return &DIDExtensions{Version: f.Version, ActivationHeight: f.ActivationHeight, Extensions: f.Extensions}, nil
}

func validateExtensionRule(name string, rule ExtensionRule) error {
	if !validExtensionName(name) {
		return fmt.Errorf("did-extensions: bad extension name %q", name)
	}
	switch rule.Kind {
	case "array", "object", "string", "number", "bool":
	default:
		return fmt.Errorf("did-extensions: extension %q: unknown kind %q", name, rule.Kind)
	}
	if rule.MaxEncodedBytes <= 0 {
		return fmt.Errorf("did-extensions: extension %q: max_encoded_bytes must be positive", name)
	}
	if rule.Kind == "array" {
		if rule.MaxArrayItems <= 0 {
			return fmt.Errorf("did-extensions: extension %q: max_array_items must be positive for an array", name)
		}
	} else if rule.MaxArrayItems != 0 {
		return fmt.Errorf("did-extensions: extension %q: max_array_items is only valid for an array", name)
	}
	switch rule.Validator {
	case "none":
		if rule.IssuerServiceType != "" || rule.SubjectServiceType != "" || rule.MatchAddress {
			return fmt.Errorf("did-extensions: extension %q: validator options require the credentials validator", name)
		}
	case "credentials":
		if rule.IssuerServiceType == "" {
			return fmt.Errorf("did-extensions: extension %q: issuer_service_type is required", name)
		}
		if rule.MatchAddress && rule.SubjectServiceType == "" {
			return fmt.Errorf("did-extensions: extension %q: match_address requires subject_service_type", name)
		}
	default:
		return fmt.Errorf("did-extensions: extension %q: unknown validator %q", name, rule.Validator)
	}
	return nil
}

func validExtensionName(name string) bool {
	if name == "" || len(name) > 64 || strings.HasPrefix(name, "@") || isCoreFieldName(name) {
		return false
	}
	for i, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-'
		if !ok || i == 0 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// isCoreFieldName reports whether name is a core DID document field, including
// case-insensitive spellings. Go's json decoder matches struct fields
// case-insensitively, so "ID" would populate the core id and could also be
// kept as an extension, giving one input two meanings.
func isCoreFieldName(name string) bool {
	if didCoreFields[name] {
		return true
	}
	for core := range didCoreFields {
		if strings.EqualFold(name, core) {
			return true
		}
	}
	return false
}

// Active reports whether the configuration applies at height.
func (c *DIDExtensions) Active(height int64) bool {
	return c != nil && height >= c.ActivationHeight
}

// Hash returns the SHA-256 of the JCS-encoded parsed configuration. A nil
// configuration has no hash; a non-nil configuration that cannot be encoded is
// a programming error and panics rather than silently returning an empty hash.
func (c *DIDExtensions) Hash() string {
	if c == nil {
		return ""
	}
	h, err := c.canonicalHash()
	if err != nil {
		panic("did-extensions: canonical hash: " + err.Error())
	}
	return h
}

func (c *DIDExtensions) canonicalHash() (string, error) {
	root := map[string]any{
		"version":           c.Version,
		"activation_height": c.ActivationHeight,
		"extensions":        c.canonicalExtensions(),
	}
	b, err := JCSBytes(root)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (c *DIDExtensions) canonicalExtensions() map[string]any {
	out := map[string]any{}
	for name, rule := range c.Extensions {
		m := map[string]any{
			"kind":              rule.Kind,
			"max_encoded_bytes": rule.MaxEncodedBytes,
			"validator":         rule.Validator,
		}
		if rule.Kind == "array" {
			m["max_array_items"] = rule.MaxArrayItems
		}
		if rule.Validator == "credentials" {
			m["issuer_service_type"] = rule.IssuerServiceType
			if rule.SubjectServiceType != "" {
				m["subject_service_type"] = rule.SubjectServiceType
			}
			if rule.MatchAddress {
				m["match_address"] = true
			}
		}
		out[name] = m
	}
	return out
}

// JCSBytes returns the RFC 8785 canonical bytes of v. Credential numbers are
// integers in |n| <= 2^53-1; other numbers are rejected rather than rounded.
func JCSBytes(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeJCS(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeJCS(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeJCSString(b, x)
	case json.Number:
		i, err := exactInteger(string(x))
		if err != nil {
			return err
		}
		b.WriteString(strconv.FormatInt(i, 10))
	case int:
		return writeJCSInteger(b, int64(x))
	case int64:
		return writeJCSInteger(b, x)
	case uint64:
		if x > uint64(maxExactInteger) {
			return fmt.Errorf("JCS: number %d is outside |n| <= 2^53-1", x)
		}
		b.WriteString(strconv.FormatUint(x, 10))
	case float64:
		if math.Trunc(x) != x || x < float64(-maxExactInteger) || x > float64(maxExactInteger) {
			return fmt.Errorf("JCS: number %v is outside |n| <= 2^53-1", x)
		}
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJCS(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			if err := writeJCS(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case map[string]json.RawMessage:
		m := make(map[string]any, len(x))
		for k, raw := range x {
			var val any
			if err := decodeJSON(raw, &val); err != nil {
				return err
			}
			m[k] = val
		}
		return writeJCS(b, m)
	case json.RawMessage:
		var val any
		if err := decodeJSON(x, &val); err != nil {
			return err
		}
		return writeJCS(b, val)
	default:
		return fmt.Errorf("JCS: unsupported type %T", v)
	}
	return nil
}

func writeJCSInteger(b *bytes.Buffer, n int64) error {
	if n < -maxExactInteger || n > maxExactInteger {
		return fmt.Errorf("JCS: number %d is outside |n| <= 2^53-1", n)
	}
	b.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func exactInteger(s string) (int64, error) {
	if strings.ContainsAny(s, ".eE") {
		return 0, fmt.Errorf("JCS: non-integer number %q", s)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("JCS: integer %q: %w", s, err)
	}
	if n < -maxExactInteger || n > maxExactInteger {
		return 0, fmt.Errorf("JCS: number %d is outside |n| <= 2^53-1", n)
	}
	return n, nil
}

func writeJCSString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// lessUTF16 orders strings by UTF-16 code units, as RFC 8785 requires.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func decodeJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

// --- extension validation --------------------------------------------------

func (a *Application) extensionRulesActive() bool {
	return a.extensions != nil && a.extensions.Active(a.blockHeight())
}

func (a *Application) applyExtensionPolicy(doc *DIDDocument) (uint32, string) {
	if !a.extensionRulesActive() {
		// Legacy mode, including below activation: drop, do not reject.
		doc.Extensions = nil
		return CodeOK, "ok"
	}
	if err := a.validateExtensions(doc); err != nil {
		return CodeBadFormat, err.Error()
	}
	return CodeOK, "ok"
}

func (a *Application) validateExtensions(doc *DIDDocument) error {
	for name, raw := range doc.Extensions {
		rule, ok := a.extensions.Extensions[name]
		if !ok {
			return fmt.Errorf("did: unknown extension %q (not in did-extensions.json)", name)
		}
		if len(raw) > rule.MaxEncodedBytes {
			return fmt.Errorf("did: extension %q: %d bytes exceeds max_encoded_bytes %d", name, len(raw), rule.MaxEncodedBytes)
		}
		var val any
		if err := decodeJSON(raw, &val); err != nil {
			return fmt.Errorf("did: extension %q: %w", name, err)
		}
		if err := checkKind(rule.Kind, val); err != nil {
			return fmt.Errorf("did: extension %q: %w", name, err)
		}
		if rule.Kind == "array" {
			arr := val.([]any)
			if len(arr) > rule.MaxArrayItems {
				return fmt.Errorf("did: extension %q: %d items exceeds max_array_items %d", name, len(arr), rule.MaxArrayItems)
			}
		}
		switch rule.Validator {
		case "none":
		case "credentials":
			arr, ok := val.([]any)
			if !ok {
				return fmt.Errorf("did: extension %q: credentials requires an array", name)
			}
			for i, item := range arr {
				if err := a.validateCredential(rule, i, item); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("did: extension %q: unknown validator %q", name, rule.Validator)
		}
	}
	return nil
}

func checkKind(kind string, val any) error {
	switch kind {
	case "array":
		if _, ok := val.([]any); !ok {
			return fmt.Errorf("kind array, got %T", val)
		}
	case "object":
		if _, ok := val.(map[string]any); !ok {
			return fmt.Errorf("kind object, got %T", val)
		}
	case "string":
		if _, ok := val.(string); !ok {
			return fmt.Errorf("kind string, got %T", val)
		}
	case "number":
		if _, ok := val.(json.Number); !ok {
			return fmt.Errorf("kind number, got %T", val)
		}
	case "bool":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("kind bool, got %T", val)
		}
	}
	return nil
}

func (a *Application) validateCredential(rule ExtensionRule, index int, item any) error {
	cred, ok := item.(map[string]any)
	if !ok {
		return fmt.Errorf("did: credential %d: not an object", index)
	}
	if err := checkCredentialNumbers(cred, index); err != nil {
		return err
	}

	issuerDID, ok := cred["issuer"].(string)
	if !ok {
		return fmt.Errorf("did: credential %d: missing issuer", index)
	}
	issuerID, err := ParseDIDID(issuerDID)
	if err != nil {
		return fmt.Errorf("did: credential %d: bad issuer: %w", index, err)
	}
	issuerDoc, err := a.getDID(issuerID)
	if err != nil {
		return fmt.Errorf("did: credential %d: %w", index, err)
	}
	if issuerDoc == nil {
		return fmt.Errorf("did: credential %d: issuer %s does not exist", index, issuerDID)
	}
	if issuerDoc.Revoked {
		return fmt.Errorf("did: credential %d: issuer %s is revoked", index, issuerDID)
	}
	if !hasService(issuerDoc, rule.IssuerServiceType) {
		return fmt.Errorf("did: credential %d: issuer %s has no %s service", index, issuerDID, rule.IssuerServiceType)
	}

	subject, ok := cred["credentialSubject"].(map[string]any)
	if !ok {
		return fmt.Errorf("did: credential %d: missing credentialSubject", index)
	}
	subjectDID, ok := subject["id"].(string)
	if !ok {
		return fmt.Errorf("did: credential %d: missing subject id", index)
	}
	subjectID, err := ParseDIDID(subjectDID)
	if err != nil {
		return fmt.Errorf("did: credential %d: bad subject: %w", index, err)
	}
	subjectDoc, err := a.getDID(subjectID)
	if err != nil {
		return fmt.Errorf("did: credential %d: %w", index, err)
	}
	if subjectDoc == nil {
		return fmt.Errorf("did: credential %d: subject %s does not exist", index, subjectDID)
	}
	if subjectDoc.Revoked {
		return fmt.Errorf("did: credential %d: subject %s is revoked", index, subjectDID)
	}
	if rule.SubjectServiceType != "" {
		if !hasService(subjectDoc, rule.SubjectServiceType) {
			return fmt.Errorf("did: credential %d: subject %s has no %s service", index, subjectDID, rule.SubjectServiceType)
		}
		if rule.MatchAddress {
			address, _ := subject["address"].(string)
			if address == "" || !hasServiceEndpoint(subjectDoc, rule.SubjectServiceType, address) {
				return fmt.Errorf("did: credential %d: address does not match the subject's %s endpoint", index, rule.SubjectServiceType)
			}
		}
	}

	proof, ok := cred["proof"].(map[string]any)
	if !ok {
		return fmt.Errorf("did: credential %d: missing proof", index)
	}
	edSig, _ := proof["proofValue"].(string)
	mlSig, _ := proof["proofValueMlDsa65"].(string)
	if edSig == "" || mlSig == "" {
		return fmt.Errorf("did: credential %d: missing proof signature", index)
	}
	unsigned := make(map[string]any, len(cred))
	for k, v := range cred {
		if k != "proof" {
			unsigned[k] = v
		}
	}
	payload, err := JCSBytes(unsigned)
	if err != nil {
		return fmt.Errorf("did: credential %d: %w", index, err)
	}
	edPub, mlPub, err := issuerDoc.AuthorizedKeys()
	if err != nil {
		return fmt.Errorf("did: credential %d: issuer key: %w", index, err)
	}
	if err := HybridVerify(edPub, mlPub, payload, edSig, mlSig); err != nil {
		return fmt.Errorf("did: credential %d: proof does not verify against the issuer's current key", index)
	}
	return nil
}

func checkCredentialNumbers(v any, index int) error {
	switch x := v.(type) {
	case json.Number:
		if _, err := exactInteger(string(x)); err != nil {
			return fmt.Errorf("did: credential %d: number %s is outside |n| <= 2^53-1", index, x)
		}
	case float64:
		if math.Trunc(x) != x || x < float64(-maxExactInteger) || x > float64(maxExactInteger) {
			return fmt.Errorf("did: credential %d: number %v is outside |n| <= 2^53-1", index, x)
		}
	case int64:
		if x < -maxExactInteger || x > maxExactInteger {
			return fmt.Errorf("did: credential %d: number %d is outside |n| <= 2^53-1", index, x)
		}
	case []any:
		for _, item := range x {
			if err := checkCredentialNumbers(item, index); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, item := range x {
			if err := checkCredentialNumbers(item, index); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasService(doc *DIDDocument, serviceType string) bool {
	for _, service := range doc.Service {
		if service.Type == serviceType {
			return true
		}
	}
	return false
}

func hasServiceEndpoint(doc *DIDDocument, serviceType, endpoint string) bool {
	for _, service := range doc.Service {
		if service.Type != serviceType {
			continue
		}
		for _, candidate := range service.ServiceEndpoint {
			if candidate == endpoint {
				return true
			}
		}
	}
	return false
}
