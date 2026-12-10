package app

// W3C DID Documents for did:9mint identities.
//
// A DID document carries the identity's hybrid Ed25519 + ML-DSA-65
// verification key, cross-protocol handles, and dual-homed HTTPS and
// Yggdrasil (200::/7) service endpoints.  Documents are versioned by
// the same monotonic (epoch, revision) compare-and-swap as secstore
// blobs, and may be revoked permanently.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

const (
	// DIDMethod is the DID method name used by secstorechain.
	DIDMethod = "9mint"
	// DIDPrefix is the canonical prefix for a did:9mint identifier.
	DIDPrefix = "did:" + DIDMethod + ":"
	// DIDContext is the W3C DID core context.
	DIDContext = "https://www.w3.org/ns/did/v1"
	// DIDContentType is the media type of a DID Document.
	DIDContentType = "application/did+json"
	// HybridVerificationMethodType names a method holding both keys.
	HybridVerificationMethodType = "HybridEd25519MLDSA65_2026"
	// didStoragePrefix is the state database prefix for DID documents.
	didStoragePrefix = "did/"
)

// DIDVerificationMethod is a W3C verification method containing the
// hybrid Ed25519 + ML-DSA-65 public keys.
type DIDVerificationMethod struct {
	ID                  string `json:"id"`
	Type                string `json:"type"`
	Controller          string `json:"controller"`
	PublicKeyHex        string `json:"publicKeyHex"`
	PublicKeyMLDSA65Hex string `json:"publicKeyMlDsa65Hex"`
}

// DIDService is a dual-homed service endpoint.  ServiceEndpoint
// carries both HTTPS and Yggdrasil 200::/7 URIs.
type DIDService struct {
	ID              string   `json:"id"`
	Type            string   `json:"type"`
	ServiceEndpoint []string `json:"serviceEndpoint"`
}

// DIDDocument is a W3C DID Document extended with the chain's
// monotonic version and revocation state.
type DIDDocument struct {
	Context            []string                `json:"@context"`
	ID                 string                  `json:"id"`
	AlsoKnownAs        []string                `json:"alsoKnownAs,omitempty"`
	VerificationMethod []DIDVerificationMethod `json:"verificationMethod"`
	Authentication     []string                `json:"authentication,omitempty"`
	AssertionMethod    []string                `json:"assertionMethod,omitempty"`
	Service            []DIDService            `json:"service,omitempty"`
	Epoch              uint32                  `json:"epoch"`
	Revision           uint32                  `json:"revision"`
	Revoked            bool                    `json:"revoked"`

	// Extensions holds configured non-core top-level members. The custom
	// marshal/unmarshal below keeps them at the top level while preserving the
	// core field order byte-for-byte in legacy mode.
	Extensions map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON populates the fixed core fields and the non-core extension map.
func (d *DIDDocument) UnmarshalJSON(data []byte) error {
	type core DIDDocument
	var c core
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	*d = DIDDocument(c)
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for name, raw := range all {
		if didCoreFields[name] {
			continue
		}
		if d.Extensions == nil {
			d.Extensions = make(map[string]json.RawMessage)
		}
		d.Extensions[name] = raw
	}
	return nil
}

// MarshalJSON emits the core fields in their original order and then the
// configured extensions, sorted by name. With no extensions it is byte-identical
// to the legacy struct encoding.
func (d DIDDocument) MarshalJSON() ([]byte, error) {
	type core DIDDocument
	coreBytes, err := json.Marshal(core(d))
	if err != nil {
		return nil, err
	}
	if len(d.Extensions) == 0 {
		return coreBytes, nil
	}
	names := make([]string, 0, len(d.Extensions))
	for name := range d.Extensions {
		if didCoreFields[name] {
			return nil, fmt.Errorf("did: extension %q collides with a core field", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var b bytes.Buffer
	b.Write(coreBytes[:len(coreBytes)-1])
	for _, name := range names {
		b.WriteByte(',')
		key, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		b.Write(key)
		b.WriteByte(':')
		b.Write(d.Extensions[name])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ParseDIDID accepts either a bare identifier or a full did:9mint:<id>
// string and returns the bare id.
func ParseDIDID(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, DIDPrefix) {
		s = strings.TrimPrefix(s, DIDPrefix)
	}
	if !validIdent(s) {
		return "", ErrFormat
	}
	return s, nil
}

// DIDForID returns the canonical did:9mint identifier for id.
func DIDForID(id string) string {
	return DIDPrefix + id
}

// Validate checks the document shape, its identifier and version, and
// its service dual-homing, without touching chain state.
func (d *DIDDocument) Validate(id string, epoch, revision uint32) error {
	if d == nil {
		return ErrFormat
	}
	if d.ID != DIDPrefix+id {
		return fmt.Errorf("%w: document id does not match %s", ErrFormat, DIDPrefix+id)
	}
	if d.Epoch != epoch || d.Revision != revision {
		return fmt.Errorf("%w: document version does not match transaction", ErrFormat)
	}
	if len(d.Context) == 0 {
		return fmt.Errorf("%w: missing @context", ErrFormat)
	}
	hasDIDContext := false
	for _, c := range d.Context {
		if c == DIDContext {
			hasDIDContext = true
			break
		}
	}
	if !hasDIDContext {
		return fmt.Errorf("%w: missing %s context", ErrFormat, DIDContext)
	}
	if len(d.VerificationMethod) == 0 {
		return fmt.Errorf("%w: no verificationMethod", ErrFormat)
	}

	seenVM := make(map[string]bool, len(d.VerificationMethod))
	for i := range d.VerificationMethod {
		vm := &d.VerificationMethod[i]
		if vm.ID == "" || seenVM[vm.ID] {
			return fmt.Errorf("%w: duplicate or empty verification method id", ErrFormat)
		}
		seenVM[vm.ID] = true
		if vm.Controller != d.ID {
			return fmt.Errorf("%w: verification method controller mismatch", ErrFormat)
		}
		if vm.Type != HybridVerificationMethodType {
			return fmt.Errorf("%w: unsupported verification method type %q", ErrFormat, vm.Type)
		}
		if !validHybridPubHex(vm.PublicKeyHex, vm.PublicKeyMLDSA65Hex) {
			return fmt.Errorf("%w: bad hybrid public key", ErrFormat)
		}
	}

	for _, aka := range d.AlsoKnownAs {
		if aka == "" || len(aka) > 512 {
			return fmt.Errorf("%w: bad alsoKnownAs handle", ErrFormat)
		}
	}

	for i := range d.Service {
		svc := &d.Service[i]
		if svc.ID == "" || svc.Type == "" {
			return fmt.Errorf("%w: service id and type are required", ErrFormat)
		}
		if err := validateDualHomedService(svc.ServiceEndpoint); err != nil {
			return err
		}
	}
	return nil
}

// AuthorizedKeys returns the Ed25519 and ML-DSA-65 public keys of the
// first hybrid verification method.
func (d *DIDDocument) AuthorizedKeys() (edPubHex, mldsaPubHex string, err error) {
	if d == nil {
		return "", "", ErrFormat
	}
	for i := range d.VerificationMethod {
		vm := &d.VerificationMethod[i]
		if vm.Type == HybridVerificationMethodType {
			if !validHybridPubHex(vm.PublicKeyHex, vm.PublicKeyMLDSA65Hex) {
				return "", "", fmt.Errorf("%w: bad hybrid public key", ErrFormat)
			}
			return vm.PublicKeyHex, vm.PublicKeyMLDSA65Hex, nil
		}
	}
	return "", "", fmt.Errorf("%w: no hybrid verification method", ErrFormat)
}

func validateDualHomedService(endpoints []string) error {
	if len(endpoints) == 0 {
		return fmt.Errorf("%w: service has no endpoints", ErrFormat)
	}
	var hasHTTPS, hasYgg bool
	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("%w: bad service endpoint %q", ErrFormat, ep)
		}
		host := u.Hostname()
		ip := net.ParseIP(host)
		ygg := false
		if ip != nil {
			if ip16 := ip.To16(); ip16 != nil && len(ip16) == net.IPv6len {
				ygg = ip16[0]&0xfe == 0x02 // 200::/7
			}
		}
		if ygg {
			hasYgg = true
		}
		if u.Scheme == "https" && !ygg {
			hasHTTPS = true
		}
	}
	if !hasHTTPS || !hasYgg {
		return fmt.Errorf("%w: service must be dual-homed (HTTPS and Yggdrasil 200::/7)", ErrFormat)
	}
	return nil
}

func didKey(id string) []byte {
	return []byte(didStoragePrefix + id)
}

func (a *Application) getDID(id string) (*DIDDocument, error) {
	b, err := a.db.Get(didKey(id))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, nil
	}
	var doc DIDDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func (a *Application) putDID(id string, doc *DIDDocument) error {
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return a.db.Set(didKey(id), b)
}

func isDIDOp(op string) bool {
	return op == "did_put" || op == "did_rotate" || op == "did_revoke"
}

func didStaleError(cur *DIDDocument) string {
	return fmt.Sprintf("%s: chain has epoch %d revision %d", ErrStale, cur.Epoch, cur.Revision)
}

// checkDIDTx authorizes a DID transaction against the committed
// document.  A DID is self-certifying on creation; updates and
// revocation must be signed by the current hybrid key.
func (a *Application) checkDIDTx(tx *Tx) (*Tx, uint32, string) {
	id, err := ParseDIDID(tx.DID)
	if err != nil {
		return nil, CodeBadFormat, ErrDID.Error()
	}
	cur, err := a.getDID(id)
	if err != nil {
		return nil, CodeBadFormat, err.Error()
	}

	switch tx.Op {
	case "did_put":
		if tx.Document == nil {
			return nil, CodeBadFormat, ErrDID.Error()
		}
		if err := tx.Document.Validate(id, tx.Epoch, tx.Revision); err != nil {
			return nil, CodeBadFormat, err.Error()
		}
		if tx.Document.Revoked {
			return nil, CodeBadFormat, "did_put cannot commit a revoked document"
		}
		ed, ml, err := tx.Document.AuthorizedKeys()
		if err != nil {
			return nil, CodeBadFormat, err.Error()
		}
		if tx.Pub != ed || tx.PubMLDSA != ml {
			return nil, CodeDevice, "signing key is not the document key"
		}
		if cur != nil {
			if cur.Revoked {
				return nil, CodeRevoked, ErrRevoked.Error()
			}
			ced, cml, err := cur.AuthorizedKeys()
			if err != nil {
				return nil, CodeBadFormat, err.Error()
			}
			if tx.Pub != ced || tx.PubMLDSA != cml {
				return nil, CodeDevice, "signing key is not the current DID key"
			}
			if tx.Epoch < cur.Epoch || (tx.Epoch == cur.Epoch && tx.Revision <= cur.Revision) {
				return nil, CodeStale, didStaleError(cur)
			}
		}

	case "did_rotate":
		if cur == nil {
			return nil, CodeBadFormat, "did does not exist"
		}
		if cur.Revoked {
			return nil, CodeRevoked, ErrRevoked.Error()
		}
		if tx.Document == nil {
			return nil, CodeBadFormat, ErrDID.Error()
		}
		if err := tx.Document.Validate(id, tx.Epoch, tx.Revision); err != nil {
			return nil, CodeBadFormat, err.Error()
		}
		if tx.Document.Revoked {
			return nil, CodeBadFormat, "did_rotate cannot commit a revoked document"
		}
		ced, cml, err := cur.AuthorizedKeys()
		if err != nil {
			return nil, CodeBadFormat, err.Error()
		}
		if tx.Pub != ced || tx.PubMLDSA != cml {
			return nil, CodeDevice, "signing key is not the current DID key"
		}
		if tx.Epoch < cur.Epoch || (tx.Epoch == cur.Epoch && tx.Revision <= cur.Revision) {
			return nil, CodeStale, didStaleError(cur)
		}

	case "did_revoke":
		if cur == nil {
			return nil, CodeBadFormat, "did does not exist"
		}
		if cur.Revoked {
			return nil, CodeRevoked, ErrRevoked.Error()
		}
		ced, cml, err := cur.AuthorizedKeys()
		if err != nil {
			return nil, CodeBadFormat, err.Error()
		}
		if tx.Pub != ced || tx.PubMLDSA != cml {
			return nil, CodeDevice, "signing key is not the current DID key"
		}
		if tx.Document != nil {
			if err := tx.Document.Validate(id, tx.Epoch, tx.Revision); err != nil {
				return nil, CodeBadFormat, err.Error()
			}
			if !tx.Document.Revoked {
				return nil, CodeBadFormat, "did_revoke document must be marked revoked"
			}
			ded, dml, err := tx.Document.AuthorizedKeys()
			if err != nil {
				return nil, CodeBadFormat, err.Error()
			}
			if ded != ced || dml != cml {
				return nil, CodeDevice, "revoke document key is not the current DID key"
			}
		}
		if tx.Epoch < cur.Epoch || (tx.Epoch == cur.Epoch && tx.Revision <= cur.Revision) {
			return nil, CodeStale, didStaleError(cur)
		}

	default:
		return nil, CodeBadFormat, ErrDID.Error()
	}
	if tx.Document != nil {
		if code, log := a.applyExtensionPolicy(tx.Document); code != CodeOK {
			return nil, code, log
		}
	}
	return tx, CodeOK, "ok"
}

// deliverDID applies an already-authorized DID transaction.
func (a *Application) deliverDID(tx *Tx) (uint32, string) {
	id, err := ParseDIDID(tx.DID)
	if err != nil {
		return CodeBadFormat, ErrDID.Error()
	}
	switch tx.Op {
	case "did_put", "did_rotate":
		if tx.Document == nil {
			return CodeBadFormat, ErrDID.Error()
		}
		if err := a.putDID(id, tx.Document); err != nil {
			return CodeBadFormat, err.Error()
		}
	case "did_revoke":
		cur, err := a.getDID(id)
		if err != nil {
			return CodeBadFormat, err.Error()
		}
		if cur == nil {
			return CodeBadFormat, "did does not exist"
		}
		cur.Revoked = true
		cur.Epoch = tx.Epoch
		cur.Revision = tx.Revision
		if tx.Document != nil {
			cur = tx.Document
			cur.Revoked = true
			cur.Epoch = tx.Epoch
			cur.Revision = tx.Revision
		}
		if err := a.putDID(id, cur); err != nil {
			return CodeBadFormat, err.Error()
		}
	default:
		return CodeBadFormat, ErrDID.Error()
	}
	return CodeOK, "ok"
}
