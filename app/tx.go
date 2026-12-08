// Package app implements the secstorechain ABCI application: the
// chain state machine that replaces manual secstore file syncing.
//
// The chain stores exactly one thing per (user, name): the current
// encrypted secstore blob (SC2/SC3/SGCM3 ciphertext produced by
// secstore2) plus its (epoch, revision) version.  A write is a
// transaction signed by an enrolled device key; the application
// verifies the signature and the version compare-and-swap, and
// consensus gives every machine the same winner.  Plaintext and
// passwords never appear here.
package app

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Tx is the signed transaction envelope.  Version 1 transactions use
// Op "put" or "rm" and an Ed25519 signature.  Version 2 transactions
// add hybrid Ed25519 + ML-DSA-65 signatures and the DID operations
// "did_put", "did_rotate" and "did_revoke".
//
// Digest is the client store's own content digest (BLAKE2b-256 hex
// for SC2, SHA-384 hex for SC3/SGCM3); the app treats it as an
// opaque CAS token and binds the blob itself through the
// signature payload hash.
type Tx struct {
	V        int    `json:"v"`
	Op       string `json:"op"`
	User     string `json:"user"`
	Name     string `json:"name"`
	Epoch    uint32 `json:"epoch"`
	Revision uint32 `json:"revision"`
	Digest   string `json:"digest"`
	Blob     string `json:"blob"` // base64, put only
	Pub      string `json:"pub"`  // hex ed25519 device public key
	Sig      string `json:"sig"`  // hex ed25519 signature

	// Version 2 hybrid and DID fields.
	PubMLDSA string       `json:"pub_mldsa,omitempty"` // hex ML-DSA-65 public key
	SigMLDSA string       `json:"sig_mldsa,omitempty"` // hex ML-DSA-65 signature
	DID      string       `json:"did,omitempty"`       // did:9mint:<id>
	Document *DIDDocument `json:"document,omitempty"`  // did_put/did_rotate
}

// Record is the committed state for one (user, name).
type Record struct {
	Epoch    uint32 `json:"epoch"`
	Revision uint32 `json:"revision"`
	Digest   string `json:"digest"`
	By       string `json:"by"`
	Blob     string `json:"blob"` // base64
}

const (
	signDomain   = "secstorechain-tx-v1"
	signDomainV2 = "secstorechain-tx-v2"
)

var (
	ErrFormat    = errors.New("bad tx format")
	ErrDevice    = errors.New("unknown device")
	ErrSignature = errors.New("bad signature")
	ErrStale     = errors.New("stale version")
	ErrDigest    = errors.New("bad digest")
	ErrEmpty     = errors.New("empty blob")
	ErrDID       = errors.New("bad did transaction")
	ErrRevoked   = errors.New("did revoked")
)

func validIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

func blobHash(blob []byte) string {
	h := sha512.Sum384(blob)
	return hex.EncodeToString(h[:])
}

// Payload returns the canonical bytes the signature covers.  It binds
// every field, including the blob through its SHA-384.  Version 2
// transactions use PayloadV2 so the hybrid keys and DID document are
// covered too.
func (tx *Tx) Payload() ([]byte, error) {
	if tx.V == 2 {
		return tx.PayloadV2()
	}
	blob, err := base64.StdEncoding.DecodeString(tx.Blob)
	if err != nil {
		return nil, ErrFormat
	}
	parts := []string{
		signDomain, tx.Op, tx.User, tx.Name,
		fmt.Sprint(tx.Epoch), fmt.Sprint(tx.Revision),
		tx.Digest, blobHash(blob),
	}
	return []byte(strings.Join(parts, "\n")), nil
}

// PayloadV2 returns the canonical v2 signature payload.  It binds both
// public keys, the DID identifier and a SHA-384 of the canonical DID
// document in addition to the v1 fields.
func (tx *Tx) PayloadV2() ([]byte, error) {
	tx.canonicalizeV2DID()
	blob, err := base64.StdEncoding.DecodeString(tx.Blob)
	if err != nil {
		return nil, ErrFormat
	}
	docHash := ""
	if tx.Document != nil {
		b, err := json.Marshal(tx.Document)
		if err != nil {
			return nil, ErrFormat
		}
		h := sha512.Sum384(b)
		docHash = hex.EncodeToString(h[:])
	}
	parts := []string{
		signDomainV2, tx.Op, tx.User, tx.Name,
		fmt.Sprint(tx.Epoch), fmt.Sprint(tx.Revision),
		tx.Digest, blobHash(blob),
		tx.Pub, tx.PubMLDSA, tx.DID, docHash,
	}
	return []byte(strings.Join(parts, "\n")), nil
}

// Sign fills Pub and Sig.  Used by the client; the app only verifies.
func (tx *Tx) Sign(priv ed25519.PrivateKey) error {
	tx.Pub = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	p, err := tx.Payload()
	if err != nil {
		return err
	}
	tx.Sig = hex.EncodeToString(ed25519.Sign(priv, p))
	return nil
}

// SignHybrid fills Pub, PubMLDSA, Sig and SigMLDSA with a v2 hybrid
// Ed25519 + ML-DSA-65 signature.  The app only verifies.
func (tx *Tx) SignHybrid(kp *HybridKeyPair) error {
	if kp == nil {
		return ErrFormat
	}
	tx.V = 2
	tx.canonicalizeV2DID()
	tx.Pub, tx.PubMLDSA = kp.PublicHex()
	p, err := tx.Payload()
	if err != nil {
		return err
	}
	edSig, mlSig, err := kp.HybridSign(p)
	if err != nil {
		return err
	}
	tx.Sig, tx.SigMLDSA = edSig, mlSig
	return nil
}

// canonicalizeV2DID lets DID transactions name the identity through
// the document id or the existing User field when DID is omitted.
func (tx *Tx) canonicalizeV2DID() {
	if tx.V != 2 || tx.DID != "" {
		return
	}
	if tx.Document != nil && tx.Document.ID != "" {
		tx.DID = tx.Document.ID
		return
	}
	if isDIDOp(tx.Op) && validIdent(tx.User) {
		tx.DID = DIDForID(tx.User)
	}
}

// ParseTx decodes and sanity-checks an envelope without state.
func ParseTx(raw []byte) (*Tx, error) {
	var tx Tx
	if err := json.Unmarshal(raw, &tx); err != nil {
		return nil, ErrFormat
	}
	switch tx.V {
	case 1:
		if tx.PubMLDSA != "" || tx.SigMLDSA != "" || tx.DID != "" || tx.Document != nil {
			return nil, ErrFormat
		}
		return parseV1(&tx)
	case 2:
		return parseV2(&tx)
	default:
		return nil, ErrFormat
	}
}

func parseV1(tx *Tx) (*Tx, error) {
	if tx.Op != "put" && tx.Op != "rm" {
		return nil, ErrFormat
	}
	if !validIdent(tx.User) || !validIdent(tx.Name) {
		return nil, ErrFormat
	}
	if !validDigest(tx.Digest) {
		return nil, ErrDigest
	}
	blob, err := base64.StdEncoding.DecodeString(tx.Blob)
	if err != nil {
		return nil, ErrFormat
	}
	if tx.Op == "put" && len(blob) == 0 {
		return nil, ErrEmpty
	}
	if tx.Op == "put" && len(blob) > 1<<20 {
		return nil, ErrFormat
	}
	if _, err := hex.DecodeString(tx.Pub); err != nil || len(tx.Pub) != 2*ed25519.PublicKeySize {
		return nil, ErrFormat
	}
	if _, err := hex.DecodeString(tx.Sig); err != nil || len(tx.Sig) != 2*ed25519.SignatureSize {
		return nil, ErrFormat
	}
	return tx, nil
}

func parseV2(tx *Tx) (*Tx, error) {
	tx.canonicalizeV2DID()
	switch tx.Op {
	case "put":
		if !validIdent(tx.User) || !validIdent(tx.Name) {
			return nil, ErrFormat
		}
		if tx.DID != "" || tx.Document != nil {
			return nil, ErrFormat
		}
		if !validDigest(tx.Digest) {
			return nil, ErrDigest
		}
		blob, err := base64.StdEncoding.DecodeString(tx.Blob)
		if err != nil {
			return nil, ErrFormat
		}
		if len(blob) == 0 {
			return nil, ErrEmpty
		}
		if len(blob) > 1<<20 {
			return nil, ErrFormat
		}
	case "rm":
		if !validIdent(tx.User) || !validIdent(tx.Name) {
			return nil, ErrFormat
		}
		if tx.DID != "" || tx.Document != nil || tx.Blob != "" {
			return nil, ErrFormat
		}
		if tx.Digest != "" && !validDigest(tx.Digest) {
			return nil, ErrDigest
		}
	case "did_put", "did_rotate":
		id, err := ParseDIDID(tx.DID)
		if err != nil || tx.DID != DIDPrefix+id {
			return nil, ErrFormat
		}
		if tx.Document == nil {
			return nil, ErrFormat
		}
		if tx.Blob != "" {
			return nil, ErrFormat
		}
		if tx.Digest != "" && !validDigest(tx.Digest) {
			return nil, ErrDigest
		}
	case "did_revoke":
		id, err := ParseDIDID(tx.DID)
		if err != nil || tx.DID != DIDPrefix+id {
			return nil, ErrFormat
		}
		if tx.Blob != "" {
			return nil, ErrFormat
		}
		if tx.Digest != "" && !validDigest(tx.Digest) {
			return nil, ErrDigest
		}
	default:
		return nil, ErrFormat
	}
	if !validHybridPubHex(tx.Pub, tx.PubMLDSA) {
		return nil, ErrFormat
	}
	if !validHybridSigHex(tx.Sig, tx.SigMLDSA) {
		return nil, ErrFormat
	}
	return tx, nil
}

func validDigest(s string) bool {
	if len(s) != 64 && len(s) != 96 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Verify checks the signature over the canonical payload.  Version 1
// uses Ed25519; version 2 requires both Ed25519 and ML-DSA-65.
func (tx *Tx) Verify() error {
	p, err := tx.Payload()
	if err != nil {
		return err
	}
	if tx.V == 2 {
		return HybridVerify(tx.Pub, tx.PubMLDSA, p, tx.Sig, tx.SigMLDSA)
	}
	pub, err := hex.DecodeString(tx.Pub)
	if err != nil {
		return ErrSignature
	}
	sig, err := hex.DecodeString(tx.Sig)
	if err != nil {
		return ErrSignature
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), p, sig) {
		return ErrSignature
	}
	return nil
}
