package app

// Hybrid post-quantum cryptography for secstorechain.
//
// Signatures use Ed25519 plus ML-DSA-65 (FIPS 204) from
// github.com/cloudflare/circl.  A hybrid signature is only valid when
// both the classical and post-quantum signatures verify, so breaking
// either one alone is not enough.
//
// Vault wrapping uses X25519 plus ML-KEM-768 (FIPS 203, Go stdlib
// crypto/mlkem).  Both shared secrets are combined with HKDF-SHA256
// and used as an AES-256-GCM key, giving a PQ-safe key wrap for
// secstore2 blobs without changing the store's ciphertext format.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	hybridKEMVersion = 1
	hybridKEMInfo    = "secstorechain-hybrid-kem-v1"
)

// ErrKEM is returned for malformed or unauthentic hybrid KEM data.
var ErrKEM = errors.New("bad hybrid kem envelope")

// HybridKeyPair holds an Ed25519 keypair and an ML-DSA-65 keypair.
// Both private keys are needed to sign; both public keys are needed
// to verify.
type HybridKeyPair struct {
	Ed25519Public  ed25519.PublicKey
	Ed25519Private ed25519.PrivateKey
	MLDSAPublic    *mldsa65.PublicKey
	MLDSAPrivate   *mldsa65.PrivateKey
}

// GenerateHybridKeyPair creates a fresh Ed25519 + ML-DSA-65 keypair.
func GenerateHybridKeyPair() (*HybridKeyPair, error) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlPub, mlPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &HybridKeyPair{
		Ed25519Public:  edPub,
		Ed25519Private: edPriv,
		MLDSAPublic:    mlPub,
		MLDSAPrivate:   mlPriv,
	}, nil
}

// PublicHex returns the Ed25519 and ML-DSA-65 public keys as hex.
func (kp *HybridKeyPair) PublicHex() (edPubHex, mldsaPubHex string) {
	if kp == nil {
		return "", ""
	}
	ed := kp.Ed25519Public
	if len(ed) == 0 && len(kp.Ed25519Private) > 0 {
		ed = kp.Ed25519Private.Public().(ed25519.PublicKey)
	}
	var ml []byte
	if kp.MLDSAPublic != nil {
		ml = kp.MLDSAPublic.Bytes()
	} else if kp.MLDSAPrivate != nil {
		ml = kp.MLDSAPrivate.Public().(*mldsa65.PublicKey).Bytes()
	}
	return hex.EncodeToString(ed), hex.EncodeToString(ml)
}

// PublicBase64 returns the Ed25519 and ML-DSA-65 public keys as
// standard base64.
func (kp *HybridKeyPair) PublicBase64() (edPubB64, mldsaPubB64 string) {
	edHex, mlHex := kp.PublicHex()
	return hexToBase64(edHex), hexToBase64(mlHex)
}

// PrivateHex returns the Ed25519 and ML-DSA-65 private keys as hex.
func (kp *HybridKeyPair) PrivateHex() (edPrivHex, mldsaPrivHex string) {
	if kp == nil {
		return "", ""
	}
	var ed, ml []byte
	if len(kp.Ed25519Private) > 0 {
		ed = kp.Ed25519Private
	}
	if kp.MLDSAPrivate != nil {
		ml = kp.MLDSAPrivate.Bytes()
	}
	return hex.EncodeToString(ed), hex.EncodeToString(ml)
}

// PrivateBase64 returns the Ed25519 and ML-DSA-65 private keys as
// standard base64.
func (kp *HybridKeyPair) PrivateBase64() (edPrivB64, mldsaPrivB64 string) {
	edHex, mlHex := kp.PrivateHex()
	return hexToBase64(edHex), hexToBase64(mlHex)
}

// HybridKeyPairFromPrivateHex rebuilds a keypair from hex private
// keys.  Ed25519 accepts either a 32-byte seed or a 64-byte private
// key; ML-DSA-65 accepts either a 32-byte seed or its packed private
// key.
func HybridKeyPairFromPrivateHex(edPrivHex, mldsaPrivHex string) (*HybridKeyPair, error) {
	ed, err := hex.DecodeString(edPrivHex)
	if err != nil {
		return nil, ErrFormat
	}
	ml, err := hex.DecodeString(mldsaPrivHex)
	if err != nil {
		return nil, ErrFormat
	}
	return hybridKeyPairFromPrivateBytes(ed, ml)
}

// HybridKeyPairFromPrivateBase64 rebuilds a keypair from base64
// private keys.
func HybridKeyPairFromPrivateBase64(edPrivB64, mldsaPrivB64 string) (*HybridKeyPair, error) {
	ed, err := base64.StdEncoding.DecodeString(edPrivB64)
	if err != nil {
		return nil, ErrFormat
	}
	ml, err := base64.StdEncoding.DecodeString(mldsaPrivB64)
	if err != nil {
		return nil, ErrFormat
	}
	return hybridKeyPairFromPrivateBytes(ed, ml)
}

func hybridKeyPairFromPrivateBytes(edRaw, mlRaw []byte) (*HybridKeyPair, error) {
	var edPriv ed25519.PrivateKey
	switch len(edRaw) {
	case ed25519.SeedSize:
		edPriv = ed25519.NewKeyFromSeed(edRaw)
	case ed25519.PrivateKeySize:
		edPriv = ed25519.PrivateKey(append([]byte(nil), edRaw...))
	default:
		return nil, ErrFormat
	}

	var mlPriv *mldsa65.PrivateKey
	switch len(mlRaw) {
	case mldsa65.SeedSize:
		var seed [mldsa65.SeedSize]byte
		copy(seed[:], mlRaw)
		_, mlPriv = mldsa65.NewKeyFromSeed(&seed)
	case mldsa65.PrivateKeySize:
		mlPriv = new(mldsa65.PrivateKey)
		if err := mlPriv.UnmarshalBinary(mlRaw); err != nil {
			return nil, ErrFormat
		}
	default:
		return nil, ErrFormat
	}

	return &HybridKeyPair{
		Ed25519Public:  edPriv.Public().(ed25519.PublicKey),
		Ed25519Private: edPriv,
		MLDSAPublic:    mlPriv.Public().(*mldsa65.PublicKey),
		MLDSAPrivate:   mlPriv,
	}, nil
}

// HybridSign signs payload with both keys, returning hex signatures.
func (kp *HybridKeyPair) HybridSign(payload []byte) (edSigHex, mldsaSigHex string, err error) {
	if kp == nil || len(kp.Ed25519Private) != ed25519.PrivateKeySize || kp.MLDSAPrivate == nil {
		return "", "", ErrFormat
	}
	edSig := ed25519.Sign(kp.Ed25519Private, payload)
	mlSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(kp.MLDSAPrivate, payload, nil, false, mlSig); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(edSig), hex.EncodeToString(mlSig), nil
}

// HybridVerify checks both signatures over payload.  It returns
// ErrSignature unless the Ed25519 AND the ML-DSA-65 signatures are
// both valid for their respective public keys.
func HybridVerify(edPubHex, mldsaPubHex string, payload []byte, edSigHex, mldsaSigHex string) error {
	edPub, err := decodeHexExact(edPubHex, ed25519.PublicKeySize)
	if err != nil {
		return ErrSignature
	}
	edSig, err := decodeHexExact(edSigHex, ed25519.SignatureSize)
	if err != nil {
		return ErrSignature
	}
	if !ed25519.Verify(ed25519.PublicKey(edPub), payload, edSig) {
		return ErrSignature
	}

	mlPubRaw, err := decodeHexExact(mldsaPubHex, mldsa65.PublicKeySize)
	if err != nil {
		return ErrSignature
	}
	mlSig, err := decodeHexExact(mldsaSigHex, mldsa65.SignatureSize)
	if err != nil {
		return ErrSignature
	}
	var mlPub mldsa65.PublicKey
	if err := mlPub.UnmarshalBinary(mlPubRaw); err != nil {
		return ErrSignature
	}
	if !mldsa65.Verify(&mlPub, payload, nil, mlSig) {
		return ErrSignature
	}
	return nil
}

func validHybridPubHex(edPubHex, mldsaPubHex string) bool {
	if _, err := decodeHexExact(edPubHex, ed25519.PublicKeySize); err != nil {
		return false
	}
	_, err := decodeHexExact(mldsaPubHex, mldsa65.PublicKeySize)
	return err == nil
}

func validHybridSigHex(edSigHex, mldsaSigHex string) bool {
	if _, err := decodeHexExact(edSigHex, ed25519.SignatureSize); err != nil {
		return false
	}
	_, err := decodeHexExact(mldsaSigHex, mldsa65.SignatureSize)
	return err == nil
}

// HybridKEMKeyPair holds the X25519 and ML-KEM-768 private keys used
// to unwrap a secstore2 vault key.
type HybridKEMKeyPair struct {
	X25519Private *ecdh.PrivateKey
	MLKEMPrivate  *mlkem.DecapsulationKey768
}

// GenerateHybridKEMKeyPair creates a fresh X25519 + ML-KEM-768
// keypair.
func GenerateHybridKEMKeyPair() (*HybridKEMKeyPair, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlPriv, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &HybridKEMKeyPair{X25519Private: xPriv, MLKEMPrivate: mlPriv}, nil
}

// PublicHex returns the X25519 and ML-KEM-768 public keys as hex.
func (kp *HybridKEMKeyPair) PublicHex() (x25519PubHex, mlkemPubHex string) {
	if kp == nil || kp.X25519Private == nil || kp.MLKEMPrivate == nil {
		return "", ""
	}
	return hex.EncodeToString(kp.X25519Private.PublicKey().Bytes()),
		hex.EncodeToString(kp.MLKEMPrivate.EncapsulationKey().Bytes())
}

// PublicBase64 returns the X25519 and ML-KEM-768 public keys as
// standard base64.
func (kp *HybridKEMKeyPair) PublicBase64() (x25519PubB64, mlkemPubB64 string) {
	xHex, mlHex := kp.PublicHex()
	return hexToBase64(xHex), hexToBase64(mlHex)
}

// PrivateHex returns the X25519 private key and the ML-KEM-768
// 64-byte seed as hex.
func (kp *HybridKEMKeyPair) PrivateHex() (x25519PrivHex, mlkemPrivHex string) {
	if kp == nil || kp.X25519Private == nil || kp.MLKEMPrivate == nil {
		return "", ""
	}
	return hex.EncodeToString(kp.X25519Private.Bytes()),
		hex.EncodeToString(kp.MLKEMPrivate.Bytes())
}

// PrivateBase64 returns the X25519 private key and ML-KEM-768 seed as
// standard base64.
func (kp *HybridKEMKeyPair) PrivateBase64() (x25519PrivB64, mlkemPrivB64 string) {
	xHex, mlHex := kp.PrivateHex()
	return hexToBase64(xHex), hexToBase64(mlHex)
}

// HybridKEMKeyPairFromPrivateHex rebuilds a KEM keypair from hex
// private keys.  The ML-KEM value is the 64-byte d||z seed.
func HybridKEMKeyPairFromPrivateHex(x25519PrivHex, mlkemPrivHex string) (*HybridKEMKeyPair, error) {
	xRaw, err := hex.DecodeString(x25519PrivHex)
	if err != nil {
		return nil, ErrFormat
	}
	mlRaw, err := hex.DecodeString(mlkemPrivHex)
	if err != nil {
		return nil, ErrFormat
	}
	return hybridKEMKeyPairFromPrivateBytes(xRaw, mlRaw)
}

// HybridKEMKeyPairFromPrivateBase64 rebuilds a KEM keypair from
// base64 private keys.
func HybridKEMKeyPairFromPrivateBase64(x25519PrivB64, mlkemPrivB64 string) (*HybridKEMKeyPair, error) {
	xRaw, err := base64.StdEncoding.DecodeString(x25519PrivB64)
	if err != nil {
		return nil, ErrFormat
	}
	mlRaw, err := base64.StdEncoding.DecodeString(mlkemPrivB64)
	if err != nil {
		return nil, ErrFormat
	}
	return hybridKEMKeyPairFromPrivateBytes(xRaw, mlRaw)
}

func hybridKEMKeyPairFromPrivateBytes(xRaw, mlRaw []byte) (*HybridKEMKeyPair, error) {
	if len(xRaw) != 32 {
		return nil, ErrFormat
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xRaw)
	if err != nil {
		return nil, ErrFormat
	}
	mlPriv, err := mlkem.NewDecapsulationKey768(mlRaw)
	if err != nil {
		return nil, ErrFormat
	}
	return &HybridKEMKeyPair{X25519Private: xPriv, MLKEMPrivate: mlPriv}, nil
}

// HybridKEMEnvelope is the wrapped vault-key ciphertext.  It carries
// the ephemeral X25519 public key, the ML-KEM-768 ciphertext, and the
// AES-256-GCM nonce and ciphertext.
type HybridKEMEnvelope struct {
	V               int    `json:"v"`
	EphemeralX25519 string `json:"ephemeral_x25519"` // hex
	MLKEMCiphertext string `json:"mlkem_ciphertext"` // base64
	Nonce           string `json:"nonce"`            // base64
	Wrapped         string `json:"wrapped"`          // base64
}

// HybridKEMWrap wraps a data-encryption key for the recipient's
// X25519 + ML-KEM-768 public key.  Both shared secrets are mixed with
// HKDF-SHA256; the derived key encrypts dek under AES-256-GCM.
func HybridKEMWrap(x25519PubHex, mlkemPubHex string, dek []byte) (*HybridKEMEnvelope, error) {
	if len(dek) == 0 {
		return nil, ErrEmpty
	}
	xRaw, err := hex.DecodeString(x25519PubHex)
	if err != nil || len(xRaw) != 32 {
		return nil, ErrFormat
	}
	xPub, err := ecdh.X25519().NewPublicKey(xRaw)
	if err != nil {
		return nil, ErrFormat
	}
	mlRaw, err := hex.DecodeString(mlkemPubHex)
	if err != nil {
		return nil, ErrFormat
	}
	mlPub, err := mlkem.NewEncapsulationKey768(mlRaw)
	if err != nil {
		return nil, ErrFormat
	}

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xShared, err := eph.ECDH(xPub)
	if err != nil {
		return nil, err
	}
	mlShared, mlCt := mlPub.Encapsulate()
	ephPub := eph.PublicKey().Bytes()
	key, err := deriveHybridKEMKey(xShared, mlShared, ephPub, mlCt)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	wrapped := gcm.Seal(nil, nonce, dek, nil)

	return &HybridKEMEnvelope{
		V:               hybridKEMVersion,
		EphemeralX25519: hex.EncodeToString(ephPub),
		MLKEMCiphertext: base64.StdEncoding.EncodeToString(mlCt),
		Nonce:           base64.StdEncoding.EncodeToString(nonce),
		Wrapped:         base64.StdEncoding.EncodeToString(wrapped),
	}, nil
}

// HybridKEMUnwrap recovers the data-encryption key from an envelope.
func HybridKEMUnwrap(kp *HybridKEMKeyPair, env *HybridKEMEnvelope) ([]byte, error) {
	if kp == nil || kp.X25519Private == nil || kp.MLKEMPrivate == nil || env == nil {
		return nil, ErrFormat
	}
	if env.V != hybridKEMVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrKEM, env.V)
	}
	ephRaw, err := hex.DecodeString(env.EphemeralX25519)
	if err != nil || len(ephRaw) != 32 {
		return nil, ErrKEM
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, ErrKEM
	}
	xShared, err := kp.X25519Private.ECDH(ephPub)
	if err != nil {
		return nil, ErrKEM
	}
	mlCt, err := base64.StdEncoding.DecodeString(env.MLKEMCiphertext)
	if err != nil {
		return nil, ErrKEM
	}
	mlShared, err := kp.MLKEMPrivate.Decapsulate(mlCt)
	if err != nil {
		return nil, ErrKEM
	}
	key, err := deriveHybridKEMKey(xShared, mlShared, ephRaw, mlCt)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, ErrKEM
	}
	wrapped, err := base64.StdEncoding.DecodeString(env.Wrapped)
	if err != nil {
		return nil, ErrKEM
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrKEM
	}
	dek, err := gcm.Open(nil, nonce, wrapped, nil)
	if err != nil {
		return nil, ErrKEM
	}
	return dek, nil
}

func deriveHybridKEMKey(xShared, mlShared, ephPub, mlCt []byte) ([]byte, error) {
	if len(xShared) == 0 || len(mlShared) == 0 || len(ephPub) == 0 || len(mlCt) == 0 {
		return nil, ErrKEM
	}
	ikm := make([]byte, 0, len(xShared)+len(mlShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, mlShared...)

	saltInput := make([]byte, 0, len(ephPub)+len(mlCt))
	saltInput = append(saltInput, ephPub...)
	saltInput = append(saltInput, mlCt...)
	salt := sha256.Sum256(saltInput)

	key, err := hkdf.Key(sha256.New, ikm, salt[:], hybridKEMInfo, 32)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func decodeHexExact(s string, n int) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n {
		return nil, ErrFormat
	}
	return b, nil
}

func hexToBase64(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}
