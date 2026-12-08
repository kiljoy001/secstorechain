// didctl manages persistent, passphrase-encrypted BSI TR-02102 hybrid
// post-quantum identities (Ed25519 + ML-DSA-65) and settles/resolves/revokes
// did:9mint documents on a live 9mint BFT cluster via didgateway.
//
// Encrypted keyfiles use format "euro-factotum-key-v1" (PBKDF2-SHA256 +
// AES-256-GCM), 100% interoperable with https://scottjguyton.dev/euro-social/.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"secstorechain/app"
)

const (
	keyfileFormat     = "euro-factotum-key-v1"
	innerKeyType      = "hybrid-signature-v1"
	pbkdf2Iterations  = 200_000
	fingerprintDomain = "EuroFactotum/HybridPublicKey/v1\x00"
	defaultGateway    = "http://127.0.0.1:8090"
	defaultYggdrasil  = "https://[200:ab5a:efcf:14eb:70fb:a6a0:198d:b95a]/"
)

type encryptedKeyfile struct {
	Format     string `json:"format"`
	DID        string `json:"did"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type innerKeyPayload struct {
	Type        string `json:"type"`
	Ed25519Seed string `json:"ed25519Seed"`
	MLDSA65Seed string `json:"mlDsa65Seed"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "pubkey":
		err = cmdPubkey(os.Args[2:])
	case "put":
		err = cmdPut(os.Args[2:])
	case "resolve":
		err = cmdResolve(os.Args[2:])
	case "revoke":
		err = cmdRevoke(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "didctl:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: didctl <command> [flags]

commands:
  keygen   mint a new encrypted hybrid Ed25519 + ML-DSA-65 keyfile
  pubkey   print the did:9mint identifier and public keys from a keyfile
  put      sign and settle a did:9mint document on 9mint via didgateway
  resolve  fetch a committed did:9mint document from didgateway
  revoke   permanently revoke a did:9mint identity on 9mint
`)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", defaultKeyPath(), "output encrypted keyfile path")
	pass := fs.String("pass", "", "passphrase (or set DIDCTL_PASS)")
	_ = fs.Parse(args)

	pw, err := resolvePassphrase(*pass)
	if err != nil {
		return err
	}

	edSeed := make([]byte, ed25519.SeedSize)
	mlSeed := make([]byte, mldsa65.SeedSize)
	if _, err := rand.Read(edSeed); err != nil {
		return err
	}
	if _, err := rand.Read(mlSeed); err != nil {
		return err
	}

	kp, fp, err := keypairFromSeeds(edSeed, mlSeed)
	if err != nil {
		return err
	}
	did := app.DIDForID(fp)

	raw, err := encryptKeyfile(did, edSeed, mlSeed, pw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(*out, raw, 0o600); err != nil {
		return err
	}
	edPub, mlPub := kp.PublicHex()
	fmt.Printf("wrote %s (mode 0600)\n", *out)
	fmt.Printf("did:     %s\n", did)
	fmt.Printf("ed25519: %s\n", edPub)
	fmt.Printf("mldsa65: %s... (%d bytes)\n", mlPub[:32], len(mlPub)/2)
	return nil
}

func cmdPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	keyPath := fs.String("key", defaultKeyPath(), "encrypted keyfile path")
	pass := fs.String("pass", "", "passphrase (or set DIDCTL_PASS)")
	_ = fs.Parse(args)

	pw, err := resolvePassphrase(*pass)
	if err != nil {
		return err
	}
	kp, fp, err := loadKeyfile(*keyPath, pw)
	if err != nil {
		return err
	}
	edPub, mlPub := kp.PublicHex()
	fmt.Printf("did:     %s\n", app.DIDForID(fp))
	fmt.Printf("ed25519: %s\n", edPub)
	fmt.Printf("mldsa65: %s\n", mlPub)
	return nil
}

func cmdPut(args []string) error {
	fs := flag.NewFlagSet("put", flag.ExitOnError)
	keyPath := fs.String("key", defaultKeyPath(), "encrypted keyfile path")
	pass := fs.String("pass", "", "passphrase (or set DIDCTL_PASS)")
	gw := fs.String("gateway", defaultGateway, "didgateway base URL")
	akaCSV := fs.String("aka", "", "comma-separated alsoKnownAs handles (e.g. acct:you@mastodon.social,@you:matrix.org)")
	httpsEP := fs.String("https", "", "HTTPS service endpoint (default: https://scottjguyton.dev/did/9mint/<id>)")
	yggEP := fs.String("ygg", defaultYggdrasil, "Yggdrasil 200::/7 service endpoint")
	epoch := fs.Uint("epoch", 1, "monotonic epoch")
	rev := fs.Uint("rev", 1, "monotonic revision")
	_ = fs.Parse(args)

	pw, err := resolvePassphrase(*pass)
	if err != nil {
		return err
	}
	kp, fp, err := loadKeyfile(*keyPath, pw)
	if err != nil {
		return err
	}
	did := app.DIDForID(fp)
	edPub, mlPub := kp.PublicHex()

	var aka []string
	for _, item := range strings.Split(*akaCSV, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			aka = append(aka, item)
		}
	}
	httpsURL := strings.TrimSpace(*httpsEP)
	if httpsURL == "" {
		httpsURL = "https://scottjguyton.dev/did/9mint/" + fp
	}

	keyID := did + "#key-1"
	doc := &app.DIDDocument{
		Context:     []string{app.DIDContext},
		ID:          did,
		AlsoKnownAs: aka,
		VerificationMethod: []app.DIDVerificationMethod{{
			ID:                  keyID,
			Type:                app.HybridVerificationMethodType,
			Controller:          did,
			PublicKeyHex:        edPub,
			PublicKeyMLDSA65Hex: mlPub,
		}},
		Authentication:  []string{keyID},
		AssertionMethod: []string{keyID},
		Service: []app.DIDService{{
			ID:              did + "#agent",
			Type:            "EuroFactotumAgent",
			ServiceEndpoint: []string{httpsURL, strings.TrimSpace(*yggEP)},
		}},
		Epoch:    uint32(*epoch),
		Revision: uint32(*rev),
		Revoked:  false,
	}

	tx := &app.Tx{
		V:        2,
		Op:       "did_put",
		Epoch:    uint32(*epoch),
		Revision: uint32(*rev),
		DID:      did,
		Document: doc,
	}
	if err := tx.SignHybrid(kp); err != nil {
		return err
	}
	return postTx(*gw, tx)
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	keyPath := fs.String("key", defaultKeyPath(), "encrypted keyfile path")
	pass := fs.String("pass", "", "passphrase (or set DIDCTL_PASS)")
	gw := fs.String("gateway", defaultGateway, "didgateway base URL")
	epoch := fs.Uint("epoch", 1, "monotonic epoch")
	rev := fs.Uint("rev", 2, "monotonic revision (must be > current)")
	_ = fs.Parse(args)

	pw, err := resolvePassphrase(*pass)
	if err != nil {
		return err
	}
	kp, fp, err := loadKeyfile(*keyPath, pw)
	if err != nil {
		return err
	}
	did := app.DIDForID(fp)
	tx := &app.Tx{
		V:        2,
		Op:       "did_revoke",
		Epoch:    uint32(*epoch),
		Revision: uint32(*rev),
		DID:      did,
	}
	if err := tx.SignHybrid(kp); err != nil {
		return err
	}
	return postTx(*gw, tx)
}

func cmdResolve(args []string) error {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	did := fs.String("did", "", "did:9mint:<id> or bare <id>")
	gw := fs.String("gateway", defaultGateway, "didgateway base URL")
	_ = fs.Parse(args)

	id, err := app.ParseDIDID(*did)
	if err != nil {
		return fmt.Errorf("invalid -did: %w", err)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(strings.TrimRight(*gw, "/") + "/did/9mint/" + id)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, body, "", "  "); err != nil {
		fmt.Println(string(body))
		return nil
	}
	fmt.Println(pretty.String())
	return nil
}

func postTx(gw string, tx *app.Tx) error {
	raw, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(strings.TrimRight(gw, "/")+"/did/9mint", "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(body))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func keypairFromSeeds(edSeed, mlSeed []byte) (*app.HybridKeyPair, string, error) {
	if len(edSeed) != ed25519.SeedSize || len(mlSeed) != mldsa65.SeedSize {
		return nil, "", errors.New("invalid seed length")
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	var mlSeedArr [mldsa65.SeedSize]byte
	copy(mlSeedArr[:], mlSeed)
	mlPub, mlPriv := mldsa65.NewKeyFromSeed(&mlSeedArr)

	kp := &app.HybridKeyPair{
		Ed25519Public:  edPub,
		Ed25519Private: edPriv,
		MLDSAPublic:    mlPub,
		MLDSAPrivate:   mlPriv,
	}

	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(edPub)
	h.Write(mlPub.Bytes())
	fp := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	return kp, fp, nil
}

func encryptKeyfile(did string, edSeed, mlSeed []byte, passphrase string) ([]byte, error) {
	inner := innerKeyPayload{
		Type:        innerKeyType,
		Ed25519Seed: base64.RawURLEncoding.EncodeToString(edSeed),
		MLDSA65Seed: base64.RawURLEncoding.EncodeToString(mlSeed),
	}
	plain, err := json.Marshal(inner)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iterations, 32)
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
	ct := gcm.Seal(nil, nonce, plain, nil)

	env := encryptedKeyfile{
		Format:     keyfileFormat,
		DID:        did,
		KDF:        "pbkdf2-sha256",
		Iterations: pbkdf2Iterations,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	return json.MarshalIndent(env, "", "  ")
}

func loadKeyfile(path, passphrase string) (*app.HybridKeyPair, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var env encryptedKeyfile
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, "", fmt.Errorf("parse keyfile: %w", err)
	}
	if env.Format != keyfileFormat || env.KDF != "pbkdf2-sha256" {
		return nil, "", fmt.Errorf("unsupported keyfile format %q", env.Format)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, "", err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, "", err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, "", err
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, env.Iterations, 32)
	if err != nil {
		return nil, "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, "", errors.New("decryption failed (wrong passphrase?)")
	}

	var inner innerKeyPayload
	if err := json.Unmarshal(plain, &inner); err != nil {
		return nil, "", err
	}
	if inner.Type != innerKeyType {
		return nil, "", fmt.Errorf("unexpected inner key type %q", inner.Type)
	}
	edSeed, err := base64.RawURLEncoding.DecodeString(inner.Ed25519Seed)
	if err != nil {
		return nil, "", err
	}
	mlSeed, err := base64.RawURLEncoding.DecodeString(inner.MLDSA65Seed)
	if err != nil {
		return nil, "", err
	}
	return keypairFromSeeds(edSeed, mlSeed)
}

func resolvePassphrase(flagVal string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if env := os.Getenv("DIDCTL_PASS"); env != "" {
		return env, nil
	}
	return "", errors.New("provide a passphrase with -pass or DIDCTL_PASS")
}

func defaultKeyPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "euro-factotum", "identity.key.json")
}
