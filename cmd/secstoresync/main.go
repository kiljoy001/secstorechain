// secstoresync is the secstorechain client: it moves encrypted
// secstore2 blobs between a local store and the chain, so machines
// stop syncing secstore files by hand.
//
//	keygen                     make a device tx-signing key
//	push   -file BLOB          submit a signed put tx (CAS versioned)
//	pull   -out FILE           fetch the committed blob
//	list                       list a user's names on chain
//	validators -candidates F   pick a random validator set for genesis
//
// The blob is opaque ciphertext here; encryption and the password
// stay in secstore2.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"

	rpchttp "github.com/tendermint/tendermint/rpc/client/http"

	"secstorechain/app"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "pubkey":
		err = cmdPubkey(os.Args[2:])
	case "push":
		err = cmdPush(os.Args[2:])
	case "pull":
		err = cmdPull(os.Args[2:])
	case "list":
		err = cmdList(os.Args[2:])
	case "validators":
		err = cmdValidators(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "secstoresync:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: secstoresync keygen|push|pull|list|validators [flags]")
	os.Exit(2)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "key file (default stdout hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hexkey := hex.EncodeToString(priv)
	if *out == "" {
		fmt.Println(hexkey)
	} else {
		if err := os.WriteFile(*out, []byte(hexkey+"\n"), 0600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
	}
	fmt.Fprintf(os.Stderr, "pub %s\n", hex.EncodeToString(pub))
	return nil
}

func cmdPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	key := fs.String("key", "", "device key file (hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	priv, err := loadKey(*key)
	if err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("key file: want %d-byte private key hex", ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(raw), nil
}

func client(rpc string) (*rpchttp.HTTP, error) {
	return rpchttp.New(rpc, "/websocket")
}

func cmdPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC")
	key := fs.String("key", "", "device key file (hex)")
	user := fs.String("user", "", "store user")
	name := fs.String("name", "factotum", "blob name")
	file := fs.String("file", "", "blob file to submit")
	epoch := fs.Uint("epoch", 0, "blob epoch")
	rev := fs.Uint("revision", 0, "blob revision")
	digest := fs.String("digest", "", "store digest hex (default: sha384 of file)")
	rm := fs.Bool("rm", false, "remove instead of put")
	if err := fs.Parse(args); err != nil {
		return err
	}
	priv, err := loadKey(*key)
	if err != nil {
		return err
	}
	tx := &app.Tx{V: 1, Op: "put", User: *user, Name: *name,
		Epoch: uint32(*epoch), Revision: uint32(*rev), Digest: *digest}
	var blob []byte
	if *rm {
		tx.Op = "rm"
		if tx.Digest == "" {
			tx.Digest = strings.Repeat("0", 96)
		}
	} else {
		blob, err = os.ReadFile(*file)
		if err != nil {
			return err
		}
		tx.Blob = base64.StdEncoding.EncodeToString(blob)
		if tx.Digest == "" {
			tx.Digest = sha384hex(blob)
		}
	}
	if err := tx.Sign(priv); err != nil {
		return err
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	c, err := client(*rpc)
	if err != nil {
		return err
	}
	res, err := c.BroadcastTxCommit(context.Background(), raw)
	if err != nil {
		return err
	}
	if res.CheckTx.Code != 0 {
		return fmt.Errorf("check tx rejected: code %d: %s", res.CheckTx.Code, res.CheckTx.Log)
	}
	if res.DeliverTx.Code != 0 {
		return fmt.Errorf("deliver tx rejected: code %d: %s", res.DeliverTx.Code, res.DeliverTx.Log)
	}
	fmt.Fprintf(os.Stderr, "committed %s %s/%s epoch %d revision %d at height %d\n",
		tx.Op, tx.User, tx.Name, tx.Epoch, tx.Revision, res.Height)
	return nil
}

func cmdPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC")
	user := fs.String("user", "", "store user")
	name := fs.String("name", "factotum", "blob name")
	out := fs.String("out", "", "write blob here (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rec, err := queryBlob(*rpc, *user, *name)
	if err != nil {
		return err
	}
	blob, err := base64.StdEncoding.DecodeString(rec.Blob)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(blob)
		return err
	}
	if err := os.WriteFile(*out, blob, 0600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s/%s epoch %d revision %d digest %s by %s (height %d)\n",
		*user, *name, rec.Epoch, rec.Revision, rec.Digest, rec.By, 0)
	return nil
}

func queryBlob(rpc, user, name string) (*app.Record, error) {
	c, err := client(rpc)
	if err != nil {
		return nil, err
	}
	res, err := c.ABCIQuery(context.Background(), "/blob/"+user+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	if res.Response.Code != 0 {
		return nil, fmt.Errorf("query: %s", res.Response.Log)
	}
	var rec app.Record
	if err := json.Unmarshal(res.Response.Value, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	rpc := fs.String("rpc", "http://127.0.0.1:26657", "node RPC")
	user := fs.String("user", "", "store user")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := client(*rpc)
	if err != nil {
		return err
	}
	res, err := c.ABCIQuery(context.Background(), "/list/"+*user, nil)
	if err != nil {
		return err
	}
	if res.Response.Code != 0 {
		return fmt.Errorf("query: %s", res.Response.Log)
	}
	fmt.Println(string(res.Response.Value))
	return nil
}

type candidate struct {
	Name   string `json:"name"`
	PubKey string `json:"pub_key"` // base64 tendermint ed25519 consensus pubkey
	Power  int64  `json:"power"`
}

// cmdValidators samples n candidates at random (crypto/rand
// Fisher�Yates) for a genesis validator set, so no fixed set of
// machines is privileged as "the validators".
func cmdValidators(args []string) error {
	fs := flag.NewFlagSet("validators", flag.ContinueOnError)
	file := fs.String("candidates", "", "JSON array of {name, pub_key, power}")
	n := fs.Int("n", 4, "validators to pick")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var cands []candidate
	if err := json.Unmarshal(b, &cands); err != nil {
		return err
	}
	if len(cands) == 0 {
		return fmt.Errorf("no candidates")
	}
	for i := len(cands) - 1; i > 0; i-- {
		m, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return err
		}
		j := int(m.Int64())
		cands[i], cands[j] = cands[j], cands[i]
	}
	if *n < len(cands) {
		cands = cands[:*n]
	}
	type genesisValidator struct {
		Address string `json:"address,omitempty"`
		PubKey  struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"pub_key"`
		Power string `json:"power"`
		Name  string `json:"name"`
	}
	out := make([]genesisValidator, 0, len(cands))
	for _, c := range cands {
		var gv genesisValidator
		gv.PubKey.Type = "tendermint/PubKeyEd25519"
		gv.PubKey.Value = c.PubKey
		p := c.Power
		if p <= 0 {
			p = 10
		}
		gv.Power = fmt.Sprint(p)
		gv.Name = c.Name
		out = append(out, gv)
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func sha384hex(b []byte) string {
	h := sha512.Sum384(b)
	return hex.EncodeToString(h[:])
}
