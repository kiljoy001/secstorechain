package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/tendermint/tendermint/abci/types"
	"github.com/tendermint/tendermint/version"
	dbm "github.com/tendermint/tm-db"
)

// Response codes (shared by CheckTx and DeliverTx).
const (
	CodeOK        uint32 = 0
	CodeBadFormat uint32 = 1
	CodeDevice    uint32 = 2
	CodeSignature uint32 = 3
	CodeStale     uint32 = 4
	CodeDigest    uint32 = 5
	CodeDID       uint32 = 6
	CodeRevoked   uint32 = 7
)

const ProtocolVersion uint64 = 1

var (
	stateKey         = []byte("state")
	devicesKey       = []byte("devices")
	hybridDevicesKey = []byte("hybrid_devices")
	blobPrefix       = "blob/"
)

// State is the persisted application header.
type State struct {
	Height  int64  `json:"height"`
	AppHash []byte `json:"app_hash"`
	Size    int64  `json:"size"`

	DIDExtensionsHash       string `json:"did_extensions_hash,omitempty"`
	DIDExtensionsActivation int64  `json:"did_extensions_activation,omitempty"`
}

type Application struct {
	types.BaseApplication
	db            dbm.DB
	state         State
	devices       map[string]bool   // hex ed25519 pubs allowed to write
	hybridDevices map[string]string // ed25519 pub hex -> bound ML-DSA-65 pub hex
	extensions    *DIDExtensions
	currentHeight int64 // header height set by BeginBlock for the current block
}

// BeginBlock records the height of the block whose transactions are being
// delivered, so activation is decided by the block height, not the last
// committed height.
func (a *Application) BeginBlock(req types.RequestBeginBlock) types.ResponseBeginBlock {
	a.currentHeight = req.Header.Height
	return types.ResponseBeginBlock{}
}

// blockHeight is the height currently being processed. Outside BeginBlock
// (mempool CheckTx, tests that commit directly) it is the next block.
func (a *Application) blockHeight() int64 {
	if a.currentHeight > 0 {
		return a.currentHeight
	}
	return a.state.Height + 1
}

var _ types.Application = (*Application)(nil)

// New opens (or creates) the application state in dir.  An empty
// dir is an in-memory database, for tests.  No extensions are configured:
// the pre-activation legacy behaviour applies.
func New(dir string) (*Application, error) { return newApplication(dir, nil) }

// NewWithDIDExtensions opens the application with a DID-extension configuration.
func NewWithDIDExtensions(dir string, ext *DIDExtensions) (*Application, error) {
	return newApplication(dir, ext)
}

func newApplication(dir string, ext *DIDExtensions) (*Application, error) {
	var db dbm.DB
	var err error
	if dir == "" {
		db = dbm.NewMemDB()
	} else {
		db, err = dbm.NewGoLevelDB("secstorechain", dir)
		if err != nil {
			return nil, err
		}
	}
	app := &Application{
		db:            db,
		devices:       map[string]bool{},
		hybridDevices: map[string]string{},
		extensions:    ext,
	}
	if b, err := db.Get(stateKey); err == nil && len(b) > 0 {
		if err := json.Unmarshal(b, &app.state); err != nil {
			return nil, err
		}
	}
	if app.state.DIDExtensionsHash != "" {
		if ext == nil || ext.Hash() != app.state.DIDExtensionsHash {
			if app.state.Height >= app.state.DIDExtensionsActivation {
				_ = db.Close()
				if ext == nil {
					return nil, fmt.Errorf("did extensions: configuration required at height %d", app.state.Height)
				}
				return nil, fmt.Errorf("did extensions: configuration hash mismatch at height %d", app.state.Height)
			}
		}
	} else if ext != nil && app.state.Height >= ext.ActivationHeight {
		_ = db.Close()
		return nil, fmt.Errorf("did extensions: state has no configuration hash at height %d", app.state.Height)
	}
	if b, err := db.Get(devicesKey); err == nil && len(b) > 0 {
		var devs []string
		if err := json.Unmarshal(b, &devs); err != nil {
			return nil, err
		}
		for _, d := range devs {
			app.devices[d] = true
		}
	}
	if b, err := db.Get(hybridDevicesKey); err == nil && len(b) > 0 {
		var bindings map[string]string
		if err := json.Unmarshal(b, &bindings); err != nil {
			return nil, err
		}
		for ed, ml := range bindings {
			app.hybridDevices[ed] = ml
		}
	}
	return app, nil
}

// Enroll adds a device public key (hex) to the write allowlist.
// It persists across restarts; at genesis it is set by InitChain.
func (a *Application) Enroll(pubhex string) error {
	if _, err := hex.DecodeString(pubhex); err != nil || len(pubhex) != 64 {
		return ErrFormat
	}
	a.devices[pubhex] = true
	return a.saveDevices()
}

func (a *Application) saveDevices() error {
	devs := make([]string, 0, len(a.devices))
	for d := range a.devices {
		devs = append(devs, d)
	}
	sort.Strings(devs)
	b, err := json.Marshal(devs)
	if err != nil {
		return err
	}
	return a.db.Set(devicesKey, b)
}

// EnrollHybrid adds a device and binds its Ed25519 and ML-DSA-65
// public keys together.  Version 2 writes must use the bound ML-DSA-65
// key; this is what prevents a classical-only forger from choosing a
// fresh ML-DSA key to complete the hybrid pair.
func (a *Application) EnrollHybrid(edPubHex, mldsaPubHex string) error {
	if !validHybridPubHex(edPubHex, mldsaPubHex) {
		return ErrFormat
	}
	a.devices[edPubHex] = true
	a.hybridDevices[edPubHex] = mldsaPubHex
	if err := a.saveDevices(); err != nil {
		return err
	}
	return a.saveHybridDevices()
}

func (a *Application) saveHybridDevices() error {
	b, err := json.Marshal(a.hybridDevices)
	if err != nil {
		return err
	}
	return a.db.Set(hybridDevicesKey, b)
}

// bindHybridDevice pins a device's ML-DSA-65 key on its first v2 use.
// The pin is deterministic: every validator applies transactions in
// the same order, so every node reaches the same binding.
func (a *Application) bindHybridDevice(edPubHex, mldsaPubHex string) (uint32, string) {
	if bound, ok := a.hybridDevices[edPubHex]; ok {
		if bound != mldsaPubHex {
			return CodeDevice, "hybrid device key mismatch"
		}
		return CodeOK, "ok"
	}
	a.hybridDevices[edPubHex] = mldsaPubHex
	if err := a.saveHybridDevices(); err != nil {
		delete(a.hybridDevices, edPubHex)
		return CodeBadFormat, err.Error()
	}
	return CodeOK, "ok"
}

func (a *Application) saveState() error {
	b, err := json.Marshal(a.state)
	if err != nil {
		return err
	}
	return a.db.Set(stateKey, b)
}

func blobKey(user, name string) []byte {
	return []byte(blobPrefix + user + "/" + name)
}

func (a *Application) getRecord(user, name string) (*Record, error) {
	b, err := a.db.Get(blobKey(user, name))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, nil
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// checkTx validates a tx against current state.  It is used by
// both ABCI entry points; DeliverTx re-runs it so a transaction
// that passed the mempool check earlier can never apply stale.
func (a *Application) checkTx(raw []byte) (*Tx, uint32, string) {
	tx, err := ParseTx(raw)
	if err == ErrDigest {
		return nil, CodeDigest, err.Error()
	}
	if err != nil {
		return nil, CodeBadFormat, err.Error()
	}
	if err := tx.Verify(); err != nil {
		return nil, CodeSignature, err.Error()
	}
	if tx.V == 2 && isDIDOp(tx.Op) {
		return a.checkDIDTx(tx)
	}
	if !a.devices[tx.Pub] {
		return nil, CodeDevice, ErrDevice.Error()
	}
	if tx.V == 2 {
		if bound, ok := a.hybridDevices[tx.Pub]; ok && bound != tx.PubMLDSA {
			return nil, CodeDevice, "hybrid device key mismatch"
		}
	}
	cur, err := a.getRecord(tx.User, tx.Name)
	if err != nil {
		return nil, CodeBadFormat, err.Error()
	}
	var ce, cr uint32
	if cur != nil {
		ce, cr = cur.Epoch, cur.Revision
	}
	if tx.Epoch < ce || (tx.Epoch == ce && tx.Revision <= cr) {
		return nil, CodeStale,
			fmt.Sprintf("%s: chain has epoch %d revision %d", ErrStale, ce, cr)
	}
	return tx, CodeOK, "ok"
}

func (a *Application) CheckTx(req types.RequestCheckTx) types.ResponseCheckTx {
	_, code, log := a.checkTx(req.Tx)
	return types.ResponseCheckTx{Code: code, Log: log, GasWanted: 1}
}

func (a *Application) DeliverTx(req types.RequestDeliverTx) types.ResponseDeliverTx {
	tx, code, log := a.checkTx(req.Tx)
	if code != CodeOK {
		return types.ResponseDeliverTx{Code: code, Log: log}
	}
	if isDIDOp(tx.Op) {
		code, log := a.deliverDID(tx)
		if code != CodeOK {
			return types.ResponseDeliverTx{Code: code, Log: log}
		}
		a.state.Size++
		return types.ResponseDeliverTx{Code: CodeOK, Log: "ok", Events: []types.Event{{
			Type: "did",
			Attributes: []types.EventAttribute{
				{Key: []byte("did"), Value: []byte(tx.DID), Index: true},
				{Key: []byte("op"), Value: []byte(tx.Op), Index: true},
				{Key: []byte("epoch"), Value: []byte(fmt.Sprint(tx.Epoch)), Index: true},
				{Key: []byte("revision"), Value: []byte(fmt.Sprint(tx.Revision)), Index: true},
			},
		}}}
	}
	if tx.V == 2 {
		if code, log := a.bindHybridDevice(tx.Pub, tx.PubMLDSA); code != CodeOK {
			return types.ResponseDeliverTx{Code: code, Log: log}
		}
	}
	key := blobKey(tx.User, tx.Name)
	if tx.Op == "rm" {
		if err := a.db.Delete(key); err != nil {
			return types.ResponseDeliverTx{Code: CodeBadFormat, Log: err.Error()}
		}
	} else {
		rec := Record{Epoch: tx.Epoch, Revision: tx.Revision,
			Digest: tx.Digest, By: tx.Pub, Blob: tx.Blob}
		b, err := json.Marshal(rec)
		if err != nil {
			return types.ResponseDeliverTx{Code: CodeBadFormat, Log: err.Error()}
		}
		if err := a.db.Set(key, b); err != nil {
			return types.ResponseDeliverTx{Code: CodeBadFormat, Log: err.Error()}
		}
	}
	a.state.Size++
	return types.ResponseDeliverTx{Code: CodeOK, Log: "ok", Events: []types.Event{{
		Type: "secstore",
		Attributes: []types.EventAttribute{
			{Key: []byte("user"), Value: []byte(tx.User), Index: true},
			{Key: []byte("name"), Value: []byte(tx.Name), Index: true},
			{Key: []byte("op"), Value: []byte(tx.Op), Index: true},
		},
	}}}
}

func (a *Application) Info(req types.RequestInfo) types.ResponseInfo {
	data := fmt.Sprintf(`{"size":%d,"devices":%d`, a.state.Size, len(a.devices))
	if a.extensions != nil {
		data += fmt.Sprintf(`,"did_extensions_hash":%q,"did_extensions_activation":%d`,
			a.extensions.Hash(), a.extensions.ActivationHeight)
	}
	data += "}"
	return types.ResponseInfo{
		Data:             data,
		Version:          version.ABCIVersion,
		AppVersion:       ProtocolVersion,
		LastBlockHeight:  a.state.Height,
		LastBlockAppHash: a.state.AppHash,
	}
}

// InitChain installs the genesis device allowlist:
// AppStateBytes is JSON {"devices":["<hex pub>", ...]} and optionally
// {"hybrid_devices":[{"ed25519":"<hex>","mldsa65":"<hex>"}, ...]}.
func (a *Application) InitChain(req types.RequestInitChain) types.ResponseInitChain {
	if len(req.AppStateBytes) > 0 {
		var g struct {
			Devices       []string `json:"devices"`
			HybridDevices []struct {
				Ed25519 string `json:"ed25519"`
				MLDSA65 string `json:"mldsa65"`
			} `json:"hybrid_devices"`
		}
		if err := json.Unmarshal(req.AppStateBytes, &g); err == nil {
			for _, d := range g.Devices {
				a.devices[d] = true
			}
			for _, hd := range g.HybridDevices {
				if validHybridPubHex(hd.Ed25519, hd.MLDSA65) {
					a.devices[hd.Ed25519] = true
					a.hybridDevices[hd.Ed25519] = hd.MLDSA65
				}
			}
			_ = a.saveDevices()
			_ = a.saveHybridDevices()
		}
	}
	if a.extensions != nil && a.extensions.ActivationHeight <= 1 {
		a.state.DIDExtensionsHash = a.extensions.Hash()
		a.state.DIDExtensionsActivation = a.extensions.ActivationHeight
		_ = a.saveState()
	}
	return types.ResponseInitChain{Validators: req.Validators}
}

// Query serves /blob/<user>/<name> (the record JSON), /did/<id>
// (the committed DID Document JSON) and /list/<user> (a JSON array of
// names).
func (a *Application) Query(req types.RequestQuery) types.ResponseQuery {
	path := req.Path
	if path == "" {
		path = string(req.Data)
	}
	switch {
	case strings.HasPrefix(path, "/blob/"):
		rest := strings.TrimPrefix(path, "/blob/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 {
			return types.ResponseQuery{Code: CodeBadFormat, Log: "want /blob/<user>/<name>"}
		}
		rec, err := a.getRecord(parts[0], parts[1])
		if err != nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: err.Error()}
		}
		if rec == nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: "does not exist", Height: a.state.Height}
		}
		b, _ := json.Marshal(rec)
		return types.ResponseQuery{Code: CodeOK, Log: "exists", Key: req.Data, Value: b, Height: a.state.Height}
	case path == "/dids":
		prefix := []byte(didStoragePrefix)
		it, err := a.db.Iterator(prefix, []byte(didStoragePrefix+"~"))
		if err != nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: err.Error()}
		}
		defer it.Close()
		var dids []string
		for ; it.Valid(); it.Next() {
			dids = append(dids, DIDPrefix+strings.TrimPrefix(string(it.Key()), didStoragePrefix))
		}
		if dids == nil {
			dids = []string{}
		}
		b, _ := json.Marshal(dids)
		return types.ResponseQuery{Code: CodeOK, Log: "ok", Key: []byte("/dids"), Value: b, Height: a.state.Height}
	case strings.HasPrefix(path, "/did/"):
		id, err := ParseDIDID(strings.TrimPrefix(path, "/did/"))
		if err != nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: "want /did/<id>"}
		}
		doc, err := a.getDID(id)
		if err != nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: err.Error()}
		}
		if doc == nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: "does not exist", Height: a.state.Height}
		}
		b, _ := json.Marshal(doc)
		return types.ResponseQuery{Code: CodeOK, Log: DIDContentType, Key: []byte(doc.ID), Value: b, Height: a.state.Height}
	case strings.HasPrefix(path, "/list/"):
		user := strings.TrimPrefix(path, "/list/")
		prefix := []byte(blobPrefix + user + "/")
		it, err := a.db.Iterator(prefix, []byte(blobPrefix+user+"/~"))
		if err != nil {
			return types.ResponseQuery{Code: CodeBadFormat, Log: err.Error()}
		}
		defer it.Close()
		var names []string
		for ; it.Valid(); it.Next() {
			names = append(names, strings.TrimPrefix(string(it.Key()), string(prefix)))
		}
		if names == nil {
			names = []string{}
		}
		b, _ := json.Marshal(names)
		return types.ResponseQuery{Code: CodeOK, Log: "ok", Key: req.Data, Value: b, Height: a.state.Height}
	default:
		return types.ResponseQuery{Code: CodeBadFormat, Log: "unknown query path"}
	}
}

// Commit hashes the whole blob and DID state so any divergence
// between validators is visible in the app hash.
func (a *Application) Commit() types.ResponseCommit {
	h := sha256.New()
	hashRange := func(prefix string) {
		it, err := a.db.Iterator([]byte(prefix), []byte(prefix+"~"))
		if err != nil {
			return
		}
		defer it.Close()
		for ; it.Valid(); it.Next() {
			h.Write(it.Key())
			h.Write(it.Value())
		}
	}
	hashRange(blobPrefix)
	hashRange(didStoragePrefix)
	height := a.blockHeight()
	if a.extensions != nil && height >= a.extensions.ActivationHeight {
		hash := a.extensions.Hash()
		h.Write([]byte("did-extensions-v1"))
		h.Write([]byte(hash))
		h.Write([]byte(strconv.FormatInt(a.extensions.ActivationHeight, 10)))
		a.state.DIDExtensionsHash = hash
		a.state.DIDExtensionsActivation = a.extensions.ActivationHeight
	}
	sum := h.Sum(nil)
	a.state.AppHash = sum
	a.state.Height = height
	a.currentHeight = 0
	_ = a.saveState()
	return types.ResponseCommit{Data: sum}
}
