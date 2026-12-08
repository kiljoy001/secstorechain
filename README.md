# secstorechain

Blockchain sync for secstore files, so machines stop syncing them
by hand.  Classic Tendermint (the [9mint](https://github.com/kiljoy001/9mint)
fork, v0.34.24) orders and replicates **ciphertext only**: each
`(user, name)` holds the current secstore2 blob plus its
`(epoch, revision)` version.  The chain never sees a password or
plaintext; encryption stays in
[secstore2](../../hellatablet/secstore2/README.md) on each machine.

## How it works

- A write is a transaction signed by an enrolled **device key**
  (Ed25519, separate from validator consensus keys and from the
  secstore2 transport keys):

  ```json
  {"v":1,"op":"put","user":"alice","name":"factotum","epoch":2,
   "revision":3,"digest":"<store digest hex>","blob":"<base64>",
   "pub":"<device pub hex>","sig":"<signature hex>"}
  ```

  The signature covers a canonical payload binding every field,
  the blob through its SHA-384.

- The ABCI app checks, in both `CheckTx` and `DeliverTx`:
  signature, device enrollment, blob size, digest shape, and the
  version CAS — a write applies only if its `(epoch, revision)`
  is strictly newer than the committed one.  Two machines that
  edit offline cannot quietly overwrite each other; the loser is
  rejected as stale and re-pulls.  `epoch` bumps on password
  change, `revision` on every put, matching secstore2.

- Reads are plain ABCI queries (`/blob/<user>/<name>`,
  `/list/<user>`): any node answers from committed state, so
  unlock stays local-first — a tablet caches the blob in its
  secstore2 store and only needs the chain to refresh or recover.

- Validators: no fixed privileged set.  `secstoresync validators`
  samples the candidate fleet nodes at random (crypto/rand
  shuffle, first *n*) for the genesis set; who validates is a
  coin flip among enrolled machines, and Tendermint rotates the
  proposer every block after that.

## Pieces

| binary | role |
|---|---|
| `secstoreapp` | ABCI application (socket server, like 9mint's kvstore) |
| `secstoresync` | secstore blob client: `keygen`, `pubkey`, `push`, `pull`, `list`, `validators` |
| `didgateway` | HTTP/CORS `application/did+json` gateway in front of `9mint` RPC |
| `didctl` | Hybrid Ed25519 + ML-DSA-65 `did:9mint` CLI with encrypted `euro-factotum-key-v1` keyfiles |
| `did9pfs` | Native 9P2000 filesystem over `9mint` (`/status`, `/submit`, `/dids/<id>`) |
| 9mint `tendermint` | the consensus node (separate repo: `github.com/kiljoy001/9mint`) |

Genesis carries the device allowlist:

```json
"app_state": {"devices": ["<ed25519 pub hex>", "..."]}
```

`secstoreapp -devices FILE` also enrolls keys from a file (one
hex pubkey per line) for app restarts before genesis or for
out-of-band enrollment.

## Run it (host)

```sh
go build -o /tmp/secstoreapp ./cmd/secstoreapp
go build -o /tmp/secstoresync ./cmd/secstoresync
go test ./...

9mint init --home /tmp/node          # set app_state.devices in genesis
secstoreapp -addr tcp://127.0.0.1:26658 -home /tmp/appdb
9mint node --home /tmp/node --proxy_app tcp://127.0.0.1:26658

secstoresync keygen -out dev.key     # enroll its pub at genesis
secstoresync push -rpc http://127.0.0.1:26657 -key dev.key \
  -user alice -name factotum -file blob.bin -epoch 2 -revision 1
secstoresync pull -rpc http://127.0.0.1:26657 \
  -user alice -name factotum -out blob.bin
```

`e2e.sh` runs the whole flow against a real node (signed push,
byte-identical pull, stale rejection, unenrolled-device
rejection).

## Tablet

The tablet runs no consensus.  It carries `secstore2-arm`,
`secstoresync-arm` (GOOS=linux GOARCH=arm), a device key, and
`scripts/secstore-chain.sh` (in hellatablet), which keeps the
legacy unlock contract — password on stdin — while replacing the
manual local/remote file juggling: pull the committed blob into
the local secstore2 store, decrypt, load factotum.  Setting the
identity's secstore field to `chain!<rpc-url>` makes the
supervisor use it instead of the legacy sync.


## Version 2: Hybrid Post-Quantum `did:9mint` & Native 9P2000

Version 2 transactions add **BSI TR-02102 hybrid Ed25519 + ML-DSA-65** signatures (and `X25519 + ML-KEM-768` KEM support) plus tokenless W3C DID operations (`did_put`, `did_rotate`, `did_revoke`) with dual-homed **HTTPS + Yggdrasil (`200::/7`)** service endpoint validation and monotonic `(epoch, revision)` CAS.

- **Live browser playground:** https://scottjguyton.dev/euro-social/
- **Companion C# / WASM / DisVM + formal verification (Dafny, Z3, TLA+):** https://github.com/kiljoy001/euro-factotum
- **Live 6-node `euro-9mint-1` cluster (Debian, Alpine, and 9front over Yggdrasil):**
  - https://scottjguyton.dev/9mint/status
  - https://halatha.rentonsoftworks.com/9mint/status

### CLI (`didctl`) & HTTP Gateway (`didgateway`)

```sh
go build -o didgateway ./cmd/didgateway
go build -o didctl ./cmd/didctl

./didgateway -listen 127.0.0.1:8090 -rpc http://127.0.0.1:26657 &

export DIDCTL_PASS='your-passphrase'
./didctl keygen
./didctl put -aka "acct:you@mastodon.instance,@you:matrix.homeserver"
./didctl resolve -did did:9mint:<id>
```

Encrypted keyfiles use format `euro-factotum-key-v1` (PBKDF2-SHA256 200,000 iterations + AES-256-GCM) and are byte-for-byte interoperable with the browser WASM app.

### Native 9P2000 Mount (`did9pfs`) & Plan 9 / 9front Support

All five binaries cross-compile natively for **Plan 9 / 9front (`GOOS=plan9 GOARCH=amd64`)**:

```sh
GOOS=plan9 GOARCH=amd64 go build -o secstoreapp ./cmd/secstoreapp
GOOS=plan9 GOARCH=amd64 go build -o didgateway  ./cmd/didgateway
GOOS=plan9 GOARCH=amd64 go build -o didctl      ./cmd/didctl
GOOS=plan9 GOARCH=amd64 go build -o did9pfs     ./cmd/did9pfs
```

On 9front, mount the live BFT DID chain directly into your namespace:

```rc
did9pfs -listen 127.0.0.1:5649 -rpc http://127.0.0.1:26657 &
srv -n tcp!127.0.0.1!5649 did9p /n/did
cat /n/did/status
ls -l /n/did/dids
cat /n/did/dids/<id>
```

## License

MIT — see [LICENSE](LICENSE).
