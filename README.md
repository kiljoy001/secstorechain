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
| `secstoresync` | client: `keygen`, `pubkey`, `push`, `pull`, `list`, `validators` |
| 9mint `tendermint` | the consensus node (separate repo) |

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
