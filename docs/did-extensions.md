# Configurable DID document extensions

Status: proposed `did-extensions-v1`. This is the specification for the secstorechain
change; the red tests and implementation follow in separate commits. It does not change
`did_put`, `did_rotate`, `did_revoke`, the key model or the signature rules.

## The problem

`DIDDocument` in `app/did.go` is a fixed struct. `getDID` (`app/did.go:212`) unmarshals into
it, and `putDID` marshals it back. Any top-level JSON member the struct does not name is
**silently dropped** by `encoding/json`. That is how the missing `verifiableCredential` field
went unnoticed: the document round-tripped without it, so a caller could not tell whether the
field was absent or unsupported.

The fix is not another hand-added field. The DID document gets a configurable extension
mechanism: the operator lists the extra top-level members the chain accepts, with their JSON
kind, bounds and validator. Adding a field becomes a configuration change. Only a genuinely new
validator kind needs code.

## Core fields and the extension map

`DIDDocument` keeps its fixed core members exactly as they are:

```text
@context, id, alsoKnownAs, verificationMethod, authentication,
assertionMethod, service, epoch, revision, revoked
```

It also holds the configured extension members in `map[string]json.RawMessage`. The map is
inlined at the top level on the wire; it is not nested under an `extensions` object. Marshal
and unmarshal must:

- decode the core members into their fixed fields and the remaining top-level members into the
  map, preserving each value's bytes;
- on marshal, emit the core members and every map member at the top level, with deterministic
  ordering (sorted keys, no insignificant whitespace) so the app hash is stable;
- fail rather than drop a member. A top-level member that is not a core field and not in the
  configuration is an error.

The raw values are preserved for round-trip. Validation may inspect them; it must not rewrite
them. The credential proof inside an extension is over the credential's own canonical bytes, not
over the enclosing document.

## The configuration file

A JSON file, passed to `secstoreapp` with `-did-extensions FILE`. Example:

```json
{
  "version": 1,
  "activation_height": 123456,
  "extensions": {
    "verifiableCredential": {
      "kind": "array",
      "max_encoded_bytes": 65536,
      "max_array_items": 64,
      "validator": "credentials",
      "issuer_service_type": "FogClusterOwner",
      "subject_service_type": "FogSilo9P",
      "match_address": true
    }
  }
}
```

- `version` is the configuration format version; only `1` is accepted now.
- `activation_height` is the first block height at which the extensions are accepted and
  enforced. It must be greater than 0. **Before it, the node runs in legacy mode**: non-core
  top-level members are silently dropped exactly as the current binary does, whether or not the
  file is present, so an upgraded node (or one started without the file) produces the same app
  hash as a not-yet-upgraded validator during rollout. Rejection of unconfigured members begins
  only at or after `activation_height`.
- `extensions` maps the exact top-level member name to its rule.
- `name` is the map key and must be a bounded ASCII identifier that is not a core field and does
  not start with `@`.
- `kind` is one of `array`, `object`, `string`, `number`, `bool`.
- `max_encoded_bytes` is the maximum length of the value's encoded JSON, counted in bytes.
- `max_array_items` is required for `array` and must be omitted for other kinds.
- `validator` is one of `none` and `credentials`. Any other value is a configuration error.
- The `credentials` validator additionally takes
  `issuer_service_type` (required), `subject_service_type` (optional) and `match_address`
  (optional, default false). These are only meaningful with `validator: "credentials"`.
- Unknown configuration keys are errors, not ignored. The file is closed-schema.
- The file is not on chain. Its canonical hash is (next section).

A missing or empty configuration, or a height below `activation_height`, is **legacy mode**:
non-core top-level members are silently dropped, byte-identical to today's binary. This is
required for rollout: rejecting unknown members before activation would make an upgraded node
diverge from the validators still running the old binary (or from a node started without the
file). At or after `activation_height`, a missing configuration is a startup failure: the node
cannot know the rules and must not serve legacy behaviour while the rest of the chain enforces
them. From activation, unconfigured members are rejected and configured members are validated
and preserved.

## Validation

For every `did_put`, `did_rotate` and `did_revoke` document, and for every document read by the
`credentials` validator, validation is deterministic and uses only the parsed document, the
configuration and committed application state:

1. Every non-core top-level member must be configured. Otherwise the transaction fails with
   `CodeBadFormat` and a message naming the member and the configuration file.
2. The value must match its configured `kind`.
3. The encoded value must not exceed `max_encoded_bytes`; an array must not exceed
   `max_array_items`.
4. The configured validator runs. `none` accepts any value of the right kind and bounds.
5. `credentials` validates every element of the array:
   - the element is a JSON object with a string `issuer`, an object `credentialSubject`, and a
     `proof` object;
   - the issuer is a DID string; the issuer's DID document exists, is not revoked, and has a
     service entry whose `type` is `issuer_service_type` (the membership profile uses
     `FogClusterOwner`);
   - the `proof` verifies the credential's canonical bytes against the issuer document's
     current hybrid Ed25519 + ML-DSA-65 key (`HybridEd25519MLDSA65_2026`, the same verification
     the app already uses for DID signatures); the proof envelope is `type`,
     `verificationMethod`, `proofValue`, `proofValueMlDsa65`, and an optional
     `created`/`proofPurpose`. The canonical bytes are **RFC 8785 JSON Canonicalization Scheme
     (JCS)** over the credential object with the `proof` member removed. Go and C# must both
     implement JCS; Go's default `encoding/json` output is not used (it routes numbers through
     `float64` and HTML-escapes `<`, `>`, `&`), and neither is a language-specific struct field
     order. Sign and verify exactly the JCS bytes, not the enclosing document's bytes;
   - `credentialSubject.id` is a DID string; the subject DID document exists and is not
     revoked;
   - if `subject_service_type` is set, the subject document has a service entry of that type;
   - if `match_address` is true, `credentialSubject.address` is a string equal to the Yggdrasil
     `200::/7` endpoint of the subject's `subject_service_type` entry.
6. A failure is a semantic rejection: `CheckTx` and `DeliverTx` return `CodeBadFormat` (or the
   existing more specific code where one applies) with a bounded, clear message. No partial
   document is stored.

**Numbers.** A credential's numeric values must be integers with absolute value at most
2^53 − 1. A larger value is encoded as a JSON string, not a number: `fogmember` already does
this for `start_ticks` and `status_ticks`. A number outside |n| ≤ 2^53 − 1 is rejected by the
validator, not rounded. RFC 8785 serializes numbers as IEEE-754 doubles (ECMAScript formatting),
and RFC 8785 section 3.2.2.3 and I-JSON require integers outside the exact range to be
represented as strings; accepting one as a number would make the JCS bytes depend on a lossy
conversion.

Error messages are part of the contract because operators diagnose configuration mistakes from
them. Examples:

```text
did: unknown extension "verifiableCredential" (not in did-extensions.json)
did: extension "verifiableCredential": kind array, got object
did: extension "verifiableCredential": 70000 bytes exceeds max_encoded_bytes 65536
did: credential 3: issuer did:9mint:fog-owner has no FogClusterOwner service
did: credential 3: proof does not verify against the issuer's current key
did: credential 3: subject did:9mint:pop-os is revoked
```

Credential validation runs at **write time**, against the state at that block. A credential is
stored as written. A later issuer key rotation, issuer service removal or subject revocation does
**not** rewrite the stored document and does **not** retroactively fail it. A reader must
re-verify the stored credential against current state: the issuer's current key and
`FogClusterOwner` entry, and the subject's current revocation and `FogSilo9P` endpoint. The Fog
join check in `MembershipDid.md` does this; the chain's stored bytes are evidence, not a standing
authorization.

The one existing writer checked, Online_Resume's `NineMintClient`, emits only core fields, so
post-activation rejection of unknown members breaks no current client.

The core fields keep their existing validation. This change does not alter the `id`/`epoch`/
`revision` CAS, `Revoked`, the service dual-homing rule, `did_rotate`'s old-key rule,
`did_revoke`, or any signature domain.

## Consensus safety and the configuration hash

Extension acceptance is a consensus rule: every validator must apply the same configuration at
the same height, or their application hashes diverge.

- **Canonical hash.** The configuration is parsed into its closed struct, re-encoded with
  deterministic JSON (sorted object keys, no insignificant whitespace), and hashed with SHA-256.
  The file's byte layout, comments and key order do not matter; the parsed meaning does. The
  hash covers `version`, `activation_height` and every extension rule.
- **Reported.** `secstoreapp` prints the hash at startup and reports it in ABCI `Info` (in the
  `Data` JSON, e.g. `"did_extensions_hash"` and `"did_extensions_activation"`), so an operator
  can compare all six validators before activation.
- **In state.** Before `activation_height` the configuration is inert and its hash is reported
  only in `Info`, never persisted, so the app hash stays byte-identical to the legacy binary. At
  the activation height (or at `InitChain` when activation is at genesis) the app persists the
  hash and activation height in its application state. From that block the app hash covers them,
  so a validator with a different configuration produces a different app hash at the first block
  at or after activation. The disagreement is detectable as a stalled or diverged chain, not
  silent.
- **Fail closed.** A node starting with a current height at or after the activation height whose
  configuration is missing, or whose hash differs from the one in state, refuses to start rather
  than serve a divergent app. Before activation, a missing configuration is legacy and a
  provided configuration is inert: its hash is logged and visible in `Info`, not enforced.
- **Determinism.** Validation must not consult wall-clock time, local files, map iteration order
  or any per-node state. Map keys are serialized in sorted order. Error text is not part of the
  app hash; only the persisted config hash and the stored documents are.

### Rollout on `euro-9mint-1`

Rolling this out to the live chain is **not part of this task**. When it is done, the sequence
is:

1. Freeze the file and compute its canonical hash with the app's `-print-did-extensions-hash`
   path (or read the startup/`Info` value on a staging node). Distribute the exact file; verify
   the hash on every host.
2. Choose `activation_height` in a maintenance window, far enough ahead for all six validator
   operators to install and restart (for example current height + 1000 blocks). The activation
   height is inside the hashed configuration, so changing it changes the hash.
3. Restart each `secstoreapp` with `-did-extensions FILE` **before** the activation height. Each
   node's `Info` must report the same `did_extensions_hash`. A mismatch is a stop, not a wait.
4. At the activation height all six enforce the same rules. Watch the app hash across validators;
   a divergence identifies a node with a different configuration. That node is stopped and
   corrected before it can help commit a different history.
5. A later change is a new configuration with a new activation height, not an edit in place.
   (Multiple staged configurations are out of scope for v1.)

## Code surface

- `DIDDocument` keeps its core fields and gains the inline extension map with custom
  marshal/unmarshal.
- A configuration type and loader for `did-extensions.json`; `app.New` takes it (or the
  application is configured before `InitChain`).
- `cmd/secstoreapp` gains `-did-extensions FILE` and a way to print the canonical hash.
- `Application.Info` reports the hash and activation height; the app state stores them.
- `DIDDocument.Validate` (or the extension validator it calls) enforces the rules above.
- `checkDIDTx` maps extension validation failures to `CodeBadFormat`; the transaction envelope
  and signing payloads are unchanged.
- `getDID`/`putDID` round-trip the extensions instead of dropping them.

## Tests (the next commit, before implementation)

The order is spec, then failing tests, then implementation, each committed separately. The
tests are:

- **Unit:** configuration parsing (closed schema, every kind, missing/extra keys, bounds,
  activation height), unknown extension rejection with the exact error, each kind/size/item
  limit, marshal/unmarshal round-trip preserving raw bytes and deterministic key order,
  `credentials` happy path and each failure (issuer missing service, bad proof, revoked subject,
  address mismatch, too many items, the exact integer bound 2^53 − 1 accepted and 2^53
  rejected), `Info` hash, state hash at activation, fail-closed startup.
- **Property (`gopter` or `testing/quick`):** generated extension values of each kind round-trip
  byte-for-byte through marshal/unmarshal; generated configurations hash deterministically
  regardless of key order; validation is deterministic across repeated runs.
- **Legacy equivalence:** for a document with extra top-level members, a node with a future
  `activation_height` (or no configuration file) produces the same bytes and app hash as the old
  binary: the extra members are dropped, not rejected. The test compares the pre-activation path
  against a fixture produced by the legacy encoding.
- **Cross-language JCS vector:** `testdata/` holds one fixed credential, its RFC 8785 JCS bytes
  and the SHA-384 of those bytes. The Go tests recompute the JCS bytes and the SHA-384 and
  compare; the C# signer (the Fog/owner-agent implementation) verifies the same fixture. The
  vector includes a nested object, an array, a Unicode string, a large tick value encoded as a
  JSON string, and `<`, `>`, `&` characters, so the two implementations are pinned to identical
  bytes before any credential is accepted. A separate rejection case covers a number outside
  |n| ≤ 2^53 − 1, which must fail rather than be rounded; the boundary case 2^53 − 1 is
  accepted. A JCS mismatch is a signature failure, not a format variation.
- **Fuzz:** `go test -fuzz` on the extension/document parser and the credential proof parser;
  arbitrary top-level members, kinds, sizes and credential bytes must produce a bounded error or
  a stored value, never a panic, silent drop or unbounded allocation.
- **Mutation:** the repository's mutation gate on the new configuration/validator component;
  no surviving mutants in the rejection, bounds or hash paths. Review survivors; do not exempt
  authorization or persistence code.
- **Regression:** existing `go test ./...` stays green; existing DID documents with only core
  fields round-trip unchanged; `did_rotate`/`did_revoke`/signature tests are untouched.

## Out of scope

- Enabling or rolling out the extension on the live `euro-9mint-1` chain. This task ends with the
  implementation and tests in the worktree.
- New validator kinds beyond `none` and `credentials`; that is the only case that needs code.
- The credential schema itself. The Fog membership profile defines `verifiableCredential` and its
  fields; this document defines the generic validator that checks them.
- Key handling, `did_rotate`, `did_revoke`, the signing domains and the transaction envelope.
