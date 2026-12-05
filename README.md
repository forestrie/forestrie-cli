# forestrie-cli

`forestrie` — the **participant CLI** for forestrie transparency logs
(SCITT / COSE receipts). Ships two ways — an npm package that runs on Node
(`npx @forestrie/forestrie-cli`) and a dependency-free static binary on
every GitHub release — both hosting the subcommands a participant needs to
deploy, sign, register, and verify against a forestrie log:

| Subcommand | What it does |
|---|---|
| `deploy` | Deploy a univocity instance (ES256 bootstrap is the paved path) |
| `sign-statement` | Produce a SCITT signed statement (plain COSE Sign1 with CWT claims) |
| `register` | Register a signed statement via SCRAPI, download the receipt |
| `register-grant` | Authorize a signer for a child/data log (one grant per signer) |
| `log wait-anchored` | Wait until a log is anchored, proven from public chain data |
| `complete-grant` | Self-create the `Forestrie-Grant` header from a checkpoint |
| `resolve-receipt` | Produce or freshen a COSE receipt — from tiles, or tile-free from a `.sth`/calldata chain (alias: `create-receipt`) |
| `decode-receipt` | Decode a COSE receipt — it is just COSE: Sign1 + MMR inclusion |
| `verify` | Verify a receipt offline — the same closer for every other subcommand |
| `fetch-accumulator` | Cache the on-chain accumulator as a `--known-accumulator` snapshot |
| `fetch-ks256-attestation` | Cache an ERC-1271 attestation for a KS256 contract root as a `--ks256-attestation` file |

Subcommands not yet implemented declare their real argument
surface and parse it, then exit non-zero with a structured `not_implemented`
error. `--json` emits that report as JSON on stdout. Implementations land
per-subcommand.

## Install from npm

```bash
npx @forestrie/forestrie-cli --help          # no install
npm install -g @forestrie/forestrie-cli      # then: forestrie --help
forestrie verify --help
```

**Runtime:** the npm package is a **Node** program — Node **>= 20.10** and
nothing else. Bun is the development and static-binary toolchain, not a
runtime requirement: nothing under `src/` uses a Bun-only API, and
`dist/cli.js` is built with `--target node`. If you would rather have no
runtime at all, take the static binary below.

## Install from a release

Every [GitHub release](https://github.com/forestrie/forestrie-cli/releases)
attaches prebuilt static binaries — `forestrie-darwin-arm64` and
`forestrie-linux-x64` — each with a `.sha256` sidecar. No runtime is
needed; just download, verify, and run:

```bash
target=darwin-arm64   # or: linux-x64
base=https://github.com/forestrie/forestrie-cli/releases/latest/download
curl -fsSLO "${base}/forestrie-${target}"
curl -fsSLO "${base}/forestrie-${target}.sha256"
shasum -a 256 -c "forestrie-${target}.sha256"
chmod +x "forestrie-${target}"
./forestrie-${target} --help
```

Releases are cut by pushing a `v*` tag; the workflow fails closed unless
the tag matches the `package.json` version
([release.yml](https://github.com/forestrie/forestrie-cli/blob/main/.github/workflows/release.yml)).
The same tag publishes the npm package
([publish.yml](https://github.com/forestrie/forestrie-cli/blob/main/.github/workflows/publish.yml)),
with npm trusted publishing and provenance attestation.

## Install from source

Requires [Bun](https://bun.sh) (pinned in `mise.toml`; `mise install`
works). All dependencies install **tokenless** from public npmjs — no
registry auth, no `.npmrc`:

```bash
bun install
bun run typecheck && bun test
bun run dev -- --help          # run from source
```

## Build the static binary

```bash
bun run build:binary            # host platform → dist/forestrie
bun run build:binary:linux-x64  # → dist/forestrie-linux-x64
bun run build:binary:darwin-arm64
./dist/forestrie --help
```

## Conventions

- Human output by default; `--json` for machine-readable output on stdout.
- `-v` / `--verbosity` per `@forestrie/cli-kit` reporting (`-1` silences
  stderr feedback; stdout stays pipeable).
- Env fallbacks: `FORESTRIE_BASE_URL`, `RPC_URL`, `GRANT_B64`,
  `OWNER_ADDRESS`, `DEPLOYER_KEY`, `FORESTRIE_CONFIG`; any string flag also
  accepts `${env:VAR}` / `${env}` whole-value templates.
- **ES256 is the paved path end-to-end**; KS256 appears only in the
  Safe / ERC-1271 aside.

## Usage

Minimal example per subcommand. `$FORESTRIE_BASE_URL`, `$RPC_URL`, and
`$GRANT_B64` are the env fallbacks from [Conventions](#conventions).

### `deploy`

```bash
forestrie deploy \
  --bootstrap-alg es256 \
  --bootstrap-es256-generate --bootstrap-es256-pem-out bootstrap.es256.pem \
  --owner-address 0xYourDeployer \
  --rpc-url "$RPC_URL" \
  --out deployment.json
```

```
ImutableUnivocity deployed at: 0xAbC…123
genesisLogId: 0f9a1c7e-…-…
chainId: 84532  txHash: 0x9f…21
wrote deployment record to deployment.json
```

### `sign-statement`

```bash
forestrie sign-statement \
  --key alice.es256.pem \
  --payload statement.json --content-type application/json \
  --out statement.cose
```

```
signed statement: plain COSE Sign1 (ES256)
  kid:       241115ab754013fcbf2e88544a369009d5d7de7f54497ad640ef28ad6237392c
  iss:       241115ab754013fcbf2e88544a369009d5d7de7f54497ad640ef28ad6237392c
  sub:       sha-256:9c3f8a5d0e6b17c4a2f1d8e05b6c93a7714f2e8d90ab35c6e1d47f80b92c5a13
  payload:   45 bytes (application/json)
  statement: 253 bytes -> statement.cose
```

Statements carry SCITT CWT claims (protected COSE header label 15,
covered by the signature). Defaults keep signing zero-config and
deterministic; every claim is settable:

- `--iss <string-or-uri>` — issuer (CWT claim 1). Default: the
  lowercase hex kid. The keyword `ckt` derives the RFC 9679 COSE Key
  Thumbprint URI (`urn:ietf:params:oauth:ckt:sha-256:…`) from the
  signing key — which also means a literal issuer named `ckt` is not
  expressible.
- `--sub <string-or-uri>` — subject the statement speaks about (CWT
  claim 2). Default: `sha-256:<hex>` of the payload bytes.
- `--iat now|<unix-seconds>` — issued-at (CWT claim 6). Omitted by
  default so repeated signing of the same payload is byte-identical.

Empty `--iss`/`--sub` values are rejected rather than silently
replaced with the defaults.

### `register`

```bash
forestrie register \
  --base-url "$FORESTRIE_BASE_URL" \
  --log-id "$LOG_ID" \
  --statement statement.cose \
  --grant-b64 "$GRANT_B64" \
  --out receipt.cbor
```

```
entryId: 0202020202020202…0001
statusUrl: https://.../register/.../entries/…
receiptUrl: …/receipt
wrote receipt (612 bytes) to receipt.cbor
```

A log is usable only once its authority is anchored on chain
([protocol ADR-0070](https://github.com/forestrie/protocol/blob/main/adr/adr-0070-sec-log-authority-anchored-before-use.md)).
Until then canopy answers 409 `authority-pending`, naming the log's
`state` and, when another log holds it up, `blockedBy`. `register` and
`register-grant` retry it within `--timeout`, paced by `Retry-After`,
and say why on stderr:

```
authority pending (attempt 1): log 8c2e4b…-… is not anchored on chain yet (state committed, blocked by 0f9a1c7e-…-…); retrying in 30s
```

409 `authority-conflict` is final and is not retried. A 503 with
`Retry-After` (canopy could not read the log's authority, or its queue is
full) is refused before anything is sequenced, and is retried the same
way.

### `register-grant`

```bash
forestrie register-grant \
  --base-url "$FORESTRIE_BASE_URL" \
  --owner-log "$OWNER_LOG_ID" --data-log "$DATA_LOG_ID" \
  --sign-with bootstrap.es256.pem \
  --out-b64 grant.b64
```

```
ownerLog: 0f9a1c7e-…-… (grant leaf)
dataLog: 8c2e4b…-… (authorized)
signer: 04a91f…
entryId: …
wrote completed grant base64 to grant.b64
```

### `log wait-anchored`

Wait until a log is anchored, proven from public chain data. No operator
answer is trusted.

```bash
# A child log: anchored once a checkpoint its owner published on chain
# includes its create grant.
forestrie log wait-anchored \
  --create-grant create-grant.b64 --receipt-url "$RECEIPT_URL" \
  --genesis genesis.cbor --rpc-url "$RPC_URL"

# A forest root: anchored once its contract is deployed, holds the
# genesis bootstrap key, and is rooted at no other log.
forestrie log wait-anchored --genesis genesis.cbor --rpc-url "$RPC_URL"
```

```
round 1: pending (receipt_newer_than_anchored_state): owner 0f9a1c7e-…-… has published up to size 1; the create grant is leaf 1
round 4: anchored (peak_in_current_state): owner 0f9a1c7e-…-…'s on-chain state (size 3) holds the create grant's peak
anchored (peak_in_current_state): owner 0f9a1c7e-…-…'s on-chain state (size 3) holds the create grant's peak
```

`--create-grant` is the completed grant `create-log --out-b64` wrote,
and `--receipt-url` is the `receiptUrl` it printed. The check hashes the
grant's leaf up a receipt's inclusion path and looks for the peak it
reaches, byte for byte, in the owner's current on-chain accumulator, then
in the accumulator of each checkpoint the owner has published. It reads
the contract's views and the owner's `publishCheckpoint` calldata, and
trusts no key. Each round reads the chain again (`--interval`, default
10 s) until `--timeout` (default 600 s). Each request gives up after
15 s, and the answer comes at most 15 s past `--timeout` (reason
`round_unfinished` if a round was cut off), so a server that never
answers cannot stall the wait. Requests that round had in flight still
run out their own caps before the process exits.

The receipt in the grant proves against the seal current when the grant
was sequenced, and a re-seal replaces that seal, so it may never reach
the chain. With `--receipt-url`, each round fetches the receipt again,
against the latest seal; without it, such a log never shows as
anchored. The fetched receipt is only a path: a wrong one reaches a peak
the chain never committed to, so canopy can delay the answer but not
fake it.

Once the contract has initialized a child (its first checkpoint), the
chain's record decides instead: the owner and root key it recorded must
be the grant's. It exits 0 once anchored. It exits non-zero at once when
the log can never anchor: a child the contract recorded under another
owner or key, or a forest root whose contract holds another bootstrap
key or is rooted at another log, is conflicted. It also exits non-zero
on timeout, printing the last answer.

It checks the log's own record only. Whether the owner log, or any log
above it, is itself conflicted needs that log's own create grant, which
the child's grant does not carry, so `anchored` does not rule it out.
canopy refuses writes under such a log with 409 `authority-conflict`,
naming it in `blockedBy`. With `--genesis` the contract
defaults to the genesis's, and both it and the RPC's chain must be the
genesis forest's. `--json` reports `status`, `reason`, `detail`,
`logId`, `ownerLogId`, `rounds` and `timedOut`.

`create-log --wait-anchored` runs the same wait once the log is
created, re-fetching the receipt it just got, given `--rpc-url` and
`--univocity` or `--genesis`; a forest root (`--self-referential`) needs
`--genesis`, and `--json` needs `--out-b64`, since the JSON report
comes only after the wait. It refuses a genesis for another chain or
contract before registering the create grant. The
completed grant is emitted before the wait starts, and the command
exits non-zero if the log does not anchor within `--anchor-timeout`.

### `complete-grant`

```bash
forestrie complete-grant \
  --grant grant.b64 \
  --checkpoint checkpoint.sth --massif massif.log \
  --out-b64 grant.completed.b64
```

```
complete-grant: leaf       — mmrIndex 0 (recovered from massif)
complete-grant: entry id   — 01010101010101010000000000000000 (idtimestamp from massif)
complete-grant: proof      — 1 node(s) to peak 1/2
complete-grant: checkpoint — sealed size 4, delegation cert copied: no
complete-grant: receipt    — 118 bytes attached (header 394)
```

Self-creates the `Forestrie-Grant` header from a checkpoint, without an
operator round-trip: it locates the grant's leaf in the local `--massif` blob
by its commitment hash (recovering the `mmrIndex` and the sequenced
idtimestamp), rebuilds the inclusion receipt against the checkpoint's pre-signed
peak, and attaches the receipt (in the array at header 394; its ts-leaf-data
carries the idtimestamp) — the same completed bearer
`register-grant` produces online. `--massif` is required (it carries the leaf);
`--idtimestamp <hex|path>` is a fallback for the rare massif with no index
region.

### `resolve-receipt`

One receipt producer (SCRAPI §2.4 "Resolve Receipt"; `create-receipt` is a
kept alias). The **source is chosen by the flags present**, not a `--mode`;
passing more than one source, or an under-specified one, errors with guidance.

```bash
# from tiles: rebuild the leaf→peak path from a massif and a checkpoint
forestrie resolve-receipt \
  --massif massif.log --checkpoint checkpoint.sth \
  --mmr-index 0 \
  --out receipt.cbor
```

```
resolve-receipt: massif     — index 0 (height 3, mmr indexes 0..3)
resolve-receipt: leaf       — mmrIndex 0 (from --mmr-index)
resolve-receipt: checkpoint — sealed size 4, 2 peak(s)
resolve-receipt: proof      — 1 node(s) to peak 1/2 (mmrIndex 2)
resolve-receipt: receipt    — 144 bytes -> receipt.cbor
```

Add `--univocity <address> --log-id <id> --rpc-url $RPC_URL` for a
chain-anchored (report-only) verification instead of a checkpoint-based
receipt.

#### Freshen a stale receipt (tile-free)

When log growth buries the peak a receipt commits to, **freshen** re-anchors
it to the current sealed state without tiles. `resolve-receipt --receipt
<stale>` plus a tile-free source extends the receipt's old inclusion path to
the latest peak and re-emits it. The leaf is recomputed exactly as
`verify` does, from the same entry-digest inputs: `--payload <statement>` for statement
receipts, or `--committed-grant`/`--committed-grant-file` for grant receipts.
The idtimestamp is read from the stale receipt's own ts-leaf-data, so no
`--entry-id` is needed.

```bash
# a STATEMENT receipt from a retained .sth chain (emitted under the chain's tail)
forestrie resolve-receipt \
  --receipt stale.cbor --checkpoint-chain ./checkpoints/ \
  --payload statement.cose \
  --in-place

# a GRANT receipt, same chain source
forestrie resolve-receipt \
  --receipt stale.cbor --checkpoint-chain ./checkpoints/ \
  --committed-grant-file grant.cbor \
  --in-place

# from on-chain publishCheckpoint calldata; calldata carries no peak receipts,
# so the latest .sth is supplied for emission, and --known-accumulator binds
# the folded state to a trusted snapshot
forestrie resolve-receipt \
  --receipt stale.cbor \
  --rpc-url $RPC_URL --univocity <address> --log-id <id> \
  --checkpoint latest.sth --known-accumulator accumulator.cbor \
  --committed-grant-file grant.cbor \
  --out fresh.cbor
```

`--in-place` rewrites the `--receipt` file (mutually exclusive with `--out`;
crash-safe — written to a sibling temp then atomically renamed). The freshened
receipt is a native receipt that verifies with plain `verify` against the
current state, and freshen fails closed (it never emits a receipt whose
recomputed peak does not match the folded latest accumulator).

#### Bind the freshened state (`--known-accumulator`)

Both freshen sources fold a consistency-proof chain to the current accumulator;
they differ only in the **emission checkpoint**. `--checkpoint-chain` emits under
the chain's own tail (self-contained — reach for it by default). The calldata
source borrows a **separately-supplied** latest `--checkpoint`, so pass
**`--known-accumulator <snapshot>`** (a `fetch-accumulator` capture) to bind the
folded state to a trusted chain read: freshen asserts it **equals your snapshot
at the same size** and fails closed otherwise (this also catches a lying/stale
RPC). `--known-accumulator` works with either source.

`--known-accumulator` anchors **freshness** — that the leaf roots into the
genuine current log — which is a *different* question from who sealed the state
or whether the log's authority chains back to genesis. Freshen never re-opens
those; it re-anchors an already-issued receipt to the current accumulator. Which
anchor proves what is the trust model: see
**[the trust model](https://github.com/forestrie/protocol/blob/main/spec/receipt-trust-model.md#freshen-and-the-attestor)**.

### `decode-receipt`

```bash
forestrie decode-receipt receipt.cbor
```

```
COSE_Sign1 — tagged 18 (COSE_Sign1) — 314 bytes
├─ protected: 1 (alg): -7 — ES256   4 (kid): 6c6c6c6c…   395 (vds): 3
├─ unprotected: inclusion proof — mmr index 4, path length 3, ts-leaf-data 0x01 ‖ idtimestamp
├─ payload: detached — recomputed from the inclusion path at verify time
└─ signature: 64 bytes
```

### `verify`

```bash
forestrie verify \
  --genesis genesis.cbor --receipt receipt.cbor --committed-grant "$GRANT_B64"
```

```
verify: parse     ok      — receipt COSE decodes; genesis trust root loads (ES256)
verify: signature ok      — checkpoint signature verifies under the genesis trust key
verify: inclusion ok      — proof path recomputes the checkpoint peak
verify: binding   ok      — leaf commits the entry-digest with the receipt's ts-leaf-data and index
PASS: receipt verified offline against the cached checkpoint
```

Add `--univocity <address> --log-id <id> --rpc-url $RPC_URL` to check the
receipt's peak against the on-chain accumulator instead of the checkpoint
signature — no operator trust required.

#### Trust anchors

`verify` takes four named trust anchors — pass whichever you hold:

- **`--known-log-key`** — a caller-known log owner key (env `KNOWN_LOG_KEY`):
  base64 `x||y` (a 64-byte ES256 key) or a 20-byte KS256 address (`0x` + 40
  hex, or base64); fully offline, checks the signature under a key you trust
  out of band (the SCITT / SSH-known-hosts posture). A KS256 address asserts,
  and does not prove, the key-to-log binding. `--genesis` may accompany it: it
  then supplies only the forest chain id an attestation must match.
- **`--genesis`** — a cached `genesis.cbor` (the univocity-instance root
  registration). Roots a receipt whose signer chains to that root owner; for a
  child log deeper in the hierarchy, reaching genesis is the grant-chain walk
  (still open) or the on-chain path below.
- **`--known-accumulator`** — a cached chain read (`forestrie fetch-accumulator`):
  verifies the peak against the on-chain accumulator, no operator trust and no
  signature needed. Never source it unauthenticated from the operator's tile
  store. Older receipts extend to a newer snapshot via `--massif`.
- **`--rpc-url`** — a live chain read; same as `--known-accumulator`, current.
- **`--checkpoint-chain`** — a retained `.sth` chain, folded from size 0 under
  the genesis root and/or `--known-log-key` (ES256 or KS256) by
  receipt-verify's shared verifier: every link's signature, the delegation
  certificate's `mmrStart`/`mmrEnd` window per link, and — once the receipt
  matches a link — certificate expiry at the leaf's time. Typed refusals
  (`delegation_out_of_range`, `delegation_expired`, `ks256_*`,
  `peak_not_in_checkpoint_chain`, …) are the anchor's `reason`.

What each actually proves — and how forestrie separates **split-view** (is this
a single, un-forked history) from **sealing** (who signed this state) from
**authority** (does the log chain to genesis, via grants — not `genesis.cbor`)
from **attribution** (who was authorised to sign this leaf) — is the trust
model: see
**[the trust model](https://github.com/forestrie/protocol/blob/main/spec/receipt-trust-model.md)**.
The receipt never expires, and the anchor never needs to be current — only
trusted.

**Chain anchors and the genesis forest.** With `--genesis`, a chain anchor must
belong to the genesis forest: `--univocity` and the RPC's `eth_chainId` (live
read), or the snapshot's recorded contract and chain (`--known-accumulator`),
must equal the genesis binding, else `verify` fails at stage `anchor` with
`anchor_forest_mismatch`. Without `--genesis` (a `--known-log-key` run) there
is no such check: the anchor is trusted as named.

**Chain-anchored fallback.** When offline verify cannot resolve the signature
— `delegation_invalid` (a child log's delegation does not chain to genesis), or
a KS256 root it cannot recover (`delegation_not_ks256`,
`ks256_root_not_recovered`, `ks256_root_requires_delegation`,
`ks256_attestation_*`) — a chain anchor still passes if the leaf and proof
path recompute to a peak in the anchored accumulator. The report is explicit:
the `signature` row is `anchored`, not `ok` ("not verified offline (<reason>);
authority from the on-chain accumulator"), `--json` adds `offlineReason` and
`authority: "on-chain"`, and the PASS line says the signature was not checked
offline. The authority is univocity, which accepts a checkpoint only if its
receipt verifies under the log's root key (ES256, or KS256 by ecrecover /
ERC-1271) or a delegate the root signed. It does **not** check delegation
expiry. The fallback never checks the receipt's signature, and the label-1000
certificate is in the unprotected header, so "`delegation_expired` and
`delegation_out_of_range` never fall back" is a diagnostic, not a guarantee: a
stripped or corrupted certificate reaches the fallback as another reason. What
the fallback does guarantee is content inclusion in the anchored log state,
which univocity authorised (and univocity does not check expiry). A
`--known-log-key` run never falls back.

A `--known-accumulator` snapshot is unsigned. Forest binding catches mistakes
(the wrong contract or chain, or a snapshot written by forestrie-cli 0.11.1 or
earlier, which recorded a shifted univocity address — re-run
`fetch-accumulator`), not a malicious snapshot supplier: trust the snapshot as
you would whoever fetched it, and pass `--log-id` to bind the log. A genesis
older than v2 carries no chain binding, so a chain-anchored run that needs it
fails closed ("this genesis predates chain binding (v1); chain-anchored verify
needs a v2 genesis").

Note that **freshness is not one of the four**. It is a weaker axis that bears
only on *coverage* — whether a given accumulator snapshot reaches your leaf —
and collapsing it into split-view is the specific confusion the trust model
warns against. Split-view is the load-bearing property; currency is at most the
`--rpc-url` "as of now" delta.

#### KS256 roots and `--ks256-attestation`

A genesis (or known-key) root that is a KS256 address verifies the receipt's
delegation certificate by ecrecover when the root is an EOA — pure, offline,
no chain call. A contract root (a Safe) cannot be recovered offline and fails
`ks256_root_not_recovered`; give `--ks256-attestation <file>` (from
`fetch-ks256-attestation`) and the certificate verifies as *valid under the
contract's signers at the attested block* — a narrower guarantee than a
signature by one key, reported as such. The attestation must bind the root
address, the certificate digest and signature, and the forest's genesis chain
id (`--genesis`; under `--known-log-key` without it the result is
`ks256_attestation_chain_unbound`). `--ks256-attestation` is repeatable (or
comma-separated): a Safe that rotated its delegate signs one certificate per
delegate, and each needs its own attestation, matched by certificate digest and
signature hash. All attestations matching a certificate are tried and the first that
resolves wins. Every attestation supplied is reported used (with the chain
links it carried), rejected (tried and refused), or unused with a reason
(`no_matching_certificate`, `not_needed`, `duplicate`) — human lines on stderr, `ks256.attestations` in
`--json`. With `--checkpoint-chain` the attestations vouch for every link's
certificate, and a KS256 genesis or known key roots the chain (attestations
there need `--genesis` for the chain id). Offline `verify` never calls the chain.
With a chain anchor, a KS256 failure above can instead be settled by the
on-chain accumulator (see *Chain-anchored fallback* under Trust anchors); the
report then says the signature was not checked offline.

### `fetch-accumulator`

```bash
forestrie fetch-accumulator \
  --univocity "$UNIVOCITY" --log-id "$LOG_ID" --rpc-url "$RPC_URL" \
  --out accumulator.cbor
```

Reads `logState(logId)` pinned to a block and writes the
`--known-accumulator` snapshot: canonical CBOR binding
`(chainId, univocity, logId, size, blockNumber, blockHash)` — anyone with
RPC can re-run the read at that block and confirm or disprove it.

### `fetch-ks256-attestation`

```bash
forestrie fetch-ks256-attestation \
  --receipt receipt.cbor --genesis genesis.cbor --rpc-url "$RPC_URL" \
  --out attestation.cbor              # [--root 0x… ] [--block <n>|latest]

forestrie verify --genesis genesis.cbor --ks256-attestation attestation.cbor …
```

Resolves one block (`--block`, default latest; a block whose number differs
from an explicit `--block` is refused), then reads the contract's code and calls
its ERC-1271 `isValidSignature(digest, signature)` with the receipt's delegation
certificate, both pinned by that block's **hash** (EIP-1898,
`requireCanonical`), so the recorded `blockHash` is the state actually read.
The call must return exactly one 32-byte word equal to the ERC-1271 magic
value, `0x1626ba7e` followed by 28 zero bytes: extra data, non-zero padding or a
short result (including a fallback that echoes the calldata, whose selector is
that same magic) is refused, as is a revert; other RPC errors are reported as
RPC failures, not as the contract refusing. It writes canonical CBOR binding
`(chainId, address, digest, signature hash, blockNumber, blockHash, magic)` —
anyone with RPC can re-run the call at that block. `--root` overrides the
genesis root; `--genesis` also supplies the chain the RPC must match. It
refuses, writing nothing, an EOA root (no code: `verify` recovers it), a chain
differing from the genesis, a receipt with no delegation certificate or a
non-KS256 genesis root, and any result other than that magic word.
Use an archive node for an old `--block`.

**Trust.** An attestation is what the RPC you named reported; it is unsigned,
and `verify` cannot tell a fetched one from a forged one. So:

- **Fetch it yourself,** or accept one only from a party you would trust to
  read the chain for you.
- **For more confidence, ask several independent RPCs** with the same
  `--block` and check that each succeeds with the same `blockHash`.
- **Pick a block near the receipt's time.** The guarantee is "valid under the
  contract's signers at that block", and owners can change after issuance.

## Use as a library: `decode-receipt`

The receipt decoder behind `forestrie decode-receipt` is exported as a
subpath so other tools can render receipts without shelling out to the CLI
or vendoring a copy:

```ts
import {
  decodeReceipt,
  renderReceipt,
  HEADER_LABELS,
} from "@forestrie/forestrie-cli/decode-receipt";

const decoded = decodeReceipt(receiptBytes);  // Uint8Array in
console.log(renderReceipt(decoded));          // the annotated tree
console.log(JSON.stringify(decoded, null, 2)); // the same model as --json
```

The entry point is pure: no `node:*`, no `Bun.*`, no I/O and no network, so
it runs unchanged in Node, Bun, Deno, a worker or a browser. Its only
dependencies are `@forestrie/receipt-verify` (the load-bearing receipt
parse) and `@forestrie/encoding`. Ships with `.d.ts`.

Also exported: `DecodeReceiptError` (carries the failing `stage`), the
display-model types (`DecodedReceipt`, `DecodedHeaderEntry`, `DecodedClaim`,
`Json`), the label tables (`HEADER_LABELS`, `ALG_NAMES`, `VDS_NAMES`,
`CWT_CLAIM_NAMES`, `COSE_KEY_PARAM_NAMES`, `PROOF_KIND_NAMES`,
`headerLabelInfo`) and the minimal CBOR reader (`decodeCborValue`,
`decodeCborMap`, `isCborTagged`). The bare `@forestrie/forestrie-cli`
specifier re-exports the same surface; prefer the subpath.

Decoding is **display only** — it does not check signatures or inclusion.
That is `forestrie verify` (and `@forestrie/receipt-verify` in-process).

## Built on (published packages)

The binary is buildable from **published packages only** —
all public on npmjs under the `@forestrie` scope, MIT licensed per-package,
installable without auth:

`@forestrie/cli-kit` · `@forestrie/deploy-core` · `@forestrie/encoding` ·
`@forestrie/grant-builder` · `@forestrie/scrapi-client` ·
`@forestrie/receipt-verify` · `@forestrie/merklelog` ·
`@forestrie/delegation-cose` · `viem` (deploy tx signing/submission)

## License

MIT — see [LICENSE](./LICENSE).
