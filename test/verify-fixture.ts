/**
 * Golden fixture builder for `forestrie verify` tests — a self-contained
 * port of canopy `packages/libs/receipt-verify/test/helpers/*` (the
 * package's own test vectors are not published). Test-only: the CLI never
 * imports from here; the load-bearing verification stays in
 * `@forestrie/receipt-verify`.
 *
 * `cbor-x` is imported as a transitive dependency of
 * `@forestrie/receipt-verify` (test-only convenience; not a package dep).
 */
import {
  COSE_LABEL_TREE_SIZE_2,
  COSE_LABEL_VDS,
  VDS_MMR_CONSISTENCY,
  encodeGrantPayload,
  encodeSigStructure,
  grantDataToBytes,
  toPaddedWire32,
  uuidToBytes,
  type Grant,
} from "@forestrie/encoding";
import { encodeCborDeterministic } from "@forestrie/encoding";
import {
  buildDelegationToBeSignedKs256,
  normalizeEs256SignatureLowS,
} from "@forestrie/delegation-cose";
import {
  encodeInclusionReceipt,
  encodeTsLeafData,
  statementEntryDigest,
} from "@forestrie/receipt-verify";
import { keccak256, hexToBytes } from "viem";
import { generatePrivateKey, privateKeyToAccount, sign } from "viem/accounts";
import {
  calculateRoot,
  createSyncHasher,
  leafValue,
  type Proof,
} from "@forestrie/merklelog";
import { buildV2MassifBytes } from "./create-receipt-fixture.js";

/** Forest genesis wire labels (stable; see receipt-verify forest-genesis-labels). */
const LABEL_GENESIS_VERSION = -68009;
const LABEL_UNIVOCITY_ADDR = -68011;
const LABEL_CHAIN_ID = -68013;
const LABEL_GENESIS_ALG = -68014;
const LABEL_BOOTSTRAP_KEY = -68015;
const LABEL_LOG_ID = -68010;
const GENESIS_SCHEMA_V2 = 2;
const COSE_ALG_ES256 = -7;
const COSE_ALG_KS256 = -65799;

/** Forestrie-Grant COSE unprotected header labels (ADR-0072 D3, D5). */
const HEADER_FORESTRIE_GRANT_V0 = -65538;
const HEADER_RECEIPTS = 394;

const VDS_COSE_RECEIPT_PROOFS_TAG = 396;

/** `{1: -7, 395: 3}`: a receipt of inclusion's protected header. */
const RECEIPT_PROTECTED_HEADER = cborBytes(
  new Map<number, unknown>([
    [1, -7],
    [COSE_LABEL_VDS, VDS_MMR_CONSISTENCY],
  ]),
);

export const FIXTURE_LOG_ID = "660e8400-e29b-41d4-a716-446655440001";

function cborBytes(value: unknown): Uint8Array {
  const encoded = encodeCborDeterministic(value);
  return encoded instanceof Uint8Array
    ? encoded
    : new Uint8Array(encoded as ArrayLike<number>);
}

/**
 * Wrap already-encoded CBOR bytes in a `tag(18)` head (COSE_Sign1), matching
 * the real sealer's wire shape (go-merklelog checkpoints are tag-18 wrapped).
 * `encodeCborDeterministic` never emits tags itself (see its module doc);
 * tag 18's head is a single byte — major type 6, value 18 < 24 encodes as
 * `0xC0 | 18 = 0xD2` — so prepending it is exact and needs no separate
 * encoder.
 */
function wrapCoseSign1Tag(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length + 1);
  out[0] = 0xd2;
  out.set(bytes, 1);
  return out;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      bytes.buffer.slice(
        bytes.byteOffset,
        bytes.byteOffset + bytes.byteLength,
      ) as ArrayBuffer,
    ),
  );
}

function u64Be(n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n) & 0xffffffffffffffffn);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// --- grant entry-digest + -01 leaf value (mirror of receipt-verify
// internals; the golden test proves parity because verifyGrantReceiptOffline
// accepts receipts built from these). ---

function grantFlags32(flags: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  if (flags.length >= 8) {
    out.set(flags.slice(-8), 24);
  } else if (flags.length > 0) {
    out.set(flags, 32 - flags.length);
  }
  return out;
}

/** A grant's entry-digest: the inner hash of its packed fields (D3). */
export async function grantCommitmentHash(grant: Grant): Promise<Uint8Array> {
  const logId = toPaddedWire32(grant.logId);
  const flags32 = grantFlags32(grant.grant);
  const ownerLogId = toPaddedWire32(grant.ownerLogId);
  const grantData = grantDataToBytes(grant.grantData ?? new Uint8Array(0));
  const preimage = new Uint8Array(
    logId.length + 32 + 16 + ownerLogId.length + grantData.length,
  );
  let off = 0;
  preimage.set(logId, off);
  off += logId.length;
  preimage.set(flags32, off);
  off += 32;
  preimage.set(u64Be(grant.maxHeight ?? 0), off);
  off += 8;
  preimage.set(u64Be(grant.minGrowth ?? 0), off);
  off += 8;
  preimage.set(ownerLogId, off);
  off += ownerLogId.length;
  preimage.set(grantData, off);
  return sha256(preimage);
}

/**
 * A signed statement's COSE_Sign1 envelope (ADR-0072 D2): tag 18, protected
 * `{1: -7}`, empty unprotected header, `payload` attached. The signature is
 * a placeholder: the entry-digest and the receipt checks never read it.
 */
export function buildStatement(payload: Uint8Array): Uint8Array {
  const protectedInner = cborBytes(new Map<number, unknown>([[1, -7]]));
  return wrapCoseSign1Tag(
    cborBytes([protectedInner, new Map(), payload, new Uint8Array(64)]),
  );
}

/** An idtimestamp's 8 big-endian bytes as a bigint. */
export function idtimestampOf(idtimestampBe8: Uint8Array): bigint {
  return new DataView(
    idtimestampBe8.buffer,
    idtimestampBe8.byteOffset,
    8,
  ).getBigUint64(0, false);
}

/**
 * The -01 leaf at `mmrIndex` (ADR-0072 D1): it commits the entry-digest, the
 * ts-leaf-data `0x01 ‖ idtimestamp` and the node's position.
 */
export async function leafAt(
  mmrIndex: bigint,
  idtimestampBe8: Uint8Array,
  entryDigest: Uint8Array,
): Promise<Uint8Array> {
  return leafValue(
    await createSyncHasher(),
    mmrIndex,
    encodeTsLeafData(idtimestampOf(idtimestampBe8)),
    entryDigest,
  );
}

// --- minimal MMR inclusion proof (port of canopy test helper) ---

function allOnes(num: bigint): boolean {
  return num > 0n && (num & (num + 1n)) === 0n;
}

function bitLength(num: bigint): number {
  return num === 0n ? 0 : num.toString(2).length;
}

function indexHeight(i: bigint): number {
  let current = i + 1n;
  while (!allOnes(current)) {
    const msb = 1n << BigInt(bitLength(current) - 1);
    current = current - (msb - 1n);
  }
  return bitLength(current) - 1;
}

export function inclusionProofForIndex(
  getHash: (mmrIndex: bigint) => Uint8Array,
  mmrLastIndex: bigint,
  targetIndex: bigint,
): Uint8Array[] {
  if (targetIndex > mmrLastIndex) throw new Error("index out of range");
  let i = targetIndex;
  let g = BigInt(indexHeight(i));
  const proof: Uint8Array[] = [];
  for (;;) {
    const siblingOffset = 2n << g;
    let iSibling: bigint;
    if (BigInt(indexHeight(i + 1n)) > g) {
      iSibling = i - siblingOffset + 1n;
      i += 1n;
    } else {
      iSibling = i + siblingOffset - 1n;
      i += siblingOffset;
    }
    if (iSibling > mmrLastIndex) return proof;
    proof.push(getHash(iSibling));
    g += 1n;
  }
}

// --- COSE receipt / grant builders ---

export async function generateP256KeyPair(): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
}

async function signPeak(
  signer: CryptoKeyPair,
  protectedInner: Uint8Array,
  peak: Uint8Array,
): Promise<Uint8Array> {
  const sigStructure = encodeSigStructure(
    protectedInner,
    new Uint8Array(0),
    peak,
  );
  return new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      signer.privateKey,
      sigStructure.buffer.slice(
        sigStructure.byteOffset,
        sigStructure.byteOffset + sigStructure.byteLength,
      ) as ArrayBuffer,
    ),
  );
}

/**
 * Build a -01 receipt of inclusion (ADR-0072 D9, D10): tag 18, protected
 * `{1: -7, 395: 3}`, one array-form proof `[index, path, ts-leaf-data]` at
 * 396 and the peak detached. `idtimestampBe8` gives the leaf's ts-leaf-data;
 * leave it out for an interior node.
 */
export async function buildPeakReceipt(opts: {
  signer: CryptoKeyPair;
  peak: Uint8Array;
  proof: Proof;
  idtimestampBe8?: Uint8Array;
  proofPathOverride?: Uint8Array[];
  /** Label-1000 delegation certificate bytes (FOR-297). */
  delegationCert?: Uint8Array;
}): Promise<Uint8Array> {
  const sig = normalizeEs256SignatureLowS(
    await signPeak(opts.signer, RECEIPT_PROTECTED_HEADER, opts.peak),
  );
  const mmrIndex = opts.proof.mmrIndex ?? opts.proof.leafIndex ?? 0n;
  const extras = new Map<number, unknown>();
  if (opts.delegationCert !== undefined) {
    extras.set(1000, opts.delegationCert);
  }
  return encodeInclusionReceipt({
    protectedHeader: RECEIPT_PROTECTED_HEADER,
    extras,
    proofs: [
      {
        mmrIndex,
        path: opts.proofPathOverride ?? opts.proof.path,
        tsLeafData:
          opts.idtimestampBe8 === undefined
            ? null
            : encodeTsLeafData(idtimestampOf(opts.idtimestampBe8)),
      },
    ],
    signature: sig,
  });
}

/**
 * v3-style checkpoint (ADR-0046/ADR-0056, ADR-0066 D1 as amended
 * 2026-09-20): COSE Sign1, tag-18 wrapped, with DETACHED payload (the raw
 * concat of the tree-size-2 accumulator peaks), a SIGNED protected header
 * `{1: alg, 395: 3, -65933: tree-size-2}` (only tree-size-2 is signed;
 * tree-size-1 stays unprotected prover context — label -65932 was
 * withdrawn), and the embedded consistency proofs at vdp 396 key -2,
 * `consistency-proofs = [ + consistency-proof ]`, each a
 * `bstr .cbor [tree-size-1, tree-size-2, consistency-paths, right-peaks]` —
 * the shape `verifyCheckpointChain` folds (FOR-368 Phase 3). Signed
 * low-s (`s <= n/2`): go-merklelog rejects the malleable high-s twin for
 * checkpoint signatures (FOR-568 rollout item 4).
 */
export async function buildCheckpoint(opts: {
  signer: CryptoKeyPair;
  treeSize1: bigint;
  treeSize2: bigint;
  paths: Uint8Array[][];
  rightPeaks: Uint8Array[];
  /** Accumulator at treeSize2 — the detached payload the signature covers. */
  accumulator: Uint8Array[];
  delegationCert?: Uint8Array;
  /**
   * Encoding of the consistency proofs at vdp 396 key -2. "array" (default)
   * is `consistency-proofs = [ + consistency-proof ]`, each element a proof
   * bstr; "bstr" is a single bare proof bstr, an older encoding that
   * verifiers still accept. `relayedBefore` prepends earlier steps so one
   * checkpoint relays a chain under its signature; the top-level
   * sizes/paths/rightPeaks then describe the LAST step. `noProofs` writes an
   * EMPTY array, which is malformed (the array carries at least one proof),
   * and `protectedTreeSize2` signs a size other than the last proof's, which
   * is also malformed (the signed tree-size-2 MUST equal it).
   *
   * Each proof is `[tree-size-1, tree-size-2, consistency-paths, right-peaks]`
   * with `consistency-paths: [ * consistency-path ]`. A log's initialising
   * proof is `[0, n, [], peaks]`: the empty tree has no peaks to carry paths
   * from, `n` is the SIGNED protected tree-size-2, and the proof verifies
   * only against the empty tree.
   */
  wireForm?: "array" | "bstr";
  noProofs?: boolean;
  protectedTreeSize2?: bigint;
  relayedBefore?: Array<{
    treeSize1: bigint;
    treeSize2: bigint;
    paths: Uint8Array[][];
    rightPeaks: Uint8Array[];
  }>;
}): Promise<Uint8Array> {
  const protectedInner = cborBytes(
    new Map<number, unknown>([
      [1, -7],
      [COSE_LABEL_VDS, VDS_MMR_CONSISTENCY],
      [COSE_LABEL_TREE_SIZE_2, opts.protectedTreeSize2 ?? opts.treeSize2],
    ]),
  );
  const payload = new Uint8Array(
    opts.accumulator.reduce((s, p) => s + p.length, 0),
  );
  let off = 0;
  for (const p of opts.accumulator) {
    payload.set(p, off);
    off += p.length;
  }
  const sig = normalizeEs256SignatureLowS(
    await signPeak(opts.signer, protectedInner, payload),
  );
  const proofBstr = cborBytes([
    opts.treeSize1,
    opts.treeSize2,
    opts.paths,
    opts.rightPeaks,
  ]);
  const relayed = (opts.relayedBefore ?? []).map((r) =>
    cborBytes([r.treeSize1, r.treeSize2, r.paths, r.rightPeaks]),
  );
  const proofsValue: unknown = opts.noProofs
    ? []
    : opts.wireForm === "bstr" && relayed.length === 0
      ? proofBstr
      : [...relayed, proofBstr];
  const unprotEntries: [number, unknown][] = [
    [VDS_COSE_RECEIPT_PROOFS_TAG, new Map<number, unknown>([[-2, proofsValue]])],
  ];
  if (opts.delegationCert !== undefined) {
    unprotEntries.push([1000, opts.delegationCert]);
  }
  return wrapCoseSign1Tag(
    cborBytes([protectedInner, new Map(unprotEntries), null, sig]),
  );
}

/**
 * Delegation certificate: COSE Sign1 (attached payload) whose payload carries
 * the delegated sealer's COSE key at label 5, signed by `certSigner`. Signed
 * by the ROOT key it models a root-log delegation; signed by any other key it
 * models a CHILD log's per-log delegation, which does NOT chain to the
 * genesis root offline (FOR-297) → `delegation_invalid`.
 */
export async function buildDelegationCert(
  certSigner: CryptoKeyPair,
  delegatedPublic: CryptoKey,
  /** Payload labels 3/4/8/9: coverage window and validity (Unix seconds).
   * The range is `unknown` so tests can encode a malformed (non-uint64)
   * label. */
  constraints?: {
    mmrStart: unknown;
    mmrEnd: unknown;
    issuedAt: number;
    expiresAt: number;
  },
): Promise<Uint8Array> {
  const raw = new Uint8Array(
    (await crypto.subtle.exportKey("raw", delegatedPublic)) as ArrayBuffer,
  );
  const coseKey = new Map<number, unknown>([
    [1, 2], // kty EC2
    [-1, 1], // crv P-256
    [-2, raw.slice(1, 33)], // x
    [-3, raw.slice(33, 65)], // y
  ]);
  const payload = cborBytes(
    new Map<number, unknown>([
      [5, coseKey],
      ...(constraints !== undefined
        ? ([
            [3, constraints.mmrStart],
            [4, constraints.mmrEnd],
            [8, constraints.issuedAt],
            [9, constraints.expiresAt],
          ] as [number, unknown][])
        : []),
    ]),
  );
  const protectedInner = cborBytes(new Map<number, unknown>([[1, -7]]));
  const sigStructure = encodeSigStructure(
    protectedInner,
    new Uint8Array(0),
    payload,
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      certSigner.privateKey,
      sigStructure.buffer.slice(
        sigStructure.byteOffset,
        sigStructure.byteOffset + sigStructure.byteLength,
      ) as ArrayBuffer,
    ),
  );
  return cborBytes([protectedInner, new Map(), payload, sig]);
}

export function grantWithData(logId: string, grantData: Uint8Array): Grant {
  const owner = uuidToBytes(logId);
  const g = new Uint8Array(8);
  g[3] = 0x03;
  g[7] = 0x01;
  return {
    logId: owner,
    ownerLogId: owner,
    grant: g,
    maxHeight: 0,
    minGrowth: 0,
    grantData,
  };
}

/**
 * Forestrie-Grant COSE Sign1 (transparent statement profile) for
 * --committed-grant: the fields at -65538 and, as the payload, their inner
 * hash (D3). `receipts` ride in the array at 394 once the grant is sequenced.
 */
export async function buildGrantCose(
  grantPayloadCbor: Uint8Array,
  grant: Grant,
  receipts?: Uint8Array[],
): Promise<Uint8Array> {
  const protectedInner = cborBytes(new Map<number, unknown>([[1, -7]]));
  const unprot = new Map<number, unknown>([
    [HEADER_FORESTRIE_GRANT_V0, grantPayloadCbor],
  ]);
  if (receipts !== undefined) unprot.set(HEADER_RECEIPTS, receipts);
  return cborBytes([
    protectedInner,
    unprot,
    await grantCommitmentHash(grant),
    new Uint8Array(64), // signature is not checked by decodeForestrieGrantCose
  ]);
}

export type VerifyFixture = {
  genesisCbor: Uint8Array;
  ks256GenesisCbor: Uint8Array;
  receiptCbor: Uint8Array;
  /** The receipt with one flipped bit in its path: it reaches another peak. */
  tamperedPathReceiptCbor: Uint8Array;
  /**
   * Child-log shaped receipt (FOR-297): sealed by a delegated key whose
   * label-1000 cert is signed by a NON-root "child owner" key — offline
   * verify fails `delegation_invalid`; chain-anchored may still pass.
   */
  delegatedChildReceiptCbor: Uint8Array;
  /** Child-shaped receipt whose proof path is tampered —
   * under a correct `--known-log-key` the cert and signature resolve but
   * inclusion must fail (FOR-297 D1 negative). */
  tamperedPathChildReceiptCbor: Uint8Array;
  grant: Grant;
  grantPayloadCbor: Uint8Array;
  grantCoseCbor: Uint8Array;
  grantCoseB64: string;
  idtimestampBe8: Uint8Array;
  entryIdHex: string;
  peak: Uint8Array;
  rootKeyPair: CryptoKeyPair;
  /** Root peak of the grown 7-node (4-leaf) MMR — the "later state" a stale
   * receipt extends into via massif nodes (FOR-297 D5). */
  peak7: Uint8Array;
  /** v2 massif blob holding all 7 nodes of the grown MMR. */
  massif7Bytes: Uint8Array;
  /** Interior node 5 (parent of leaves 3,4) — the 3->7 consistency path. */
  node5: Uint8Array;
  /** The child log OWNER's public key (x||y, base64) — the delegation-cert
   * issuer for `delegatedChildReceiptCbor`; the value a caller passes as
   * `--known-log-key` (FOR-297 D1). */
  childOwnerKeyXyB64: string;
};

/** Forest genesis CBOR with `bootstrapKey` (ES256 x||y) as the trust root. */
export function buildGenesisCbor(bootstrapKey: Uint8Array): Uint8Array {
  return cborBytes(
    new Map<number, unknown>([
      [LABEL_GENESIS_VERSION, GENESIS_SCHEMA_V2],
      [LABEL_GENESIS_ALG, COSE_ALG_ES256],
      [LABEL_BOOTSTRAP_KEY, bootstrapKey],
      [LABEL_UNIVOCITY_ADDR, new Uint8Array(20).fill(0xab)],
      [LABEL_CHAIN_ID, "84532"],
      [LABEL_LOG_ID, toPaddedWire32(uuidToBytes(FIXTURE_LOG_ID))],
    ]),
  );
}

/** Permanent SCRAPI entry id: idtimestamp_be8 || mmrIndex_be8, hex. */
export function entryIdHexFor(
  idtimestampBe8: Uint8Array,
  mmrIndex: bigint,
): string {
  return bytesToHex(idtimestampBe8) + bytesToHex(u64Be(mmrIndex));
}

/**
 * Two-leaf MMR: leaf 0 is an unrelated grant, leaf 1 (mmrIndex 1) is the
 * grant under test. The checkpoint peak is their parent; the genesis trust
 * root is the checkpoint signer's ES256 key.
 */
export async function buildVerifyFixture(): Promise<VerifyFixture> {
  const rootKeyPair = await generateP256KeyPair();
  const rootRaw = new Uint8Array(
    (await crypto.subtle.exportKey("raw", rootKeyPair.publicKey)) as ArrayBuffer,
  );
  const bootstrapKey = rootRaw.slice(1); // x||y (64 bytes)

  const grant = grantWithData(FIXTURE_LOG_ID, bootstrapKey);
  const idtimestampBe8 = new Uint8Array(8).fill(0x02);
  const mmrIndex = 1n;
  const entryIdHex = entryIdHexFor(idtimestampBe8, mmrIndex);

  const inner0 = await grantCommitmentHash(
    grantWithData(FIXTURE_LOG_ID, new Uint8Array(64).fill(0xaa)),
  );
  const inner1 = await grantCommitmentHash(grant);
  const leaf0Hash = await leafAt(0n, new Uint8Array(8).fill(0x01), inner0);
  const leaf1Hash = await leafAt(mmrIndex, idtimestampBe8, inner1);

  const getHash = (i: bigint) => (i === 0n ? leaf0Hash : leaf1Hash);
  const proof: Proof = {
    path: inclusionProofForIndex(getHash, 1n, mmrIndex),
    mmrIndex,
  };
  const hasher = await createSyncHasher();
  const peak = await calculateRoot(hasher, leaf1Hash, proof, mmrIndex);

  const receiptCbor = await buildPeakReceipt({
    signer: rootKeyPair,
    peak,
    proof,
    idtimestampBe8,
  });
  // A path with one flipped bit reaches a peak nobody signed or anchored.
  const badPath = proof.path.map((p) => new Uint8Array(p));
  badPath[0]![0]! ^= 0xff;
  const tamperedPathReceiptCbor = await buildPeakReceipt({
    signer: rootKeyPair,
    peak,
    proof,
    idtimestampBe8,
    proofPathOverride: badPath,
  });

  // Child-log shape: the seal is by a delegated sealer key, and the cert is
  // signed by the CHILD owner (not the genesis root) — never root-resolvable.
  const childOwnerKeyPair = await generateP256KeyPair();
  const childSealerKeyPair = await generateP256KeyPair();
  const delegatedChildReceiptCbor = await buildPeakReceipt({
    signer: childSealerKeyPair,
    peak,
    proof,
    idtimestampBe8,
    delegationCert: await buildDelegationCert(
      childOwnerKeyPair,
      childSealerKeyPair.publicKey,
    ),
  });
  const tamperedPathChildReceiptCbor = await buildPeakReceipt({
    signer: childSealerKeyPair,
    peak,
    proof,
    idtimestampBe8,
    proofPathOverride: badPath,
    delegationCert: await buildDelegationCert(
      childOwnerKeyPair,
      childSealerKeyPair.publicKey,
    ),
  });
  const childOwnerRaw = new Uint8Array(
    (await crypto.subtle.exportKey(
      "raw",
      childOwnerKeyPair.publicKey,
    )) as ArrayBuffer,
  );
  const childOwnerKeyXyB64 = Buffer.from(childOwnerRaw.slice(1)).toString(
    "base64",
  );

  // Grown MMR (FOR-297 D5): two more leaves take the log to 7 nodes / one
  // root peak. The original 2-leaf peak (node 2) becomes an INTERIOR node —
  // a receipt derived at the old size must extend through massif nodes to
  // the new covering peak (old-accumulator compatibility).
  const inner3 = await sha256(new Uint8Array([0xd3]));
  const inner4 = await sha256(new Uint8Array([0xd4]));
  const leaf3Hash = await leafAt(3n, new Uint8Array(8).fill(0x03), inner3);
  const leaf4Hash = await leafAt(4n, new Uint8Array(8).fill(0x04), inner4);
  const node5 = await calculateRoot(
    hasher,
    leaf3Hash,
    { path: [leaf4Hash], mmrIndex: 3n },
    3n,
  );
  const peak7 = await calculateRoot(
    hasher,
    leaf1Hash,
    { path: [leaf0Hash, node5], mmrIndex: 1n },
    1n,
  );
  const massif7Bytes = buildV2MassifBytes({
    massifHeight: 3,
    massifIndex: 0,
    logHashes: [leaf0Hash, leaf1Hash, peak, leaf3Hash, leaf4Hash, node5, peak7],
  });

  const genesisCbor = buildGenesisCbor(bootstrapKey);
  const ks256GenesisCbor = cborBytes(
    new Map<number, unknown>([
      [LABEL_GENESIS_VERSION, GENESIS_SCHEMA_V2],
      [LABEL_GENESIS_ALG, COSE_ALG_KS256],
      [LABEL_BOOTSTRAP_KEY, new Uint8Array(20).fill(0xab)],
      [LABEL_UNIVOCITY_ADDR, new Uint8Array(20).fill(0xab)],
      [LABEL_CHAIN_ID, "84532"],
    ]),
  );

  const grantPayloadCbor = encodeGrantPayload(grant);
  const grantCoseCbor = await buildGrantCose(grantPayloadCbor, grant);
  const grantCoseB64 = Buffer.from(grantCoseCbor).toString("base64");

  return {
    genesisCbor,
    ks256GenesisCbor,
    receiptCbor,
    tamperedPathReceiptCbor,
    delegatedChildReceiptCbor,
    tamperedPathChildReceiptCbor,
    grant,
    grantPayloadCbor,
    grantCoseCbor,
    grantCoseB64,
    idtimestampBe8,
    entryIdHex,
    peak,
    rootKeyPair,
    peak7,
    massif7Bytes,
    node5,
    childOwnerKeyXyB64,
  };
}

/** Flip the last byte (inside the COSE signature bstr): stage=signature. */
export function tamperSignature(receiptCbor: Uint8Array): Uint8Array {
  const out = new Uint8Array(receiptCbor);
  out[out.length - 1]! ^= 0xff;
  return out;
}

/** ABI-encode a `logState(bytes32)` result: tuple (bytes32[] accumulator, uint64 size). */
export function encodeLogStateResult(
  accumulator: Uint8Array[],
  size: bigint,
): string {
  const word = (v: bigint) => v.toString(16).padStart(64, "0");
  let hex = word(0x20n); // offset to the tuple
  hex += word(0x40n); // offset to the accumulator array (relative to tuple)
  hex += word(size);
  hex += word(BigInt(accumulator.length));
  for (const peak of accumulator) {
    hex += bytesToHex(peak).padStart(64, "0");
  }
  return "0x" + hex;
}

/**
 * KS256-rooted receipt (plan-2610-03): a forest whose genesis bootstrap key is
 * a 20-byte KS256 address, and a receipt sealed by a delegated P-256 key whose
 * label-1000 certificate is signed by a secp256k1 key over keccak256 of the
 * COSE Sig_structure. Everything is generated per run.
 *
 * - default: an EOA root — the certificate is signed by the root's own key.
 * - `contractRoot`: the root is an arbitrary 20-byte "Safe" address and the
 *   certificate is signed by some other key, as a Safe's owners would; only an
 *   ERC-1271 attestation can verify it offline.
 * - `wrongSigner`: an EOA root, but the certificate is signed by another key.
 */
export async function buildKs256Fixture(opts?: {
  contractRoot?: boolean;
  wrongSigner?: boolean;
  /** The certificate's validity window ended before the leaf time. */
  expired?: boolean;
  /** Leaf commits the entry-digest of a statement carrying this payload (the `verify` path) instead of the grant. */
  statementPayload?: Uint8Array;
}): Promise<{
  peak: Uint8Array;
  entryIdHex: string;
  genesisCbor: Uint8Array;
  receiptCbor: Uint8Array;
  grantCoseB64: string;
  /** The statement the leaf commits, when `statementPayload` was given. */
  statement: Uint8Array | undefined;
  idtimestampBe8: Uint8Array;
  rootAddress: Uint8Array;
  certDigest: Uint8Array;
  certSignature: Uint8Array;
}> {
  const rootPk = generatePrivateKey();
  const rootAccount = privateKeyToAccount(rootPk);
  const rootAddress = opts?.contractRoot
    ? crypto.getRandomValues(new Uint8Array(20))
    : hexToBytes(rootAccount.address);
  const signerPk =
    opts?.contractRoot || opts?.wrongSigner ? generatePrivateKey() : rootPk;

  const sealer = await generateP256KeyPair();
  const sealerRaw = new Uint8Array(
    (await crypto.subtle.exportKey("raw", sealer.publicKey)) as ArrayBuffer,
  );
  const delegatedPublicKeyCbor = cborBytes(
    new Map<number, unknown>([
      [1, 2],
      [-1, 1],
      [-2, sealerRaw.slice(1, 33)],
      [-3, sealerRaw.slice(33, 65)],
    ]),
  );

  const grant = grantWithData(FIXTURE_LOG_ID, rootAddress);
  const idtimestampBe8 = new Uint8Array(8).fill(0x02);
  const inner0 = await grantCommitmentHash(
    grantWithData(FIXTURE_LOG_ID, new Uint8Array(20).fill(0xaa)),
  );
  const statement =
    opts?.statementPayload !== undefined
      ? buildStatement(opts.statementPayload)
      : undefined;
  const inner1 =
    statement !== undefined
      ? await statementEntryDigest(statement)
      : await grantCommitmentHash(grant);
  const leaf0Hash = await leafAt(0n, new Uint8Array(8).fill(0x01), inner0);
  const leaf1Hash = await leafAt(1n, idtimestampBe8, inner1);
  const getHash = (i: bigint) => (i === 0n ? leaf0Hash : leaf1Hash);
  const proof: Proof = {
    path: inclusionProofForIndex(getHash, 1n, 1n),
    mmrIndex: 1n,
  };
  const peak = await calculateRoot(await createSyncHasher(), leaf1Hash, proof, 1n);

  // Leaf time as receipt-verify derives it from the idtimestamp (FOR-420).
  const id = new DataView(idtimestampBe8.buffer).getBigUint64(0, false);
  const leafTime = Number((((1n << 40n) - 1n) + (id >> 24n)) / 1000n);
  const tbs = buildDelegationToBeSignedKs256(
    {
      logIdHex32: FIXTURE_LOG_ID.replaceAll("-", ""),
      mmrStart: 0n,
      mmrEnd: 65535n,
      delegatedPublicKeyCbor,
      issuedAt: leafTime - 3600,
      expiresAt: opts?.expired ? leafTime - 60 : leafTime + 3600,
      delegationId: new Uint8Array(16),
    },
    rootAddress,
  );
  const certDigest = hexToBytes(keccak256(tbs.sigStructureBytes));
  const sig = await sign({
    hash: bytesToHexPrefixed(certDigest),
    privateKey: signerPk,
  });
  const certSignature = new Uint8Array(65);
  certSignature.set(hexToBytes(sig.r), 0);
  certSignature.set(hexToBytes(sig.s), 32);
  certSignature[64] = sig.yParity ?? 0;
  const delegationCert = cborBytes([
    tbs.protectedBytes,
    new Map<number, unknown>(),
    tbs.payloadBytes,
    certSignature,
  ]);

  const receiptCbor = await buildPeakReceipt({
    signer: sealer,
    peak,
    proof,
    idtimestampBe8,
    delegationCert,
  });
  const genesisCbor = cborBytes(
    new Map<number, unknown>([
      [LABEL_GENESIS_VERSION, GENESIS_SCHEMA_V2],
      [LABEL_GENESIS_ALG, COSE_ALG_KS256],
      [LABEL_BOOTSTRAP_KEY, rootAddress],
      [LABEL_UNIVOCITY_ADDR, new Uint8Array(20).fill(0xab)],
      [LABEL_CHAIN_ID, "84532"],
      [LABEL_LOG_ID, toPaddedWire32(uuidToBytes(FIXTURE_LOG_ID))],
    ]),
  );
  const grantCoseCbor = await buildGrantCose(encodeGrantPayload(grant), grant);
  return {
    peak,
    entryIdHex: entryIdHexFor(idtimestampBe8, 1n),
    genesisCbor,
    receiptCbor,
    grantCoseB64: Buffer.from(grantCoseCbor).toString("base64"),
    statement,
    idtimestampBe8,
    rootAddress,
    certDigest,
    certSignature,
  };
}

function bytesToHexPrefixed(bytes: Uint8Array): `0x${string}` {
  return `0x${bytesToHex(bytes)}`;
}

/** Leaf time as receipt-verify derives it from an idtimestamp (FOR-420). */
export function leafTimeFromIdtimestamp(idtimestampBe8: Uint8Array): number {
  const id = new DataView(
    idtimestampBe8.buffer,
    idtimestampBe8.byteOffset,
    8,
  ).getBigUint64(0, false);
  return Number((((1n << 40n) - 1n) + (id >> 24n)) / 1000n);
}

/**
 * A KS256 retained checkpoint chain (sth 0->3, sth 3->7) plus a receipt for
 * the leaf at mmrIndex 1, every seal delegated by a KS256 certificate.
 *
 * - default: an EOA root signs the certificates (ecrecover).
 * - `contractRoot`: a "Safe" address root; the certificates are signed by
 *   another key, so each verifies only with its own ERC-1271 attestation.
 * - `rotate`: the second checkpoint is sealed under a SECOND delegate with
 *   its own certificate (a Safe that rotated its delegate), so a contract
 *   root needs two attestations; the receipt itself uses the first.
 */
export async function buildKs256ChainFixture(opts?: {
  contractRoot?: boolean;
  rotate?: boolean;
}): Promise<{
  genesisCbor: Uint8Array;
  receiptCbor: Uint8Array;
  grantCoseB64: string;
  entryIdHex: string;
  peak: Uint8Array;
  checkpoints: Uint8Array[];
  rootAddress: Uint8Array;
  /** Distinct certificates, in first-use order. */
  certs: { digest: Uint8Array; signature: Uint8Array }[];
}> {
  const rootPk = generatePrivateKey();
  const rootAccount = privateKeyToAccount(rootPk);
  const rootAddress = opts?.contractRoot
    ? crypto.getRandomValues(new Uint8Array(20))
    : hexToBytes(rootAccount.address);
  const signerPk = opts?.contractRoot ? generatePrivateKey() : rootPk;

  const grant = grantWithData(FIXTURE_LOG_ID, rootAddress);
  const idtimestampBe8 = new Uint8Array(8).fill(0x02);
  const hasher = await createSyncHasher();
  const inner0 = await grantCommitmentHash(
    grantWithData(FIXTURE_LOG_ID, new Uint8Array(20).fill(0xaa)),
  );
  const leaf0Hash = await leafAt(0n, new Uint8Array(8).fill(0x01), inner0);
  const leaf1Hash = await leafAt(
    1n,
    idtimestampBe8,
    await grantCommitmentHash(grant),
  );
  const getHash = (i: bigint) => (i === 0n ? leaf0Hash : leaf1Hash);
  const proof: Proof = {
    path: inclusionProofForIndex(getHash, 1n, 1n),
    mmrIndex: 1n,
  };
  const peak = await calculateRoot(hasher, leaf1Hash, proof, 1n);
  // Growth to 7 nodes buries the receipt's peak (node 2) as in the ES256 chain.
  const leaf3Hash = await leafAt(
    3n,
    new Uint8Array(8).fill(0x03),
    await sha256(new Uint8Array([0xd3])),
  );
  const leaf4Hash = await leafAt(
    4n,
    new Uint8Array(8).fill(0x04),
    await sha256(new Uint8Array([0xd4])),
  );
  const node5 = await calculateRoot(
    hasher,
    leaf3Hash,
    { path: [leaf4Hash], mmrIndex: 3n },
    3n,
  );
  const peak7 = await calculateRoot(
    hasher,
    leaf1Hash,
    { path: [leaf0Hash, node5], mmrIndex: 1n },
    1n,
  );

  const leafTime = leafTimeFromIdtimestamp(idtimestampBe8);
  const certs: { digest: Uint8Array; signature: Uint8Array }[] = [];
  const delegate = async () => {
    const sealer = await generateP256KeyPair();
    const sealerRaw = new Uint8Array(
      (await crypto.subtle.exportKey("raw", sealer.publicKey)) as ArrayBuffer,
    );
    const tbs = buildDelegationToBeSignedKs256(
      {
        logIdHex32: FIXTURE_LOG_ID.replaceAll("-", ""),
        mmrStart: 0n,
        mmrEnd: 65535n,
        delegatedPublicKeyCbor: cborBytes(
          new Map<number, unknown>([
            [1, 2],
            [-1, 1],
            [-2, sealerRaw.slice(1, 33)],
            [-3, sealerRaw.slice(33, 65)],
          ]),
        ),
        issuedAt: leafTime - 3600,
        expiresAt: leafTime + 3600,
        delegationId: crypto.getRandomValues(new Uint8Array(16)),
      },
      rootAddress,
    );
    const digest = hexToBytes(keccak256(tbs.sigStructureBytes));
    const sig = await sign({
      hash: bytesToHexPrefixed(digest),
      privateKey: signerPk,
    });
    const signature = new Uint8Array(65);
    signature.set(hexToBytes(sig.r), 0);
    signature.set(hexToBytes(sig.s), 32);
    signature[64] = sig.yParity ?? 0;
    certs.push({ digest, signature });
    return {
      sealer,
      cert: cborBytes([
        tbs.protectedBytes,
        new Map<number, unknown>(),
        tbs.payloadBytes,
        signature,
      ]),
    };
  };
  const first = await delegate();
  const second = opts?.rotate ? await delegate() : first;

  const cp1 = await buildCheckpoint({
    signer: first.sealer,
    treeSize1: 0n,
    treeSize2: 3n,
    paths: [],
    rightPeaks: [peak],
    accumulator: [peak],
    delegationCert: first.cert,
  });
  const cp2 = await buildCheckpoint({
    signer: second.sealer,
    treeSize1: 3n,
    treeSize2: 7n,
    paths: [[node5]],
    rightPeaks: [],
    accumulator: [peak7],
    delegationCert: second.cert,
  });
  const receiptCbor = await buildPeakReceipt({
    signer: first.sealer,
    peak,
    proof,
    idtimestampBe8,
    delegationCert: first.cert,
  });
  const genesisCbor = cborBytes(
    new Map<number, unknown>([
      [LABEL_GENESIS_VERSION, GENESIS_SCHEMA_V2],
      [LABEL_GENESIS_ALG, COSE_ALG_KS256],
      [LABEL_BOOTSTRAP_KEY, rootAddress],
      [LABEL_UNIVOCITY_ADDR, new Uint8Array(20).fill(0xab)],
      [LABEL_CHAIN_ID, "84532"],
      [LABEL_LOG_ID, toPaddedWire32(uuidToBytes(FIXTURE_LOG_ID))],
    ]),
  );
  const grantCoseCbor = await buildGrantCose(encodeGrantPayload(grant), grant);
  return {
    genesisCbor,
    receiptCbor,
    grantCoseB64: Buffer.from(grantCoseCbor).toString("base64"),
    entryIdHex: entryIdHexFor(idtimestampBe8, 1n),
    peak,
    checkpoints: [cp1, cp2],
    rootAddress,
    certs,
  };
}
