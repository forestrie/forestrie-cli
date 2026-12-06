import { bytesEqual } from "./bytes.js";
import { ethCall, ethRpc, normalizeHexAddress } from "@forestrie/chain-rpc";
import { decodeCborDeterministic } from "@forestrie/encoding";
import { leafValue, type Hasher } from "@forestrie/merklelog";
import {
  decodeChainBindingFromGenesis,
  decodeInclusionReceipt,
  decodeTrustRootFromGenesis,
  includedPeak,
  verifyReceiptSignature,
} from "@forestrie/receipt-verify";

/**
 * Chain-anchored receipt check (FOR-347 / demo step 5a): read the
 * Univocity `logState(bytes32)` accumulator over JSON-RPC and assert the
 * receipt's peak is one of the anchored accumulator peaks. This is the
 * ONLY networked path in `forestrie verify`; the core verify stays pure
 * over bytes.
 *
 * Anchoring test: a -01 receipt's payload is detached and its signature
 * covers the peak (COSE detached content), so the peak the receipt commits
 * to is exactly the one the signature verifies over. We therefore try the
 * genesis trust key against each on-chain accumulator peak as the detached
 * payload — a match proves the signed peak is on-chain, and the offline
 * verify already proved leaf inclusion under that same signed peak.
 */

/** Selector for `logState(bytes32)` (arbor publishproof Univocity ABI). */
const LOG_STATE_SELECTOR = "0xeecac1b7";

export type OnChainLogState = {
  /** Anchored accumulator peaks (32 bytes each), contract order. */
  accumulator: Uint8Array[];
  /** Anchored MMR size. */
  size: bigint;
};

export type AnchorCheck = OnChainLogState & {
  /** True when the receipt's peak is one of the anchored accumulator peaks. */
  anchored: boolean;
  /** Index of the matched accumulator peak, or null. */
  matchedPeak: number | null;
  /** Stable failure token when not anchored. */
  reason?: string;
};

/**
 * Classify an unanchored peak so honest receipts never fail tamper-shaped
 * (FOR-368 Phase 0, plan-2607-29):
 * - the leaf predates the anchored size but its peak is absent — the log
 *   grew and BURIED the peak (`peak_not_current`): an honest-receipt
 *   condition needing growth evidence, not a tamper verdict;
 * - the leaf is at/after the anchored size — the entry simply is not
 *   anchored yet (`receipt_newer_than_anchored_state`).
 * Tampered receipts surface earlier (signature/inclusion) or as a
 * recomputed peak that matches no anchored state ever; the chain roots
 * that PROVE the buried case land in later plan phases.
 */
export function classifyUnanchoredPeak(
  leafMmrIndex: bigint,
  anchoredSize: bigint,
): string {
  if (leafMmrIndex >= anchoredSize) {
    return "receipt_newer_than_anchored_state";
  }
  return "peak_not_current";
}

/**
 * Leaf MMR index from a receipt's one inclusion proof (-01: a receipt of
 * inclusion carries exactly one proof, ADR-0072 D10.3).
 */
export function receiptLeafIndex(receiptCbor: Uint8Array): bigint {
  const receipt = decodeInclusionReceipt(receiptCbor);
  const proof = receipt.proofs[0];
  if (receipt.proofs.length !== 1 || proof === undefined) {
    throw new Error(
      `a Forestrie receipt carries exactly one inclusion proof, got ${receipt.proofs.length}`,
    );
  }
  return proof.mmrIndex;
}

/**
 * Refuse a 32-byte log id whose high 16 bytes are not zero. A log id is a
 * 16-byte UUID padded on the left (protocol ADR-0076): the zero high half
 * is what keeps a grant's entry-digest apart from a statement's (ADR-0072
 * D3), so a 32-byte input is held to it rather than cut to its low half.
 */
export function assertZeroHighHalf(id: Uint8Array, what: string): void {
  if (id.length !== 32) return;
  for (let i = 0; i < 16; i++) {
    if (id[i] !== 0) {
      throw new Error(
        `${what} is a 32-byte id with a non-zero high half: a log id is a 16-byte UUID padded on the left (the high 16 bytes must be zero)`,
      );
    }
  }
}

/**
 * Normalize a log id (UUID with dashes, 32-hex UUID form, or 64-hex
 * contract form) to the 32-byte contract key: Univocity stores logs with
 * the UUID in the low 16 bytes, zero-padded on the left. The 64-hex form
 * must have a zero high half (ADR-0076).
 */
export function toContractLogId(logId: string): string {
  const hex = logId.replace(/-/g, "").replace(/^0x/, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex) && !/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error(
      `--log-id must be a UUID or 16/32-byte hex id, got '${logId}'`,
    );
  }
  const key = hex.padStart(64, "0");
  assertZeroHighHalf(hexToBytes(key), `--log-id '${logId}'`);
  return "0x" + key;
}

function readWord(hex: string, wordIndex: number): bigint {
  const start = wordIndex * 64;
  if (hex.length < start + 64) {
    throw new Error(
      `logState result too short: need word ${wordIndex}, have ${hex.length} hex chars`,
    );
  }
  return BigInt("0x" + hex.slice(start, start + 64));
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Decode the `logState(bytes32)` return — the dynamic tuple
 * `(bytes32[] accumulator, uint64 size)`: word0 = offset to the tuple,
 * then relative to the tuple start: word = offset to the accumulator
 * array, word = `size`, and the array as length + elements.
 */
export function decodeLogStateResult(resultHex: string): OnChainLogState {
  const hex = resultHex.replace(/^0x/, "");
  if (hex.length === 0) {
    throw new Error("logState returned empty result (log not found?)");
  }
  const tupleOffset = readWord(hex, 0);
  const base = Number(tupleOffset) / 32; // word index of the tuple start
  const accumulatorOffset = readWord(hex, base);
  const size = readWord(hex, base + 1);
  const arrayBase = base + Number(accumulatorOffset) / 32;
  const length = Number(readWord(hex, arrayBase));
  const accumulator: Uint8Array[] = [];
  for (let i = 0; i < length; i++) {
    const start = (arrayBase + 1 + i) * 64;
    if (hex.length < start + 64) {
      throw new Error(
        `logState accumulator truncated at peak ${i} of ${length}`,
      );
    }
    accumulator.push(hexToBytes(hex.slice(start, start + 64)));
  }
  return { accumulator, size };
}

/** `eth_call` `logState(logId)` via `@forestrie/chain-rpc`. */
export async function fetchOnChainLogState(opts: {
  univocity: string;
  logId: string;
  rpcUrl: string;
  fetchImpl?: typeof fetch;
}): Promise<OnChainLogState> {
  const address = normalizeHexAddress(opts.univocity);
  if (address === null) {
    throw new Error(`--univocity is not a valid address: '${opts.univocity}'`);
  }
  const data = LOG_STATE_SELECTOR + toContractLogId(opts.logId).slice(2);
  const result = await ethCall(
    opts.rpcUrl,
    `0x${address}`,
    data,
    opts.fetchImpl !== undefined ? { fetchImpl: opts.fetchImpl } : {},
  );
  if (typeof result !== "string" || result === "0x") {
    throw new Error(
      `logState eth_call returned no data for log ${opts.logId} at ${opts.univocity}`,
    );
  }
  return decodeLogStateResult(result);
}


/** Web Crypto SHA-256 hasher (mirrors @forestrie/receipt-verify SubtleHasher). */
class SubtleHasher implements Hasher {
  private chunks: Uint8Array[] = [];
  reset(): void {
    this.chunks = [];
  }
  update(data: Uint8Array): void {
    this.chunks.push(data);
  }
  async digest(): Promise<Uint8Array> {
    const total = this.chunks.reduce((s, c) => s + c.length, 0);
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const c of this.chunks) {
      combined.set(c, offset);
      offset += c.length;
    }
    return new Uint8Array(await crypto.subtle.digest("SHA-256", combined));
  }
}

export type RecomputedPeak = {
  /** The accumulator peak the entry's inclusion proof commits to. */
  peak: Uint8Array;
  /** The node index the entry's leaf sits at, read from the receipt. */
  mmrIndex: bigint;
  /** The idtimestamp, read from the receipt's ts-leaf-data (D1). */
  idtimestamp: bigint;
};

/**
 * Recompute the receipt's accumulator peak from the entry-digest and the
 * receipt's own inclusion proof: pure bytes, NO signature involved. This is
 * the signature-free half of chain-anchored verification (FOR-297 approach
 * C). The idtimestamp and the leaf index come from the receipt (ADR-0072
 * D1); the entry-digest from the entry the caller holds (D2, D3), never
 * from the receipt. Every -01 node value commits its own position (V35), so
 * a peak matched by value is matched by position.
 *
 * @throws {ReceiptRefusal} when the receipt is malformed or its proof
 *   breaks a D10 rule.
 */
export async function recomputeReceiptPeak(opts: {
  receiptCbor: Uint8Array;
  /** The entry-digest: the statement's data-hash or a grant's inner hash. */
  entryDigest: Uint8Array;
}): Promise<RecomputedPeak> {
  const receipt = decodeInclusionReceipt(opts.receiptCbor);
  return includedPeak(receipt, opts.entryDigest);
}

/**
 * The leaf node value of an entry in a receipt, as the massif stores it:
 * it commits the entry-digest, the ts-leaf-data and the node index.
 */
export async function receiptLeafValue(opts: {
  receiptCbor: Uint8Array;
  entryDigest: Uint8Array;
}): Promise<Uint8Array> {
  const receipt = decodeInclusionReceipt(opts.receiptCbor);
  const proof = receipt.proofs[0];
  if (receipt.proofs.length !== 1 || proof === undefined) {
    throw new Error(
      `a Forestrie receipt carries exactly one inclusion proof, got ${receipt.proofs.length}`,
    );
  }
  if (proof.tsLeafData === null) {
    throw new Error("the receipt's proof carries no ts-leaf-data");
  }
  return leafValue(
    new SubtleHasher(),
    proof.mmrIndex,
    proof.tsLeafData,
    opts.entryDigest,
  );
}

/**
 * Assert the receipt's peak is anchored in the on-chain accumulator.
 * Two peak-location strategies:
 * - default (offline verify passed): the receipt peak is located by
 *   trying the genesis trust key against each on-chain peak as the detached
 *   payload.
 * - `recomputedPeak` (anchor-only, FOR-297 approach C): the caller recomputed
 *   the peak from leaf + proof via {@link recomputeReceiptPeak}; byte-compare
 *   it directly — no signature, no trust key. Trust is the contract anchor.
 */
export async function checkReceiptAnchored(opts: {
  /** Required unless `recomputedPeak` locates the peak without a trust key. */
  genesisCbor: Uint8Array | undefined;
  receiptCbor: Uint8Array;
  univocity: string;
  logId: string;
  rpcUrl: string;
  recomputedPeak?: Uint8Array;
}): Promise<AnchorCheck> {
  if (opts.recomputedPeak !== undefined) {
    const state = await fetchOnChainLogState(opts);
    let matchedPeak: number | null = null;
    for (let i = 0; i < state.accumulator.length; i++) {
      if (bytesEqual(opts.recomputedPeak, state.accumulator[i]!)) {
        matchedPeak = i;
        break;
      }
    }
    const anchored = matchedPeak !== null;
    return {
      ...state,
      anchored,
      matchedPeak,
      ...(anchored
        ? {}
        : {
            reason: classifyUnanchoredPeak(
              receiptLeafIndex(opts.receiptCbor),
              state.size,
            ),
          }),
    };
  }

  if (opts.genesisCbor === undefined) {
    throw new Error(
      "genesis is required to locate the receipt peak on-chain without a recomputed peak",
    );
  }
  const trustRoot = await decodeTrustRootFromGenesis(opts.genesisCbor);
  if (!(trustRoot instanceof CryptoKey)) {
    // A -01 receipt's peak is always detached: it is located by the ES256
    // signature; a KS256 root cannot verify here (same surface as
    // `no_es256_trust_key`).
    return {
      accumulator: [],
      size: 0n,
      anchored: false,
      matchedPeak: null,
      reason: "no_es256_trust_key",
    };
  }

  const state = await fetchOnChainLogState(opts);
  const receipt = decodeInclusionReceipt(opts.receiptCbor);

  let matchedPeak: number | null = null;
  for (let i = 0; i < state.accumulator.length; i++) {
    if (
      await verifyReceiptSignature(receipt, state.accumulator[i]!, [trustRoot])
    ) {
      matchedPeak = i;
      break;
    }
  }

  const anchored = matchedPeak !== null;
  return {
    ...state,
    anchored,
    matchedPeak,
    ...(anchored
      ? {}
      : {
          reason: classifyUnanchoredPeak(
            receiptLeafIndex(opts.receiptCbor),
            state.size,
          ),
        }),
  };
}

/** Stable failure token: the anchor is not the genesis forest's contract/chain. */
export const ANCHOR_FOREST_MISMATCH = "anchor_forest_mismatch";

/**
 * The genesis forest's contract and chain id (chain id exact, as a bigint).
 * A pre-v2 genesis carries no chain binding: say so, and fail closed.
 */
export function genesisForestBinding(genesisCbor: Uint8Array): {
  univocity: string;
  chainId: bigint;
} {
  let binding: ReturnType<typeof decodeChainBindingFromGenesis>;
  try {
    binding = decodeChainBindingFromGenesis(genesisCbor);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const old = /^genesis version (\d+) is not/.exec(message);
    if (old !== null) {
      throw new Error(
        `this genesis predates chain binding (v${old[1]}); chain-anchored verify needs a v2 genesis`,
      );
    }
    throw err;
  }
  // decodeChainBindingFromGenesis returns the chain id as a JS number; read
  // the decimal string label itself so a large id is never rounded.
  const raw = decodeCborDeterministic(genesisCbor) as unknown;
  const m =
    raw instanceof Map
      ? (raw as Map<number, unknown>)
      : new Map(
          Object.entries(raw as Record<string, unknown>).map(([k, v]) => [
            Number(k),
            v,
          ]),
        );
  const chainId = m.get(-68013);
  if (typeof chainId !== "string" || !/^[0-9]+$/.test(chainId)) {
    throw new Error("genesis chain id label absent or not a decimal string");
  }
  return { univocity: binding.univocity, chainId: BigInt(chainId) };
}

/**
 * Forest binding of an anchor (chain or snapshot) to the genesis: the
 * univocity contract and chain id the genesis names. Returns a human detail
 * string on mismatch, undefined when the anchor belongs to the genesis forest.
 * An anchor from another forest is never acceptable once a genesis is given.
 * (This catches mistakes; a snapshot is unsigned, so it cannot catch a
 * malicious supplier.)
 */
export function forestMismatchDetail(
  genesisCbor: Uint8Array,
  anchor: { univocity: string; chainId: bigint },
): string | undefined {
  const binding = genesisForestBinding(genesisCbor);
  const given = normalizeHexAddress(anchor.univocity);
  const want = normalizeHexAddress(binding.univocity);
  if (given === null || given !== want) {
    // forestrie-cli <= 0.11.1 wrote the snapshot's address shifted one byte
    // (leading 0x00, last byte dropped).
    if (given !== null && want !== null && given === "00" + want.slice(0, 38)) {
      return "snapshot written by forestrie-cli <=0.11.1 records a shifted univocity address; re-run fetch-accumulator";
    }
    return `anchor univocity ${anchor.univocity} is not the genesis forest's contract ${binding.univocity}`;
  }
  if (anchor.chainId !== binding.chainId) {
    return `anchor chain id ${anchor.chainId} differs from the genesis chain id ${binding.chainId}`;
  }
  return undefined;
}

/** Live read of the RPC's chain id (`eth_chainId`). */
export async function readRpcChainId(rpcUrl: string): Promise<bigint> {
  const v = await ethRpc(rpcUrl, "eth_chainId", []);
  if (typeof v !== "string" || !/^0x[0-9a-fA-F]+$/.test(v)) {
    throw new Error(`eth_chainId: expected a hex quantity, got ${String(v)}`);
  }
  return BigInt(v);
}
