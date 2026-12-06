import { readFileSync } from "node:fs";
import { decodeGrantPayload } from "@forestrie/encoding";
import {
  decodeForestrieGrantCose,
  grantFieldsInnerHash,
  type VerifyGrantReceiptOfflineInput,
  type VerifyReceiptOfflineInput,
} from "@forestrie/receipt-verify";

/**
 * `verify` (generic): the exact registered statement. Its entry-digest is
 * computed from it (ADR-0072 D2) and the idtimestamp is read from the
 * receipt (D1), so no entry id is taken.
 */
export type PayloadVerifyInputOptions = {
  /** Optional when the trust anchor is a caller-known key (FOR-297 D1). */
  genesis: string | undefined;
  receipt: string;
  payload: string;
};

/** Genesis-optional artifact shape (`--known-log-key` runs without genesis). */
export type LoadedPayloadVerifyArtifacts = Omit<
  VerifyReceiptOfflineInput,
  "genesisCbor"
> & { genesisCbor: Uint8Array | undefined };

/** Load genesis/receipt/payload for the generic (SCITT-compatible) verify. */
export function loadPayloadVerifyArtifacts(
  options: PayloadVerifyInputOptions,
): LoadedPayloadVerifyArtifacts {
  return {
    genesisCbor:
      options.genesis !== undefined
        ? readBytes(options.genesis, "--genesis")
        : undefined,
    receiptCbor: readBytes(options.receipt, "--receipt"),
    statement: readBytes(options.payload, "--payload"),
  };
}

/**
 * Load and decode `forestrie verify` inputs into the exact
 * `verifyGrantReceiptOffline` input shape (FOR-347). Pure file/decode work
 * — strictly no network.
 *
 * Grant sources (mirrors the canopy FOR-282 tracer):
 * - `--committed-grant`: base64 of either a Forestrie-Grant COSE Sign1 (its
 *   fields at -65538, whose inner hash is the signed payload) or a raw grant
 *   payload CBOR (keys 1–6).
 * - `--committed-grant-file`: the same, from a file.
 *
 * The idtimestamp is never an input: it is the receipt's ts-leaf-data
 * (ADR-0072 D1).
 */
export type VerifyInputOptions = {
  /** Optional when the trust anchor is a caller-known key (FOR-297 D1). */
  genesis: string | undefined;
  receipt: string;
  committedGrant: string | undefined;
  committedGrantFile: string | undefined;
};

/** Genesis-optional artifact shape (`--known-log-key` runs without genesis). */
export type LoadedVerifyArtifacts = Omit<
  VerifyGrantReceiptOfflineInput,
  "genesisCbor"
> & { genesisCbor: Uint8Array | undefined };

export function readBytes(path: string, flag: string): Uint8Array {
  try {
    return new Uint8Array(readFileSync(path));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`cannot read ${flag} '${path}': ${message}`);
  }
}

function decodeBase64(b64: string): Uint8Array {
  const bytes = new Uint8Array(Buffer.from(b64, "base64"));
  if (bytes.length === 0) {
    throw new Error(
      "--committed-grant is not valid base64 (decoded to 0 bytes)",
    );
  }
  return bytes;
}

/** True when the bytes open with a CBOR map (major type 5): a raw payload. */
function isCborMap(bytes: Uint8Array): boolean {
  return bytes.length > 0 && bytes[0]! >> 5 === 5;
}

/** Decode grant bytes: Forestrie-Grant COSE Sign1 first, raw payload CBOR second. */
async function decodeGrantBytes(
  bytes: Uint8Array,
): Promise<Pick<VerifyGrantReceiptOfflineInput, "grant">> {
  if (!isCborMap(bytes)) {
    // Not a raw payload, so a COSE Sign1: its refusal is the answer.
    const decoded = await decodeForestrieGrantCose(bytes);
    return { grant: decoded.grant };
  }
  // The raw payload is the -65538 container. Refuse what a verifier must
  // (keys 1 to 6 only, fixed widths, deterministic CBOR, zero log-id high
  // half: ADR-0076 D2) before the lenient decode below pads or truncates it
  // into the same entry-digest as a conforming grant.
  await grantFieldsInnerHash(bytes);
  return { grant: decodeGrantPayload(bytes) };
}

/** Read genesis/receipt/grant artefacts from disk into verify input bytes. */
export async function loadVerifyArtifacts(
  options: VerifyInputOptions,
): Promise<LoadedVerifyArtifacts> {
  const genesisCbor =
    options.genesis !== undefined
      ? readBytes(options.genesis, "--genesis")
      : undefined;
  const receiptCbor = readBytes(options.receipt, "--receipt");

  let grantBytes: Uint8Array;
  if (options.committedGrant !== undefined) {
    grantBytes = decodeBase64(options.committedGrant);
  } else if (options.committedGrantFile !== undefined) {
    grantBytes = readBytes(options.committedGrantFile, "--committed-grant-file");
  } else {
    throw new Error(
      "either --committed-grant or --committed-grant-file is required",
    );
  }

  const { grant } = await decodeGrantBytes(grantBytes);
  return { genesisCbor, receiptCbor, grant };
}
