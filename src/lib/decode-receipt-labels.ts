/**
 * COSE / forestrie header label registry for `forestrie decode-receipt`
 * (FOR-346). Naming only — decoding never requires a label to be known,
 * and unknown labels are always shown raw, never dropped.
 *
 * Sources: RFC 9052 (COSE headers), RFC 9597 (CWT claims header 15),
 * RFC 8392 (CWT claim keys), RFC 9942 (394 receipts / 395 vds / 396
 * verifiable proofs), and the forestrie private-use labels
 * (`@forestrie/receipt-verify` forest-genesis-labels). The display names are
 * the ones forestrie/protocol's spec/label-registry.md prescribes: a
 * decoder that prints a name for a codepoint prints that string, so two
 * tools describing the same bytes agree. That table settles the wording,
 * this file adopts it, and mcp-verify's decode-receipt then mirrors this
 * file.
 */

/** CBOR tag for COSE_Sign1 (RFC 9052 §2). */
export const COSE_SIGN1_TAG = 18;

/** Verifiable proofs unprotected header (RFC 9942). */
export const VERIFIABLE_PROOFS_LABEL = 396;
/** Verifiable data structure protected header (RFC 9942). */
export const VDS_LABEL = 395;
/** Receipts of a transparent statement, unprotected (RFC 9942, ADR-0072 D5). */
export const RECEIPTS_LABEL = 394;
/** The session-key endorsement CWT, protected (RFC 9528, ADR-0071). */
export const KCWT_LABEL = 13;
/** CWT claims in a COSE header (RFC 9597). */
export const CWT_CLAIMS_LABEL = 15;
/** Delegation certificate — Custodian per-log delegation, nested COSE_Sign1. */
export const DELEGATION_CERT_LABEL = 1000;
/** Pre-signed peak inclusion receipts on a checkpoint (`SealPeakReceiptsLabel`). */
export const SEAL_PEAK_RECEIPTS_LABEL = -65931;
/**
 * Signed `tree-size-2` on a checkpoint's PROTECTED header (ADR-0066 D1 as
 * amended 2026-09-20, `@forestrie/encoding` `COSE_LABEL_TREE_SIZE_2`): the
 * only sealed size a checkpoint signs. Label -65932 (`tree-size-1`) was
 * withdrawn before use and must not be registered here.
 */
export const TREE_SIZE_2_LABEL = -65933;

/** Inclusion proofs key inside header 396 (an array of proofs). */
export const PROOFS_INCLUSION_KEY = -1;
/** Consistency proofs key inside header 396. */
export const PROOFS_CONSISTENCY_KEY = -2;

export type LabelInfo = {
  name: string;
  /** Short provenance / meaning note for human output. */
  note?: string;
};

/** COSE header labels (protected and unprotected share the number space). */
export const HEADER_LABELS: ReadonlyMap<number, LabelInfo> = new Map([
  [1, { name: "alg" }],
  [2, { name: "crit" }],
  [3, { name: "content type" }],
  [4, { name: "kid" }],
  [5, { name: "IV" }],
  [6, { name: "partial IV" }],
  [
    KCWT_LABEL,
    {
      name: "kcwt",
      note:
        "RFC 9528: a CWT holding a COSE_Key; on an endorsed entry, the " +
        "session-key endorsement (ADR-0071), read only from the protected header",
    },
  ],
  [CWT_CLAIMS_LABEL, { name: "CWT claims", note: "RFC 9597" }],
  [16, { name: "type", note: "RFC 9596" }],
  [
    RECEIPTS_LABEL,
    {
      name: "receipts",
      note:
        "RFC 9942: an array of receipts; exactly one on a Forestrie-Grant " +
        "(ADR-0072 D5, ADR-0073)",
    },
  ],
  [
    VDS_LABEL,
    { name: "verifiable data structure", note: "RFC 9942, -01" },
  ],
  [
    VERIFIABLE_PROOFS_LABEL,
    { name: "verifiable proofs", note: "RFC 9942, -01" },
  ],
  [
    DELEGATION_CERT_LABEL,
    {
      name: "delegation certificate",
      note: "forestrie: Custodian per-log delegation (nested COSE_Sign1)",
    },
  ],
  [
    -65537,
    {
      name: "idtimestamp (retired)",
      note:
        "forestrie: retired by ADR-0072 D5; a receipt's ts-leaf-data " +
        "carries the idtimestamp now",
    },
  ],
  [-65538, { name: "forestrie grant v0", note: "forestrie private-use" }],
  [
    -65800,
    {
      name: "WebAuthn assertion envelope",
      note:
        "forestrie TBD1: [authenticatorData, clientDataJSON] (unprotected; " +
        "reuses the -65800 algorithm codepoint, label-registry.md §4)",
    },
  ],
  [
    -65801,
    {
      name: "session key endorsement (retired)",
      note:
        "forestrie: retired by ADR-0071, the endorsement rides at kcwt (13) " +
        "in the protected header; in an entry's unprotected header the " +
        "label is ignored (ADR-0077)",
    },
  ],
  [
    SEAL_PEAK_RECEIPTS_LABEL,
    {
      name: "pre-signed peak receipts",
      note: "forestrie SealPeakReceiptsLabel (checkpoint header)",
    },
  ],
  [
    TREE_SIZE_2_LABEL,
    {
      name: "tree-size-2",
      note:
        "forestrie: signed sealed size (ADR-0066 D1 as amended, checkpoint " +
        "protected header)",
    },
  ],
  [
    -66535,
    {
      name: "on-chain delegation proof",
      note: "forestrie SealDelegationProofLabel (checkpoint header)",
    },
  ],
  [-68009, { name: "forest genesis version", note: "forestrie private-use" }],
  [-68010, { name: "bootstrap log id", note: "forestrie private-use" }],
  [-68011, { name: "univocity address", note: "forestrie private-use" }],
  [
    -68012,
    { name: "legacy chain ids", note: "forestrie: retired, a decoder rejects it" },
  ],
  [-68013, { name: "chain id", note: "forestrie private-use" }],
  [-68014, { name: "forest genesis alg", note: "forestrie private-use" }],
  [-68015, { name: "bootstrap key", note: "forestrie private-use" }],
  [-68016, { name: "univocity variant", note: "forestrie private-use" }],
  [-68017, { name: "univocity deployer", note: "forestrie private-use" }],
]);

/** COSE algorithm names (RFC 9053 + forestrie private-use). */
export const ALG_NAMES: ReadonlyMap<number, string> = new Map([
  [-7, "ES256 (ECDSA P-256 + SHA-256)"],
  [-8, "EdDSA"],
  [-35, "ES384"],
  [-36, "ES512"],
  [-65799, "KS256 (secp256k1 + Keccak-256, forestrie private-use)"],
  [
    -65800,
    "ES256-WebAuthn (forestrie private-use; delegation proofs, certificates " +
      "and session-key endorsements, never checkpoint-signing)",
  ],
]);

/**
 * Verifiable data structure ids (the COSE receipts registry, RFC 9942).
 * 3 is NOT a registered codepoint: draft-ietf-scitt-receipts-mmr-profile-01
 * section 10 requests it as `TBD_1`. Every Forestrie receipt carries it and
 * every verifier compares it (ADR-0072 D7). Render it as the requested
 * codepoint, never as registry fact. The display strings are the protocol
 * registry's (spec/label-registry.md).
 */
export const VDS_NAMES: ReadonlyMap<number, string> = new Map([
  [1, "RFC9162_SHA256 (Certificate Transparency)"],
  [2, "CCF_LEDGER_SHA256"],
  [3, "MMR profile (draft-ietf-scitt-receipts-mmr-profile-01, codepoint requested)"],
]);

/** CWT claim keys (RFC 8392 §3.1, cnf per RFC 8747). */
export const CWT_CLAIM_NAMES: ReadonlyMap<number, string> = new Map([
  [1, "iss"],
  [2, "sub"],
  [3, "aud"],
  [4, "exp"],
  [5, "nbf"],
  [6, "iat"],
  [7, "cti"],
  [8, "cnf (confirmation / ephemeral key)"],
]);

/** COSE_Key parameter names (RFC 9052 §7) — for cnf / ephemeral keys. */
export const COSE_KEY_PARAM_NAMES: ReadonlyMap<number, string> = new Map([
  [1, "kty"],
  [2, "kid"],
  [3, "alg"],
  [-1, "crv"],
  [-2, "x"],
  [-3, "y"],
]);

/** Keys inside header 396 (RFC 9942). */
export const PROOF_KIND_NAMES: ReadonlyMap<number, string> = new Map([
  [PROOFS_INCLUSION_KEY, "inclusion proofs"],
  [PROOFS_CONSISTENCY_KEY, "consistency proofs"],
]);

/** Look up a header label name; null when unknown (caller shows it raw). */
export function headerLabelInfo(label: number): LabelInfo | null {
  return HEADER_LABELS.get(label) ?? null;
}
