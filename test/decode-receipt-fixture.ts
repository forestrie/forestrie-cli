/**
 * Golden receipt fixtures for `decode-receipt` tests (FOR-346).
 *
 * Hand-rolled definite-length CBOR emit (test-only) so the fixture bytes
 * are deterministic and independent of the code under test. The shape
 * mirrors what canopy-api `resolve-receipt` serves (draft -01, ADR-0072
 * D9, D10): a tag-18 COSE_Sign1 with slim `{alg, kid, vds}` protected
 * headers, the one inclusion proof in its array form under unprotected 396
 * `{-1: [bstr .cbor [mmrIndex, [path…], ts-leaf-data]]}`, a delegation
 * certificate under 1000, and a detached (nil) payload.
 */

function bytes(...parts: (number[] | Uint8Array)[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function head(major: number, arg: number): number[] {
  if (arg < 24) return [(major << 5) | arg];
  if (arg < 0x100) return [(major << 5) | 24, arg];
  if (arg < 0x10000) return [(major << 5) | 25, arg >> 8, arg & 0xff];
  return [
    (major << 5) | 26,
    (arg >>> 24) & 0xff,
    (arg >>> 16) & 0xff,
    (arg >>> 8) & 0xff,
    arg & 0xff,
  ];
}

/**
 * Canonical key order (ADR-0066 D9, RFC 7049 §3.9): shorter encoded key
 * first, then bytewise — matches `@forestrie/encoding`'s deterministic
 * decoder, which the fixture must satisfy even though it hand-rolls bytes
 * independently of that package's encoder.
 */
function compareCanonicalKeys(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    const d = a[i]! - b[i]!;
    if (d !== 0) return d;
  }
  return 0;
}

export const cbor = {
  uint: (n: number): Uint8Array => bytes(head(0, n)),
  /** Encode the negative integer `-magnitude` (RFC 8949: head(1, m-1)). */
  nint: (magnitude: number): Uint8Array => bytes(head(1, magnitude - 1)),
  int: (n: number): Uint8Array => (n >= 0 ? cbor.uint(n) : cbor.nint(-n)),
  bstr: (b: Uint8Array): Uint8Array => bytes(head(2, b.length), b),
  tstr: (s: string): Uint8Array => {
    const b = new TextEncoder().encode(s);
    return bytes(head(3, b.length), b);
  },
  array: (...items: Uint8Array[]): Uint8Array =>
    bytes(head(4, items.length), ...items),
  /** Pairs are re-sorted into canonical key order regardless of call order,
   * so callers can list entries in whatever order reads best. */
  map: (...pairs: [Uint8Array, Uint8Array][]): Uint8Array => {
    const sorted = [...pairs].sort((x, y) => compareCanonicalKeys(x[0], y[0]));
    return bytes(head(5, sorted.length), ...sorted.flat());
  },
  tag: (tag: number, value: Uint8Array): Uint8Array =>
    bytes(head(6, tag), value),
  nil: (): Uint8Array => bytes([0xf6]),
};

export function filled(byte: number, length: number): Uint8Array {
  return new Uint8Array(length).fill(byte);
}

export const FIXTURE = {
  kid: filled(0x6c, 12),
  mmrIndex: 4,
  /** The idtimestamp the ts-leaf-data carries. */
  idtimestamp: 0x0102030405060708n,
  path: [filled(0x11, 32), filled(0x22, 32), filled(0x33, 32)],
  peak: filled(0x44, 32),
  signature: filled(0x99, 64),
  /** Unknown private-use label that must be shown raw, never dropped. */
  unknownLabel: -70000,
  unknownValue: "mystery",
};

/** Protected header map bytes: {1: alg, 4: kid, 395: vds 3}. */
export function protectedMapBytes(alg = -7): Uint8Array {
  return cbor.map(
    [cbor.uint(1), cbor.int(alg)], // alg: ES256 (-7) by default
    [cbor.uint(4), cbor.bstr(FIXTURE.kid)],
    [cbor.uint(395), cbor.uint(3)], // vds: MMRIVER
  );
}

/** `0x01 ‖ idtimestamp` (ADR-0072 D1): the golden leaf's ts-leaf-data. */
export function defaultTsLeafData(): Uint8Array {
  const out = new Uint8Array(9);
  out[0] = 0x01;
  new DataView(out.buffer).setBigUint64(1, FIXTURE.idtimestamp, false);
  return out;
}

/** The proof's content: `[mmrIndex, [path…], ? ts-leaf-data]` (-01 §5). */
function proofBytes(tsLeafData: Uint8Array | null): Uint8Array {
  return cbor.array(
    cbor.uint(FIXTURE.mmrIndex),
    cbor.array(...FIXTURE.path.map((h) => cbor.bstr(h))),
    ...(tsLeafData === null ? [] : [cbor.bstr(tsLeafData)]),
  );
}

/**
 * Unprotected header: inclusion proof (396), delegation (1000), unknown,
 * plus any caller-supplied extra entries (e.g. to exercise a label).
 */
function unprotectedMap(
  delegationCert: Uint8Array,
  extraEntries: [Uint8Array, Uint8Array][] = [],
  tsLeafData: Uint8Array | null = defaultTsLeafData(),
): Uint8Array {
  const verifiableProofs = cbor.map([
    cbor.nint(1), // -1: inclusion proofs
    cbor.array(cbor.bstr(proofBytes(tsLeafData))),
  ]);
  return cbor.map(
    [cbor.uint(396), verifiableProofs],
    [cbor.uint(1000), cbor.bstr(delegationCert)],
    [cbor.int(FIXTURE.unknownLabel), cbor.tstr(FIXTURE.unknownValue)],
    ...extraEntries,
  );
}

/** A minimal nested COSE_Sign1 standing in for the delegation cert. */
function nestedDelegationCert(): Uint8Array {
  return cbor.array(
    cbor.bstr(cbor.map([cbor.uint(1), cbor.nint(7)])),
    cbor.map(),
    cbor.bstr(filled(0xab, 8)),
    cbor.bstr(filled(0xcd, 64)),
  );
}

export type ReceiptFixtureOptions = {
  /** Wrap in CBOR tag 18 (default true — matches canopy-api output). */
  tagged?: boolean;
  /** Attach the 32-byte peak as payload instead of detached nil. */
  attachedPayload?: boolean;
  /** Protected header `alg` value (default -7, ES256). */
  alg?: number;
  /** The proof's ts-leaf-data; `null` omits it (default: `0x01 ‖ idtimestamp`). */
  tsLeafData?: Uint8Array | null;
  /** Extra unprotected header entries, e.g. to exercise a label. */
  extraUnprotected?: [Uint8Array, Uint8Array][];
};

/** Build the golden receipt fixture bytes. */
export function buildReceiptFixture(
  options: ReceiptFixtureOptions = {},
): Uint8Array {
  const {
    tagged = true,
    attachedPayload = false,
    alg = -7,
    extraUnprotected = [],
    tsLeafData = defaultTsLeafData(),
  } = options;
  const sign1 = cbor.array(
    cbor.bstr(protectedMapBytes(alg)),
    unprotectedMap(nestedDelegationCert(), extraUnprotected, tsLeafData),
    attachedPayload ? cbor.bstr(FIXTURE.peak) : cbor.nil(),
    cbor.bstr(FIXTURE.signature),
  );
  return tagged ? cbor.tag(18, sign1) : sign1;
}

/** A structurally valid COSE_Sign1 with no 396 inclusion proof header. */
export function buildSign1WithoutProof(): Uint8Array {
  return cbor.tag(
    18,
    cbor.array(
      cbor.bstr(protectedMapBytes()),
      cbor.map(),
      cbor.nil(),
      cbor.bstr(FIXTURE.signature),
    ),
  );
}

/** The golden fixture with a -00 map-form proof `{1: index, 2: [path…]}`. */
export function buildMapFormProofReceipt(): Uint8Array {
  const proofEntry = cbor.map(
    [cbor.uint(1), cbor.uint(FIXTURE.mmrIndex)],
    [cbor.uint(2), cbor.array(...FIXTURE.path.map((h) => cbor.bstr(h)))],
  );
  return cbor.tag(
    18,
    cbor.array(
      cbor.bstr(protectedMapBytes()),
      cbor.map([
        cbor.uint(396),
        cbor.map([cbor.nint(1), cbor.array(proofEntry)]),
      ]),
      cbor.nil(),
      cbor.bstr(FIXTURE.signature),
    ),
  );
}

/** COSE_Sign1 whose protected bstr is not a CBOR map. */
export function buildSign1WithBadProtected(): Uint8Array {
  return cbor.tag(
    18,
    cbor.array(
      cbor.bstr(bytes([0xff, 0x00, 0x01])), // garbage inside the bstr
      cbor.map([
        cbor.uint(396),
        cbor.map([
          cbor.nint(1),
          cbor.array(
            cbor.bstr(
              cbor.array(
                cbor.uint(0),
                cbor.array(cbor.bstr(filled(0x11, 32))),
              ),
            ),
          ),
        ]),
      ]),
      cbor.nil(),
      cbor.bstr(FIXTURE.signature),
    ),
  );
}
