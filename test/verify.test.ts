import { beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createCaptureOut } from "@forestrie/cli-kit/reporting";
import {
  decodeLogStateResult,
  toContractLogId,
} from "../src/lib/verify-anchored.js";
import {
  stageRows,
  type StageRow,
  type VerifyReport,
} from "../src/lib/verify-report.js";
import { readFileSync } from "node:fs";
import {
  finishVerify,
  runVerifyGrant,
  type VerifyErrorReport,
} from "../src/main/verify.js";
import {
  decodeCborDeterministic,
  encodeCborDeterministic,
  encodeGrantPayload,
  readCoseSign1,
} from "@forestrie/encoding";
import { grantCommitmentHashFromGrant } from "@forestrie/receipt-verify";
import { runFetchAccumulator } from "../src/main/fetch-accumulator.js";
import { runCreateConsistencyProof } from "../src/main/create-consistency-proof.js";
import { parseVerifyGrantOptions } from "../src/options/verify.js";
import { parseFetchAccumulatorOptions } from "../src/options/fetch-accumulator.js";
import { parseCreateConsistencyProofOptions } from "../src/options/create-consistency-proof.js";
import {
  decodeKnownAccumulator,
  encodeKnownAccumulator,
  type KnownAccumulator,
} from "../src/lib/verify-known-accumulator.js";
import { runCli } from "./support.js";
import {
  buildCheckpoint,
  buildKs256Fixture,
  buildVerifyFixture,
  bytesToHex,
  encodeLogStateResult,
  FIXTURE_LOG_ID,
  generateP256KeyPair,
  grantWithData,
  tamperSignature,
  type VerifyFixture,
} from "./verify-fixture.js";

const UNIVOCITY = "0x" + "ab".repeat(20);

let fx: VerifyFixture;
let dir: string;
const file = (name: string) => path.join(dir, name);

beforeAll(async () => {
  // Hermetic: the CLI reads these implicitly (see test/support.ts).
  delete process.env["GRANT_B64"];
  delete process.env["RPC_URL"];
  delete process.env["KNOWN_LOG_KEY"];
  fx = await buildVerifyFixture();
  dir = mkdtempSync(path.join(tmpdir(), "forestrie-verify-"));
  writeFileSync(file("genesis.cbor"), fx.genesisCbor);
  writeFileSync(file("ks256-genesis.cbor"), fx.ks256GenesisCbor);
  writeFileSync(file("receipt.cbor"), fx.receiptCbor);
  writeFileSync(file("receipt-bad-path.cbor"), fx.tamperedPathReceiptCbor);
  writeFileSync(file("receipt-bad-sig.cbor"), tamperSignature(fx.receiptCbor));
  writeFileSync(file("receipt-garbage.cbor"), new Uint8Array([1, 2, 3]));
  writeFileSync(file("grant.cbor"), fx.grantPayloadCbor);
  writeFileSync(file("receipt-child.cbor"), fx.delegatedChildReceiptCbor);
  writeFileSync(
    file("receipt-child-bad-path.cbor"),
    fx.tamperedPathChildReceiptCbor,
  );
});

/** Throws if the offline path ever touches the network. */
const forbiddenFetch = (() => {
  throw new Error("network forbidden during offline verify");
}) as unknown as typeof fetch;

type LooseArgs = Parameters<typeof parseVerifyGrantOptions>[0];

async function verifyInProcess(
  args: LooseArgs,
  fetchImpl: typeof fetch = forbiddenFetch,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const out = createCaptureOut(0);
  const options = parseVerifyGrantOptions(args);
  const realFetch = globalThis.fetch;
  const savedExitCode = process.exitCode;
  process.exitCode = 0;
  globalThis.fetch = fetchImpl;
  try {
    await runVerifyGrant(out, options);
  } finally {
    globalThis.fetch = realFetch;
  }
  const exitCode = Number(process.exitCode ?? 0);
  process.exitCode = savedExitCode;
  const text = (stream: "stdout" | "stderr") =>
    out.lines
      .filter((l) => l.stream === stream)
      .map((l) => l.text)
      .join("\n");
  return { exitCode, stdout: text("stdout"), stderr: text("stderr") };
}

function baseArgs(overrides: LooseArgs = {}) {
  return {
    genesis: file("genesis.cbor"),
    receipt: file("receipt.cbor"),
    "committed-grant": fx.grantCoseB64,
    ...overrides,
  };
}

function jsonReport(stdout: string): VerifyReport {
  return JSON.parse(stdout) as VerifyReport;
}

describe("forestrie verify — offline (no network)", () => {
  test("golden pass with --committed-grant (Forestrie-Grant COSE); fetch is never touched", async () => {
    const r = await verifyInProcess(baseArgs());
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain("PASS: receipt verified offline");
    for (const stage of ["parse", "signature", "inclusion", "binding"]) {
      expect(r.stderr).toContain(`verify: ${stage}`);
    }
    expect(r.stderr).not.toContain("failed");
  });

  test("golden pass with --committed-grant-file CBOR", async () => {
    const r = await verifyInProcess(
      baseArgs({
        "committed-grant": undefined,
        "committed-grant-file": file("grant.cbor"),
      }),
    );
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain("PASS");
  });

  test("golden pass with --committed-grant raw payload: the idtimestamp is the receipt's, no --entry-id", async () => {
    const r = await verifyInProcess(
      baseArgs({
        "committed-grant": Buffer.from(fx.grantPayloadCbor).toString("base64"),
      }),
    );
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain("PASS");
  });

  test("a receipt with an attached payload is refused at stage=parse (D10.2)", async () => {
    // The peak is always detached: attach the real peak and the receipt is
    // receipt_malformed, however well it would otherwise verify.
    const sign1 = readCoseSign1(fx.receiptCbor);
    const attached = encodeCborDeterministic([
      sign1.protectedBstr,
      sign1.unprotected,
      fx.peak,
      sign1.signature,
    ]);
    const withTag = new Uint8Array(attached.length + 1);
    withTag[0] = 0xd2;
    withTag.set(attached, 1);
    writeFileSync(file("receipt-attached.cbor"), withTag);
    const r = await verifyInProcess(
      baseArgs({ receipt: file("receipt-attached.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.stage).toBe("parse");
    expect(report.reason).toBe("receipt_malformed");
  });

  test("missing genesis file: --json owns stdout with the error envelope (F3)", async () => {
    const r = await verifyInProcess(
      baseArgs({ genesis: file("nope.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("verify_input_failed");
    expect(report.stage).toBe("input");
    expect(report.message).toMatch(/--genesis/);
  });

  test("missing genesis file, human mode: clean stderr line, empty stdout, no stack", async () => {
    const r = await verifyInProcess(baseArgs({ genesis: file("nope.cbor") }));
    expect(r.exitCode).toBe(1);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("forestrie verify: input:");
    expect(r.stderr).toContain("--genesis");
    expect(r.stderr).not.toMatch(/\n\s+at /);
  });

  test("garbage --committed-grant is a structured input error, not a crash (F3)", async () => {
    const r = await verifyInProcess(
      baseArgs({ "committed-grant": "AAAA", json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("verify_input_failed");
    expect(report.stage).toBe("input");
  });

  test("a refused Forestrie-Grant COSE reports the COSE refusal once, not a raw-payload failure", async () => {
    // Signed payload no longer the hash of the -65538 fields (the -00 shape).
    const cose = new Uint8Array(fx.grantCoseCbor);
    cose[cose.length - 64 - 2 - 1]! ^= 0xff; // last payload byte; 0x58 0x40 + 64-byte signature follow
    const r = await verifyInProcess(
      baseArgs({
        "committed-grant": Buffer.from(cose).toString("base64"),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.stage).toBe("input");
    expect(report.message).toBe(
      "grant_payload_mismatch: the -65538 fields do not hash to the signed payload",
    );
  });

  test("tampered signature fails at stage=signature, exit 1", async () => {
    const r = await verifyInProcess(
      baseArgs({ receipt: file("receipt-bad-sig.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("signature_invalid");
  });

  test("tampered proof path reaches a peak nobody signed: stage=signature, exit 1", async () => {
    const r = await verifyInProcess(
      baseArgs({ receipt: file("receipt-bad-path.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("signature_invalid");
  });

  test("garbage receipt fails at stage=parse, exit 1", async () => {
    const r = await verifyInProcess(
      baseArgs({ receipt: file("receipt-garbage.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    expect(jsonReport(r.stdout).stage).toBe("parse");
    expect(jsonReport(r.stdout).reason).toBe("receipt_malformed");
  });

  test("wrong grant fails verification, exit 1", async () => {
    // A different grant has a different entry-digest — the leaf no longer matches.
    const other = encodeGrantPayload(
      grantWithData(FIXTURE_LOG_ID, new Uint8Array(64).fill(0x7e)),
    );
    const r = await verifyInProcess(
      baseArgs({
        "committed-grant": Buffer.from(other).toString("base64"),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.stage).toBe("signature");
  });

  test("KS256 genesis root with a certificate-less receipt surfaces ks256_root_requires_delegation", async () => {
    const r = await verifyInProcess(
      baseArgs({ genesis: file("ks256-genesis.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("ks256_root_requires_delegation");
  });

  test("--json emits the structured contract on success", async () => {
    const r = await verifyInProcess(baseArgs({ json: true }));
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.command).toBe("verify");
    expect(report.mode).toBe("offline");
    expect(report.ok).toBe(true);
    expect(report.stage).toBe("binding");
    expect(report.stages).toHaveLength(4);
    expect(report.stages.every((s) => s.status === "ok")).toBe(true);
    expect(report.anchor).toBeUndefined();
  });
});

/** ABI-encode CheckpointPublished's non-indexed data for getLogs mocks. */
function encodeCheckpointPublishedData(
  peaks: Uint8Array[],
  size: bigint,
): string {
  const word = (v: bigint) => v.toString(16).padStart(64, "0");
  let hex = "";
  hex += word(0n); // sender
  hex += word(0n); // grantIDTimestampBe (padded)
  hex += word(0n); // logKind
  hex += word(size); // size
  hex += word(BigInt(7 * 32)); // offset -> accumulator
  hex += word(0n); // grantIndex
  hex += word(BigInt((8 + peaks.length) * 32)); // offset -> grantPath
  hex += word(BigInt(peaks.length));
  for (const p of peaks) {
    hex += Array.from(p, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  hex += word(0n); // grantPath length
  return "0x" + hex;
}

describe("forestrie verify — chain-anchored mode", () => {
  function rpcFetch(
    resultHex: string,
    calls: unknown[] = [],
    logs: unknown[] | "error" = [],
  ): typeof fetch {
    return (async (_url: unknown, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as {
        method: string;
        params: unknown[];
      };
      calls.push(body);
      if (body.method === "eth_getLogs") {
        if (logs === "error") {
          return new Response("boom", { status: 500 });
        }
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: logs }),
          { headers: { "Content-Type": "application/json" } },
        );
      }
      if (body.method === "eth_chainId") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x14a34" }),
          { headers: { "Content-Type": "application/json" } },
        );
      }
      expect(body.method).toBe("eth_call");
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: resultHex }),
        { headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;
  }

  const chainArgs = (overrides: LooseArgs = {}) =>
    baseArgs({
      univocity: UNIVOCITY,
      "log-id": FIXTURE_LOG_ID,
      "rpc-url": "http://rpc.mock",
      json: true,
      ...overrides,
    });

  test("anchored: receipt peak found in the on-chain accumulator (detached receipt)", async () => {
    const otherPeak = new Uint8Array(32).fill(0x11);
    const calls: { method: string; params: [{ data: string }, string] }[] = [];
    const r = await verifyInProcess(
      chainArgs(),
      rpcFetch(encodeLogStateResult([otherPeak, fx.peak], 3n), calls),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.mode).toBe("chain-anchored");
    expect(report.ok).toBe(true);
    expect(report.anchor).toEqual({
      univocity: UNIVOCITY,
      logId: FIXTURE_LOG_ID,
      anchored: true,
      anchoredSize: "3",
      peakCount: 2,
      matchedPeak: 1,
    });
    // logState(bytes32) selector + zero-padded contract log id
    expect(
      calls.find((c) => c.method === "eth_call")!.params[0].data,
    ).toBe(
      "0xeecac1b7" + toContractLogId(FIXTURE_LOG_ID).slice(2),
    );
  });

  test("buried peak: honest-old receipt fails as peak_not_current, never tamper-shaped (FOR-368)", async () => {
    // Leaf predates the anchored size (5) but its peak is absent: the log
    // grew and buried the peak. Must be distinguishable from tamper.
    const otherPeak = new Uint8Array(32).fill(0x11);
    const r = await verifyInProcess(
      chainArgs(),
      rpcFetch(encodeLogStateResult([otherPeak], 5n)),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.anchor?.anchored).toBe(false);
    expect(report.anchor?.reason).toBe("peak_not_current");
    expect(report.anchor?.anchoredSize).toBe("5");
  });

  test("buried peak PROVEN via CheckpointPublished history (FOR-368 Phase 2)", async () => {
    // Current accumulator no longer holds the peak (size 5), but a
    // historical anchored accumulator does: univocity's consistency
    // gating carries that anchor forward, so the receipt verifies.
    const otherPeak = new Uint8Array(32).fill(0x11);
    const calls: unknown[] = [];
    const r = await verifyInProcess(
      chainArgs({ "from-block": "7" }),
      rpcFetch(encodeLogStateResult([otherPeak], 5n), calls, [
        {
          data: encodeCheckpointPublishedData([fx.peak], 3n),
          blockNumber: "0x2a",
          transactionHash: "0xdead",
        },
      ]),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.anchor?.anchored).toBe(true);
    expect(report.anchor?.historical).toBe(true);
    expect(report.anchor?.anchoredAtBlock).toBe("42");
    expect(report.anchor?.txHash).toBe("0xdead");
    expect(report.anchor?.anchoredSize).toBe("3");
    // The scan was topic-filtered and honoured --from-block.
    const getLogs = (calls as { method: string; params: { fromBlock?: string; topics?: string[] }[] }[]).find(
      (c) => c.method === "eth_getLogs",
    );
    expect(getLogs?.params[0]?.fromBlock).toBe("0x7");
    expect(getLogs?.params[0]?.topics?.[0]).toMatch(/^0x156942b4/);
  });

  test("history scan failure degrades to peak_not_current, never a run error (FOR-368)", async () => {
    const otherPeak = new Uint8Array(32).fill(0x11);
    const r = await verifyInProcess(
      chainArgs(),
      rpcFetch(encodeLogStateResult([otherPeak], 5n), [], "error"),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.anchor?.reason).toBe("peak_not_current");
    expect(r.stderr).toContain("history scan unavailable");
  });

  test("history scan miss keeps the honest peak_not_current failure", async () => {
    // Event history exists but no accumulator holds the peak: the
    // classified failure stands (a tampered receipt lands here too — the
    // distinction from honest-buried is that honest receipts DO match a
    // historical anchor when the history is complete).
    const otherPeak = new Uint8Array(32).fill(0x11);
    const r = await verifyInProcess(
      chainArgs(),
      rpcFetch(encodeLogStateResult([otherPeak], 5n), [], [
        {
          data: encodeCheckpointPublishedData([otherPeak], 3n),
          blockNumber: "0x2a",
          transactionHash: "0xdead",
        },
      ]),
    );
    expect(r.exitCode).toBe(1);
    expect(jsonReport(r.stdout).anchor?.reason).toBe("peak_not_current");
  });

  test("unanchored entry: leaf at/after the anchored size is receipt_newer_than_anchored_state", async () => {
    // Anchored size 0: nothing is anchored, so the entry is simply newer
    // than the anchored state — a retry condition, not burial or tamper.
    const r = await verifyInProcess(
      chainArgs(),
      rpcFetch(encodeLogStateResult([], 0n)),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.anchor?.reason).toBe("receipt_newer_than_anchored_state");
  });

  test("offline failure skips the network entirely in chain mode", async () => {
    const r = await verifyInProcess(
      chainArgs({ receipt: file("receipt-bad-sig.cbor") }),
      forbiddenFetch,
    );
    expect(r.exitCode).toBe(1);
    expect(jsonReport(r.stdout).stage).toBe("signature");
  });

  test("RPC transport failure: --json owns stdout with anchor_check_failed (F3)", async () => {
    const refusedFetch = (async () => {
      throw new TypeError("fetch failed: connect ECONNREFUSED 127.0.0.1:8545");
    }) as unknown as typeof fetch;
    const r = await verifyInProcess(chainArgs(), refusedFetch);
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("anchor_check_failed");
    expect(report.command).toBe("verify");
    expect(report.stage).toBe("anchor");
    expect(report.message).toContain("ECONNREFUSED");
  });

  test("RPC garbage result: structured anchor error, human mode stays clean", async () => {
    const badRpc = rpcFetch("0x01"); // too short to decode
    const r = await verifyInProcess(chainArgs({ json: undefined }), badRpc);
    expect(r.exitCode).toBe(1);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("forestrie verify: anchor:");
    expect(r.stderr).not.toMatch(/\n\s+at /);
  });
});

describe("verify-anchored helpers", () => {
  test("toContractLogId accepts UUID, 32-hex and 64-hex forms", () => {
    const expected =
      "0x" + "0".repeat(32) + FIXTURE_LOG_ID.replaceAll("-", "");
    expect(toContractLogId(FIXTURE_LOG_ID)).toBe(expected);
    expect(toContractLogId(FIXTURE_LOG_ID.replaceAll("-", ""))).toBe(expected);
    expect(toContractLogId(expected)).toBe(expected);
    expect(() => toContractLogId("not-a-log-id")).toThrow(/--log-id/);
  });

  test("toContractLogId refuses a 32-byte hex id with a non-zero high half (ADR-0076)", () => {
    const nonZeroHigh = "0x" + "ab".repeat(16) + FIXTURE_LOG_ID.replaceAll("-", "");
    expect(() => toContractLogId(nonZeroHigh)).toThrow(
      /high 16 bytes|zero high half/,
    );
    // One set bit anywhere in the high half is enough.
    const oneBit =
      "0x" + "00".repeat(15) + "01" + FIXTURE_LOG_ID.replaceAll("-", "");
    expect(() => toContractLogId(oneBit)).toThrow(/zero high half/);
  });

  test("decodeLogStateResult round-trips encodeLogStateResult", () => {
    const peaks = [
      new Uint8Array(32).fill(0x01),
      new Uint8Array(32).fill(0x02),
    ];
    const state = decodeLogStateResult(encodeLogStateResult(peaks, 42n));
    expect(state.size).toBe(42n);
    expect(state.accumulator.map(bytesToHex)).toEqual(peaks.map(bytesToHex));
    expect(() => decodeLogStateResult("0x")).toThrow(/empty/);
  });
});

describe("verify-report stageRows", () => {
  test("unknown future stage renders explicitly as the failed row (F3)", () => {
    // A stage this CLI predates must NOT degrade to four silent
    // "skipped" rows with the failure dropped.
    const rows = stageRows({
      ok: false,
      stage: "consistency" as never,
      reason: "consistency_failed",
    });
    expect(rows).toHaveLength(5);
    const failed = rows.filter((r: StageRow) => r.status === "failed");
    expect(failed).toEqual([
      {
        stage: "consistency" as never,
        status: "failed",
        reason: "consistency_failed",
      },
    ]);
    for (const known of [
      "parse",
      "signature",
      "inclusion",
      "binding",
    ] as const) {
      expect(rows).toContainEqual({ stage: known, status: "skipped" });
    }
  });
});

describe("forestrie verify — CLI surface", () => {
  test("binary-equivalent CLI run: golden pass exits 0", () => {
    const result = runCli([
      "verify-grant",
      "--genesis",
      file("genesis.cbor"),
      "--receipt",
      file("receipt.cbor"),
      "--committed-grant",
      fx.grantCoseB64,
    ]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain("PASS");
  });

  test("CLI run: tampered receipt exits non-zero with --json report", () => {
    const result = runCli([
      "verify-grant",
      "--json",
      "--genesis",
      file("genesis.cbor"),
      "--receipt",
      file("receipt-bad-sig.cbor"),
      "--committed-grant",
      fx.grantCoseB64,
    ]);
    expect(result.exitCode).toBe(1);
    const report = JSON.parse(result.stdout) as VerifyReport;
    expect(report.ok).toBe(false);
    expect(report.stage).toBe("signature");
  });

  test("CLI run: bogus input under --json emits parseable JSON, exit non-zero, no stack (F3)", () => {
    // The CI implemented-smoke jq assertion mirrors this exact shape.
    const result = runCli([
      "verify-grant",
      "--json",
      "--genesis",
      "missing.cbor",
      "--receipt",
      "missing.cbor",
      "--committed-grant",
      "AAAA",
    ]);
    expect(result.exitCode).toBe(1);
    const report = JSON.parse(result.stdout) as VerifyErrorReport;
    expect(report.error).toBe("verify_input_failed");
    expect(report.command).toBe("verify");
    expect(report.stage).toBe("input");
    expect(report.message).toContain("--genesis");
    expect(result.stderr).not.toMatch(/\n\s+at /);
  });

  test("CLI run: GRANT_B64 env fallback works", () => {
    const result = runCli(
      [
        "verify-grant",
        "--genesis",
        file("genesis.cbor"),
        "--receipt",
        file("receipt.cbor"),
      ],
      { GRANT_B64: fx.grantCoseB64 },
    );
    expect(result.exitCode).toBe(0);
  });
});

describe("forestrie verify — anchor-only child-log fallback (FOR-297 approach C)", () => {
  function rpcFetch(resultHex: string): typeof fetch {
    return (async (_url: unknown, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { method: string };
      if (body.method === "eth_getLogs") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: [] }),
          { headers: { "Content-Type": "application/json" } },
        );
      }
      if (body.method === "eth_chainId") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x14a34" }),
          { headers: { "Content-Type": "application/json" } },
        );
      }
      expect(body.method).toBe("eth_call");
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: resultHex }),
        { headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;
  }

  const childChainArgs = (overrides: LooseArgs = {}) =>
    baseArgs({
      receipt: file("receipt-child.cbor"),
      univocity: UNIVOCITY,
      "log-id": FIXTURE_LOG_ID,
      "rpc-url": "http://rpc.mock",
      json: true,
      ...overrides,
    });

  test("offline mode still hard-fails delegation_invalid (unchanged)", async () => {
    const r = await verifyInProcess(
      baseArgs({ receipt: file("receipt-child.cbor"), json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("delegation_invalid");
  });

  test("chain mode: recomputed peak anchored on-chain → PASS, signature ok via the anchor", async () => {
    const otherPeak = new Uint8Array(32).fill(0x77);
    const r = await verifyInProcess(
      childChainArgs(),
      rpcFetch(encodeLogStateResult([otherPeak, fx.peak], 2n)),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.mode).toBe("chain-anchored");
    const sig = report.stages.find((s: StageRow) => s.stage === "signature");
    expect(sig?.status).toBe("anchored");
    expect(sig?.reason).toContain("not verified offline (delegation_invalid)");
    expect(sig?.reason).toContain("authority from the on-chain accumulator");
    expect(sig?.reason).toContain("expiry is not checked on-chain");
    expect(report.offlineReason).toBe("delegation_invalid");
    expect(report.authority).toBe("on-chain");
    expect(report.stages.find((s: StageRow) => s.stage === "inclusion")?.status).toBe("ok");
    expect(report.stages.find((s: StageRow) => s.stage === "binding")?.status).toBe("ok");
    expect(report.anchor).toMatchObject({
      anchored: true,
      matchedPeak: 1,
      anchoredSize: "2",
    });
  });

  test("chain mode, human narration: PASS names the on-chain accumulator", async () => {
    const r = await verifyInProcess(
      childChainArgs({ json: undefined }),
      rpcFetch(encodeLogStateResult([fx.peak], 2n)),
    );
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain("signature anchored");
    expect(r.stderr).not.toContain("signature ok");
    expect(r.stdout).toContain(
      "PASS: verified against the on-chain accumulator",
    );
    expect(r.stdout).toContain(
      "signature not checked offline (delegation_invalid)",
    );
  });

  test("KS256 genesis + ES256 child-log certificate: passes via the anchor, offline reason named", async () => {
    const ks = await buildKs256Fixture();
    writeFileSync(file("ks256-genesis.cbor"), ks.genesisCbor);
    const offline = await verifyInProcess(
      baseArgs({
        genesis: file("ks256-genesis.cbor"),
        receipt: file("receipt-child.cbor"),
        json: true,
      }),
    );
    expect(offline.exitCode).toBe(1);
    const offlineReason = jsonReport(offline.stdout).reason!;
    expect(offlineReason).toBe("delegation_not_ks256");
    const r = await verifyInProcess(
      childChainArgs({ genesis: file("ks256-genesis.cbor") }),
      rpcFetch(encodeLogStateResult([fx.peak], 2n)),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.offlineReason).toBe(offlineReason);
    expect(report.authority).toBe("on-chain");
    const sig = report.stages.find((s: StageRow) => s.stage === "signature");
    expect(sig?.status).toBe("anchored");
  });

  test("forest mismatch (wrong --univocity, wrong chain id, other-forest snapshot) fails at anchor", async () => {
    const wrongUniv = await verifyInProcess(
      childChainArgs({ univocity: "0x" + "cd".repeat(20) }),
      rpcFetch(encodeLogStateResult([fx.peak], 2n)),
    );
    expect(wrongUniv.exitCode).toBe(1);
    expect(jsonReport(wrongUniv.stdout).anchor?.reason).toBe(
      "anchor_forest_mismatch",
    );
    const wrongChain = await verifyInProcess(
      childChainArgs(),
      (async (_u: unknown, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result:
              body.method === "eth_chainId"
                ? "0x1"
                : encodeLogStateResult([fx.peak], 2n),
          }),
          { headers: { "Content-Type": "application/json" } },
        );
      }) as unknown as typeof fetch,
    );
    expect(wrongChain.exitCode).toBe(1);
    const rep = jsonReport(wrongChain.stdout);
    expect(rep.stage).toBe("anchor");
    expect(rep.reason).toBe("anchor_forest_mismatch");
    expect(rep.ok).toBe(false);
  });

  test("chain mode: peak NOT anchored → original delegation_invalid failure stands", async () => {
    const otherPeak = new Uint8Array(32).fill(0x77);
    const r = await verifyInProcess(
      childChainArgs(),
      rpcFetch(encodeLogStateResult([otherPeak], 2n)),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("delegation_invalid");
  });

  test("chain mode: wrong grant (leaf mismatch) cannot anchor — fails", async () => {
    const wrongGrantB64 = Buffer.from(fx.grantPayloadCbor.slice())
      .toString("base64");
    // raw payload grant with a tampered byte → different commitment → different
    // recomputed peak → no accumulator match even when the true peak is on-chain.
    const tampered = new Uint8Array(fx.grantPayloadCbor);
    tampered[tampered.length - 1]! ^= 0xff;
    const r = await verifyInProcess(
      childChainArgs({
        "committed-grant": Buffer.from(tampered).toString("base64"),
        "entry-id": fx.entryIdHex,
      }),
      rpcFetch(encodeLogStateResult([fx.peak], 2n)),
    );
    expect(r.exitCode).toBe(1);
    void wrongGrantB64;
  });

  test("chain mode: RPC failure during fallback is a structured anchor error", async () => {
    const refusedFetch = (async () => {
      throw new TypeError("fetch failed: connect ECONNREFUSED");
    }) as unknown as typeof fetch;
    const r = await verifyInProcess(childChainArgs(), refusedFetch);
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("anchor_check_failed");
    expect(report.stage).toBe("anchor");
  });
});

describe("forestrie verify-grant — caller-known log key (FOR-297 D1)", () => {
  const knownKeyArgs = (overrides: LooseArgs = {}) =>
    baseArgs({
      genesis: undefined,
      receipt: file("receipt-child.cbor"),
      "known-log-key": fx.childOwnerKeyXyB64,
      json: true,
      ...overrides,
    });

  test("golden: child receipt verifies offline under the known owner key, no genesis", async () => {
    const r = await verifyInProcess(knownKeyArgs());
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.mode).toBe("offline");
    const sig = report.stages.find((s: StageRow) => s.stage === "signature");
    expect(sig?.status).toBe("ok");
    expect(sig?.reason).toContain("caller-known log key");
    const parse = report.stages.find((s: StageRow) => s.stage === "parse");
    expect(parse?.reason).toContain("caller-known log key");
  });

  test("human narration names the anchor: not genesis-derived", async () => {
    const r = await verifyInProcess(knownKeyArgs({ json: undefined }));
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain("caller-known log key (not genesis-derived)");
    expect(r.stdout).toContain(
      "PASS: receipt verified offline under the caller-known log key (not genesis-derived)",
    );
  });

  test("wrong known key → known_key_mismatch (distinct from delegation_invalid)", async () => {
    const rootRaw = new Uint8Array(
      (await crypto.subtle.exportKey(
        "raw",
        fx.rootKeyPair.publicKey,
      )) as ArrayBuffer,
    );
    const wrongKeyB64 = Buffer.from(rootRaw.slice(1)).toString("base64");
    const r = await verifyInProcess(
      knownKeyArgs({ "known-log-key": wrongKeyB64 }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("known_key_mismatch");
  });

  test("correct known key + tampered proof path → the signed peak is not the one reached", async () => {
    const r = await verifyInProcess(
      knownKeyArgs({ receipt: file("receipt-child-bad-path.cbor") }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.stage).toBe("signature");
    expect(report.reason).toBe("signature_invalid");
  });

  test("known key also verifies the ROOT-log receipt (cert chained to the owner)", async () => {
    // The root receipt has no delegation cert; the known key is then the
    // direct signer key — standard SCITT RP posture on a root log.
    const rootRaw = new Uint8Array(
      (await crypto.subtle.exportKey(
        "raw",
        fx.rootKeyPair.publicKey,
      )) as ArrayBuffer,
    );
    const rootKeyB64 = Buffer.from(rootRaw.slice(1)).toString("base64");
    const r = await verifyInProcess(
      knownKeyArgs({
        receipt: file("receipt.cbor"),
        "known-log-key": rootKeyB64,
      }),
    );
    expect(r.exitCode).toBe(0);
  });

  test("neither --genesis nor --known-log-key is a usage error", () => {
    expect(() =>
      parseVerifyGrantOptions(
        baseArgs({ genesis: undefined }) as LooseArgs,
      ),
    ).toThrow(/trust anchor/);
  });

  test("malformed --known-log-key (not 64 or 20 bytes) is a structured input error", async () => {
    const r = await verifyInProcess(knownKeyArgs({ "known-log-key": "AAAA" }));
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("verify_input_failed");
    expect(report.message).toContain("64-byte ES256");
    expect(report.message).toContain("20-byte KS256");
  });
});

describe("forestrie verify-grant — known accumulator snapshot (FOR-297 D5)", () => {
  const contractLogIdBytes = (logId: string): Uint8Array => {
    const hex = toContractLogId(logId).slice(2);
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  };

  const snapshotBytes = (over: Partial<KnownAccumulator> = {}): Uint8Array =>
    encodeKnownAccumulator({
      version: 1,
      chainId: 84532n,
      univocity: new Uint8Array(20).fill(0xab),
      logId: contractLogIdBytes(FIXTURE_LOG_ID),
      size: 3n,
      accumulator: [fx.peak],
      blockNumber: 123n,
      blockHash: new Uint8Array(32).fill(0xbb),
      ...over,
    });

  const snapshotFile = (name: string, bytes: Uint8Array): string => {
    writeFileSync(file(name), bytes);
    return file(name);
  };

  test("golden: child receipt anchors to the snapshot fully offline (fetch forbidden)", async () => {
    const snap = snapshotFile("acc-golden.cbor", snapshotBytes());
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.mode).toBe("accumulator-anchored");
    const sig = report.stages.find((s: StageRow) => s.stage === "signature");
    expect(sig?.status).toBe("anchored");
    expect(report.offlineReason).toBe("delegation_invalid");
    expect(report.anchor).toMatchObject({
      anchored: true,
      matchedPeak: 0,
      anchoredSize: "3",
      blockNumber: "123",
      extended: false,
    });
  });

  test("a snapshot from another univocity fails at anchor under a genesis", async () => {
    const snap = snapshotFile(
      "acc-other-forest.cbor",
      snapshotBytes({ univocity: new Uint8Array(20).fill(0xcd) }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.stage).toBe("anchor");
    expect(report.reason).toBe("anchor_forest_mismatch");
    expect(report.anchor?.detail).toContain("0x" + "cd".repeat(20));
  });

  test("human narration names the known accumulator and the block", async () => {
    const snap = snapshotFile("acc-golden.cbor", snapshotBytes());
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
      }),
    );
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain("known accumulator");
    expect(r.stderr).toContain("block 123");
    expect(r.stdout).toContain(
      "PASS: verified against the known accumulator",
    );
  });

  test("ok-path: root receipt (genesis trust) also anchors to the snapshot", async () => {
    const snap = snapshotFile("acc-golden.cbor", snapshotBytes());
    const r = await verifyInProcess(
      baseArgs({ "known-accumulator": snap, json: true }),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.mode).toBe("accumulator-anchored");
    expect(report.anchor?.anchored).toBe(true);
  });

  test("stale snapshot: old receipt extends to the grown peak via --massif", async () => {
    const snap = snapshotFile(
      "acc-grown.cbor",
      snapshotBytes({ size: 7n, accumulator: [fx.peak7] }),
    );
    writeFileSync(file("massif7.bin"), fx.massif7Bytes);
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        massif: file("massif7.bin"),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.anchor).toMatchObject({
      anchored: true,
      extended: true,
      anchoredSize: "7",
    });
  });

  test("stale snapshot without --massif cannot extend — fails closed", async () => {
    const snap = snapshotFile(
      "acc-grown.cbor",
      snapshotBytes({ size: 7n, accumulator: [fx.peak7] }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
  });

  test("receipt newer than the snapshot fails closed with a refresh hint", async () => {
    const snap = snapshotFile(
      "acc-old.cbor",
      snapshotBytes({ size: 1n, accumulator: [fx.peak] }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
      }),
    );
    expect(r.exitCode).toBe(1);
    expect(r.stderr).toContain("receipt_newer_than_known_accumulator");
    expect(r.stderr).toContain("refresh the accumulator");
  });

  test("forged snapshot (wrong peaks) does not anchor", async () => {
    const snap = snapshotFile(
      "acc-forged.cbor",
      snapshotBytes({ accumulator: [new Uint8Array(32).fill(0x77)] }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
  });

  test("snapshot bound to a different log is rejected before any peak math", async () => {
    const snap = snapshotFile(
      "acc-wrong-log.cbor",
      snapshotBytes({
        logId: contractLogIdBytes("00000000-0000-4000-8000-000000000009"),
      }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        "log-id": FIXTURE_LOG_ID,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("anchor_check_failed");
    expect(report.message).toContain("bound to log");
  });

  test("a 64-hex --log-id with a non-zero high half is refused in accumulator mode (ADR-0076)", async () => {
    // The snapshot carries the same bad id, so the binding comparison alone
    // would agree: only the zero-high-half check can refuse it.
    const badId = contractLogIdBytes(FIXTURE_LOG_ID);
    badId[0] = 0x01;
    const snap = snapshotFile(
      "acc-high-half.cbor",
      snapshotBytes({ logId: badId }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        "log-id": Buffer.from(badId).toString("hex"),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as VerifyErrorReport;
    expect(report.error).toBe("anchor_check_failed");
    expect(report.message).toContain("non-zero high half");
  });

  test("--known-accumulator conflicts with a live chain read", () => {
    expect(() =>
      parseVerifyGrantOptions(
        baseArgs({
          "known-accumulator": file("acc-golden.cbor"),
          univocity: UNIVOCITY,
          "log-id": FIXTURE_LOG_ID,
          "rpc-url": "http://rpc.mock",
        }) as LooseArgs,
      ),
    ).toThrow(/choose one anchor/);
  });

  test("--massif without --known-accumulator is a usage error", () => {
    expect(() =>
      parseVerifyGrantOptions(
        baseArgs({ massif: file("massif7.bin") }) as LooseArgs,
      ),
    ).toThrow(/--massif only applies/);
  });
});

describe("forestrie fetch-accumulator (FOR-297 D5 producer)", () => {
  async function fetchAccumulatorInProcess(
    args: Record<string, unknown>,
    fetchImpl: typeof fetch,
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const out = createCaptureOut(0);
    const options = parseFetchAccumulatorOptions(args as LooseArgs);
    const realFetch = globalThis.fetch;
    const savedExitCode = process.exitCode;
    process.exitCode = 0;
    globalThis.fetch = fetchImpl;
    try {
      await runFetchAccumulator(out, options);
    } finally {
      globalThis.fetch = realFetch;
    }
    const exitCode = Number(process.exitCode ?? 0);
    process.exitCode = savedExitCode;
    const text = (stream: "stdout" | "stderr") =>
      out.lines
        .filter((l) => l.stream === stream)
        .map((l) => l.text)
        .join("\n");
    return { exitCode, stdout: text("stdout"), stderr: text("stderr") };
  }

  const rpcRouter = (): typeof fetch =>
    (async (_url: unknown, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { method: string };
      const results: Record<string, unknown> = {
        eth_chainId: "0x14a34",
        eth_getBlockByNumber: {
          number: "0x7b",
          hash: "0x" + "bb".repeat(32),
        },
        eth_call: encodeLogStateResult([fx.peak], 3n),
      };
      if (!(body.method in results)) {
        throw new Error(`unexpected RPC method ${body.method}`);
      }
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: results[body.method] }),
        { headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof fetch;

  test("writes a canonical snapshot that verify accepts as --known-accumulator", async () => {
    const outPath = file("acc-fetched.cbor");
    const r = await fetchAccumulatorInProcess(
      {
        univocity: UNIVOCITY,
        "log-id": FIXTURE_LOG_ID,
        "rpc-url": "http://rpc.mock",
        out: outPath,
        json: true,
      },
      rpcRouter(),
    );
    expect(r.exitCode).toBe(0);
    const report = JSON.parse(r.stdout) as Record<string, unknown>;
    expect(report.command).toBe("fetch-accumulator");
    expect(report.chainId).toBe("84532");
    expect(report.anchoredSize).toBe("3");
    expect(report.blockNumber).toBe("123");

    const snapshot = decodeKnownAccumulator(
      new Uint8Array(readFileSync(outPath)),
    );
    expect(snapshot.size).toBe(3n);
    expect(snapshot.chainId).toBe(84532n);
    expect(snapshot.blockNumber).toBe(123n);
    expect(bytesToHex(snapshot.accumulator[0]!)).toBe(bytesToHex(fx.peak));
    // The recorded contract address is exactly the 20 bytes of --univocity
    // (the fetch-accumulator address bug shifted it by one byte).
    expect(snapshot.univocity.length).toBe(20);
    expect(bytesToHex(snapshot.univocity)).toBe(
      UNIVOCITY.replace(/^0x/, "").toLowerCase(),
    );

    // Round-trip: the fetched snapshot anchors the child receipt offline.
    const v = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": outPath,
        json: true,
      }),
    );
    expect(v.exitCode).toBe(0);
  });

  test("RPC failure is a structured error", async () => {
    const refusedFetch = (async () => {
      throw new TypeError("fetch failed: connect ECONNREFUSED");
    }) as unknown as typeof fetch;
    const r = await fetchAccumulatorInProcess(
      {
        univocity: UNIVOCITY,
        "log-id": FIXTURE_LOG_ID,
        "rpc-url": "http://rpc.mock",
        out: file("acc-never.cbor"),
        json: true,
      },
      refusedFetch,
    );
    expect(r.exitCode).toBe(1);
    const report = JSON.parse(r.stdout) as Record<string, unknown>;
    expect(report.error).toBe("fetch_accumulator_failed");
  });
});

describe("forestrie verify-grant — retained checkpoint chain (FOR-368 Phase 3)", () => {
  let chainDir: string;

  beforeAll(async () => {
    chainDir = path.join(dir, "sths");
    mkdirSync(chainDir, { recursive: true });
    // sth(0->3): the fixture peak arrives as a right-peak; sth(3->7): the
    // buried peak (node 2) climbs to peak7 via node5 (ADR-0056 boundaries).
    writeFileSync(
      path.join(chainDir, "0000000000000000.sth"),
      await buildCheckpoint({
        signer: fx.rootKeyPair,
        treeSize1: 0n,
        treeSize2: 3n,
        paths: [],
        rightPeaks: [fx.peak],
        accumulator: [fx.peak],
      }),
    );
    writeFileSync(
      path.join(chainDir, "0000000000000001.sth"),
      await buildCheckpoint({
        signer: fx.rootKeyPair,
        treeSize1: 3n,
        treeSize2: 7n,
        paths: [[fx.node5]],
        rightPeaks: [],
        accumulator: [fx.peak7],
      }),
    );
  });

  test("golden: buried receipt anchors to an OLDER link, fully offline (fetch forbidden)", async () => {
    const r = await verifyInProcess(
      baseArgs({ "checkpoint-chain": chainDir, json: true }),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.mode).toBe("checkpoint-chain-anchored");
    expect(report.anchor).toMatchObject({
      anchored: true,
      matchedPeak: 0,
      anchoredSize: "3",
      linkCount: 2,
      matchedLinkSize: "3",
    });
  });

  test("human narration names the chain, the link and the fold", async () => {
    const r = await verifyInProcess(
      baseArgs({ "checkpoint-chain": chainDir }),
    );
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain("retained checkpoint-chain peak");
    expect(r.stderr).toContain("2 links folded");
    expect(r.stdout).toContain(
      "PASS: receipt verified offline and anchored in the retained checkpoint chain",
    );
  });

  test("a chain signed outside the genesis trust root fails the anchor with a typed reason", async () => {
    const rogue = await generateP256KeyPair();
    const rogueDir = path.join(dir, "sths-rogue");
    mkdirSync(rogueDir, { recursive: true });
    writeFileSync(
      path.join(rogueDir, "0000000000000000.sth"),
      await buildCheckpoint({
        signer: rogue,
        treeSize1: 0n,
        treeSize2: 3n,
        paths: [],
        rightPeaks: [fx.peak],
        accumulator: [fx.peak],
      }),
    );
    const r = await verifyInProcess(
      baseArgs({ "checkpoint-chain": rogueDir, json: true }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(false);
    expect(report.anchor?.anchored).toBe(false);
    expect(report.anchor?.reason).toBe("signature_invalid");
    expect(report.anchor?.detail).toContain("chain refused");
  });

  test("--checkpoint-chain conflicts with --known-accumulator and --univocity", () => {
    expect(() =>
      parseVerifyGrantOptions(
        baseArgs({
          "checkpoint-chain": chainDir,
          "known-accumulator": file("acc-golden.cbor"),
        }) as LooseArgs,
      ),
    ).toThrow(/choose one anchor/);
    expect(() =>
      parseVerifyGrantOptions(
        baseArgs({
          "checkpoint-chain": chainDir,
          univocity: UNIVOCITY,
          "log-id": FIXTURE_LOG_ID,
          "rpc-url": "http://rpc.mock",
        }) as LooseArgs,
      ),
    ).toThrow(/choose one anchor/);
  });
});

describe("forestrie verify-grant — consistency-proof top-up (FOR-368 Phase 3)", () => {
  const grownSnapshot = (): string => {
    const bytes = encodeKnownAccumulator({
      version: 1,
      chainId: 84532n,
      univocity: new Uint8Array(20).fill(0xab),
      logId: (() => {
        const hex = toContractLogId(FIXTURE_LOG_ID).slice(2);
        const out = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
          out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
        }
        return out;
      })(),
      size: 7n,
      accumulator: [fx.peak7],
      blockNumber: 123n,
      blockHash: new Uint8Array(32).fill(0xbb),
    });
    writeFileSync(file("acc-grown-topup.cbor"), bytes);
    return file("acc-grown-topup.cbor");
  };

  async function writeProof(name: string): Promise<string> {
    writeFileSync(file("massif7-topup.bin"), fx.massif7Bytes);
    const out = createCaptureOut(0);
    const savedExitCode = process.exitCode;
    process.exitCode = 0;
    await runCreateConsistencyProof(
      out,
      parseCreateConsistencyProofOptions({
        massif: file("massif7-topup.bin"),
        "from-size": "3",
        "to-size": "7",
        out: file(name),
      } as LooseArgs),
    );
    expect(Number(process.exitCode ?? 0)).toBe(0);
    process.exitCode = savedExitCode;
    return file(name);
  }

  test("golden: create-consistency-proof output extends a stale receipt TILE-FREE", async () => {
    const snap = grownSnapshot();
    const proof = await writeProof("topup.cbor");
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        "consistency-proof": proof,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(0);
    const report = jsonReport(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.anchor).toMatchObject({
      anchored: true,
      extended: true,
      anchoredSize: "7",
      topUpBaseSize: "3",
    });
  });

  test("human narration names the top-up and its base size", async () => {
    const snap = grownSnapshot();
    const proof = await writeProof("topup.cbor");
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        "consistency-proof": proof,
      }),
    );
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain("consistency-proof top-up from size 3");
  });

  test("a tampered artifact can only fail (soundness by recomputation)", async () => {
    const snap = grownSnapshot();
    await writeProof("topup.cbor");
    const bytes = new Uint8Array(readFileSync(file("topup.cbor")));
    bytes[bytes.length - 1]! ^= 0xff; // last path node byte
    writeFileSync(file("topup-bad.cbor"), bytes);
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-child.cbor"),
        "known-accumulator": snap,
        "consistency-proof": file("topup-bad.cbor"),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
  });

  test("--consistency-proof without --known-accumulator is a usage error", () => {
    expect(() =>
      parseVerifyGrantOptions(
        baseArgs({ "consistency-proof": file("topup.cbor") }) as LooseArgs,
      ),
    ).toThrow(/--consistency-proof only applies/);
  });
});

describe("forged attached-peak receipts fail in every anchored mode (FOR-606 shape)", () => {
  // The attached peak is genuinely signed and genuinely on-chain, but the
  // inclusion path does not lead the leaf to it. No anchored mode may accept
  // the claimed peak without proving inclusion.
  const rpcAnchored = (): typeof fetch =>
    (async (_u: unknown, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { method: string };
      const result =
        body.method === "eth_chainId"
          ? "0x14a34"
          : body.method === "eth_getLogs"
            ? []
            : encodeLogStateResult([fx.peak], 3n);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
        headers: { "Content-Type": "application/json" },
      });
    }) as unknown as typeof fetch;

  const snapshot = (): string => {
    const hex = toContractLogId(FIXTURE_LOG_ID).slice(2);
    const logId = Uint8Array.from({ length: 32 }, (_, i) =>
      Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16),
    );
    writeFileSync(
      file("acc-forged.cbor"),
      encodeKnownAccumulator({
        version: 1,
        chainId: 84532n,
        univocity: new Uint8Array(20).fill(0xab),
        logId,
        size: 3n,
        accumulator: [fx.peak],
        blockNumber: 123n,
        blockHash: new Uint8Array(32).fill(0xbb),
      }),
    );
    return file("acc-forged.cbor");
  };

  const forged = [
    ["root-signed", "receipt-bad-path.cbor"],
    ["delegated child", "receipt-child-bad-path.cbor"],
  ] as const;

  for (const [label, receipt] of forged) {
    test(`${label}: live chain anchor rejects`, async () => {
      const r = await verifyInProcess(
        baseArgs({
          receipt: file(receipt),
          univocity: UNIVOCITY,
          "log-id": FIXTURE_LOG_ID,
          "rpc-url": "http://rpc.mock",
          json: true,
        }),
        rpcAnchored(),
      );
      expect(r.exitCode).toBe(1);
      expect(jsonReport(r.stdout).ok).toBe(false);
    });

    test(`${label}: known-accumulator anchor rejects`, async () => {
      const r = await verifyInProcess(
        baseArgs({
          receipt: file(receipt),
          "known-accumulator": snapshot(),
          json: true,
        }),
      );
      expect(r.exitCode).toBe(1);
      expect(jsonReport(r.stdout).ok).toBe(false);
    });

    test(`${label}: known-key live anchor rejects`, async () => {
      const r = await verifyInProcess(
        baseArgs({
          genesis: undefined,
          "known-log-key":
            receipt === "receipt-bad-path.cbor"
              ? Buffer.from(
                  new Uint8Array(
                    (await crypto.subtle.exportKey(
                      "raw",
                      fx.rootKeyPair.publicKey,
                    )) as ArrayBuffer,
                  ).slice(1),
                ).toString("base64")
              : fx.childOwnerKeyXyB64,
          receipt: file(receipt),
          univocity: UNIVOCITY,
          "log-id": FIXTURE_LOG_ID,
          "rpc-url": "http://rpc.mock",
          json: true,
        }),
        rpcAnchored(),
      );
      expect(r.exitCode).toBe(1);
      expect(jsonReport(r.stdout).ok).toBe(false);
    });
  }

  test("checkpoint-chain anchor rejects a forged attached peak", async () => {
    const d = path.join(dir, "sths-forged");
    mkdirSync(d, { recursive: true });
    writeFileSync(
      path.join(d, "0000000000000000.sth"),
      await buildCheckpoint({
        signer: fx.rootKeyPair,
        treeSize1: 0n,
        treeSize2: 3n,
        paths: [],
        rightPeaks: [fx.peak],
        accumulator: [fx.peak],
      }),
    );
    const r = await verifyInProcess(
      baseArgs({
        receipt: file("receipt-bad-path.cbor"),
        "checkpoint-chain": d,
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    expect(jsonReport(r.stdout).ok).toBe(false);
  });
});

describe("anchor hardening: stale snapshots, pre-v2 genesis, guard branches", () => {
  const logIdBytes = () => {
    const hex = toContractLogId(FIXTURE_LOG_ID).slice(2);
    return Uint8Array.from({ length: 32 }, (_, i) =>
      Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16),
    );
  };
  const snap = (name: string, univocity: Uint8Array): string => {
    writeFileSync(
      file(name),
      encodeKnownAccumulator({
        version: 1,
        chainId: 84532n,
        univocity,
        logId: logIdBytes(),
        size: 3n,
        accumulator: [fx.peak],
        blockNumber: 123n,
        blockHash: new Uint8Array(32).fill(0xbb),
      }),
    );
    return file(name);
  };

  test("a snapshot written by forestrie-cli <=0.11.1 (shifted address) names the cause", async () => {
    const shifted = new Uint8Array(20).fill(0xab);
    shifted[0] = 0x00; // leading 0x00, last byte dropped
    const r = await verifyInProcess(
      baseArgs({
        "known-accumulator": snap("acc-shifted.cbor", shifted),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    const report = jsonReport(r.stdout);
    expect(report.reason).toBe("anchor_forest_mismatch");
    expect(report.anchor?.detail).toContain("forestrie-cli <=0.11.1");
    expect(report.anchor?.detail).toContain("re-run fetch-accumulator");
  });

  test("an unrelated wrong address keeps the generic detail", async () => {
    const r = await verifyInProcess(
      baseArgs({
        "known-accumulator": snap("acc-other.cbor", new Uint8Array(20).fill(0xcd)),
        json: true,
      }),
    );
    expect(jsonReport(r.stdout).anchor?.detail).not.toContain("0.11.1");
  });

  test("a pre-v2 genesis on a chain-anchored run fails closed with a clear message", async () => {
    const m = decodeCborDeterministic(fx.genesisCbor) as Map<number, unknown>;
    const v1 = new Map(m);
    v1.set(-68009, 1);
    writeFileSync(file("genesis-v1.cbor"), encodeCborDeterministic(v1));
    const rootRaw = new Uint8Array(
      (await crypto.subtle.exportKey(
        "raw",
        fx.rootKeyPair.publicKey,
      )) as ArrayBuffer,
    );
    // A known key makes the offline verify pass; the genesis then supplies
    // only the forest binding, which a v1 genesis does not carry.
    const r = await verifyInProcess(
      baseArgs({
        genesis: file("genesis-v1.cbor"),
        "known-log-key": Buffer.from(rootRaw.slice(1)).toString("base64"),
        "known-accumulator": snap("acc-v1.cbor", new Uint8Array(20).fill(0xab)),
        json: true,
      }),
    );
    expect(r.exitCode).toBe(1);
    expect(r.stdout).not.toContain('"ok": true');
    expect(r.stdout + r.stderr).toContain("predates chain binding (v1)");
    expect(r.stdout + r.stderr).not.toContain("is not 2");
  });

  for (const mode of ["chain", "accumulator"] as const) {
    test(`${mode}: a tampered path reaches a peak the anchor does not hold, however the offline verdict reads (guard, called directly)`, async () => {
      const out = createCaptureOut(0);
      const saved = process.exitCode;
      process.exitCode = 0;
      const realFetch = globalThis.fetch;
      // The chain holds the honest peak at size 3; the tampered path reaches
      // another one. (A -01 peak is always recomputed from the entry-digest
      // and the path: it is never taken from the receipt on its word.)
      globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        const result =
          body.method === "eth_call"
            ? encodeLogStateResult([fx.peak], 3n)
            : [];
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), {
          headers: { "Content-Type": "application/json" },
        });
      }) as unknown as typeof fetch;
      try {
        await finishVerify(
          out,
          {
            json: true,
            anchor: mode,
            univocity: UNIVOCITY,
            logId: FIXTURE_LOG_ID,
            rpcUrl: "http://rpc.mock",
            knownAccumulator: snap("acc-guard.cbor", new Uint8Array(20).fill(0xab)),
            knownLogKey: undefined,
          },
          {
            genesisCbor: undefined,
            receiptCbor: fx.tamperedPathReceiptCbor,
          },
          // The offline verifier is told "ok": the anchor must still refuse.
          { ok: true, stage: "binding" },
          { entryDigest: () => grantCommitmentHashFromGrant(fx.grant) },
        );
      } finally {
        globalThis.fetch = realFetch;
      }
      const exitCode = Number(process.exitCode ?? 0);
      process.exitCode = saved;
      const text = out.lines.map((l) => l.text).join("\n");
      expect(exitCode).toBe(1);
      expect(text).toMatch(/peak_not_current|peak_not_in_known_accumulator/);
      expect(text).not.toContain('"ok": true');
    });
  }
});
