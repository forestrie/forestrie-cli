/**
 * `forestrie verify` and `verify-grant` against forestrie/protocol's known
 * answers for MMR profile draft -01 (ADR-0072): every receipt of inclusion
 * the vectors name is verified offline under the sealer key the vectors
 * carry, as a caller-known log key, and the CLI's verdict must be the
 * vector's, with the vector's stable reason on a refusal (FOR-755).
 *
 * The fixture is a trimmed copy of `vectors/fixtures/mmr-profile-01.json`.
 */
import { beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createCaptureOut } from "@forestrie/cli-kit/reporting";
import { encodeGrantPayload, type Grant } from "@forestrie/encoding";
import { runVerify, runVerifyGrant } from "../src/main/verify.js";
import {
  parseVerifyGrantOptions,
  parseVerifyOptions,
} from "../src/options/verify.js";
import type { VerifyReport } from "../src/lib/verify-report.js";

type GrantFields = {
  log_id_hex: string;
  grant_flags_hex: string;
  max_height: number;
  min_growth: number;
  owner_log_id_hex: string;
  grant_data_hex: string;
};

type Row = {
  name: string;
  entry:
    | { kind: "statement"; statement_hex: string }
    | { kind: "grant"; grant: GrantFields }
    | { kind: "raw-grant"; payload_hex: string };
  receipt_hex: string;
  expect: { result: "accept" | "reject"; reason?: string };
};

const vectors = JSON.parse(
  readFileSync(
    path.join(import.meta.dir, "fixtures/protocol/mmr-profile-01-inclusion.json"),
    "utf8",
  ),
) as {
  sealer: { public_x_hex: string; public_y_hex: string };
  inclusion_receipts: Row[];
};

const fromHex = (hex: string): Uint8Array =>
  new Uint8Array(Buffer.from(hex, "hex"));

let dir: string;
let knownKeyB64: string;

beforeAll(() => {
  delete process.env["GRANT_B64"];
  delete process.env["RPC_URL"];
  delete process.env["KNOWN_LOG_KEY"];
  dir = mkdtempSync(path.join(tmpdir(), "forestrie-protocol-vectors-"));
  knownKeyB64 = Buffer.concat([
    fromHex(vectors.sealer.public_x_hex),
    fromHex(vectors.sealer.public_y_hex),
  ]).toString("base64");
});

function grantOf(f: GrantFields): Grant {
  return {
    logId: fromHex(f.log_id_hex),
    ownerLogId: fromHex(f.owner_log_id_hex),
    grant: fromHex(f.grant_flags_hex),
    maxHeight: f.max_height,
    minGrowth: f.min_growth,
    grantData: fromHex(f.grant_data_hex),
  };
}

async function verifyRow(
  row: Row,
): Promise<{ exitCode: number; report: VerifyReport }> {
  const receiptPath = path.join(dir, "receipt.cbor");
  writeFileSync(receiptPath, fromHex(row.receipt_hex));
  const out = createCaptureOut(0);
  const saved = process.exitCode;
  process.exitCode = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (() => {
    throw new Error("network forbidden during offline verify");
  }) as unknown as typeof fetch;
  try {
    if (row.entry.kind === "statement") {
      const statementPath = path.join(dir, "statement.cbor");
      writeFileSync(statementPath, fromHex(row.entry.statement_hex));
      await runVerify(
        out,
        parseVerifyOptions({
          receipt: receiptPath,
          payload: statementPath,
          "known-log-key": knownKeyB64,
          json: true,
        }),
      );
    } else {
      const payload =
        row.entry.kind === "raw-grant"
          ? fromHex(row.entry.payload_hex)
          : encodeGrantPayload(grantOf(row.entry.grant));
      await runVerifyGrant(
        out,
        parseVerifyGrantOptions({
          receipt: receiptPath,
          "committed-grant": Buffer.from(payload).toString("base64"),
          "known-log-key": knownKeyB64,
          json: true,
        }),
      );
    }
  } finally {
    globalThis.fetch = realFetch;
  }
  const exitCode = Number(process.exitCode ?? 0);
  process.exitCode = saved;
  const stdout = out.lines
    .filter((l) => l.stream === "stdout")
    .map((l) => l.text)
    .join("\n");
  return { exitCode, report: JSON.parse(stdout) as VerifyReport };
}

describe("verify against the protocol's -01 receipts of inclusion", () => {
  for (const row of vectors.inclusion_receipts) {
    test(row.name, async () => {
      const { exitCode, report } = await verifyRow(row);
      if (row.expect.result === "accept") {
        expect(report.reason).toBeUndefined();
        expect(report.ok).toBe(true);
        expect(exitCode).toBe(0);
      } else if (row.entry.kind === "raw-grant") {
        // A raw payload refused while loading never reaches the receipt
        // check: the input error carries the vector's reason.
        expect((report as unknown as { message: string }).message).toContain(
          row.expect.reason!,
        );
        expect(exitCode).toBe(1);
      } else {
        // A negative control surfaces its reason and exits 1.
        expect(report.ok).toBe(false);
        expect(report.reason).toBe(row.expect.reason!);
        expect(exitCode).toBe(1);
      }
    });
  }
});
