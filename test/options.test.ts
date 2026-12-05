import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { parseCreateReceiptOptions } from "../src/options/create-receipt.js";
import { parseDeployOptions } from "../src/options/deploy.js";
import { parseCreateLogOptions } from "../src/options/create-log.js";
import { parseDelegateOptions } from "../src/options/delegate.js";
import { parseRegisterOptions } from "../src/options/register.js";
import { parseRegisterGrantOptions } from "../src/options/register-grant.js";
import { parseSignStatementOptions } from "../src/options/sign-statement.js";
import {
  parseVerifyGrantOptions,
  parseVerifyOptions,
} from "../src/options/verify.js";

const SAVED = [
  "FORESTRIE_BASE_URL",
  "RPC_URL",
  "GRANT_B64",
  "DEPLOYER_KEY",
  "OWNER_ADDRESS",
  "DELEGATION_COORDINATOR_URL",
  "KNOWN_SEALER_KEY",
].map((name) => [name, process.env[name]] as const);

afterEach(() => {
  for (const [name, value] of SAVED) {
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
});

describe("parseDeployOptions", () => {
  const DEPLOYER_KEY =
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
  /** Minimal valid argv (generate mode). */
  const base = {
    "rpc-url": "http://x",
    "deployer-key": DEPLOYER_KEY,
    "bootstrap-es256-generate": true,
    "bootstrap-es256-pem-out": "bootstrap.es256.pem",
  };

  test("es256 is the default bootstrap alg (paved path)", () => {
    const options = parseDeployOptions({ ...base });
    expect(options.bootstrapAlg).toBe("es256");
    expect(options.releaseTag).toBe("latest");
    expect(options.deployerKey).toBe(DEPLOYER_KEY);
  });

  test("rejects unknown bootstrap alg", () => {
    expect(() =>
      parseDeployOptions({ ...base, "bootstrap-alg": "rsa" }),
    ).toThrow(/bootstrap-alg/);
  });

  test("rpc-url and deployer-key fall back to env", () => {
    process.env["RPC_URL"] = "http://from-env";
    process.env["DEPLOYER_KEY"] = DEPLOYER_KEY.slice(2).toUpperCase();
    const options = parseDeployOptions({
      "bootstrap-es256-pem": "bootstrap.es256.pem",
    });
    expect(options.rpcUrl).toBe("http://from-env");
    // Normalized: 0x-prefixed, lowercase.
    expect(options.deployerKey).toBe(DEPLOYER_KEY);
  });

  test("missing rpc-url is a usage error", () => {
    delete process.env["RPC_URL"];
    const args: Record<string, string | boolean> = { ...base };
    delete args["rpc-url"];
    expect(() => parseDeployOptions(args)).toThrow(/--rpc-url.*RPC_URL/);
  });

  test("missing deployer-key is a usage error", () => {
    delete process.env["DEPLOYER_KEY"];
    const args: Record<string, string | boolean> = { ...base };
    delete args["deployer-key"];
    expect(() => parseDeployOptions(args)).toThrow(
      /--deployer-key.*DEPLOYER_KEY/,
    );
  });

  test("malformed deployer-key is a usage error", () => {
    expect(() =>
      parseDeployOptions({ ...base, "deployer-key": "0xnothex" }),
    ).toThrow(/32-byte hex/);
  });

  test("es256 requires a key source (generate or pem)", () => {
    expect(() =>
      parseDeployOptions({ "rpc-url": "http://x", "deployer-key": DEPLOYER_KEY }),
    ).toThrow(/--bootstrap-es256-generate .* or --bootstrap-es256-pem/);
  });

  test("generate and pem are mutually exclusive", () => {
    expect(() =>
      parseDeployOptions({ ...base, "bootstrap-es256-pem": "k.pem" }),
    ).toThrow(/mutually exclusive/);
  });

  test("generate requires pem-out (key must be kept)", () => {
    const args: Record<string, string | boolean> = { ...base };
    delete args["bootstrap-es256-pem-out"];
    expect(() => parseDeployOptions(args)).toThrow(/--bootstrap-es256-pem-out/);
  });

  test("pem-out without generate is a usage error", () => {
    expect(() =>
      parseDeployOptions({
        "rpc-url": "http://x",
        "deployer-key": DEPLOYER_KEY,
        "bootstrap-es256-pem": "k.pem",
        "bootstrap-es256-pem-out": "out.pem",
      }),
    ).toThrow(/only meaningful with --bootstrap-es256-generate/);
  });
});

describe("parseSignStatementOptions", () => {
  test("content-type defaults to application/json", () => {
    const options = parseSignStatementOptions({
      key: "k.pem",
      payload: "p.json",
    });
    expect(options.contentType).toBe("application/json");
    expect(options.out).toBeUndefined();
  });
});

describe("parseRegisterOptions", () => {
  test("base-url and grant-b64 fall back to env", () => {
    process.env["FORESTRIE_BASE_URL"] = "https://env.example";
    process.env["GRANT_B64"] = "ZW52";
    const options = parseRegisterOptions({
      "log-id": "L",
      statement: "s.cose",
    });
    expect(options.baseUrl).toBe("https://env.example");
    expect(options.grantB64).toBe("ZW52");
  });
});

describe("parseRegisterGrantOptions (writer-only)", () => {
  const base = {
    "base-url": "https://x",
    "owner-log": "A",
    "data-log": "B",
    "sign-with": "k.pem",
    "signer-pem": "signer.pem",
    "parent-grant-b64": "AAAA",
  };

  test("parses the full writer-grant option set", () => {
    const options = parseRegisterGrantOptions({ ...base });
    expect(options.signerPem).toBe("signer.pem");
    expect(options.parentGrantB64).toBe("AAAA");
    expect(options.bootstrapLog).toBe("A"); // defaults to --owner-log
  });

  test("requires --signer-pem (writers always name a signer)", () => {
    const { "signer-pem": _omit, ...rest } = base;
    expect(() => parseRegisterGrantOptions(rest)).toThrow(/--signer-pem/);
  });

  test("requires --parent-grant-b64 (no self grants here)", () => {
    const { "parent-grant-b64": _omit, ...rest } = base;
    expect(() => parseRegisterGrantOptions(rest)).toThrow(/--parent-grant-b64/);
  });
});

describe("parseCreateLogOptions", () => {
  const base = {
    "base-url": "https://x",
    "owner-log": "A",
    "new-log": "B",
    "sign-with": "k.pem",
  };

  test("requires a parent grant unless self-referential", () => {
    expect(() =>
      parseCreateLogOptions({ ...base, "signer-pem": "s.pem" }),
    ).toThrow(/--parent-grant-b64 or --self-referential/);
  });

  test("self-referential and parent grant are mutually exclusive", () => {
    expect(() =>
      parseCreateLogOptions({
        ...base,
        "self-referential": true,
        "parent-grant-b64": "AAAA",
      }),
    ).toThrow(/mutually exclusive/);
  });

  test("self-referential parses without a signer pem or parent grant", () => {
    const options = parseCreateLogOptions({
      ...base,
      "self-referential": true,
    });
    expect(options.selfReferential).toBe(true);
    expect(options.signerPem).toBeUndefined();
    expect(options.parentGrantB64).toBeUndefined();
  });

  describe("--wait-anchored", () => {
    const child = { ...base, "parent-grant-b64": "AAAA", "wait-anchored": true };
    const saved = process.env["RPC_URL"];
    beforeEach(() => {
      delete process.env["RPC_URL"];
    });
    afterEach(() => {
      if (saved === undefined) delete process.env["RPC_URL"];
      else process.env["RPC_URL"] = saved;
    });

    test("is off unless asked, and the anchor flags alone do nothing", () => {
      const options = parseCreateLogOptions({
        ...base,
        "parent-grant-b64": "AAAA",
        "rpc-url": "https://rpc",
      });
      expect(options.anchorWait).toBeUndefined();
    });

    test("takes the contract and RPC URL, with the anchoring budget", () => {
      const options = parseCreateLogOptions({
        ...child,
        univocity: "0xabc",
        "rpc-url": "https://rpc",
        "anchor-timeout": "120",
      });
      expect(options.anchorWait).toEqual({
        genesis: undefined,
        univocity: "0xabc",
        rpcUrl: "https://rpc",
        timeoutMs: 120_000,
        intervalMs: 10_000,
      });
    });

    test("needs an RPC URL and a contract (or the genesis naming one)", () => {
      expect(() =>
        parseCreateLogOptions({ ...child, univocity: "0xabc" }),
      ).toThrow(/--rpc-url/);
      expect(() =>
        parseCreateLogOptions({ ...child, "rpc-url": "https://rpc" }),
      ).toThrow(/--univocity or --genesis/);
    });

    test("a forest root waits on its genesis", () => {
      expect(() =>
        parseCreateLogOptions({
          ...base,
          "self-referential": true,
          "wait-anchored": true,
          univocity: "0xabc",
          "rpc-url": "https://rpc",
        }),
      ).toThrow(/--self-referential --wait-anchored needs --genesis/);
    });

    test("--json needs --out-b64, so the write-once grant is on disk before the wait", () => {
      const anchored = { ...child, univocity: "0xabc", "rpc-url": "https://rpc" };
      expect(() => parseCreateLogOptions({ ...anchored, json: true })).toThrow(
        /--json --wait-anchored needs --out-b64/,
      );
      expect(
        parseCreateLogOptions({ ...anchored, json: true, "out-b64": "g.b64" })
          .anchorWait,
      ).toBeDefined();
    });

    test("--prepare sequences nothing, so there is nothing to wait for", () => {
      expect(() =>
        parseCreateLogOptions({
          ...child,
          prepare: true,
          univocity: "0xabc",
          "rpc-url": "https://rpc",
        }),
      ).toThrow(/--prepare/);
    });
  });
});

describe("parseDelegateOptions", () => {
  const base = {
    "coordinator-url": "https://coord",
    "log-id": "L",
    "sign-with": "root.pem",
    "known-sealer-key": "AAAA",
  };

  test("horizon-mmr-end defaults to 2^53-1 as a bigint; mmr start is fixed 0", () => {
    const options = parseDelegateOptions({ ...base });
    expect(options.horizonMmrEnd).toBe(9007199254740991n);
    expect(options.ttlSeconds).toBeUndefined();
  });

  test("horizon-mmr-end parses exactly up to 2^64-1 (FOR-613)", () => {
    expect(
      parseDelegateOptions({ ...base, "horizon-mmr-end": "9007199254740993" })
        .horizonMmrEnd,
    ).toBe(9007199254740993n);
    expect(
      parseDelegateOptions({
        ...base,
        "horizon-mmr-end": "18446744073709551615",
      }).horizonMmrEnd,
    ).toBe(18446744073709551615n);
  });

  test("horizon-mmr-end rejects zero, non-integers and values above 2^64-1", () => {
    for (const raw of [
      "0",
      "-1",
      "1.5",
      "abc",
      "1e3",
      "0x10",
      " 5",
      "18446744073709551616",
    ]) {
      expect(() =>
        parseDelegateOptions({ ...base, "horizon-mmr-end": raw }),
      ).toThrow(/--horizon-mmr-end must be a positive integer/);
    }
  });

  test("parses numeric horizon and ttl overrides", () => {
    const options = parseDelegateOptions({
      ...base,
      "horizon-mmr-end": "500",
      "ttl-seconds": "120",
    });
    expect(options.horizonMmrEnd).toBe(500n);
    expect(options.ttlSeconds).toBe(120);
  });

  test("coordinator-url and known-sealer-key fall back to env", () => {
    process.env["DELEGATION_COORDINATOR_URL"] = "https://env-coord";
    process.env["KNOWN_SEALER_KEY"] = "ZW52";
    const options = parseDelegateOptions({
      "log-id": "L",
      "sign-with": "root.pem",
    });
    expect(options.coordinatorUrl).toBe("https://env-coord");
    expect(options.knownSealerKey).toBe("ZW52");
  });
});

describe("parseCreateReceiptOptions", () => {
  test("checkpoint selects offline mode", () => {
    const options = parseCreateReceiptOptions({
      massif: "m.log",
      "mmr-index": "0",
      checkpoint: "c.sth",
    });
    expect(options.anchor).toBe("checkpoint");
    expect(options.mmrIndex).toBe(0n);
    expect(options.entryId).toBeUndefined();
  });

  test("entry-id is the other leaf address", () => {
    const options = parseCreateReceiptOptions({
      massif: "m.log",
      "entry-id": "02".repeat(16),
      checkpoint: "c.sth",
    });
    expect(options.entryId).toBe("02".repeat(16));
    expect(options.mmrIndex).toBeUndefined();
  });

  test("exactly one of mmr-index / entry-id is required", () => {
    expect(() =>
      parseCreateReceiptOptions({ massif: "m.log", checkpoint: "c.sth" }),
    ).toThrow(/--mmr-index or --entry-id/);
    expect(() =>
      parseCreateReceiptOptions({
        massif: "m.log",
        checkpoint: "c.sth",
        "mmr-index": "0",
        "entry-id": "02".repeat(16),
      }),
    ).toThrow(/--mmr-index or --entry-id/);
  });

  test("univocity selects chain mode and requires log-id + rpc-url", () => {
    delete process.env["RPC_URL"];
    expect(() =>
      parseCreateReceiptOptions({
        massif: "m.log",
        "mmr-index": "0",
        univocity: "0xabc",
      }),
    ).toThrow(/--log-id and --rpc-url/);
    const options = parseCreateReceiptOptions({
      massif: "m.log",
      "mmr-index": "0",
      univocity: "0xabc",
      "log-id": "L",
      "rpc-url": "http://x",
    });
    expect(options.anchor).toBe("chain");
  });

  test("checkpoint and univocity together are rejected", () => {
    expect(() =>
      parseCreateReceiptOptions({
        massif: "m.log",
        "mmr-index": "0",
        checkpoint: "c.sth",
        univocity: "0xabc",
      }),
    ).toThrow(/exactly one/);
  });

  test("mmr-index must be a non-negative integer", () => {
    expect(() =>
      parseCreateReceiptOptions({
        massif: "m.log",
        "mmr-index": "peak",
        checkpoint: "c.sth",
      }),
    ).toThrow(/--mmr-index/);
  });
});

describe("parseVerifyOptions (generic/payload)", () => {
  test("requires --payload and --entry-id", () => {
    expect(() =>
      parseVerifyOptions({ genesis: "g.cbor", receipt: "r.cbor" }),
    ).toThrow(/payload/);
  });

  test("accepts payload + entry-id, defaults to offline anchor", () => {
    delete process.env["RPC_URL"];
    const options = parseVerifyOptions({
      genesis: "g.cbor",
      receipt: "r.cbor",
      payload: "s.cose",
    });
    expect(options.payload).toBe("s.cose");
    // The idtimestamp is the receipt's (ADR-0072 D1): no --entry-id option.
    expect("entryId" in options).toBe(false);
    expect(options.anchor).toBe("offline");
  });
});

describe("parseVerifyGrantOptions", () => {
  test("requires committed-grant or committed-grant-file", () => {
    delete process.env["GRANT_B64"];
    expect(() =>
      parseVerifyGrantOptions({ genesis: "g.cbor", receipt: "r.cbor" }),
    ).toThrow(/--committed-grant or --committed-grant-file/);
  });

  test("committed-grant-file stands alone: the idtimestamp is the receipt's, not an --entry-id", () => {
    const o = parseVerifyGrantOptions({
      genesis: "g.cbor",
      receipt: "r.cbor",
      "committed-grant-file": "grant.cbor",
    });
    expect(o.committedGrantFile).toBe("grant.cbor");
    expect("entryId" in o).toBe(false);
  });

  const base = {
    genesis: "g.cbor",
    receipt: "r.cbor",
    "committed-grant": "AAAA",
  };

  test("defaults to the offline anchor (no network)", () => {
    expect(parseVerifyGrantOptions({ ...base }).anchor).toBe("offline");
  });

  test("univocity selects chain mode and requires log-id + rpc-url", () => {
    delete process.env["RPC_URL"];
    expect(() =>
      parseVerifyGrantOptions({ ...base, univocity: "0xabc" }),
    ).toThrow(/--univocity, --log-id and --rpc-url/);
    const options = parseVerifyGrantOptions({
      ...base,
      univocity: "0xabc",
      "log-id": "L",
      "rpc-url": "http://x",
    });
    expect(options.anchor).toBe("chain");
  });

  test("chain mode rpc-url falls back to RPC_URL env", () => {
    process.env["RPC_URL"] = "http://from-env";
    const options = parseVerifyGrantOptions({
      ...base,
      univocity: "0xabc",
      "log-id": "L",
    });
    expect(options.anchor).toBe("chain");
    expect(options.rpcUrl).toBe("http://from-env");
  });
});
