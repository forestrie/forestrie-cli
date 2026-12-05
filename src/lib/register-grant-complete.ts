/**
 * FOR-343 completed-grant assembly: once the grant leaf is sequenced and
 * the receipt resolved, the *completed* grant is the original signed grant
 * statement with its one receipt of inclusion, in an array, at header 394
 * merged into the UNPROTECTED headers (protocol ADR-0072 D5) — no
 * re-signing (mirrors e2e-kit `buildCompletedGrantBase64`). The receipt's
 * ts-leaf-data carries the idtimestamp; -65537 is retired. The completed
 * grant is the `Authorization: Forestrie-Grant` bearer used by `forestrie
 * register`.
 */
import {
  HEADER_RECEIPTS,
  base64ToBytes,
  bytesToForestrieGrantBase64,
} from "@forestrie/grant-builder";
import { mergeUnprotectedIntoCoseSign1 } from "@forestrie/encoding";

/**
 * Attach the receipt to the signed grant statement, returning the completed
 * grant as Forestrie-Grant header base64.
 */
export function completeGrantBase64(
  grantBase64: string,
  receiptBytes: Uint8Array,
): string {
  const completed = mergeUnprotectedIntoCoseSign1(
    base64ToBytes(grantBase64),
    new Map<number, unknown>([[HEADER_RECEIPTS, [receiptBytes]]]),
  );
  return bytesToForestrieGrantBase64(completed);
}
