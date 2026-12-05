import {
  leafCountForMassifHeight,
  peaksBitmap,
  Urkle,
  urkleLeafTableStartByteOffset,
} from "@forestrie/merklelog";

/**
 * The idtimestamp the leaf at `mmrIndex` was indexed under: the key of its
 * record in the massif's Urkle leaf table, which is what the leaf's
 * ts-leaf-data commits (protocol ADR-0072 D1; go-merklelog
 * `MassifContext.LeafIDTimestamp`). canopy-api's receipt route reads it the
 * same way. `null` when the blob holds no record for the leaf, or an
 * unwritten (zero) one.
 */
export function leafIdtimestamp(
  massifBytes: Uint8Array,
  massifHeight: number,
  massifIndex: bigint,
  mmrIndex: bigint,
): bigint | null {
  // A leaf's leaf index is the leaf count of the complete MMR before it.
  const perMassif = leafCountForMassifHeight(massifHeight);
  const ordinal = peaksBitmap(mmrIndex) - massifIndex * perMassif;
  if (ordinal < 0n || ordinal >= perMassif) return null;
  const offset =
    urkleLeafTableStartByteOffset(massifHeight) +
    Number(ordinal) * Urkle.LeafRecordBytes;
  if (offset + Urkle.LeafKeyBytes > massifBytes.byteLength) return null;
  const idtimestamp = new DataView(
    massifBytes.buffer,
    massifBytes.byteOffset + offset,
    Urkle.LeafKeyBytes,
  ).getBigUint64(0, false);
  return idtimestamp === 0n ? null : idtimestamp;
}
