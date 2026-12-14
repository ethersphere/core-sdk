import { getMaxShards, getParities } from './levels.js'

const CLEAR_TOP_BYTE_MASK = 0x00ffffffffffffffn

/**
 * Encodes the redundancy level used for an intermediate chunk into bit 7 of
 * span byte 7 (assumes little-endian span), keeping the real byte count in
 * the remaining bits. Matches Bee's redundancy.EncodeLevel. Only meaningful
 * for level > 0 - callers should not call this for level 0 (NONE).
 */
export function encodeRedundancyLevel(span: bigint, level: number): bigint {
  return (span & CLEAR_TOP_BYTE_MASK) | (BigInt(level | 0x80) << 56n)
}

/**
 * Decodes a span produced by encodeRedundancyLevel back into the redundancy
 * level (0 if none was encoded) and the real byte count. Matches Bee's
 * redundancy.DecodeSpan/IsLevelEncoded.
 */
export function decodeRedundancyLevel(span: bigint): { level: number; span: bigint } {
  const topByte = Number((span >> 56n) & 0xffn)

  if (topByte <= 128) {
    return { level: 0, span }
  }

  return { level: topByte & 0x7f, span: span & CLEAR_TOP_BYTE_MASK }
}

// Matches Bee's file.ReferenceCount; the tree shape follows from span and level alone.
export function referenceCount(
  span: bigint,
  level: number,
  encrypted: boolean,
): { dataShardCount: number; parityShardCount: number } {
  const dataShardCount = Math.max(1, Number(ceilDiv(span, childSpanSize(span, level, encrypted))))

  return { dataShardCount, parityShardCount: getParities(level, dataShardCount, encrypted) }
}

export function childSpanSize(span: bigint, level: number, encrypted: boolean): bigint {
  const maxShards = BigInt(getMaxShards(level, encrypted))

  let childSize = 4096n
  while (childSize * maxShards < span) {
    childSize *= maxShards
  }

  return childSize
}

function ceilDiv(dividend: bigint, divisor: bigint): bigint {
  return (dividend + divisor - 1n) / divisor
}
