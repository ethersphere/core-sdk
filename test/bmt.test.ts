import { keccak_256 } from '@noble/hashes/sha3.js'
import { describe, expect, it } from 'vitest'
import { calculateChunkAddress } from '../src/chunk/bmt.js'
import { ChunkBuilder } from '../src/chunk/builder.js'
import { Uint8ArrayReader } from '../src/chunk/byte-cursor.js'

// Independent reference implementation of the same documented BMT algorithm
// (bee-js's chunk/bmt.ts doc comment), using @noble/hashes' keccak_256
// instead of our own - a different codebase entirely, so agreement between
// the two is real evidence of correctness, not just self-consistency.
function referenceCalculateChunkAddress(chunkContent: Uint8Array): Uint8Array {
  const span = chunkContent.subarray(0, 8)
  const payload = chunkContent.subarray(8)
  const input = new Uint8Array(4096)
  input.set(payload)

  let segments: Uint8Array[] = []
  for (let i = 0; i < input.length; i += 32) {
    segments.push(input.subarray(i, i + 32))
  }
  while (segments.length > 1) {
    const next: Uint8Array[] = []
    for (let i = 0; i < segments.length; i += 2) {
      const combined = new Uint8Array(64)
      combined.set(segments[i]!, 0)
      combined.set(segments[i + 1]!, 32)
      next.push(keccak_256(combined))
    }
    segments = next
  }

  const combined = new Uint8Array(8 + 32)
  combined.set(span, 0)
  combined.set(segments[0]!, 8)

  return keccak_256(combined)
}

describe('calculateChunkAddress', () => {
  const cases: [string, number][] = [
    ['empty payload', 0],
    ['single byte', 1],
    ['exactly one segment (32 bytes)', 32],
    ['just under a segment boundary (31 bytes)', 31],
    ['just over a segment boundary (33 bytes)', 33],
    ['a full chunk (4096 bytes)', 4096],
  ]

  for (const [label, payloadLength] of cases) {
    it(`matches an independent reference implementation for ${label}`, () => {
      const span = new Uint8Array(8)
      new DataView(span.buffer).setBigUint64(0, BigInt(payloadLength), true)
      const payload = Uint8Array.from({ length: payloadLength }, (_, i) => (i * 31 + 7) % 256)
      const chunkContent = new Uint8Array(8 + payloadLength)
      chunkContent.set(span, 0)
      chunkContent.set(payload, 8)

      const address = calculateChunkAddress(chunkContent)
      const expected = referenceCalculateChunkAddress(chunkContent)
      expect(address.toUint8Array()).toEqual(expected)
    })
  }

  const trailingZeroCases: [string, (payload: Uint8Array) => void][] = [
    ['an all-zero full chunk', () => {}],
    ['a full chunk whose only non-zero byte is the first', payload => (payload[0] = 1)],
    ['a full chunk whose only non-zero byte is the last', payload => (payload[4095] = 1)],
    ['a full chunk with an odd number of non-zero leading segments', payload => payload.fill(9, 0, 32 * 5)],
    ['a full chunk with non-zero data in the middle only', payload => payload.fill(3, 2000, 2100)],
    ['a full chunk with zero bytes inside a non-zero segment', payload => payload.set([1, 0, 0, 0, 2], 63)],
  ]

  for (const [label, fill] of trailingZeroCases) {
    it(`matches an independent reference implementation for ${label}`, () => {
      const chunkContent = new Uint8Array(8 + 4096)
      chunkContent[1] = 0x10
      fill(chunkContent.subarray(8))

      expect(calculateChunkAddress(chunkContent).toUint8Array()).toEqual(referenceCalculateChunkAddress(chunkContent))
    })
  }

  it('hashes chunk content shorter than a span as those bytes followed by the zero-payload root', () => {
    let zeroRoot = new Uint8Array(32)
    for (let height = 0; height < 7; height++) {
      const pair = new Uint8Array(64)
      pair.set(zeroRoot, 0)
      pair.set(zeroRoot, 32)
      zeroRoot = keccak_256(pair)
    }
    const chunkContent = Uint8Array.of(1, 2, 3)
    const expected = new Uint8Array(3 + 32)
    expected.set(chunkContent, 0)
    expected.set(zeroRoot, 3)

    expect(calculateChunkAddress(chunkContent).toUint8Array()).toEqual(keccak_256(expected))
  })

  it('is sensitive to a single changed payload byte', () => {
    const a = new Uint8Array(8 + 32)
    const b = new Uint8Array(8 + 32)
    b[8] = 1
    expect(calculateChunkAddress(a).toHex()).not.toBe(calculateChunkAddress(b).toHex())
  })

  it('rejects an over-sized payload', () => {
    const chunkContent = new Uint8Array(8 + 4097)
    expect(() => calculateChunkAddress(chunkContent)).toThrow()
  })
})

describe('ChunkBuilder.hash', () => {
  for (const payloadLength of [0, 1, 100, 2048, 4096]) {
    it(`matches calculateChunkAddress of the built chunk for a ${payloadLength}-byte payload`, () => {
      const chunk = new ChunkBuilder(BigInt(payloadLength))
      chunk.writer.write(new Uint8ArrayReader(Uint8Array.from({ length: payloadLength }, (_, i) => (i * 13 + 5) % 256)))

      expect(chunk.hash().toHex()).toBe(calculateChunkAddress(chunk.build()).toHex())
    })
  }

  it('hashes the span even when the payload is empty', () => {
    expect(new ChunkBuilder(1n).hash().toHex()).not.toBe(new ChunkBuilder(2n).hash().toHex())
  })
})
