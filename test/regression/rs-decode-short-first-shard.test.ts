import { describe, expect, it } from 'vitest'
import { calculateChunkAddress } from '../../src/chunk/bmt.js'
import { ChunkSplitter, SplitChunk } from '../../src/chunk/chunk-splitter.js'
import { rsDecode } from '../../src/erasure-coding/reed-solomon.js'

const FULL_CHUNK_LENGTH = 4104
const SHORT_LEAF_LENGTH = 108

async function splitTwoFullLeavesAndAShortOne(): Promise<{ leaves: SplitChunk[]; parity: SplitChunk[] }> {
  const chunks: SplitChunk[] = []
  const data = Uint8Array.from({ length: 4096 * 2 + 100 }, (_, i) => (i * 31 + 7) & 0xff)
  await ChunkSplitter.split(data, { redundancyLevel: 1, onChunk: async chunk => void chunks.push(chunk) })

  return { leaves: chunks.slice(0, 3), parity: chunks.slice(3, 6) }
}

describe('rsDecode with an unpadded last leaf', () => {
  it('rebuilds full leaves when the short leaf is the first present shard', async () => {
    const { leaves, parity } = await splitTwoFullLeavesAndAShortOne()
    expect(leaves.map(leaf => leaf.data.length)).toEqual([FULL_CHUNK_LENGTH, FULL_CHUNK_LENGTH, SHORT_LEAF_LENGTH])

    const rebuilt = rsDecode([null, null, leaves[2]!.data, ...parity.map(chunk => chunk.data)], 3, 3)

    for (const i of [0, 1]) {
      expect(rebuilt[i]).toEqual(leaves[i]!.data)
      expect(calculateChunkAddress(rebuilt[i]!).equals(leaves[i]!.address)).toBe(true)
    }
  })

  it('rebuilds a lost short leaf zero-padded to full length', async () => {
    const { leaves, parity } = await splitTwoFullLeavesAndAShortOne()

    const [, , rebuilt] = rsDecode([leaves[0]!.data, null, null, ...parity.map(chunk => chunk.data)], 3, 3)

    expect(rebuilt!.length).toBe(FULL_CHUNK_LENGTH)
    expect(rebuilt!.subarray(0, SHORT_LEAF_LENGTH)).toEqual(leaves[2]!.data)
    expect(rebuilt!.subarray(SHORT_LEAF_LENGTH).every(byte => byte === 0)).toBe(true)
    expect(calculateChunkAddress(rebuilt!).equals(leaves[2]!.address)).toBe(true)
  })
})
