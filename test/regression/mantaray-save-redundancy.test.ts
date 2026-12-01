import { describe, expect, it } from 'vitest'
import { uint8ArrayToHex } from '../../src/bytes/encoding.js'
import { calculateChunkAddress } from '../../src/chunk/bmt.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'
import { unmarshalSingleOwnerChunk } from '../../src/chunk/soc.js'
import { MantarayNode } from '../../src/mantaray/node.js'

const reference = (value: number) => new Uint8Array(32).fill(value)

function replicatedAddresses(chunks: SplitChunk[]): Set<string> {
  const replicated = new Set<string>()

  for (const chunk of chunks) {
    if (chunk.data.length > 105 && !calculateChunkAddress(chunk.data.subarray(0, 4104)).equals(chunk.address)) {
      const wrapped = unmarshalSingleOwnerChunk(chunk.data, chunk.address).data.subarray(97)
      replicated.add(calculateChunkAddress(wrapped).toHex())
    }
  }

  return replicated
}

describe('MantarayNode.saveRecursively with redundancy', () => {
  it('replicates the root chunk of every interior node, not only the manifest root', async () => {
    const chunks: SplitChunk[] = []
    const root = new MantarayNode()
    root.addFork('docs/a.txt', reference(1))
    root.addFork('docs/b.txt', reference(2))

    await root.saveRecursively(async chunk => void chunks.push(chunk), { redundancyLevel: 1 })

    const interior = root.find('docs/')!
    expect(interior.forks.size).toBe(2)
    expect(replicatedAddresses(chunks)).toContain(uint8ArrayToHex(interior.selfAddress!))
  })
})
