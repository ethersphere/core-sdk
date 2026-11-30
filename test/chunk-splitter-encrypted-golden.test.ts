import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { uint8ArrayToHex } from '../src/bytes/encoding.js'
import { ChunkTreeBuilder } from '../src/chunk/builder.js'
import { ChunkSplitter } from '../src/chunk/chunk-splitter.js'
import { makeEncryptedReplicas } from '../src/chunk/soc.js'
import { keccak256 } from '../src/crypto/keccak.js'

const CASES = [
  { size: 100, redundancyLevel: 0, digest: 'b417f5647e75d128bc5392c3b79b8cd420bed92d34c6f83f77a523c1e5c4d6f2' },
  {
    size: 4096 * 3 + 17,
    redundancyLevel: 0,
    digest: '75363cc749e52edff1389fa951ba5ea66275ebfc79d45e2996c3b6fd71dd5c5a',
  },
  {
    size: 4096 * 300 + 1,
    redundancyLevel: 0,
    digest: 'eae393478b7baa1e31cfa3582fc5c79cbafc87ef10ae7b5c1b28894143101fd2',
  },
  { size: 100, redundancyLevel: 2, digest: 'ec64884c9f8a159b29d0e567c4472d689e19a2d9079a56770e40bd55aaf2deb0' },
  {
    size: 4096 * 3 + 17,
    redundancyLevel: 2,
    digest: 'e7b09c2f558d003f54b5c071df6b94f37395a2c65e5c677e54987db4b3379770',
  },
  {
    size: 4096 * 300 + 1,
    redundancyLevel: 2,
    digest: 'b69540275fc230c881094596ce1cf0931147033c1f49cec139a53c7f74b2a91c',
  },
  {
    size: 4096 * 300 + 1,
    redundancyLevel: 4,
    digest: 'f8f74c623eae479cad8911452da9bd81c04853d3fd7f37a23ca694bf9cda6734',
  },
]

function payload(size: number): Uint8Array {
  return Uint8Array.from({ length: size }, (_, i) => (i * 31 + 7) % 251)
}

function useDeterministicKeys(): void {
  let counter = 0
  vi.spyOn(crypto, 'getRandomValues').mockImplementation(<T extends ArrayBufferView>(array: T): T => {
    const bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength)
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = (counter * 13 + i * 7 + 1) % 256
    }
    counter++

    return array
  })
}

function digestOf(parts: Uint8Array[]): string {
  const all = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0))
  let offset = 0
  for (const part of parts) {
    all.set(part, offset)
    offset += part.length
  }

  return uint8ArrayToHex(keccak256(all))
}

async function splitDigest(size: number, redundancyLevel: number): Promise<string> {
  const emitted: Uint8Array[] = []
  const root = await ChunkSplitter.split(payload(size), {
    encrypted: true,
    redundancyLevel,
    onChunk: async ({ address, data }) => {
      emitted.push(keccak256(address.toUint8Array()), keccak256(data))
    },
  })
  emitted.push(root.toUint8Array())

  return digestOf(emitted)
}

beforeEach(useDeterministicKeys)
afterEach(() => {
  vi.restoreAllMocks()
})

describe('encrypted ChunkSplitter output', () => {
  for (const { size, redundancyLevel, digest } of CASES) {
    it(`emits the same chunks, parities and replicas for ${size} bytes at redundancy ${redundancyLevel}`, async () => {
      expect(await splitDigest(size, redundancyLevel)).toBe(digest)
    })
  }
})

describe('makeEncryptedReplicas output', () => {
  it('emits the same replicas for a given root chunk and key', async () => {
    const tree = new ChunkTreeBuilder(ChunkTreeBuilder.NOOP, undefined, true)
    await tree.append(payload(4096 * 2 + 42))
    const root = await tree.finalize()

    const replicas = makeEncryptedReplicas(root, new Uint8Array(32).fill(6), 3)

    expect(digestOf(replicas.flatMap(({ address, data }) => [address.toUint8Array(), data]))).toBe(
      '6f4264279ad03c7d66ea217eb5680a4c1fb6aa68bbdc59ff543b74962fc37339',
    )
  })
})
