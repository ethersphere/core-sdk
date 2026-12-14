import { describe, expect, it } from 'vitest'
import { Bytes } from '../src/bytes/bytes.js'
import { numberToUint64 } from '../src/bytes/encoding.js'
import { Reference } from '../src/bytes/reference.js'
import { ChunkJoiner } from '../src/chunk/joiner.js'
import { ChunkBuilder, ChunkTreeBuilder } from '../src/chunk/builder.js'
import { encryptData, encryptSpan } from '../src/encryption/stream-cipher.js'
import { makeErasureBatch, makeIntermediateChunkHandler } from '../src/erasure-coding/batch.js'
import { getMaxShards } from '../src/erasure-coding/levels.js'

const CHUNK = 4096
const BRANCHES = 128

function payload(size: number): Uint8Array {
  return Uint8Array.from({ length: size }, (_, i) => (i * 7 + (i >> 12) * 13 + 5) % 256)
}

function serialize(chunk: ChunkBuilder, key?: Uint8Array): Uint8Array {
  if (!key) return chunk.build()

  return Bytes.concat(encryptSpan(key, numberToUint64(chunk.span, 'LE')), encryptData(key, chunk.writer.buffer))
}

function makeStore() {
  const chunks = new Map<string, Uint8Array>()
  const requested: string[] = []

  async function put(chunk: ChunkBuilder, key?: Uint8Array, address?: Reference): Promise<void> {
    chunks.set((address ?? chunk.hash()).toHex(), serialize(chunk, key))
  }

  async function split(data: Uint8Array, { encrypted = false, level = 0 } = {}): Promise<Reference> {
    const splitter = new ChunkTreeBuilder(
      makeErasureBatch(level, encrypted, put),
      getMaxShards(level, encrypted),
      encrypted,
      makeIntermediateChunkHandler(level),
    )
    await splitter.append(data)
    const root = await splitter.finalize()

    if (!encrypted) {
      await put(root)

      return root.hash()
    }
    const { address, key } = root.encryptedHash()
    await put(root, key, address)

    return new Reference(Bytes.concat(address.toUint8Array(), key))
  }

  async function fetch(address: Reference): Promise<Uint8Array> {
    requested.push(address.toHex())
    const data = chunks.get(address.toHex())
    if (!data) throw new Error(`not found: ${address.toHex()}`)

    return data
  }

  return { requested, split, fetch }
}

function rangesFor(size: number): [number, number | undefined][] {
  const boundaries = [1, CHUNK, CHUNK * BRANCHES, size].filter(point => point <= size)
  const starts = [...new Set([0, ...boundaries.flatMap(point => [point - 1, point]), size].filter(point => point >= 0))]
  const ranges: [number, number | undefined][] = [[0, undefined]]

  for (const start of starts) {
    ranges.push([start, start], [start, size])
    if (start < size) ranges.push([start, start + 1])
  }
  for (const point of boundaries) {
    ranges.push([Math.max(point - 2, 0), Math.min(point + 2, size)])
  }

  return ranges
}

async function joinRange(
  reference: Reference,
  fetch: (address: Reference) => Promise<Uint8Array>,
  start: bigint,
  end?: bigint,
) {
  return ChunkJoiner.collect(reference, fetch, { range: end === undefined ? { start } : { start, end } })
}

describe('ChunkJoiner range joining', { timeout: 30_000 }, () => {
  const sizes = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, CHUNK * 5 + 777, CHUNK * BRANCHES - 1, CHUNK * BRANCHES + 1]

  it.each(sizes)('matches a slice of the full join for every boundary range of a %i byte payload', async size => {
    const store = makeStore()
    const data = payload(size)
    const reference = await store.split(data)

    for (const [start, end] of rangesFor(size)) {
      const joined = await joinRange(reference, store.fetch, BigInt(start), end === undefined ? undefined : BigInt(end))
      expect(joined, `[${start}, ${end})`).toEqual(data.slice(start, end))
    }
  })

  it('matches a slice of the full join across a three-level tree', async () => {
    const store = makeStore()
    const size = CHUNK * BRANCHES * 2 + CHUNK * 3 + 9
    const data = payload(size)
    const reference = await store.split(data)
    const boundary = CHUNK * BRANCHES

    for (const [start, end] of [
      [boundary - 10, boundary + 10],
      [boundary * 2 - 1, size],
      [CHUNK * 3 + 5, boundary * 2 + CHUNK + 1],
      [size - 1, size],
    ] as const) {
      expect(await joinRange(reference, store.fetch, BigInt(start), BigInt(end))).toEqual(data.slice(start, end))
    }
  })

  it.each([false, true])('matches a slice of the full join for an encrypted payload (verify: %s)', async verify => {
    const store = makeStore()
    const size = CHUNK * 70 + 123
    const data = payload(size)
    const reference = await store.split(data, { encrypted: true })

    for (const [start, end] of rangesFor(size)) {
      const range = end === undefined ? { start: BigInt(start) } : { start: BigInt(start), end: BigInt(end) }
      const joined = await ChunkJoiner.collect(reference, store.fetch, { range, verify })
      expect(joined, `[${start}, ${end})`).toEqual(data.slice(start, end))
    }
  })

  it.each([
    [1, false],
    [2, false],
    [3, false],
    [4, false],
    [1, true],
    [2, true],
    [3, true],
    [4, true],
  ])('matches a slice of the full join with redundancy level %i (encrypted: %s)', async (level, encrypted) => {
    const store = makeStore()
    const maxShards = getMaxShards(level, encrypted)
    const size = CHUNK * (maxShards + 3) + 41
    const data = payload(size)
    const reference = await store.split(data, { encrypted, level })
    const boundary = CHUNK * maxShards

    for (const [start, end] of [
      [0, size],
      [boundary - 1, boundary + 1],
      [boundary, size],
      [CHUNK + 3, boundary + CHUNK * 2],
      [size - 1, size],
    ] as const) {
      expect(await joinRange(reference, store.fetch, BigInt(start), BigInt(end))).toEqual(data.slice(start, end))
    }
  })

  it('fetches only the chunks on the path to the requested range', async () => {
    const store = makeStore()
    const size = CHUNK * BRANCHES * 2 + 100
    const data = payload(size)
    const reference = await store.split(data)

    const start = CHUNK * BRANCHES + 10

    expect(await joinRange(reference, store.fetch, BigInt(start), BigInt(start + 20))).toEqual(
      data.slice(start, start + 20),
    )
    expect(store.requested).toHaveLength(3)
  })

  it('fetches only the root for an empty range', async () => {
    const store = makeStore()
    const data = payload(CHUNK * 10)
    const reference = await store.split(data)

    expect(await joinRange(reference, store.fetch, 100n, 100n)).toEqual(new Uint8Array(0))
    expect(store.requested).toHaveLength(1)
  })

  it('never calls onData for an empty range', async () => {
    const store = makeStore()
    const reference = await store.split(payload(CHUNK * 3))
    const emitted: Uint8Array[] = []
    const joiner = new ChunkJoiner(
      address => store.fetch(new Reference(address)),
      async data => {
        emitted.push(data)
      },
    )

    await joiner.joinRange(reference.toUint8Array(), { start: 5000n, end: 5000n })

    expect(emitted).toHaveLength(0)
  })

  it('emits one leaf slice per touched leaf, in order', async () => {
    const store = makeStore()
    const data = payload(CHUNK * 4)
    const reference = await store.split(data)
    const emitted: Uint8Array[] = []
    const joiner = new ChunkJoiner(
      address => store.fetch(new Reference(address)),
      async part => {
        emitted.push(part)
      },
    )

    await joiner.joinRange(reference.toUint8Array(), { start: BigInt(CHUNK - 2), end: BigInt(CHUNK * 2 + 2) })

    expect(emitted.map(part => part.length)).toEqual([2, CHUNK, 2])
    expect(Bytes.concat(...emitted)).toEqual(data.slice(CHUNK - 2, CHUNK * 2 + 2))
  })

  it('joins a range through collectEncrypted', async () => {
    const store = makeStore()
    const data = payload(CHUNK * 3 + 10)
    const reference = (await store.split(data, { encrypted: true })).toUint8Array()

    const joined = await ChunkJoiner.collectEncrypted(
      reference.subarray(0, 32),
      reference.subarray(32),
      address => store.fetch(new Reference(address)),
      { range: { start: 4000n, end: 9000n } },
    )

    expect(joined).toEqual(data.slice(4000, 9000))
  })

  it('clamps an end past the payload size', async () => {
    const store = makeStore()
    const data = payload(CHUNK + 10)
    const reference = await store.split(data)

    expect(await joinRange(reference, store.fetch, 100n, 1_000_000n)).toEqual(data.slice(100))
  })

  it('accepts a start equal to the payload size and returns nothing', async () => {
    const store = makeStore()
    const data = payload(CHUNK + 10)
    const reference = await store.split(data)

    expect(await joinRange(reference, store.fetch, BigInt(data.length))).toEqual(new Uint8Array(0))
  })

  it('rejects a start past the payload size', async () => {
    const store = makeStore()
    const reference = await store.split(payload(100))

    await expect(joinRange(reference, store.fetch, 101n)).rejects.toThrow(
      new RangeError('Range start out of bounds: 101 (size 100)'),
    )
  })

  it('rejects a negative start', async () => {
    const store = makeStore()
    const reference = await store.split(payload(100))

    await expect(joinRange(reference, store.fetch, -1n)).rejects.toThrow(
      new RangeError('Range start out of bounds: -1 (size 100)'),
    )
  })

  it('rejects an end before the start', async () => {
    const store = makeStore()
    const reference = await store.split(payload(100))

    await expect(joinRange(reference, store.fetch, 50n, 49n)).rejects.toThrow(
      new RangeError('Range end before start: 49 < 50'),
    )
  })

  it('still emits a single empty slice when fully joining an empty payload', async () => {
    const store = makeStore()
    const reference = await store.split(new Uint8Array(0))
    const emitted: Uint8Array[] = []
    const joiner = new ChunkJoiner(
      address => store.fetch(new Reference(address)),
      async data => {
        emitted.push(data)
      },
    )

    await joiner.join(reference.toUint8Array())

    expect(emitted).toEqual([new Uint8Array(0)])
  })
})

describe('ChunkJoiner.getSize', () => {
  it.each([0, 1, CHUNK, CHUNK * BRANCHES + 1])('returns the size of a %i byte payload', async size => {
    const store = makeStore()
    const reference = await store.split(payload(size))

    expect(await ChunkJoiner.getSize(reference, store.fetch)).toBe(BigInt(size))
  })

  it('returns the size of an encrypted payload', async () => {
    const store = makeStore()
    const reference = await store.split(payload(CHUNK * 3 + 7), { encrypted: true })

    expect(await ChunkJoiner.getSize(reference, store.fetch)).toBe(BigInt(CHUNK * 3 + 7))
  })

  it.each([false, true])('masks the redundancy level out of the root span (encrypted: %s)', async encrypted => {
    const store = makeStore()
    const size = CHUNK * (getMaxShards(2, encrypted) + 2) + 5
    const reference = await store.split(payload(size), { encrypted, level: 2 })

    expect(await ChunkJoiner.getSize(reference, store.fetch)).toBe(BigInt(size))
  })

  it('fetches only the root chunk', async () => {
    const store = makeStore()
    const reference = await store.split(payload(CHUNK * 20))

    await ChunkJoiner.getSize(reference, store.fetch)

    expect(store.requested).toEqual([reference.toHex()])
  })

  it.each([false, true])('accepts a hex string reference (encrypted: %s)', async encrypted => {
    const store = makeStore()
    const reference = await store.split(payload(CHUNK + 1), { encrypted })

    expect(await ChunkJoiner.getSize(reference.toHex(), store.fetch)).toBe(BigInt(CHUNK + 1))
  })

  it('accepts a CID string reference', async () => {
    const store = makeStore()
    const reference = await store.split(payload(CHUNK + 1))

    expect(await ChunkJoiner.getSize(reference.toCid('manifest'), store.fetch)).toBe(BigInt(CHUNK + 1))
  })

  it('accepts a raw Uint8Array address', async () => {
    const store = makeStore()
    const reference = await store.split(payload(CHUNK + 1))

    const size = await ChunkJoiner.getSize(reference.toUint8Array(), address => store.fetch(new Reference(address)))

    expect(size).toBe(BigInt(CHUNK + 1))
  })

  it('rejects a tampered root when verifying', async () => {
    const reference = new Reference(new Uint8Array(32).fill(1))
    const chunk = Bytes.concat(numberToUint64(3n, 'LE'), new Uint8Array([1, 2, 3]))

    await expect(ChunkJoiner.getSize(reference, async () => chunk, { verify: true })).rejects.toThrow(
      'Chunk integrity check failed',
    )
  })
})
