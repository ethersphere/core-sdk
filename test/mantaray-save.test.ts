import { describe, expect, it } from 'vitest'
import { Bytes } from '../src/bytes/bytes.js'
import { hexToUint8Array, uint8ArrayToHex } from '../src/bytes/encoding.js'
import { calculateChunkAddress } from '../src/chunk/bmt.js'
import { SplitChunk } from '../src/chunk/chunk-splitter.js'
import { ChunkJoiner } from '../src/chunk/joiner.js'
import { keccak256 } from '../src/crypto/keccak.js'
import { MantarayNode } from '../src/mantaray/node.js'

const ZERO_KEY = new Uint8Array(32)
const REPLICA_COUNTS = [0, 2, 4, 8, 16]
const WIDE_NAMES = Array.from({ length: 94 }, (_, i) => String.fromCharCode(33 + i))

const BEE_VECTORS = [
  {
    manifest: 'small',
    level: 0,
    root: '7c05780ba94e6efaf9ca5891b58044a4a9c16b8b2b4d1f18e6dd600cc54bc4fd',
    chunkCount: 5,
    digest: 'c3a108ca8c5411443e5da782abbcc4d0395a3ff93048bd3bdbab383803b828f3',
  },
  {
    manifest: 'small',
    level: 1,
    root: '7c05780ba94e6efaf9ca5891b58044a4a9c16b8b2b4d1f18e6dd600cc54bc4fd',
    chunkCount: 15,
    digest: '2599dfec9845469652cb79cb980200f5fea176c6e0b1928a4b23c7419f59cb3d',
  },
  {
    manifest: 'small',
    level: 2,
    root: '7c05780ba94e6efaf9ca5891b58044a4a9c16b8b2b4d1f18e6dd600cc54bc4fd',
    chunkCount: 25,
    digest: '47d5aca37421594cb0faa1beb4ae2ae5b7f4a9335f573fec6792ae23105d014d',
  },
  {
    manifest: 'small',
    level: 3,
    root: '7c05780ba94e6efaf9ca5891b58044a4a9c16b8b2b4d1f18e6dd600cc54bc4fd',
    chunkCount: 45,
    digest: '72d5a43c5b4859563c0dd1ae72060230b5f376fd996479857ea9ab78d4127fc1',
  },
  {
    manifest: 'small',
    level: 4,
    root: '7c05780ba94e6efaf9ca5891b58044a4a9c16b8b2b4d1f18e6dd600cc54bc4fd',
    chunkCount: 85,
    digest: '9d13d7e8def334ea414a0057bfa50e0bcbf05957c6faaf662fb37a9028401d75',
  },
  {
    manifest: 'wide',
    level: 0,
    root: '4e8416d3197efc0ec108cf0dd36ee6bcba9c43636aadfb1bbed20d7a4aa708d3',
    chunkCount: 102,
    digest: '42b99543a78b6db8fffe73139c2e249c4c9abbd8a652e7dc648ce4d280ae610d',
  },
  {
    manifest: 'wide',
    level: 1,
    root: 'ddffcf1b8f1c1d4cb70e385ee41fcd1ba80f9096afe9970aa07ed84eafdd7032',
    chunkCount: 305,
    digest: 'cabd31fe51c27caaa57db5a35846c2bd0b3a0b787f8ef3ff0f65de31bef726b6',
  },
  {
    manifest: 'wide',
    level: 2,
    root: 'a2694ffbefdd0b1a87e0d185f9e57090fcb8f53c4c7043de1cdf474eba7de80b',
    chunkCount: 507,
    digest: '292a4a20075ba2dae1fc3dbeaec9bbb75c4a1c5494a1c80f11432ef7a85f23c1',
  },
  {
    manifest: 'wide',
    level: 3,
    root: 'bed4ce0cc90ef0bba37c4ff9dff7727d37130ea03c8de6659b3363be3fe4e47e',
    chunkCount: 908,
    digest: 'dd518719adff98064303deff5eb5cffbf5cc1d87893c68f41b91dcd5eda131d9',
  },
  {
    manifest: 'wide',
    level: 4,
    root: '531b130ffa4f3132633309e642131ef425377570fce3cd7850010efaee987623',
    chunkCount: 1725,
    digest: '88fbf337237480f9391ae72acfe634305197bc764806a884db8f26cef10a280b',
  },
]

function reference(fill: number): Uint8Array {
  return new Uint8Array(32).fill(fill)
}

function allNodes(node: MantarayNode): MantarayNode[] {
  return [node, ...[...node.forks.values()].flatMap(fork => allNodes(fork.node))]
}

function buildManifest(kind: string, encrypt = false): MantarayNode {
  const root = new MantarayNode({ encrypt })
  root.addFork('about.html', reference(1))
  root.addFork('images/logo.png', reference(2))
  root.addFork('images/icon.png', reference(3))

  if (kind === 'wide') {
    for (const name of WIDE_NAMES) {
      root.addFork(`wide/${name}`, reference(name.charCodeAt(0)))
    }
  }

  if (!encrypt) {
    for (const node of allNodes(root)) {
      node.obfuscationKey = ZERO_KEY
    }
  }

  return root
}

function makeStore() {
  const chunks = new Map<string, Uint8Array>()
  const emitted: SplitChunk[] = []

  async function onChunk(chunk: SplitChunk): Promise<void> {
    emitted.push(chunk)
    chunks.set(chunk.address.toHex(), chunk.data)
  }

  async function fetch(address: Uint8Array): Promise<Uint8Array> {
    const data = chunks.get(uint8ArrayToHex(address))
    if (!data) throw new Error(`not found: ${uint8ArrayToHex(address)}`)

    return data
  }

  function digest(): string {
    const entries = [...chunks.keys()]
      .sort()
      .map(address => Bytes.concat(hexToUint8Array(address), keccak256(chunks.get(address)!)))

    return uint8ArrayToHex(keccak256(Bytes.concat(...entries)))
  }

  return { chunks, emitted, onChunk, fetch, digest }
}

function isReplica(chunk: SplitChunk): boolean {
  return chunk.data.length > 105 && !calculateChunkAddress(chunk.data.subarray(0, 4104)).equals(chunk.address)
}

async function hydrateEncrypted(
  node: MantarayNode,
  fetch: (address: Uint8Array) => Promise<Uint8Array>,
): Promise<MantarayNode> {
  const selfAddress = node.selfAddress!
  node.hydrate(await ChunkJoiner.collectEncrypted(selfAddress.subarray(0, 32), selfAddress.subarray(32), fetch))

  for (const fork of node.forks.values()) {
    await hydrateEncrypted(fork.node, fetch)
  }

  return node
}

describe('MantarayNode.saveRecursively', () => {
  it.each(BEE_VECTORS)(
    'emits the same chunks as Bee for the $manifest manifest at redundancy level $level',
    async ({ manifest, level, root, chunkCount, digest }) => {
      const store = makeStore()

      const { reference: saved } = await buildManifest(manifest).saveRecursively(store.onChunk, {
        redundancyLevel: level,
      })

      expect(saved.toHex()).toBe(root)
      expect(store.chunks.size).toBe(chunkCount)
      expect(store.digest()).toBe(digest)
    },
  )

  it('defaults to redundancy level 0', async () => {
    const store = makeStore()

    await buildManifest('wide').saveRecursively(store.onChunk)

    expect(store.emitted.filter(isReplica)).toHaveLength(0)
    expect(store.digest()).toBe(BEE_VECTORS.find(({ manifest, level }) => manifest === 'wide' && level === 0)!.digest)
  })

  it.each([1, 2, 3, 4])('emits replicas of every node root at redundancy level %i', async level => {
    const store = makeStore()
    const root = buildManifest('small')

    await root.saveRecursively(store.onChunk, { redundancyLevel: level })

    expect(store.emitted.filter(isReplica)).toHaveLength(allNodes(root).length * REPLICA_COUNTS[level]!)
  })

  it.each([0, 2, 4])('round-trips an encrypted manifest at redundancy level %i', async level => {
    const store = makeStore()
    const root = buildManifest('wide', true)

    const { reference: saved } = await root.saveRecursively(store.onChunk, { redundancyLevel: level })
    const loaded = await hydrateEncrypted(new MantarayNode({ selfAddress: saved.toUint8Array() }), store.fetch)

    expect(saved.length).toBe(64)
    expect(loaded.collectAndMap()).toEqual(root.collectAndMap())
    expect(store.emitted.filter(isReplica)).toHaveLength(allNodes(root).length * REPLICA_COUNTS[level]!)
  })

  it('emits parity for a multi-chunk encrypted node', async () => {
    const plain = makeStore()
    const redundant = makeStore()

    await buildManifest('wide', true).saveRecursively(plain.onChunk)
    await buildManifest('wide', true).saveRecursively(redundant.onChunk, { redundancyLevel: 1 })

    expect(redundant.emitted.filter(chunk => !isReplica(chunk)).length).toBeGreaterThan(plain.emitted.length)
  })

  it('skips subtrees that are already persisted', async () => {
    const first = makeStore()
    const second = makeStore()
    const root = buildManifest('small')
    await root.saveRecursively(first.onChunk, { redundancyLevel: 1 })

    root.addFork('contact.html', reference(9))
    await root.saveRecursively(second.onChunk, { redundancyLevel: 1 })

    const rootAndNewLeaf = 2
    expect(second.emitted).toHaveLength(rootAndNewLeaf * (1 + REPLICA_COUNTS[1]!))
  })

  it.each([-1, 5, 1.5])('rejects redundancy level %s before emitting any chunk', async level => {
    const store = makeStore()

    await expect(buildManifest('small').saveRecursively(store.onChunk, { redundancyLevel: level })).rejects.toThrow(
      `Redundancy level out of range: ${level}`,
    )
    expect(store.emitted).toHaveLength(0)
  })
})
