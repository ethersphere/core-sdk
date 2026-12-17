import { Reference } from '../bytes/reference.js'
import { SplitChunk } from '../chunk/chunk-splitter.js'
import { ChunkJoiner } from '../chunk/joiner.js'
import { MantarayNode } from '../mantaray/node.js'

const MAX_INT64 = 0x7fffffffffffffffn
const ZERO_OBFUSCATION_KEY = new Uint8Array(32)
const DECIMAL = /^\d+$/
const ENCODER = new TextEncoder()
const DECODER = new TextDecoder()

export const LATEST_TIMESTAMP = MAX_INT64

export type ChunkFetcher = (address: Reference) => Promise<Uint8Array>

export interface HistoryEntry {
  timestamp: bigint
  reference: Reference
  metadata: Record<string, string>
}

function sortedMetadata(metadata: Record<string, string>): Record<string, string> | null {
  const keys = Object.keys(metadata).sort()

  return keys.length === 0 ? null : Object.fromEntries(keys.map(key => [key, metadata[key]!]))
}

function parseReversedTimestamp(path: Uint8Array): bigint {
  const text = DECODER.decode(path)

  if (!DECIMAL.test(text) || BigInt(text) > MAX_INT64) {
    throw new Error(`Invalid ACT history entry path: ${text}`)
  }

  return BigInt(text)
}

function assertStringMetadata(node: MantarayNode): void {
  const metadata: unknown = node.metadata

  if (metadata === null || metadata === undefined) {
    return
  }

  if (typeof metadata !== 'object' || Array.isArray(metadata)) {
    throw new Error(`Invalid ACT history entry metadata: ${JSON.stringify(metadata)}`)
  }

  for (const [key, value] of Object.entries(metadata)) {
    if (typeof value !== 'string') {
      throw new Error(`Invalid ACT history entry metadata: ${key} is not a string`)
    }
  }
}

function isEntry(node: MantarayNode): boolean {
  return node.targetAddress.some(byte => byte !== 0)
}

function startsWith(bytes: Uint8Array, prefix: Uint8Array): boolean {
  return prefix.length <= bytes.length && prefix.every((byte, i) => bytes[i] === byte)
}

function zeroObfuscationKeys(node: MantarayNode): void {
  node.obfuscationKey = ZERO_OBFUSCATION_KEY

  for (const fork of node.forks.values()) {
    zeroObfuscationKeys(fork.node)
  }
}

export class ActHistory {
  private readonly unloaded = new WeakSet<MantarayNode>()

  private constructor(
    private readonly root: MantarayNode,
    private readonly fetch: ChunkFetcher | null,
  ) {}

  static empty(): ActHistory {
    return new ActHistory(new MantarayNode({ obfuscationKey: ZERO_OBFUSCATION_KEY }), null)
  }

  static async load(reference: Reference, fetch: ChunkFetcher): Promise<ActHistory> {
    const data = await ChunkJoiner.collect(reference, fetch, { verify: true })
    const history = new ActHistory(MantarayNode.unmarshalFromData(data, reference.toUint8Array()), fetch)
    history.markForksUnloaded(history.root)

    return history
  }

  private markForksUnloaded(node: MantarayNode): void {
    for (const fork of node.forks.values()) {
      assertStringMetadata(fork.node)
      this.unloaded.add(fork.node)
    }
  }

  private async ensureLoaded(node: MantarayNode): Promise<void> {
    if (!this.unloaded.has(node)) {
      return
    }

    const reference = new Reference(node.selfAddress!)
    node.hydrate(await ChunkJoiner.collect(reference, this.fetch!, { verify: true }))
    this.unloaded.delete(node)
    this.markForksUnloaded(node)
  }

  private async findInWalkOrder(searched: bigint, node: MantarayNode, path: Uint8Array): Promise<HistoryEntry | null> {
    await this.ensureLoaded(node)

    if (isEntry(node)) {
      const reversed = parseReversedTimestamp(path)

      if (reversed !== 0n && searched <= reversed) {
        return {
          timestamp: MAX_INT64 - reversed,
          reference: new Reference(node.targetAddress),
          metadata: { ...(node.metadata ?? {}) },
        }
      }
    }

    for (const key of [...node.forks.keys()].sort((a, b) => a - b)) {
      const fork = node.forks.get(key)!
      const found = await this.findInWalkOrder(searched, fork.node, Uint8Array.from([...path, ...fork.prefix]))

      if (found) {
        return found
      }
    }

    return null
  }

  async lookup(timestamp: bigint): Promise<HistoryEntry | null> {
    if (timestamp <= 0n) {
      throw new Error(`Invalid ACT history timestamp: ${timestamp}`)
    }

    return this.findInWalkOrder(MAX_INT64 - timestamp, this.root, new Uint8Array(0))
  }

  async latestTimestamp(): Promise<bigint | null> {
    return (await this.lookup(LATEST_TIMESTAMP))?.timestamp ?? null
  }

  private async loadPath(path: Uint8Array): Promise<void> {
    let node = this.root
    let remaining = path

    while (remaining.length > 0) {
      await this.ensureLoaded(node)
      const fork = node.forks.get(remaining[0]!)

      if (!fork) {
        return
      }

      await this.ensureLoaded(fork.node)

      if (!startsWith(remaining, fork.prefix)) {
        return
      }

      remaining = remaining.slice(fork.prefix.length)
      node = fork.node
    }
  }

  async add(timestamp: bigint, reference: Reference, metadata: Record<string, string>): Promise<void> {
    const path = ENCODER.encode((MAX_INT64 - timestamp).toString())
    await this.loadPath(path)
    this.root.addFork(path, reference, sortedMetadata(metadata))
  }

  async save(onChunk: (chunk: SplitChunk) => Promise<void>): Promise<Reference> {
    zeroObfuscationKeys(this.root)

    return (await this.root.saveRecursively(onChunk)).reference
  }
}
