import { uint64ToNumber } from '../bytes/encoding.js'
import { decryptChunk, encryptSpan } from '../encryption/stream-cipher.js'
import { childSpanSize, decodeRedundancyLevel } from '../erasure-coding/span.js'
import { Bytes } from '../bytes/bytes.js'
import { Reference } from '../bytes/reference.js'
import { verifyFetchedChunk } from './verify.js'

const ENCRYPTED_REFERENCE_LENGTH = Reference.LENGTH * 2
const MAX_LEAF_SPAN = 4096n

export interface ByteRange {
  start: bigint
  end?: bigint
}

export interface ChunkJoinerOptions {
  verify?: boolean
  range?: ByteRange
}

interface JoinTarget {
  address: Uint8Array
  key?: Uint8Array
  fetch: (address: Uint8Array) => Promise<Uint8Array>
}

interface LoadedChunk {
  span: bigint
  level: number
  data: Uint8Array
}

/**
 * Reconstructs the original data behind a chunk tree (as produced by
 * ChunkSplitter), fetching chunks on demand via a caller-supplied callback.
 */
export class ChunkJoiner {
  private refSize: number
  private encrypted: boolean
  private verify: boolean
  private fetch: (address: Uint8Array) => Promise<Uint8Array>
  private onData: (data: Uint8Array) => Promise<void>

  constructor(
    fetch: (address: Uint8Array) => Promise<Uint8Array>,
    onData: (data: Uint8Array) => Promise<void>,
    encrypted = false,
    verify = false,
  ) {
    this.fetch = fetch
    this.onData = onData
    this.encrypted = encrypted
    this.verify = verify
    this.refSize = encrypted ? 64 : 32
  }

  /**
   * Fetches and reconstructs the full data behind a reference, decrypting it when the reference is 64 bytes.
   */
  static collect(
    reference: Reference | string,
    fetch: (address: Reference) => Promise<Uint8Array>,
    options?: ChunkJoinerOptions,
  ): Promise<Uint8Array>
  /**
   * Fetches and reconstructs the full data behind an unencrypted chunk tree.
   */
  static collect(
    address: Uint8Array,
    fetch: (address: Uint8Array) => Promise<Uint8Array>,
    options?: ChunkJoinerOptions,
  ): Promise<Uint8Array>
  static async collect(
    address: Reference | string | Uint8Array,
    fetch: ((address: Reference) => Promise<Uint8Array>) | ((address: Uint8Array) => Promise<Uint8Array>),
    options: ChunkJoinerOptions = {},
  ): Promise<Uint8Array> {
    const target = resolveTarget(address, fetch)

    return collectParts(target.address, target.key, target.fetch, options)
  }

  /**
   * Fetches and reconstructs the full data behind an encrypted chunk tree,
   * given the root's decryption key.
   */
  static async collectEncrypted(
    address: Uint8Array,
    key: Uint8Array,
    fetch: (address: Uint8Array) => Promise<Uint8Array>,
    options: ChunkJoinerOptions = {},
  ): Promise<Uint8Array> {
    return collectParts(address, key, fetch, options)
  }

  static getSize(
    reference: Reference | string,
    fetch: (address: Reference) => Promise<Uint8Array>,
    options?: ChunkJoinerOptions,
  ): Promise<bigint>
  static getSize(
    address: Uint8Array,
    fetch: (address: Uint8Array) => Promise<Uint8Array>,
    options?: ChunkJoinerOptions,
  ): Promise<bigint>
  static async getSize(
    address: Reference | string | Uint8Array,
    fetch: ((address: Reference) => Promise<Uint8Array>) | ((address: Uint8Array) => Promise<Uint8Array>),
    options: ChunkJoinerOptions = {},
  ): Promise<bigint> {
    const target = resolveTarget(address, fetch)
    const joiner = new ChunkJoiner(target.fetch, async () => {}, target.key !== undefined, options.verify)

    return joiner.getSize(target.address, target.key)
  }

  async getSize(address: Uint8Array, key?: Uint8Array): Promise<bigint> {
    const raw = await this.fetchChunk(address)
    const rawSpan = this.encrypted && key ? encryptSpan(key, raw.subarray(0, 8)) : raw.subarray(0, 8)

    return decodeRedundancyLevel(uint64ToNumber(rawSpan, 'LE')).span
  }

  async join(address: Uint8Array, key?: Uint8Array): Promise<void> {
    const root = await this.load(address, key)
    await this.emitRange(root, 0n, root.span)
  }

  async joinRange(address: Uint8Array, range: ByteRange, key?: Uint8Array): Promise<void> {
    const root = await this.load(address, key)
    const { start, end } = clampRange(range, root.span)

    if (start < end) {
      await this.emitRange(root, start, end)
    }
  }

  private async emitRange(node: LoadedChunk, start: bigint, end: bigint): Promise<void> {
    if (node.span <= MAX_LEAF_SPAN) {
      await this.onData(node.data.subarray(Number(start), Number(end)))

      return
    }

    const childSize = childSpanSize(node.span, node.level, this.encrypted)
    const firstChild = Number(start / childSize)
    const lastChild = Number((end - 1n) / childSize)

    for (let i = firstChild; i <= lastChild; i++) {
      const ref = node.data.subarray(i * this.refSize, (i + 1) * this.refSize)
      const child = await this.load(ref.subarray(0, 32), this.encrypted ? ref.subarray(32, 64) : undefined)
      const childStart = BigInt(i) * childSize
      const childEnd = end - childStart
      await this.emitRange(
        child,
        start > childStart ? start - childStart : 0n,
        childEnd < child.span ? childEnd : child.span,
      )
    }
  }

  private async load(address: Uint8Array, key?: Uint8Array): Promise<LoadedChunk> {
    const raw = await this.fetchChunk(address)
    let rawSpan: bigint
    let data: Uint8Array

    if (this.encrypted && key) {
      ;({ span: rawSpan, data } = decryptChunk(raw, key))
    } else {
      rawSpan = uint64ToNumber(raw.subarray(0, 8), 'LE')
      data = raw.subarray(8, 4104)
    }

    return { ...decodeRedundancyLevel(rawSpan), data }
  }

  private async fetchChunk(address: Uint8Array): Promise<Uint8Array> {
    const fetched = await this.fetch(address)

    return this.verify ? verifyFetchedChunk(address, fetched) : fetched
  }
}

function resolveTarget(
  address: Reference | string | Uint8Array,
  fetch: ((address: Reference) => Promise<Uint8Array>) | ((address: Uint8Array) => Promise<Uint8Array>),
): JoinTarget {
  if (address instanceof Uint8Array) {
    return { address, fetch: fetch as (address: Uint8Array) => Promise<Uint8Array> }
  }

  const reference = new Reference(address).toUint8Array()
  const fetchByReference = (chunkAddress: Uint8Array) =>
    (fetch as (address: Reference) => Promise<Uint8Array>)(new Reference(chunkAddress))

  if (reference.length === ENCRYPTED_REFERENCE_LENGTH) {
    return {
      address: reference.subarray(0, Reference.LENGTH),
      key: reference.subarray(Reference.LENGTH),
      fetch: fetchByReference,
    }
  }

  return { address: reference, fetch: fetchByReference }
}

async function collectParts(
  address: Uint8Array,
  key: Uint8Array | undefined,
  fetch: (address: Uint8Array) => Promise<Uint8Array>,
  options: ChunkJoinerOptions,
): Promise<Uint8Array> {
  const parts: Uint8Array[] = []
  const joiner = new ChunkJoiner(
    fetch,
    async data => {
      parts.push(data)
    },
    key !== undefined,
    options.verify,
  )

  if (options.range) {
    await joiner.joinRange(address, options.range, key)
  } else {
    await joiner.join(address, key)
  }

  return Bytes.concat(...parts)
}

function clampRange({ start, end }: ByteRange, size: bigint): { start: bigint; end: bigint } {
  if (start < 0n || start > size) {
    throw new RangeError(`Range start out of bounds: ${start} (size ${size})`)
  }

  if (end !== undefined && end < start) {
    throw new RangeError(`Range end before start: ${end} < ${start}`)
  }

  return { start, end: end === undefined || end > size ? size : end }
}
