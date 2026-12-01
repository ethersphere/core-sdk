import { uint64ToNumber } from '../bytes/encoding.js'
import { Reference } from '../bytes/reference.js'
import { ChunkBuilder, ChunkEntry } from '../chunk/builder.js'
import { getParities } from './levels.js'
import { rsEncode } from './reed-solomon.js'
import { encodeRedundancyLevel } from './span.js'

// Constructs a ChunkBuilder from a 4104-byte raw shard (8-byte LE span + 4096-byte data).
function chunkFromBytes(bytes: Uint8Array): ChunkBuilder {
  const chunk = new ChunkBuilder(uint64ToNumber(bytes.subarray(0, 8), 'LE'))
  chunk.writer.buffer.set(bytes.subarray(8, 4104))
  chunk.writer.cursor = chunk.writer.buffer.length

  return chunk
}

/**
 * Returns an onIntermediateChunk callback for ChunkSplitter that encodes the
 * redundancy level into bit 7 of span byte 7 whenever the intermediate chunk
 * contains parity refs. Matches Bee's redundancy.EncodeLevel: span[7] = level | 0x80.
 * This allows Bee's joiner to locate parity refs and perform RS reconstruction.
 */
export function makeIntermediateChunkHandler(level: number): (chunk: ChunkBuilder, hasParity: boolean) => void {
  return (chunk, hasParity) => {
    if (hasParity && level > 0) {
      chunk.span = encodeRedundancyLevel(chunk.span, level)
    }
  }
}

/**
 * Returns an onBatch callback for ChunkSplitter that uploads the batch's data chunks and their
 * RS parity chunks via onChunk, and returns the parity entries for the parent tree node.
 */
export function makeErasureBatch(
  level: number,
  encrypted: boolean,
  onChunk: (chunk: ChunkBuilder, key?: Uint8Array, address?: Reference, encryptedData?: Uint8Array) => Promise<void>,
): (batch: ChunkEntry[]) => Promise<ChunkEntry[]> {
  return async (batch: ChunkEntry[]): Promise<ChunkEntry[]> => {
    const parityEntries = level > 0 ? makeParityEntries(batch, level, encrypted) : []

    for (const { chunk, key, address, encryptedData } of [...batch, ...parityEntries]) {
      await onChunk(chunk, key, address, encryptedData)
    }

    return parityEntries
  }
}

function makeParityEntries(batch: ChunkEntry[], level: number, encrypted: boolean): ChunkEntry[] {
  const parityCount = getParities(level, batch.length, encrypted)
  if (parityCount === 0) return []

  const shards = batch.map(entry => (encrypted ? encryptedShard(entry) : entry.chunk.build()))

  return rsEncode(shards, parityCount).map(bytes => {
    const chunk = chunkFromBytes(bytes)

    return { chunk, address: chunk.hash() }
  })
}

function encryptedShard({ encryptedData }: ChunkEntry): Uint8Array {
  if (!encryptedData) throw new Error('Encrypted erasure batch entry has no ciphertext')

  return encryptedData
}
