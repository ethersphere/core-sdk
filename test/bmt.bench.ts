import { bench } from 'vitest'
import { calculateChunkAddress } from '../src/chunk/bmt.js'
import { ChunkBuilder } from '../src/chunk/builder.js'
import { Uint8ArrayReader } from '../src/chunk/byte-cursor.js'

function chunkContent(payloadLength: number): Uint8Array {
  const content = new Uint8Array(8 + payloadLength)
  new DataView(content.buffer).setBigUint64(0, BigInt(payloadLength), true)
  content.fill(0x42, 8)

  return content
}

const fullChunk = chunkContent(4096)
const shortChunk = chunkContent(100)
const intermediateChunk = chunkContent(64 * 32)

const builder = new ChunkBuilder(4096n)
builder.writer.write(new Uint8ArrayReader(new Uint8Array(4096).fill(0x42)))

bench('calculateChunkAddress full 4096-byte chunk', () => {
  calculateChunkAddress(fullChunk)
})

bench('calculateChunkAddress short 100-byte chunk', () => {
  calculateChunkAddress(shortChunk)
})

bench('calculateChunkAddress intermediate chunk with 64 references', () => {
  calculateChunkAddress(intermediateChunk)
})

bench('ChunkBuilder.hash full 4096-byte chunk', () => {
  builder.hash()
})
