import { Reference } from '../bytes/reference.js'
import { keccak256, SingleBlockKeccak256 } from '../crypto/keccak.js'
import { Bytes } from '../bytes/bytes.js'

const MAX_CHUNK_PAYLOAD_SIZE = 4096
const SEGMENT_SIZE = 32
const SPAN_LENGTH = 8

/**
 * Calculate a Binary Merkle Tree hash for a chunk.
 *
 * The BMT chunk address is the hash of the 8-byte span and the root hash of
 * a binary Merkle tree (BMT) built on the 32-byte segments of the payload.
 *
 * If the payload is less than 4096 bytes, it's treated as if padded with
 * zeros up to 4096 bytes for the purposes of this calculation.
 *
 * @param chunkContent Chunk data, including the span and the payload.
 */
export function calculateChunkAddress(chunkContent: Uint8Array): Reference {
  return calculateChunkAddressFromParts(chunkContent.subarray(0, SPAN_LENGTH), chunkContent.subarray(SPAN_LENGTH))
}

const SEGMENT_COUNT = MAX_CHUNK_PAYLOAD_SIZE / SEGMENT_SIZE
const ZERO_SUBTREE_ROOTS = zeroSubtreeRoots()

function zeroSubtreeRoots(): Uint8Array[] {
  const roots: Uint8Array[] = [new Uint8Array(SEGMENT_SIZE)]
  for (let width = 1; width < SEGMENT_COUNT; width *= 2) {
    const previous = roots[roots.length - 1]!
    roots.push(keccak256(Bytes.concat(previous, previous)))
  }

  return roots
}

export function calculateChunkAddressFromParts(span: Uint8Array, payload: Uint8Array): Reference {
  if (payload.length > MAX_CHUNK_PAYLOAD_SIZE) {
    throw new Error(`payload size ${payload.length} exceeds maximum chunk payload size ${MAX_CHUNK_PAYLOAD_SIZE}`)
  }

  const buffer = new Uint8Array(SPAN_LENGTH + MAX_CHUNK_PAYLOAD_SIZE)
  const hasher = new SingleBlockKeccak256()
  hashBmtRootInPlace(buffer.subarray(SPAN_LENGTH), payload, hasher)

  const spanOffset = SPAN_LENGTH - span.length
  buffer.set(span, spanOffset)
  const address = new Uint8Array(SEGMENT_SIZE)
  hasher.hash(buffer, spanOffset, span.length + SEGMENT_SIZE, address, 0)

  return new Reference(address)
}

function hashBmtRootInPlace(tree: Uint8Array, payload: Uint8Array, hasher: SingleBlockKeccak256): void {
  let usedLength = payload.length
  while (usedLength > 0 && payload[usedLength - 1] === 0) usedLength--
  if (usedLength === 0) {
    tree.set(ZERO_SUBTREE_ROOTS[ZERO_SUBTREE_ROOTS.length - 1]!)
    return
  }

  tree.set(payload.subarray(0, usedLength))
  let usedSegments = Math.ceil(usedLength / SEGMENT_SIZE)

  for (let height = 0, width = SEGMENT_COUNT; width > 1; height++, width /= 2) {
    if (usedSegments % 2 === 1) {
      tree.set(ZERO_SUBTREE_ROOTS[height]!, usedSegments * SEGMENT_SIZE)
    }
    usedSegments = Math.ceil(usedSegments / 2)
    for (let i = 0; i < usedSegments; i++) {
      hasher.hash(tree, i * 2 * SEGMENT_SIZE, 2 * SEGMENT_SIZE, tree, i * SEGMENT_SIZE)
    }
  }
}
