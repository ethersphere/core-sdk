import { Bytes } from '../bytes/bytes.js'
import { equals } from '../bytes/encoding.js'
import { EthAddress } from '../bytes/eth-address.js'
import { FeedIndex } from '../bytes/feed-index.js'
import { Identifier } from '../bytes/identifier.js'
import { PrivateKey } from '../bytes/private-key.js'
import { Reference } from '../bytes/reference.js'
import { Signature } from '../bytes/signature.js'
import { Span } from '../bytes/span.js'
import { Topic } from '../bytes/topic.js'
import { keccak256 } from '../crypto/keccak.js'
import { calculateChunkAddress } from './bmt.js'
import { makeChunkUnchecked } from './cac.js'
import { makeSingleOwnerChunk, makeSOCAddress, recoverSocOwner, REPLICAS_OWNER } from './soc.js'
import type { SingleOwnerChunk } from './soc.js'

/** Proximity order a wall entry's address must share with the wall's anchor (SWIP-66 `PO_MIN`). */
export const WALL_PROXIMITY = 16

const MAX_UINT64 = (1n << 64n) - 1n
const SPAN_OFFSET = Identifier.LENGTH + Signature.LENGTH
const WALL_ENTRY_LENGTH = SPAN_OFFSET + Span.LENGTH

/** The anchor of the wall named by `topic`: `keccak256(topic)`. */
export function wallAnchor(topic: Topic | Uint8Array | string): Reference {
  return new Reference(keccak256(new Topic(topic).toUint8Array()))
}

/** The identifier of a span-index wall entry: the feed identifier of `topic` at index `span`. */
export function makeWallEntryIdentifier(topic: Topic | Uint8Array | string, span: bigint): Identifier {
  assertUint64(span)

  return new Identifier(
    keccak256(Bytes.concat(new Topic(topic).toUint8Array(), FeedIndex.fromBigInt(span).toUint8Array())),
  )
}

/** The lowest span from `start` at which `owner`'s entry lands on the wall. */
export function findWallSpan(
  topic: Topic | Uint8Array | string,
  owner: EthAddress | Uint8Array | string,
  start = 0n,
): bigint {
  assertUint64(start)
  const wallTopic = new Topic(topic)
  const ownerAddress = new EthAddress(owner)
  const anchor = wallAnchor(wallTopic)

  for (let span = start; span <= MAX_UINT64; span++) {
    if (landsOnWall(makeSOCAddress(makeWallEntryIdentifier(wallTopic, span), ownerAddress), anchor)) {
      return span
    }
  }

  throw new RangeError(`No wall span found from ${start}`)
}

/** Builds a span-index wall entry (SWIP-66 mode 3), mining the lowest landing span unless `span` is given. */
export function makeWallEntry(
  topic: Topic | Uint8Array | string,
  signer: PrivateKey | Uint8Array | string,
  span?: bigint,
): SingleOwnerChunk {
  const wallTopic = new Topic(topic)
  const privateKey = new PrivateKey(signer)
  const owner = privateKey.publicKey().address()
  assertNotReplicasOwner(owner.toUint8Array())
  const entrySpan = span ?? findWallSpan(wallTopic, owner)
  const emptyChunk = makeChunkUnchecked(new Bytes(new Uint8Array(0)), Span.fromBigInt(entrySpan))
  const entry = makeSingleOwnerChunk(emptyChunk, makeWallEntryIdentifier(wallTopic, entrySpan), privateKey)

  if (!landsOnWall(entry.address, wallAnchor(wallTopic))) {
    throw new Error(`Wall entry at span ${entrySpan} does not land on the wall`)
  }

  return entry
}

/** Parses a span-index wall entry for `topic`, throwing unless it is valid and on the wall (SWIP-66 conformance 1-2). */
export function unmarshalWallEntry(topic: Topic | Uint8Array | string, data: Bytes | Uint8Array): SingleOwnerChunk {
  const bytes = new Bytes(data).toUint8Array()

  if (bytes.length !== WALL_ENTRY_LENGTH) {
    throw new Error(`Wall entry must be ${WALL_ENTRY_LENGTH} bytes with an empty payload, got ${bytes.length}`)
  }

  const wallTopic = new Topic(topic)
  const span = Span.fromSlice(bytes, SPAN_OFFSET)
  const identifier = makeWallEntryIdentifier(wallTopic, span.toBigInt())

  if (!identifier.equals(bytes.slice(0, Identifier.LENGTH))) {
    throw new Error(`Wall entry identifier does not match topic ${wallTopic.toHex()} at span ${span.toBigInt()}`)
  }

  const signature = bytes.slice(Identifier.LENGTH, SPAN_OFFSET)
  const owner = recoverSocOwner(
    identifier.toUint8Array(),
    calculateChunkAddress(span.toUint8Array()).toUint8Array(),
    signature,
  )
  assertNotReplicasOwner(owner)
  const address = makeSOCAddress(identifier, owner)

  if (!landsOnWall(address, wallAnchor(wallTopic))) {
    throw new Error(`Wall entry ${address.toHex()} is not on the wall of topic ${wallTopic.toHex()}`)
  }

  return {
    data: bytes,
    identifier,
    signature: new Signature(signature),
    span,
    payload: new Bytes(new Uint8Array(0)),
    address,
    owner: new EthAddress(owner),
  }
}

function landsOnWall(address: Reference, anchor: Reference): boolean {
  return proximity(address.toUint8Array(), anchor.toUint8Array()) >= WALL_PROXIMITY
}

function proximity(one: Uint8Array, other: Uint8Array): number {
  for (let i = 0; i < one.length; i++) {
    const difference = one[i]! ^ other[i]!

    if (difference !== 0) {
      return i * 8 + Math.clz32(difference) - 24
    }
  }

  return one.length * 8
}

// Bee refuses this key's chunks unless they are dispersed replicas, which a wall entry never is.
function assertNotReplicasOwner(owner: Uint8Array): void {
  if (equals(owner, REPLICAS_OWNER)) {
    throw new Error('Wall entry owner must not be the replicas owner')
  }
}

function assertUint64(value: bigint): void {
  if (value < 0n || value > MAX_UINT64) {
    throw new RangeError(`Wall span out of range: ${value}`)
  }
}
