import { describe, expect, it } from 'vitest'
import { Bytes } from '../src/bytes/bytes.js'
import { numberToUint256 } from '../src/bytes/encoding.js'
import { PrivateKey } from '../src/bytes/private-key.js'
import { Span } from '../src/bytes/span.js'
import { Topic } from '../src/bytes/topic.js'
import { makeChunkUnchecked } from '../src/chunk/cac.js'
import { makeSingleOwnerChunk, makeSOCAddress } from '../src/chunk/soc.js'
import {
  findWallSpan,
  makeWallEntry,
  makeWallEntryIdentifier,
  unmarshalWallEntry,
  WALL_PROXIMITY,
  wallAnchor,
} from '../src/chunk/wall.js'

const TOPIC = Topic.fromString('swip-66 mode-3 test wall')
const ANCHOR = 'b57927ef46b0b35ff49f7e404d8f31eb8ea36749172dca3e7f414fa6803b6c88'
const TEST_KEY = new PrivateKey(numberToUint256(1n, 'BE'))
const TEST_KEY_SPAN = 3246n

// Stored on mainnet through Bee 2.8.3, which accepted it as a valid SOC.
const MAINNET_ENTRY = {
  owner: 'ad8b98a5029f6bc138e8b96807f1b15a28d920e6',
  span: 40929n,
  identifier: '370f32d6266f177932c44d4bdd3524c699994d9575f42f6db631f973d05de059',
  address: 'b5798d305a25a57f92daa43ff594b6ab5b60a9754839feec0cb10dd8097392bb',
  data:
    '370f32d6266f177932c44d4bdd3524c699994d9575f42f6db631f973d05de059' +
    'f1b4ee571afe9a8500368b55a840b475ad54771bdb0aaa1d653ba0869ec7ca1337da98480751c787b56a770bd21644414fff16ec770d202d360ed9a4b6d851d41b' +
    'e19f000000000000',
}

// Built by makeWallEntry(TOPIC, TEST_KEY) and stored on mainnet through Bee 2.8.3.
const TEST_KEY_ENTRY =
  '2084d996c73aded06c4a532456ad3e85b72ebae007a8d8f3646696d21a3dd066' +
  'e1f3f8ef72372915d172a7b8f9a73ab09cd08a7ae50093cf482c8cea26000649484d91cfdaaac58b789646e0a8b2ca919039da889ecd18a89a5f12e9829c87021b' +
  'ae0c000000000000'
const TEST_KEY_ENTRY_ADDRESS = 'b57989e6c762755ee2705c4ba9f88140e21d7323cd30a49841552f2cf960be35'

// Also stored on mainnet, with the span field's own (little-endian) bytes hashed into the identifier.
const SPAN_BYTES_IDENTIFIER_ENTRY =
  'e65c18b897ebb2f2bdc4d579c896b23526b4d7e07641f724156107019e8dbe09' +
  '006c4b3dba26b7b7342b0771359b0539aee7d9243998712fca0fb1cb1c9d0fc74c751c1508d31dbf0e2764fce5642e549bad64c3e6beee2308c53fc1e7101fdc1c' +
  '72ab000000000000'

function proximityToAnchor(address: Uint8Array): number {
  const anchor = new Bytes(ANCHOR).toUint8Array()
  let bits = 0

  while (bits < 256 && ((address[bits >> 3]! ^ anchor[bits >> 3]!) & (0x80 >> (bits & 7))) === 0) {
    bits++
  }

  return bits
}

function firstSpanOneBitShort(): bigint {
  const owner = TEST_KEY.publicKey().address()

  for (let span = 0n; ; span++) {
    const address = makeSOCAddress(makeWallEntryIdentifier(TOPIC, span), owner).toUint8Array()

    if (proximityToAnchor(address) === WALL_PROXIMITY - 1) {
      return span
    }
  }
}

function signedEntry(span: bigint, payload: Uint8Array): Uint8Array {
  const chunk = makeChunkUnchecked(new Bytes(payload), Span.fromBigInt(span))

  return makeSingleOwnerChunk(chunk, makeWallEntryIdentifier(TOPIC, span), TEST_KEY).data
}

describe('wallAnchor', () => {
  it('is keccak256 of the topic', () => {
    expect(wallAnchor(TOPIC).toHex()).toBe(ANCHOR)
  })
})

describe('makeWallEntryIdentifier', () => {
  it('is the feed identifier of the topic at the span as a big-endian index', () => {
    expect(makeWallEntryIdentifier(TOPIC, MAINNET_ENTRY.span).toHex()).toBe(MAINNET_ENTRY.identifier)
  })

  it('rejects a negative span', () => {
    expect(() => makeWallEntryIdentifier(TOPIC, -1n)).toThrow(RangeError)
  })

  it('rejects a span above 64 bits', () => {
    expect(() => makeWallEntryIdentifier(TOPIC, 1n << 64n)).toThrow(RangeError)
  })
})

describe('findWallSpan', () => {
  it('finds the span of the mainnet entry from its owner alone', () => {
    expect(findWallSpan(TOPIC, MAINNET_ENTRY.owner)).toBe(MAINNET_ENTRY.span)
  }, 30_000)

  it('returns the start when it already lands on the wall', () => {
    expect(findWallSpan(TOPIC, TEST_KEY.publicKey().address(), TEST_KEY_SPAN)).toBe(TEST_KEY_SPAN)
  })

  it('searches upward from the start', () => {
    const span = findWallSpan(TOPIC, TEST_KEY.publicKey().address(), TEST_KEY_SPAN + 1n)

    expect(span).toBeGreaterThan(TEST_KEY_SPAN)
    expect(() => makeWallEntry(TOPIC, TEST_KEY, span)).not.toThrow()
  }, 30_000)

  it('rejects a negative start', () => {
    expect(() => findWallSpan(TOPIC, TEST_KEY.publicKey().address(), -1n)).toThrow(RangeError)
  })
})

describe('makeWallEntry', () => {
  it('builds a 105-byte entry with the lowest landing span and an empty payload', () => {
    const entry = makeWallEntry(TOPIC, TEST_KEY)

    expect(entry.data.length).toBe(105)
    expect(entry.payload.length).toBe(0)
    expect(entry.span.toBigInt()).toBe(TEST_KEY_SPAN)
    expect(entry.identifier.toHex()).toBe(makeWallEntryIdentifier(TOPIC, TEST_KEY_SPAN).toHex())
    expect(entry.owner.toHex()).toBe(TEST_KEY.publicKey().address().toHex())
    expect(entry.address.toHex().slice(0, WALL_PROXIMITY / 4)).toBe(ANCHOR.slice(0, WALL_PROXIMITY / 4))
  })

  it('builds exactly the entry Bee stored on mainnet for the test key', () => {
    const entry = makeWallEntry(TOPIC, TEST_KEY)

    expect(new Bytes(entry.data).toHex()).toBe(TEST_KEY_ENTRY)
    expect(entry.address.toHex()).toBe(TEST_KEY_ENTRY_ADDRESS)
  })

  it('round-trips through unmarshalWallEntry', () => {
    const entry = makeWallEntry(TOPIC, TEST_KEY)
    const parsed = unmarshalWallEntry(TOPIC, entry.data)

    expect(parsed.address.toHex()).toBe(entry.address.toHex())
    expect(parsed.owner.toHex()).toBe(entry.owner.toHex())
    expect(parsed.span.toBigInt()).toBe(TEST_KEY_SPAN)
  })

  it('is deterministic for the same key and topic', () => {
    expect(new Bytes(makeWallEntry(TOPIC, TEST_KEY).data).toHex()).toBe(
      new Bytes(makeWallEntry(TOPIC, TEST_KEY).data).toHex(),
    )
  })

  it('uses an explicit span that lands on the wall', () => {
    expect(makeWallEntry(TOPIC, TEST_KEY, TEST_KEY_SPAN).address.toHex()).toBe(
      makeWallEntry(TOPIC, TEST_KEY).address.toHex(),
    )
  })

  it('rejects an explicit span that does not land on the wall', () => {
    expect(() => makeWallEntry(TOPIC, TEST_KEY, 0n)).toThrow('does not land on the wall')
  })

  it('rejects a span whose address is one bit short of the wall', () => {
    expect(() => makeWallEntry(TOPIC, TEST_KEY, firstSpanOneBitShort())).toThrow('does not land on the wall')
  }, 30_000)
})

describe('unmarshalWallEntry', () => {
  it('accepts the mainnet entry and recovers its owner and span', () => {
    const entry = unmarshalWallEntry(TOPIC, MAINNET_ENTRY.data)

    expect(entry.owner.toHex()).toBe(MAINNET_ENTRY.owner)
    expect(entry.span.toBigInt()).toBe(MAINNET_ENTRY.span)
    expect(entry.address.toHex()).toBe(MAINNET_ENTRY.address)
    expect(entry.payload.length).toBe(0)
  })

  it('rejects an entry whose identifier hashes the span field bytes as they are', () => {
    expect(() => unmarshalWallEntry(TOPIC, SPAN_BYTES_IDENTIFIER_ENTRY)).toThrow('identifier does not match')
  })

  it('rejects an entry read against another topic', () => {
    expect(() => unmarshalWallEntry(Topic.fromString('another wall'), MAINNET_ENTRY.data)).toThrow(
      'identifier does not match',
    )
  })

  it('rejects a signed entry on the wall that carries a payload', () => {
    expect(() => unmarshalWallEntry(TOPIC, signedEntry(TEST_KEY_SPAN, new Uint8Array([1])))).toThrow('empty payload')
  })

  it('rejects a truncated entry', () => {
    expect(() => unmarshalWallEntry(TOPIC, new Bytes(MAINNET_ENTRY.data).toUint8Array().slice(0, 104))).toThrow(
      'empty payload',
    )
  })

  it('rejects a valid single-owner chunk on the wall identifier that is off the wall', () => {
    expect(() => unmarshalWallEntry(TOPIC, signedEntry(0n, new Uint8Array(0)))).toThrow('is not on the wall')
  })

  it('rejects a signed entry one bit short of the wall', () => {
    expect(() => unmarshalWallEntry(TOPIC, signedEntry(firstSpanOneBitShort(), new Uint8Array(0)))).toThrow(
      'is not on the wall',
    )
  }, 30_000)

  it('rejects an entry with a tampered signature', () => {
    const tampered = new Bytes(MAINNET_ENTRY.data).toUint8Array()
    tampered[40] = tampered[40]! ^ 0xff

    expect(() => unmarshalWallEntry(TOPIC, tampered)).toThrow()
  })
})
