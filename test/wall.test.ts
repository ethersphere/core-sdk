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
const TEST_KEY_NEXT_SPAN = 49029n
const TEST_KEY_ONE_BIT_SHORT_SPAN = 16320n
const TEST_KEY_TOP_BIT_SPAN = 9223372036854839976n
const REPLICAS_KEY = new PrivateKey(numberToUint256(1n << 248n, 'BE'))
const REPLICAS_KEY_SPAN = 403n

// Stored on mainnet through Bee 2.8.3, which accepted it as a valid SOC.
const MAINNET_ENTRY = {
  owner: 'ad8b98a5029f6bc138e8b96807f1b15a28d920e6',
  span: 40929n,
  identifier: '370f32d6266f177932c44d4bdd3524c699994d9575f42f6db631f973d05de059',
  address: 'b5798d305a25a57f92daa43ff594b6ab5b60a9754839feec0cb10dd8097392bb',
  data: new Bytes(
    '370f32d6266f177932c44d4bdd3524c699994d9575f42f6db631f973d05de059' +
      'f1b4ee571afe9a8500368b55a840b475ad54771bdb0aaa1d653ba0869ec7ca1337da98480751c787b56a770bd21644414fff16ec770d202d360ed9a4b6d851d41b' +
      'e19f000000000000',
  ),
}

// Vectors produced by Bee v2.8.4's pkg/feeds, pkg/cac and pkg/soc for these keys; the first is also stored on mainnet.
const BEE_VECTORS = [
  {
    label: 'private key 1',
    key: 1n,
    owner: '7e5f4552091a69125d5dfcb7b8c2659029395bdf',
    span: 3246n,
    address: 'b57989e6c762755ee2705c4ba9f88140e21d7323cd30a49841552f2cf960be35',
    data:
      '2084d996c73aded06c4a532456ad3e85b72ebae007a8d8f3646696d21a3dd066' +
      'e1f3f8ef72372915d172a7b8f9a73ab09cd08a7ae50093cf482c8cea26000649484d91cfdaaac58b789646e0a8b2ca919039da889ecd18a89a5f12e9829c87021b' +
      'ae0c000000000000',
  },
  {
    label: 'private key 0x1234567890abcdef',
    key: 0x1234567890abcdefn,
    owner: 'ab615a1598370c1f9756290ea874faa4b2185abd',
    span: 15094n,
    address: 'b5794a43defcbde83976ebd752f6b12411ec077dc7bff204fe0d355badd23f3a',
    data:
      '84ac2948d34b108a666aa545e34291272902eae480e920508d3a8a994915c0cc' +
      '7634f1879fafc13dc9f4de982e91823d8b2bca982e8c5e16c19f2748b1b215822f14da610ac01516870280876d5750c7f7328c401cc49fec1556c1db595561421b' +
      'f63a000000000000',
  },
]

// Also stored on mainnet, with the span field's own (little-endian) bytes hashed into the identifier.
const SPAN_BYTES_IDENTIFIER_ENTRY = new Bytes(
  'e65c18b897ebb2f2bdc4d579c896b23526b4d7e07641f724156107019e8dbe09' +
    '006c4b3dba26b7b7342b0771359b0539aee7d9243998712fca0fb1cb1c9d0fc74c751c1508d31dbf0e2764fce5642e549bad64c3e6beee2308c53fc1e7101fdc1c' +
    '72ab000000000000',
)

function proximityToAnchor(address: Uint8Array): number {
  const anchor = new Bytes(ANCHOR).toUint8Array()
  let bits = 0

  while (bits < 256 && ((address[bits >> 3]! ^ anchor[bits >> 3]!) & (0x80 >> (bits & 7))) === 0) {
    bits++
  }

  return bits
}

function signedEntry(span: bigint, payload: Uint8Array, key = TEST_KEY): Uint8Array {
  const chunk = makeChunkUnchecked(new Bytes(payload), Span.fromBigInt(span))

  return makeSingleOwnerChunk(chunk, makeWallEntryIdentifier(TOPIC, span), key).data
}

describe('wallAnchor', () => {
  it('is keccak256 of the topic', () => {
    expect(wallAnchor(TOPIC).toHex()).toBe(ANCHOR)
  })

  it('rejects a topic that is not 32 bytes', () => {
    expect(() => wallAnchor(new Uint8Array(31))).toThrow()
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

  it('searches upward from the start to the next landing span', () => {
    expect(findWallSpan(TOPIC, TEST_KEY.publicKey().address(), TEST_KEY_SPAN + 1n)).toBe(TEST_KEY_NEXT_SPAN)
  }, 30_000)

  it('throws when no span lands between the start and the 64-bit maximum', () => {
    expect(() => findWallSpan(TOPIC, TEST_KEY.publicKey().address(), (1n << 64n) - 1n)).toThrow('No wall span found')
  })

  it('rejects a negative start', () => {
    expect(() => findWallSpan(TOPIC, TEST_KEY.publicKey().address(), -1n)).toThrow(RangeError)
  })

  it('rejects a start above 64 bits', () => {
    expect(() => findWallSpan(TOPIC, TEST_KEY.publicKey().address(), 1n << 64n)).toThrow(RangeError)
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
    expect(proximityToAnchor(entry.address.toUint8Array())).toBeGreaterThanOrEqual(WALL_PROXIMITY)
  })

  it.each(BEE_VECTORS)(
    'builds the same entry as Bee with $label',
    ({ key, span, address, data }) => {
      const entry = makeWallEntry(TOPIC, new PrivateKey(numberToUint256(key, 'BE')))

      expect(entry.span.toBigInt()).toBe(span)
      expect(entry.address.toHex()).toBe(address)
      expect(new Bytes(entry.data).toHex()).toBe(data)
    },
    30_000,
  )

  it('round-trips every field through unmarshalWallEntry', () => {
    const entry = makeWallEntry(TOPIC, TEST_KEY)
    const parsed = unmarshalWallEntry(TOPIC, entry.data)

    expect(new Bytes(parsed.data).toHex()).toBe(new Bytes(entry.data).toHex())
    expect(parsed.identifier.toHex()).toBe(entry.identifier.toHex())
    expect(parsed.signature.toHex()).toBe(entry.signature.toHex())
    expect(parsed.span.toHex()).toBe(entry.span.toHex())
    expect(parsed.payload.length).toBe(0)
    expect(parsed.address.toHex()).toBe(entry.address.toHex())
    expect(parsed.owner.toHex()).toBe(entry.owner.toHex())
  })

  it('round-trips a span with the top bit set', () => {
    const entry = makeWallEntry(TOPIC, TEST_KEY, TEST_KEY_TOP_BIT_SPAN)

    expect(entry.span.toHex()).toBe('a8fa000000000080')
    expect(unmarshalWallEntry(TOPIC, entry.data).span.toBigInt()).toBe(TEST_KEY_TOP_BIT_SPAN)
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
    const owner = TEST_KEY.publicKey().address()
    const address = makeSOCAddress(makeWallEntryIdentifier(TOPIC, TEST_KEY_ONE_BIT_SHORT_SPAN), owner)

    expect(proximityToAnchor(address.toUint8Array())).toBe(WALL_PROXIMITY - 1)
    expect(() => makeWallEntry(TOPIC, TEST_KEY, TEST_KEY_ONE_BIT_SHORT_SPAN)).toThrow('does not land on the wall')
  })

  it('rejects the replicas owner key', () => {
    expect(() => makeWallEntry(TOPIC, REPLICAS_KEY, REPLICAS_KEY_SPAN)).toThrow('replicas owner')
  })
})

describe('unmarshalWallEntry', () => {
  it.each(BEE_VECTORS)('accepts the entry Bee builds with $label', ({ owner, span, address, data }) => {
    const entry = unmarshalWallEntry(TOPIC, new Bytes(data))

    expect(entry.owner.toHex()).toBe(owner)
    expect(entry.span.toBigInt()).toBe(span)
    expect(entry.address.toHex()).toBe(address)
  })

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
    expect(() => unmarshalWallEntry(TOPIC, MAINNET_ENTRY.data.toUint8Array().slice(0, 104))).toThrow('empty payload')
  })

  it('rejects a valid single-owner chunk on the wall identifier that is off the wall', () => {
    expect(() => unmarshalWallEntry(TOPIC, signedEntry(0n, new Uint8Array(0)))).toThrow('is not on the wall')
  })

  it('rejects a signed entry one bit short of the wall', () => {
    expect(() => unmarshalWallEntry(TOPIC, signedEntry(TEST_KEY_ONE_BIT_SHORT_SPAN, new Uint8Array(0)))).toThrow(
      'is not on the wall',
    )
  })

  it('rejects an entry signed with the replicas owner key', () => {
    expect(() => unmarshalWallEntry(TOPIC, signedEntry(REPLICAS_KEY_SPAN, new Uint8Array(0), REPLICAS_KEY))).toThrow(
      'replicas owner',
    )
  })

  it('rejects a signature that recovers another owner', () => {
    const otherRecovery = MAINNET_ENTRY.data.toUint8Array()
    otherRecovery[96] = 28

    expect(() => unmarshalWallEntry(TOPIC, otherRecovery)).toThrow('is not on the wall')
  })
})
