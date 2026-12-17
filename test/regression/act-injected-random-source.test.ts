import { describe, expect, it } from 'vitest'
import { AccessTable } from '../../src/act/access-table.js'
import { Act } from '../../src/act/act.js'
import { ActHistory, LATEST_TIMESTAMP } from '../../src/act/history.js'
import { accessKeyWrapKey, lookupKey, sharedSecret, transcrypt } from '../../src/act/keys.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'
import { ChunkJoiner } from '../../src/chunk/joiner.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const alice = key('alice')

function store() {
  const chunks = new Map<string, Uint8Array>()

  return {
    fetch: async (address: Reference) => chunks.get(address.toHex())!,
    onChunk: async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
  }
}

describe('ACT random source passed to the public API', () => {
  it('is ignored, so a weak source cannot become the access key', async () => {
    const s = store()
    const weak = { random: (length: number) => new Uint8Array(length).fill(7), now: () => 0 }
    const { history } = await Act.updateGrantees({
      ...s,
      ...weak,
      privateKey: publisher,
      add: [alice.publicKey()],
    } as never)
    const entry = (await (await ActHistory.load(history, s.fetch)).lookup(LATEST_TIMESTAMP))!
    const table = AccessTable.parse(await ChunkJoiner.collect(entry.reference, s.fetch))
    const secret = sharedSecret(alice, publisher.publicKey())
    const nonce = BigInt(entry.metadata.actnonce!)
    const accessKey = transcrypt(accessKeyWrapKey(secret, nonce), table.get(lookupKey(secret))!)

    expect(nonce).not.toBe(0x0707070707070707n)
    expect(entry.timestamp).toBeGreaterThan(0n)
    expect(accessKey).not.toEqual(new Uint8Array(32).fill(7))
  })
})
