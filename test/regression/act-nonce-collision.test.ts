import { describe, expect, it } from 'vitest'
import { AccessTable } from '../../src/act/access-table.js'
import { actWithSources } from '../../src/act/act.js'
import { ActHistory } from '../../src/act/history.js'
import { accessKeyWrapKey, contentReferenceKey, lookupKey, sharedSecret, transcrypt } from '../../src/act/keys.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'
import { ChunkJoiner } from '../../src/chunk/joiner.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const alice = key('alice')
const carol = key('carol')
const secret = new Reference(
  Bytes.concat(Bytes.keccak256(Bytes.fromUtf8('secret')), Bytes.keccak256(Bytes.fromUtf8('key'))),
)
const frozen = actWithSources({ now: () => 1_765_280_000_000 })

function store() {
  const chunks = new Map<string, Uint8Array>()

  return {
    fetch: async (address: Reference) => chunks.get(address.toHex())!,
    onChunk: async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
  }
}

async function latestAct(fetch: (address: Reference) => Promise<Uint8Array>, history: Reference) {
  const entry = (await (await ActHistory.load(history, fetch)).lookup(0x7fffffffffffffffn))!
  const json = JSON.parse(new TextDecoder().decode(await ChunkJoiner.collect(entry.reference, fetch)))
  const rows = new Map<string, string>(
    Object.entries(json.entries).map(([k, v]) => [k, (v as { reference: string }).reference]),
  )

  return {
    table: AccessTable.parse(new TextEncoder().encode(JSON.stringify(json))),
    rows,
    nonce: BigInt(entry.metadata.actnonce!),
  }
}

describe('ACT nonce collision across histories', () => {
  it('does not let a grantee of one ACT derive the access key of another ACT minted in the same clock tick', async () => {
    const s = store()
    const a = await frozen.updateGrantees({ ...s, privateKey: publisher, add: [alice.publicKey()] })
    const b = await frozen.updateGrantees({ ...s, privateKey: publisher, add: [carol.publicKey()] })
    const published = await frozen.encryptReference({
      ...s,
      privateKey: publisher,
      reference: secret,
      history: b.history,
    })
    const actA = await latestAct(s.fetch, a.history)
    const actB = await latestAct(s.fetch, b.history)

    const aliceSecret = sharedSecret(alice, publisher.publicKey())
    const accessKeyA = transcrypt(accessKeyWrapKey(aliceSecret, actA.nonce), actA.table.get(lookupKey(aliceSecret))!)
    const publisherLookup = [...actA.rows.keys()].find(k => actB.rows.has(k))!
    const rowA = new Bytes(actA.rows.get(publisherLookup)!).toUint8Array()
    const rowB = new Bytes(actB.rows.get(publisherLookup)!).toUint8Array()
    const guessedAccessKeyB = rowA.map((byte, i) => byte ^ rowB[i]! ^ accessKeyA[i]!)
    const guessed = transcrypt(
      contentReferenceKey(guessedAccessKeyB, published.reference.nonce!),
      published.reference.body,
    )

    expect(actA.nonce).not.toBe(actB.nonce)
    expect(new Reference(guessed).toHex()).not.toBe(secret.toHex())
  })
})
