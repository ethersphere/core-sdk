import { describe, expect, it } from 'vitest'
import { Act } from '../../src/act/act.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const alice = key('alice')
const carol = key('carol')
const content = new Reference(Bytes.concat(Bytes.keccak256(Bytes.fromUtf8('c')), Bytes.keccak256(Bytes.fromUtf8('k'))))

function store() {
  const chunks = new Map<string, Uint8Array>()

  return {
    fetch: async (address: Reference) => chunks.get(address.toHex())!,
    onChunk: async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
  }
}

describe('ACT grant without passing the grantee list', () => {
  it('keeps earlier grantees listed, so a later revoke does not silently drop them', async () => {
    const s = store()
    const granted = await Act.updateGrantees({ ...s, privateKey: publisher, add: [alice.publicKey()] })
    const added = await Act.updateGrantees({
      ...s,
      privateKey: publisher,
      history: granted.history,
      add: [carol.publicKey()],
    })

    expect(
      (await Act.getGrantees({ privateKey: publisher, granteeList: added.granteeList, fetch: s.fetch })).map(k =>
        k.toHex(),
      ),
    ).toEqual([alice.publicKey().toHex(), carol.publicKey().toHex()])

    const revoked = await Act.updateGrantees({
      ...s,
      privateKey: publisher,
      history: added.history,
      revoke: [carol.publicKey()],
    })
    const { reference } = await Act.encryptReference({
      ...s,
      privateKey: publisher,
      reference: content,
      history: revoked.history,
    })

    expect(
      (
        await Act.decryptReference({
          ...s,
          privateKey: alice,
          publisher: publisher.publicKey(),
          reference,
          history: revoked.history,
        })
      ).toHex(),
    ).toBe(content.toHex())
  })
})
