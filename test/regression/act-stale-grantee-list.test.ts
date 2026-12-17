import { describe, expect, it } from 'vitest'
import { Act } from '../../src/act/act.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const alice = key('alice')
const bob = key('bob')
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

describe('ACT revoke with a stale grantee list', () => {
  it('does not give a previously revoked grantee access again', async () => {
    const s = store()
    const granted = await Act.updateGrantees({ ...s, privateKey: publisher, add: [alice.publicKey(), bob.publicKey()] })
    const bobRevoked = await Act.updateGrantees({
      ...s,
      privateKey: publisher,
      history: granted.history,
      granteeList: granted.granteeList,
      revoke: [bob.publicKey()],
    })

    await expect(
      Act.updateGrantees({
        ...s,
        privateKey: publisher,
        history: bobRevoked.history,
        granteeList: granted.granteeList,
        revoke: [alice.publicKey()],
      }),
    ).rejects.toThrow('Grantee list is not the one in the latest ACT history entry')

    const aliceRevoked = await Act.updateGrantees({
      ...s,
      privateKey: publisher,
      history: bobRevoked.history,
      revoke: [alice.publicKey()],
    })
    const { reference } = await Act.encryptReference({
      ...s,
      privateKey: publisher,
      reference: content,
      history: aliceRevoked.history,
    })

    for (const reader of [alice, bob]) {
      await expect(
        Act.decryptReference({
          ...s,
          privateKey: reader,
          publisher: publisher.publicKey(),
          reference,
          history: aliceRevoked.history,
        }),
      ).rejects.toThrow('ACT entry not found for this key')
    }
  })
})
