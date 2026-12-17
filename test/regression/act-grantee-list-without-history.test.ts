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
const carol = key('carol')

function store() {
  const chunks = new Map<string, Uint8Array>()

  return {
    fetch: async (address: Reference) => chunks.get(address.toHex())!,
    onChunk: async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
  }
}

describe('ACT grantee list passed without its history', () => {
  it('is rejected instead of listing grantees that the new ACT does not hold', async () => {
    const s = store()
    const first = await Act.updateGrantees({ ...s, privateKey: publisher, add: [alice.publicKey(), bob.publicKey()] })

    await expect(
      Act.updateGrantees({ ...s, privateKey: publisher, granteeList: first.granteeList, add: [carol.publicKey()] }),
    ).rejects.toThrow('Act.updateGrantees: granteeList needs the history it belongs to')
  })
})
