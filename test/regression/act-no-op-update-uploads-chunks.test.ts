import { describe, expect, it } from 'vitest'
import { Act } from '../../src/act/act.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const alice = key('alice')

describe('ACT update that changes nothing', () => {
  it('uploads no chunks before failing with NOTHING_TO_UPDATE', async () => {
    const chunks = new Map<string, Uint8Array>()
    const fetch = async (address: Reference) => chunks.get(address.toHex())!
    const uploaded: SplitChunk[] = []
    const onChunk = async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
      uploaded.push(chunk)
    }
    const { history } = await Act.updateGrantees({ privateKey: publisher, add: [alice.publicKey()], fetch, onChunk })
    uploaded.length = 0

    await expect(
      Act.updateGrantees({ privateKey: publisher, history, add: [], revoke: [], fetch, onChunk }),
    ).rejects.toMatchObject({ code: 'NOTHING_TO_UPDATE' })
    expect(uploaded).toEqual([])
  })
})
