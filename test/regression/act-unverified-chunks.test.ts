import { describe, expect, it } from 'vitest'
import { Act, actWithSources } from '../../src/act/act.js'
import { ActHistory } from '../../src/act/history.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'
import { SplitChunk } from '../../src/chunk/chunk-splitter.js'
import { ChunkJoiner } from '../../src/chunk/joiner.js'
import { MantarayNode } from '../../src/mantaray/node.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const alice = key('alice')
const bob = key('bob')
const content = new Reference(Bytes.concat(Bytes.keccak256(Bytes.fromUtf8('c')), Bytes.keccak256(Bytes.fromUtf8('k'))))

function store() {
  const chunks = new Map<string, Uint8Array>()

  return {
    chunks,
    fetch: async (address: Reference) => chunks.get(address.toHex())!,
    onChunk: async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
  }
}

describe('ACT chunks served by an untrusted node', () => {
  it('rejects a rolled-back history root instead of encrypting with the revoked access key', async () => {
    const s = store()
    let clock = 1_765_280_000_000
    const act = actWithSources({ now: () => clock })
    const granted = await act.updateGrantees({
      ...s,
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })
    clock += 60_000
    const revoked = await act.updateGrantees({
      ...s,
      privateKey: publisher,
      history: granted.history,
      granteeList: granted.granteeList,
      revoke: [bob.publicKey()],
    })
    const rollback = async (address: Reference) =>
      address.equals(revoked.history) ? s.chunks.get(granted.history.toHex())! : s.fetch(address)

    await expect(
      act.encryptReference({
        privateKey: publisher,
        reference: content,
        history: revoked.history,
        fetch: rollback,
      }),
    ).rejects.toThrow(`Chunk integrity check failed: ${revoked.history.toHex()}`)
  })

  it('rejects a tampered history node below the root', async () => {
    const s = store()
    const act = actWithSources({ now: () => 1_765_280_000_000 })
    const granted = await act.updateGrantees({ ...s, privateKey: publisher, add: [alice.publicKey()] })
    const regranted = await act.updateGrantees({
      ...s,
      privateKey: publisher,
      history: granted.history,
      add: [bob.publicKey()],
    })
    const { reference } = await act.encryptReference({
      ...s,
      privateKey: publisher,
      reference: content,
      history: regranted.history,
    })
    const root = MantarayNode.unmarshalFromData(
      await ChunkJoiner.collect(regranted.history, s.fetch),
      regranted.history.toUint8Array(),
    )
    const child = new Reference([...root.forks.values()][0]!.node.selfAddress!)
    const tampered = s.chunks.get(child.toHex())!.slice()
    tampered[tampered.length - 1]! ^= 1

    await expect(
      Act.decryptReference({
        privateKey: alice,
        publisher: publisher.publicKey(),
        reference,
        history: regranted.history,
        fetch: async address => (address.equals(child) ? tampered : s.fetch(address)),
      }),
    ).rejects.toThrow(`Chunk integrity check failed: ${child.toHex()}`)
  })
})
