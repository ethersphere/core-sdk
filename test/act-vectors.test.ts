import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { AccessTable } from '../src/act/access-table.js'
import { Act, actWithSources } from '../src/act/act.js'
import { ActReference } from '../src/act/act-reference.js'
import { deserializeGranteeList, serializeGranteeList } from '../src/act/grantee-list.js'
import { ActHistory } from '../src/act/history.js'
import {
  accessKeyWrapKey,
  contentReferenceKey,
  granteeListKey,
  lookupKey,
  sharedSecret,
  transcrypt,
} from '../src/act/keys.js'
import { hexToUint8Array, uint8ArrayToHex } from '../src/bytes/encoding.js'
import { PrivateKey } from '../src/bytes/private-key.js'
import { PublicKey } from '../src/bytes/public-key.js'
import { Reference } from '../src/bytes/reference.js'
import { ChunkSplitter, SplitChunk } from '../src/chunk/chunk-splitter.js'

const vectors = JSON.parse(readFileSync(new URL('./vectors/act/act-vectors.json', import.meta.url), 'utf8'))
const publisher = new PrivateKey(vectors.publisher.privateKey)
const publisherKey = new PublicKey(vectors.publisher.publicKey)
const actNonce = BigInt(vectors.actNonce)
const refs = vectors.references
const scenario = vectors.scenario
const legacy = scenario.legacy
const [grant, upload1, revoke, upload2] = scenario.steps
const alice = new PrivateKey(scenario.alice)
const bob = new PrivateKey(scenario.bob)
const carol = new PrivateKey(scenario.carol)

function beeFetch(chunks: Record<string, string>) {
  return async (address: Reference) => {
    const data = chunks[address.toHex()]

    if (!data) {
      throw new Error(`missing chunk ${address.toHex()}`)
    }

    return hexToUint8Array(data)
  }
}

function memoryStore(initial: Record<string, string> = {}) {
  const chunks: Record<string, string> = { ...initial }

  return {
    chunks,
    fetch: beeFetch(chunks),
    onChunk: async (chunk: SplitChunk) => {
      chunks[chunk.address.toHex()] = uint8ArrayToHex(chunk.data)
    },
  }
}

const fetch = beeFetch(scenario.chunks)

describe('ACT key derivation matches Bee', () => {
  it('derives the publisher self secret', () => {
    expect(uint8ArrayToHex(sharedSecret(publisher, publisherKey))).toBe(vectors.publisher.selfSharedX)
  })

  for (const session of vectors.sessions) {
    it(`derives keys for grantee ${session.publicKey.slice(0, 8)} from either side`, () => {
      const grantee = new PrivateKey(session.privateKey)
      const fromGrantee = sharedSecret(grantee, publisherKey)
      const fromPublisher = sharedSecret(publisher, new PublicKey(session.publicKey))
      const nonce = hexToUint8Array(vectors.granteeListNonce)

      expect(uint8ArrayToHex(fromGrantee)).toBe(session.sharedX)
      expect(uint8ArrayToHex(fromPublisher)).toBe(session.sharedX)
      expect(uint8ArrayToHex(lookupKey(fromGrantee))).toBe(session.lookupKey)
      expect(uint8ArrayToHex(accessKeyWrapKey(fromGrantee, actNonce))).toBe(session.wrapKey)
      expect(uint8ArrayToHex(accessKeyWrapKey(fromGrantee, 0n))).toBe(session.legacyWrapKey)
      expect(uint8ArrayToHex(granteeListKey(fromGrantee, nonce))).toBe(session.granteeListKey)
      expect(uint8ArrayToHex(granteeListKey(fromGrantee, null))).toBe(session.legacyWrapKey)
    })
  }

  it('hashes a shared secret with a leading zero byte as 31 bytes, like Bee', () => {
    expect(vectors.sessions.some((session: { sharedX: string }) => session.sharedX.length === 62)).toBe(true)
  })

  it('wraps the access key with and without a nonce', () => {
    const secret = sharedSecret(publisher, new PublicKey(vectors.sessions[0].publicKey))
    const accessKey = hexToUint8Array(refs.accessKey)

    expect(uint8ArrayToHex(transcrypt(accessKeyWrapKey(secret, actNonce), accessKey))).toBe(refs.aliceAccessKeyRow)
    expect(uint8ArrayToHex(transcrypt(accessKeyWrapKey(secret, 0n), accessKey))).toBe(refs.aliceLegacyKeyRow)
  })

  it('encrypts content references in every format', () => {
    const accessKey = hexToUint8Array(refs.accessKey)
    const nonce = hexToUint8Array(refs.nonce)
    const contentKey = contentReferenceKey(accessKey, nonce)

    expect(uint8ArrayToHex(contentKey)).toBe(refs.contentKey)
    expect(ActReference.seal(transcrypt(contentKey, hexToUint8Array(refs.plain64)), nonce).toHex()).toBe(refs.sealed)
    expect(uint8ArrayToHex(transcrypt(accessKey, hexToUint8Array(refs.plain64)))).toBe(refs.legacy64)
    expect(uint8ArrayToHex(transcrypt(accessKey, hexToUint8Array(refs.plain32)))).toBe(refs.legacy32)
  })

  it('encrypts the grantee list reference in both formats', () => {
    const secret = sharedSecret(publisher, publisherKey)
    const nonce = hexToUint8Array(vectors.granteeListNonce)
    const plain = hexToUint8Array(refs.plain64)

    expect(ActReference.seal(transcrypt(granteeListKey(secret, nonce), plain), nonce).toHex()).toBe(
      refs.granteeListSealed,
    )
    expect(uint8ArrayToHex(transcrypt(granteeListKey(secret, null), plain))).toBe(refs.granteeListLegacy)
  })
})

describe('ACT structures match Bee', () => {
  it('serializes the ACT as the same simple manifest with the same address', async () => {
    const table = AccessTable.empty()
    const accessKey = hexToUint8Array(refs.accessKey)

    for (const key of vectors.actTable.granteePublicKeys) {
      const secret = sharedSecret(publisher, new PublicKey(key))
      table.put(lookupKey(secret), transcrypt(accessKeyWrapKey(secret, actNonce), accessKey))
    }

    const data = table.serialize()

    expect(new TextDecoder().decode(data)).toBe(vectors.actTable.data)
    expect((await ChunkSplitter.split(data)).toHex()).toBe(vectors.actTable.address)
  })

  it('parses a Bee ACT and serializes it back unchanged', () => {
    const data = new TextEncoder().encode(vectors.actTable.data)

    expect(AccessTable.parse(data).serialize()).toEqual(data)
  })

  it('serializes the grantee list as uncompressed keys', () => {
    const keys = vectors.granteeList.publicKeys.map((key: string) => new PublicKey(key))

    expect(uint8ArrayToHex(serializeGranteeList(keys))).toBe(vectors.granteeList.data)
    expect(deserializeGranteeList(hexToUint8Array(vectors.granteeList.data)).map(key => key.toHex())).toEqual(
      vectors.granteeList.publicKeys,
    )
  })

  it('builds the same history manifest as Bee, whatever the metadata key order', async () => {
    for (const order of ['as given', 'reversed']) {
      const history = ActHistory.empty()

      for (const entry of vectors.history.entries) {
        const metadata = Object.entries(entry.metadata as Record<string, string>)
        await history.add(
          BigInt(entry.timestamp),
          new Reference(entry.reference),
          Object.fromEntries(order === 'reversed' ? metadata.reverse() : metadata),
        )
      }

      expect((await history.save(async () => {})).toHex(), order).toBe(vectors.history.address)
    }
  })

  it('looks up Bee history entries by timestamp', async () => {
    const store = memoryStore()
    const history = ActHistory.empty()

    for (const entry of vectors.history.entries) {
      await history.add(BigInt(entry.timestamp), new Reference(entry.reference), entry.metadata)
    }
    const loaded = await ActHistory.load(await history.save(store.onChunk), store.fetch)
    const [first, second, third] = vectors.history.entries

    expect((await loaded.lookup(BigInt(first.timestamp)))?.reference.toHex()).toBe(first.reference)
    expect((await loaded.lookup(BigInt(second.timestamp) - 1n))?.reference.toHex()).toBe(first.reference)
    expect((await loaded.lookup(BigInt(second.timestamp)))?.metadata).toEqual(second.metadata)
    expect(await loaded.lookup(BigInt(first.timestamp) - 1n)).toBeNull()
    expect(await loaded.latestTimestamp()).toBe(BigInt(third.timestamp))
  })
})

describe('Act reads what Bee wrote', () => {
  it('decrypts the uploads as publisher and grantees', async () => {
    const at = (step: { timestamp: number }) => step.timestamp

    for (const reader of [publisher, alice, bob]) {
      const options = { privateKey: reader, publisher: publisherKey, history: revoke.history, fetch }

      expect(
        (await Act.decryptReference({ ...options, reference: upload1.reference, timestamp: at(upload1) })).toHex(),
      ).toBe(upload1.plain)
    }

    for (const reader of [publisher, alice]) {
      const options = { privateKey: reader, publisher: publisherKey, history: revoke.history, fetch }

      expect((await Act.decryptReference({ ...options, reference: upload2.reference })).toHex()).toBe(upload2.plain)
    }
  })

  it('denies a revoked grantee the latest ACT', async () => {
    await expect(
      Act.decryptReference({
        privateKey: bob,
        publisher: publisherKey,
        history: revoke.history,
        reference: upload2.reference,
        fetch,
      }),
    ).rejects.toThrow('ACT entry not found for this key')
  })

  it('rejects a timestamp before the first history entry', async () => {
    await expect(
      Act.decryptReference({
        privateKey: alice,
        publisher: publisherKey,
        history: revoke.history,
        reference: upload1.reference,
        timestamp: grant.timestamp - 1,
        fetch,
      }),
    ).rejects.toThrow(`ACT history has no entry at or before ${grant.timestamp - 1}`)
  })

  it('reads the grantee lists', async () => {
    const granteeKeys = async (granteeList: string) =>
      (await Act.getGrantees({ privateKey: publisher, granteeList, fetch })).map(key => key.toHex())

    expect(await granteeKeys(grant.granteeList)).toEqual(grant.add)
    expect(await granteeKeys(revoke.granteeList)).toEqual([alice.publicKey().toHex()])
  })

  it('reads legacy references and grantee lists', async () => {
    const options = { publisher: publisherKey, history: legacy.history, fetch }

    for (const reader of [publisher, alice]) {
      expect(
        (await Act.decryptReference({ ...options, privateKey: reader, reference: legacy.reference64 })).toHex(),
      ).toBe(legacy.plain64)
      expect(
        (await Act.decryptReference({ ...options, privateKey: reader, reference: legacy.reference32 })).toHex(),
      ).toBe(legacy.plain32)
    }
    expect(
      (await Act.getGrantees({ privateKey: publisher, granteeList: legacy.granteeList, fetch })).map(key =>
        key.toHex(),
      ),
    ).toEqual([alice.publicKey().toHex()])
  })

  it('reads a legacy ACT that Bee migrated to a nonced one', async () => {
    const history = await ActHistory.load(new Reference(legacy.migratedHistory), fetch)
    const options = { publisher: publisherKey, history: legacy.migratedHistory, fetch }

    expect((await history.lookup(BigInt(legacy.migratedAt)))?.metadata.actnonce).toBe(legacy.migratedActNonce)
    expect(
      (
        await Act.decryptReference({
          ...options,
          privateKey: alice,
          reference: legacy.reference64,
          timestamp: legacy.timestamp,
        })
      ).toHex(),
    ).toBe(legacy.plain64)
    expect(
      (await Act.getGrantees({ privateKey: publisher, granteeList: legacy.migratedGranteeList, fetch })).map(key =>
        key.toHex(),
      ),
    ).toEqual([alice.publicKey().toHex(), carol.publicKey().toHex()])
  })

  it('encrypts new references on a Bee history for its grantees', async () => {
    const plain = new Reference(upload1.plain)
    const { reference, history, timestamp } = await Act.encryptReference({
      privateKey: publisher,
      reference: plain,
      history: legacy.migratedHistory,
      fetch,
    })

    expect(history.toHex()).toBe(legacy.migratedHistory)
    expect(timestamp).toBe(BigInt(legacy.migratedAt))

    for (const reader of [alice, carol]) {
      expect(
        (
          await Act.decryptReference({ privateKey: reader, publisher: publisherKey, history, reference, fetch })
        ).toHex(),
      ).toBe(upload1.plain)
    }
  })
})

describe('Act updates what Bee wrote', () => {
  it('takes the grantee list from a Bee history when none is given', async () => {
    const store = memoryStore(scenario.chunks)
    const updated = await Act.updateGrantees({
      privateKey: publisher,
      history: revoke.history,
      add: [carol.publicKey()],
      fetch: store.fetch,
      onChunk: store.onChunk,
    })
    const { reference } = await Act.encryptReference({
      privateKey: publisher,
      reference: new Reference(upload2.plain),
      history: updated.history,
      fetch: store.fetch,
    })
    const options = { publisher: publisherKey, history: updated.history, reference, fetch: store.fetch }

    expect(
      (await Act.getGrantees({ privateKey: publisher, history: updated.history, fetch: store.fetch })).map(key =>
        key.toHex(),
      ),
    ).toEqual([alice.publicKey().toHex(), carol.publicKey().toHex()])

    for (const reader of [alice, carol]) {
      expect((await Act.decryptReference({ ...options, privateKey: reader })).toHex()).toBe(upload2.plain)
    }
    await expect(Act.decryptReference({ ...options, privateKey: bob })).rejects.toThrow(
      'ACT entry not found for this key',
    )
  })

  it('accepts the grantee list Bee returned and rejects an older one', async () => {
    const store = memoryStore(scenario.chunks)
    const options = { privateKey: publisher, history: revoke.history, fetch: store.fetch, onChunk: store.onChunk }

    await expect(
      Act.updateGrantees({ ...options, granteeList: grant.granteeList, revoke: [alice.publicKey()] }),
    ).rejects.toThrow('Grantee list is not the one in the latest ACT history entry')
    const updated = await Act.updateGrantees({ ...options, granteeList: revoke.granteeList, add: [carol.publicKey()] })

    expect(
      (await Act.getGrantees({ privateKey: publisher, history: updated.history, fetch: store.fetch })).map(key =>
        key.toHex(),
      ),
    ).toEqual([alice.publicKey().toHex(), carol.publicKey().toHex()])
  })

  it('replaces the grantees of a Bee history with reset', async () => {
    const store = memoryStore(scenario.chunks)
    const reset = await Act.updateGrantees({
      privateKey: publisher,
      history: revoke.history,
      reset: [carol.publicKey()],
      fetch: store.fetch,
      onChunk: store.onChunk,
    })
    const { reference } = await Act.encryptReference({
      privateKey: publisher,
      reference: new Reference(upload2.plain),
      history: reset.history,
      fetch: store.fetch,
    })
    const options = { publisher: publisherKey, history: reset.history, reference, fetch: store.fetch }

    expect((await Act.decryptReference({ ...options, privateKey: carol })).toHex()).toBe(upload2.plain)
    await expect(Act.decryptReference({ ...options, privateKey: alice })).rejects.toThrow(
      'ACT entry not found for this key',
    )
  })

  it('lists the grantees of Bee histories', async () => {
    const list = async (history: string) =>
      (await Act.getGrantees({ privateKey: publisher, history, fetch })).map(key => key.toHex())

    expect(await list(grant.history)).toEqual(grant.add)
    expect(await list(revoke.history)).toEqual([alice.publicKey().toHex()])
    expect(await list(legacy.migratedHistory)).toEqual([alice.publicKey().toHex(), carol.publicKey().toHex()])
  })
})

describe('client vectors checked by Bee', () => {
  const client = JSON.parse(readFileSync(new URL('./vectors/act/client-vectors.json', import.meta.url), 'utf8'))
  const clientFetch = beeFetch(client.chunks)

  it('decrypts the stored client references', async () => {
    const options = { publisher: publisherKey, history: client.history, fetch: clientFetch }

    expect(
      (
        await Act.decryptReference({
          ...options,
          privateKey: bob,
          reference: client.reference1,
          timestamp: client.uploadedAt,
        })
      ).toHex(),
    ).toBe(client.plain1)
    expect((await Act.decryptReference({ ...options, privateKey: alice, reference: client.reference2 })).toHex()).toBe(
      client.plain2,
    )
  })
})

describe.skipIf(!process.env.ACT_CLIENT_VECTORS_OUT)('client vectors for Bee', () => {
  it('writes a grant, upload, revoke and upload built by Act', async () => {
    const { writeFileSync } = await import('node:fs')
    const store = memoryStore()
    let clock = 1_765_290_000_000
    const io = { fetch: store.fetch, onChunk: store.onChunk }
    const act = actWithSources({ now: () => clock })
    const content1 = new Reference(upload1.plain)
    const content2 = new Reference(upload2.plain)

    const granted = await act.updateGrantees({
      ...io,
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })
    clock += 100_000
    const first = await act.encryptReference({
      ...io,
      privateKey: publisher,
      reference: content1,
      history: granted.history,
    })
    const uploadedAt = Number(first.timestamp)
    clock += 100_000
    const revoked = await act.updateGrantees({
      ...io,
      privateKey: publisher,
      history: granted.history,
      granteeList: granted.granteeList,
      revoke: [bob.publicKey()],
    })
    const second = await act.encryptReference({
      ...io,
      privateKey: publisher,
      reference: content2,
      history: revoked.history,
    })

    writeFileSync(
      process.env.ACT_CLIENT_VECTORS_OUT!,
      `${JSON.stringify(
        {
          publisher: vectors.publisher.privateKey,
          alice: scenario.alice,
          bob: scenario.bob,
          carol: scenario.carol,
          uploadedAt,
          history: revoked.history.toHex(),
          granteeList: revoked.granteeList.toHex(),
          reference1: first.reference.toHex(),
          plain1: content1.toHex(),
          reference2: second.reference.toHex(),
          plain2: content2.toHex(),
          chunks: store.chunks,
        },
        null,
        2,
      )}\n`,
    )
  })
})
