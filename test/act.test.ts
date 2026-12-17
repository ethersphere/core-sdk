import { describe, expect, it } from 'vitest'
import { AccessTable } from '../src/act/access-table.js'
import { Act, ActChunkFetcher, ActChunkSink, actWithSources } from '../src/act/act.js'
import { ActError, ActErrorCode } from '../src/act/act-error.js'
import { ActReference } from '../src/act/act-reference.js'
import {
  addGrantees,
  dedupe,
  deserializeGranteeList,
  removeGrantees,
  serializeGranteeList,
} from '../src/act/grantee-list.js'
import { ActHistory } from '../src/act/history.js'
import { accessKeyWrapKey, granteeListKey, lookupKey, sharedSecret, transcrypt } from '../src/act/keys.js'
import { Bytes } from '../src/bytes/bytes.js'
import { PrivateKey } from '../src/bytes/private-key.js'
import { PublicKey } from '../src/bytes/public-key.js'
import { Reference } from '../src/bytes/reference.js'
import { ChunkSplitter, SplitChunk } from '../src/chunk/chunk-splitter.js'
import { ChunkJoiner } from '../src/chunk/joiner.js'
import { MantarayNode } from '../src/mantaray/node.js'

const START_MS = 1_765_280_000_000

function key(seed: string): PrivateKey {
  return new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
}

const publisher = key('publisher')
const alice = key('alice')
const bob = key('bob')
const carol = key('carol')
const OFF_CURVE_KEY = new PublicKey(new Uint8Array(64).fill(1))

function content(seed: string): Reference {
  return new Reference(
    Bytes.concat(Bytes.keccak256(Bytes.fromUtf8(seed)), Bytes.keccak256(Bytes.fromUtf8(`${seed}/key`))),
  )
}

function setup() {
  const chunks = new Map<string, Uint8Array>()
  let counter = 0
  let clock = START_MS

  return {
    chunks,
    fetch: async (address: Reference) => {
      const data = chunks.get(address.toHex())

      if (!data) {
        throw new Error(`missing chunk ${address.toHex()}`)
      }

      return data
    },
    onChunk: async (chunk: SplitChunk) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
    random: (length: number) =>
      Bytes.keccak256(Bytes.fromUtf8(`random ${counter++}`))
        .toUint8Array()
        .slice(0, length),
    now: () => clock,
    setClock: (ms: number) => {
      clock = ms
    },
  }
}

type Env = ReturnType<typeof setup>

function randomNonce(counter: number): string {
  const bytes = Bytes.keccak256(Bytes.fromUtf8(`random ${counter}`)).toUint8Array()

  return new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(0).toString()
}

function io(env: Env) {
  return { fetch: env.fetch, onChunk: env.onChunk }
}

function act(env: Env, random = env.random) {
  return actWithSources({ random, now: env.now })
}

async function read(env: Env, reader: PrivateKey, history: Reference, reference: ActReference, timestamp?: number) {
  return Act.decryptReference({
    privateKey: reader,
    publisher: publisher.publicKey(),
    history,
    reference,
    fetch: env.fetch,
    ...(timestamp === undefined ? {} : { timestamp }),
  })
}

async function latestEntry(env: Env, history: Reference) {
  return (await (await ActHistory.load(history, env.fetch)).lookup(0x7fffffffffffffffn))!
}

async function sealedGranteeList(env: Env, keys: PublicKey[], legacy = false): Promise<ActReference> {
  const reference = (
    await ChunkSplitter.split(serializeGranteeList(keys), { encrypted: true, onChunk: env.onChunk })
  ).toUint8Array()
  const secret = sharedSecret(publisher, publisher.publicKey())

  if (legacy) {
    return new ActReference(transcrypt(granteeListKey(secret, null), reference))
  }
  const nonce = env.random(16)

  return ActReference.seal(transcrypt(granteeListKey(secret, nonce), reference), nonce)
}

interface HandmadeHistory {
  rows: PublicKey[]
  list: PublicKey[] | null
  actNonce?: bigint
  legacyList?: boolean
}

async function handmadeHistory(env: Env, { rows, list, actNonce = 1n, legacyList = false }: HandmadeHistory) {
  const table = AccessTable.empty()
  const accessKey = env.random(32)

  for (const party of [publisher.publicKey(), ...rows]) {
    const secret = sharedSecret(publisher, party)
    table.put(lookupKey(secret), transcrypt(accessKeyWrapKey(secret, actNonce), accessKey))
  }
  const metadata: Record<string, string> = actNonce === 0n ? {} : { actnonce: actNonce.toString() }

  if (list) {
    metadata.encryptedglref = (await sealedGranteeList(env, list, legacyList)).toHex()
  }
  const history = ActHistory.empty()
  await history.add(
    BigInt(START_MS / 1000) - 100n,
    await ChunkSplitter.split(table.serialize(), { onChunk: env.onChunk }),
    metadata,
  )

  return { history: await history.save(env.onChunk), accessKey }
}

const hexes = (keys: PublicKey[]) => keys.map(k => k.toHex())

async function storedGrantees(env: Env, history: Reference) {
  const sealed = new ActReference((await latestEntry(env, history)).metadata.encryptedglref!)
  const secret = sharedSecret(publisher, publisher.publicKey())
  const address = new Reference(transcrypt(granteeListKey(secret, sealed.nonce), sealed.body))
  const data = await ChunkJoiner.collect(address, env.fetch)

  return Array.from({ length: data.length / 65 }, (_, i) => new Bytes(data.slice(i * 65 + 1, (i + 1) * 65)).toHex())
}

async function grantees(env: Env, history: Reference) {
  return hexes(await Act.getGrantees({ privateKey: publisher, history, fetch: env.fetch }))
}

async function expectActError(promise: Promise<unknown>, code: ActErrorCode, message: string) {
  const error = await promise.then(
    () => null,
    (reason: unknown) => reason,
  )

  expect(error).toBeInstanceOf(ActError)
  expect(error).toMatchObject({ name: 'ActError', code })
  expect((error as ActError).message).toContain(message)
}

describe('Act publishing flow', () => {
  it('creates a history with only the publisher on the first upload', async () => {
    const env = setup()
    const { reference, history } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
    })

    expect(reference.length).toBe(81)
    expect((await read(env, publisher, history, reference)).toHex()).toBe(content('a').toHex())
    await expect(read(env, alice, history, reference)).rejects.toThrow('ACT entry not found for this key')
    expect((await latestEntry(env, history)).metadata).toEqual({ actnonce: randomNonce(0) })
  })

  it('lets grantees read and keeps the access key on a grant', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const first = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: granted.history,
    })

    env.setClock(START_MS + 60_000)
    const regranted = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      granteeList: granted.granteeList,
      add: [bob.publicKey()],
    })

    for (const reader of [publisher, alice, bob]) {
      expect((await read(env, reader, regranted.history, first.reference)).toHex()).toBe(content('a').toHex())
    }
    expect((await latestEntry(env, regranted.history)).metadata.actnonce).toBe(
      (await latestEntry(env, granted.history)).metadata.actnonce,
    )
    expect(
      (await Act.getGrantees({ privateKey: publisher, granteeList: regranted.granteeList, fetch: env.fetch })).map(k =>
        k.toHex(),
      ),
    ).toEqual([alice.publicKey().toHex(), bob.publicKey().toHex()])
  })

  it('rotates the access key on a revoke and keeps old content readable at its timestamp', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })
    const before = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: granted.history,
    })

    env.setClock(START_MS + 60_000)
    const revoked = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      granteeList: granted.granteeList,
      revoke: [bob.publicKey()],
    })
    const after = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('b'),
      history: revoked.history,
    })
    const grantTimestamp = START_MS / 1000

    expect((await read(env, bob, revoked.history, before.reference, grantTimestamp)).toHex()).toBe(content('a').toHex())
    expect((await read(env, alice, revoked.history, after.reference)).toHex()).toBe(content('b').toHex())
    await expect(read(env, bob, revoked.history, after.reference)).rejects.toThrow('ACT entry not found for this key')
    expect((await read(env, alice, revoked.history, before.reference)).toHex()).not.toBe(content('a').toHex())
    expect((await latestEntry(env, revoked.history)).metadata.actnonce).not.toBe(
      (await latestEntry(env, granted.history)).metadata.actnonce,
    )
  })

  it('never puts the publisher in the grantee list', async () => {
    const env = setup()
    const { granteeList } = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [publisher.publicKey(), alice.publicKey()],
    })

    expect(
      (await Act.getGrantees({ privateKey: publisher, granteeList, fetch: env.fetch })).map(k => k.toHex()),
    ).toEqual([alice.publicKey().toHex()])
  })

  it('drops a publisher key found in a stored grantee list', async () => {
    const env = setup()
    const { history } = await handmadeHistory(env, {
      rows: [alice.publicKey()],
      list: [publisher.publicKey(), alice.publicKey()],
    })
    const updated = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history,
      add: [carol.publicKey()],
    })

    expect(
      hexes(await Act.getGrantees({ privateKey: publisher, granteeList: updated.granteeList, fetch: env.fetch })),
    ).toEqual(hexes([alice.publicKey(), carol.publicKey()]))
  })

  it('keeps history entries increasing when the clock steps back', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })

    env.setClock(START_MS - 3_600_000)
    const revoked = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      granteeList: granted.granteeList,
      revoke: [bob.publicKey()],
    })
    const latest = await latestEntry(env, revoked.history)
    const first = await latestEntry(env, granted.history)

    expect(latest.timestamp).toBe(first.timestamp + 1n)
    expect(latest.metadata.actnonce).not.toBe(first.metadata.actnonce)
    const after = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('b'),
      history: revoked.history,
    })
    await expect(read(env, bob, revoked.history, after.reference)).rejects.toThrow('ACT entry not found for this key')
  })

  it('stores two updates within one second under distinct timestamps', async () => {
    const env = setup()
    const first = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const second = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: first.history,
      granteeList: first.granteeList,
      add: [bob.publicKey()],
    })
    const history = await ActHistory.load(second.history, env.fetch)

    expect(await history.latestTimestamp()).toBe(BigInt(START_MS / 1000) + 1n)
    expect((await history.lookup(BigInt(START_MS / 1000)))?.reference.toHex()).toBe(
      (await latestEntry(env, first.history)).reference.toHex(),
    )
  })

  it('migrates a legacy ACT to a nonced one on a grant', async () => {
    const env = setup()
    const { history, accessKey } = await handmadeHistory(env, {
      rows: [alice.publicKey()],
      list: [alice.publicKey()],
      actNonce: 0n,
      legacyList: true,
    })
    const legacyReference = new ActReference(transcrypt(accessKey, content('old').toUint8Array()))

    const migrated = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history,
      add: [carol.publicKey()],
    })
    const fresh = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('new'),
      history: migrated.history,
    })

    expect((await latestEntry(env, migrated.history)).metadata.actnonce).toMatch(/^[1-9]\d*$/)

    for (const reader of [alice, carol]) {
      expect((await read(env, reader, migrated.history, fresh.reference)).toHex()).toBe(content('new').toHex())
    }
    expect((await read(env, alice, migrated.history, legacyReference, START_MS / 1000 - 100)).toHex()).toBe(
      content('old').toHex(),
    )
    expect(
      hexes(await Act.getGrantees({ privateKey: publisher, history: migrated.history, fetch: env.fetch })),
    ).toEqual(hexes([alice.publicKey(), carol.publicKey()]))
  })

  it('uses a fresh nonce for every reference', async () => {
    const env = setup()
    const { history } = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') })
    const one = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a'), history })
    const two = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a'), history })

    expect(one.reference.nonce).not.toEqual(two.reference.nonce)
    expect(one.reference.body).not.toEqual(two.reference.body)
  })

  it('seals every grantee list under a fresh nonce', async () => {
    const env = setup()
    const first = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const second = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: first.history,
      add: [bob.publicKey()],
    })

    expect(first.granteeList.nonce).not.toEqual(second.granteeList.nonce)
  })

  it('creates nothing when encrypting under an existing history', async () => {
    const env = setup()
    const { history } = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') })
    const stored = env.chunks.size

    await Act.encryptReference({ privateKey: publisher, reference: content('b'), history, fetch: env.fetch })

    expect(env.chunks.size).toBe(stored)
  })

  it('returns the timestamp of the history entry it encrypted under', async () => {
    const env = setup()
    const created = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') })
    const granted = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })
    env.setClock(START_MS + 60_000)
    const before = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: granted.history,
    })
    env.setClock(START_MS + 120_000)
    const revoked = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      revoke: [bob.publicKey()],
    })

    expect(created.timestamp).toBe(BigInt(START_MS / 1000))
    expect(before.timestamp).toBe((await latestEntry(env, granted.history)).timestamp)
    expect(before.timestamp).toBe(BigInt(START_MS / 1000))
    expect((await read(env, alice, revoked.history, before.reference, Number(before.timestamp))).toHex()).toBe(
      content('a').toHex(),
    )
  })

  it('reads the grantee list from the history when none is given', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const added = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      add: [bob.publicKey()],
    })
    const revoked = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: added.history,
      revoke: [bob.publicKey()],
    })
    const after = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('b'),
      history: revoked.history,
    })

    expect(hexes(await Act.getGrantees({ privateKey: publisher, history: added.history, fetch: env.fetch }))).toEqual(
      hexes([alice.publicKey(), bob.publicKey()]),
    )
    expect(hexes(await Act.getGrantees({ privateKey: publisher, history: revoked.history, fetch: env.fetch }))).toEqual(
      hexes([alice.publicKey()]),
    )
    expect((await read(env, alice, revoked.history, after.reference)).toHex()).toBe(content('b').toHex())
    await expect(read(env, bob, revoked.history, after.reference)).rejects.toThrow('ACT entry not found for this key')
  })

  it('accepts the latest grantee list sealed under any nonce or as legacy', async () => {
    const env = setup()
    const { history } = await handmadeHistory(env, { rows: [alice.publicKey()], list: [alice.publicKey()] })
    const stored = new ActReference((await latestEntry(env, history)).metadata.encryptedglref!)
    const secret = sharedSecret(publisher, publisher.publicKey())
    const plain = transcrypt(granteeListKey(secret, stored.nonce), stored.body)
    const nonce = new Uint8Array(16).fill(9)
    const resealed = ActReference.seal(transcrypt(granteeListKey(secret, nonce), plain), nonce)
    const legacy = new ActReference(transcrypt(granteeListKey(secret, null), plain))

    for (const [i, granteeList] of [stored, resealed, legacy].entries()) {
      const grantee = key(`grantee ${i}`).publicKey()
      const updated = await act(env).updateGrantees({
        ...io(env),
        privateKey: publisher,
        history,
        granteeList,
        add: [grantee],
      })

      expect(
        hexes(await Act.getGrantees({ privateKey: publisher, history: updated.history, fetch: env.fetch })),
      ).toEqual(hexes([alice.publicKey(), grantee]))
    }
  })

  it('lists no grantees for a history created by an upload', async () => {
    const env = setup()
    const { history } = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') })

    expect(await Act.getGrantees({ privateKey: publisher, history, fetch: env.fetch })).toEqual([])
  })

  it('works with the default random source and clock', async () => {
    const env = setup()
    const { reference, history } = await Act.encryptReference({
      privateKey: publisher,
      reference: content('a'),
      fetch: env.fetch,
      onChunk: env.onChunk,
    })

    expect((await read(env, publisher, history, reference)).toHex()).toBe(content('a').toHex())
  })
})

describe('Act validation', () => {
  it('rejects a content reference that is not 64 bytes', async () => {
    const env = setup()

    await expect(
      act(env).encryptReference({
        ...io(env),
        privateKey: publisher,
        reference: new Reference(new Uint8Array(32).fill(1)),
      }),
    ).rejects.toThrow('ACT content reference must be 64 bytes (encrypted content), got 32')
  })

  it('requires onChunk to create a history', async () => {
    const env = setup()

    await expect(
      Act.encryptReference({ privateKey: publisher, reference: content('a'), fetch: env.fetch }),
    ).rejects.toThrow('Act.encryptReference: onChunk is required to create a history')
  })

  it('rejects an update that only names the publisher', async () => {
    const env = setup()
    const { history, granteeList } = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey()],
    })

    await expect(
      act(env).updateGrantees({
        ...io(env),
        privateKey: publisher,
        history,
        granteeList,
        revoke: [publisher.publicKey()],
      }),
    ).rejects.toThrow('Nothing to update: the publisher is not a grantee')
  })

  it('rejects revoking a key that is not a grantee', async () => {
    const env = setup()
    const { history, granteeList } = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey()],
    })

    await expect(
      act(env).updateGrantees({
        ...io(env),
        privateKey: publisher,
        history,
        granteeList,
        revoke: [alice.publicKey(), bob.publicKey()],
      }),
    ).rejects.toThrow(`Revocation incomplete, key not in grantee list: ${bob.publicKey().toCompressedHex()}`)
  })

  it('rejects revoking from an empty grantee list', async () => {
    const env = setup()
    const { history } = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') })

    await expect(
      act(env).updateGrantees({ ...io(env), privateKey: publisher, history, revoke: [bob.publicKey()] }),
    ).rejects.toThrow('No grantee found')
  })

  it('rejects an update of a nonced ACT that changes nothing', async () => {
    const env = setup()
    const { history, granteeList } = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey()],
    })

    await expect(act(env).updateGrantees({ ...io(env), privateKey: publisher, history, granteeList })).rejects.toThrow(
      'Nothing to save in the ACT',
    )
  })

  it('rejects a grantee list without the history it belongs to', async () => {
    const env = setup()
    const { granteeList } = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey()],
    })

    await expect(
      act(env).updateGrantees({ ...io(env), privateKey: publisher, granteeList, add: [bob.publicKey()] }),
    ).rejects.toThrow('Act.updateGrantees: granteeList needs the history it belongs to')
  })

  it('rejects a grantee list that is not the one in the latest history entry', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const added = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      add: [bob.publicKey()],
    })
    const uploaded = await act(env).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') })

    await expect(
      act(env).updateGrantees({
        ...io(env),
        privateKey: publisher,
        history: added.history,
        granteeList: granted.granteeList,
        revoke: [alice.publicKey()],
      }),
    ).rejects.toThrow('Grantee list is not the one in the latest ACT history entry')
    await expect(
      act(env).updateGrantees({
        ...io(env),
        privateKey: publisher,
        history: uploaded.history,
        granteeList: granted.granteeList,
        add: [bob.publicKey()],
      }),
    ).rejects.toThrow('Grantee list is not the one in the latest ACT history entry')
  })

  it('rejects a history whose grantee list does not match its ACT', async () => {
    for (const [shape, message] of [
      [
        { rows: [alice.publicKey(), bob.publicKey()], list: [alice.publicKey()] },
        'the ACT has 3 entries, the grantee list 1 keys',
      ],
      [
        { rows: [alice.publicKey()], list: [alice.publicKey(), bob.publicKey()] },
        'the ACT has 2 entries, the grantee list 2 keys',
      ],
      [{ rows: [alice.publicKey()], list: null }, 'the ACT has 2 entries, the grantee list 0 keys'],
    ] as const) {
      const env = setup()
      const { history } = await handmadeHistory(env, { rows: [...shape.rows], list: shape.list && [...shape.list] })

      await expect(
        act(env).updateGrantees({ ...io(env), privateKey: publisher, history, add: [carol.publicKey()] }),
        message,
      ).rejects.toThrow(`Inconsistent ACT history: ${message} plus the publisher`)
      await expect(Act.getGrantees({ privateKey: publisher, history, fetch: env.fetch }), message).rejects.toThrow(
        `Inconsistent ACT history: ${message} plus the publisher`,
      )
    }
  })

  it('requires exactly one of history and granteeList to list grantees', async () => {
    const env = setup()
    const { history, granteeList } = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey()],
    })
    const both = { privateKey: publisher, history, granteeList, fetch: env.fetch } as never
    const neither = { privateKey: publisher, fetch: env.fetch } as never

    await expect(Act.getGrantees(both)).rejects.toThrow('Act.getGrantees: pass either history or granteeList')
    await expect(Act.getGrantees(neither)).rejects.toThrow('Act.getGrantees: pass either history or granteeList')
  })

  it('rejects grantee keys that are not on secp256k1', async () => {
    const env = setup()

    await expect(act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [OFF_CURVE_KEY] })).rejects.toThrow(
      `Invalid ACT public key, not on secp256k1: ${OFF_CURVE_KEY.toHex()}`,
    )
  })

  it('rejects a publisher key that is not on secp256k1', async () => {
    const env = setup()
    const { reference, history } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
    })

    await expect(
      Act.decryptReference({ privateKey: alice, publisher: OFF_CURVE_KEY, reference, history, fetch: env.fetch }),
    ).rejects.toThrow('Invalid ACT public key, not on secp256k1')
  })

  it('rejects timestamps out of range', async () => {
    const env = setup()
    const { reference, history } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
    })
    const options = { privateKey: publisher, publisher: publisher.publicKey(), reference, history, fetch: env.fetch }

    await expect(Act.decryptReference({ ...options, timestamp: 0 })).rejects.toThrow('ACT timestamp out of range: 0')
    await expect(Act.decryptReference({ ...options, timestamp: 1.5 })).rejects.toThrow(
      'ACT timestamp is not an integer: 1.5',
    )
    await expect(Act.decryptReference({ ...options, timestamp: 2n ** 63n })).rejects.toThrow(
      `ACT timestamp out of range: ${2n ** 63n}`,
    )
  })

  it('rejects a random source that returns the wrong length', async () => {
    const env = setup()

    await expect(
      act(env, () => new Uint8Array(3)).encryptReference({
        ...io(env),
        privateKey: publisher,
        reference: content('a'),
      }),
    ).rejects.toThrow('ACT random source returned 3 bytes, expected 8')
  })

  it('rejects a random source that yields a zero ACT nonce', async () => {
    const env = setup()
    const zeros = (length: number) => new Uint8Array(length)
    const { history } = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })

    await expect(
      act(env, zeros).encryptReference({ ...io(env), privateKey: publisher, reference: content('a') }),
    ).rejects.toThrow('ACT random source produced an unusable nonce')
    await expect(
      act(env, zeros).updateGrantees({ ...io(env), privateKey: publisher, history, revoke: [alice.publicKey()] }),
    ).rejects.toThrow('ACT random source produced an unusable nonce')
  })

  it('rejects a random source that repeats the previous ACT nonce', async () => {
    const env = setup()
    const random = (length: number) => new Uint8Array(length).fill(7)
    const { history, granteeList } = await act(env, random).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey()],
    })

    await expect(
      act(env, random).updateGrantees({
        ...io(env),
        privateKey: publisher,
        history,
        granteeList,
        revoke: [alice.publicKey()],
      }),
    ).rejects.toThrow('ACT random source produced an unusable nonce')
  })

  it('rejects an ACT row that does not hold a 32-byte access key', async () => {
    const env = setup()
    const secret = sharedSecret(publisher, publisher.publicKey())
    const table = AccessTable.empty()
    table.put(lookupKey(secret), new Uint8Array(31))
    const history = ActHistory.empty()
    await history.add(1n, await ChunkSplitter.split(table.serialize(), { onChunk: env.onChunk }), { actnonce: '1' })

    await expectActError(
      Act.decryptReference({
        privateKey: publisher,
        publisher: publisher.publicKey(),
        reference: ActReference.seal(new Uint8Array(64), new Uint8Array(16)),
        history: await history.save(env.onChunk),
        fetch: env.fetch,
      }),
      'INVALID_DATA',
      'Invalid ACT access key length: 31',
    )
  })

  it('rejects an invalid actnonce in the history', async () => {
    for (const actnonce of ['abc', '0', '-1', '18446744073709551616']) {
      const env = setup()
      const table = AccessTable.empty()
      table.put(new Uint8Array(32), new Uint8Array(32))
      const history = ActHistory.empty()
      await history.add(1n, await ChunkSplitter.split(table.serialize(), { onChunk: env.onChunk }), { actnonce })

      await expect(
        Act.decryptReference({
          privateKey: publisher,
          publisher: publisher.publicKey(),
          reference: ActReference.seal(new Uint8Array(64), new Uint8Array(16)),
          history: await history.save(env.onChunk),
          fetch: env.fetch,
        }),
        actnonce,
      ).rejects.toThrow(`Invalid ACT nonce: "${actnonce}"`)
    }
  })
})

describe('Act reset', () => {
  it('replaces the grantees and rotates the access key', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })
    const before = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: granted.history,
    })

    env.setClock(START_MS + 60_000)
    const reset = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      reset: [bob.publicKey(), carol.publicKey()],
    })
    const after = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('b'),
      history: reset.history,
    })

    expect(await grantees(env, reset.history)).toEqual(hexes([bob.publicKey(), carol.publicKey()]))
    for (const reader of [bob, carol]) {
      expect((await read(env, reader, reset.history, after.reference)).toHex()).toBe(content('b').toHex())
    }
    await expect(read(env, alice, reset.history, after.reference)).rejects.toThrow('ACT entry not found for this key')
    expect((await read(env, alice, reset.history, before.reference, Number(before.timestamp))).toHex()).toBe(
      content('a').toHex(),
    )
    expect((await latestEntry(env, reset.history)).metadata.actnonce).not.toBe(
      (await latestEntry(env, granted.history)).metadata.actnonce,
    )
  })

  it('rotates the access key for the same grantees', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const rotated = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      reset: [alice.publicKey()],
    })
    const { reference } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: rotated.history,
    })

    expect((await read(env, alice, rotated.history, reference)).toHex()).toBe(content('a').toHex())
    expect((await latestEntry(env, rotated.history)).reference.toHex()).not.toBe(
      (await latestEntry(env, granted.history)).reference.toHex(),
    )
    expect((await latestEntry(env, rotated.history)).metadata.actnonce).not.toBe(
      (await latestEntry(env, granted.history)).metadata.actnonce,
    )
  })

  it('rebuilds a history whose grantee list does not match its ACT', async () => {
    const env = setup()
    const { history } = await handmadeHistory(env, {
      rows: [alice.publicKey(), bob.publicKey()],
      list: [alice.publicKey()],
    })

    await expectActError(
      act(env).updateGrantees({ ...io(env), privateKey: publisher, history, add: [carol.publicKey()] }),
      'INCONSISTENT_HISTORY',
      'the ACT has 3 entries, the grantee list 1 keys',
    )

    const reset = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history,
      reset: [alice.publicKey()],
    })
    const added = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: reset.history,
      add: [carol.publicKey()],
    })
    const { reference } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: added.history,
    })

    expect(await grantees(env, added.history)).toEqual(hexes([alice.publicKey(), carol.publicKey()]))
    await expect(read(env, bob, added.history, reference)).rejects.toThrow('ACT entry not found for this key')
  })

  it('drops the publisher and duplicates from the new grantees', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [bob.publicKey()] })
    const reset = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      reset: [alice.publicKey(), publisher.publicKey(), alice.publicKey()],
    })

    expect(await storedGrantees(env, reset.history)).toEqual(hexes([alice.publicKey()]))
  })

  it('revokes every grantee with an empty reset', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      add: [alice.publicKey(), bob.publicKey()],
    })
    const reset = await act(env).updateGrantees({
      ...io(env),
      privateKey: publisher,
      history: granted.history,
      reset: [],
    })
    const { reference } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: reset.history,
    })

    expect(await grantees(env, reset.history)).toEqual([])
    expect((await read(env, publisher, reset.history, reference)).toHex()).toBe(content('a').toHex())
    await expect(read(env, alice, reset.history, reference)).rejects.toThrow('ACT entry not found for this key')
  })

  it('creates a history when none is given', async () => {
    const env = setup()
    const { history } = await act(env).updateGrantees({ ...io(env), privateKey: publisher, reset: [alice.publicKey()] })
    const { reference } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history,
    })

    expect(await grantees(env, history)).toEqual(hexes([alice.publicKey()]))
    expect((await read(env, alice, history, reference)).toHex()).toBe(content('a').toHex())
  })

  it('cannot be combined with add, revoke or a grantee list', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const base = { ...io(env), privateKey: publisher, history: granted.history, reset: [bob.publicKey()] }

    for (const extra of [
      { add: [carol.publicKey()] },
      { revoke: [alice.publicKey()] },
      { granteeList: granted.granteeList },
    ]) {
      await expectActError(
        act(env).updateGrantees({ ...base, ...extra }),
        'INVALID_INPUT',
        'Act.updateGrantees: reset replaces the grantee list, use it alone',
      )
    }
  })

  it('rejects new grantees that are not on secp256k1', async () => {
    const env = setup()
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })

    await expectActError(
      act(env).updateGrantees({ ...io(env), privateKey: publisher, history: granted.history, reset: [OFF_CURVE_KEY] }),
      'INVALID_PUBLIC_KEY',
      'not on secp256k1',
    )
  })
})

describe('Act public keys', () => {
  it('accepts keys in the 65-byte 0x04 form that Bee and ethers print', async () => {
    const env = setup()
    const prefixed = (k: PrivateKey) => `04${k.publicKey().toHex()}`
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [prefixed(alice)] })
    const { reference } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: granted.history,
    })

    expect(await grantees(env, granted.history)).toEqual(hexes([alice.publicKey()]))
    expect(
      (
        await Act.decryptReference({
          privateKey: alice,
          publisher: `0x${prefixed(publisher)}`,
          reference,
          history: granted.history,
          fetch: env.fetch,
        })
      ).toHex(),
    ).toBe(content('a').toHex())
  })

  it('accepts Uint8Array and hex for every key and reference', async () => {
    const env = setup()
    const raw = (value: Bytes) => value.toUint8Array()
    const hex = (value: Bytes) => value.toHex()
    const granted = await act(env).updateGrantees({
      ...io(env),
      privateKey: raw(publisher),
      add: [hex(alice.publicKey())],
    })
    const updated = await act(env).updateGrantees({
      ...io(env),
      privateKey: hex(publisher),
      history: raw(granted.history),
      granteeList: hex(granted.granteeList),
      revoke: [raw(alice.publicKey())],
      add: [raw(bob.publicKey())],
    })
    const { reference } = await act(env).encryptReference({
      ...io(env),
      privateKey: raw(publisher),
      reference: hex(content('a')),
      history: hex(updated.history),
    })
    const decrypted = await Act.decryptReference({
      privateKey: hex(bob),
      publisher: raw(publisher.publicKey()),
      reference: raw(reference),
      history: hex(updated.history),
      fetch: env.fetch,
    })
    const listed = await Act.getGrantees({
      privateKey: raw(publisher),
      granteeList: raw(updated.granteeList),
      fetch: env.fetch,
    })

    expect(decrypted.toHex()).toBe(content('a').toHex())
    expect(hexes(listed)).toEqual(hexes([bob.publicKey()]))
  })
})

describe('Act errors', () => {
  async function published(env: Env) {
    const granted = await act(env).updateGrantees({ ...io(env), privateKey: publisher, add: [alice.publicKey()] })
    const { reference, timestamp } = await act(env).encryptReference({
      ...io(env),
      privateKey: publisher,
      reference: content('a'),
      history: granted.history,
    })

    return { ...granted, reference, timestamp }
  }

  it('reports invalid input', async () => {
    const env = setup()
    const { history, granteeList, reference } = await published(env)
    const reader = { privateKey: alice, publisher: publisher.publicKey(), reference, history, fetch: env.fetch }

    await expectActError(
      Act.encryptReference({ ...io(env), privateKey: 'zz', reference: content('a') }),
      'INVALID_INPUT',
      'Invalid privateKey: ',
    )
    await expectActError(Act.decryptReference({ ...reader, history: '00' }), 'INVALID_INPUT', 'Invalid history: ')
    await expectActError(Act.decryptReference({ ...reader, timestamp: 0 }), 'INVALID_INPUT', 'ACT timestamp')
    await expectActError(
      Act.decryptReference({ ...reader, reference: new Uint8Array(70) }),
      'INVALID_INPUT',
      'Invalid ACT reference: length 70',
    )
    await expectActError(
      Act.updateGrantees({ ...io(env), privateKey: publisher, granteeList, add: [bob.publicKey()] }),
      'INVALID_INPUT',
      'granteeList needs the history',
    )
    await expectActError(
      Act.encryptReference({ ...io(env), privateKey: new Uint8Array(32), reference: content('a') }),
      'INVALID_INPUT',
      'Invalid privateKey: not a secp256k1 private key',
    )
    await expectActError(
      Act.decryptReference({ ...reader, fetch: undefined as unknown as ActChunkFetcher }),
      'INVALID_INPUT',
      'Invalid fetch: not a function',
    )
    await expectActError(
      Act.updateGrantees({ ...io(env), onChunk: 'upload' as unknown as ActChunkSink, privateKey: publisher }),
      'INVALID_INPUT',
      'Invalid onChunk: not a function',
    )
    expect(() => new ActReference('xyz')).toThrow(
      expect.objectContaining({
        code: 'INVALID_INPUT',
        message: 'Invalid ACT reference: Bytes#constructor: invalid hex string: xyz',
      }),
    )
  })

  it('reports invalid public keys', async () => {
    const env = setup()
    const { history, reference } = await published(env)

    await expectActError(
      Act.updateGrantees({ ...io(env), privateKey: publisher, history, add: [`05${alice.publicKey().toHex()}`] }),
      'INVALID_PUBLIC_KEY',
      'Invalid public key: PublicKey#constructor: 65-byte key must start with 0x04, got 0x5',
    )
    await expectActError(
      Act.decryptReference({ privateKey: alice, publisher: OFF_CURVE_KEY, reference, history, fetch: env.fetch }),
      'INVALID_PUBLIC_KEY',
      `Invalid ACT public key, not on secp256k1: ${OFF_CURVE_KEY.toHex()}`,
    )
  })

  it('reports unencrypted content and unsupported reference versions', async () => {
    const env = setup()
    const nextVersion = Bytes.concat(new Uint8Array(80), new Uint8Array([32]))

    await expectActError(
      Act.encryptReference({ ...io(env), privateKey: publisher, reference: new Uint8Array(32) }),
      'UNENCRYPTED_CONTENT',
      'must be 64 bytes',
    )
    expect(() => new ActReference(nextVersion)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_VERSION', message: 'Unsupported ACT reference version: 2' }),
    )
  })

  it('tells a reader without access from one asking before the history began', async () => {
    const env = setup()
    const { history, reference } = await published(env)
    const reader = { publisher: publisher.publicKey(), reference, history, fetch: env.fetch }

    await expectActError(
      Act.decryptReference({ ...reader, privateKey: bob }),
      'NOT_A_GRANTEE',
      'ACT entry not found for this key',
    )
    await expectActError(
      Act.decryptReference({ ...reader, privateKey: alice, timestamp: 1 }),
      'HISTORY_ENTRY_NOT_FOUND',
      'ACT history has no entry at or before 1',
    )
  })

  it('refuses publisher operations by a key that is not the publisher', async () => {
    const env = setup()
    const { history } = await published(env)
    const message = 'This key is not the publisher of the ACT history'

    await expectActError(
      Act.encryptReference({ ...io(env), privateKey: alice, reference: content('b'), history }),
      'NOT_PUBLISHER',
      message,
    )
    await expectActError(
      Act.updateGrantees({ ...io(env), privateKey: alice, history, add: [bob.publicKey()] }),
      'NOT_PUBLISHER',
      message,
    )
    await expectActError(
      Act.updateGrantees({ ...io(env), privateKey: alice, history, reset: [bob.publicKey()] }),
      'NOT_PUBLISHER',
      message,
    )
    await expectActError(Act.getGrantees({ privateKey: alice, history, fetch: env.fetch }), 'NOT_PUBLISHER', message)
  })

  it('reports grantee updates that cannot be applied', async () => {
    const env = setup()
    const { history, granteeList } = await published(env)
    const updated = await Act.updateGrantees({ ...io(env), privateKey: publisher, history, add: [bob.publicKey()] })

    await expectActError(
      Act.updateGrantees({ ...io(env), privateKey: publisher, history, revoke: [carol.publicKey()] }),
      'GRANTEE_NOT_FOUND',
      'Revocation incomplete',
    )
    await expectActError(
      Act.updateGrantees({ ...io(env), privateKey: publisher, history }),
      'NOTHING_TO_UPDATE',
      'Nothing to save in the ACT',
    )
    await expectActError(
      Act.updateGrantees({
        ...io(env),
        privateKey: publisher,
        history: updated.history,
        granteeList,
        add: [carol.publicKey()],
      }),
      'STALE_GRANTEE_LIST',
      'Grantee list is not the one in the latest ACT history entry',
    )
  })

  it('reports stored data that is malformed or fails its integrity check', async () => {
    const env = setup()
    const { history, reference } = await published(env)
    const reader = { privateKey: alice, publisher: publisher.publicKey(), reference, history }
    const tampered = env.chunks.get(history.toHex())!.slice()
    tampered[tampered.length - 1]! ^= 1

    await expectActError(
      Act.decryptReference({
        ...reader,
        fetch: async address => (address.equals(history) ? tampered : env.fetch(address)),
      }),
      'INVALID_DATA',
      `Chunk integrity check failed: ${history.toHex()}`,
    )
    const notAManifest = (await latestEntry(env, history)).reference

    await expectActError(
      Act.decryptReference({ ...reader, history: notAManifest, fetch: env.fetch }),
      'INVALID_DATA',
      'MantarayNode#unmarshalFromData invalid version hash',
    )
  })

  it('passes errors from fetch and onChunk through unchanged', async () => {
    const env = setup()
    const { history, reference } = await published(env)
    const offline = new Error('offline')
    const full = 'storage full'

    await expect(
      Act.decryptReference({
        privateKey: alice,
        publisher: publisher.publicKey(),
        reference,
        history,
        fetch: async () => {
          throw offline
        },
      }),
    ).rejects.toBe(offline)
    await expect(
      Act.updateGrantees({
        privateKey: publisher,
        history,
        add: [bob.publicKey()],
        fetch: env.fetch,
        onChunk: async () => {
          throw full
        },
      }),
    ).rejects.toBe(full)
  })
})

describe('ACT building blocks', () => {
  it('rejects an ACT that is not a simple manifest', () => {
    const encode = (text: string) => new TextEncoder().encode(text)

    expect(() => AccessTable.parse(encode('nope'))).toThrow('Invalid ACT: not JSON')
    expect(() => AccessTable.parse(encode('[]'))).toThrow('Invalid ACT: not a simple manifest')
    expect(() => AccessTable.parse(encode('{"entries":[]}'))).toThrow('Invalid ACT: not a simple manifest')
    expect(() => AccessTable.parse(encode('{"entries":{"aa":{"reference":"zz"}}}'))).toThrow('Invalid ACT entry: aa')
  })

  it('serializes an empty ACT like Bee', () => {
    expect(new TextDecoder().decode(AccessTable.empty().serialize())).toBe('{}')
    expect(AccessTable.parse(new TextEncoder().encode('{}')).get(new Uint8Array(32))).toBeNull()
  })

  it('rejects malformed grantee lists', () => {
    const valid = serializeGranteeList([alice.publicKey()])
    const badPrefix = valid.slice()
    badPrefix[0] = 0x02
    const offCurve = Bytes.concat(new Uint8Array([4]), OFF_CURVE_KEY)

    expect(() => deserializeGranteeList(valid.slice(1))).toThrow(
      'Invalid grantee list: length 64 is not a multiple of 65',
    )
    expect(() => deserializeGranteeList(badPrefix)).toThrow('Invalid grantee list: invalid public key at offset 0')
    expect(() => deserializeGranteeList(Bytes.concat(valid, offCurve))).toThrow(
      'Invalid grantee list: invalid public key at offset 65',
    )
  })

  it('deduplicates grantee lists on load and on add', () => {
    const list = serializeGranteeList([alice.publicKey(), bob.publicKey(), alice.publicKey()])

    expect(deserializeGranteeList(list).map(k => k.toHex())).toEqual([
      alice.publicKey().toHex(),
      bob.publicKey().toHex(),
    ])
    expect(addGrantees([alice.publicKey()], [alice.publicKey(), bob.publicKey(), bob.publicKey()]).length).toBe(2)
  })

  it('keeps the first position of each grantee when deduplicating', () => {
    const keys = [bob, alice, bob, carol, alice].map(k => new PublicKey(k.publicKey().toHex()))

    expect(hexes(dedupe(keys))).toEqual(hexes([bob.publicKey(), alice.publicKey(), carol.publicKey()]))
  })

  it('removes every revoked grantee and keeps the order of the rest', () => {
    const list = [alice, bob, carol].map(k => k.publicKey())

    expect(hexes(removeGrantees(list, [new PublicKey(bob.publicKey().toHex())]))).toEqual(
      hexes([alice.publicKey(), carol.publicKey()]),
    )
    expect(() => removeGrantees(list, [bob.publicKey(), publisher.publicKey()])).toThrow(
      `key not in grantee list: ${publisher.publicKey().toCompressedHex()}`,
    )
  })

  it('rejects empty add and remove lists', () => {
    expect(() => addGrantees([], [])).toThrow('Nothing to add to the grantee list')
    expect(() => removeGrantees([alice.publicKey()], [])).toThrow('Nothing to remove from the grantee list')
  })

  it('rejects history lookups at a timestamp that is not positive', async () => {
    await expect(ActHistory.empty().lookup(0n)).rejects.toThrow('Invalid ACT history timestamp: 0')
  })

  it('loads only the history nodes it walks through, like Bee', async () => {
    const env = setup()
    const history = ActHistory.empty()

    for (let i = 0; i < 40; i++) {
      await history.add(BigInt(1_765_280_000 + i * 997), new Reference(new Uint8Array(32).fill(i + 1)), {})
    }
    const reference = await history.save(env.onChunk)
    let fetches = 0
    const counting = async (address: Reference) => {
      fetches++
      return env.fetch(address)
    }
    const loaded = await ActHistory.load(reference, counting)

    expect(await loaded.latestTimestamp()).toBe(BigInt(1_765_280_000 + 39 * 997))
    expect(fetches).toBeLessThan(env.chunks.size / 2)
  })

  it('adds to a lazily loaded history exactly as to one built in memory', async () => {
    const env = setup()
    const timestamps = [1_765_280_000n, 1_765_280_100n, 1_765_280_101n, 1_765_289_999n, 1_765_380_000n, 1_765_380_001n]
    const entry = (i: number) => new Reference(new Uint8Array(32).fill(i + 1))
    const inMemory = ActHistory.empty()

    for (const [i, timestamp] of timestamps.entries()) {
      await inMemory.add(timestamp, entry(i), { actnonce: String(i + 1) })
    }
    let reference = await ActHistory.empty().save(env.onChunk)

    for (const [i, timestamp] of timestamps.entries()) {
      const loaded = await ActHistory.load(reference, env.fetch)
      await loaded.add(timestamp, entry(i), { actnonce: String(i + 1) })
      reference = await loaded.save(env.onChunk)
    }

    expect(reference.toHex()).toBe((await inMemory.save(async () => {})).toHex())
  })

  it('rejects history metadata that Bee cannot read', async () => {
    for (const [metadata, message] of [
      [{ actnonce: 5 }, 'Invalid ACT history entry metadata: actnonce is not a string'],
      ['actnonce', 'Invalid ACT history entry metadata: "actnonce"'],
      [['actnonce'], 'Invalid ACT history entry metadata: ["actnonce"]'],
    ] as const) {
      const env = setup()
      const root = new MantarayNode({ obfuscationKey: new Uint8Array(32) })
      root.addFork(
        '9223372035089495807',
        new Reference(new Uint8Array(32).fill(1)),
        metadata as unknown as Record<string, string>,
      )
      const { reference } = await root.saveRecursively(env.onChunk)

      await expect(ActHistory.load(reference, env.fetch), message).rejects.toThrow(message)
    }
  })

  it('rejects history paths that are not timestamps', async () => {
    for (const path of ['not-a-number', '9223372036854775808']) {
      const env = setup()
      const root = new MantarayNode({ obfuscationKey: new Uint8Array(32) })
      root.addFork(path, new Reference(new Uint8Array(32).fill(1)))
      const { reference } = await root.saveRecursively(env.onChunk)
      const history = await ActHistory.load(reference, env.fetch)

      await expect(history.latestTimestamp(), path).rejects.toThrow(`Invalid ACT history entry path: ${path}`)
    }
  })

  it('skips an entry at reversed timestamp 0, like Bee', async () => {
    const env = setup()
    const root = new MantarayNode({ obfuscationKey: new Uint8Array(32) })
    root.addFork('0', new Reference(new Uint8Array(32).fill(1)))
    root.addFork('9223372035089495807', new Reference(new Uint8Array(32).fill(2)))
    const { reference } = await root.saveRecursively(env.onChunk)
    const history = await ActHistory.load(reference, env.fetch)

    expect(await history.latestTimestamp()).toBe(1_765_280_000n)
  })
})
