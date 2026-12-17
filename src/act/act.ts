import { secp256k1 } from '@noble/curves/secp256k1.js'
import { Bytes } from '../bytes/bytes.js'
import { uint64ToNumber } from '../bytes/encoding.js'
import { PrivateKey } from '../bytes/private-key.js'
import { PublicKey } from '../bytes/public-key.js'
import { Reference } from '../bytes/reference.js'
import { ChunkSplitter, SplitChunk } from '../chunk/chunk-splitter.js'
import { ChunkJoiner } from '../chunk/joiner.js'
import { AccessTable } from './access-table.js'
import { ActError, ActErrorCode } from './act-error.js'
import { ACT_REFERENCE_NONCE_LENGTH, ActReference } from './act-reference.js'
import {
  addGrantees,
  dedupe,
  deserializeGranteeList,
  removeGrantees,
  serializeGranteeList,
  withoutKey,
} from './grantee-list.js'
import { ActHistory, LATEST_TIMESTAMP } from './history.js'
import {
  ACCESS_KEY_LENGTH,
  accessKeyWrapKey,
  assertOnCurve,
  contentReferenceKey,
  granteeListKey,
  lookupKey,
  sharedSecret,
  transcrypt,
} from './keys.js'

const ACT_NONCE_KEY = 'actnonce'
const GRANTEE_LIST_KEY = 'encryptedglref'
const MAX_UINT64 = 0xffffffffffffffffn
const ACT_NONCE_LENGTH = 8
const MILLISECONDS_PER_SECOND = 1000
const ENCRYPTED_REFERENCE_LENGTH = 64

export type ActChunkFetcher = (address: Reference) => Promise<Uint8Array>
export type ActChunkSink = (chunk: SplitChunk) => Promise<void>

type KeyInput = Bytes | Uint8Array | string
type PublicKeyInput = Bytes | Uint8Array | string
type ReferenceInput = Bytes | Uint8Array | string
type ActReferenceInput = Bytes | Uint8Array | string

export interface ActSourceOptions {
  random?: (length: number) => Uint8Array
  now?: () => number
}

export interface ActEncryptOptions {
  privateKey: KeyInput
  reference: ReferenceInput
  history?: ReferenceInput
  fetch: ActChunkFetcher
  onChunk?: ActChunkSink
}

export interface ActEncryptResult {
  reference: ActReference
  history: Reference
  timestamp: bigint
}

export interface ActDecryptOptions {
  privateKey: KeyInput
  publisher: PublicKeyInput
  reference: ActReferenceInput
  history: ReferenceInput
  timestamp?: number | bigint
  fetch: ActChunkFetcher
}

export interface ActUpdateOptions {
  privateKey: KeyInput
  history?: ReferenceInput
  granteeList?: ActReferenceInput
  add?: PublicKeyInput[]
  revoke?: PublicKeyInput[]
  reset?: PublicKeyInput[]
  fetch: ActChunkFetcher
  onChunk: ActChunkSink
}

export interface ActUpdateResult {
  granteeList: ActReference
  history: Reference
  act: Reference
}

export type ActGranteesOptions = { privateKey: KeyInput; fetch: ActChunkFetcher } & (
  { history: ReferenceInput; granteeList?: never } | { granteeList: ActReferenceInput; history?: never }
)

interface Sources {
  random: (length: number) => Uint8Array
  now: () => number
}

interface LatestEntry {
  timestamp: bigint
  granteeList: string | null
}

interface GranteeChange {
  grantees: PublicKey[]
  granteesToAdd: PublicKey[]
  rotate: boolean
}

interface LoadedAct {
  history: ActHistory
  table: AccessTable
  actNonce: bigint
  latest: LatestEntry | null
}

function defaultRandom(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length))
}

function sources({ random = defaultRandom, now = Date.now }: ActSourceOptions): Sources {
  return {
    random: length => {
      const bytes = random(length)

      if (bytes.length !== length) {
        throw new Error(`ACT random source returned ${bytes.length} bytes, expected ${length}`)
      }

      return bytes
    },
    now,
  }
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function parse<T>(code: ActErrorCode, name: string, build: () => T): T {
  try {
    return build()
  } catch (error) {
    if (error instanceof ActError) {
      throw error
    }
    throw new ActError(code, `Invalid ${name}: ${message(error)}`, { cause: error })
  }
}

function toPrivateKey(key: KeyInput): PrivateKey {
  const privateKey = parse('INVALID_INPUT', 'privateKey', () => new PrivateKey(key))

  if (!secp256k1.utils.isValidSecretKey(privateKey.toUint8Array())) {
    throw new ActError('INVALID_INPUT', 'Invalid privateKey: not a secp256k1 private key')
  }

  return privateKey
}

function toReference(name: string, reference: ReferenceInput): Reference {
  return parse('INVALID_INPUT', name, () => new Reference(reference))
}

function toOptionalReference(name: string, reference: ReferenceInput | undefined): Reference | undefined {
  return reference === undefined ? undefined : toReference(name, reference)
}

function toPublicKey(key: PublicKeyInput): PublicKey {
  return parse('INVALID_PUBLIC_KEY', 'public key', () => {
    const publicKey = new PublicKey(key)
    assertOnCurve(publicKey)

    return publicKey
  })
}

function assertCallbacks({ fetch, onChunk }: { fetch: unknown; onChunk?: unknown }): void {
  if (typeof fetch !== 'function') {
    throw new ActError('INVALID_INPUT', 'Invalid fetch: not a function')
  }

  if (onChunk !== undefined && typeof onChunk !== 'function') {
    throw new ActError('INVALID_INPUT', 'Invalid onChunk: not a function')
  }
}

// Errors thrown by the caller's fetch and onChunk pass through; anything else unexpected is bad stored data.
async function withActErrors<O extends { fetch: ActChunkFetcher; onChunk?: ActChunkSink }, R>(
  options: O,
  run: (options: O) => Promise<R>,
): Promise<R> {
  assertCallbacks(options)
  const callerErrors = new Set<unknown>()
  const passThrough =
    <A, T>(callback: (argument: A) => Promise<T>) =>
    async (argument: A) => {
      try {
        return await callback(argument)
      } catch (error) {
        callerErrors.add(error)
        throw error
      }
    }
  const io = { ...options, fetch: passThrough(options.fetch) }

  if (options.onChunk) {
    io.onChunk = passThrough(options.onChunk)
  }

  try {
    return await run(io)
  } catch (error) {
    if (error instanceof ActError || callerErrors.has(error)) {
      throw error
    }
    throw new ActError('INVALID_DATA', message(error), { cause: error })
  }
}

function toTimestamp(timestamp: number | bigint | undefined): bigint {
  if (timestamp === undefined) {
    return LATEST_TIMESTAMP
  }

  if (typeof timestamp === 'number' && !Number.isSafeInteger(timestamp)) {
    throw new ActError('INVALID_INPUT', `ACT timestamp is not an integer: ${timestamp}`)
  }

  const value = BigInt(timestamp)

  if (value <= 0n || value > LATEST_TIMESTAMP) {
    throw new ActError('INVALID_INPUT', `ACT timestamp out of range: ${timestamp}`)
  }

  return value
}

function parseActNonce(metadata: Record<string, string>): bigint {
  const value = metadata[ACT_NONCE_KEY]

  if (value === undefined) {
    return 0n
  }

  if (!/^\d+$/.test(value) || BigInt(value) === 0n || BigInt(value) > MAX_UINT64) {
    throw new ActError('INVALID_DATA', `Invalid ACT nonce: "${value}"`)
  }

  return BigInt(value)
}

// The wrap key does not depend on the history, so a time-based nonce could repeat across a publisher's ACTs.
function nextActNonce(previous: bigint, { random }: Sources): bigint {
  const nonce = uint64ToNumber(random(ACT_NONCE_LENGTH), 'BE')

  if (nonce === 0n || nonce === previous) {
    throw new Error('ACT random source produced an unusable nonce')
  }

  return nonce
}

async function nextHistoryTimestamp(history: ActHistory, { now }: Sources): Promise<bigint> {
  const seconds = BigInt(Math.floor(now() / MILLISECONDS_PER_SECOND))
  const latest = await history.latestTimestamp()

  return latest !== null && seconds <= latest ? latest + 1n : seconds
}

function addEntry(
  table: AccessTable,
  privateKey: PrivateKey,
  party: PublicKey,
  accessKey: Uint8Array,
  actNonce: bigint,
) {
  const secret = sharedSecret(privateKey, party)
  table.put(lookupKey(secret), transcrypt(accessKeyWrapKey(secret, actNonce), accessKey))
}

function getAccessKey(table: AccessTable, privateKey: PrivateKey, publisher: PublicKey, actNonce: bigint): Uint8Array {
  const secret = sharedSecret(privateKey, publisher)
  const row = table.get(lookupKey(secret))

  if (!row) {
    throw new ActError('NOT_A_GRANTEE', 'ACT entry not found for this key')
  }

  const accessKey = transcrypt(accessKeyWrapKey(secret, actNonce), row)

  if (accessKey.length !== ACCESS_KEY_LENGTH) {
    throw new ActError('INVALID_DATA', `Invalid ACT access key length: ${accessKey.length}`)
  }

  return accessKey
}

function assertPublisher(table: AccessTable, privateKey: PrivateKey): void {
  if (!table.get(lookupKey(sharedSecret(privateKey, privateKey.publicKey())))) {
    throw new ActError('NOT_PUBLISHER', 'This key is not the publisher of the ACT history')
  }
}

function newActWithPublisher(
  privateKey: PrivateKey,
  previousNonce: bigint,
  sources: Sources,
): { table: AccessTable; actNonce: bigint } {
  const table = AccessTable.empty()
  const actNonce = nextActNonce(previousNonce, sources)
  addEntry(table, privateKey, privateKey.publicKey(), sources.random(ACCESS_KEY_LENGTH), actNonce)

  return { table, actNonce }
}

async function loadAct(history: Reference, timestamp: bigint, fetch: ActChunkFetcher): Promise<LoadedAct> {
  const loaded = await ActHistory.load(history, fetch)
  const entry = await loaded.lookup(timestamp)

  if (!entry) {
    throw new ActError('HISTORY_ENTRY_NOT_FOUND', `ACT history has no entry at or before ${timestamp}`)
  }

  const actNonce = parseActNonce(entry.metadata)
  const table = AccessTable.parse(await ChunkJoiner.collect(entry.reference, fetch, { verify: true }))
  const latest = { timestamp: entry.timestamp, granteeList: entry.metadata[GRANTEE_LIST_KEY] ?? null }

  return { history: loaded, table, actNonce, latest }
}

async function loadOrCreateAct(
  privateKey: PrivateKey,
  history: Reference | undefined,
  fetch: ActChunkFetcher,
  sources: Sources,
): Promise<LoadedAct> {
  if (history) {
    return loadAct(history, LATEST_TIMESTAMP, fetch)
  }

  return { history: ActHistory.empty(), latest: null, ...newActWithPublisher(privateKey, 0n, sources) }
}

async function saveHistoryAndAct(
  { history, table, actNonce }: LoadedAct,
  metadata: Record<string, string>,
  onChunk: ActChunkSink,
  sources: Sources,
): Promise<{ history: Reference; act: Reference; timestamp: bigint }> {
  const act = await ChunkSplitter.split(table.serialize(), { onChunk })
  const timestamp = await nextHistoryTimestamp(history, sources)
  await history.add(timestamp, act, { ...metadata, [ACT_NONCE_KEY]: actNonce.toString() })

  return { history: await history.save(onChunk), act, timestamp }
}

function granteeListAddress(privateKey: PrivateKey, granteeList: ActReference): Reference {
  const secret = sharedSecret(privateKey, privateKey.publicKey())

  return new Reference(transcrypt(granteeListKey(secret, granteeList.nonce), granteeList.body))
}

async function loadGranteeList(
  privateKey: PrivateKey,
  granteeList: ActReference,
  fetch: ActChunkFetcher,
): Promise<PublicKey[]> {
  return deserializeGranteeList(
    await ChunkJoiner.collect(granteeListAddress(privateKey, granteeList), fetch, { verify: true }),
  )
}

function assertSameGranteeList(privateKey: PrivateKey, given: ActReference, stored: ActReference | null): void {
  if (!stored || !granteeListAddress(privateKey, given).equals(granteeListAddress(privateKey, stored))) {
    throw new ActError('STALE_GRANTEE_LIST', 'Grantee list is not the one in the latest ACT history entry')
  }
}

async function currentGrantees(
  privateKey: PrivateKey,
  { table, latest }: LoadedAct,
  given: ActReference | undefined,
  fetch: ActChunkFetcher,
): Promise<PublicKey[]> {
  const stored = latest?.granteeList ? new ActReference(latest.granteeList) : null

  if (given) {
    assertSameGranteeList(privateKey, given, stored)
  }

  const grantees = stored ? withoutKey(await loadGranteeList(privateKey, stored, fetch), privateKey.publicKey()) : []

  if (table.size !== grantees.length + 1) {
    throw new ActError(
      'INCONSISTENT_HISTORY',
      `Inconsistent ACT history: the ACT has ${table.size} entries, the grantee list ${grantees.length} keys plus the publisher`,
    )
  }

  return grantees
}

async function encryptReference(options: ActEncryptOptions, src: Sources): Promise<ActEncryptResult> {
  const privateKey = toPrivateKey(options.privateKey)
  const reference = toReference('reference', options.reference)

  if (reference.length !== ENCRYPTED_REFERENCE_LENGTH) {
    throw new ActError(
      'UNENCRYPTED_CONTENT',
      `ACT content reference must be 64 bytes (encrypted content), got ${reference.length}`,
    )
  }

  const history = toOptionalReference('history', options.history)

  if (!history && !options.onChunk) {
    throw new ActError('INVALID_INPUT', 'Act.encryptReference: onChunk is required to create a history')
  }

  const loaded = await loadOrCreateAct(privateKey, history, options.fetch, src)

  if (history) {
    assertPublisher(loaded.table, privateKey)
  }

  const entry = history
    ? { history, timestamp: loaded.latest!.timestamp }
    : await saveHistoryAndAct(loaded, {}, options.onChunk!, src)
  const accessKey = getAccessKey(loaded.table, privateKey, privateKey.publicKey(), loaded.actNonce)
  const nonce = src.random(ACT_REFERENCE_NONCE_LENGTH)
  const encrypted = transcrypt(contentReferenceKey(accessKey, nonce), reference.toUint8Array())

  return { reference: ActReference.seal(encrypted, nonce), history: entry.history, timestamp: entry.timestamp }
}

function resetGrantees(reset: PublicKey[], hasHistory: boolean): GranteeChange {
  return { grantees: reset, granteesToAdd: reset, rotate: hasHistory }
}

async function changeGrantees(
  privateKey: PrivateKey,
  loaded: LoadedAct,
  history: Reference | undefined,
  given: ActReference | undefined,
  { add, revoke }: { add: PublicKey[]; revoke: PublicKey[] },
  fetch: ActChunkFetcher,
): Promise<GranteeChange> {
  let grantees = history ? await currentGrantees(privateKey, loaded, given, fetch) : []
  let granteesToAdd = add

  if (add.length > 0) {
    grantees = addGrantees(grantees, add)
  }

  if (revoke.length > 0) {
    grantees = removeGrantees(grantees, revoke)
  }

  const rotate = history !== undefined && (revoke.length > 0 || loaded.actNonce === 0n)

  if (rotate) {
    granteesToAdd = grantees
  }

  return { grantees, granteesToAdd, rotate }
}

async function updateGrantees(options: ActUpdateOptions, src: Sources): Promise<ActUpdateResult> {
  const privateKey = toPrivateKey(options.privateKey)
  const publisher = privateKey.publicKey()
  const history = toOptionalReference('history', options.history)
  const given = options.granteeList === undefined ? undefined : new ActReference(options.granteeList)

  if (given && !history) {
    throw new ActError('INVALID_INPUT', 'Act.updateGrantees: granteeList needs the history it belongs to')
  }

  const requestedAdd = (options.add ?? []).map(toPublicKey)
  const requestedRevoke = (options.revoke ?? []).map(toPublicKey)
  const add = withoutKey(requestedAdd, publisher)
  const revoke = withoutKey(requestedRevoke, publisher)
  const reset = options.reset && withoutKey(dedupe(options.reset.map(toPublicKey)), publisher)

  if (reset && (given || requestedAdd.length + requestedRevoke.length > 0)) {
    throw new ActError('INVALID_INPUT', 'Act.updateGrantees: reset replaces the grantee list, use it alone')
  }

  if (history && requestedAdd.length + requestedRevoke.length > 0 && add.length + revoke.length === 0) {
    throw new ActError('NOTHING_TO_UPDATE', 'Nothing to update: the publisher is not a grantee')
  }

  const loaded = await loadOrCreateAct(privateKey, history, options.fetch, src)

  if (history) {
    assertPublisher(loaded.table, privateKey)
  }

  const change = reset
    ? resetGrantees(reset, history !== undefined)
    : await changeGrantees(privateKey, loaded, history, given, { add, revoke }, options.fetch)

  if (change.rotate) {
    Object.assign(loaded, newActWithPublisher(privateKey, loaded.actNonce, src))
  }

  const accessKey = getAccessKey(loaded.table, privateKey, publisher, loaded.actNonce)

  for (const grantee of change.granteesToAdd) {
    addEntry(loaded.table, privateKey, grantee, accessKey, loaded.actNonce)
  }

  if (!loaded.table.hasChanges()) {
    throw new ActError('NOTHING_TO_UPDATE', 'Nothing to save in the ACT')
  }

  const granteeList = await saveGranteeList(privateKey, change.grantees, options.onChunk, src)
  const saved = await saveHistoryAndAct(loaded, { [GRANTEE_LIST_KEY]: granteeList.toHex() }, options.onChunk, src)

  return { granteeList, history: saved.history, act: saved.act }
}

async function decryptReference(options: ActDecryptOptions): Promise<Reference> {
  const privateKey = toPrivateKey(options.privateKey)
  const publisher = toPublicKey(options.publisher)
  const reference = new ActReference(options.reference)
  const { table, actNonce } = await loadAct(
    toReference('history', options.history),
    toTimestamp(options.timestamp),
    options.fetch,
  )
  const accessKey = getAccessKey(table, privateKey, publisher, actNonce)
  const key = reference.nonce ? contentReferenceKey(accessKey, reference.nonce) : accessKey

  return new Reference(transcrypt(key, reference.body))
}

async function getGrantees(options: ActGranteesOptions): Promise<PublicKey[]> {
  const privateKey = toPrivateKey(options.privateKey)

  if ((options.history === undefined) === (options.granteeList === undefined)) {
    throw new ActError('INVALID_INPUT', 'Act.getGrantees: pass either history or granteeList')
  }

  if (options.history !== undefined) {
    const loaded = await loadAct(toReference('history', options.history), LATEST_TIMESTAMP, options.fetch)
    assertPublisher(loaded.table, privateKey)

    return currentGrantees(privateKey, loaded, undefined, options.fetch)
  }

  return loadGranteeList(privateKey, new ActReference(options.granteeList!), options.fetch)
}

// Injectable randomness and clock are for tests only: a weak random source would expose the access key.
export function actWithSources(options: ActSourceOptions) {
  const src = sources(options)

  return {
    encryptReference: (o: ActEncryptOptions) => withActErrors(o, io => encryptReference(io, src)),
    updateGrantees: (o: ActUpdateOptions) => withActErrors(o, io => updateGrantees(io, src)),
  }
}

async function saveGranteeList(
  privateKey: PrivateKey,
  grantees: PublicKey[],
  onChunk: ActChunkSink,
  sources: Sources,
): Promise<ActReference> {
  const reference = await ChunkSplitter.split(serializeGranteeList(grantees), { encrypted: true, onChunk })
  const nonce = sources.random(ACT_REFERENCE_NONCE_LENGTH)
  const secret = sharedSecret(privateKey, privateKey.publicKey())

  return ActReference.seal(transcrypt(granteeListKey(secret, nonce), reference.toUint8Array()), nonce)
}

/**
 * Encrypts Swarm references for chosen public keys with Bee-compatible ACT structures; throws {@link ActError}.
 */
export class Act {
  /**
   * Publisher: encrypts a 64-byte encrypted-content reference under the latest ACT, or a new history if none is given.
   */
  static async encryptReference(options: ActEncryptOptions): Promise<ActEncryptResult> {
    return withActErrors(options, io => encryptReference(io, sources({})))
  }

  /**
   * Publisher or grantee: decrypts an ACT reference with the ACT valid at `timestamp` (latest by default).
   */
  static async decryptReference(options: ActDecryptOptions): Promise<Reference> {
    return withActErrors(options, decryptReference)
  }

  /**
   * Publisher: adds, revokes or (with `reset`) replaces grantees; a revoke or reset rotates the access key.
   */
  static async updateGrantees(options: ActUpdateOptions): Promise<ActUpdateResult> {
    return withActErrors(options, io => updateGrantees(io, sources({})))
  }

  /**
   * Publisher: lists the grantees of the latest history entry, or of a grantee list reference.
   */
  static async getGrantees(options: ActGranteesOptions): Promise<PublicKey[]> {
    return withActErrors(options, getGrantees)
  }
}
