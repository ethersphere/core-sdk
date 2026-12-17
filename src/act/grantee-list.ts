import { Bytes } from '../bytes/bytes.js'
import { PublicKey } from '../bytes/public-key.js'
import { ActError } from './act-error.js'
import { assertOnCurve } from './keys.js'

const SERIALIZED_KEY_LENGTH = 65
const UNCOMPRESSED_PREFIX = 0x04

function hexSet(keys: PublicKey[]): Set<string> {
  return new Set(keys.map(key => key.toHex()))
}

export function withoutKey(keys: PublicKey[], key: PublicKey): PublicKey[] {
  const hex = key.toHex()

  return keys.filter(candidate => candidate.toHex() !== hex)
}

export function dedupe(keys: PublicKey[]): PublicKey[] {
  return [...new Map(keys.map(key => [key.toHex(), key])).values()]
}

export function serializeGranteeList(keys: PublicKey[]): Uint8Array {
  return Bytes.concat(...keys.map(key => Bytes.concat(new Uint8Array([UNCOMPRESSED_PREFIX]), key)))
}

export function deserializeGranteeList(data: Uint8Array): PublicKey[] {
  if (data.length % SERIALIZED_KEY_LENGTH !== 0) {
    throw new Error(`Invalid grantee list: length ${data.length} is not a multiple of ${SERIALIZED_KEY_LENGTH}`)
  }

  const keys: PublicKey[] = []

  for (let offset = 0; offset < data.length; offset += SERIALIZED_KEY_LENGTH) {
    if (data[offset] !== UNCOMPRESSED_PREFIX) {
      throw new Error(`Invalid grantee list: invalid public key at offset ${offset}`)
    }
    const key = new PublicKey(data.slice(offset + 1, offset + SERIALIZED_KEY_LENGTH))

    try {
      assertOnCurve(key)
    } catch {
      throw new Error(`Invalid grantee list: invalid public key at offset ${offset}`)
    }
    keys.push(key)
  }

  return dedupe(keys)
}

export function addGrantees(list: PublicKey[], add: PublicKey[]): PublicKey[] {
  if (add.length === 0) {
    throw new ActError('NOTHING_TO_UPDATE', 'Nothing to add to the grantee list')
  }

  return dedupe([...list, ...add])
}

export function removeGrantees(list: PublicKey[], revoke: PublicKey[]): PublicKey[] {
  if (revoke.length === 0) {
    throw new ActError('NOTHING_TO_UPDATE', 'Nothing to remove from the grantee list')
  }

  if (list.length === 0) {
    throw new ActError('GRANTEE_NOT_FOUND', 'No grantee found')
  }

  const listed = hexSet(list)
  const missing = revoke.find(key => !listed.has(key.toHex()))

  if (missing) {
    throw new ActError(
      'GRANTEE_NOT_FOUND',
      `Revocation incomplete, key not in grantee list: ${missing.toCompressedHex()}`,
    )
  }

  const revoked = hexSet(revoke)

  return list.filter(key => !revoked.has(key.toHex()))
}
