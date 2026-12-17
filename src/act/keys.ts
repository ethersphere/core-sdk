import { secp256k1 } from '@noble/curves/secp256k1.js'
import { Bytes } from '../bytes/bytes.js'
import { numberToUint256, numberToUint64, uint256ToNumber } from '../bytes/encoding.js'
import { PrivateKey } from '../bytes/private-key.js'
import { PublicKey } from '../bytes/public-key.js'
import { keccak256 } from '../crypto/keccak.js'
import { encryptSegments } from '../encryption/stream-cipher.js'
import { ActError } from './act-error.js'

const LOOKUP_TAG = new Uint8Array([0])
const ACCESS_KEY_TAG = new Uint8Array([1])
const GRANTEE_LIST_TAG = new Uint8Array([2])

export const ACCESS_KEY_LENGTH = 32

// Bee hashes big.Int.Bytes(), which drops leading zero bytes of the shared X coordinate.
function withoutLeadingZeros(bytes: Uint8Array): Uint8Array {
  const start = bytes.findIndex(byte => byte !== 0)

  return start === -1 ? new Uint8Array(0) : bytes.slice(start)
}

export function assertOnCurve(publicKey: PublicKey): ReturnType<typeof secp256k1.Point.fromAffine> {
  const bytes = publicKey.toUint8Array()

  try {
    const point = secp256k1.Point.fromAffine({
      x: uint256ToNumber(bytes.slice(0, 32), 'BE'),
      y: uint256ToNumber(bytes.slice(32), 'BE'),
    })
    point.assertValidity()

    return point
  } catch {
    throw new ActError('INVALID_PUBLIC_KEY', `Invalid ACT public key, not on secp256k1: ${publicKey.toHex()}`)
  }
}

export function sharedSecret(privateKey: PrivateKey, publicKey: PublicKey): Uint8Array {
  const shared = assertOnCurve(publicKey).multiply(privateKey.toBigInt())

  return withoutLeadingZeros(numberToUint256(shared.x, 'BE'))
}

export function lookupKey(secret: Uint8Array): Uint8Array {
  return keccak256(Bytes.concat(secret, LOOKUP_TAG))
}

export function accessKeyWrapKey(secret: Uint8Array, actNonce: bigint): Uint8Array {
  const nonce = actNonce === 0n ? new Uint8Array(0) : numberToUint64(actNonce, 'BE')

  return keccak256(Bytes.concat(secret, ACCESS_KEY_TAG, nonce))
}

export function granteeListKey(secret: Uint8Array, nonce: Uint8Array | null): Uint8Array {
  return nonce
    ? keccak256(Bytes.concat(secret, GRANTEE_LIST_TAG, nonce))
    : keccak256(Bytes.concat(secret, ACCESS_KEY_TAG))
}

export function contentReferenceKey(accessKey: Uint8Array, nonce: Uint8Array): Uint8Array {
  return keccak256(Bytes.concat(accessKey, nonce))
}

export function transcrypt(key: Uint8Array, data: Uint8Array): Uint8Array {
  return encryptSegments(key, 0, data)
}
