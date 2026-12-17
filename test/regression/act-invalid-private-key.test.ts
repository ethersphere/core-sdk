import { describe, expect, it } from 'vitest'
import { Act } from '../../src/act/act.js'
import { Bytes } from '../../src/bytes/bytes.js'
import { PrivateKey } from '../../src/bytes/private-key.js'
import { Reference } from '../../src/bytes/reference.js'

const SECP256K1_ORDER = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141'
const alice = new PrivateKey(Bytes.keccak256(Bytes.fromUtf8('alice')))
const fetch = async (address: Reference): Promise<Uint8Array> => {
  throw new Error(`missing chunk ${address.toHex()}`)
}

describe('ACT private key out of the secp256k1 range', () => {
  for (const [name, privateKey] of [
    ['zero', '00'.repeat(32)],
    ['the curve order', SECP256K1_ORDER],
    ['all ones', 'ff'.repeat(32)],
  ]) {
    it(`reports a private key of ${name} as INVALID_INPUT`, async () => {
      await expect(
        Act.updateGrantees({ privateKey: privateKey!, add: [alice.publicKey()], fetch, onChunk: async () => {} }),
      ).rejects.toMatchObject({ code: 'INVALID_INPUT', message: 'Invalid privateKey: not a secp256k1 private key' })
    })
  }
})
