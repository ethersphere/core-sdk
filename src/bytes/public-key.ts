import { compressPublicKey, publicKeyFromCompressed, publicKeyToAddress } from '../crypto/keys.js'
import { Bytes } from './bytes.js'
import { numberToUint256, uint256ToNumber, uint8ArrayToHex } from './encoding.js'
import { EthAddress } from './eth-address.js'

const COMPRESSED_LENGTH = 33
const PREFIXED_LENGTH = 65
const UNCOMPRESSED_PREFIX = 0x04

/**
 * A secp256k1 public key, stored uncompressed (64 bytes: x || y).
 */
export class PublicKey extends Bytes {
  static readonly LENGTH = 64

  /**
   * Accepts 64 bytes (x || y), 65 bytes (0x04 || x || y, as Bee and ethers print it) or a 33-byte compressed key.
   */
  constructor(bytes: Uint8Array | string | Bytes) {
    const input = new Bytes(bytes)

    if (input.length === COMPRESSED_LENGTH) {
      const [x, y] = publicKeyFromCompressed(input.toUint8Array())
      super(Bytes.concat(numberToUint256(x, 'BE'), numberToUint256(y, 'BE')), 64)
    } else if (input.length === PREFIXED_LENGTH) {
      const prefix = input.toUint8Array()[0]!

      if (prefix !== UNCOMPRESSED_PREFIX) {
        throw new Error(`PublicKey#constructor: 65-byte key must start with 0x04, got 0x${prefix.toString(16)}`)
      }
      super(input.toUint8Array().slice(1), 64)
    } else {
      super(bytes, 64)
    }
  }

  /**
   * Derives the corresponding Ethereum address (keccak256 of the
   * uncompressed key, last 20 bytes).
   */
  address(): EthAddress {
    const x = uint256ToNumber(this.bytes.slice(0, 32), 'BE')
    const y = uint256ToNumber(this.bytes.slice(32, 64), 'BE')

    return new EthAddress(publicKeyToAddress([x, y]))
  }

  /**
   * Encodes as a 33-byte compressed key (0x02/0x03 prefix || x).
   */
  toCompressedUint8Array(): Uint8Array {
    const x = uint256ToNumber(this.bytes.slice(0, 32), 'BE')
    const y = uint256ToNumber(this.bytes.slice(32, 64), 'BE')

    return compressPublicKey([x, y])
  }

  /**
   * Hex encoding of {@link toCompressedUint8Array}.
   */
  toCompressedHex(): string {
    return uint8ArrayToHex(this.toCompressedUint8Array())
  }
}
