import { Bytes } from '../bytes/bytes.js'
import { ActError } from './act-error.js'

const PLAIN_REFERENCE_LENGTH = 32
const ENCRYPTED_REFERENCE_LENGTH = 64
const VERSION_LEGACY = 0
const VERSION_NONCE = 1

export const ACT_REFERENCE_NONCE_LENGTH = 16

function toBytes(bytes: Uint8Array | string | Bytes): Bytes {
  try {
    return new Bytes(bytes)
  } catch (error) {
    throw new ActError('INVALID_INPUT', `Invalid ACT reference: ${(error as Error).message}`, { cause: error })
  }
}

/**
 * A reference published under an ACT: legacy (32 or 64 bytes) or version 1 (`Enc(ref) ‖ nonce ‖ version byte`, 81 bytes).
 */
export class ActReference extends Bytes {
  static readonly LENGTH = ENCRYPTED_REFERENCE_LENGTH + ACT_REFERENCE_NONCE_LENGTH + 1

  readonly version: number
  readonly body: Uint8Array
  readonly nonce: Uint8Array | null

  /**
   * Parses an ACT reference from bytes or hex; throws an {@link ActError} for an unknown length or version.
   */
  constructor(bytes: Uint8Array | string | Bytes) {
    super(toBytes(bytes))

    const length = this.bytes.length

    if (length === PLAIN_REFERENCE_LENGTH || length === ENCRYPTED_REFERENCE_LENGTH) {
      this.version = VERSION_LEGACY
      this.body = this.bytes.slice()
      this.nonce = null

      return
    }

    if (length % 2 === 0 || length <= ENCRYPTED_REFERENCE_LENGTH + 1) {
      throw new ActError('INVALID_INPUT', `Invalid ACT reference: length ${length}`)
    }

    const nonceLength = length - 1 - ENCRYPTED_REFERENCE_LENGTH
    const versionByte = this.bytes[length - 1]!

    if (versionByte === 0 || versionByte % nonceLength !== 0) {
      throw new ActError(
        'INVALID_INPUT',
        `Invalid ACT reference: version byte ${versionByte}, nonce length ${nonceLength}`,
      )
    }

    this.version = versionByte / nonceLength

    if (this.version !== VERSION_NONCE) {
      throw new ActError('UNSUPPORTED_VERSION', `Unsupported ACT reference version: ${this.version}`)
    }

    this.body = this.bytes.slice(0, ENCRYPTED_REFERENCE_LENGTH)
    this.nonce = this.bytes.slice(ENCRYPTED_REFERENCE_LENGTH, length - 1)
  }

  /**
   * Builds a version 1 reference from a 64-byte encrypted reference and the 16-byte nonce it was encrypted with.
   */
  static seal(encryptedReference: Uint8Array, nonce: Uint8Array): ActReference {
    if (encryptedReference.length !== ENCRYPTED_REFERENCE_LENGTH) {
      throw new ActError(
        'INVALID_INPUT',
        `ActReference#seal: encrypted reference must be 64 bytes, got ${encryptedReference.length}`,
      )
    }

    if (nonce.length !== ACT_REFERENCE_NONCE_LENGTH) {
      throw new ActError(
        'INVALID_INPUT',
        `ActReference#seal: nonce must be ${ACT_REFERENCE_NONCE_LENGTH} bytes, got ${nonce.length}`,
      )
    }

    return new ActReference(
      Bytes.concat(encryptedReference, nonce, new Uint8Array([VERSION_NONCE * ACT_REFERENCE_NONCE_LENGTH])),
    )
  }

  /**
   * Whether this is a legacy reference (32 or 64 bytes, no nonce), as written by Bee before version 1.
   */
  isLegacy(): boolean {
    return this.version === VERSION_LEGACY
  }
}
