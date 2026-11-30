import { keccak256 } from '../crypto/keccak.js'
import { hexToUint8Array, uint8ArrayToBase32, uint8ArrayToBase64, uint8ArrayToHex } from './encoding.js'

const DECODER = new TextDecoder()
const ENCODER = new TextEncoder()

const HEX_PATTERN = /^(0x)?[0-9a-fA-F]*$/i

function hasMethod<Name extends string>(value: unknown, name: Name): value is Record<Name, () => unknown> {
  return typeof value === 'object' && value !== null && typeof (value as Record<Name, unknown>)[name] === 'function'
}

// Structural, so a Bytes from another copy of core-sdk is recognised too.
export function isBytes(value: unknown): value is Bytes {
  return hasMethod(value, 'toUint8Array')
}

/**
 * Base wrapper around a byte array, accepting a Uint8Array, ArrayBuffer, hex
 * string, or another Bytes instance, with an optional length check.
 */
export class Bytes {
  protected readonly bytes: Uint8Array
  public readonly length: number

  /**
   * @param byteLength If given, throws unless the resulting length matches
   * (or, for an array, is one of) the expected length(s).
   */
  constructor(bytes: Uint8Array | ArrayBuffer | string | Bytes, byteLength?: number | number[]) {
    if (!bytes) {
      throw new Error(`Bytes#constructor: constructor parameter is falsy: ${bytes}`)
    }

    if (bytes instanceof Bytes) {
      this.bytes = bytes.bytes
    } else if (typeof bytes === 'string') {
      if (!HEX_PATTERN.test(bytes) || bytes.replace(/^0x/i, '').length % 2 !== 0) {
        throw new Error(`Bytes#constructor: invalid hex string: ${bytes}`)
      }
      this.bytes = hexToUint8Array(bytes)
    } else if (bytes instanceof ArrayBuffer) {
      this.bytes = new Uint8Array(bytes.slice(0))
    } else if (bytes instanceof Uint8Array) {
      this.bytes = bytes.slice()
    } else {
      const unknownInput = bytes as unknown
      if (isBytes(unknownInput)) {
        this.bytes = new Uint8Array(unknownInput.toUint8Array())
      } else if (hasMethod(unknownInput, 'toHex')) {
        this.bytes = hexToUint8Array(String(unknownInput.toHex()))
      } else {
        throw new Error(`Bytes#constructor: unsupported type: ${typeof bytes}`)
      }
    }

    this.length = this.bytes.length

    if (byteLength !== undefined) {
      if (Array.isArray(byteLength)) {
        if (!byteLength.includes(this.length)) {
          throw new Error(
            `Bytes#checkByteLength: bytes length is ${this.length} but expected ${byteLength.join(' or ')}`,
          )
        }
      } else if (this.length !== byteLength) {
        throw new Error(`Bytes#checkByteLength: bytes length is ${this.length} but expected ${byteLength}`)
      }
    }
  }

  /**
   * Hashes `bytes` with keccak256 and wraps the 32-byte digest.
   */
  static keccak256(bytes: Uint8Array | ArrayBuffer | string | Bytes): Bytes {
    return new Bytes(keccak256(new Bytes(bytes).toUint8Array()))
  }

  /**
   * Concatenates any number of byte arrays (or Bytes instances) into one new array.
   */
  static concat(...arrays: (Uint8Array | Bytes)[]): Uint8Array {
    const normalized = arrays.map(array => (isBytes(array) ? array.toUint8Array() : array))
    const totalLength = normalized.reduce((sum, array) => sum + array.length, 0)
    const result = new Uint8Array(totalLength)
    let offset = 0

    for (const array of normalized) {
      result.set(array, offset)
      offset += array.length
    }

    return result
  }

  /**
   * Wraps the UTF-8 encoding of a string.
   */
  static fromUtf8(utf8: string): Bytes {
    return new Bytes(ENCODER.encode(utf8))
  }

  /**
   * Wraps a slice of `bytes` starting at `start`, running to the end unless
   * `length` is given.
   */
  static fromSlice(bytes: Uint8Array, start: number, length?: number): Bytes {
    if (length === undefined) {
      return new Bytes(bytes.slice(start))
    }
    return new Bytes(bytes.slice(start, start + length))
  }

  /**
   * Returns a copy of the bytes from `index` to the end.
   */
  offset(index: number): Uint8Array {
    return new Uint8Array(this.bytes.slice(index))
  }

  /**
   * Returns a copy of the underlying bytes.
   */
  public toUint8Array(): Uint8Array {
    return new Uint8Array(this.bytes)
  }

  /**
   * Encodes as a lowercase hex string, with no `0x` prefix.
   */
  public toHex(): string {
    return uint8ArrayToHex(this.bytes)
  }

  /**
   * Encodes as a padded base64 string.
   */
  public toBase64(): string {
    return uint8ArrayToBase64(this.bytes)
  }

  /**
   * Encodes as a padded base32 string.
   */
  public toBase32(): string {
    return uint8ArrayToBase32(this.bytes)
  }

  /**
   * Same as {@link toHex}.
   */
  public toString(): string {
    return this.toHex()
  }

  /**
   * Decodes the bytes as UTF-8 text.
   */
  public toUtf8(): string {
    return DECODER.decode(this.bytes)
  }

  /**
   * Parses the bytes as UTF-8 JSON.
   */
  public parsePayloadAsJson(): unknown {
    return JSON.parse(this.toUtf8())
  }

  /**
   * Serialized as its hex string by `JSON.stringify`.
   */
  public toJSON(): string {
    return this.toHex()
  }

  /**
   * Byte-wise equality against another Bytes instance, raw bytes, or hex string.
   */
  public equals(other: Bytes | Uint8Array | string): boolean {
    return this.toHex() === new Bytes(other).toHex()
  }

  /**
   * Human-readable representation, used by debuggers/loggers. Same as {@link toHex}.
   */
  public represent(): string {
    return this.toHex()
  }

  /**
   * Printed as its hex string by `console.log` and `util.inspect` in Node.
   */
  public [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.represent()
  }
}
