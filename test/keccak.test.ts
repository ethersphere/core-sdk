import { keccak_256 } from '@noble/hashes/sha3.js'
import { describe, expect, it } from 'vitest'
import { keccak256, SingleBlockKeccak256 } from '../src/crypto/keccak.js'

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

describe('keccak256', () => {
  it('matches the known vector for empty input', () => {
    expect(toHex(keccak256(new Uint8Array(0)))).toBe(
      'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
    )
  })

  it('produces a 32-byte digest', () => {
    expect(keccak256(new Uint8Array(0)).length).toBe(32)
    expect(keccak256(new Uint8Array(4096).fill(0x42)).length).toBe(32)
  })

  it('is deterministic across multiple blocks (regression guard, not an independently-verified vector)', () => {
    const input = new Uint8Array(4096).fill(0x42)
    expect(toHex(keccak256(input))).toBe('10595bb007e0aaedd221ba0eb3eb7603349721234ea88737d518256eaf4cd237')
  })
})

describe('keccak256 against @noble/hashes', () => {
  const input = Uint8Array.from({ length: 136 * 4 + 1 }, (_, i) => (i * 37 + 11) % 256)

  it('matches for every input length across the first four block boundaries', () => {
    for (let length = 0; length <= input.length; length++) {
      const bytes = input.subarray(0, length)
      expect(toHex(keccak256(bytes))).toBe(toHex(keccak_256(bytes)))
    }
  })

  it('matches for a view that starts inside its buffer', () => {
    const bytes = input.subarray(19, 19 + 300)
    expect(toHex(keccak256(bytes))).toBe(toHex(keccak_256(bytes)))
  })
})

describe('SingleBlockKeccak256', () => {
  const input = Uint8Array.from({ length: 200 }, (_, i) => (i * 37 + 11) % 256)

  it('matches keccak256 for every input length that fits in one block', () => {
    const hasher = new SingleBlockKeccak256()
    const output = new Uint8Array(32)

    for (let length = 0; length < 136; length++) {
      hasher.hash(input, 0, length, output, 0)
      expect(toHex(output)).toBe(toHex(keccak256(input.subarray(0, length))))
    }
  })

  it('reads from an input offset and writes to an output offset', () => {
    const output = new Uint8Array(48).fill(0xee)

    new SingleBlockKeccak256().hash(input, 17, 64, output, 8)

    expect(toHex(output.subarray(8, 40))).toBe(toHex(keccak256(input.subarray(17, 81))))
    expect(output.subarray(0, 8).every(byte => byte === 0xee)).toBe(true)
    expect(output.subarray(40).every(byte => byte === 0xee)).toBe(true)
  })

  it('hashes in place when the output overlaps the input', () => {
    const buffer = input.slice(0, 64)

    new SingleBlockKeccak256().hash(buffer, 0, 64, buffer, 0)

    expect(toHex(buffer.subarray(0, 32))).toBe(toHex(keccak256(input.subarray(0, 64))))
  })

  it('rejects an input of a full block or more', () => {
    expect(() => new SingleBlockKeccak256().hash(input, 0, 136, new Uint8Array(32), 0)).toThrow(
      'Single-block keccak input too long: 136',
    )
  })
})
