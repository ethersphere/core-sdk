import { describe, expect, it } from 'vitest'
import { ActReference } from '../src/act/act-reference.js'
import { Bytes } from '../src/bytes/bytes.js'

const body = new Uint8Array(64).fill(0xab)
const nonce = new Uint8Array(16).fill(0xcd)

function withVersionByte(nonceLength: number, versionByte: number): Uint8Array {
  return Bytes.concat(body, new Uint8Array(nonceLength).fill(0xcd), new Uint8Array([versionByte]))
}

describe('ActReference', () => {
  it('seals a version 1 reference as body, nonce and version byte', () => {
    const reference = ActReference.seal(body, nonce)

    expect(reference.length).toBe(ActReference.LENGTH)
    expect(reference.toUint8Array()[80]).toBe(0x10)
    expect(reference.version).toBe(1)
    expect(reference.body).toEqual(body)
    expect(reference.nonce).toEqual(nonce)
    expect(reference.isLegacy()).toBe(false)
  })

  it('parses a version 1 reference from hex', () => {
    const hex = ActReference.seal(body, nonce).toHex()

    expect(new ActReference(hex).nonce).toEqual(nonce)
  })

  it('reads 32 and 64 byte references as legacy', () => {
    for (const length of [32, 64]) {
      const reference = new ActReference(new Uint8Array(length).fill(1))

      expect(reference.isLegacy()).toBe(true)
      expect(reference.version).toBe(0)
      expect(reference.nonce).toBeNull()
      expect(reference.body).toEqual(new Uint8Array(length).fill(1))
    }
  })

  it('accepts a version 1 reference with another nonce length, like Bee', () => {
    const reference = new ActReference(withVersionByte(2, 2))

    expect(reference.version).toBe(1)
    expect(reference.nonce).toEqual(new Uint8Array(2).fill(0xcd))
  })

  it('rejects lengths that are neither legacy nor odd', () => {
    for (const length of [31, 33, 63, 65, 66, 80, 82]) {
      expect(() => new ActReference(new Uint8Array(length)), `length ${length}`).toThrow(
        `Invalid ACT reference: length ${length}`,
      )
    }
  })

  it('rejects a zero version byte', () => {
    expect(() => new ActReference(withVersionByte(16, 0))).toThrow(
      'Invalid ACT reference: version byte 0, nonce length 16',
    )
  })

  it('rejects a version byte that is not a multiple of the nonce length', () => {
    expect(() => new ActReference(withVersionByte(16, 17))).toThrow(
      'Invalid ACT reference: version byte 17, nonce length 16',
    )
  })

  it('rejects unknown versions', () => {
    expect(() => new ActReference(withVersionByte(16, 32))).toThrow('Unsupported ACT reference version: 2')
  })

  it('rejects sealing a body that is not 64 bytes', () => {
    expect(() => ActReference.seal(new Uint8Array(32), nonce)).toThrow(
      'ActReference#seal: encrypted reference must be 64 bytes, got 32',
    )
  })

  it('rejects sealing a nonce that is not 16 bytes', () => {
    expect(() => ActReference.seal(body, new Uint8Array(8))).toThrow('ActReference#seal: nonce must be 16 bytes, got 8')
  })
})
