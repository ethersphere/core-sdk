import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { Bytes } from '../../src/bytes/bytes.js'
import { uint8ArrayToHex } from '../../src/bytes/encoding.js'
import { Reference } from '../../src/bytes/reference.js'
import { makeContentAddressedChunk } from '../../src/chunk/cac.js'
import { makeSingleOwnerChunk, unmarshalSingleOwnerChunk } from '../../src/chunk/soc.js'

const BUILD_DIR = resolve('.tmp/cross-subpath-build')

class ForeignBytes {
  constructor(private readonly bytes: Uint8Array) {}

  get length(): number {
    return this.bytes.length
  }

  toUint8Array(): Uint8Array {
    return new Uint8Array(this.bytes)
  }
}

function asBytes(value: ForeignBytes): Bytes {
  return value as unknown as Bytes
}

function runInBuild(format: 'esm' | 'cjs'): unknown {
  const extension = format === 'esm' ? 'js' : 'cjs'
  const load = (subpath: string) =>
    format === 'esm'
      ? `await import(${JSON.stringify(`${BUILD_DIR}/${subpath}.${extension}`)})`
      : `require(${JSON.stringify(`${BUILD_DIR}/${subpath}.${extension}`)})`
  const script = `
    (async () => {
      const root = ${load('index')}
      const { Bytes, uint8ArrayToHex } = ${load('bytes/index')}
      const { ChunkBuilder, makeContentAddressedChunk, makeSingleOwnerChunk, unmarshalSingleOwnerChunk } = ${load('chunk/index')}
      const ref = new ChunkBuilder(1n).hash()
      const soc = makeSingleOwnerChunk(makeContentAddressedChunk('hello'), new Uint8Array(32).fill(1), 1234n)
      console.log(JSON.stringify({
        sameClassAsBytesSubpath: ref instanceof Bytes,
        sameClassAsRoot: ref instanceof root.Bytes,
        concatHex: uint8ArrayToHex(Bytes.concat(ref)),
        rootConcatHex: root.uint8ArrayToHex(root.Bytes.concat(ref)),
        refHex: ref.toHex(),
        socAddress: unmarshalSingleOwnerChunk(new Bytes(soc.data), soc.address).address.toHex(),
        expectedSocAddress: soc.address.toHex(),
      }))
    })()
  `
  const args = format === 'esm' ? ['--input-type=module', '-e', script] : ['--input-type=commonjs', '-e', script]
  return JSON.parse(execFileSync(process.execPath, args, { encoding: 'utf8' }))
}

describe('built subpaths share one Bytes class', () => {
  beforeAll(() => {
    execFileSync(process.execPath, ['scripts/build.mjs', BUILD_DIR], { stdio: 'ignore' })
  }, 60_000)

  for (const format of ['esm', 'cjs'] as const) {
    it(`keeps instanceof Bytes and Bytes.concat working across subpaths in the ${format} build`, () => {
      const result = runInBuild(format) as Record<string, unknown>

      expect(result.sameClassAsBytesSubpath).toBe(true)
      expect(result.sameClassAsRoot).toBe(true)
      expect(result.concatHex).toBe(result.refHex)
      expect(result.rootConcatHex).toBe(result.refHex)
      expect(result.socAddress).toBe(result.expectedSocAddress)
    })
  }
})

describe('Bytes from another copy of core-sdk', () => {
  const raw = new Uint8Array(32).map((_, i) => i + 1)

  it('is concatenated by its bytes, not as zeros', () => {
    const concatenated = Bytes.concat(asBytes(new ForeignBytes(raw)), new Uint8Array([0xff]))

    expect(uint8ArrayToHex(concatenated)).toBe(uint8ArrayToHex(raw) + 'ff')
  })

  it('is accepted by typed constructors', () => {
    expect(new Reference(asBytes(new ForeignBytes(raw))).toUint8Array()).toEqual(raw)
  })

  it('is accepted by unmarshalSingleOwnerChunk', () => {
    const soc = makeSingleOwnerChunk(makeContentAddressedChunk('hello'), new Uint8Array(32).fill(1), 1234n)
    const unmarshalled = unmarshalSingleOwnerChunk(asBytes(new ForeignBytes(soc.data)), soc.address)

    expect(unmarshalled.address.toHex()).toBe(soc.address.toHex())
  })
})
