import { afterAll, beforeAll, describe, expect, it } from 'vitest'

type Keccak = typeof import('../../src/crypto/keccak.js')

const HASHES_PER_ROUND = 3000
const ROUNDS = 5
const MAX_SLOWDOWN = 3

const originalIndexOf = Array.prototype.indexOf

function loadFreshCopy(name: string): Promise<Keccak> {
  return import(/* @vite-ignore */ `../../src/crypto/keccak.js?${name}`)
}

function fastestRound(hash: () => void): number {
  const rounds = Array.from({ length: ROUNDS }, () => {
    const start = performance.now()
    for (let i = 0; i < HASHES_PER_ROUND; i++) hash()
    return performance.now() - start
  })
  return Math.min(...rounds)
}

// Svelte replaces Array.prototype methods like this in development.
describe('hashing after Array.prototype changes', () => {
  const input = new Uint8Array(64).fill(0x42)
  const output = new Uint8Array(32)
  let usedBefore: Keccak
  let loadedAfter: Keccak

  beforeAll(async () => {
    usedBefore = await loadFreshCopy('used-before')
    for (let i = 0; i < 7; i++) usedBefore.keccak256(input)

    Array.prototype.indexOf = function (...args) {
      return originalIndexOf.apply(this, args)
    }
    loadedAfter = await loadFreshCopy('loaded-after')
  })

  afterAll(() => {
    Array.prototype.indexOf = originalIndexOf
  })

  it('keeps keccak256 as fast as a copy loaded after the change', () => {
    const expected = fastestRound(() => loadedAfter.keccak256(input))
    const actual = fastestRound(() => usedBefore.keccak256(input))

    expect(actual / expected).toBeLessThan(MAX_SLOWDOWN)
  })

  it('keeps SingleBlockKeccak256 as fast as a copy loaded after the change', () => {
    const reference = new loadedAfter.SingleBlockKeccak256()
    const hasher = new usedBefore.SingleBlockKeccak256()
    const expected = fastestRound(() => reference.hash(input, 0, input.length, output, 0))
    const actual = fastestRound(() => hasher.hash(input, 0, input.length, output, 0))

    expect(actual / expected).toBeLessThan(MAX_SLOWDOWN)
  })
})
