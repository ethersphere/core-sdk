import { partition } from '../bytes/encoding.js'

type KeccakState = [
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
]

const IOTA_CONSTANTS = [
  0x00000000, 0x00000001, 0x00000000, 0x00008082, 0x80000000, 0x0000808a, 0x80000000, 0x80008000, 0x00000000,
  0x0000808b, 0x00000000, 0x80000001, 0x80000000, 0x80008081, 0x80000000, 0x00008009, 0x00000000, 0x0000008a,
  0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000, 0x8000808b, 0x80000000,
  0x0000008b, 0x80000000, 0x00008089, 0x80000000, 0x00008003, 0x80000000, 0x00008002, 0x80000000, 0x00000080,
  0x00000000, 0x0000800a, 0x80000000, 0x8000000a, 0x80000000, 0x80008081, 0x80000000, 0x00008080, 0x00000000,
  0x80000001, 0x80000000, 0x80008008,
]

// Typed here and held in locals below: V8 slows down on a plain array once Array.prototype changes.
function createState(): KeccakState {
  return new Int32Array(50) as unknown as KeccakState
}

/**
 * Hashes `bytes` with Keccak-256 (the original, pre-NIST-finalization
 * padding used by Ethereum/Swarm - not FIPS-202 SHA3-256).
 */
export function keccak256(bytes: Uint8Array): Uint8Array {
  return squeeze(absorb(createState(), divideToBlocks(bytes, 0b00000001)))
}

const RATE = 136

/**
 * Keccak-256 for inputs shorter than one 136-byte block, reusing its buffers so hot loops don't allocate.
 */
export class SingleBlockKeccak256 {
  private readonly state = createState()
  private readonly block = new Uint8Array(RATE)
  private readonly view = new DataView(this.block.buffer)

  hash(input: Uint8Array, inputOffset: number, length: number, output: Uint8Array, outputOffset: number): void {
    if (length >= RATE) {
      throw new RangeError(`Single-block keccak input too long: ${length}`)
    }
    const { state, block, view } = this
    block.fill(0)
    block.set(input.subarray(inputOffset, inputOffset + length))
    block[length] = 0b00000001
    block[RATE - 1] = block[RATE - 1]! | 0b10000000
    for (let i = 0; i < 34; i += 2) {
      state[i] = view.getInt32((i + 1) * 4, true)
      state[i + 1] = view.getInt32(i * 4, true)
    }
    for (let i = 34; i < 50; i++) {
      state[i] = 0
    }
    keccakPermutate(state)
    for (let i = 0; i < 8; i += 2) {
      writeInt32LE(output, outputOffset + i * 4, state[i + 1]!)
      writeInt32LE(output, outputOffset + i * 4 + 4, state[i]!)
    }
  }
}

function writeInt32LE(output: Uint8Array, offset: number, value: number): void {
  output[offset] = value
  output[offset + 1] = value >>> 8
  output[offset + 2] = value >>> 16
  output[offset + 3] = value >>> 24
}

// noUncheckedIndexedAccess can't prove bounds for these computed indices, but
// every access here is bounds-safe by construction (loop limits matching the
// array's known length). Asserted inline rather than through a shared helper
// function: routing different-shaped arrays through one function's `arr[i]`
// makes V8's inline cache go megamorphic, measured at ~30-35% slower.
function absorb(state: KeccakState, blocks: number[][]): KeccakState {
  for (const block of blocks) {
    for (let i = 0; i < 34; i += 2) {
      state[i] = state[i]! ^ block[i + 1]!
      state[i + 1] = state[i + 1]! ^ block[i]!
    }
    keccakPermutate(state)
  }
  return state
}

function keccakPermutate(state: KeccakState) {
  let s0 = state[0]
  let s1 = state[1]
  let s2 = state[2]
  let s3 = state[3]
  let s4 = state[4]
  let s5 = state[5]
  let s6 = state[6]
  let s7 = state[7]
  let s8 = state[8]
  let s9 = state[9]
  let s10 = state[10]
  let s11 = state[11]
  let s12 = state[12]
  let s13 = state[13]
  let s14 = state[14]
  let s15 = state[15]
  let s16 = state[16]
  let s17 = state[17]
  let s18 = state[18]
  let s19 = state[19]
  let s20 = state[20]
  let s21 = state[21]
  let s22 = state[22]
  let s23 = state[23]
  let s24 = state[24]
  let s25 = state[25]
  let s26 = state[26]
  let s27 = state[27]
  let s28 = state[28]
  let s29 = state[29]
  let s30 = state[30]
  let s31 = state[31]
  let s32 = state[32]
  let s33 = state[33]
  let s34 = state[34]
  let s35 = state[35]
  let s36 = state[36]
  let s37 = state[37]
  let s38 = state[38]
  let s39 = state[39]
  let s40 = state[40]
  let s41 = state[41]
  let s42 = state[42]
  let s43 = state[43]
  let s44 = state[44]
  let s45 = state[45]
  let s46 = state[46]
  let s47 = state[47]
  let s48 = state[48]
  let s49 = state[49]

  for (let round = 0; round < 24; round++) {
    // theta
    const thetaC0 = s0 ^ s10 ^ s20 ^ s30 ^ s40
    const thetaC1 = s1 ^ s11 ^ s21 ^ s31 ^ s41
    const thetaC2 = s2 ^ s12 ^ s22 ^ s32 ^ s42
    const thetaC3 = s3 ^ s13 ^ s23 ^ s33 ^ s43
    const thetaC4 = s4 ^ s14 ^ s24 ^ s34 ^ s44
    const thetaC5 = s5 ^ s15 ^ s25 ^ s35 ^ s45
    const thetaC6 = s6 ^ s16 ^ s26 ^ s36 ^ s46
    const thetaC7 = s7 ^ s17 ^ s27 ^ s37 ^ s47
    const thetaC8 = s8 ^ s18 ^ s28 ^ s38 ^ s48
    const thetaC9 = s9 ^ s19 ^ s29 ^ s39 ^ s49
    const rotLow0 = (thetaC2 << 1) | (thetaC3 >>> 31)
    const rotHigh0 = (thetaC3 << 1) | (thetaC2 >>> 31)
    const thetaD0 = thetaC8 ^ rotLow0
    const thetaD1 = thetaC9 ^ rotHigh0
    const rotLow1 = (thetaC4 << 1) | (thetaC5 >>> 31)
    const rotHigh1 = (thetaC5 << 1) | (thetaC4 >>> 31)
    const thetaD2 = thetaC0 ^ rotLow1
    const thetaD3 = thetaC1 ^ rotHigh1
    const rotLow2 = (thetaC6 << 1) | (thetaC7 >>> 31)
    const rotHigh2 = (thetaC7 << 1) | (thetaC6 >>> 31)
    const thetaD4 = thetaC2 ^ rotLow2
    const thetaD5 = thetaC3 ^ rotHigh2
    const rotLow3 = (thetaC8 << 1) | (thetaC9 >>> 31)
    const rotHigh3 = (thetaC9 << 1) | (thetaC8 >>> 31)
    const thetaD6 = thetaC4 ^ rotLow3
    const thetaD7 = thetaC5 ^ rotHigh3
    const rotLow4 = (thetaC0 << 1) | (thetaC1 >>> 31)
    const rotHigh4 = (thetaC1 << 1) | (thetaC0 >>> 31)
    const thetaD8 = thetaC6 ^ rotLow4
    const thetaD9 = thetaC7 ^ rotHigh4
    s0 ^= thetaD0
    s1 ^= thetaD1
    s2 ^= thetaD2
    s3 ^= thetaD3
    s4 ^= thetaD4
    s5 ^= thetaD5
    s6 ^= thetaD6
    s7 ^= thetaD7
    s8 ^= thetaD8
    s9 ^= thetaD9
    s10 ^= thetaD0
    s11 ^= thetaD1
    s12 ^= thetaD2
    s13 ^= thetaD3
    s14 ^= thetaD4
    s15 ^= thetaD5
    s16 ^= thetaD6
    s17 ^= thetaD7
    s18 ^= thetaD8
    s19 ^= thetaD9
    s20 ^= thetaD0
    s21 ^= thetaD1
    s22 ^= thetaD2
    s23 ^= thetaD3
    s24 ^= thetaD4
    s25 ^= thetaD5
    s26 ^= thetaD6
    s27 ^= thetaD7
    s28 ^= thetaD8
    s29 ^= thetaD9
    s30 ^= thetaD0
    s31 ^= thetaD1
    s32 ^= thetaD2
    s33 ^= thetaD3
    s34 ^= thetaD4
    s35 ^= thetaD5
    s36 ^= thetaD6
    s37 ^= thetaD7
    s38 ^= thetaD8
    s39 ^= thetaD9
    s40 ^= thetaD0
    s41 ^= thetaD1
    s42 ^= thetaD2
    s43 ^= thetaD3
    s44 ^= thetaD4
    s45 ^= thetaD5
    s46 ^= thetaD6
    s47 ^= thetaD7
    s48 ^= thetaD8
    s49 ^= thetaD9
    // rho and pi
    const piResult0 = s0
    const piResult1 = s1
    const piResult20 = (s2 << 1) | (s3 >>> 31)
    const piResult21 = (s3 << 1) | (s2 >>> 31)
    const piResult40 = (s5 << 30) | (s4 >>> 2)
    const piResult41 = (s4 << 30) | (s5 >>> 2)
    const piResult10 = (s6 << 28) | (s7 >>> 4)
    const piResult11 = (s7 << 28) | (s6 >>> 4)
    const piResult30 = (s8 << 27) | (s9 >>> 5)
    const piResult31 = (s9 << 27) | (s8 >>> 5)
    const piResult32 = (s11 << 4) | (s10 >>> 28)
    const piResult33 = (s10 << 4) | (s11 >>> 28)
    const piResult2 = (s13 << 12) | (s12 >>> 20)
    const piResult3 = (s12 << 12) | (s13 >>> 20)
    const piResult22 = (s14 << 6) | (s15 >>> 26)
    const piResult23 = (s15 << 6) | (s14 >>> 26)
    const piResult42 = (s17 << 23) | (s16 >>> 9)
    const piResult43 = (s16 << 23) | (s17 >>> 9)
    const piResult12 = (s18 << 20) | (s19 >>> 12)
    const piResult13 = (s19 << 20) | (s18 >>> 12)
    const piResult14 = (s20 << 3) | (s21 >>> 29)
    const piResult15 = (s21 << 3) | (s20 >>> 29)
    const piResult34 = (s22 << 10) | (s23 >>> 22)
    const piResult35 = (s23 << 10) | (s22 >>> 22)
    const piResult4 = (s25 << 11) | (s24 >>> 21)
    const piResult5 = (s24 << 11) | (s25 >>> 21)
    const piResult24 = (s26 << 25) | (s27 >>> 7)
    const piResult25 = (s27 << 25) | (s26 >>> 7)
    const piResult44 = (s29 << 7) | (s28 >>> 25)
    const piResult45 = (s28 << 7) | (s29 >>> 25)
    const piResult46 = (s31 << 9) | (s30 >>> 23)
    const piResult47 = (s30 << 9) | (s31 >>> 23)
    const piResult16 = (s33 << 13) | (s32 >>> 19)
    const piResult17 = (s32 << 13) | (s33 >>> 19)
    const piResult36 = (s34 << 15) | (s35 >>> 17)
    const piResult37 = (s35 << 15) | (s34 >>> 17)
    const piResult6 = (s36 << 21) | (s37 >>> 11)
    const piResult7 = (s37 << 21) | (s36 >>> 11)
    const piResult26 = (s38 << 8) | (s39 >>> 24)
    const piResult27 = (s39 << 8) | (s38 >>> 24)
    const piResult28 = (s40 << 18) | (s41 >>> 14)
    const piResult29 = (s41 << 18) | (s40 >>> 14)
    const piResult48 = (s42 << 2) | (s43 >>> 30)
    const piResult49 = (s43 << 2) | (s42 >>> 30)
    const piResult18 = (s45 << 29) | (s44 >>> 3)
    const piResult19 = (s44 << 29) | (s45 >>> 3)
    const piResult38 = (s47 << 24) | (s46 >>> 8)
    const piResult39 = (s46 << 24) | (s47 >>> 8)
    const piResult8 = (s48 << 14) | (s49 >>> 18)
    const piResult9 = (s49 << 14) | (s48 >>> 18)
    // chi
    s0 = piResult0 ^ (~piResult2 & piResult4)
    s1 = piResult1 ^ (~piResult3 & piResult5)
    s2 = piResult2 ^ (~piResult4 & piResult6)
    s3 = piResult3 ^ (~piResult5 & piResult7)
    s4 = piResult4 ^ (~piResult6 & piResult8)
    s5 = piResult5 ^ (~piResult7 & piResult9)
    s6 = piResult6 ^ (~piResult8 & piResult0)
    s7 = piResult7 ^ (~piResult9 & piResult1)
    s8 = piResult8 ^ (~piResult0 & piResult2)
    s9 = piResult9 ^ (~piResult1 & piResult3)
    s10 = piResult10 ^ (~piResult12 & piResult14)
    s11 = piResult11 ^ (~piResult13 & piResult15)
    s12 = piResult12 ^ (~piResult14 & piResult16)
    s13 = piResult13 ^ (~piResult15 & piResult17)
    s14 = piResult14 ^ (~piResult16 & piResult18)
    s15 = piResult15 ^ (~piResult17 & piResult19)
    s16 = piResult16 ^ (~piResult18 & piResult10)
    s17 = piResult17 ^ (~piResult19 & piResult11)
    s18 = piResult18 ^ (~piResult10 & piResult12)
    s19 = piResult19 ^ (~piResult11 & piResult13)
    s20 = piResult20 ^ (~piResult22 & piResult24)
    s21 = piResult21 ^ (~piResult23 & piResult25)
    s22 = piResult22 ^ (~piResult24 & piResult26)
    s23 = piResult23 ^ (~piResult25 & piResult27)
    s24 = piResult24 ^ (~piResult26 & piResult28)
    s25 = piResult25 ^ (~piResult27 & piResult29)
    s26 = piResult26 ^ (~piResult28 & piResult20)
    s27 = piResult27 ^ (~piResult29 & piResult21)
    s28 = piResult28 ^ (~piResult20 & piResult22)
    s29 = piResult29 ^ (~piResult21 & piResult23)
    s30 = piResult30 ^ (~piResult32 & piResult34)
    s31 = piResult31 ^ (~piResult33 & piResult35)
    s32 = piResult32 ^ (~piResult34 & piResult36)
    s33 = piResult33 ^ (~piResult35 & piResult37)
    s34 = piResult34 ^ (~piResult36 & piResult38)
    s35 = piResult35 ^ (~piResult37 & piResult39)
    s36 = piResult36 ^ (~piResult38 & piResult30)
    s37 = piResult37 ^ (~piResult39 & piResult31)
    s38 = piResult38 ^ (~piResult30 & piResult32)
    s39 = piResult39 ^ (~piResult31 & piResult33)
    s40 = piResult40 ^ (~piResult42 & piResult44)
    s41 = piResult41 ^ (~piResult43 & piResult45)
    s42 = piResult42 ^ (~piResult44 & piResult46)
    s43 = piResult43 ^ (~piResult45 & piResult47)
    s44 = piResult44 ^ (~piResult46 & piResult48)
    s45 = piResult45 ^ (~piResult47 & piResult49)
    s46 = piResult46 ^ (~piResult48 & piResult40)
    s47 = piResult47 ^ (~piResult49 & piResult41)
    s48 = piResult48 ^ (~piResult40 & piResult42)
    s49 = piResult49 ^ (~piResult41 & piResult43)
    // iota
    s0 ^= IOTA_CONSTANTS[round * 2]!
    s1 ^= IOTA_CONSTANTS[round * 2 + 1]!
  }

  state[0] = s0
  state[1] = s1
  state[2] = s2
  state[3] = s3
  state[4] = s4
  state[5] = s5
  state[6] = s6
  state[7] = s7
  state[8] = s8
  state[9] = s9
  state[10] = s10
  state[11] = s11
  state[12] = s12
  state[13] = s13
  state[14] = s14
  state[15] = s15
  state[16] = s16
  state[17] = s17
  state[18] = s18
  state[19] = s19
  state[20] = s20
  state[21] = s21
  state[22] = s22
  state[23] = s23
  state[24] = s24
  state[25] = s25
  state[26] = s26
  state[27] = s27
  state[28] = s28
  state[29] = s29
  state[30] = s30
  state[31] = s31
  state[32] = s32
  state[33] = s33
  state[34] = s34
  state[35] = s35
  state[36] = s36
  state[37] = s37
  state[38] = s38
  state[39] = s39
  state[40] = s40
  state[41] = s41
  state[42] = s42
  state[43] = s43
  state[44] = s44
  state[45] = s45
  state[46] = s46
  state[47] = s47
  state[48] = s48
  state[49] = s49
}

function divideToBlocks(bytes: Uint8Array, paddingByte: 0b00000001 | 0b00000110): number[][] {
  if (!bytes.length) {
    const padding = new Uint8Array(136)
    padding[0] = paddingByte
    padding[135] = 0b10000000
    return [bytesToNumbers(padding)]
  }
  const blocks = partition(bytes, 136)
  const lastBlock = blocks[blocks.length - 1]!
  if (lastBlock.length < 136) {
    const padded = new Uint8Array(136)
    padded.set(lastBlock)
    padded[lastBlock.length] = paddingByte
    padded[135] = padded[135]! | 0b10000000
    blocks[blocks.length - 1] = padded
  }
  if (lastBlock.length === 136) {
    const padding = new Uint8Array(136)
    padding[0] = paddingByte
    padding[135] = 0b10000000
    blocks.push(padding)
  }
  return blocks.map(bytesToNumbers)
}

function bytesToNumbers(bytes: Uint8Array): number[] {
  const numbers: number[] = []
  for (let i = 0; i < bytes.length; i += 4) {
    numbers.push(bytes[i]! | (bytes[i + 1]! << 8) | (bytes[i + 2]! << 16) | (bytes[i + 3]! << 24))
  }
  return numbers
}

function squeeze(state: KeccakState): Uint8Array {
  return new Uint8Array([
    state[1],
    state[1] >> -24,
    state[1] >> -16,
    state[1] >> -8,
    state[0],
    state[0] >> 8,
    state[0] >> 16,
    state[0] >> 24,
    state[3],
    state[3] >> -24,
    state[3] >> -16,
    state[3] >> -8,
    state[2],
    state[2] >> 8,
    state[2] >> 16,
    state[2] >> 24,
    state[5],
    state[5] >> -24,
    state[5] >> -16,
    state[5] >> -8,
    state[4],
    state[4] >> 8,
    state[4] >> 16,
    state[4] >> 24,
    state[7],
    state[7] >> -24,
    state[7] >> -16,
    state[7] >> -8,
    state[6],
    state[6] >> 8,
    state[6] >> 16,
    state[6] >> 24,
  ])
}
