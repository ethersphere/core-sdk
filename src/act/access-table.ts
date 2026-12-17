import { hexToUint8Array, uint8ArrayToHex } from '../bytes/encoding.js'

const ENCODER = new TextEncoder()
const DECODER = new TextDecoder()
const HEX = /^[0-9a-f]+$/

interface SimpleManifestJson {
  entries?: Record<string, { reference?: unknown }>
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseEntries(json: unknown): Map<string, string> {
  if (!isRecord(json) || (json.entries !== undefined && !isRecord(json.entries))) {
    throw new Error('Invalid ACT: not a simple manifest')
  }

  const entries = new Map<string, string>()

  for (const [key, entry] of Object.entries((json as SimpleManifestJson).entries ?? {})) {
    if (!isRecord(entry) || typeof entry.reference !== 'string' || !HEX.test(entry.reference)) {
      throw new Error(`Invalid ACT entry: ${key}`)
    }
    entries.set(key, entry.reference)
  }

  return entries
}

export class AccessTable {
  private readonly entries: Map<string, string>
  private puts = 0

  private constructor(entries: Map<string, string>) {
    this.entries = entries
  }

  static empty(): AccessTable {
    return new AccessTable(new Map())
  }

  static parse(data: Uint8Array): AccessTable {
    let json: unknown

    try {
      json = JSON.parse(DECODER.decode(data))
    } catch {
      throw new Error('Invalid ACT: not JSON')
    }

    return new AccessTable(parseEntries(json))
  }

  get(lookupKey: Uint8Array): Uint8Array | null {
    const value = this.entries.get(uint8ArrayToHex(lookupKey))

    return value === undefined ? null : hexToUint8Array(value)
  }

  put(lookupKey: Uint8Array, value: Uint8Array): void {
    this.entries.set(uint8ArrayToHex(lookupKey), uint8ArrayToHex(value))
    this.puts++
  }

  get size(): number {
    return this.entries.size
  }

  hasChanges(): boolean {
    return this.puts > 0
  }

  serialize(): Uint8Array {
    if (this.entries.size === 0) {
      return ENCODER.encode('{}')
    }

    const keys = [...this.entries.keys()].sort()
    const entries = keys.map(key => `${JSON.stringify(key)}:{"reference":${JSON.stringify(this.entries.get(key))}}`)

    return ENCODER.encode(`{"entries":{${entries.join(',')}}}`)
  }
}
