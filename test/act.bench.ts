import { bench } from 'vitest'
import { Act } from '../src/act/act.js'
import { deserializeGranteeList, serializeGranteeList } from '../src/act/grantee-list.js'
import { Bytes } from '../src/bytes/bytes.js'
import { PrivateKey } from '../src/bytes/private-key.js'
import { Reference } from '../src/bytes/reference.js'
import { SplitChunk } from '../src/chunk/chunk-splitter.js'

const key = (seed: string) => new PrivateKey(Bytes.keccak256(Bytes.fromUtf8(seed)))
const publisher = key('publisher')
const granteeKeys = (count: number) => Array.from({ length: count }, (_, i) => key(`grantee ${i}`).publicKey())

const chunks = new Map<string, Uint8Array>()
const fetch = async (address: Reference) => chunks.get(address.toHex())!
const onChunk = async (chunk: SplitChunk) => {
  chunks.set(chunk.address.toHex(), chunk.data)
}

const hundredGrantees = granteeKeys(100)
const serializedList = serializeGranteeList(granteeKeys(2000))
const { history } = await Act.updateGrantees({ privateKey: publisher, add: hundredGrantees, fetch, onChunk })

bench('deserializeGranteeList 2000 grantees', () => {
  deserializeGranteeList(serializedList)
})

bench('Act.updateGrantees create a history with 100 grantees', async () => {
  await Act.updateGrantees({ privateKey: publisher, add: hundredGrantees, fetch, onChunk })
})

bench('Act.updateGrantees revoke one of 100 grantees', async () => {
  await Act.updateGrantees({ privateKey: publisher, history, revoke: [hundredGrantees[0]!], fetch, onChunk })
})
