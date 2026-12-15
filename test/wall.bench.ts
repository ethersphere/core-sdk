import { bench } from 'vitest'
import { numberToUint256 } from '../src/bytes/encoding.js'
import { PrivateKey } from '../src/bytes/private-key.js'
import { Topic } from '../src/bytes/topic.js'
import { findWallSpan, makeWallEntry, unmarshalWallEntry } from '../src/chunk/wall.js'

const TOPIC = Topic.fromString('swip-66 mode-3 test wall')
const KEY = new PrivateKey(numberToUint256(1n, 'BE'))
const OWNER = KEY.publicKey().address()
const SPAN = 3246n
const ENTRY = makeWallEntry(TOPIC, KEY, SPAN)

bench('findWallSpan 1000 tries', () => {
  findWallSpan(TOPIC, OWNER, SPAN - 999n)
})

bench('makeWallEntry (sign) at a known span', () => {
  makeWallEntry(TOPIC, KEY, SPAN)
})

bench('unmarshalWallEntry (recover + check)', () => {
  unmarshalWallEntry(TOPIC, ENTRY.data)
})
