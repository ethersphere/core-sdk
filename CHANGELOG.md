# Changelog

## [2.1.1](https://github.com/ethersphere/core-sdk/compare/core-sdk-v2.1.0...core-sdk-v2.1.1) (2026-12-15)


### Bug Fixes

* keep keccak256 fast when Array.prototype changes after it has run ([#64](https://github.com/ethersphere/core-sdk/issues/64)) ([a836cc8](https://github.com/ethersphere/core-sdk/commit/a836cc8e865907f0760b0f437e3c6d3db6431c80))

## [2.1.0](https://github.com/ethersphere/core-sdk/compare/core-sdk-v2.0.0...core-sdk-v2.1.0) (2026-12-14)


### Features

* add ActReference class ([#62](https://github.com/ethersphere/core-sdk/issues/62)) ([d6b24e8](https://github.com/ethersphere/core-sdk/commit/d6b24e8de87aa2d7aec9fe8b5f1fa55d8e36bde6))
* byte-range joining and getSize in ChunkJoiner ([#59](https://github.com/ethersphere/core-sdk/issues/59)) ([8cd2d06](https://github.com/ethersphere/core-sdk/commit/8cd2d06da2d3c4ce557721c014acc15e6a1dc310))

## [2.0.0](https://github.com/ethersphere/core-sdk/compare/core-sdk-v1.0.0...core-sdk-v2.0.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* apply redundancy in MantarayNode#saveRecursively ([#54](https://github.com/ethersphere/core-sdk/issues/54))

### Bug Fixes

* apply redundancy in MantarayNode#saveRecursively ([#54](https://github.com/ethersphere/core-sdk/issues/54)) ([3f8ed55](https://github.com/ethersphere/core-sdk/commit/3f8ed55ef06f373b78d61e327ba86635246039fd))
* minor adjustments ([#57](https://github.com/ethersphere/core-sdk/issues/57)) ([8fa4a42](https://github.com/ethersphere/core-sdk/commit/8fa4a4298849fbbba8e00588e1015ed8b1993827))
* share modules across subpath builds ([#50](https://github.com/ethersphere/core-sdk/issues/50)) ([692140c](https://github.com/ethersphere/core-sdk/commit/692140c3b698930b0251b935aa65ae0e429c8e20))
* zero-pad short shards in rsDecode and rsEncode ([#56](https://github.com/ethersphere/core-sdk/issues/56)) ([bfccf48](https://github.com/ethersphere/core-sdk/commit/bfccf48a301de2693021957a7a5a15504b394307))


### Performance Improvements

* improve bmt chunk hashing ([#52](https://github.com/ethersphere/core-sdk/issues/52)) ([ec46a02](https://github.com/ethersphere/core-sdk/commit/ec46a020e9fcfc3bd94a02158ece5b83cfc0da5e))
* improve encrypted splitting ([#51](https://github.com/ethersphere/core-sdk/issues/51)) ([fe1633f](https://github.com/ethersphere/core-sdk/commit/fe1633f2dcdb82b0693d941982015614f87460fd))
* improve stamp() performance ([#45](https://github.com/ethersphere/core-sdk/issues/45)) ([d7f3c56](https://github.com/ethersphere/core-sdk/commit/d7f3c56092ed1c5705f6a932b69aaa2855dfb81d))

## [1.0.0](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.3.0...core-sdk-v1.0.0) (2026-11-26)


### ⚠ BREAKING CHANGES

* give ChunkSplitter an options constructor that emits every chunk ([#35](https://github.com/ethersphere/core-sdk/issues/35))

### Features

* accept a reference in ChunkJoiner.collect ([#36](https://github.com/ethersphere/core-sdk/issues/36)) ([b1d9245](https://github.com/ethersphere/core-sdk/commit/b1d9245f5e07c29ceabf35d3d0c12ecc7cf191b7))
* chunk jointer integrity check mode ([#34](https://github.com/ethersphere/core-sdk/issues/34)) ([55aa145](https://github.com/ethersphere/core-sdk/commit/55aa145159181171b8e6bc1b9d4608172678fc82))
* give ChunkSplitter an options constructor that emits every chunk ([#35](https://github.com/ethersphere/core-sdk/issues/35)) ([9f4846d](https://github.com/ethersphere/core-sdk/commit/9f4846dfd25d8910f7efc571bb9d7ca9873d6e49))

## [0.3.0](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.2.2...core-sdk-v0.3.0) (2026-10-27)


### Features

* add components for pubsub ([#22](https://github.com/ethersphere/core-sdk/issues/22)) ([db0ab1d](https://github.com/ethersphere/core-sdk/commit/db0ab1d7c913dfb46270cd585d2bc4f011f3d751))


### Bug Fixes

* expose chunk address in chunksplitter ([#24](https://github.com/ethersphere/core-sdk/issues/24)) ([babc2b9](https://github.com/ethersphere/core-sdk/commit/babc2b9e8cb33f30bca6aa9d5e38748bb8125b8e))

## [0.2.2](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.2.1...core-sdk-v0.2.2) (2026-10-13)


### Bug Fixes

* make possible to hydrate mantaray node ([#20](https://github.com/ethersphere/core-sdk/issues/20)) ([cdc531f](https://github.com/ethersphere/core-sdk/commit/cdc531f77723f1ee794373caababd6669cf9c0c8))

## [0.2.1](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.2.0...core-sdk-v0.2.1) (2026-09-28)


### Bug Fixes

* rename misleading byte method ([#18](https://github.com/ethersphere/core-sdk/issues/18)) ([847b932](https://github.com/ethersphere/core-sdk/commit/847b9326a881bb72812180081715d5f4182b77ea))

## [0.2.0](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.1.1...core-sdk-v0.2.0) (2026-09-25)


### Features

* make Bytes primitive inspectable ([4356bee](https://github.com/ethersphere/core-sdk/commit/4356beedb12a6c9ba9fc3651c60b421860f35c06))


### Bug Fixes

* address leftover open bugs ([#17](https://github.com/ethersphere/core-sdk/issues/17)) ([d977750](https://github.com/ethersphere/core-sdk/commit/d977750faecb133fb0d014a90a7df9608ef96f2b))
* all zero obfuscation key for unencrypted mantaray nodes ([96bbcb9](https://github.com/ethersphere/core-sdk/commit/96bbcb9ae2a36665659c01ff6c587a93dca9f992))
* chunk splitter lack of emit ([6a90a25](https://github.com/ethersphere/core-sdk/commit/6a90a25bc36f4d95b9d621912ab02824047c9abc))
* falsely reported leaf level ([0db3af9](https://github.com/ethersphere/core-sdk/commit/0db3af933c440b58cf218349176cb214db68d52a))
* mantaray fork editing ([#16](https://github.com/ethersphere/core-sdk/issues/16)) ([857b153](https://github.com/ethersphere/core-sdk/commit/857b1531575a5d5bdd064cf218d16cd2ad250d3a))
* simplify symbol format ([939a020](https://github.com/ethersphere/core-sdk/commit/939a020ef479cb4b5464865dca63dfad5142eae5))
* use the right modulus when redundancy used ([0c09d7f](https://github.com/ethersphere/core-sdk/commit/0c09d7fbc9d317461098be58d03174e62f0988b9))

## [0.1.1](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.1.0...core-sdk-v0.1.1) (2026-08-18)


### Bug Fixes

* **ci:** publish with the npm CLI so OIDC trusted publishing works ([9084e30](https://github.com/ethersphere/core-sdk/commit/9084e3019c4e8e8878972833b6cea55ba5e5a694))
* **ci:** publish with the npm CLI so OIDC trusted publishing works ([4907740](https://github.com/ethersphere/core-sdk/commit/4907740b64d040d9d38de6904205f59a7947443b))

## [0.1.0](https://github.com/ethersphere/core-sdk/compare/core-sdk-v0.0.1...core-sdk-v0.1.0) (2026-08-18)


### Features

* add easily copiable functions, classes ([bba6cfc](https://github.com/ethersphere/core-sdk/commit/bba6cfc5fcfa0c863cc32598620debe61cacc00e))
* add mantaray ([f762973](https://github.com/ethersphere/core-sdk/commit/f76297321a5774cf6b63623e69857fb193dfb5a6))
* add rest of the copiable ones ([337b5f4](https://github.com/ethersphere/core-sdk/commit/337b5f4c1925080709324d01a46657c937d3ff42))
* add rsDecode ([d53c9e1](https://github.com/ethersphere/core-sdk/commit/d53c9e17f573fff5393e10f2e99bffe7af1f1ac7))
* add soc functions ([2b59c3f](https://github.com/ethersphere/core-sdk/commit/2b59c3fcedb0369c2a7255092e9973f09b67c539))
* cac related functions ([762b938](https://github.com/ethersphere/core-sdk/commit/762b9382cddc9a868adfb2a436abad0893062158))
* chunk splitter/joiner ([24dc672](https://github.com/ethersphere/core-sdk/commit/24dc672eab172452d09e4939f0018103636b59b5))
* copy keccak, add perf test, add ci setup ([b3ef379](https://github.com/ethersphere/core-sdk/commit/b3ef37923d215b1add13f5a79b01904e09ad959c))
* initial commit ([1b379a4](https://github.com/ethersphere/core-sdk/commit/1b379a40b0e126e05dd883238557f0769cfec4a6))
* keys and ecdsa modules ([9223f69](https://github.com/ethersphere/core-sdk/commit/9223f695a7c1aca13dee3295cf70a3b4742c270d))
* make chunkjoiner work \w erasure coding ([f77fa2f](https://github.com/ethersphere/core-sdk/commit/f77fa2f7dabf99229de9067b12c4ac4ed25aa165))
* stamper ([1bff49f](https://github.com/ethersphere/core-sdk/commit/1bff49f6cf06a98c60a446af539348c4e6701fac))
* typed keys ([361524b](https://github.com/ethersphere/core-sdk/commit/361524bdf2213dab8d5fd482b6c2576ad195d295))


### Bug Fixes

* build-related bug ([e80bf69](https://github.com/ethersphere/core-sdk/commit/e80bf69a68c80c5e768b082b1881c50851c8ed0a))
* **ci:** move release-please settings into a config file ([e900705](https://github.com/ethersphere/core-sdk/commit/e900705dfa40ead6a903aede7ce5e4668a796eca))
* mantaray edge case ([bdeae8a](https://github.com/ethersphere/core-sdk/commit/bdeae8a65dfedc7790fa6e6de7d6dad370da510d))
* mantaray node logic ([17617a6](https://github.com/ethersphere/core-sdk/commit/17617a620e2db1900413486d4611afb1857c5555))
* regex in bytes ([21d04ae](https://github.com/ethersphere/core-sdk/commit/21d04aebc0371d248c676198bfd83e84e7c3cc63))
* typo ([2beba8f](https://github.com/ethersphere/core-sdk/commit/2beba8f1b88bae61006a6101cab68718f3501c69))
