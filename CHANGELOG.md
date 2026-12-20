# Changelog

## [0.19.5](https://github.com/mileszim/seekrit/compare/proxy-v0.19.4...proxy-v0.19.5) (2026-12-18)


### Dependencies

* **deps:** bump the rust group across 6 directories with 5 updates ([#850](https://github.com/mileszim/seekrit/issues/850)) ([80fba7c](https://github.com/mileszim/seekrit/commit/80fba7c03fb9db5fbbdf0ff0de4f16368895519d))

## [0.19.4](https://github.com/mileszim/seekrit/compare/proxy-v0.19.3...proxy-v0.19.4) (2026-12-16)


### Dependencies

* **deps:** bump hyper-util ([#823](https://github.com/mileszim/seekrit/issues/823)) ([72afc0e](https://github.com/mileszim/seekrit/commit/72afc0e8dbdea3aeef9f1d7d3293cf3c61c9617c))
* **deps:** bump the docker-base-images group across 6 directories with 1 update ([#813](https://github.com/mileszim/seekrit/issues/813)) ([4c3f54e](https://github.com/mileszim/seekrit/commit/4c3f54eb3d8ac26933919ffbe7ecba45097e9d6a))

## [0.19.3](https://github.com/mileszim/seekrit/compare/proxy-v0.19.2...proxy-v0.19.3) (2026-12-14)


### Dependencies

* **deps:** bump the rust group across 11 directories with 6 updates ([#802](https://github.com/mileszim/seekrit/issues/802)) ([29205f2](https://github.com/mileszim/seekrit/commit/29205f27e5b8d8a095209e69fbf8784c6dfa7707))

## [0.19.2](https://github.com/mileszim/seekrit/compare/proxy-v0.19.1...proxy-v0.19.2) (2026-12-09)


### Dependencies

* **deps:** bump toml from 0.8.23 to 1.2.3+spec-1.1.0 in /apps/proxy ([#757](https://github.com/mileszim/seekrit/issues/757)) ([076c785](https://github.com/mileszim/seekrit/commit/076c7854145351d7705ac2740090c6fe538aafc3))

## [0.19.1](https://github.com/mileszim/seekrit/compare/proxy-v0.19.0...proxy-v0.19.1) (2026-12-08)


### Dependencies

* **deps:** bump the rust group across 8 directories with 9 updates ([#756](https://github.com/mileszim/seekrit/issues/756)) ([d4aef1a](https://github.com/mileszim/seekrit/commit/d4aef1a9e76ff2713bf76ce897a4b04ac9ce0e71))

## [0.19.0](https://github.com/mileszim/seekrit/compare/proxy-v0.18.0...proxy-v0.19.0) (2026-12-06)


### Features

* **proxy:** X25519MLKEM768 on both TLS legs and a P-384 interception CA ([#736](https://github.com/mileszim/seekrit/issues/736)) ([df7cd16](https://github.com/mileszim/seekrit/commit/df7cd16dbec2046897e03c780e3b0c8c84577394))

## [0.18.0](https://github.com/mileszim/seekrit/compare/proxy-v0.17.0...proxy-v0.18.0) (2026-12-05)


### Features

* **clients:** resolve ML-KEM-1024 with existing workload credentials ([#710](https://github.com/mileszim/seekrit/issues/710)) ([9f677cb](https://github.com/mileszim/seekrit/commit/9f677cb2bb737c001150ef0192f1a3c98a9e21c5))

## [0.17.0](https://github.com/mileszim/seekrit/compare/proxy-v0.16.2...proxy-v0.17.0) (2026-12-03)


### Features

* **resolve:** support generation-aware live reads and caches ([#692](https://github.com/mileszim/seekrit/issues/692)) ([9d75f3d](https://github.com/mileszim/seekrit/commit/9d75f3d1c13e89734c2fdb78d19b3607061044c6))

## [0.16.2](https://github.com/mileszim/seekrit/compare/proxy-v0.16.1...proxy-v0.16.2) (2026-11-17)


### Dependencies

* **deps:** bump the rust group across 4 directories with 2 updates ([#657](https://github.com/mileszim/seekrit/issues/657)) ([19ae8ac](https://github.com/mileszim/seekrit/commit/19ae8ac8a6ce2bcf88bb6bdaa8ffe5d4e7e6dcf3))

## [0.16.1](https://github.com/mileszim/seekrit/compare/proxy-v0.16.0...proxy-v0.16.1) (2026-11-15)


### Bug Fixes

* restore wasm and proxy CI on Rust 1.100 ([#638](https://github.com/mileszim/seekrit/issues/638)) ([d51a5ab](https://github.com/mileszim/seekrit/commit/d51a5abef2d96291de79442c06810448b7bd8657))

## [0.16.0](https://github.com/mileszim/seekrit/compare/proxy-v0.15.0...proxy-v0.16.0) (2026-11-12)


### Features

* substitute placeholders inside Authorization: Basic credentials ([#593](https://github.com/mileszim/seekrit/issues/593)) ([b0cf4b6](https://github.com/mileszim/seekrit/commit/b0cf4b66dc23d365667a591664c5307088a1954a))

## [0.15.0](https://github.com/mileszim/seekrit/compare/proxy-v0.14.0...proxy-v0.15.0) (2026-11-08)


### Features

* let agent policy rules name ports from the dashboard and CLI ([#561](https://github.com/mileszim/seekrit/issues/561)) ([42374f1](https://github.com/mileszim/seekrit/commit/42374f1ed7deea4afdfd9b00cbf61b0a292759d8))

## [0.14.0](https://github.com/mileszim/seekrit/compare/proxy-v0.13.0...proxy-v0.14.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **proxy:** match forward-proxy rules on port and scheme, not host alone ([#560](https://github.com/mileszim/seekrit/issues/560))

### Bug Fixes

* **proxy:** match forward-proxy rules on port and scheme, not host alone ([#560](https://github.com/mileszim/seekrit/issues/560)) ([94ed0ac](https://github.com/mileszim/seekrit/commit/94ed0ac1a91e6a37711e8faaa07315064be9ac37))

## [0.13.0](https://github.com/mileszim/seekrit/compare/proxy-v0.12.7...proxy-v0.13.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542))

### Bug Fixes

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542)) ([109d2fa](https://github.com/mileszim/seekrit/commit/109d2fa9a5acbde593d5a96690a2613f1d9d1388))

## [0.12.7](https://github.com/mileszim/seekrit/compare/proxy-v0.12.6...proxy-v0.12.7) (2026-10-27)


### Dependencies

* **deps:** bump opentelemetry-otlp ([#536](https://github.com/mileszim/seekrit/issues/536)) ([0643b16](https://github.com/mileszim/seekrit/commit/0643b16d245e56bd820cf28555f54b7cfa6ad380))
* **deps:** bump the rust group across 5 directories with 5 updates ([#537](https://github.com/mileszim/seekrit/issues/537)) ([c26572b](https://github.com/mileszim/seekrit/commit/c26572bb5c5e085cfc971deaf20581295f7f38ae))

## [0.12.6](https://github.com/mileszim/seekrit/compare/proxy-v0.12.5...proxy-v0.12.6) (2026-10-26)


### Dependencies

* **deps:** bump the rust group across 9 directories with 4 updates ([#520](https://github.com/mileszim/seekrit/issues/520)) ([606ac96](https://github.com/mileszim/seekrit/commit/606ac9658ee7d4404e36deecc516013722c18693))
* **deps:** bump the rust-telemetry group across 1 directory with 4 updates ([#519](https://github.com/mileszim/seekrit/issues/519)) ([bdb6508](https://github.com/mileszim/seekrit/commit/bdb650811a5434b6e932615ec4738860a47f75b5))

## [0.12.5](https://github.com/mileszim/seekrit/compare/proxy-v0.12.4...proxy-v0.12.5) (2026-10-15)


### Dependencies

* **deps:** bump the rust group across 5 directories with 4 updates ([#512](https://github.com/mileszim/seekrit/issues/512)) ([a94bdb9](https://github.com/mileszim/seekrit/commit/a94bdb9a178ff22fc82aa508cc370ac50e17e072))

## [0.12.4](https://github.com/mileszim/seekrit/compare/proxy-v0.12.3...proxy-v0.12.4) (2026-10-06)


### Dependencies

* **deps:** bump the rust group across 2 directories with 2 updates ([#503](https://github.com/mileszim/seekrit/issues/503)) ([ac9a278](https://github.com/mileszim/seekrit/commit/ac9a27808b544713efa8e901472fefbb16bf0797))

## [0.12.3](https://github.com/mileszim/seekrit/compare/proxy-v0.12.2...proxy-v0.12.3) (2026-09-30)


### Dependencies

* **deps:** bump hyper-util ([#488](https://github.com/mileszim/seekrit/issues/488)) ([9aa98f0](https://github.com/mileszim/seekrit/commit/9aa98f0b903d090b9327b4274fefd11247363748))
* **telemetry:** upgrade exporters and the OpenTelemetry 0.33 stack ([#484](https://github.com/mileszim/seekrit/issues/484)) ([ae2fe9e](https://github.com/mileszim/seekrit/commit/ae2fe9e487b5bc830a973d9c1c10309f25569d94))
* **telemetry:** upgrade HTTP and the OpenTelemetry 0.33 stack ([#482](https://github.com/mileszim/seekrit/issues/482)) ([41453e0](https://github.com/mileszim/seekrit/commit/41453e0db28e345ffc357a2b729877efbdb7149f))
* **telemetry:** upgrade logging and the OpenTelemetry 0.33 stack ([#483](https://github.com/mileszim/seekrit/issues/483)) ([b4cd34a](https://github.com/mileszim/seekrit/commit/b4cd34a5be2c6b6753b5e9e55ec166ed0134b4fe))
* **telemetry:** upgrade tracing and the OpenTelemetry 0.33 stack ([#485](https://github.com/mileszim/seekrit/issues/485)) ([823ec4b](https://github.com/mileszim/seekrit/commit/823ec4b3c61a772cf3c36da41da32e9ebd3a9a3c))

## [0.12.2](https://github.com/mileszim/seekrit/compare/proxy-v0.12.1...proxy-v0.12.2) (2026-09-23)


### Dependencies

* **deps:** bump aes-gcm from 0.10.3 to 0.11.1 in /crates/seekrit-core ([#454](https://github.com/mileszim/seekrit/issues/454)) ([827555e](https://github.com/mileszim/seekrit/commit/827555ea0bdbd5ac84b0be0634182bbec2e220c4))
* **deps:** bump rcgen from 0.13.2 to 0.14.10 in /apps/proxy ([#452](https://github.com/mileszim/seekrit/issues/452)) ([abe1d4b](https://github.com/mileszim/seekrit/commit/abe1d4b00c87cb10d493d3c0a6a3c17489c84db0))
* **deps:** bump the rust group across 2 directories with 1 update ([#451](https://github.com/mileszim/seekrit/issues/451)) ([2e555b7](https://github.com/mileszim/seekrit/commit/2e555b7a1233e4687750c4283457c12f4e92987b))

## [0.12.1](https://github.com/mileszim/seekrit/compare/proxy-v0.12.0...proxy-v0.12.1) (2026-09-16)


### Dependencies

* **deps:** bump the rust group across 2 directories with 3 updates ([#421](https://github.com/mileszim/seekrit/issues/421)) ([d21b7bf](https://github.com/mileszim/seekrit/commit/d21b7bf407b54c92c0552ad713d290712528111a))
* **deps:** bump time from 0.3.36 to 0.3.55 in /apps/proxy ([#406](https://github.com/mileszim/seekrit/issues/406)) ([a4d8441](https://github.com/mileszim/seekrit/commit/a4d8441d934cbc4e130ef6dce09a87519db7ca28))

## [0.12.0](https://github.com/mileszim/seekrit/compare/proxy-v0.11.0...proxy-v0.12.0) (2026-09-13)


### Features

* **proxy:** attest which program is using the control listener ([#391](https://github.com/mileszim/seekrit/issues/391)) ([f9fb07a](https://github.com/mileszim/seekrit/commit/f9fb07a3a16854fba104471498167e8dcd72efec))

## [0.11.0](https://github.com/mileszim/seekrit/compare/proxy-v0.10.2...proxy-v0.11.0) (2026-09-13)


### Features

* **proxy:** hold declared operations for an operator's approval ([#387](https://github.com/mileszim/seekrit/issues/387)) ([3030c6b](https://github.com/mileszim/seekrit/commit/3030c6b673b87ea365b4392dbd36d96c1d5b702b))
* **proxy:** refuse egress to private and link-local addresses ([#386](https://github.com/mileszim/seekrit/issues/386)) ([a8f9fb8](https://github.com/mileszim/seekrit/commit/a8f9fb8552c32082a02a94ca44397b2c3feb0469))
* **proxy:** scrub injected credentials out of upstream responses ([#384](https://github.com/mileszim/seekrit/issues/384)) ([ffb5728](https://github.com/mileszim/seekrit/commit/ffb5728bf88adc48735f89d11ccc33f7482b1211))

## [0.10.2](https://github.com/mileszim/seekrit/compare/proxy-v0.10.1...proxy-v0.10.2) (2026-09-09)


### Dependencies

* **deps:** bump getrandom from 0.2.17 to 0.4.3 in /apps/proxy ([#335](https://github.com/mileszim/seekrit/issues/335)) ([fe79448](https://github.com/mileszim/seekrit/commit/fe794488b4e439822d48925c077c98f22157af6b))
* **deps:** bump sha2 from 0.10.9 to 0.11.0 in /crates/seekrit-cache ([#366](https://github.com/mileszim/seekrit/issues/366)) ([214a83a](https://github.com/mileszim/seekrit/commit/214a83a5223e3061b41fb58b120de7e7f9c0191f))
* **deps:** bump sha2 from 0.10.9 to 0.11.0 in /crates/seekrit-core ([#367](https://github.com/mileszim/seekrit/issues/367)) ([24ae136](https://github.com/mileszim/seekrit/commit/24ae136559a3f60eddc31d5797cb3ab64a8c8742))

## [0.10.1](https://github.com/mileszim/seekrit/compare/proxy-v0.10.0...proxy-v0.10.1) (2026-09-09)


### Dependencies

* **rust:** sync the app lockfiles with seekrit-core ([#360](https://github.com/mileszim/seekrit/issues/360)) ([eb36425](https://github.com/mileszim/seekrit/commit/eb3642520bb149621078382553263a7a8845e06d))

## [0.10.0](https://github.com/mileszim/seekrit/compare/proxy-v0.9.0...proxy-v0.10.0) (2026-08-21)


### Features

* **agents:** implement the agent access model end to end ([#262](https://github.com/mileszim/seekrit/issues/262)) ([c40d8f1](https://github.com/mileszim/seekrit/commit/c40d8f109283a7608e28527eb82fe246fde3e6ec))

## [0.9.0](https://github.com/mileszim/seekrit/compare/proxy-v0.8.0...proxy-v0.9.0) (2026-08-20)


### Features

* **sdks:** in-process placeholder injection, and LangChain middleware ([#253](https://github.com/mileszim/seekrit/issues/253)) ([c56f13f](https://github.com/mileszim/seekrit/commit/c56f13f4e786491bff80f2bd25cfe3a5ba70d49f))

## [0.8.0](https://github.com/mileszim/seekrit/compare/proxy-v0.7.0...proxy-v0.8.0) (2026-08-20)


### Features

* **proxy:** make the egress proxy adoptable without Rust ([#251](https://github.com/mileszim/seekrit/issues/251)) ([6fecf42](https://github.com/mileszim/seekrit/commit/6fecf42b1b0414549f9ee0032dac6af40967fc89))

## [0.7.0](https://github.com/mileszim/seekrit/compare/proxy-v0.6.0...proxy-v0.7.0) (2026-08-19)


### Features

* **agents:** agent access policy, signed in the browser ([#231](https://github.com/mileszim/seekrit/issues/231)) ([d15f092](https://github.com/mileszim/seekrit/commit/d15f0926a76c8b9dbe58bedd2436bd7f25ea0e28))

## [0.6.0](https://github.com/mileszim/seekrit/compare/proxy-v0.5.1...proxy-v0.6.0) (2026-08-15)


### Features

* opt-in last-known-good cache for the integration tools ([#192](https://github.com/mileszim/seekrit/issues/192)) ([c14eeaa](https://github.com/mileszim/seekrit/commit/c14eeaa3c01f9d397e71033ecc13d7e747e0ef25))

## [0.5.1](https://github.com/mileszim/seekrit/compare/proxy-v0.5.0...proxy-v0.5.1) (2026-08-15)


### Bug Fixes

* **build:** bump Rust image to 1.97 so the OTel lockfiles build ([#190](https://github.com/mileszim/seekrit/issues/190)) ([f544ff2](https://github.com/mileszim/seekrit/commit/f544ff2eb272506f8a0e9e7558f85690f3682ffe))

## [0.5.0](https://github.com/mileszim/seekrit/compare/proxy-v0.4.0...proxy-v0.5.0) (2026-08-15)


### Features

* OpenTelemetry for the self-hosted services ([#187](https://github.com/mileszim/seekrit/issues/187)) ([ead4ac6](https://github.com/mileszim/seekrit/commit/ead4ac6492e2e032e0ad0c25f0fbbf7830397a8a))

## [0.4.0](https://github.com/mileszim/seekrit/compare/proxy-v0.3.0...proxy-v0.4.0) (2026-07-25)


### Features

* secret references — expand ${OTHER_SECRET} at read time ([#156](https://github.com/mileszim/seekrit/issues/156)) ([d17adab](https://github.com/mileszim/seekrit/commit/d17adab6198da3b155083a607e974317bcd54b91))

## [0.3.0](https://github.com/mileszim/seekrit/compare/proxy-v0.2.0...proxy-v0.3.0) (2026-07-19)


### Features

* **kms:** AWS KMS-compatible gateway (seekrit-kms) ([#108](https://github.com/mileszim/seekrit/issues/108)) ([e25e535](https://github.com/mileszim/seekrit/commit/e25e53537b282d217abcabb924e6a1464e361b30))

## [0.2.0](https://github.com/mileszim/seekrit/compare/proxy-v0.1.0...proxy-v0.2.0) (2026-07-15)


### Features

* **proxy:** seekrit-proxy — agent egress proxy (reverse + forward/MITM) ([#69](https://github.com/mileszim/seekrit/issues/69)) ([0d869e7](https://github.com/mileszim/seekrit/commit/0d869e7353be424e1a8363f80c88801f9d4ba295))

## Changelog
