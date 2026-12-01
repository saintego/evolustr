# @evolustr/core

> ⚠️ **Early alpha: don't use it for data you can't afford to lose.**
>
> Evolustr has not had a security audit, and its vault format and APIs may still change without a migration path. It has been tested mainly with simulated signers, relays and passkeys; testing on real devices has only started.
>
> Keep your own backup of anything important, save your recovery phrase, and don't use it to protect high-value secrets (keys to funds, bank credentials). See the [project README](https://github.com/saintego/evolustr#readme) and the [open issues](https://github.com/saintego/evolustr/issues).

Shared building blocks of [Evolustr](https://github.com/saintego/evolustr): crypto (key derivation, sealing, tags), the vault format and its checks, the recovery phrase, app ids, and Nostr I/O (signers, relays, vault events). Pure functions and plain data; side effects come in through small interfaces (`Signer`, `Relays`, `Passkeys`).

Apps usually don't use it directly: start with [`@evolustr/client`](https://www.npmjs.com/package/@evolustr/client). Signers start with [`@evolustr/signer`](https://www.npmjs.com/package/@evolustr/signer).

- How it works, without the crypto background: [docs/how-it-works.md](https://github.com/saintego/evolustr/blob/main/docs/how-it-works.md)
- The exact rules: [SPEC.md](https://github.com/saintego/evolustr/blob/main/SPEC.md)

MIT licence.
