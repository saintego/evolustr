# @evolustr/signer

> ⚠️ **Early alpha: don't use it for data you can't afford to lose.**
>
> Evolustr has not had a security audit, and its vault format and APIs may still change without a migration path. It has been tested mainly with simulated signers, relays and passkeys; testing on real devices has only started.
>
> Keep your own backup of anything important, save your recovery phrase, and don't use it to protect high-value secrets (keys to funds, bank credentials). See the [project README](https://github.com/saintego/evolustr#readme) and the [open issues](https://github.com/saintego/evolustr/issues).

The signer side of Evolustr: lets a Nostr signer (iframe signer, browser extension, NIP-46 bunker, NIP-55 Android signer) give each app its own strong key.

**First implementation:** [nostr-shard-signer](https://github.com/saintego/nostr-shard-signer) (an iframe signer, [shardsigner.com](https://shardsigner.com)) embeds this package and is the reference for how to wire it into a signer; see its example in the integration guide. Read the [integration guide](https://github.com/saintego/evolustr/blob/main/docs/signer-integration.md) first; the design is in [SPEC.md](https://github.com/saintego/evolustr/blob/main/SPEC.md) §5.

## Host interface

`createEvolustrSigner(host)` needs:

| Field | Purpose |
|---|---|
| `relays`, `relayUrls` | Where the signer vault (its encrypted master key) lives. |
| `relayQuorum` (optional) | How many relays must answer before an unlock trusts a vault it found. Reads that find one stop waiting once that many answered, so one slow relay doesn't hold them up. "No vault yet" and every write still wait for every relay, up to the timeout (#62). Default: every relay. The client has the same option. |
| `signerKey` | A stable name for the signer: origin, extension id, package name or bunker pubkey. |
| `getPublicKey`, `sign` | The user's pubkey, and signing for the signer vault event. |
| `getSecretKey` (optional) | The nsec, if the signer holds it. With `allowSkWrap` (default true) it protects the master key, so new devices unlock silently. `allowSkWrap` can be a function, read on every use, for signers where the user decides (e.g. OAuth). Enrolling a passkey while it's false drops the `sk` wrap, keeping the same master key. That stops new devices from unlocking with the nsec, but doesn't take access away from someone who can recover the nsec: the master key stays the same. `rotateMaster()` (from a click, with a signer passkey and `allowSkWrap` false) replaces the master key; the old one stays sealed under the new one so apps can open their old wrap (`getPreviousWrapKey`, `previousSignerId`) and then replace their root key. Every earlier master key is kept (up to 16), so an app that skipped several replacements still opens (`previousSignerIds`, `getPreviousWrapKey(caller, signerId)`). Other signer passkeys must be enrolled again. `capabilities()` reports `nsecExposed`. |
| `passkeys` (optional) | Signer passkeys on the signer's own origin. |
| `cache` (optional) | `get` / `set` / `remove` for the unlocked master key on this device, and `getVault` / `setVault` for a local copy of the signer vault. **Provide `getVault` / `setVault`**: without them, a replaced signer vault on the relays locks out devices that don't have the key cached. |
| `ui.confirm`, `ui.requestGesture` | Prompts with the verified caller, and a click inside the signer before passkey calls. |

## Methods

`handle(method, params, caller)` routes `evolustr_capabilities`, `evolustr_get_wrap_key` and `evolustr_enroll_passkey`. The caller always comes from the transport (`event.origin`, extension sender, Android package, NIP-46 client pubkey), never from params. `isProtectedEvent(event)` tells auto-approve rules which events need a prompt. The one exception: `checkVaultUpdate(caller, event)` is ok when the event only adds wraps to the caller's own app vault (read from every relay), which may be signed without a question (SPEC §5.5 rule 2), and `checkVaultSecret(caller, plaintext)`, run **after** decrypting and before the page gets the text, allows the decrypt that opens that vault: the plaintext must name the caller's app and match its vault (#79). `isOwnVaultCiphertext(caller, ciphertext)` only says whether a ciphertext is that vault's wrap; it isn't enough on its own, since a site can copy another app's wrap into its own vault. The pure checks are exported too: `isAdditiveVaultUpdate(current, next, appId, pubkey)` and `vaultCiphertexts(vault)`; `checkVaultSecret(vault, appId, plaintext)` is in `@evolustr/core`.

`getHostSecret(label)` gives the host signer a 32-byte secret derived from M for its own use, such as the key of its synced settings: `HKDF(M, "evolustr/v1|host|" + label)`, namespaced apart from app keys. It unlocks M like `getWrapKey` (with the signer passkey if needed), shows no app prompt, and isn't reachable through `handle()`, so apps can't ask for it. Labels are 1–200 characters without `|`. After `rotateMaster()`, `getPreviousHostSecret(label)` gives the same secret under the previous M, and `getPreviousHostSecrets(label)` under every earlier one (newest first), so the host can move its data across, as apps do with `getPreviousWrapKey`.
