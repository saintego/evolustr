# @evolustr/rn

> ⚠️ **Early alpha: don't use it for data you can't afford to lose.**
>
> Evolustr has not had a security audit, and its vault format and APIs may still change without a migration path. It has been tested mainly with simulated signers, relays and passkeys; testing on real devices has only started.
>
> Keep your own backup of anything important, save your recovery phrase, and don't use it to protect high-value secrets (keys to funds, bank credentials). See the [project README](https://github.com/saintego/evolustr#readme) and the [open issues](https://github.com/saintego/evolustr/issues).

React Native adapters for [`@evolustr/client`](https://www.npmjs.com/package/@evolustr/client). There is no iframe signer on mobile: the app talks to the user's signer directly.

| Need | Adapter |
|---|---|
| Android signer app (NIP-55, e.g. Amber) | `nip55Signer(bridge)`; `nip55CapableSigner(bridge)` if it supports the Evolustr API |
| Remote bunker (NIP-46) | `nip46Signer(bunkerSigner)`; `nip46CapableSigner` if supported |
| Native passkeys | `nativePasskeys(Passkey, { rpId, rpName })` over `react-native-passkey` (needs an associated domain) |
| Secure storage for the device cache | `secureStoreCache(SecureStore)` over `expo-secure-store` |
| App id | `nativeAppId("android" \| "ios", "com.example.app")` |

```ts
import "react-native-get-random-values"; // first: crypto needs getRandomValues
import * as SecureStore from "expo-secure-store";
import { Passkey } from "react-native-passkey";
import { nativeAppId, nativePasskeys, nip46Signer, secureStoreCache } from "@evolustr/rn";
```

`nip55Signer` needs a small bridge over your native module (NIP-55 has no standard React Native package); see `Nip55Bridge`. The adapters are tested with simulated native modules; testing on real phones is tracked in the [issues](https://github.com/saintego/evolustr/issues).

A full example is in the [project README](https://github.com/saintego/evolustr#mobile-react-native). MIT licence.
