# @evolustr/react

> ⚠️ **Early alpha: don't use it for data you can't afford to lose.**
>
> Evolustr has not had a security audit, and its vault format and APIs may still change without a migration path. It has been tested mainly with simulated signers, relays and passkeys; testing on real devices has only started.
>
> Keep your own backup of anything important, save your recovery phrase, and don't use it to protect high-value secrets (keys to funds, bank credentials). See the [project README](https://github.com/saintego/evolustr#readme) and the [open issues](https://github.com/saintego/evolustr/issues).

React bindings for [`@evolustr/client`](https://www.npmjs.com/package/@evolustr/client).

```tsx
import { EvolustrProvider, useEvolustr, useSetting } from "@evolustr/react";

// Create the client once, outside render (see @evolustr/client).
<EvolustrProvider client={evolustr}>
  <App />
</EvolustrProvider>;

function App() {
  const { state, status, client, refresh, settle } = useEvolustr();
  const theme = useSetting("theme");
  if (state.kind === "connecting") return <p>Connecting…</p>;
  if (state.kind === "needsUserAction") return <button onClick={async () => settle(await client.unlock())}>Unlock</button>;
  // state.kind: "ready", "vaultChanged" or "error"
}
```

- `EvolustrProvider` runs `connect()` once on mount.
- `useEvolustr()` gives the state, the current status, the client, `refresh()` (call it after an action such as `makeStrict()`) and `settle()` (pass it the result of `unlock`, `resolveVaultChange` or `restoreFromPhrase`).
- `useSetting(key)` reads a setting: the app's value, else the shared one, else the default.

More in the [project README](https://github.com/saintego/evolustr#readme). MIT licence.
