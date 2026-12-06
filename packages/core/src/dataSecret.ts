/**
 * The plaintext of the `nip44` data wrap (SPEC §3, #79).
 *
 * v1 is S itself (base64url). Nothing in it names the app, so a site could put
 * another app's ciphertext in its own vault and have it decrypted (#79).
 * v2 binds S to its app: `{"v":2,"appId":"<appId>","s":"<S hex>"}`. Clients
 * write v2 and read both; signers decrypt silently only a v2 wrap for the
 * caller's own app ({@link checkVaultSecret}).
 */
import { fromBase64Url, fromHex, toHex } from "./bytes.ts";
import type { Bytes } from "./bytes.ts";
import { DATA_SECRET_LENGTH } from "./keys.ts";
import { type EvolustrError, type Result, error, ok } from "./result.ts";
import { type Vault, checkDataSecret } from "./vault.ts";

export const NIP44_SECRET_VERSION = 2;

export type Nip44Secret =
  /** The legacy wrap: S alone, bound to no app. */
  | { readonly v: 1; readonly s: Bytes }
  | { readonly v: 2; readonly appId: string; readonly s: Bytes };

/** The v2 plaintext to NIP-44-encrypt for the `nip44` data wrap. */
export const encodeNip44Secret = (appId: string, s: Bytes): string =>
  JSON.stringify({ v: NIP44_SECRET_VERSION, appId, s: toHex(s) });

/** Reads a decrypted `nip44` data wrap: v2 JSON, else a v1 base64url S. */
export const decodeNip44Secret = (plaintext: string): Result<Nip44Secret, EvolustrError> => {
  const bad = error("invalidVault", "The nip44 wrap doesn't hold a data secret");
  if (plaintext.startsWith("{")) {
    let data: unknown;
    try {
      data = JSON.parse(plaintext);
    } catch {
      return bad;
    }
    if (typeof data !== "object" || data === null) return bad;
    const x = data as Record<string, unknown>;
    if (x["v"] !== NIP44_SECRET_VERSION || typeof x["appId"] !== "string" || typeof x["s"] !== "string") return bad;
    const s = fromHex(x["s"]);
    return s === null || s.length !== DATA_SECRET_LENGTH ? bad : ok({ v: 2, appId: x["appId"], s });
  }
  const s = fromBase64Url(plaintext);
  return s === null || s.length !== DATA_SECRET_LENGTH ? bad : ok({ v: 1, s });
};

/**
 * For signers, after decrypting and before the page gets the text: ok only
 * when `plaintext` is a v2 wrap for `appId` (computed by the signer from the
 * caller, never from the page) whose S matches `vault.sHash`, `vault` being
 * that app's own vault. Then the decrypt may be silent (SPEC §5.5 rule 2).
 * Anything else, a v1 wrap included, means the signer asks, as for any
 * private decrypt.
 */
export const checkVaultSecret = (vault: Vault, appId: string, plaintext: string): Result<Bytes, EvolustrError> => {
  if (vault.mode !== "compatible") return error("notVaultSecret", "The vault has no nip44 wrap");
  const decoded = decodeNip44Secret(plaintext);
  if (!decoded.ok) return error("notVaultSecret", "Not a data secret");
  if (decoded.value.v !== 2) return error("notVaultSecret", "A v1 wrap names no app");
  if (decoded.value.appId !== appId) return error("notVaultSecret", "The secret belongs to another app");
  const s = checkDataSecret(vault, decoded.value.s);
  return s.ok ? s : error("notVaultSecret", "The secret doesn't match the vault");
};
