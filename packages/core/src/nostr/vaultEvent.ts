import { decodeNip44Secret, encodeNip44Secret } from "../dataSecret.ts";
import { type EvolustrError, type Result, error, ok } from "../result.ts";
import { VAULT_KIND, appVaultDTag } from "../tags.ts";
import { type Vault, type VaultContext, checkDataSecret, nip44Wrap, parseVault, serializeVault } from "../vault.ts";
import type { NostrEvent, Signer, UnsignedEvent } from "./types.ts";
import type { Bytes } from "../bytes.ts";

/** The unsigned kind-30078 event for an app vault (SPEC §6.1). */
export const vaultEvent = (ctx: VaultContext, vault: Vault, now: number): UnsignedEvent => ({
  kind: VAULT_KIND,
  created_at: now,
  tags: [["d", appVaultDTag(ctx.pubkey, ctx.appId)]],
  content: serializeVault(vault),
});

/** Parses a fetched vault event, checking author and `d`-tag. */
export const readVaultEvent = (ctx: VaultContext, event: NostrEvent): Result<Vault, EvolustrError> => {
  const d = appVaultDTag(ctx.pubkey, ctx.appId);
  if (event.pubkey !== ctx.pubkey || event.kind !== VAULT_KIND || !event.tags.some((t) => t[0] === "d" && t[1] === d)) {
    return error("invalidVault", "The event isn't this user's vault for this app");
  }
  return parseVault(event.content);
};

/**
 * NIP-44 self-encryption of S, bound to the app (the `nip44` data wrap, v2:
 * SPEC §3, #79).
 */
export const nip44SealSecret = (signer: Signer, ctx: VaultContext, s: Bytes): Promise<string> =>
  signer.nip44Encrypt(ctx.pubkey, encodeNip44Secret(ctx.appId, s));

export interface OpenedNip44Secret {
  readonly s: Bytes;
  /** A v1 wrap (S alone): the client rewrites it as v2 (#79). */
  readonly legacy: boolean;
}

/**
 * Opens the `nip44` data wrap through the signer and checks it against
 * `sHash`. Reads v1 and v2; a v2 wrap for another app is refused.
 */
export const nip44OpenSecret = async (
  signer: Signer,
  ctx: VaultContext,
  vault: Vault,
): Promise<Result<OpenedNip44Secret, EvolustrError>> => {
  const wrap = nip44Wrap(vault);
  if (wrap === undefined) return error("noNip44Wrap", "This vault has no nip44 wrap");
  let plaintext: string;
  try {
    plaintext = await signer.nip44Decrypt(ctx.pubkey, wrap.ct);
  } catch (e) {
    return error("signerRefused", e instanceof Error ? e.message : String(e));
  }
  const decoded = decodeNip44Secret(plaintext);
  if (!decoded.ok) return decoded;
  if (decoded.value.v === 2 && decoded.value.appId !== ctx.appId) {
    return error("invalidVault", "The nip44 wrap holds another app's secret");
  }
  const s = checkDataSecret(vault, decoded.value.s);
  return s.ok ? ok({ s: s.value, legacy: decoded.value.v === 1 }) : s;
};
