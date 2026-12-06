/**
 * Additive updates of an app's own vault (SPEC §5.5 rule 2, #76): the one
 * vault change a signer may sign without a question. Pure: the caller fetches
 * the current vault (from every relay) and passes it in.
 */
import {
  type DataWrap,
  type EvolustrError,
  type NostrEvent,
  type Result,
  type RootWrap,
  type Vault,
  VAULT_KIND,
  appVaultDTag,
  error,
  headerBinding,
  ok,
  parseVault,
} from "@evolustr/core";

/** How far in the future a silently signed vault event may be dated, in seconds. */
export const VAULT_UPDATE_MAX_FUTURE = 600;

/** The fields of an event to be signed that the check reads. */
export interface VaultUpdateEvent {
  readonly kind: number;
  readonly created_at: number;
  readonly tags: ReadonlyArray<ReadonlyArray<string>>;
  readonly content: string;
  readonly pubkey?: string;
}

export interface VaultUpdateOptions {
  /** Unix seconds; default the system clock. */
  readonly now?: number;
  /** Default {@link VAULT_UPDATE_MAX_FUTURE}. */
  readonly maxFuture?: number;
}

/** `create`: no vault exists yet, so this is the first one; the signer decides under its own rules. */
export interface AdditiveVaultUpdate {
  readonly create: boolean;
  /** Wraps the update adds (root and data). */
  readonly added: number;
}

const rootWrapKey = (w: RootWrap): string =>
  JSON.stringify(w.type === "signer" ? [w.type, w.signerId, w.iv, w.ct, w.tag] : [w.type, w.rpId, w.credId, w.iv, w.ct, w.tag]);

const dataWrapKey = (w: DataWrap): string => JSON.stringify(w.type === "root" ? [w.type, w.iv, w.ct] : [w.type, w.ct]);

const dTags = (tags: ReadonlyArray<ReadonlyArray<string>>): ReadonlyArray<string | undefined> =>
  tags.filter((t) => t[0] === "d").map((t) => t[1]);

/** Every wrap of `current` is in `next` unchanged; returns how many `next` adds, or null. */
const added = <T>(current: ReadonlyArray<T>, next: ReadonlyArray<T>, key: (w: T) => string): number | null => {
  const have = new Set(next.map(key));
  return current.every((w) => have.has(key(w))) ? next.length - current.length : null;
};

/**
 * True (ok) when `next` may be signed without a question: it is the vault of
 * this app (`appId` computed by the signer from the caller, never from the
 * page) for `pubkey`, it keeps every wrap of `current` unchanged and only adds
 * wraps, its mode, header and root rotation are unchanged, and it isn't dated
 * in the future. `current` is the newest vault event at that address, read
 * from **every** relay; null when none exists (creation).
 *
 * Otherwise an error saying why, and the signer asks as before.
 */
export const isAdditiveVaultUpdate = (
  current: NostrEvent | null,
  next: VaultUpdateEvent,
  appId: string,
  pubkey: string,
  options: VaultUpdateOptions = {},
): Result<AdditiveVaultUpdate, EvolustrError> => {
  const d = appVaultDTag(pubkey, appId);
  if (next.kind !== VAULT_KIND) return error("notAppVault", "Not a vault event");
  const ds = dTags(next.tags);
  if (ds.length !== 1 || ds[0] !== d) return error("notAppVault", "Not this app's vault for this user");
  if (next.pubkey !== undefined && next.pubkey !== pubkey) return error("notAppVault", "Another author");
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(next.created_at) || next.created_at > now + (options.maxFuture ?? VAULT_UPDATE_MAX_FUTURE)) {
    return error("futureVault", "The vault event is dated in the future");
  }
  const parsedNext = parseVault(next.content);
  if (!parsedNext.ok) return parsedNext;
  if (current === null) return ok({ create: true, added: parsedNext.value.rootWraps.length + parsedNext.value.dataWraps.length });

  if (current.pubkey !== pubkey || current.kind !== VAULT_KIND || !dTags(current.tags).includes(d)) {
    return error("notAppVault", "The current event isn't this app's vault");
  }
  const parsedCurrent = parseVault(current.content);
  if (!parsedCurrent.ok) return error("currentVaultInvalid", "The current vault can't be read");
  return compareVaults(parsedCurrent.value, parsedNext.value);
};

const compareVaults = (cur: Vault, next: Vault): Result<AdditiveVaultUpdate, EvolustrError> => {
  if (cur.mode !== next.mode) return error("vaultModeChanged", "The vault mode changes");
  if (headerBinding(cur) !== headerBinding(next)) return error("vaultHeaderChanged", "The vault header changes");
  if (cur.rootRotation?.proof !== next.rootRotation?.proof) return error("vaultHeaderChanged", "The root rotation changes");
  const roots = added(cur.rootWraps, next.rootWraps, rootWrapKey);
  const data = added(cur.dataWraps, next.dataWraps, dataWrapKey);
  if (roots === null || data === null) return error("vaultWrapDropped", "A wrap is dropped or changed");
  return ok({ create: false, added: roots + data });
};

/**
 * The NIP-44 ciphertexts of a vault (its `nip44` data wrap). Only says which
 * ciphertexts belong to the vault, useful before decrypting. It doesn't make
 * a decrypt safe: a site can copy another app's wrap into its own vault (#79).
 * A silent decrypt needs `checkVaultSecret` on the plaintext.
 */
export const vaultCiphertexts = (vault: Vault): ReadonlyArray<string> =>
  vault.dataWraps.flatMap((w) => (w.type === "nip44" ? [w.ct] : []));
