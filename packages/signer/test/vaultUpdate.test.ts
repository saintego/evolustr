import {
  type Vault,
  type VaultContext,
  addRootWrap,
  createCompatibleVault,
  downgrade,
  makeStrict,
  memoryRelays,
  passkeyRootWrap,
  randomBytes,
  removeRootWrap,
  signerRootWrap,
  encodeNip44Secret,
  secretKeySigner,
  toBase64Url,
  unwrap,
  vaultEvent,
} from "@evolustr/core";
import { finalizeEvent, generateSecretKey, getPublicKey } from "nostr-tools/pure";
import { describe, expect, it } from "vitest";
import { type SignerHost, createEvolustrSigner, isAdditiveVaultUpdate, vaultCiphertexts } from "../src/index.ts";

const ORIGIN = "https://a.example";
const APP_ID = ORIGIN;
const NOW = 2_000_000;

const setup = () => {
  const sk = generateSecretKey();
  const pubkey = getPublicKey(sk);
  const ctx: VaultContext = { pubkey, appId: APP_ID };
  const r = randomBytes(16);
  const s = randomBytes(16);
  const s2 = randomBytes(16);
  const base = unwrap(
    createCompatibleVault(ctx, { s, r, nip44Ct: "nip44-ct", now: NOW - 100, rootWraps: [signerRootWrap(ctx, randomBytes(32), "sig1", r)] }),
  );
  const sign = (vault: Vault, at = NOW - 50, c: VaultContext = ctx) => {
    const e = vaultEvent(c, vault, at);
    return finalizeEvent({ ...e, tags: e.tags.map((x) => [...x]) }, sk);
  };
  const unsigned = (vault: Vault, at = NOW, c: VaultContext = ctx) => ({ ...vaultEvent(c, vault, at), pubkey });
  return { sk, pubkey, ctx, r, s, s2, base, sign, unsigned };
};

const check = (t: ReturnType<typeof setup>, current: Vault | null, next: ReturnType<ReturnType<typeof setup>["unsigned"]>) =>
  isAdditiveVaultUpdate(current === null ? null : t.sign(current), next, APP_ID, t.pubkey, { now: NOW });

describe("isAdditiveVaultUpdate (#76)", () => {
  it("adding a wrap passes", () => {
    const t = setup();
    const next = unwrap(addRootWrap(t.base, passkeyRootWrap(t.ctx, randomBytes(32), "app.example", "cred1", t.r)));
    expect(check(t, t.base, t.unsigned(next))).toEqual({ ok: true, value: { create: false, added: 1 } });
    // Republishing unchanged also passes (self-heal).
    expect(check(t, t.base, t.unsigned(t.base))).toEqual({ ok: true, value: { create: false, added: 0 } });
  });

  it("no current vault: creation, left to the signer", () => {
    const t = setup();
    expect(check(t, null, t.unsigned(t.base))).toMatchObject({ ok: true, value: { create: true } });
  });

  it("dropping a wrap fails", () => {
    const t = setup();
    const next = removeRootWrap(t.base, "signer", "sig1");
    expect(check(t, t.base, t.unsigned(next))).toMatchObject({ ok: false, error: { type: "vaultWrapDropped" } });
  });

  it("changing a wrap fails, also under the same id", () => {
    const t = setup();
    const next = unwrap(addRootWrap(t.base, signerRootWrap(t.ctx, randomBytes(32), "sig1", t.r)));
    expect(check(t, t.base, t.unsigned(next))).toMatchObject({ ok: false, error: { type: "vaultWrapDropped" } });
    const nip44 = { ...t.base, dataWraps: t.base.dataWraps.map((w) => (w.type === "nip44" ? { ...w, ct: "other" } : w)) };
    expect(check(t, t.base, t.unsigned(nip44))).toMatchObject({ ok: false, error: { type: "vaultWrapDropped" } });
  });

  it("changing the mode or the header fails", () => {
    const t = setup();
    const strict = unwrap(makeStrict(t.ctx, t.base, { r: t.r, newS: t.s2, now: NOW }));
    expect(check(t, t.base, t.unsigned(strict))).toMatchObject({ ok: false, error: { type: "vaultModeChanged" } });
    // strict → compatible: the mode changes back (the root data wrap is resealed too).
    const t2 = { ...t, base: strict };
    const back = unwrap(downgrade(t.ctx, strict, { r: t.r, s: t.s2, nip44Ct: "x" }));
    expect(check(t2, strict, t.unsigned(back))).toMatchObject({ ok: false, error: { type: "vaultModeChanged" } });
    const header = { ...t.base, created: t.base.created + 1 };
    expect(check(t, t.base, t.unsigned(header))).toMatchObject({ ok: false, error: { type: "vaultHeaderChanged" } });
    const rotated = { ...t.base, rootRotation: { proof: "00".repeat(32) } };
    expect(check(t, t.base, t.unsigned(rotated))).toMatchObject({ ok: false, error: { type: "vaultHeaderChanged" } });
  });

  it("another app's d tag, a second d tag, or another author fails", () => {
    const t = setup();
    const other = t.unsigned(t.base, NOW, { pubkey: t.pubkey, appId: "https://b.example" });
    expect(check(t, t.base, other)).toMatchObject({ ok: false, error: { type: "notAppVault" } });
    const twoD = { ...t.unsigned(t.base), tags: [...t.unsigned(t.base).tags, ["d", "evolustr:v1:signer:x"]] };
    expect(check(t, t.base, twoD)).toMatchObject({ ok: false, error: { type: "notAppVault" } });
    expect(check(t, t.base, { ...t.unsigned(t.base), pubkey: "ab".repeat(32) })).toMatchObject({ ok: false, error: { type: "notAppVault" } });
    expect(check(t, t.base, { ...t.unsigned(t.base), kind: 1 })).toMatchObject({ ok: false, error: { type: "notAppVault" } });
  });

  it("an event dated in the future fails", () => {
    const t = setup();
    expect(check(t, t.base, t.unsigned(t.base, NOW + 601))).toMatchObject({ ok: false, error: { type: "futureVault" } });
    expect(check(t, t.base, t.unsigned(t.base, NOW + 600)).ok).toBe(true);
  });

  it("vaultCiphertexts gives the nip44 wrap only", () => {
    const t = setup();
    expect(vaultCiphertexts(t.base)).toEqual(["nip44-ct"]);
  });
});

describe("signer.checkVaultUpdate (#76)", () => {
  const FOUR = ["wss://r1", "wss://r2", "wss://r3", "wss://r4"];

  /** r4 answers only after a delay; with a quorum, reads return without it. */
  const slowR4 = (mem: ReturnType<typeof memoryRelays>, ms = 200): typeof mem.relays => ({
    publish: mem.relays.publish,
    query: async (urls, filter, timeoutMs, opts) => {
      const full = () => new Promise((res) => setTimeout(res, ms)).then(() => mem.relays.query(urls, filter, timeoutMs));
      if (!urls.includes("wss://r4") || opts?.quorum === undefined) return full();
      const r = await mem.relays.query(urls.filter((u) => u !== "wss://r4"), filter, timeoutMs);
      return { ...r, failed: [...r.failed, "wss://r4"], pending: ["wss://r4"], rest: full() };
    },
  });

  const host = (t: ReturnType<typeof setup>, relays: SignerHost["relays"], o: Partial<SignerHost> = {}): SignerHost => ({
    relays,
    relayUrls: FOUR,
    signerKey: "https://signer.example",
    sign: async (e) => finalizeEvent({ ...e, tags: e.tags.map((x) => [...x]) }, t.sk),
    getPublicKey: async () => t.pubkey,
    getSecretKey: () => t.sk,
    ui: { confirm: async () => true, requestGesture: async () => undefined },
    now: () => NOW,
    relayQuorum: 3,
    ...o,
  });

  it("a current vault on a slow relay only is still compared", async () => {
    const t = setup();
    const mem = memoryRelays();
    // The fast relays have an older vault; only the slow one has the newer, with a passkey wrap.
    const withPasskey = unwrap(addRootWrap(t.base, passkeyRootWrap(t.ctx, randomBytes(32), "app.example", "cred1", t.r)));
    await mem.relays.publish(["wss://r1", "wss://r2", "wss://r3"], t.sign(t.base, NOW - 50), 100);
    await mem.relays.publish(["wss://r4"], t.sign(withPasskey, NOW - 10), 100);
    const s = createEvolustrSigner(host(t, slowR4(mem)));
    // Built on the stale vault: it would drop the passkey wrap.
    const stale = unwrap(addRootWrap(t.base, signerRootWrap(t.ctx, randomBytes(32), "sig2", t.r)));
    expect(await s.checkVaultUpdate({ identity: "verified", origin: ORIGIN }, t.unsigned(stale))).toMatchObject({
      ok: false,
      error: { type: "vaultWrapDropped" },
    });
    const good = unwrap(addRootWrap(withPasskey, signerRootWrap(t.ctx, randomBytes(32), "sig2", t.r)));
    expect(await s.checkVaultUpdate({ identity: "verified", origin: ORIGIN }, t.unsigned(good))).toMatchObject({ ok: true, value: { added: 1 } });
  });

  it("the app id comes from the caller: another origin's vault update fails", async () => {
    const t = setup();
    const mem = memoryRelays();
    await mem.relays.publish(FOUR, t.sign(t.base), 100);
    const s = createEvolustrSigner(host(t, mem.relays));
    expect(await s.checkVaultUpdate({ identity: "verified", origin: "https://b.example" }, t.unsigned(t.base))).toMatchObject({
      ok: false,
      error: { type: "notAppVault" },
    });
  });

  it("a relay that doesn't answer: ask", async () => {
    const t = setup();
    const mem = memoryRelays({ down: new Set(["wss://r4"]) });
    await mem.relays.publish(FOUR, t.sign(t.base), 100);
    const s = createEvolustrSigner(host(t, mem.relays, { timeoutMs: 50 }));
    expect(await s.checkVaultUpdate({ identity: "verified", origin: ORIGIN }, t.unsigned(t.base))).toMatchObject({
      ok: false,
      error: { type: "relaysUnavailable" },
    });
  });

  it("isOwnVaultCiphertext: only ciphertext from the caller's own vault", async () => {
    const t = setup();
    const mem = memoryRelays();
    await mem.relays.publish(FOUR, t.sign(t.base), 100);
    const s = createEvolustrSigner(host(t, mem.relays));
    expect(await s.isOwnVaultCiphertext({ identity: "verified", origin: ORIGIN }, "nip44-ct")).toBe(true);
    expect(await s.isOwnVaultCiphertext({ identity: "verified", origin: ORIGIN }, "other")).toBe(false);
    expect(await s.isOwnVaultCiphertext({ identity: "verified", origin: "https://b.example" }, "nip44-ct")).toBe(false);
  });

  describe("checkVaultSecret (#79)", () => {
    const Y = "https://y.example";
    const X = "https://x.example";

    /** App Y's compatible vault with a real nip44 wrap, v1 or v2; returns Y's wrap plaintext and ciphertext. */
    const appY = async (t: ReturnType<typeof setup>, v: 1 | 2) => {
      const signer = secretKeySigner(t.sk);
      const s = randomBytes(16);
      const ctxY: VaultContext = { pubkey: t.pubkey, appId: Y };
      const plaintext = v === 2 ? encodeNip44Secret(Y, s) : toBase64Url(s);
      const ct = await signer.nip44Encrypt(t.pubkey, plaintext);
      const vault = unwrap(createCompatibleVault(ctxY, { s, nip44Ct: ct, now: NOW - 100 }));
      return { s, ctxY, plaintext, ct, vault };
    };

    it("a site that copies another app's wrap into its own vault gets no silent decrypt", async () => {
      for (const v of [1, 2] as const) {
        const t = setup();
        const mem = memoryRelays();
        const y = await appY(t, v);
        await mem.relays.publish(FOUR, t.sign(y.vault, NOW - 50, y.ctxY), 100);
        // X's first vault: Y's ciphertext and Y's sHash (creation is additive, so signed silently).
        const ctxX: VaultContext = { pubkey: t.pubkey, appId: X };
        const forged = unwrap(createCompatibleVault(ctxX, { s: y.s, nip44Ct: y.ct, now: NOW - 40 }));
        await mem.relays.publish(FOUR, t.sign(forged, NOW - 30, ctxX), 100);
        const signer = createEvolustrSigner(host(t, mem.relays));
        // The ciphertext is in X's vault, so that check alone would pass.
        expect(await signer.isOwnVaultCiphertext({ identity: "verified", origin: X }, y.ct)).toBe(true);
        // The plaintext names Y (v2) or no app (v1): ask.
        expect(await signer.checkVaultSecret({ identity: "verified", origin: X }, y.plaintext)).toBe(false);
      }
    });

    it("a v2 wrap for the caller's own app passes; a v1 one asks", async () => {
      const t = setup();
      const mem = memoryRelays();
      const v2 = await appY(t, 2);
      await mem.relays.publish(FOUR, t.sign(v2.vault, NOW - 50, v2.ctxY), 100);
      const signer = createEvolustrSigner(host(t, mem.relays));
      expect(await signer.checkVaultSecret({ identity: "verified", origin: Y }, v2.plaintext)).toBe(true);
      // The same plaintext with another S doesn't match the vault's sHash.
      expect(await signer.checkVaultSecret({ identity: "verified", origin: Y }, encodeNip44Secret(Y, randomBytes(16)))).toBe(false);
      expect(await signer.checkVaultSecret({ identity: "verified", origin: Y }, toBase64Url(v2.s))).toBe(false);
      expect(await signer.checkVaultSecret({ identity: "verified", origin: Y }, "hello")).toBe(false);
    });
  });
});
