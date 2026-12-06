import { describe, expect, it } from "vitest";
import {
  checkVaultSecret,
  createCompatibleVault,
  createStrictVault,
  decodeNip44Secret,
  encodeNip44Secret,
  randomBytes,
  toBase64Url,
  toHex,
  unwrap,
} from "../src/index.ts";

const ctx = { pubkey: "a".repeat(64), appId: "https://app.example" };

describe("nip44 data wrap plaintext (#79)", () => {
  it("v2 names the app; v1 (S alone) is still read", () => {
    const s = randomBytes(16);
    const text = encodeNip44Secret(ctx.appId, s);
    expect(JSON.parse(text)).toEqual({ v: 2, appId: ctx.appId, s: toHex(s) });
    expect(unwrap(decodeNip44Secret(text))).toEqual({ v: 2, appId: ctx.appId, s });
    expect(unwrap(decodeNip44Secret(toBase64Url(s)))).toEqual({ v: 1, s });
  });

  it("anything else is refused", () => {
    for (const text of ["", "hello", "{", "{}", '{"v":3,"appId":"a","s":"00"}', JSON.stringify({ v: 2, appId: 1, s: "00" }), JSON.stringify({ v: 2, appId: "a", s: "00" }), toBase64Url(randomBytes(32))]) {
      expect(decodeNip44Secret(text).ok).toBe(false);
    }
  });

  it("checkVaultSecret: only a v2 secret of this app that matches the vault", () => {
    const s = randomBytes(16);
    const vault = unwrap(createCompatibleVault(ctx, { s, nip44Ct: "x", now: 100 }));
    expect(checkVaultSecret(vault, ctx.appId, encodeNip44Secret(ctx.appId, s))).toEqual({ ok: true, value: s });
    // Another app's secret, put in this vault with its sHash.
    expect(checkVaultSecret(vault, ctx.appId, encodeNip44Secret("https://y.example", s))).toMatchObject({ ok: false, error: { type: "notVaultSecret" } });
    // v1 names no app.
    expect(checkVaultSecret(vault, ctx.appId, toBase64Url(s))).toMatchObject({ ok: false });
    // Not the vault's secret.
    expect(checkVaultSecret(vault, ctx.appId, encodeNip44Secret(ctx.appId, randomBytes(16)))).toMatchObject({ ok: false });
    // A strict vault has no nip44 wrap.
    const strict = unwrap(createStrictVault(ctx, { s, r: randomBytes(16), now: 100, rootWraps: [] }));
    expect(checkVaultSecret(strict, ctx.appId, encodeNip44Secret(ctx.appId, s)).ok).toBe(false);
  });
});
