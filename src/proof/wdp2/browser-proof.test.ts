import { afterEach, describe, expect, it, vi } from "vitest";
import { baseStatement, fileText, KEYS, VECTOR_AT } from "./__fixtures__/vectors.js";
import { createBrowserProofVerifier } from "./browser-proof.js";

const AT = Date.parse(VECTOR_AT);
const statement = baseStatement();
const release = statement.release;
const catalog = {
  issuedMs: AT - 1_000,
  expiresMs: AT + 1_000,
  releases: { [`v${release.version.replace(/^v/, "")}`]: release.release_txt_sha256 },
};
const sign = (st = statement, install?: string) =>
  new TextEncoder().encode(
    fileText(st, {
      orderKey: KEYS.ed25519,
      sealKey: KEYS.ed25519,
      ...(install ? { orderHeader: { instance_id: install }, sealHeader: { instance_id: install } } : {}),
    }),
  );

afterEach(() => vi.unstubAllGlobals());

describe("browser Proof checks", () => {
  it("verifies signatures and exact membership without any online lookups", async () => {
    const network = vi.fn(() => {
      throw new Error("Unexpected network request.");
    });
    const storage = new Proxy({}, { get: network, set: network });
    vi.stubGlobal("fetch", network);
    vi.stubGlobal("localStorage", storage);
    vi.stubGlobal("sessionStorage", storage);
    const check = createBrowserProofVerifier(catalog);
    const verdict = await check(sign(), AT);
    expect(network).not.toHaveBeenCalled();
    expect(verdict).toMatchObject({ ok: true, outcome: "verified", statement: { release } });
    if (verdict.ok) {
      expect(verdict.online.map(({ check }) => check)).toEqual(["dns", "withdrawal"]);
      expect(verdict.checked.at(-1)).toContain("signed release index");
    }
  });

  it("refuses a signature byte changed within otherwise canonical signed data", async () => {
    const text = new TextDecoder().decode(sign());
    const bad = text.replace(/("signature":")([A-Za-z0-9_-])/, (_, head, ch) => head + (ch === "A" ? "B" : "A"));
    expect(bad).not.toBe(text);
    const check = createBrowserProofVerifier(catalog);
    await expect(check(new TextEncoder().encode(bad), AT)).resolves.toMatchObject({
      ok: false,
      code: "bad_signature",
    });
    await expect(check(sign(), AT)).resolves.toMatchObject({ ok: true });
  });

  it("refuses an unknown release, a conflicting release hash, and a stale or absent catalog", async () => {
    const check = createBrowserProofVerifier(catalog);
    await expect(
      check(sign({ ...statement, release: { ...release, version: "0.1.0-alpha.9" } }), AT),
    ).resolves.toMatchObject({ ok: false, code: "release_not_known" });
    await expect(
      check(sign({ ...statement, release: { ...release, release_txt_sha256: "0".repeat(64) } }), AT),
    ).resolves.toMatchObject({ ok: false, code: "release_mismatch" });
    for (const index of [null, { ...catalog, issuedMs: AT + 1 }, { ...catalog, expiresMs: AT }]) {
      await expect(createBrowserProofVerifier(index)(sign(), AT)).resolves.toMatchObject({
        ok: false,
        code: "index_unavailable",
      });
    }
  });

  it("refuses conflicting signed statements for an install's run and accepts repeats and other runs", async () => {
    const check = createBrowserProofVerifier(catalog);
    const different = { ...statement, subject: { domain: "other.example.com" } };
    await expect(check(sign(), AT)).resolves.toMatchObject({ ok: true });
    await expect(check(sign(), AT)).resolves.toMatchObject({ ok: true });
    await expect(check(sign(different), AT)).resolves.toMatchObject({ ok: false, code: "proof_conflict" });
    await expect(check(sign(different, "other-install"), AT)).resolves.toMatchObject({ ok: true });
    const anotherRun = { ...statement, id: statement.id.replace(/.$/, statement.id.endsWith("a") ? "b" : "a") };
    await expect(check(sign(anotherRun), AT)).resolves.toMatchObject({ ok: true });
  });

  it("does not register a refused release as a conflicting Proof", async () => {
    const check = createBrowserProofVerifier(catalog);
    const unknown = { ...statement, release: { ...release, version: "0.1.0-alpha.9" } };
    await expect(check(sign(unknown), AT)).resolves.toMatchObject({ ok: false });
    await expect(check(sign(), AT)).resolves.toMatchObject({ ok: true });
  });

  it("checks the catalog at view time even when an earlier signed file time is supplied", async () => {
    const check = createBrowserProofVerifier(catalog);
    await expect(check(sign(), catalog.expiresMs, AT)).resolves.toMatchObject({
      ok: false,
      code: "index_unavailable",
    });
    await expect(check(sign(), AT, AT + 1)).resolves.toMatchObject({ ok: false, code: "invalid_proof_time" });
  });
});
