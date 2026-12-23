import { describe, expect, it } from "vitest";
import {
  FIXTURE_VERIFIER_SHA256,
  fixtureCeremony,
  fixtureTransition,
  INDEX,
  NOW,
} from "./__fixtures__/hybrid-transition.js";
import fixture from "./__fixtures__/hybrid-transition.v1.json" with { type: "json" };
import { verifyHybridTransition } from "./hybrid-transition.js";
import { verifyIndexChain } from "./index.js";
import { sha256Hex, verifyRootChain } from "./root.js";
import { verifyRelease } from "./verify.js";

const bundle = fixtureCeremony(fixture.keyLines, fixture.signatures);
const pin = {
  transitionSha256: sha256Hex(bundle.transition),
  verifierSha256: FIXTURE_VERIFIER_SHA256,
  minimumEpoch: 1,
};
const check = (data = bundle, checkpoint = pin) => verifyHybridTransition(data, checkpoint, NOW);

describe("offline release transition", () => {
  it("keeps the historical classical chain readable and requires hybrid for the pinned transition", () => {
    const roots = verifyRootChain(bundle.builtInRoot, bundle.roots);
    expect(roots.ok).toBe(true);
    if (!roots.ok) throw new Error(roots.code);
    expect(verifyIndexChain(null, bundle.index, roots.state, NOW).ok).toBe(true);
    const { bytes, signatures, manifest } = bundle.release;
    expect(verifyRelease(bytes, signatures, roots.state, manifest).ok).toBe(true);
    expect(check()).toMatchObject({ ok: true, epoch: 1 });
  });

  it("returns the post-quantum keys that counted, with full key fingerprints, and the index that placed the release", () => {
    // Each key line is `key <role> <kid> <custody> <base64 DER>`; the fingerprint is SHA-256 over the whole DER.
    const keys = new Map(
      fixture.keyLines.map((line) => {
        const [, role, kid, custody, der] = line.split(" ") as [string, string, string, string, string];
        return [kid, { role, custody, sha256: sha256Hex(Buffer.from(der, "base64")) }];
      }),
    );
    const signerOf = (kid: string) => {
      const key = keys.get(kid);
      if (key === undefined || key.role !== "release") throw new Error(`no release key ${kid}`);
      return { kid, custody: key.custody, sha256: key.sha256 };
    };
    const sorted = (sigs: readonly { kid: string }[]) =>
      sigs.map((s) => signerOf(s.kid)).sort((a, b) => (a.kid < b.kid ? -1 : 1));
    const result = check();
    if (!result.ok) throw new Error(result.code);
    expect(result.signers.release).toEqual(sorted(bundle.pq.release));
    expect(result.signers.index).toEqual(sorted(bundle.pq.index));
    expect(
      result.signers.release.every((s) => /^[0-9a-f]{64}$/.test(s.sha256) && s.kid === `wdp-${s.sha256.slice(0, 16)}`),
    ).toBe(true);
    expect(new Set(result.signers.release.map((s) => s.custody)).size).toBeGreaterThanOrEqual(2);
    expect(result.index).toEqual({ serial: 1, sha256: sha256Hex(INDEX) });
    // The signers reported are the ones that signed: swap in the index's signatures and the release check refuses.
    expect(check({ ...bundle, pq: { ...bundle.pq, release: bundle.pq.index } }).ok).toBe(false);
  });

  it.each([
    ["transition", "TRANSITION_PQ"],
    ["index", "TRANSITION_INDEX_PQ"],
    ["release", "TRANSITION_RELEASE_PQ"],
  ] as const)("refuses classical alone or one post-quantum custody on the %s", (part, code) => {
    for (const sigs of [[], bundle.pq[part].slice(0, 1)]) {
      expect(check({ ...bundle, pq: { ...bundle.pq, [part]: sigs } })).toEqual({ ok: false, code });
    }
  });

  it.each([
    [{ ...bundle, roots: [] }, "TRANSITION_ROOT"],
    [{ ...bundle, previousRootSignatures: [] }, "TRANSITION_CLASSICAL"],
    [{ ...bundle, index: bundle.index.map((index) => ({ ...index, sigs: [] })) }, "TRANSITION_INDEX"],
    [{ ...bundle, release: { ...bundle.release, signatures: [] } }, "TRANSITION_RELEASE"],
  ] as const)("refuses when an existing classical quorum is missing (%#)", (data, code) => {
    expect(verifyHybridTransition(data, pin, NOW)).toEqual({ ok: false, code });
  });

  it("does not let a mirror change the pin, the verifier or the floor", () => {
    for (const checkpoint of [
      { ...pin, transitionSha256: "a".repeat(64) },
      { ...pin, verifierSha256: "a".repeat(64) },
      { ...pin, minimumEpoch: 2 },
      { ...pin, minimumEpoch: 0 },
    ]) {
      expect(check(bundle, checkpoint)).toEqual({ ok: false, code: "TRANSITION_PIN" });
    }
  });

  it("refuses a transition reusing a key, below custody threshold or naming a different predecessor", () => {
    const lines = fixture.keyLines;
    const repeated = [...lines, ...lines.slice(0, 1)];
    const custody = lines.map((line) => line.replace(/ (first|second) /, " same "));
    for (const keys of [repeated, custody]) {
      const transition = fixtureTransition(keys);
      expect(check({ ...bundle, transition }, { ...pin, transitionSha256: sha256Hex(transition) })).toEqual({
        ok: false,
        code: "TRANSITION_PIN",
      });
    }
    const transition = Buffer.from(
      bundle.transition.toString("ascii").replace(/^predecessor .+$/m, `predecessor ${"1".repeat(64)}`),
    );
    expect(check({ ...bundle, transition }, { ...pin, transitionSha256: sha256Hex(transition) })).toEqual({
      ok: false,
      code: "TRANSITION_ROOT",
    });
  });

  it("refuses duplicated, swapped and tampered companion signatures", () => {
    const [first, second] = bundle.pq.release;
    expect(first).toBeDefined();
    expect(second).toBeDefined();
    if (first === undefined || second === undefined) throw new Error("missing release fixture signatures");
    const changed = Buffer.from(second.bytes);
    changed[0] = (changed[0] ?? 0) ^ 1;
    for (const release of [[first, first], bundle.pq.index, [first, { ...second, bytes: changed }]]) {
      expect(check({ ...bundle, pq: { ...bundle.pq, release } })).toEqual({ ok: false, code: "TRANSITION_RELEASE_PQ" });
    }
  });
});
