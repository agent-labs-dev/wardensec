import { describe, expect, it } from "vitest";
import {
  CHAIN_ROOT1,
  CHAIN_ROOT2,
  CHAIN_ROOT3,
  chainRoot,
  G1,
  G2,
  G3,
  type Generation,
  generation,
  root2Sigs,
  root3Sigs,
  rootSigs,
  samePair,
} from "../release/__fixtures__/chain.js";
import { sampleManifest } from "../release/__fixtures__/release.js";
import { manifestText } from "../release/manifest.js";
import { releaseText } from "../release/text.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { Bucket, enc, hex } from "./__fixtures__/stocked.js";
import { GATE_CODES } from "./api.js";
import { loadRelease, releaseBundle, stockKey, verifyStocked } from "./release-load.js";

// The gate reads the root chain a release was stocked with (A03: `root <n>` and `sig root <kid>` lines of the stock
// manifest), verifies it from the root built into its own code, and only then lets any key a newer root adds count for
// the release or an index. A chain that does not verify is refused by name, GATE_ROOT_CHAIN, with the root's own code.

type Sig = { kid: string; bytes: Uint8Array };
type RootStock = { serial: number; bytes: Uint8Array; sigs: Sig[] };

function relUnder(root: number) {
  const m = sampleManifest({ root });
  const json = Buffer.from(JSON.stringify(m));
  const text = Buffer.from(releaseText(manifestText(m)), "latin1");
  return { m, json, text, sha: hex(text) };
}

/** Stocks a release under `root` signed by `g`'s release keys, with the roots given, as A03 puts them. */
function stocked(root: number, g: Generation, roots: RootStock[], o: { extra?: string[] } = {}) {
  const bucket = new Bucket();
  const r = relUnder(root);
  bucket.content(r.text);
  const lines = [`json sha256:${bucket.content(r.json)}`, ...(o.extra ?? [])];
  for (const k of [g.release[0], g.release[1]]) {
    lines.push(`sig release.txt ${k?.kid} sha256:${bucket.content(k?.sign(r.text, RELEASE_NAMESPACE) ?? "")}`);
  }
  for (const f of roots) {
    lines.push(`root ${f.serial} sha256:${bucket.content(f.bytes)}`);
    for (const s of f.sigs) lines.push(`sig root ${s.kid} sha256:${bucket.content(s.bytes)}`);
  }
  bucket.objects.set(stockKey(r.sha), enc(`${lines.sort().join("\n")}\n`));
  return { bucket, sha: r.sha };
}

const ROOT2: RootStock = { serial: 2, bytes: CHAIN_ROOT2, sigs: root2Sigs() };
const ROOT3: RootStock = { serial: 3, bytes: CHAIN_ROOT3, sigs: root3Sigs() };
const verify = (s: ReturnType<typeof stocked>) => verifyStocked(s.bucket, s.sha, CHAIN_ROOT1);

describe("the gate reads the stocked root chain", () => {
  it("has a refusal code of its own for a chain that does not verify", () => {
    expect(GATE_CODES).toContain("GATE_ROOT_CHAIN");
  });

  it("verifies roots 2 and 3 from the built-in root and the release under the newest keys", async () => {
    const s = stocked(3, G3, [ROOT2, ROOT3]);
    const out = await verify(s);
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.roots.current.serial).toBe(3);
    expect([...out.roots.roots.keys()]).toEqual([1, 2, 3]);
    // The release ConfigMap carries the same roots and signatures, the bytes this verification accepted.
    const bundle = await releaseBundle(s.bucket, s.sha, CHAIN_ROOT1);
    expect(Object.keys(bundle ?? {})).toEqual(expect.arrayContaining(["root-2.txt", "root-3.txt"]));
  });

  it("keeps an older release with no roots working exactly as before", async () => {
    const s = stocked(1, G1, []);
    const out = await verify(s);
    expect(out.ok ? out.roots.current.serial : out).toBe(1);
  });

  it("refuses a root that fewer than two of the previous root's root keys signed", async () => {
    const s = stocked(2, G2, [{ ...ROOT2, sigs: root2Sigs({ prev: [G1.root[0] as never] }) }]);
    expect(await verify(s)).toMatchObject({
      ok: false,
      code: "GATE_ROOT_CHAIN",
      detail: expect.stringContaining("ROOT_UNSIGNED_BY_PREVIOUS"),
    });
  });

  it("refuses a root signed by two keys of one custody of the previous root", async () => {
    const s = stocked(2, G2, [{ ...ROOT2, sigs: root2Sigs({ prev: samePair(G1) }) }]);
    expect(await verify(s)).toMatchObject({
      ok: false,
      code: "GATE_ROOT_CHAIN",
      detail: expect.stringContaining("ROOT_CUSTODY_DUPLICATE"),
    });
    // The custody rule binds the step to root 3 as well.
    const s3 = stocked(3, G3, [ROOT2, { ...ROOT3, sigs: root3Sigs({ prev: samePair(G2) }) }]);
    expect(await verify(s3)).toMatchObject({ ok: false, code: "GATE_ROOT_CHAIN" });
  });

  it("refuses a root its own keys did not sign, and a root signed by release keys", async () => {
    const own = stocked(2, G2, [{ ...ROOT2, sigs: root2Sigs({ own: [] }) }]);
    expect(await verify(own)).toMatchObject({
      code: "GATE_ROOT_CHAIN",
      detail: expect.stringContaining("ROOT_UNSIGNED_BY_ITSELF"),
    });
    const byRelease = stocked(2, G2, [
      { ...ROOT2, sigs: rootSigs(CHAIN_ROOT2, [G1.release[0], G1.release[1], G2.release[0], G2.release[1]] as never) },
    ]);
    expect(await verify(byRelease)).toMatchObject({ code: "GATE_ROOT_CHAIN" });
  });

  it("refuses a chain that skips a serial", async () => {
    const skip = stocked(3, G3, [ROOT3]);
    expect(await verify(skip)).toMatchObject({
      ok: false,
      code: "GATE_ROOT_CHAIN",
      detail: expect.stringContaining("ROOT_SERIAL_SKIPPED"),
    });
    const root4 = chainRoot(4, generation("four"));
    const g4 = generation("four");
    const gap = stocked(2, G2, [
      ROOT2,
      { serial: 4, bytes: root4, sigs: rootSigs(root4, [G3.root[0], G3.root[2], g4.root[0], g4.root[2]] as never) },
    ]);
    expect(await verify(gap)).toMatchObject({
      code: "GATE_ROOT_CHAIN",
      detail: expect.stringContaining("ROOT_SERIAL_SKIPPED"),
    });
  });

  it("never lets the stock replace root 1: a `root 1` line is read for nothing, and the built-in root stays the base", async () => {
    const forged = generation("forged");
    const forgedRoot1 = chainRoot(1, forged);
    // A stock that names a forged root 1 and a release signed by the forged keys: refused, under the built-in root.
    const s = stocked(1, forged, [{ serial: 1, bytes: forgedRoot1, sigs: [] }]);
    expect(await verify(s)).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
    // The same line beside a release the built-in root's keys signed changes nothing about who may sign.
    const real = stocked(1, G1, [{ serial: 1, bytes: forgedRoot1, sigs: [] }]);
    const out = await verify(real);
    expect(out.ok ? hex(out.roots.roots.get(1)?.bytes ?? new Uint8Array()) : out).toBe(hex(CHAIN_ROOT1));
  });

  it("counts no key of an unverified root for the release: the release keys of a root nobody proved sign nothing", async () => {
    // Release signed by root 2's release keys, root 2 unsigned by root 1: it is the chain that is refused, by name.
    const s = stocked(2, G2, [{ ...ROOT2, sigs: root2Sigs({ prev: [] }) }]);
    expect(await verify(s)).toMatchObject({ ok: false, code: "GATE_ROOT_CHAIN" });
    expect(await releaseBundle(s.bucket, s.sha, CHAIN_ROOT1)).toBeNull();
    // And with the root absent from the stock altogether, the release names a root the gate does not hold.
    const absent = stocked(2, G2, []);
    expect(await verify(absent)).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
  });

  it("loads and stores no index when the chain does not verify", async () => {
    const s = stocked(2, G2, [{ ...ROOT2, sigs: root2Sigs({ prev: samePair(G1) }) }]);
    const got = await loadRelease(s.bucket, {
      release_sha256: s.sha,
      index_chain: [],
      builtInRoot: CHAIN_ROOT1,
      allowTestRoots: false,
      now: null,
      allowCandidate: false,
    });
    expect(got).toMatchObject({ ok: false, code: "GATE_ROOT_CHAIN" });
    expect(s.bucket.puts).toEqual([]);
  });
});
