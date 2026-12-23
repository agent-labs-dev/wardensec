import { describe, expect, it } from "vitest";
import { RELEASE_MOUNT } from "../../tools/setup-cmd.js";
import { ROOT1_RELEASE, sampleRelease } from "../release/__fixtures__/release.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { manifestOfText } from "../release/manifest-of.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { RELEASE_DIR } from "./a02.js";
import { loadReleaseDir } from "./release-dir.js";

const ROOT1 = FIXTURE_ROOT_1;
const rel = sampleRelease({ root: 1 });
const sigName = (i: number) => `release.txt.wdr-${String(i).repeat(16)}.sig`;

function dir(files: Record<string, Uint8Array>) {
  return {
    read: (p: string) => files[p.replace(/^\/release\//, "")] ?? null,
    list: () => Object.keys(files),
  };
}
// As the launcher stores it: release.txt, its signatures and the files it lists; no release.json.
const signed = (): Record<string, Uint8Array> => ({
  "release.txt": rel.text,
  ...Object.fromEntries(
    ROOT1_RELEASE.map((k, i) => [sigName(i), Buffer.from(k.sign(rel.text, RELEASE_NAMESPACE, { counter: 7 }))]),
  ),
  "wardensec-gate.zip": new TextEncoder().encode("zip"),
  "../etc": new TextEncoder().encode("x"),
});

describe("the release directory", () => {
  it("is where the launcher mounts the release", () => {
    expect(RELEASE_DIR).toBe(RELEASE_MOUNT);
  });

  it("verifies the release from the built-in root and reads only the files it lists", () => {
    const out = loadReleaseDir(dir(signed()), "/release", { builtInRoot: ROOT1, allowTestRoots: true });
    expect(out.ok ? "ok" : out.why).toBe("ok");
    if (!out.ok) return;
    expect(out.release.read("wardensec-gate.zip")).not.toBeNull();
    expect(out.release.read("../etc")).toBeNull();
    expect(out.release.read("release.txt.wdr-0000000000000000.sig")).toBeNull();
    // A03 stocks the exact bytes the release was verified from, each signature under its key id.
    expect(out.bytes.text).toEqual(rel.text);
    const derived = manifestOfText(rel.text);
    expect(derived.ok && Buffer.from(out.bytes.json).equals(derived.json)).toBe(true);
    expect(out.bytes.sigs.map((x) => x.kid)).toEqual(ROOT1_RELEASE.map((_, i) => `wdr-${String(i).repeat(16)}`));
    expect(out.bytes.indexes).toEqual([]);
  });

  it("refuses an unsigned release, a test root outside the suites, and a missing release.txt", () => {
    const files = signed();
    for (const k of Object.keys(files)) if (k.endsWith(".sig")) delete files[k];
    expect(loadReleaseDir(dir(files), "/release", { builtInRoot: ROOT1, allowTestRoots: true })).toMatchObject({
      ok: false,
    });
    expect(loadReleaseDir(dir(signed()), "/release", { builtInRoot: ROOT1 })).toMatchObject({ ok: false });
    const none = signed();
    delete none["release.txt"];
    expect(loadReleaseDir(dir(none), "/release", { builtInRoot: ROOT1, allowTestRoots: true })).toMatchObject({
      ok: false,
    });
  });

  it("takes a release.json on disk only when it is the exact bytes the signed release.txt states", () => {
    const derived = manifestOfText(rel.text);
    if (!derived.ok) throw new Error(derived.code);
    const same = { ...signed(), "release.json": derived.json };
    expect(loadReleaseDir(dir(same), "/release", { builtInRoot: ROOT1, allowTestRoots: true }).ok).toBe(true);
    // Fields release.txt does not state (delivery, the builders' digest set), or only the bytes' layout: refused, though
    // formsAgree alone would pass every one of them.
    const m = JSON.parse(derived.json.toString("utf8"));
    const delivery = structuredClone(m);
    delivery.files["wardensec-gate.yaml"].delivery = ["local"];
    const builders = structuredClone(m);
    builders.builders[0].digest_set_sha256 = "0".repeat(64);
    builders.builders[1].digest_set_sha256 = "0".repeat(64);
    for (const json of [
      `${JSON.stringify(delivery, null, 1)}\n`,
      `${JSON.stringify(builders, null, 1)}\n`,
      JSON.stringify(m),
      rel.json,
    ]) {
      const files = { ...signed(), "release.json": typeof json === "string" ? Buffer.from(json) : json };
      expect(loadReleaseDir(dir(files), "/release", { builtInRoot: ROOT1, allowTestRoots: true })).toEqual({
        ok: false,
        why: "the release directory's release.json is not the one its signed release.txt states",
      });
    }
  });
});
