import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { Bucket } from "../src/gate/__fixtures__/stocked.js";
import { loadRelease } from "../src/gate/release-load.js";
import { AwsCallError } from "../src/install/aws-call.js";
import { BUILT_IN_ROOT_SHA256 } from "../src/release/root-pin.js";
import { stockKey } from "../src/release/stock.js";
import { recordingAws } from "../src/setup/__fixtures__/verified.js";
import { walkA03 } from "../src/setup/a03.js";
import { loadReleaseDir } from "../src/setup/release-dir.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { assembleLegacy } from "../tools/release/__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, writeTree } from "../tools/release/__fixtures__/tree.js";
import { digestSet, type ReleaseFacts } from "../tools/release/assemble.js";
import { ago, DAY, RELEASE_NS, type Rel, ROOT1, run, SHELLS, serveIndex, sha, type World, world } from "./fixture.js";

// The release directory the launcher itself stored, end to end: a release made by the real assembler, signed under
// the launcher's root, published as the release site publishes it, stored by `setup` (fetched, or from a bundle the
// real launcher wrote), read by setup's loader as the launcher mounts it, stocked by A03, and loaded by a gate that has
// stored no index yet.

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

const REPO = fileURLToPath(new URL("..", import.meta.url));
const FACTS: ReleaseFacts = {
  release: "v0.1.0",
  seq: 3,
  channel: "stable",
  commit: "0123456789abcdef0123456789abcdef01234567",
  sourceDateEpoch: FIXTURE_SDE,
  root: 1,
  from: 2,
  rollbackFloor: 2,
  schema: {
    authority: { writes: 1, reads_min: 1 },
    config: { writes: 1, reads_min: 1 },
    ledger: { writes: 1, reads_min: 1 },
    state: { writes: 1, reads_min: 1 },
  },
  minLauncher: 1,
};
const REL: Rel = { name: FACTS.release, seq: FACTS.seq, date: ago(5 * DAY), channel: "stable" };

const fsIo = {
  read: (p: string) => {
    try {
      return readFileSync(p);
    } catch {
      return null;
    }
  },
  list: (d: string) => {
    try {
      return readdirSync(d);
    } catch {
      return [];
    }
  },
};

let tree: string;
let text: Buffer;
let json: Buffer;
const worlds: World[] = [];
beforeAll(() => {
  tree = writeTree(makeTempDir("wd-stored-release-"));
  const d = digestSet(tree);
  assembleLegacy(tree, FACTS, { ci: d, "ceremony-a": d }, REPO);
  text = readFileSync(join(tree, "release.txt"));
  json = readFileSync(join(tree, "release.json"));
});
afterAll(() => {
  rmSync(tree, { recursive: true, force: true });
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});

/** A machine whose site publishes the assembled release as publish.ts does: release.txt, its signatures, release.json. */
function site(): World {
  const w = world();
  worlds.push(w);
  w.put(`${REL.name}/release.txt`, text);
  w.put(`${REL.name}/release.txt.headers`, `Warden-Published-At: ${REL.date}\r\n`);
  w.put(`${REL.name}/release.json`, json);
  w.sign(`${REL.name}/release.txt`, text, w.relKeys, RELEASE_NS, 3);
  for (const name of readdirSync(tree))
    w.put(`sha256/${sha(readFileSync(join(tree, name)))}`, readFileSync(join(tree, name)));
  w.relSha.set(REL.name, sha(text));
  serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [REL] });
  return w;
}

const ACCOUNT = "111122223333";

function versioned(bucket: Bucket) {
  const sums = new Map<string, string>();
  return recordingAws({
    "s3:PutObject": (i) => {
      const key = String(i.Key);
      if (sums.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      sums.set(key, String(i.ChecksumSHA256));
      bucket.objects.set(key, new Uint8Array(i.Body as Uint8Array));
      return { VersionId: `v${sums.size}` };
    },
    "s3:HeadObject": (i) => {
      const c = sums.get(String(i.Key));
      if (c === undefined) throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
      return { ChecksumSHA256: c, ServerSideEncryption: "AES256", VersionId: "v0" };
    },
  });
}

async function stockedLoads(w: World, stored: string, serial: number) {
  const kept = readFileSync(join(stored, "index.txt"));
  expect(kept).toEqual(readFileSync(join(w.data, "trust", "index.txt")));
  expect(
    readdirSync(stored)
      .filter((n) => n.startsWith("index.txt."))
      .sort(),
  ).toEqual(w.relKeys.map((k) => `index.txt.${k.kid}.sig`).sort());
  const dir = loadReleaseDir(fsIo, stored, { builtInRoot: ROOT1 });
  if (!dir.ok) throw new Error(dir.why);
  // The index history behind it comes along; A03 for a fresh install stocks the release's own index alone.
  expect(dir.bytes.indexes.map((i) => i.serial)).toEqual([serial - 1, serial]);
  expect(dir.bytes.indexes.at(-1)?.bytes).toEqual(kept);
  const bucket = new Bucket();
  const a03 = await walkA03({
    aws: versioned(bucket),
    dir,
    bucket: "wardensec-release",
    account: ACCOUNT,
    ask: async () => "A03",
    say: () => undefined,
  });
  expect(a03).toMatchObject({ ok: true });
  const manifest = Buffer.from(bucket.objects.get(stockKey(sha(text))) ?? []).toString("latin1");
  expect(manifest).toContain(`index ${serial} sha256:${sha(kept)}\n`);
  for (const k of w.relKeys) expect(manifest).toContain(`sig index.txt ${k.kid} sha256:`);
  const got = await loadRelease(bucket, {
    release_sha256: sha(text),
    index_chain: [],
    builtInRoot: ROOT1,
    now: Date.now(),
    allowCandidate: false,
  });
  expect(got.ok ? [got.index.serial, got.index.sha256, got.stored] : got).toEqual([serial, sha(kept), [serial]]);
}

describe.each(SHELLS)("the release directory the launcher stores ($name)", (shell) => {
  it("carries the signed index it was picked from, which A03 loads and an install service before the first signature loads", async () => {
    const w = site();
    expect(run(w, shell, ["setup", "--to", REL.name, "--now"]).stdout).toContain(`Verified Warden ${REL.name}`);
    const stored = join(w.data, "releases", REL.name);
    await stockedLoads(w, stored, 6);
    // Again over the index the trust already holds, as on the first setup after the one-line installer.
    rmSync(stored, { recursive: true });
    expect(run(w, shell, ["setup", "--to", REL.name, "--now"]).stdout).toContain(`Verified Warden ${REL.name}`);
    await stockedLoads(w, stored, 6);
  });

  it("keeps no index whose signatures do not verify, and stops when the site serves the stored index unsigned", async () => {
    const w = site();
    expect(run(w, shell, ["setup", "--to", REL.name, "--now"]).stdout).toContain(`Verified Warden ${REL.name}`);
    const stored = join(w.data, "releases", REL.name);
    const swapped = readdirSync(stored).filter((n) => /^index\.txt\..+\.sig$/.test(n));
    expect(swapped.length).toBeGreaterThan(0);
    for (const n of swapped)
      writeFileSync(join(stored, n), readFileSync(join(stored, n.replace(/^index\.txt/, "release.txt"))));
    const dir = loadReleaseDir(fsIo, stored, { builtInRoot: ROOT1 });
    if (!dir.ok) throw new Error(dir.why);
    expect(dir.bytes.indexes).toEqual([]);
    expect(dir.bytes.sigs.map((s) => s.file)).not.toContain("index.txt");
    const aws = versioned(new Bucket());
    const said: string[] = [];
    const a03 = walkA03({
      aws,
      dir,
      bucket: "wardensec-release",
      account: ACCOUNT,
      ask: async () => "A03",
      say: (l) => said.push(...l),
    });
    expect(await a03).toBeNull();
    expect(aws.calls).toEqual([]);
    expect(said.join("\n")).toContain("no signed index.txt for the install service");

    for (const k of w.relKeys)
      w.put(`index.txt.${k.kid}.sig`, readFileSync(join(w.site, `${REL.name}/release.txt.${k.kid}.sig`)));
    const again = run(w, shell, ["setup", "--to", REL.name, "--now"]);
    expect(again.stderr).toContain("INDEX_UNSIGNED:");
    expect(again.stdout).not.toContain("Verified Warden");
  });

  it("is one setup's loader verifies, with the release.json the signed release.txt states", async () => {
    const w = site();
    const b = run(w, shell, ["bundle", "fetch", REL.name], { cwd: w.dir });
    expect(b.stderr).toBe("");
    expect(b.status).toBe(0);
    const offline = world();
    worlds.push(offline);
    rmSync(offline.site, { recursive: true });
    const s = run(offline, shell, [
      "setup",
      "--to",
      REL.name,
      "--bundle",
      join(w.dir, `warden-${REL.name}.wdb`),
      "--now",
    ]);
    expect(s.stdout).toContain(`Verified Warden ${REL.name} and stored it`);
    const stored = join(offline.data, "releases", REL.name);
    expect(readFileSync(join(stored, "release.txt"))).toEqual(text);
    // The launcher keeps release.txt, its signatures and the files it lists; release.txt lists no release.json.
    expect(readdirSync(stored)).not.toContain("release.json");

    const out = loadReleaseDir(fsIo, stored, { builtInRoot: ROOT1 });
    expect(out.ok ? "ok" : out.why).toBe("ok");
    if (!out.ok) return;
    expect(out.release.verified.release_sha256).toBe(sha(text));
    // The bytes A03 stocks and R0 names are the assembler's release.json, derived from the signed release.txt alone.
    expect(Buffer.from(out.bytes.text)).toEqual(text);
    expect(Buffer.from(out.bytes.json)).toEqual(json);
    expect(out.release.read("acts.json")).not.toBeNull();
    await stockedLoads(offline, stored, 6);
  });

  it("refuses a release.json beside the stored release.txt that is not the one it states", () => {
    const w = site();
    expect(run(w, shell, ["setup", "--to", REL.name, "--now"]).stdout).toContain(`Verified Warden ${REL.name}`);
    const stored = join(w.data, "releases", REL.name);
    expect(loadReleaseDir(fsIo, stored, { builtInRoot: ROOT1 }).ok).toBe(true);
    // A field release.txt does not state, rewritten: still agrees with release.txt by formsAgree, still refused.
    const m = JSON.parse(json.toString("utf8"));
    m.builders = m.builders.map((x: { id: string }) => ({ ...x, digest_set_sha256: "f".repeat(64) }));
    writeFileSync(join(stored, "release.json"), `${JSON.stringify(m, null, 1)}\n`);
    expect(loadReleaseDir(fsIo, stored, { builtInRoot: ROOT1 })).toEqual({
      ok: false,
      why: "the release directory's release.json is not the one its signed release.txt states",
    });
    writeFileSync(join(stored, "release.json"), json);
    expect(loadReleaseDir(fsIo, stored, { builtInRoot: ROOT1 }).ok).toBe(true);
  });
});

it.each(SHELLS)("remembers the verified root for short invocations under $name", (shell) => {
  const w = site();
  const pin = sha(ROOT1);
  const path = join(w.home, ".wardensec", "trust-root");
  writeFileSync(w.launcher, readFileSync(w.launcher, "utf8").replace(BUILT_IN_ROOT_SHA256, pin));
  const first = run(w, shell, [`--root-sha256=${pin}`, "version", "--trust"]);
  expect(first.status, first.stderr).toBe(0);
  expect(readFileSync(path)).toEqual(ROOT1);
  expect(statSync(path).mode & 0o777).toBe(0o600);
  expect(run(w, shell, ["version", "--trust"]).status).toBe(0);
  writeFileSync(path, `${"0".repeat(64)}\n`);
  const mismatch = run(w, shell, ["version", "--trust"]);
  expect(mismatch.status).toBe(1);
  expect(mismatch.stderr).toContain("ROOT_PIN");
});
