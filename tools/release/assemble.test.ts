import { createHash } from "node:crypto";
import { readFileSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { GUARDED_CODE, OWN_FOLD_RULES, readGuards } from "../../src/authority/kernel/trust.js";
import { BASELINE_FILES } from "../../src/release/files.js";
import { EMPTY_SHA256, GUARD_FILES, parseManifest } from "../../src/release/manifest.js";
import { manifestOfText } from "../../src/release/manifest-of.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { BUNDLE_ENTRIES } from "../build-lambda.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, skillFixture, writeTree } from "./__fixtures__/tree.js";
import {
  ASSEMBLY_FOLD_RULES,
  AssembleError,
  digestSet,
  GUARD_SOURCES,
  launcherFacts,
  main,
  publicSourceDelta,
  publicSourcePaths,
  type ReleaseFacts,
  SOURCE_DELTA_PATHS,
  seqFacts,
  sourceDelta,
} from "./assemble.js";
import { packChart } from "./chart-pack.js";
import { authorizationText, checkCommitment, cosignerTarget, provenanceMember } from "./feed-cosigner-update.js";
import { kernelSources } from "./link.js";
import { emitClosure } from "./zip.js";

// release.json carries `guards`, the sha256 of each guarded component (the verifier's zip, the fence writer's zip, the
// enclave, which the launch release does not ship: the empty input's hash), so a folder can classify an adoption.
// The trust paths cover each guarded component's source, and a source delta that touches one names its guard.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const FROM = "1111111111111111111111111111111111111111";
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

const facts: ReleaseFacts = {
  release: "v0.1.0",
  seq: 3,
  channel: "stable",
  commit: COMMIT,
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

let dir: string;
beforeEach(() => {
  dir = writeTree(makeTempDir("wd-assemble-guards-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function assembled(): Buffer {
  const d = digestSet(dir);
  assembleLegacy(dir, facts, { ci: d, "ceremony-a": d }, ROOT);
  return readFileSync(join(dir, "release.json"));
}

describe("the launcher fact", () => {
  it("refuses a release under root 2 or later that a launcher without the root chain could still pick", () => {
    expect(() => launcherFacts({ root: 2, minLauncher: 1 })).toThrow(
      new AssembleError(
        "root 2 cannot be signed with minLauncher 1: a release under root 2 or later needs a launcher that carries the root chain to setup (minLauncher 2)",
      ),
    );
    expect(() => launcherFacts({ root: 5, minLauncher: 1 })).toThrow(/needs a launcher that carries the root chain/);
    expect(() => launcherFacts({ root: 2, minLauncher: 2 })).not.toThrow();
    expect(() => launcherFacts({ root: 2, minLauncher: 9 })).not.toThrow();
    // A release under root 1 is as before.
    expect(() => launcherFacts({ root: 1, minLauncher: 1 })).not.toThrow();
  });

  it("treats a minLauncher that is not a number of at least 2 as refused, not as passed", () => {
    for (const bad of [Number.NaN, undefined, null, "1", 0, 1.5, -1]) {
      expect(() => launcherFacts({ root: 2, minLauncher: bad as unknown as number })).toThrow(/needs a launcher/);
    }
  });

  it("refuses to sign a layout larger than the public installer can fetch", () => {
    truncateSync(join(dir, "image-linux-amd64.oci.tar"), 400_000_001);
    expect(() => digestSet(dir)).toThrow(/image-linux-amd64.*400 MB download limit/);
  });

  it("is checked before anything is built", () => {
    const d = digestSet(dir);
    expect(() => assembleLegacy(dir, { ...facts, root: 2, minLauncher: 1 }, { ci: d, "ceremony-a": d }, ROOT)).toThrow(
      /minLauncher 1/,
    );
  });
});

describe("the sequence facts", () => {
  it("refuses seq 1 with the sentence the ceremony needs: the first release is seq 2, from 1", () => {
    expect(() => seqFacts({ seq: 1, from: 1 })).toThrow(
      new AssembleError(
        "seq 1 cannot be signed: the first release is seq 2, from 1 (from is a positive seq below seq)",
      ),
    );
    expect(() => seqFacts({ seq: 1, from: 0 })).toThrow(/the first release is seq 2, from 1/);
    expect(() => seqFacts({ seq: 3, from: 3 })).toThrow(/from must be a positive seq below seq/);
    expect(() => seqFacts({ seq: 3, from: 0 })).toThrow(/from must be a positive seq below seq/);
    expect(() => seqFacts({ seq: 2, from: 1 })).not.toThrow();
    expect(() => seqFacts({ seq: 7, from: 2 })).not.toThrow();
  });
});

describe("release.json guards", () => {
  it("names the kernel's guarded components, each with its release file or none", () => {
    expect(Object.keys(GUARD_FILES)).toEqual([...GUARDED_CODE]);
    expect(GUARD_FILES).toEqual({
      verifier: "wardensec-verifier.zip",
      fence_writer: "wardensec-fence-writer.zip",
      enclave: null,
    });
    expect(EMPTY_SHA256).toBe(sha(Buffer.alloc(0)));
  });

  it("states each guarded component's sha256, as the fold reads it", () => {
    const m = parseManifest(assembled());
    expect(m.ok).toBe(true);
    if (!m.ok) return;
    expect(m.manifest.guards).toEqual({
      verifier: sha(readFileSync(join(dir, "wardensec-verifier.zip"))),
      fence_writer: sha(readFileSync(join(dir, "wardensec-fence-writer.zip"))),
      enclave: EMPTY_SHA256,
    });
    expect(readGuards({ ...m.manifest.guards })).toEqual(m.manifest.guards);
  });

  it("is refused when missing or when it disagrees with the files it names", () => {
    const json = JSON.parse(assembled().toString("utf8")) as Record<string, unknown>;
    const { guards, ...rest } = json as { guards: Record<string, string> };
    expect(parseManifest(Buffer.from(JSON.stringify(rest))).ok).toBe(false);
    for (const k of GUARDED_CODE) {
      const bad = { ...json, guards: { ...guards, [k]: "0".repeat(64) } };
      expect(parseManifest(Buffer.from(JSON.stringify(bad))).ok).toBe(false);
    }
    expect(parseManifest(Buffer.from(JSON.stringify(json))).ok).toBe(true);
  });

  it("changes when the verifier's zip changes", () => {
    const before = parseManifest(assembled());
    writeFileSync(join(dir, "wardensec-verifier.zip"), "another verifier\n");
    const after = parseManifest(assembled());
    expect(before.ok && after.ok).toBe(true);
    if (!before.ok || !after.ok) return;
    expect(after.manifest.guards.verifier).not.toBe(before.manifest.guards.verifier);
    expect(after.manifest.guards.fence_writer).toBe(before.manifest.guards.fence_writer);
  });
});

describe("release.json fold rules", () => {
  it("declares the kernel rules in both signed formats", () => {
    expect(ASSEMBLY_FOLD_RULES).toEqual(["cap_unattested", "last_credential", "model_target_v1"]);
    expect(ASSEMBLY_FOLD_RULES).toEqual(OWN_FOLD_RULES);
    const chart = packChart(join(ROOT, "charts/wardensec"), FIXTURE_SDE, true);
    writeFileSync(join(dir, chart.name), chart.tgz);
    writeFileSync(join(dir, "warden"), readFileSync(join(ROOT, "launcher/warden")));
    const json = assembled();
    const m = parseManifest(json);
    expect(m.ok).toBe(true);
    if (!m.ok) return;
    const text = readFileSync(join(dir, "release.txt"), "latin1");
    expect(m.manifest.fold_rules).toEqual([...ASSEMBLY_FOLD_RULES]);
    expect(text).toContain(`\nfold-rules ${ASSEMBLY_FOLD_RULES.join(" ")}\n`);
    const derived = manifestOfText(Buffer.from(text, "latin1"));
    expect(derived.ok && derived.json.equals(json)).toBe(true);
    expect(derived.ok && derived.manifest.fold_rules).toEqual(m.manifest.fold_rules);
  });

  it("leaves the builders' digest set byte for byte what it was before assembly", () => {
    const before = digestSet(dir);
    assembleLegacy(dir, facts, { ci: before, "ceremony-a": before }, ROOT);
    expect(digestSet(dir).equals(before)).toBe(true);
  });
});

describe("the source delta and the guards", () => {
  it("covers every guarded component's source under the trust paths", () => {
    expect(Object.keys(GUARD_SOURCES)).toEqual([...GUARDED_CODE]);
    for (const paths of Object.values(GUARD_SOURCES)) {
      for (const p of paths) expect(SOURCE_DELTA_PATHS as readonly string[]).toContain(p);
    }
    expect(GUARD_SOURCES.verifier).toContain("src/verifier/");
    expect(GUARD_SOURCES.fence_writer).toContain("src/fence-writer/");
  });

  it("names the guard of each guarded component the delta touches, after the files", () => {
    const text = sourceDelta(
      ["src/verifier/sweep.ts", "src/fence-writer/index.ts", "src/gate/api.ts", "README.md"],
      FROM,
      COMMIT,
    ).toString("latin1");
    expect(text.split("\n")).toEqual([
      `source-delta ${FROM}..${COMMIT} 3`,
      "src/fence-writer/index.ts",
      "src/gate/api.ts",
      "src/verifier/sweep.ts",
      "guard verifier",
      "guard fence_writer",
      "end",
      "",
    ]);
  });

  // Every file a trust-path zip or the kernel is built from is a trust path: a change to any of them changes a zip's
  // bytes, so the delta the signer counts must name it: trust-path changes are exactly what the delta prints. A zip input
  // the delta did not list (the gate zip reaches src/chart/, src/install/ and src/model/) would move the zip's digest
  // with nothing in source-delta.txt to explain it.
  // Under load this took 266.4 s. The check emits every trust-path closure before checking the source delta.
  it("lists every input of every trust-path zip and of the kernel", { timeout: 800_000 }, () => {
    const inputs = new Set(kernelSources(ROOT));
    for (const b of Object.values(BUNDLE_ENTRIES)) for (const p of emitClosure([b.entry], ROOT).inputs) inputs.add(p);
    expect(inputs).toContain("src/chart/sha16.ts");
    expect(inputs).toContain("src/install/values.ts");
    const listed = sourceDelta([...inputs], FROM, COMMIT)
      .toString("latin1")
      .split("\n");
    const missing = [...inputs].filter((p) => !listed.includes(p)).sort();
    expect(missing).toEqual([]);
  });

  it("names no guard when no guarded source changed", () => {
    const text = sourceDelta(["src/gate/api.ts"], FROM, COMMIT).toString("latin1");
    expect(text).not.toContain("guard ");
  });
});

// (wiring audit 2): the advisory baseline is a release's all or none. A tree that holds it lists every flat name in
// release.txt, under the release threshold's signature; a tree built before one existed lists none; a tree with some is
// refused.
describe("the advisory baseline in a release", () => {
  const names = (t: Buffer): string[] =>
    t
      .toString("latin1")
      .split("\n")
      .filter((l) => l.startsWith("file advisories-"))
      .map((l) => l.split(" ")[1] as string);

  it("is listed in release.txt, every file, when the tree holds it", () => {
    assembled();
    expect(names(readFileSync(join(dir, "release.txt"))).sort()).toEqual([...BASELINE_FILES].sort());
    const d = digestSet(dir).toString("latin1");
    for (const n of BASELINE_FILES) expect(d).toContain(`file ${n} sha256:`);
  });

  it("is listed nowhere when the tree was built before there was one", () => {
    rmSync(dir, { recursive: true, force: true });
    dir = writeTree(makeTempDir("wd-assemble-nobaseline-"), { baseline: false });
    assembled();
    expect(names(readFileSync(join(dir, "release.txt")))).toEqual([]);
    expect(readFileSync(join(dir, "release.json"), "latin1")).not.toContain("advisories-");
  });

  it("is refused when the tree holds some of it", () => {
    rmSync(join(dir, BASELINE_FILES[3] as string));
    expect(() => digestSet(dir)).toThrow(/missing: advisories-baseline-/);
  });
});

it("refuses a skill pinned to a previous release or another root even when both builders agree", () => {
  const release = "v0.1.0-alpha.4";
  const wrong = (skill: string, cause: RegExp) => {
    writeFileSync(join(dir, "warden-install.md"), skill);
    const digests = digestSet(dir);
    expect(() => assembleLegacy(dir, { ...facts, release }, { ci: digests, "ceremony-a": digests }, ROOT)).toThrow(
      cause,
    );
  };
  wrong(skillFixture("v0.1.0-alpha.3"), /version pin does not match/);
  wrong(skillFixture(release, "f".repeat(64)), /root pin does not match/);
});

describe("a release that declares a vendor co-signer update", () => {
  const record = (over: Partial<Parameters<typeof authorizationText>[0]> = {}) =>
    authorizationText({
      release: facts.release,
      sequence: facts.seq,
      commit: facts.commit,
      target: cosignerTarget("111111111111"),
      rootsSha256: "1".repeat(64),
      configSha256: "2".repeat(64),
      bundleSha256: "3".repeat(64),
      bundleBytes: 299756,
      verifierBundleSha256: "4".repeat(64),
      verifierBundleBytes: 41000,
      ...over,
    });
  const assembleWith = (cosignerUpdate?: Uint8Array, f: ReleaseFacts = facts) => {
    const d = digestSet(dir);
    assembleLegacy(
      dir,
      f,
      { ci: d, "ceremony-a": d },
      ROOT,
      undefined,
      cosignerUpdate === undefined ? {} : { cosignerUpdate },
    );
    return {
      prov: readFileSync(join(dir, "provenance.intoto.json")),
      text: readFileSync(join(dir, "release.txt"), "latin1"),
      json: readFileSync(join(dir, "release.json")),
    };
  };

  it("commits the provenance to the record as the predicate's last member, and changes nothing else", () => {
    const ordinary = assembleWith();
    expect(provenanceMember(ordinary.prov)).toBeNull();
    const auth = record();
    const declared = assembleWith(auth);
    expect(provenanceMember(declared.prov)).toEqual({
      version: 1,
      authorization_sha256: sha(auth),
      authorization_bytes: auth.length,
    });
    // The writer's one-space indentation and final LF, the member after builders: the ordinary bytes plus exactly it.
    const member = `,\n  "feed_cosigner_update": {\n   "version": 1,\n   "authorization_sha256": "${sha(auth)}",\n   "authorization_bytes": ${auth.length}\n  }`;
    const tail = "\n }\n}\n";
    expect(ordinary.prov.toString("utf8").endsWith(`]${tail}`)).toBe(true);
    expect(declared.prov.toString("utf8")).toBe(
      `${ordinary.prov.toString("utf8").slice(0, -tail.length)}${member}${tail}`,
    );
    // The signed text and the manifest differ only in the provenance file's digest and length.
    const lines = (t: string) => t.split("\n");
    const changed = lines(declared.text).filter((l) => !lines(ordinary.text).includes(l));
    expect(changed).toEqual([`file provenance.intoto.json sha256:${sha(declared.prov)} ${declared.prov.length}`]);
    const derived = manifestOfText(Buffer.from(declared.text, "latin1"));
    expect(derived.ok && derived.json.equals(declared.json)).toBe(true);
    const a = JSON.parse(ordinary.json.toString("utf8"));
    const b = JSON.parse(declared.json.toString("utf8"));
    delete a.files["provenance.intoto.json"];
    delete b.files["provenance.intoto.json"];
    expect(b).toEqual(a);
    expect(checkCommitment(declared.prov, auth)).not.toBeNull();
  });

  it.each([
    [
      "a record for another sequence",
      () => record({ sequence: facts.seq + 1 }),
      facts,
      "names another release, sequence or commit",
    ],
    [
      "a record for another commit",
      () => record({ commit: "f".repeat(40) }),
      facts,
      "names another release, sequence or commit",
    ],
    [
      "a record with bytes after end",
      () => Buffer.concat([record(), Buffer.from("\n")]),
      facts,
      "AUTHORIZATION_GRAMMAR",
    ],
    ["a truncated record", () => record().subarray(0, 64), facts, "AUTHORIZATION_GRAMMAR"],
    ["a candidate release", () => record(), { ...facts, channel: "candidate" as const }, "rides a stable release only"],
  ])("refuses %s before anything is written", (_, auth, f, message) => {
    expect(() => assembleWith(auth(), f)).toThrow(message);
    expect(() => readFileSync(join(dir, "provenance.intoto.json"))).toThrow();
  });
});

it("keeps open release tooling visible in public deltas and excludes only vendor paths", () => {
  const open = [
    "src/release/root.ts",
    "tools/release/build.ts",
    "tools/release/assemble.ts",
    "tools/release/provenance.ts",
    "tools/release/tree.ts",
    "tools/release/two-builders.ts",
  ];
  const paths = [
    ...open,
    "infra/vendor/feed/files.ts",
    "tools/release/publish.ts",
    "tools/release/ceremony.sh",
    "tools/vendor/private.ts",
  ];
  expect(publicSourcePaths(paths)).toEqual(open);
  expect(publicSourceDelta(paths, FROM, COMMIT)).toEqual(sourceDelta(open, FROM, COMMIT));
});

it("refuses an unclassified path even alongside classified release changes", () => {
  expect(() => publicSourceDelta(["tools/release/build.ts", "trust/unclassified.txt"], FROM, COMMIT)).toThrow(
    /unclassified source path/i,
  );
  for (const path of ["infra/../vendor/a", "src//release/foo", "/tools/release/a"])
    expect(() => publicSourcePaths([path])).toThrow();
});

it("counts both trust changes before comparing the rehearsal rebuild with CI", () => {
  const changed = join(makeTempDir("rehearsal-source-"), "changed");
  writeFileSync(changed, "README.md\nsrc/release/a.ts\ntrust/developers.txt\n");
  const output: string[] = [];
  expect(main(["source-delta", FROM, COMMIT, changed], (line) => output.push(line))).toBe(0);
  const delta = output.join("");
  expect(delta.split("\n")).toEqual([
    `source-delta ${FROM}..${COMMIT} 2`,
    "src/release/a.ts",
    "trust/developers.txt",
    "end",
    "",
  ]);
  writeFileSync(join(dir, "source-delta.txt"), delta);
  const ci = digestSet(dir);
  writeFileSync(join(dir, "params.json"), "tampered\n");
  expect(() => assembleLegacy(dir, facts, { ci, "ceremony-a": digestSet(dir) }, ROOT)).toThrow(/params\.json: differs/);
  expect(() => readFileSync(join(dir, "release.txt"))).toThrow();
});
