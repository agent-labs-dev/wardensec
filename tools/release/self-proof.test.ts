import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { LAMBDA_BUILD } from "../../src/install/contract.js";
import { fileMatches, RELEASE_FILES_V2 } from "../../src/release/files.js";
import { parseReleaseText } from "../../src/release/text.js";
import { MIN_BAND_VARIANTS, publicMap } from "../../src/selfplay/map.js";
import { play, renderScore } from "../../src/selfplay/score.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { swarmSourceDigest } from "../bench/provenance.js";
import { runSwarmBench, SWARM_FILE, swarmBenchBytes } from "../bench/swarm.js";
import { DOC_FILE, MAP_FILE, readPinnedScore, renderDoc, renderMap, SCORE_FILE } from "../gen-coverage-map.js";
import { standingTemplatesFile } from "../gen-standing-templates.js";
import { zip } from "../zip.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { dpkg, dpkgCopyright, npmManifest, ociTar } from "./__fixtures__/oci.js";
import { FIXTURE_SDE, writeTree } from "./__fixtures__/tree.js";
import { digestSet, prepare, type ReleaseFacts, releaseEvidence } from "./assemble.js";
import { buildContainBench, buildSwarmBench, spawnExec } from "./build.js";
import { checkoutLockfiles, RELEASE_NOTICES_FILE, releaseNoticesText } from "./notices.js";
import { COPIED, releaseSbom } from "./tree.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const source = { release: "v1.2.3", sourceDateEpoch: FIXTURE_SDE };
const facts: ReleaseFacts = {
  ...source,
  seq: 2,
  channel: "stable",
  commit: "1".repeat(40),
  root: 1,
  from: 1,
  rollbackFloor: 1,
  schema: {
    authority: { writes: 1, reads_min: 1 },
    config: { writes: 1, reads_min: 1 },
    ledger: { writes: 1, reads_min: 1 },
    state: { writes: 1, reads_min: 1 },
  },
  minLauncher: 1,
};
const read = (file: string) => readFileSync(join(root, file));
const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const formatted = (file: string, input: string) =>
  Buffer.from(
    spawnExec(join(root, "node_modules/.bin/biome"), ["format", "--stdin-file-path", file], process.env, {
      cwd: root,
      capture: true,
      input,
    }),
  );

function replayGenerator(dir: string, file: string) {
  const bench = JSON.parse(readFileSync(join(dir, file), "utf8"));
  expect(bench.date_basis).toBe("release");
  expect(RELEASE_FILES_V2).toContain(bench.generator_file);
  const release = parseReleaseText(readFileSync(join(dir, "release.txt")));
  if (!release.ok) throw new Error("invalid release record");
  const line = release.text.files.find((row) => row.name === bench.generator_file);
  if (!line) throw new Error("the generator archive is missing");
  const archive = readFileSync(join(dir, line.name));
  expect(fileMatches(line.name, archive, line)).toBe(true);
  const signed = JSON.parse(archive.toString("utf8")).predicate.release_evidence;
  const entry = signed.generators.find((g: { file: string }) => g.file === file);
  expect(entry).toMatchObject({ generator: bench.generator, generator_sha256: bench.generator_sha256 });
  expect(entry.args).toEqual([file, bench.release, String(source.sourceDateEpoch), String(bench.seed)]);
  expect(signed.verifier_sha256).toBe(sha(readFileSync(join(dir, "wardensec-verifier.zip"))));
  expect(sha(Buffer.from(entry.source))).toBe(entry.generator_sha256);
  expect(read(entry.generator)).toEqual(Buffer.from(entry.source));
  const replay = makeTempDir("bench-replay-");
  mkdirSync(join(replay, "tools/bench"), { recursive: true });
  for (const name of [
    "src",
    "package.json",
    "tools/forward-pattern.ts",
    "tools/release",
    "tools/bench/provenance.ts",
    "tools/bench/swarm-script.ts",
  ]) {
    symlinkSync(join(root, name), join(replay, name));
  }
  writeFileSync(join(replay, entry.generator), entry.source);
  const out = join(replay, file);
  spawnExec(join(root, "node_modules/.bin/tsx"), [entry.generator, out, ...entry.args.slice(1)], process.env, {
    cwd: replay,
    capture: true,
  });
  expect(readFileSync(out).equals(readFileSync(join(dir, file)))).toBe(true);
}

describe("release self-proof", () => {
  it("binds the offline digest to the generator and direct and transitive verifier sources", () => {
    const temp = makeTempDir("swarm-inputs-");
    mkdirSync(join(temp, "tools/bench"), { recursive: true });
    mkdirSync(join(temp, "src/verifier"), { recursive: true });
    const entry = "tools/bench/swarm.ts";
    const files = [
      ["src/verifier/decision.ts", "export const outcome = 1;"],
      ["src/verifier/step.ts", 'export { outcome } from "./decision.js";'],
      [entry, 'export { outcome } from "../../src/verifier/step.js";'],
    ] as const;
    for (const [path, contents] of files) writeFileSync(join(temp, path), contents);
    writeFileSync(join(temp, "src/verifier/unused.ts"), "export const unused=1;");
    const digest = () => swarmSourceDigest(pathToFileURL(join(temp, entry)));
    const pairs = files.map(([path, contents]) => [path, sha(Buffer.from(contents))]);
    const expected = sha(Buffer.from(JSON.stringify(pairs)));
    expect(digest()).toBe(expected);
    writeFileSync(join(temp, "src/verifier/decision.ts"), "export const outcome = 2;");
    expect(digest()).not.toBe(expected);
  });
  it("writes the exact containment report, with its inputs and without holds for incomplete runs", async () => {
    const out = writeTree(makeTempDir("contain-self-proof-"), { release: source.release });
    const regenerated = makeTempDir("contain-regenerated-");
    const first = await buildContainBench(out, source);
    const second = await buildContainBench(regenerated, source);
    const bytes = readFileSync(join(out, first.name));
    expect(bytes).toEqual(readFileSync(join(regenerated, second.name)));
    const digest = digestSet(out);
    expect(() => assembleLegacy(out, facts, { ci: digest, "ceremony-a": digest }, root)).not.toThrow();
    replayGenerator(out, first.name);
    const bench = JSON.parse(bytes.toString()) as {
      scenarios: { id: string; contained: number; runs: number }[];
      promises: { id: string; scenarios: string[]; n: number; timed_n: number; held: boolean }[];
    };
    expect(bench).toMatchObject({
      release: source.release,
      date: new Date(FIXTURE_SDE * 1000).toISOString().slice(0, 10),
      basis: "assumed",
      words: expect.stringMatching(/simulated/i),
      generator: "tools/bench/contain.ts",
      generator_sha256: sha(read("tools/bench/contain.ts")),
    });
    const expectedIncomplete = new Set(["defend-node-held", "defend-partial"]);
    for (const promise of bench.promises) {
      const scoped = bench.scenarios.filter((s) => promise.scenarios.includes(s.id));
      expect(promise.n).toBe(scoped.reduce((n, s) => n + s.runs, 0));
      expect(promise.timed_n).toBeLessThanOrEqual(promise.n);
      if (scoped.some(({ id, contained, runs }) => !expectedIncomplete.has(id) && contained < runs) || !promise.timed_n)
        expect(promise.held, promise.id).toBe(false);
    }
  }, 120_000);

  it("writes the exact simulated swarm report with the release and generator pinned", async () => {
    const out = writeTree(makeTempDir("swarm-self-proof-"), { release: source.release });
    const bench = await runSwarmBench({ source });
    await buildSwarmBench(out, source);
    writeFileSync(join(out, "standing-templates.json"), standingTemplatesFile().bytes);
    const digest = digestSet(out);
    assembleLegacy(out, facts, { ci: digest, "ceremony-a": digest }, root);
    replayGenerator(out, SWARM_FILE);
    const proof = JSON.parse(readFileSync(join(out, "provenance.intoto.json"), "utf8")).predicate.release_evidence;
    expect(proof.containment).toBeUndefined();
    expect(proof.offline_containment).toEqual({
      basis: "simulated-inputs",
      scope: "In-process verifier decisions on simulated inputs",
      release: source.release,
      date: bench.date,
      swarm_source_sha256: bench.swarm_source_sha256,
      digest_scope:
        "SHA-256 of sorted JSON path and SHA-256 pairs for the swarm generator and its local runtime imports.",
      runs: bench.runs.length,
      containment_decisions: bench.runs.reduce((n, r) => n + Object.values(r.caps.fired).reduce((a, b) => a + b, 0), 0),
    });
    expect(bench.swarm_source_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(bench.swarm_source_sha256).not.toBe(sha(read("src/verifier/standing/step.ts")));
    expect(proof.offline_containment.containment_decisions).toBeGreaterThan(0);
    expect(readFileSync(join(out, SWARM_FILE))).toEqual(swarmBenchBytes(bench));
    expect(bench).toMatchObject({
      basis: "simulated",
      release: source.release,
      date: new Date(FIXTURE_SDE * 1000).toISOString().slice(0, 10),
      generator: "tools/bench/swarm.ts",
      generator_sha256: sha(read("tools/bench/swarm.ts")),
    });
  }, 120_000);

  it.each(["contain", "swarm"])("refuses a %s report with inconsistent replay inputs", (name) => {
    const dir = writeTree(makeTempDir("generator-digest-"), { release: source.release });
    const path = join(dir, `${name}-bench.json`);
    const generator = `tools/bench/${name}.ts`;
    const report = {
      ...JSON.parse(readFileSync(path, "utf8")),
      generator,
      generator_file: "provenance.intoto.json",
      release: source.release,
      date: new Date(FIXTURE_SDE * 1000).toISOString().slice(0, 10),
      seed: 7,
      generator_sha256: sha(read(generator)),
    };
    writeFileSync(path, JSON.stringify(report));
    expect(releaseEvidence(dir, root, facts).generators).toHaveLength(1);
    for (const change of [
      { generator_sha256: "0".repeat(64) },
      { generator: name === "contain" ? "tools/bench/swarm.ts" : "tools/bench/contain.ts" },
      { date: new Date((FIXTURE_SDE + 86_400) * 1000).toISOString().slice(0, 10) },
      { seed: undefined },
      { seed: -1 },
      { seed: 1.5 },
      { generator_file: "unlisted.json" },
      { generator: undefined, generator_file: undefined, generator_sha256: undefined, date: undefined },
      { release: null },
      { seed: 1e10 },
      { basis: "measured" },
    ]) {
      writeFileSync(path, JSON.stringify({ ...report, ...change }));
      const fields = Object.entries(change).map(([key, value]) => `${key}=${String(value)}`);
      expect.soft(() => releaseEvidence(dir, root, facts), fields.join(", ")).toThrow(/inconsistent generator/);
    }
  });

  it("takes measured install and upgrade minutes from the digest-bound record only", () => {
    const dir = writeTree(makeTempDir("measured-duration-"), { release: source.release });
    const record = join(makeTempDir("cycle-record-"), "measurements.json");
    const data = { release: source.release, date: "2026-10-01", install_minutes: 20.25, upgrade_minutes: 11 };
    const put = (text: string) => {
      writeFileSync(record, text);
      return { record, record_sha256: sha(Buffer.from(text)) };
    };
    const measurements = put(JSON.stringify(data));
    const input = { ...facts, measurements };
    const expected = { ...data, record_sha256: measurements.record_sha256 };
    expect(releaseEvidence(dir, root, input).measurements).toEqual(expected);
    expect(releaseEvidence(dir, root, facts).measurements).toBeUndefined();
    expect(releaseEvidence(dir, root, facts)).not.toHaveProperty("historical_windows");
    expect(releaseEvidence(dir, root, input)).not.toHaveProperty("historical_windows");
    const digest = digestSet(dir);
    assembleLegacy(dir, input, { ci: digest, "ceremony-a": digest }, root);
    expect(
      JSON.parse(readFileSync(join(dir, "provenance.intoto.json"), "utf8")).predicate.release_evidence.measurements,
    ).toEqual(expected);
    writeFileSync(record, JSON.stringify({ ...data, install_minutes: 4 }));
    expect(() => releaseEvidence(dir, root, input)).toThrow(/measurement.*digest/);
    const inline = { ...measurements, ...data };
    expect(() => releaseEvidence(dir, root, { ...facts, measurements: inline })).toThrow(/measurement/);
    for (const change of [
      { release: "v9.0.0" },
      { date: "2026-02-30" },
      { install_minutes: 0 },
      { upgrade_minutes: -1 },
      { upgrade_minutes: undefined },
    ]) {
      const invalid = put(JSON.stringify({ ...data, ...change }));
      expect(() => releaseEvidence(dir, root, { ...facts, measurements: invalid })).toThrow(/measurement/);
    }
    const duplicate = put(`{"date":"2026-10-02",${JSON.stringify(data).slice(1)}`);
    expect(() => releaseEvidence(dir, root, { ...facts, measurements: duplicate })).toThrow(/measurement/);
    expect(() =>
      releaseEvidence(dir, root, { ...facts, measurements: { ...measurements, record: join(dir, "missing") } }),
    ).toThrow();
  });

  it("holds the shipped score and technique map to a fresh offline replay", async () => {
    const { score } = await play(readPinnedScore().ratchet);
    const map = renderMap(score);
    expect(read(SCORE_FILE)).toEqual(formatted(SCORE_FILE, renderScore(score)));
    expect(read(MAP_FILE)).toEqual(formatted(MAP_FILE, JSON.stringify(map, null, 2)));
    expect(read(DOC_FILE).toString()).toBe(renderDoc(publicMap(map)));
    expect(COPIED["selfplay-score.json"]).toBe(SCORE_FILE);
    expect(COPIED["techniques.json"]).toBe(MAP_FILE);
    for (const row of map.techniques) {
      if (row.variants < MIN_BAND_VARIANTS) expect(row.band, row.technique).toBeNull();
    }
  });

  it("checks the shipped SBOM inventory, published notices and every signed file", () => {
    const dir = writeTree(makeTempDir("release-self-proof-"), { release: source.release });
    for (const file of readdirSync(dir).filter((name) => name.endsWith(".zip"))) {
      writeFileSync(
        join(dir, file),
        zip([{ name: LAMBDA_BUILD.notices, data: Buffer.from("This function bundles no third-party code.\n") }]),
      );
    }
    for (const arch of ["amd64", "arm64"]) {
      const image = ociTar(
        [
          [dpkg("libc6", "2.36", arch), dpkgCopyright("libc6"), npmManifest("fsevents", "2.3.3", "MIT")],
          [
            { path: "app/node_modules/.wh.fsevents", data: Buffer.alloc(0) },
            npmManifest("yaml", "2.9.0", "ISC"),
            npmManifest("zod", "4.6.6", "MIT", "opt/wardensec"),
          ],
        ],
        arch,
      );
      writeFileSync(join(dir, `image-linux-${arch}.oci.tar`), image);
    }
    prepare(dir);
    const sbomPath = join(dir, "sbom.spdx.json");
    writeFileSync(sbomPath, releaseSbom({ ...source, root, out: dir }));
    const digest = digestSet(dir);
    assembleLegacy(dir, facts, { ci: digest, "ceremony-a": digest }, root);
    const { packages } = JSON.parse(readFileSync(sbomPath, "utf8")) as {
      packages: { name: string; versionInfo: string; comment?: string; licenseDeclared: string }[];
    };
    expect(packages.map(({ name }) => name).sort()).toEqual(["Warden", "libc6", "libc6", "yaml", "zod"]);
    expect(packages).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          name: "Warden",
          licenseDeclared: expect.stringMatching(/^LicenseRef-Warden-[a-f0-9]{16}$/),
        }),
        expect.objectContaining({ name: "yaml", versionInfo: "2.9.0", licenseDeclared: "ISC" }),
        expect.objectContaining({ name: "zod", versionInfo: "4.6.6", licenseDeclared: "MIT" }),
      ]),
    );
    for (const platform of ["linux/amd64", "linux/arm64"]) {
      expect(packages).toContainEqual(
        expect.objectContaining({
          name: "libc6",
          versionInfo: "2.36",
          comment: `runtime image ${platform}`,
          licenseDeclared: expect.stringMatching(/^LicenseRef-Debian-[a-f0-9]{16}$/),
        }),
      );
    }
    expect(packages.every(({ name }) => !/fsevents|win32|darwin/i.test(name))).toBe(true);
    expect(readFileSync(join(dir, RELEASE_NOTICES_FILE))).toEqual(
      releaseNoticesText(checkoutLockfiles(root), readFileSync(sbomPath)),
    );
    const release = parseReleaseText(readFileSync(join(dir, "release.txt")));
    if (!release.ok) throw new Error("the assembled release list is unreadable");
    expect(release.text.files.map(({ name }) => name)).toContain("sbom.spdx.json");
    for (const file of release.text.files) {
      const bytes = readFileSync(join(dir, file.name));
      expect(fileMatches(file.name, bytes, file), file.name).toBe(true);
    }
  });
});
