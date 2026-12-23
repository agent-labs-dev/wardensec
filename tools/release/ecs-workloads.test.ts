import { createHash } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, expect, it } from "vitest";
import { ROOT1_RELEASE } from "../../src/release/__fixtures__/release.js";
import { FIXTURE_ROOT_1 } from "../../src/release/__fixtures__/root-1.js";
import { chartFilesOf, requireEcsWorkloads } from "../../src/release/blob.js";
import { ECS_WORKLOADS_FILE } from "../../src/release/ecs-chart.js";
import { manifestOfText } from "../../src/release/manifest-of.js";
import { verifyRootChain } from "../../src/release/root.js";
import { parseReleaseText } from "../../src/release/text.js";
import { RELEASE_NAMESPACE, verifyRelease } from "../../src/release/verify.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, writeTree } from "./__fixtures__/tree.js";
import { digestSet, prepare, type ReleaseFacts } from "./assemble.js";
import { gzipFixed, readMaybeGzipTar, writeTar } from "./tar.js";

const root = fileURLToPath(new URL("../..", import.meta.url));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const facts: ReleaseFacts = {
  release: "v0.1.0-alpha.3",
  seq: 4,
  channel: "candidate",
  commit: "1".repeat(40),
  sourceDateEpoch: FIXTURE_SDE,
  root: 1,
  from: 3,
  rollbackFloor: 2,
  minLauncher: 2,
  schema: Object.fromEntries(
    ["authority", "config", "ledger", "state"].map((k) => [k, { writes: 1, reads_min: 1 }]),
  ) as ReleaseFacts["schema"],
};
let dir: string;
let chartName: string;
beforeEach(() => {
  dir = writeTree(makeTempDir("wd-ecs-release-"), { release: facts.release });
  chartName = "warden-0.1.0.tgz";
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const build = () => {
  const d = digestSet(dir);
  assembleLegacy(dir, facts, { ci: d, "ceremony-a": d }, root);
};
const chart = () => readFileSync(join(dir, chartName));
function change(edit: (es: ReturnType<typeof readMaybeGzipTar>) => void) {
  const es = readMaybeGzipTar(chart());
  edit(es);
  const b = gzipFixed(writeTar(es, FIXTURE_SDE));
  writeFileSync(join(dir, chartName), b);
  return b;
}
it("embeds deterministically without changing release text/JSON grammar or top-level file list", () => {
  build();
  const old = parseReleaseText(readFileSync(join(dir, "release.txt")));
  expect(old.ok).toBe(true);
  prepare(dir, { sourceDateEpoch: FIXTURE_SDE });
  const first = chart();
  prepare(dir, { sourceDateEpoch: FIXTURE_SDE });
  expect(chart()).toEqual(first);
  build();
  const text = readFileSync(join(dir, "release.txt"));
  const parsed = parseReleaseText(text);
  expect(parsed.ok).toBe(true);
  if (!old.ok || !parsed.ok) throw new Error("parse");
  expect(parsed.text.files.map((f) => f.name)).toEqual(old.text.files.map((f) => f.name));
  expect(text.toString()).not.toContain("ecs-workloads");
  const derived = manifestOfText(text);
  expect(derived.ok && derived.json.equals(readFileSync(join(dir, "release.json")))).toBe(true);
  const entry = readMaybeGzipTar(first).find((e) => e.path.endsWith(ECS_WORKLOADS_FILE));
  expect(entry).toBeDefined();
  const doc = JSON.parse(entry?.data.toString() ?? "{}");
  expect(doc.artifacts.chart_sha256).toBeUndefined();
  expect(doc.variants.map((v: { workloads: unknown[] }) => v.workloads.length)).toEqual([5, 5]);
});
it("preserves old charts and explicitly refuses ECS consumption without the contract", () => {
  build();
  expect(() => chartFilesOf(chart(), sha(chart()))).not.toThrow();
  const parsed = parseReleaseText(readFileSync(join(dir, "release.txt")));
  if (!parsed.ok) throw new Error("parse");
  expect(() =>
    requireEcsWorkloads(chart(), { text: parsed.text } as Parameters<typeof requireEcsWorkloads>[1]),
  ).toThrow(/missing|unsupported/);
});
it.each(["omission", "tamper", "version"])("refuses %s even when both builders agree", (mode) => {
  prepare(dir, { sourceDateEpoch: FIXTURE_SDE });
  const b = change((es) => {
    const i = es.findIndex((e) => e.path.endsWith(ECS_WORKLOADS_FILE));
    if (mode === "omission") es.splice(i, 1);
    const artifact = es[i];
    if (!artifact && mode !== "omission") throw new Error("fixture artifact missing");
    if (mode === "tamper" && artifact) artifact.data = Buffer.from("{}");
    if (mode === "version") {
      const e = es.find((e) => e.path.endsWith("Chart.yaml"));
      if (e) e.data = Buffer.from(e.data.toString().replace('ecs-workloads: "1"', 'ecs-workloads: "2"'));
    }
  });
  expect(() => chartFilesOf(b, sha(b))).toThrow();
  expect(() => build()).toThrow();
});
it.each(["role", "lifecycle", "name", "image", "missing-policy", "duplicate-policy"])(
  "rejects rendered contract drift: %s",
  (mode) => {
    change((es) => {
      const file = mode.includes("policy") ? "networkpolicy.yaml" : "lane.yaml";
      const e = es.find((e) => e.path.endsWith(file));
      if (!e) throw new Error("fixture");
      let s = e.data.toString();
      if (mode === "image") s = s.replace("{{ .Values.image.ref | quote }}", '"registry.invalid/untrusted:latest"');
      if (mode === "role") s = s.replace("serviceAccountName: wardensec", "serviceAccountName: wardensec-console");
      if (mode === "lifecycle") s = s.replace("kind: Deployment", "kind: StatefulSet");
      if (mode === "name") s = s.replace("name: wardensec-lane", "name: unexpected");
      if (mode === "missing-policy")
        s = s.replaceAll("app: wardensec-lane", "app: unexpected").replace("name: wardensec-lane", "name: unexpected");
      if (mode === "duplicate-policy")
        s +=
          "\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: duplicate}\nspec: {podSelector: {matchLabels: {app: wardensec-lane}}}\n";
      e.data = Buffer.from(s);
    });
    expect(() => prepare(dir, { sourceDateEpoch: FIXTURE_SDE })).toThrow();
  },
);
it("requires trusted chart bytes and matches signed platform descriptors for ECS consumption", () => {
  prepare(dir, { sourceDateEpoch: FIXTURE_SDE });
  build();
  const parsed = parseReleaseText(readFileSync(join(dir, "release.txt")));
  if (!parsed.ok) throw new Error("parse");
  const roots = verifyRootChain(FIXTURE_ROOT_1, [], { allowTestRoots: true });
  if (!roots.ok) throw new Error(roots.code);
  const text = readFileSync(join(dir, "release.txt"));
  const verified = verifyRelease(
    text,
    ROOT1_RELEASE.map((k) => ({
      name: `release.txt.${k.kid}.sig`,
      bytes: k.sign(text, RELEASE_NAMESPACE, { counter: 7 }),
    })),
    roots.state,
    readFileSync(join(dir, "release.json")),
  );
  if (!verified.ok) throw new Error(verified.code);
  const release = verified.release;
  expect(requireEcsWorkloads(chart(), release).length).toBeGreaterThan(0);
  expect(() => requireEcsWorkloads(Buffer.from("tamper"), release)).toThrow();
  release.text.image.platforms["linux/amd64"].config = `sha256:${"a".repeat(64)}`;
  expect(() => requireEcsWorkloads(chart(), release)).toThrow(/differs/);
});
