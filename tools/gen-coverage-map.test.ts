import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { CONTRACT } from "../src/intel/obs.contract.js";
import { loadCatalog } from "../src/rules/catalog.js";
import { RULES } from "../src/rules/index.js";
import { profileEvaluates } from "../src/rules/profile.js";
import { OUT_OF_SCOPE, TECHNIQUES } from "../src/selfplay/corpus.js";
import {
  compareWithMap,
  MIN_BAND_VARIANTS,
  parseTechniqueMap,
  publicMap,
  reportedBand,
  statusOf,
  TECHNIQUE_COVERAGE,
  type TechniqueMap,
} from "../src/selfplay/map.js";
import type { Score } from "../src/selfplay/score.js";
import { DOC_FILE, MAP_FILE, ROOT, readPinnedScore, renderDoc, renderMap } from "./gen-coverage-map.js";

// the release map (techniques.json, in the signed bundle) and the public map (docs/reference/TECHNIQUES.md) are
// rendered from the pinned self-play score, never written by hand; every catalogue rule has a row, so nothing is
// claimed covered that the corpus does not show (I2); the public form says nothing about how a gap arises or how soon a
// rule reads (O25); both carry the synthetic, offline label.

const score = readPinnedScore();
const map = renderMap(score);
const onDisk = JSON.parse(readFileSync(resolve(ROOT, MAP_FILE), "utf8")) as unknown;
const doc = readFileSync(resolve(ROOT, DOC_FILE), "utf8");
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

describe("technique map", () => {
  it("is exactly what the pinned score renders, in both forms", () => {
    expect(onDisk).toEqual(map);
    expect(doc).toBe(renderDoc(publicMap(map)));
    expect(doc).not.toMatch(/\b(?:tools|src)\//);
    expect(map.generator).toBe(score.generator);
    expect(map.label).toMatch(/^Synthetic and offline/);
    expect(doc).toContain(map.label);
  });

  it("publishes bands only for sufficiently sampled variants and counts distinct replayed check codes", () => {
    expect(map.band_min_n).toBe(MIN_BAND_VARIANTS);
    for (const r of map.techniques) {
      expect(r.n, r.technique).toBe(r.variants);
      if (r.variants < MIN_BAND_VARIANTS) expect(r.band, r.technique).toBeNull();
      const rule = RULES.find((rule) => rule.id === r.technique);
      if (rule?.checks !== undefined) expect(r.replay?.total, r.technique).toBe(rule.checks.length);
    }
    expect(map.techniques.find((r) => r.technique === "V-047")?.replay).toEqual({ covered: 4, total: 5 });
    expect(score.variant_check_codes?.["V-047.host-detection-after-version-start"]).toEqual([
      "V-047 EXPLOITATION_HERE",
    ]);
  });

  it("has one row per catalog rule, and states why a rule has no score", () => {
    const catalog = loadCatalog();
    expect(map.techniques.map((r) => r.technique).sort()).toEqual(catalog.rules.map((r) => r.id).sort());
    for (const r of map.techniques) {
      const technique = TECHNIQUES.find((t) => t.rule === r.technique);
      const implemented = RULES.some((x) => x.id === r.technique);
      if (OUT_OF_SCOPE[r.technique] !== undefined) {
        expect(r).toMatchObject({ status: "out_of_scope", band: null, variants: 0, gaps: [OUT_OF_SCOPE[r.technique]] });
      } else if (technique === undefined) {
        expect(r.status, r.technique).toBe("not_detected");
        expect(r.band, r.technique).toBeNull();
        expect(r.gaps, r.technique).toEqual([
          implemented ? "no self-play variant exercises this rule" : "no rule in this release",
        ]);
      } else {
        expect(r.variants).toBe(technique.variants.length);
        expect(r.band).toBe(reportedBand(r.detected, r.variants));
        expect(r.status).toBe(statusOf(r.detected, r.variants));
        expect(r.attck).toEqual([...technique.attck]);
        expect(r.gaps).toHaveLength(r.variants - r.detected);
      }
      const rule = RULES.find((x) => x.id === r.technique);
      if (r.status !== "out_of_scope" && rule !== undefined) {
        expect(r.cadence, r.technique).toBe(profileEvaluates("log", rule) ? "hourly" : "daily");
      }
    }
  });

  it("turns a missed variant into a partial row whose gap names what the adversary did", () => {
    const missed: Score = clone(score);
    missed.variants["V-012.binding-to-cluster-admin"] = [];
    if (missed.variant_check_codes !== undefined) missed.variant_check_codes["V-012.binding-to-cluster-admin"] = [];
    const row = renderMap(missed).techniques.find((r) => r.technique === "V-012");
    const what = TECHNIQUES.find((t) => t.rule === "V-012")?.variants.find(
      (v) => v.id === "V-012.binding-to-cluster-admin",
    )?.what;
    expect(row).toMatchObject({
      status: "partial",
      detected: 1,
      variants: 2,
      band: null,
      gaps: [`missed: ${what}`],
    });
  });

  it("refuses a score made by another generator", () => {
    expect(() => renderMap({ ...score, generator: "wardensec-selfplay 0" })).toThrow(/another generator|made by/);
  });

  it("keeps gap mechanisms, cadence, rules and checks out of the public map", () => {
    const pub = publicMap(map);
    for (const r of pub.techniques)
      expect(Object.keys(r).sort()).toEqual(["attck", "band", "n", "status", "technique"]);
    expect(doc).not.toMatch(/hourly|daily|missed:|no rule in this release|not yet exercised/);
    expect(pub.label).toBe(map.label);
  });

  it("parses only a map whose parts agree with each other", () => {
    expect(parseTechniqueMap(JSON.stringify(map))).toEqual(map);
    const bad = (f: (m: TechniqueMap) => void): string => {
      const m = clone(map);
      f(m);
      return JSON.stringify(m);
    };
    const scored = map.techniques.findIndex((r) => r.variants > 0);
    expect(parseTechniqueMap("not json")).toBeNull();
    expect(parseTechniqueMap(bad((m) => Object.assign(m, { extra: 1 })))).toBeNull();
    expect(parseTechniqueMap(bad((m) => Object.assign(m, { label: "Measured on your estate" })))).toBeNull();
    expect(parseTechniqueMap(bad((m) => Object.assign(m.techniques[scored] ?? {}, { band: "0%" })))).toBeNull();
    expect(parseTechniqueMap(bad((m) => Object.assign(m.techniques[scored] ?? {}, { status: "covered" })))).toBeNull();
    expect(parseTechniqueMap(bad((m) => Object.assign(m.techniques[scored] ?? {}, { detected: 99 })))).toBeNull();
    expect(parseTechniqueMap(bad((m) => m.techniques.push(clone(m.techniques[scored] as never))))).toBeNull();
    expect(parseTechniqueMap(bad((m) => Object.assign(m.techniques[0] ?? {}, { technique: "<b>x</b>" })))).toBeNull();
  });

  it("compares a replay with the map band by band", () => {
    const measured = map.techniques.filter((r) => r.variants > 0).map((r) => ({ ...r }));
    const replay = { generator: map.generator, corpus: map.corpus, benign_false_positives: map.benign_false_positives };
    expect(compareWithMap(map, replay, measured)).toEqual([]);
    const lower = measured.map((m) => (m.technique === "V-002" ? { ...m, detected: 0 } : m));
    expect(compareWithMap(map, replay, lower)).toEqual([expect.stringMatching(/^V-002: map /)]);
    expect(compareWithMap(map, { ...replay, benign_false_positives: 9 }, measured)).toHaveLength(1);
    expect(compareWithMap(map, { ...replay, generator: "x" }, measured)).toHaveLength(1);
    expect(compareWithMap(map, replay, measured.slice(1))).toHaveLength(1);
    expect(compareWithMap(map, replay, [...measured, { technique: "V-099", variants: 1, detected: 1 }])).toEqual([
      "V-099: in the image's corpus, not in the map",
    ]);
  });

  it("exports TechniqueCoverage in the intelligence contract", () => {
    expect(CONTRACT.enums.TechniqueCoverage).toBe(TECHNIQUE_COVERAGE);
    expect([...TECHNIQUE_COVERAGE]).toEqual(["covered", "partial", "blind", "shadow", "no_rule", "unwatched"]);
  });
});
