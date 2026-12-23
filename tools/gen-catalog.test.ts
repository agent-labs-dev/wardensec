import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { catalogPath, loadCatalog, PHASE1_RULE_IDS, parseCheckIds, RULES, renderCoverage } from "../src/rules/index.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  BUCKETS,
  bucketOf,
  citationProblems,
  comparePlacement,
  eventFamilyProblems,
  main,
  parsePlacementBlock,
  placeChecks,
  placementDoc,
  placementReport,
  renderCatalogMdWithPlacement,
  renderPlacement,
  report,
  ruleFamily,
  SECTION,
  SHARED_CHECKS,
} from "./gen-catalog.js";

const dir = makeTempDir("warden-gen-catalog-");
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const catalog = loadCatalog();
const design = placementDoc();
const DOC_TOTAL = 103;
const ROOT_DIR = fileURLToPath(new URL("../", import.meta.url));

describe("tools/gen-catalog", () => {
  it("names its section and renders a deterministic placement block", () => {
    expect(SECTION).toBe("§5.1");
    const out = report(["--allow-incomplete"]);
    expect(out.rendered).toMatch(/^Phase 1 \([0-9]+\): /);
    expect(out.rendered).toBe(renderPlacement(catalog));
    expect(out.rendered).toBe(renderPlacement(loadCatalog()));
    expect(out.problems).toEqual([]);
  });

  it("with every phase-1 rule registered nothing is unimplemented and the eventWatch union equals the family table", async () => {
    const problems = report([]).problems;
    expect(problems.some((p) => p.startsWith("phase-1 rules unimplemented"))).toBe(false);
    expect(problems.some((p) => p.startsWith("eventWatch"))).toBe(false);
    expect(problems).toEqual([]);
    await expect(main([], () => undefined)).resolves.toBe(0);
    await expect(main(["--check", "--strict"], () => undefined)).resolves.toBe(0);
  });

  it("reports event-family ownership: strays always, gaps once phase 1 is complete", () => {
    expect(eventFamilyProblems(RULES, catalog, true)).toEqual([]);
    const stray = RULES.map((r) =>
      r.id === "V-009" ? { ...r, eventWatch: [...(r.eventWatch ?? []), "DeleteConfigRule"] } : r,
    );
    expect(eventFamilyProblems(stray, catalog, false)).toEqual([
      "eventWatch names outside the rule's own families: V-009: DeleteConfigRule",
    ]);
    const short = RULES.map((r) => (r.id === "V-012" ? { ...r, eventWatch: ["CreateAccessEntry"] } : r));
    expect(eventFamilyProblems(short, catalog, false)).toEqual([]);
    expect(eventFamilyProblems(short, catalog, true)).toEqual([
      "eventWatch union misses: AssociateAccessPolicy, UpdateAccessEntry",
    ]);
    const { event_families: _gone, ...bare } = catalog;
    expect(eventFamilyProblems(RULES, bare, true)).toEqual(["catalog declares no event_families owners"]);
  });

  it("--check passes against the current placement text", async () => {
    const out = report(["--check", "--allow-incomplete"]);
    expect(out.problems).toEqual([]);
    await expect(main(["--check", "--allow-incomplete"], () => undefined)).resolves.toBe(0);
    for (const p of report(["--check", "--strict", "--allow-incomplete"]).problems) {
      expect(p).toMatch(/^§5\.8 block differs/);
    }
  });

  it("writes CATALOG.md with public standard references only and no coverage or shared-checks section", () => {
    const target = join(dir, "CATALOG.md");
    report(["--write", "--out", target, "--allow-incomplete"]);
    expect(existsSync(target)).toBe(true);
    const md = readFileSync(target, "utf8");
    expect(md).toContain("| V-001 |");
    expect(md).toContain("| V-025 |");
    expect(md).toContain("CIS 1.15");
    expect(md).toContain("attck T1552.001");
    expect(md).toMatch(/\| V-025 \|[^|]+\|[^|]+\|[^|]+\|[^|]+\|[^|]+\| - \| R-01 \|/);
    expect(md).not.toContain("External catalog coverage");
    expect(md).not.toContain("Shared checks");
    expect(md).not.toMatch(/\baws [A-Z][A-Z0-9]-[0-9]{2}\b/);
    expect(md).not.toMatch(/\|[^|\n]*\b[HG][0-9]+\b[^|\n]*\| R-[0-9]+ \|/);
    expect(md).not.toMatch(/\((?:slice|partial|predicate)\)/);
    expect(md).not.toMatch(/phase|Phase|\bM[12]\b|placement/);
    expect(md).not.toMatch(/\b(?:tools|src)\//);
    expect(readFileSync(join(ROOT_DIR, "docs/reference/CATALOG.md"), "utf8")).toBe(
      renderCatalogMdWithPlacement(catalog),
    );
  });
});

describe("catalog check placement", () => {
  const placements = placeChecks(catalog);

  it("accounts for every check the doc names, each exactly once", () => {
    const rep = placementReport(design, catalog);
    expect(rep.doc_block).not.toBeNull();
    expect(rep.problems).toEqual([]);
    expect(rep.agrees).toBe(true);
    const doc = parsePlacementBlock(rep.doc_block ?? "");
    const docIds = [...doc.buckets.values()].flatMap((b) => [...b.checks.keys()]);
    expect(docIds).toHaveLength(DOC_TOTAL);
    expect(new Set(docIds).size).toBe(DOC_TOTAL);
    expect(placements.size).toBe(DOC_TOTAL);
    expect([...doc.buckets.keys()].sort()).toEqual([...BUCKETS].sort());
  });

  it("cites every check from one rule family, or from the explicit shared list", () => {
    expect(citationProblems(placements)).toEqual([]);
    for (const p of placements.values()) {
      const families = new Set(p.rules.map(ruleFamily));
      if (families.size > 1) expect(SHARED_CHECKS[`aws ${p.id}`]).toBeDefined();
    }
    expect(Object.keys(SHARED_CHECKS)).toEqual(["aws DR-01"]);
    expect(placements.get("DR-01")?.rules).toEqual(["V-003", "V-009", "V-012"]);
    expect(ruleFamily("V-011a")).toBe("V-011");
  });

  it("accounts for covered and partly covered checks over the catalog data", () => {
    const lines = renderCoverage(catalog).filter((l) => l.length > 0);
    expect(lines).toHaveLength(2);
    const covered = lines[0] ?? "";
    const partly = lines[1] ?? "";
    const coveredMatch = /^Covered \((\d+)\): /.exec(covered);
    const partlyMatch = /^Partly covered \((\d+)\): /.exec(partly);
    expect(coveredMatch).not.toBeNull();
    expect(partlyMatch).not.toBeNull();
    const coveredIds = parseCheckIds(covered);
    const partlyIds = parseCheckIds(partly);
    expect(coveredIds.size).toBe(Number(coveredMatch?.[1]));
    expect(partlyIds.size).toBe(Number(partlyMatch?.[1]));
    expect(coveredIds.size).toBe(97);
    expect(partlyIds.size).toBe(6);
    for (const id of partlyIds) expect(coveredIds.has(id)).toBe(false);
    const union = new Set([...coveredIds, ...partlyIds]);
    expect(union.size).toBe(DOC_TOTAL);
    expect([...union].sort()).toEqual([...placements.keys()].sort());
  });

  it("places a check at the earliest bucket a citing rule ships in", () => {
    expect(bucketOf({ phase: 1 })).toBe("1");
    expect(bucketOf({ phase: "pack", milestone: "M2" })).toBe("pack");
    expect(bucketOf({ phase: 2, milestone: "M2" })).toBe("pack");
    expect(bucketOf({ phase: 2 })).toBe("2");
    expect(bucketOf({ phase: 3 })).toBe("3");
    expect(placements.get("DT-01")).toMatchObject({ bucket: "1", note: "slice", rules: ["V-015a", "V-015"] });
    expect(placements.get("CS-04")).toMatchObject({ bucket: "pack", rules: ["V-006"] });
    expect(placements.get("SC-07")).toMatchObject({ bucket: "3", rules: ["V-040"] });
    const counts = Object.fromEntries(
      BUCKETS.map((b) => [b, [...placements.values()].filter((p) => p.bucket === b).length]),
    );
    // ID-18 left V-100 (phase 2) for V-041 (phase 1); ID-19, ID-21, ID-22 and SP-04 came forward with V-017a.
    expect(counts).toEqual({ "1": 53, pack: 5, "2": 42, "3": 3 });
  });

  it("parses the doc notation: ranges, slash lists, prose notes and label counts", () => {
    const parsed = parsePlacementBlock(
      "Phase 1 (5, two as slices): ID-01/02, DT-01 (RDS slice); LG-01..02.\nPhase 3 (1): SC-07.",
    );
    expect(parsed.problems).toEqual([]);
    expect([...(parsed.buckets.get("1")?.checks ?? [])]).toEqual([
      ["ID-01", undefined],
      ["ID-02", undefined],
      ["DT-01", "RDS slice"],
      ["LG-01", undefined],
      ["LG-02", undefined],
    ]);
    expect(parsed.buckets.get("1")?.count).toBe(5);
    expect(parsed.buckets.get("3")?.checks.has("SC-07")).toBe(true);
    expect(parsePlacementBlock("nothing here").problems).toEqual(["§5.8 block has no Phase/pack sentence"]);
  });

  it("tolerates whitespace, ordering and notation but not buckets, notes or counts", () => {
    const rendered = renderPlacement(catalog);
    const shuffled = rendered
      .replace("ID-01..08, ID-10/11", "ID-10/11, ID-01/02/03/04/05/06/07/08")
      .replace(/\. /g, ".\n  ")
      .replace("DT-01 (slice)", "DT-01  (k8s slice)");
    expect(comparePlacement(parsePlacementBlock(shuffled), placements)).toEqual([]);
    const moved = rendered
      .replace("SC-07/08; CS-07", "SC-07; CS-07")
      .replace("Phase 2 (42): ", "Phase 2 (42): SC-08, ");
    expect(comparePlacement(parsePlacementBlock(moved), placements)).toEqual([
      "§5.8 Phase 2 says 42, lists 43",
      "§5.8 Phase 3 says 3, lists 2",
      "§5.8 places SC-08 in Phase 2, the catalog (V-040) in Phase 3",
    ]);
    const unnoted = rendered.replace("CP-05 (partial)", "CP-05");
    expect(comparePlacement(parsePlacementBlock(unnoted), placements)).toEqual([
      "§5.8 notes CP-05 as unnoted, the catalog as partial",
    ]);
    const extra = rendered.replace("DR-02.", "DR-02, DR-05.").replace("Phase 2 (42)", "Phase 2 (43)");
    expect(comparePlacement(parsePlacementBlock(extra), placements)).toEqual([
      "§5.8 names checks no rule cites: DR-05",
    ]);
    expect(placementReport("no markers", catalog).problems).toEqual(["§5.8 block markers missing"]);
  });

  it("flags a check cited by two families off the shared list, and a shared check cited once", () => {
    const two = new Map(placements);
    two.set("ID-09", { id: "ID-09", prefix: "ID", n: 9, bucket: "2", rules: ["V-016", "V-017"] });
    expect(citationProblems(two)).toEqual(["aws ID-09: cited by V-016, V-017 and not on the shared list"]);
    const once = new Map(placements);
    once.set("DR-01", { id: "DR-01", prefix: "DR", n: 1, bucket: "1", rules: ["V-003"] });
    expect(citationProblems(once)).toEqual(["aws DR-01: on the shared list but cited only by V-003"]);
  });
});

describe("planned entries", () => {
  const implemented = new Set<string>(RULES.map((r) => r.id));
  const phase1 = new Set<string>(PHASE1_RULE_IDS);
  const later = catalog.rules.filter((r) => !phase1.has(r.id) && !implemented.has(r.id));
  const yaml = readFileSync(catalogPath(), "utf8");

  it("carry a later phase and a V-nnn id", () => {
    // Every catalogue entry may now be built (to), leaving no planned entry; any that remains is checked here.
    for (const r of later) {
      expect(r.id).toMatch(/^V-[0-9]{3}[a-z]?$/);
      expect(["pack", 2, 3]).toContain(r.phase);
      expect(r.sources.length).toBeGreaterThan(0);
    }
  });

  it("each design-gap entry has a one-line planned scope above it", () => {
    // V-033, V-034, V-030, V-038 and V-100 are built, so they leave this list; the yaml says what each reads
    // instead.
    const gaps = ["V-028", "V-029", "V-031", "V-035", "V-036", "V-037", "V-040"];
    for (const id of gaps) {
      expect(catalog.rules.some((r) => r.id === id)).toBe(true);
      expect(yaml).toMatch(new RegExp(`# planned[^\\n]*\\n(  #[^\\n]*\\n)*  - id: ${id}\\n`));
    }
    expect(catalog.rules.filter((r) => r.phase === 3).map((r) => r.id)).toEqual(["V-038", "V-040"]);
  });
});

// docs/reference/CATALOG.md is generated only (design 7.3: "still generated and compared"): the runbook an operator is
// sent to for a V-nnn finding is the catalog's text, so a catalog.yaml edit without `npm run gen:catalog` fails here.
describe("docs/reference/CATALOG.md", () => {
  it("is exactly what gen:catalog renders from src/rules/catalog.yaml", () => {
    const root = fileURLToPath(new URL("..", import.meta.url));
    const committed = readFileSync(join(root, "docs/reference/CATALOG.md"), "utf8");
    expect(committed, "run npm run gen:catalog").toBe(renderCatalogMdWithPlacement(loadCatalog()));
  });
});
