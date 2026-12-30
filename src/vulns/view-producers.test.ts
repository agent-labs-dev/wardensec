import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { bucket } from "../advisories/__fixtures__/bucket.js";
import { advisory } from "../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { stateKeys } from "../model/manifest.js";
import type { RuleSummary } from "../model/rule-summary.js";
import { V049 } from "../rules/vulns/V-049.js";
import { HOME_REGION, HUB, T0 } from "../run/__fixtures__/estate.js";
import { CACHE_ARN, MSK_ARN, SEARCH_ARN } from "../run/__fixtures__/estate-dataservices.js";
import { runDays } from "../run/__fixtures__/run-days.js";
import { OpenState } from "./open.js";
import { VulnViewDoc } from "./read.js";

// the vulnerability view's lifecycle, pending-update and blind-spot lists are produced from the collectors, in the
// production composition (the offline estate's eks, rds and dataservices collectors, the real vulns and rules steps,
// the real persist), so V-048, V-049 and V-050 judge real lists. A source that did not read leaves its checks
// unobserved and its open matches on the list, never an empty list read as clean.

const line = (id: string, fixed: string): RecordLine => ({
  identity: identityOf({ aws_engine: "rds/postgres" }),
  advisory: advisory({
    id,
    affects: [
      { target: { aws_engine: "rds/postgres" }, ranges: [{ introduced: "0", fixed }], fixed_sources: ["aws_bulletin"] },
    ],
    source: "aws_bulletin",
  }),
});
const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const FEED = () => bucket({ shards: { "osv-aws": [line("CVE-2026-1001", "99.0")] }, issued: at(T0 - 600_000) });
const ids = { hub: HUB, home: HOME_REGION, plants: true };

type Day = { run_id: string; rules: RuleSummary };
const check = (day: Day, rule: string, id: string) =>
  day.rules.rules.find((r) => r.rule === rule)?.checks.find((c) => c.id === id);
const viewOf = (b: { getJson: (k: string) => unknown }, instance: string, day: Day) =>
  VulnViewDoc.parse(b.getJson(stateKeys.vulnsView(instance, day.run_id))).view;

// Day two's prior open matches: one more on the live engine under an advisory the feed does not report (sight of it
// is lost: "not seen"), and one on an engine this run did not read at all (its read did not finish).
function loseSight(n: number, b: Parameters<NonNullable<Parameters<typeof runDays>[1]>>[1], inst: string): void {
  if (n !== 1) return;
  const prior = OpenState.parse(b.getJson(stateKeys.vulnsOpen(inst)));
  const first = prior.open[0];
  if (first === undefined) throw new Error("day one left an open match");
  const gone = `arn:aws:rds:${HOME_REGION}:${HUB}:db:retired-db`;
  b.putJson(stateKeys.vulnsOpen(inst), {
    ...prior,
    open: [
      ...prior.open,
      { ...first, advisory: "CVE-2026-0002" },
      { ...first, resource: gone, platform: `${gone}\u0000aws_engine\u0000rds/postgres`, advisory: "CVE-2026-0003" },
    ],
  });
}

describe("the vulnerability view's producers in the run", () => {
  it("a run over the fixture estate produces each row kind, and V-048, V-049 and V-050 fire on it", async () => {
    const { out, bucket: b, instance } = await runDays(FEED, loseSight, 2, { scenario: { dataPlants: true } });
    const day = out[1];
    if (day === undefined) throw new Error("two runs");
    const view = viewOf(b, instance, day);

    // Lifecycle: the EKS cluster's support, the RDS engines' lifecycle, the deprecated Kafka version.
    const life = view.lifecycle ?? [];
    expect(life.map((f) => f.check)).toEqual(expect.arrayContaining(["EKS_SUPPORT", "ENGINE_SUPPORT"]));
    expect(life.map((f) => f.product)).toEqual(expect.arrayContaining(["eks", "msk"]));
    expect(life.find((f) => f.product === "msk")).toMatchObject({ deprecated: true, source: "aws" });

    // Pending updates: the cache's security update, the search domain's software update, the RDS maintenance.
    const updates = view.updates ?? [];
    expect(updates.map((u) => u.check).sort()).toEqual(
      expect.arrayContaining(["CACHE_SECURITY_UPDATE", "DB_MAINTENANCE_PENDING", "SEARCH_SOFTWARE_UPDATE"]),
    );
    expect(updates.find((u) => u.check === "CACHE_SECURITY_UPDATE")).toMatchObject({
      service: "elasticache",
      severity: "critical",
    });

    // Blind rows: the match the feed stopped reporting on a live engine, and the one whose engine was not read.
    const blind = view.blind ?? [];
    expect(
      blind
        .filter((r) => r.row === "lost")
        .map((r) => (r.row === "lost" ? r.lost : ""))
        .sort(),
    ).toEqual(["not_seen", "read_unfinished"]);

    // Cells of their own for the caches and OpenSearch, beside the RDS receipt's.
    const cells = new Set(view.cells.map((c) => c.cell));
    for (const c of ["vuln.eks", "vuln.data", "vuln.cache", "vuln.search"]) expect(cells.has(c), c).toBe(true);
    // No record carries the collector's hostile text, and no resource is named in the view.
    const text = JSON.stringify(view);
    expect(text).not.toContain("ignore previous instructions");
    for (const arn of [CACHE_ARN(ids), SEARCH_ARN(ids), MSK_ARN(ids)]) expect(text).not.toContain(arn);

    // The three rules fire on these lists.
    expect(check(day, "V-048", "ENGINE_SUPPORT")).toMatchObject({ outcome: "ran" });
    expect(check(day, "V-048", "ENGINE_SUPPORT")?.findings_open).toBeGreaterThanOrEqual(1);
    expect(check(day, "V-048", "EKS_SUPPORT")?.findings_open).toBeGreaterThanOrEqual(1);
    for (const id of ["CACHE_SECURITY_UPDATE", "SEARCH_SOFTWARE_UPDATE", "DB_MAINTENANCE_PENDING"]) {
      expect(check(day, "V-049", id), id).toMatchObject({ outcome: "ran" });
      expect(check(day, "V-049", id)?.findings_open, id).toBeGreaterThanOrEqual(1);
    }
    expect(check(day, "V-050", "VISIBILITY_LOST")).toMatchObject({ outcome: "ran" });
    expect(check(day, "V-050", "VISIBILITY_LOST")?.findings_open).toBeGreaterThanOrEqual(1);
  });

  it("an estate with no data services reads them in full: the lists are empty because nothing runs, and that is judged", async () => {
    const { out, bucket: b, instance } = await runDays(FEED);
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    const view = viewOf(b, instance, day);
    expect(view.updates?.some((u) => u.check === "CACHE_SECURITY_UPDATE")).toBe(false);
    expect(view.cells.filter((c) => c.cell === "vuln.cache").every((c) => c.status === "OK")).toBe(true);
    expect(check(day, "V-049", "CACHE_SECURITY_UPDATE")).toMatchObject({ outcome: "ran", findings_open: 0 });
    // The only blind rows describe the unmanaged EC2 host and the pod image without registry scanning.
    expect(view.blind).toEqual([
      expect.objectContaining({ row: "none", resource: "instance", reason: "ssm_unmanaged" }),
      expect.objectContaining({ row: "none", resource: "image", reason: "registry_unscanned" }),
    ]);
  });

  it("a check nothing in the run produces rows for is unobserved, never a clean result", async () => {
    const { out } = await runDays(FEED, undefined, 1, { scenario: { dataPlants: true } });
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    for (const [rule, id] of [
      ["V-048", "RUNTIME_DEPRECATED"],
      ["V-048", "OS_END_OF_LIFE"],
      ["V-048", "AMI_OLD"],
      ["V-048", "IMAGE_STALE"],
      ["V-049", "PATCHES_MISSING"],
    ] as const) {
      expect(check(day, rule, id), id).toMatchObject({ outcome: "unobserved", findings_open: 0 });
    }
    // The checks the collectors do produce rows for keep their result.
    expect(check(day, "V-048", "ENGINE_SUPPORT")).toMatchObject({ outcome: "ran" });
    expect(check(day, "V-049", "CACHE_SECURITY_UPDATE")).toMatchObject({ outcome: "ran" });
  });

  it("a missing source is a gap and a blind row, never an empty list read as clean", async () => {
    // Day one reads the caches and raises their update; day two's cache read is refused.
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(FEED, loseSight, 2, {
      scenario: (n) => (n === 0 ? { dataPlants: true } : { dataPlants: true, dataDeny: "elasticache" }),
    });
    const [first, day] = out;
    if (first === undefined || day === undefined) throw new Error("two runs");
    expect(check(first, "V-049", "CACHE_SECURITY_UPDATE")?.findings_open).toBeGreaterThanOrEqual(1);
    const view = viewOf(b, instance, day);
    // The refused cache read is a DENIED cell of its own; OpenSearch, read by the same collector, still read in full.
    expect(view.cells.filter((c) => c.cell === "vuln.cache").every((c) => c.status === "DENIED")).toBe(true);
    expect(view.cells.filter((c) => c.cell === "vuln.search").every((c) => c.status === "OK")).toBe(true);
    expect(view.updates?.some((u) => u.check === "CACHE_SECURITY_UPDATE")).toBe(false);
    // So the cache check is unobserved at every scope the read was refused, and yesterday's finding is held open, not
    // resolved; the search check still runs and fires.
    const gaps = V049.unobserved?.({ vulns: view } as never) ?? [];
    const cacheGaps = gaps.filter((g) => g.check === "CACHE_SECURITY_UPDATE");
    expect(cacheGaps.length).toBe(view.cells.filter((c) => c.cell === "vuln.cache").length);
    expect(cacheGaps.every((g) => g.status === "FAILED" && g.reason === "AccessDenied")).toBe(true);
    expect(gaps.some((g) => g.check === "SEARCH_SOFTWARE_UPDATE")).toBe(false);
    const board = JSON.parse(
      gunzipSync(b.objects.get(stateKeys.findings(instance, day.run_id)) ?? new Uint8Array()).toString("utf8"),
    );
    const findings: { rule_id: string; state: string; facts: { check?: string } }[] = Array.isArray(board)
      ? board
      : board.findings;
    const cache = findings.filter((f) => f.rule_id === "V-049" && f.facts.check === "CACHE_SECURITY_UPDATE");
    expect(cache.length).toBeGreaterThanOrEqual(1);
    expect(cache.every((f) => f.state === "UNOBSERVED")).toBe(true);
    expect(check(day, "V-049", "SEARCH_SOFTWARE_UPDATE")?.findings_open).toBeGreaterThanOrEqual(1);
    // An open match whose engine this run did not read stays on the list as a blind row, on its record's id.
    const lost = (view.blind ?? []).filter((r) => r.row === "lost" && r.lost === "read_unfinished");
    expect(lost).toHaveLength(1);
    expect(lost[0]?.eid).toMatch(/^e\//);
  });
});
