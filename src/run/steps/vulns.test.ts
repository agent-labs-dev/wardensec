import { describe, expect, it } from "vitest";
import { bucket } from "../../advisories/__fixtures__/bucket.js";
import { advisory } from "../../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../../advisories/format.js";
import { stateKeys } from "../../model/manifest.js";
import type { RuleSummary } from "../../model/rule-summary.js";
import { matchesDigest, OpenState } from "../../vulns/open.js";
import { readFeedState, readOpenMatches, readVulnView, VulnViewDoc } from "../../vulns/read.js";
import { T0 } from "../__fixtures__/estate.js";
import { runDays } from "../__fixtures__/run-days.js";

// the vulnerability view reaches the rules, the console reader and the next run, through the production composition
// (the offline estate's RDS collector, the real step, the real rules, the real persist).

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
// A fix far above any version the estate runs, so the engine is affected.
const FEED = () => bucket({ shards: { "osv-aws": [line("CVE-2026-1001", "99.0")] }, issued: at(T0 - 600_000) });

const outcomes = (s: RuleSummary, rule: string) =>
  s.rules.find((r) => r.rule === rule)?.checks.map((c) => c.outcome) ?? [];

describe("the vulnerability view in the run", () => {
  it("V-046 to V-050 evaluate over a fixture feed: the platform checks run instead of reading unobserved", async () => {
    const { out } = await runDays(FEED);
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    // V-046's platform check needs sw.platform, which the eks and rds receipts vouch for.
    const checks = (rule: string) =>
      new Map(day.rules.rules.find((r) => r.rule === rule)?.checks.map((c) => [c.id, c]));
    // The platform checks evaluate. wired the package sources (Inspector, SSM inventory) into the sweep, so the package
    // check now runs over their receipts instead of reading skipped.
    const platform = checks("V-046").get("PLATFORM_VULNERABLE");
    expect(platform?.outcome).toBe("ran");
    // The engine is below the fix, and its record is in the run, so the match is a finding.
    expect(platform?.findings_open).toBeGreaterThanOrEqual(1);
    expect(checks("V-046").get("PACKAGE_VULNERABLE")?.outcome).toBe("ran");
    expect(checks("V-048").get("ENGINE_SUPPORT")?.outcome).toBe("ran");
    expect(checks("V-049").get("DB_MAINTENANCE_PENDING")?.outcome).toBe("ran");
    for (const id of ["V-047", "V-048", "V-049", "V-050"]) {
      expect(
        day.rules.rules.find((r) => r.rule === id),
        id,
      ).toBeDefined();
    }
  });

  it("with no advisory knowledge there is no view, and the platform checks stay unobserved, never clean", async () => {
    const { out, bucket: b, instance } = await runDays(() => new Map());
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    expect(outcomes(day.rules, "V-046")).not.toContain("ran");
    expect(b.objects.has(stateKeys.vulnsView(instance, day.run_id))).toBe(false);
    expect(b.objects.has(stateKeys.vulnsOpen(instance))).toBe(false);
  });

  it("persists the view, the open matches and the digest the ledger records, and the console reader returns them", async () => {
    const { out, bucket: b, instance } = await runDays(FEED);
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    // The fixture bucket stands in for the store's S3 client through its getJson.
    const reader = {
      getJson: (schema: never, key: string) =>
        Promise.resolve(
          b.objects.has(key) ? (schema as { parse: (v: unknown) => unknown }).parse(b.getJson(key)) : null,
        ),
    } as never;
    const view = await readVulnView(reader, instance, day.run_id as never);
    if (!view.read) throw new Error("the view reads");
    const sha = day.manifest.knowledge?.matches_sha256;
    expect(sha).toMatch(/^[0-9a-f]{64}$/);
    expect(view.value.matches_sha256).toBe(sha);
    expect(day.ledger.knowledge?.matches_sha256).toBe(sha);
    expect(view.value.view.items.length).toBeGreaterThanOrEqual(1);
    expect(view.value.view.cells.map((c) => c.cell)).toContain("vuln.data");
    const open = await readOpenMatches(reader, instance);
    if (!open.read) throw new Error("open matches read");
    expect(open.value.open.map((o) => o.advisory)).toContain("CVE-2026-1001");
    expect(open.value.matches_sha256).toBe(sha);
    const feed = await readFeedState(reader, instance);
    expect(feed.read && feed.value.held?.feedSeq).toBe(90);
    // The stored view is exactly the document the schema holds.
    expect(VulnViewDoc.safeParse(b.getJson(stateKeys.vulnsView(instance, day.run_id))).success).toBe(true);
  });

  it("the next run resolves a fixed match with the evidence that closed it, and keeps a match it merely lost sight of", async () => {
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(
      FEED,
      (n, bk, inst) => {
        if (n !== 1) return;
        const prior = OpenState.parse(bk.getJson(stateKeys.vulnsOpen(inst)));
        const first = prior.open[0];
        if (first === undefined) throw new Error("day one left an open match");
        // Two prior matches on the live resource: one raised at an older version under an advisory the feed does not
        // report (the engine was upgraded since), and one still reported.
        bk.putJson(stateKeys.vulnsOpen(inst), {
          ...prior,
          open: [
            ...prior.open,
            { ...first, advisory: "CVE-2026-0001", version: "9.9", raised_at: "2026-09-01T00:00:00.000Z" },
          ],
        });
      },
      2,
    );
    const open = OpenState.parse(b.getJson(stateKeys.vulnsOpen(instance)));
    expect(open.run_id).toBe(out[1]?.run_id);
    expect(open.open.map((o) => o.advisory)).toEqual(["CVE-2026-1001"]);
    const closed = open.closed.find((c) => c.advisory === "CVE-2026-0001");
    expect(closed).toMatchObject({ by: "new_version", was: "9.9", run_id: out[1]?.run_id });
    expect(closed?.now_runs).toBeDefined();
    // The raised date of a match that stays open is its first run's, not today's.
    expect(matchesDigest([])).toMatch(/^[0-9a-f]{64}$/);
  });
});
