import { describe, expect, it } from "vitest";
import { DASH_ACCT_A, DASH_ACCT_B, DASH_ACCT_C, dashboardInput, dashFid } from "../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { RENEW_JS } from "./client-renew.js";
import {
  FILTER_BAR_FACETS,
  filterFindings,
  findingsCsvHref,
  findingsHref,
  parseFindingsQuery,
} from "./findings-query.js";
import { type BoardFinding, PAGE_SIZE, renderFindings } from "./pages/findings.js";

const NOW_ISO = "2026-09-12T10:00:00Z";
const NOW_MS = Date.parse(NOW_ISO);
const DAY_MS = 86_400_000;

function makeLargeBoard(total = 120): DashboardInput {
  const base = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
  const seed = base.findings[0] as BoardFinding;
  const accounts = [
    { id: DASH_ACCT_A, alias: "prod-acct" },
    { id: DASH_ACCT_B, alias: "staging-acct" },
    { id: DASH_ACCT_C, alias: "sandbox" },
  ] as const;
  const regions = ["us-east-1", "eu-central-1", "ap-southeast-1", "global"] as const;
  const rules = ["V-004", "V-006", "V-013a", "V-019"] as const;
  const resTypes = ["iam_user", "s3_bucket", "ec2_instance", "kms_key"] as const;
  const severities = ["critical", "high", "medium", "low"] as const;
  const agesDays = [0, 3, 15, 45] as const;

  const findings: BoardFinding[] = Array.from({ length: total }, (_, i) => {
    const idx = i + 1;
    const isRow95 = idx === 95;
    const acct = accounts[i % accounts.length] ?? accounts[0];
    const region = isRow95 ? "eu-central-1" : (regions[i % regions.length] ?? regions[0]);
    const rule = isRow95 ? "V-006" : (rules[i % rules.length] ?? rules[0]);
    const resType = isRow95 ? "s3_bucket" : (resTypes[i % resTypes.length] ?? resTypes[0]);
    const severity = isRow95 ? "low" : (severities[i % severities.length] ?? severities[0]);
    const ageDays = isRow95 ? 2 : (agesDays[i % agesDays.length] ?? agesDays[0]);
    const firstSeen = new Date(NOW_MS - (ageDays === 0 ? 6 * 3_600_000 : ageDays * DAY_MS)).toISOString();
    const state: BoardFinding["state"] =
      idx === 96 ? "SUPPRESSED" : idx === 97 ? "RESOLVED" : idx % 5 === 0 ? "NEW" : "PERSISTING";
    const name = isRow95 ? "row95-deep-target-bucket.example.invalid" : `resource-${idx}.example.invalid`;
    return {
      ...seed,
      fid: dashFid(i),
      rule_id: rule,
      title: isRow95 ? "Public S3 bucket policy on deep target" : `Finding title ${idx} for ${rule}`,
      severity,
      state,
      age_days: ageDays,
      first_seen: firstSeen,
      last_seen: NOW_ISO,
      account: acct,
      region,
      resources: [{ type: resType, handle: `res-${idx}`, name }],
      resources_total: 1,
      observed: `Observed finding ${idx} on ${name}`,
      ...(state === "SUPPRESSED"
        ? { suppression: { id: "K-7", expires: "2026-09-18T10:00:00Z", owner: "alice@example.invalid" } }
        : {}),
    };
  });

  return {
    ...base,
    accounts: accounts.map((a) => ({ id: a.id, alias: a.alias })),
    findings,
  };
}

describe("URL-synced findings filter bar & server-side search", () => {
  it("supports all 9 filter facets and finds row #95 beyond page 1 via server-side q= search", () => {
    expect(FILTER_BAR_FACETS).toEqual([
      "severity",
      "account",
      "region",
      "rule",
      "resource_type",
      "source",
      "state",
      "age",
      "q",
    ]);

    const b = makeLargeBoard(120);
    expect(b.findings.length).toBeGreaterThan(100);
    expect(PAGE_SIZE).toBe(50);

    // Search matching row #95 (far past page 1's 50 rows) runs over the complete dataset before pagination.
    const qParsed = parseFindingsQuery(new URLSearchParams("q=row95-deep-target-bucket"));
    expect(qParsed.ignored).toEqual([]);
    const qMatches = filterFindings(b.findings, qParsed.filters, NOW_MS);
    expect(qMatches).toHaveLength(1);
    expect(qMatches[0]?.fid).toBe(dashFid(94));

    // Render /findings?q=row95-deep-target-bucket: row #95 is visible on page 1 with exact total = 1.
    const qPage = renderFindings(b, new URLSearchParams("q=row95-deep-target-bucket"), null, null, NOW_MS).body;
    expect(qPage).toContain("row95-deep-target-bucket.example.invalid");
    expect(qPage).toContain('data-total="1"');
    expect(qPage).toContain("Showing 1\u20131 of 1");
    expect(qPage).toContain('name="q"');
    expect(qPage).toContain('value="row95-deep-target-bucket"');

    // Every single facet filters accurately over the full dataset.
    const bySev = filterFindings(b.findings, parseFindingsQuery(new URLSearchParams("severity=high")).filters, NOW_MS);
    expect(bySev.length).toBeGreaterThan(0);
    expect(bySev.every((f) => f.severity === "high")).toBe(true);

    const byAcct = filterFindings(
      b.findings,
      parseFindingsQuery(new URLSearchParams(`account=${DASH_ACCT_B}`)).filters,
      NOW_MS,
    );
    expect(byAcct.length).toBeGreaterThan(0);
    expect(byAcct.every((f) => f.account.id === DASH_ACCT_B)).toBe(true);

    const byRegion = filterFindings(
      b.findings,
      parseFindingsQuery(new URLSearchParams("region=eu-central-1")).filters,
      NOW_MS,
    );
    expect(byRegion.length).toBeGreaterThan(0);
    expect(byRegion.every((f) => f.region === "eu-central-1")).toBe(true);

    const byRule = filterFindings(b.findings, parseFindingsQuery(new URLSearchParams("rule=V-006")).filters, NOW_MS);
    expect(byRule.length).toBeGreaterThan(0);
    expect(byRule.every((f) => f.rule_id === "V-006")).toBe(true);

    const byResType = filterFindings(
      b.findings,
      parseFindingsQuery(new URLSearchParams("resource_type=s3_bucket")).filters,
      NOW_MS,
    );
    expect(byResType.length).toBeGreaterThan(0);
    expect(byResType.every((f) => f.resources.some((r) => r.type === "s3_bucket"))).toBe(true);

    const byProvider = filterFindings(
      b.findings,
      parseFindingsQuery(new URLSearchParams("source=provider")).filters,
      NOW_MS,
    );
    expect(byProvider.length).toBeGreaterThan(0);
    expect(byProvider.every((f) => f.rule_id === "V-019")).toBe(true);

    const byWarden = filterFindings(
      b.findings,
      parseFindingsQuery(new URLSearchParams("source=warden")).filters,
      NOW_MS,
    );
    expect(byWarden.length).toBeGreaterThan(0);
    expect(byWarden.every((f) => f.rule_id !== "V-019")).toBe(true);

    const byState = filterFindings(
      b.findings,
      parseFindingsQuery(new URLSearchParams("state=suppressed")).filters,
      NOW_MS,
    );
    expect(byState).toHaveLength(1);
    expect(byState[0]?.state).toBe("SUPPRESSED");

    const byAge24h = filterFindings(b.findings, parseFindingsQuery(new URLSearchParams("age=24h")).filters, NOW_MS);
    expect(byAge24h.length).toBeGreaterThan(0);
    expect(byAge24h.every((f) => f.age_days === 0)).toBe(true);

    const byAge7d = filterFindings(b.findings, parseFindingsQuery(new URLSearchParams("age=7d")).filters, NOW_MS);
    expect(byAge7d.length).toBeGreaterThan(byAge24h.length);
    expect(byAge7d.every((f) => f.age_days <= 7)).toBe(true);

    const byAge30d = filterFindings(b.findings, parseFindingsQuery(new URLSearchParams("age=30d")).filters, NOW_MS);
    expect(byAge30d.length).toBeGreaterThan(byAge7d.length);
    expect(byAge30d.every((f) => f.age_days <= 30)).toBe(true);

    const byAgeOld = filterFindings(b.findings, parseFindingsQuery(new URLSearchParams("age=>30d")).filters, NOW_MS);
    expect(byAgeOld.length).toBeGreaterThan(0);
    expect(byAgeOld.every((f) => f.age_days > 30)).toBe(true);
  });

  it("renders exactly ONE consistent pagination control across grouped and every-row views", () => {
    const b = makeLargeBoard(600);
    for (const q of ["", "view=all", "view=rule", "region=eu-central-1&view=all"]) {
      const html = renderFindings(b, new URLSearchParams(q), null, null, NOW_MS).body;
      const paginations = html.match(/data-pagination/g) ?? [];
      expect(paginations, `query "${q}" must have exactly one pagination bar`).toHaveLength(1);
      expect(html, `query "${q}" must not render dual Load-more links`).not.toContain("more-rows");
      expect(html).toContain("Showing 1\u2013");
    }
    const everyRow = renderFindings(b, new URLSearchParams("view=all"), null, null, NOW_MS).body;
    expect(everyRow).toContain("Showing 1\u2013500 of 600");
    expect(everyRow).toContain('aria-label="Findings pages"');
    expect(everyRow).toContain("Page 2");
  });

  it("round-trips every filter facet through URLs and the CSV export link", () => {
    const input = new URLSearchParams(
      `severity=low&account=${DASH_ACCT_C}&region=eu-central-1&rule=V-006&resource_type=s3_bucket&source=warden&state=open&age=7d&q=row95`,
    );
    const parsed = parseFindingsQuery(input);
    expect(parsed.ignored).toEqual([]);
    const href = findingsHref(parsed.filters, 2);
    const reparsed = parseFindingsQuery(new URLSearchParams(href.split("?")[1] ?? ""));
    expect(reparsed.filters).toEqual(parsed.filters);
    expect(reparsed.page).toBe(2);

    const csvHref = findingsCsvHref(parsed.filters);
    expect(csvHref.startsWith("/findings.csv?")).toBe(true);
    const csvParsed = parseFindingsQuery(new URLSearchParams(csvHref.split("?")[1] ?? ""));
    expect(csvParsed.filters).toEqual(parsed.filters);
  });
});

it("updates renewal limits as exceptions are checked and enforces the selection limit", () => {
  let change: () => void = () => undefined;
  let edit: () => void = () => undefined;
  const boxes = Array.from({ length: 21 }, (_, i) => ({
    dataset: { maxDays: i === 0 ? "1" : "90" },
    checked: false,
    disabled: false,
    addEventListener: (_: string, listener: () => void) => {
      change = listener;
    },
  }));
  const days = {
    value: "1",
    max: "1",
    addEventListener: (_: string, listener: () => void) => {
      edit = listener;
    },
  };
  const form = { dataset: { selectionLimit: "20" }, querySelector: () => days, querySelectorAll: () => boxes };
  new Function("document", RENEW_JS)({ querySelector: () => form });
  for (const box of boxes.slice(1)) box.checked = true;
  change();
  expect(days).toMatchObject({ max: "90", value: "30" });
  expect(boxes[0]?.disabled).toBe(true);
  const first = boxes[0];
  const last = boxes.at(-1);
  if (!first || !last) throw new Error("missing selection");
  last.checked = false;
  change();
  expect(first.disabled).toBe(false);
  days.value = "7";
  edit();
  change();
  expect(days.value).toBe("7");
  first.checked = true;
  change();
  expect(days).toMatchObject({ max: "1", value: "1" });
  expect(last.disabled).toBe(true);
});
