import { describe, expect, it } from "vitest";
import { DASH_ACCT_A, dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { demoEstateBoard } from "../__fixtures__/big-board.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { sentenceText } from "../model/cases.js";
import type { BoardFinding } from "../pages/findings.js";
import { findingSays } from "../words/row.js";
import { exportFindingsCsv, FINDINGS_CSV_HEADER } from "./findings-csv.js";

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

describe("GET /findings.csv filtered CSV export", () => {
  it("exports ALL matching rows across all pages matching GET /findings 1:1 with text/csv", async () => {
    const h = await consoleHarness();
    const base = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const seed = base.findings[0] as BoardFinding;

    // 831 matching high/eu-central-1/bucket rows + 50 non-matching rows in us-east-1.
    const matching: BoardFinding[] = Array.from({ length: 831 }, (_, i) => ({
      ...seed,
      fid: dashFid(i),
      rule_id: "V-006",
      severity: "high",
      state: "PERSISTING",
      region: "eu-central-1",
      title: `Public S3 bucket access ${i + 1}`,
      account: { id: DASH_ACCT_A, alias: "prod-acct" },
      resources: [{ type: "s3_bucket", handle: `b-${i}`, name: `prod-bucket-${i + 1}.example.invalid` }],
      resources_total: 1,
    }));
    const other: BoardFinding[] = Array.from({ length: 50 }, (_, i) => ({
      ...seed,
      fid: dashFid(900 + i),
      rule_id: "V-004",
      severity: "low",
      state: "PERSISTING",
      region: "us-east-1",
      title: `Other IAM finding ${i + 1}`,
      account: { id: DASH_ACCT_A, alias: "prod-acct" },
      resources: [{ type: "iam_user", handle: `u-${i}`, name: `user-${i + 1}` }],
      resources_total: 1,
    }));

    h.deps.store.dashboard = () => Promise.resolve({ ...base, findings: [...matching, ...other] });

    const query = "?severity=high&region=eu-central-1&q=bucket";
    const [htmlRes, csvRes] = await Promise.all([
      h.get(VIEWER, `/findings${query}`),
      h.get(VIEWER, `/findings.csv${query}`),
    ]);

    expect(htmlRes.status).toBe(200);
    expect(htmlRes.body).toContain("Export CSV of this view (831 rows)");
    expect(htmlRes.body).toContain('data-total="831"');

    expect(csvRes.status).toBe(200);
    expect(csvRes.headers["content-type"]).toBe("text/csv; charset=utf-8");
    expect(csvRes.headers["content-disposition"]).toBe('attachment; filename="findings.csv"');

    const lines = csvRes.body.trimEnd().split("\r\n");
    expect(parseCsvLine(lines[0] ?? "")).toEqual([...FINDINGS_CSV_HEADER]);
    // All 831 matching rows exported across all pages (not capped at page 1's 50).
    expect(lines.length - 1).toBe(831);
    expect(csvRes.body).toContain("prod-bucket-831.example.invalid");
    expect(csvRes.body).not.toContain("Other IAM finding");
  });

  it("says every finding in one sentence, in a last column behind the old ones", async () => {
    const h = await consoleHarness();
    const { input } = demoEstateBoard();
    const [seed] = input.findings;
    if (!seed) throw new Error("missing finding");
    const hidden = {
      ...seed,
      fid: dashFid(1),
      resources: [{ type: "AWS::IAM::Role", handle: "res-1", name: `wd-withheld-secret-${"a".repeat(32)}-0` }],
    };
    const findings = [...input.findings, hidden];
    h.deps.store.dashboard = () => Promise.resolve({ ...input, findings });
    const res = await h.get(VIEWER, "/findings.csv?view=all");
    const [head, ...lines] = res.body.trimEnd().split("\r\n");
    expect(parseCsvLine(head ?? "")).toEqual([
      ...["finding_id", "severity", "state", "rule_id", "source", "title", "account_id", "account_alias", "region"],
      ...["cluster", "resource_type", "resource_name", "age_days", "first_seen", "last_seen", "suppression_id"],
      ...["suppression_expires", "permalink", "what"],
    ]);
    const byId = new Map(findings.map((f) => [f.fid, f]));
    expect(lines.length).toBeGreaterThan(100);
    for (const cells of lines.map(parseCsvLine)) {
      const f = byId.get(cells[0] ?? "");
      if (!f) throw new Error("missing row");
      expect(cells).toHaveLength(FINDINGS_CSV_HEADER.length);
      expect(cells[5]).toBe(f.title);
      expect(cells[18]).toBe(sentenceText(findingSays(f, 4)));
    }
    const row = parseCsvLine(lines.find((line) => line.startsWith(hidden.fid)) ?? "");
    expect(row[18]).toBe("A role with a hidden name: anyone on the internet can read this bucket.");
    expect(row[11]).toBe("The name looks like a secret, so Warden hides it.");
    expect(res.body).not.toMatch(/withheld/i);
  });

  it("neutralizes spreadsheet formula injection in titles and resource names", async () => {
    const h = await consoleHarness();
    const base = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const seed = base.findings[0] as BoardFinding;
    const hostile: BoardFinding[] = [
      {
        ...seed,
        fid: dashFid(1),
        severity: "high",
        region: "eu-central-1",
        title: "=CMD|' /C calc'!A0 bucket",
        resources: [{ type: "s3_bucket", handle: "b-1", name: "+SUM(1,2)-bucket" }],
      },
      {
        ...seed,
        fid: dashFid(2),
        severity: "high",
        region: "eu-central-1",
        title: '@HYPERLINK("http://evil.invalid") bucket',
        resources: [{ type: "s3_bucket", handle: "b-2", name: "-1+1-bucket" }],
      },
    ];
    h.deps.store.dashboard = () => Promise.resolve({ ...base, findings: hostile });

    const res = await h.get(VIEWER, "/findings.csv?severity=high&region=eu-central-1&q=bucket");
    expect(res.status).toBe(200);
    const lines = res.body.trimEnd().split("\r\n");
    expect(lines.length - 1).toBe(2);
    const row1 = parseCsvLine(lines[1] ?? "");
    const row2 = parseCsvLine(lines[2] ?? "");
    const titleIdx = FINDINGS_CSV_HEADER.indexOf("title");
    const resNameIdx = FINDINGS_CSV_HEADER.indexOf("resource_name");
    expect(row1[titleIdx]?.startsWith("'=")).toBe(true);
    expect(row1[resNameIdx]?.startsWith("'+")).toBe(true);
    expect(row2[titleIdx]?.startsWith("'@")).toBe(true);
    expect(row2[resNameIdx]?.startsWith("'-")).toBe(true);
  });

  it("caps cleanly with an explicit header note when truncated, and refuses failed/absent board reads", async () => {
    const base = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const seed = base.findings[0] as BoardFinding;
    const rows = Array.from({ length: 12 }, (_, i) => ({ ...seed, fid: dashFid(i) }));
    const capped = exportFindingsCsv(rows, { maxRows: 5 });
    expect(capped.truncated).toBe(true);
    expect(capped.rowCount).toBe(5);
    expect(capped.totalMatching).toBe(12);
    expect(capped.truncatedNote).toContain("Truncated to 5 of 12");

    const h = await consoleHarness();
    h.deps.store.dashboard = () => Promise.resolve(null);
    expect((await h.get(VIEWER, "/findings.csv")).status).toBe(404);

    h.deps.store.dashboard = () => Promise.reject(new Error("AccessDenied"));
    expect((await h.get(VIEWER, "/findings.csv")).status).toBe(503);
  });
});
