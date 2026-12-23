import { describe, expect, it } from "vitest";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { EvidenceView } from "../../rules/evidence-view.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { NOW } from "../__fixtures__/signing.js";
import { model as vulnModel } from "../__fixtures__/vulns.js";
import { renderFinding } from "./finding.js";
import { renderFindings } from "./findings.js";
import { boardGroups, liveSections } from "./now.js";
import { resolveResourceName, scanRiskCard } from "./posture.js";
import { readFilters, vulnsBody } from "./vulns.js";

function makeFinding(
  over: Partial<DashboardInput["findings"][number]> & { region?: string; accountId?: string } = {},
): DashboardInput["findings"][number] {
  const { region = "us-west-2", accountId = "111122223333", ...rest } = over;
  return {
    fid: "f/1UJPRYfnu2",
    rule_id: "V-012",
    severity: "critical",
    state: "OPEN",
    title: "Publicly readable S3 bucket holds customer backups",
    observed: "Bucket policy grants s3:GetObject to *.",
    evidence: ["e/ev001"],
    why: "Anyone on the internet can download objects from this bucket.",
    fix: "Enable S3 Block Public Access on bucket prod-customer-backups.",
    first_seen: "2026-11-01T00:00:00Z",
    last_seen: "2026-12-07T12:00:00Z",
    age_days: 36,
    account: { id: accountId, alias: "prod" },
    region,
    resources: [{ handle: "res-01abc", type: "AWS::S3::Bucket", name: "prod-customer-backups" }],
    ...rest,
  } as DashboardInput["findings"][number];
}

describe("triage hierarchy across Finding detail, Findings, Risks and Vulnerabilities", () => {
  it("Finding detail renders human summary, First seen by Warden, AWS console link and Re-check BEFORE <details>Technical record</details> holding snake_case fields", () => {
    const f = makeFinding();
    const board = { ...dashboardInput(), findings: [f] };
    const evidence: EvidenceView = {
      scope: { account: "111122223333", region: "us-west-2", cluster: null },
      facts: [
        { field: "condition_since", value: "2026-10-15T00:00:00Z", meaning: "Bucket policy modified" },
        { field: "bucket_public_acl", value: "true", meaning: "computed by the rule" },
        { field: "block_public_policy", value: "false", meaning: "computed by the rule" },
      ],
      records: [],
      sessions: [],
      notes: [],
    };
    const { body } = renderFinding({
      board,
      finding: f,
      runs: [],
      role: "keeper",
      intent: "intent-1",
      now: NOW,
      evidence,
      recheckIntent: "recheck-1",
      nextScanAt: "13:00 UTC",
    });

    const techIdx = body.indexOf('<details class="fold" data-technical-record><summary>Technical record</summary>');
    expect(techIdx).toBeGreaterThan(0);
    const beforeTech = body.slice(0, techIdx);
    const insideTech = body.slice(techIdx);

    expect(beforeTech).toContain("prod-customer-backups");
    expect(beforeTech).toContain("Anyone on the internet can download objects");
    expect(beforeTech).toContain("Enable S3 Block Public Access");
    expect(beforeTech).toContain("First seen by Warden");
    expect(beforeTech).toContain("Condition since");
    expect(beforeTech).toContain("data-aws-console-link");
    expect(beforeTech).toContain("I fixed this");

    // Raw snake_case rule fields must stay inside Technical record, never above it.
    expect(beforeTech).not.toContain("bucket_public_acl");
    expect(beforeTech).not.toContain("block_public_policy");
    expect(insideTech).toContain("bucket_public_acl");
    expect(insideTech).toContain("block_public_policy");
  });

  it("Finding detail suppresses Not a problem? heading on unquietable rules (V-024)", () => {
    const f = makeFinding({ rule_id: "V-024", title: "CloudTrail logging stopped" });
    const board = { ...dashboardInput(), findings: [f] };
    const { body } = renderFinding({
      board,
      finding: f,
      runs: [],
      role: "keeper",
      intent: "intent-1",
      now: NOW,
    });
    expect(body).not.toContain("<h2>Not a problem?</h2>");
    expect(body).not.toContain("<h3>Not a problem</h3>");
  });

  it("Findings drops constant account id in single-account Where and filters across > 50 rows server-side", () => {
    const rows = Array.from({ length: 65 }, (_, i) =>
      makeFinding({
        fid: `f/1UJPRY${String(i).padStart(4, "0")}`,
        rule_id: i === 60 ? "V-008" : "V-012",
        title: i === 60 ? "Special needle KMS key exposed" : `S3 bucket public #${i}`,
        region: i === 60 ? "eu-central-1" : "us-west-2",
        accountId: "111122223333",
        resources: [{ handle: `res-${i}`, type: "AWS::S3::Bucket", name: `bucket-${i}` }],
      }),
    );
    const board: DashboardInput = {
      ...dashboardInput(),
      accounts: [{ id: "111122223333", alias: "prod" }],
      findings: rows,
    };

    // Single-account Where omits the constant account id prefix and puts account in page subtitle.
    const allView = renderFindings(board, new URLSearchParams("view=all"), null, null, NOW.getTime());
    expect(allView.body).toContain("Account prod (111122223333)");
    const whereCells = [...allView.body.matchAll(/class="c-where" role="gridcell">([^<]+)</g)].map((m) => m[1] ?? "");
    expect(whereCells.length).toBeGreaterThan(0);
    for (const cell of whereCells) {
      expect(cell).not.toContain("111122223333");
      expect(["us-west-2", "eu-central-1"]).toContain(cell);
    }

    // Search past row 50 finds item #60 on server-side filter.
    const searched = renderFindings(
      board,
      new URLSearchParams("view=all&q=Special+needle&rule=V-008&region=eu-central-1"),
      null,
      null,
      NOW.getTime(),
    );
    expect(searched.body).toContain("Special needle KMS key exposed");
    expect(searched.body).toContain("eu-central-1");
    expect(searched.body).not.toContain("S3 bucket public #1");
  });

  it("Risks puts Ranked fixes FIRST with real resource names (zero res- handles, zero f/ in link text) and per-severity By rule counts", async () => {
    const snap = await new DemoScenario("quiet", { wall: () => NOW.getTime() }).snapshot();
    const withStories = {
      ...snap,
      posture_view: undefined,
      risk_ranking: {
        started_at: "2026-12-07T11:00:00Z",
        count: 2,
        gaps: [],
      },
      posture: [
        {
          story_id: "s/1",
          rank: 1,
          theme: "exposure" as const,
          sentence: ["Close public access on ‹prod-backups›(res-abc1234)"],
          why: ["Public bucket res-abc1234 exposed. First seen 5 days ago."],
          fix: ["Turn on Block Public Access on ‹prod-backups›."],
          severity: {
            word: "critical" as const,
            confidence: {
              level: "strong" as const,
              basis: {
                statements_confirmed: 1,
                claim_kinds: 1,
                evidence_records: 1,
                independent_sources: 1,
                undecidable: 0,
              },
            },
            because: ["Observed"],
          },
          finding_ids: ["f/1UJPRYfnu2"],
          closes: { findings: 1, paths: 0 },
        },
        {
          story_id: "s/2",
          rank: 2,
          theme: "identity" as const,
          sentence: ["Enable MFA on root"],
          why: ["Root user has no MFA. First seen 5 days ago."],
          fix: ["Register a hardware passkey on root."],
          severity: {
            word: "high" as const,
            confidence: {
              level: "strong" as const,
              basis: {
                statements_confirmed: 1,
                claim_kinds: 1,
                evidence_records: 1,
                independent_sources: 1,
                undecidable: 0,
              },
            },
            because: ["Observed"],
          },
          finding_ids: ["f/2UJPRYfnu2"],
          closes: { findings: 1, paths: 0 },
        },
      ],
    };
    const board: DashboardInput = {
      ...dashboardInput(),
      findings: [
        makeFinding({ fid: "f/1UJPRYfnu2", rule_id: "V-012", severity: "critical" }),
        makeFinding({ fid: "f/2UJPRYfnu2", rule_id: "V-012", severity: "high" }),
        makeFinding({ fid: "f/3UJPRYfnu2", rule_id: "V-012", severity: "medium" }),
        makeFinding({ fid: "f/4UJPRYfnu2", rule_id: "V-015", severity: "low", title: "Flow logs disabled" }),
      ],
    };
    const html = liveSections({
      page: "posture",
      snapshot: withStories,
      board,
      boardNotice: "",
      now: NOW,
    });

    // Ranked fixes MUST appear BEFORE 'By rule, from the last full scan'.
    const storiesIdx = html.indexOf('data-part="stories"');
    const byRuleIdx = html.indexOf("By rule, from the last full scan");
    expect(storiesIdx).toBeGreaterThan(0);
    expect(byRuleIdx).toBeGreaterThan(storiesIdx);

    // Zero res- handles and zero f/ inside link text.
    expect(html).not.toMatch(/\bres-[0-9a-zA-Z_-]{3,}\b/);
    expect(resolveResourceName("Bucket ‹prod-backups›(res-abc1234)")).toBe("Bucket ‹prod-backups›");
    const firstStory = withStories.posture[0];
    if (firstStory === undefined) throw new Error("missing story");
    const cardHtml = scanRiskCard(firstStory);
    expect(cardHtml).not.toContain("(f/1UJPRYfnu2)");

    // Empty Themes ("not written on this install yet") is hidden.
    expect(html).not.toContain("not written on this install yet");

    // Repeated identical first-seen line stripped across cards.
    expect(html).not.toContain("First seen 5 days ago");

    // By rule shows per-severity breakdown on EVERY row and headline lists all 5 severities.
    const groupsHtml = boardGroups(board, "", 50);
    expect(groupsHtml).toContain("1 Crit · 1 High · 1 Med");
    expect(groupsHtml).toContain("1 Low");
    expect(groupsHtml).toContain("medium");
    expect(groupsHtml).toContain("low");
    expect(groupsHtml).toContain("info");
  });

  it("Vulnerabilities summarizes Software sources without repeated Read N resources walls and shows applied ?band= filter", () => {
    const base = vulnModel();
    const regions = Array.from({ length: 16 }, (_, i) => `us-region-${i + 1}`);
    const model = {
      ...base,
      source_reads: {
        at: "2026-12-07T11:30:00Z",
        receipts: regions.map((region, idx) => ({
          source: "ecr" as const,
          scope: { account: "111122223333", region },
          state: "read" as const,
          read_complete: true,
          resources_seen: idx + 1,
          resources_with_list: {},
          gaps: [],
        })),
      },
    };
    const filters = readFilters(new URLSearchParams("band=long_tail"));
    const html = vulnsBody({ kind: "model", model }, { now_ms: NOW.getTime(), filters, unit: null, keeper: true });

    // Compact summary + expandable per-Region breakdown; no 12-item "Read N resources in REGION" wall.
    expect(html).toContain("136 resources across 16 Regions");
    expect(html).toContain("data-source-regions");
    expect(html).not.toContain("Read 1 resource in us-region-1 · Read 2 resources");
    // Applied ?band=long_tail filter is visibly shown as "Lower priority".
    expect(html).toContain('data-band-filter="long_tail"');
    expect(html).toContain("Filtered by band: Lower priority");
  });
});
