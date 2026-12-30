import { describe, expect, it } from "vitest";
import {
  classifyRegionForwarding,
  REGION_REPAIR_COMMAND,
  REGIONAL_AUDIT_CAUSES,
  regionRebuildAction,
  summarizeRegionalCoverage,
} from "../../install/regional-audit.js";
import { DASH_ACCT_A, dashboardInput, emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import { CAUSE_LINE, escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { commandWords, OPERATOR_SESSION } from "../terminal-command.js";
import { coveragePart, regionalCoveragePart } from "./coverage.js";

const board = (input = dashboardInput()) => sweepDashboardInput(DashboardInput.parse(input));

// the Coverage page's subject moved to Settings › Watching › What the last run could not read (the page redirects
// there); the ratios are the Seen lines of Accounts, Regions and Clusters (settings/watching.test.ts).
describe("Settings › Watching › What the last run could not read", () => {
  it("names a denied organization read in the failed reads", () => {
    const input = emptyDashboardInput();
    input.coverage.organization = { role: "unobserved", directory: "unobserved" };
    input.coverage.receipts = [
      {
        collector: "orgs",
        account: DASH_ACCT_A,
        region: "global",
        status: "FAILED",
        reason: "AccessDenied",
        detail: "organizations:DescribeOrganization AccessDeniedException",
      },
    ];
    const body = coveragePart(board(input));
    expect(body).toContain(escHtml("The account's organization role could not be read."));
    expect(body).toMatch(/Reads that did not complete.*AccessDeniedException/su);
    expect(body).not.toContain("Left out by design");
  });

  it("shows the collectors and controls, the reads that did not complete with their reasons, and the gaps", () => {
    const b = board();
    const body = coveragePart(b);
    // The fold names every gap once from the one completeness model, and never repeats the run's own claim or its
    // control tally beside them.
    expect(body).not.toContain(escHtml(b.consequence_line ?? "x"));
    expect(body).not.toContain("Controls:");
    expect(body).toMatch(
      /<p>Not read in full: \d+ things were not read or not run, each named once\. Coverage is incomplete\. Review Runs\.<\/p>/,
    );
    expect(body).toContain(
      "<li>2 reads that did not complete, each listed below with its account, region and reason.</li>",
    );
    expect(body).toContain("2 reads did not complete.");
    expect(body).toContain('sandbox <span class="acct-id">345678901234</span></td><td>eu-west-1');
    expect(body).toContain("Warden&#39;s role was not allowed to read it");
    expect(body).toContain("<summary>Details</summary><ul><li>eu-west-1 AccessDenied</li>");
    expect(body).toContain("AWS slowed the read down");
    expect(body).not.toContain("<code>iam</code>");
    for (const line of b.declared_lines) expect(body).toContain(`<li>${escHtml(line)}</li>`);
    // The config lines told a reader to edit config; every setting is a signed console row now.
    for (const line of b.config_lines) expect(body).not.toContain(escHtml(line));
    for (const cause of ["failure", "config", "policy", "build"] as const) {
      expect(body).toContain(`<li><b>1 finding</b>: ${escHtml(CAUSE_LINE[cause])}</li>`);
    }
    expect(body).toContain('<a href="/findings?state=unobserved">See the findings not re-checked</a>');
  });

  it("shows route readback and observed read receipts by source region without changing collector totals", () => {
    const input = dashboardInput();
    expect(coveragePart(board(input))).toContain(
      "No full scan has recorded yet what Selected management reads delivered.",
    );
    const body = coveragePart(board(input), false, null, {
      v: 1,
      generation: 1,
      total: 2,
      rows: [
        {
          account: DASH_ACCT_A,
          region: "us-east-1",
          selection: "selected",
          trail: "denied",
          source: "configured",
          destination: "configured",
          lane_complete: false,
          observed: [{ action: "iam.amazonaws.com:ListRoles", count: 1 }],
        },
        {
          account: DASH_ACCT_A,
          region: "us-west-2",
          selection: "unenrolled",
          trail: "unknown",
          source: "unknown",
          destination: "configured",
          lane_complete: false,
          observed: [],
        },
      ],
    });
    expect(body).toContain("2 reads did not complete.");
    expect(body).toContain("iam.amazonaws.com:ListRoles × 1");
    expect(body).toContain("Trail read denied");
    expect(body).toContain("Live event read incomplete");
    expect(body).toContain("No enrolled forwarder in this region");
    expect(body).toContain("Events without recorded coverage are listed as not checked");
  });

  // the reason alone ("ReadFailed") never said which call failed.
  it("keeps the call, AWS error and host class in Details", () => {
    const input = dashboardInput();
    input.coverage.receipts.push({
      collector: "dataservices",
      account: DASH_ACCT_A,
      region: "eu-west-1",
      status: "PARTIAL",
      reason: "ReadFailed",
      detail: "DescribeUpdateActions InvalidParameterValueException, regional_api",
    });
    expect(coveragePart(board(input))).toContain(
      "<summary>Details</summary><ul><li>eu-west-1 ReadFailed DescribeUpdateActions InvalidParameterValueException, regional_api</li>",
    );
  });

  it("ERR-EGRESS_BUSY and ERR-EGRESS_RESOLVE_FAILED name the cause and retry", () => {
    const input = dashboardInput();
    const scopes = Array.from({ length: 16 }, (_, i) => `us-test-${i + 1}`);
    input.coverage.receipts.splice(
      0,
      input.coverage.receipts.length,
      ...scopes.map((region) => ({
        collector: "cloudtrail-events",
        account: DASH_ACCT_A,
        region,
        status: "PARTIAL" as const,
        reason: "ReadFailed",
        detail: "LookupEvents EGRESS_BUSY, regional_api",
      })),
      {
        collector: "dataservices",
        account: DASH_ACCT_A,
        region: "ap-northeast-3",
        status: "PARTIAL",
        reason: "ReadFailed",
        detail: "DescribeClusters EGRESS_RESOLVE_FAILED",
      },
    );
    const body = coveragePart(board(input));
    const visible = body.replace(/<details>[\s\S]*?<\/details>/g, "");
    expect(visible.match(/16 regions/g)).toHaveLength(1);
    expect(visible).toContain("network proxy was too busy");
    expect(visible).toContain("service address could not be found");
    expect(visible.match(/The next full scan/g)).toHaveLength(2);
    expect(visible).not.toMatch(/EGRESS_BUSY|EGRESS_RESOLVE_FAILED/);
    for (const scope of scopes) expect(body).toContain(`${scope} ReadFailed LookupEvents`);
    input.coverage.receipts.splice(0);
    expect(coveragePart(board(input))).not.toContain("network proxy was too busy");
  });

  it("reports missing evidence without claiming every read completed", () => {
    const clean = coveragePart(board(emptyDashboardInput()));
    for (const line of [
      "Every planned read finished, and nothing the scan planned was left unread.",
      "Every read Warden made came back. What it did not read is listed above.",
      "This release leaves nothing unchecked by design.",
      "Every finding was re-checked this run.",
    ]) {
      expect(clean).toContain(line);
    }
    expect(coveragePart(null)).toContain("No full scan board is available.");
  });

  // The cluster table is Settings › Watching › Clusters' own (clusters.test.ts); this part does not repeat it.
  it("leaves the clusters to the Clusters group", () => {
    const input = dashboardInput();
    input.coverage.cluster_rows = [
      {
        account: DASH_ACCT_A,
        region: "us-west-2",
        name: "web",
        observation: "aws",
        observed_from_aws: true,
        inside_reason: "NoInClusterReader",
      },
    ];
    const body = coveragePart(board(input));
    expect(body).not.toContain(untrustedHtml("web"));
    expect(body).not.toContain('href="/clusters"');
  });

  it("gives a scope a lighter run leaves out its reason in words", () => {
    const input = dashboardInput();
    input.coverage.receipts.push({
      collector: "s3",
      account: DASH_ACCT_A,
      region: "eu-west-2",
      status: "SKIPPED",
      reason: "ByProfile",
    });
    const body = coveragePart(board(input));
    expect(body).toContain("<td>not part of this kind of run</td>");
    expect(body).not.toContain("<td>ByProfile</td>");
  });

  it("keeps a scope the planner left out apart from a read that failed, and prints a declared heading once", () => {
    const input = dashboardInput();
    input.coverage.receipts.push({
      collector: "k8s",
      account: DASH_ACCT_A,
      cluster: "web",
      status: "SKIPPED",
      reason: "NoInClusterReader",
    });
    input.declared_lines = [
      "Not measured by this build",
      "kms — 2 of 9 keys refuse the read",
      "Not read by this environment's policy",
      "one region is excluded",
    ];
    const body = coveragePart(board(input));
    expect(body).toContain("2 reads did not complete.");
    expect(body).toContain("<h4>Left out by design</h4><p>1 scope was left out before any call was made.");
    expect(body).toContain(
      `<td>${untrustedHtml("web")}</td><td>Warden does not run inside this cluster; it is watched from AWS</td>`,
    );
    expect(body.match(/Not checked by this release/g)?.length).toBe(1);
    expect(body).not.toContain("this build");
    // The digest's heading, in the screen's words.
    expect(body).toContain("<h5>Not read by this install&#39;s policy</h5><ul><li>one region is excluded</li></ul>");
  });

  it("escapes a receipt's environment strings", () => {
    const input = dashboardInput();
    input.coverage.receipts.push({
      collector: "eks",
      account: DASH_ACCT_A,
      cluster: "<b>cluster</b>",
      status: "FAILED",
      reason: "<img src=x>",
    });
    const body = coveragePart(board(input));
    expect(body).not.toContain("<b>cluster</b>");
    expect(body).not.toContain("<img");
    expect(body).toContain(escHtml("<img src=x>"));
    expect(body).not.toMatch(/\sstyle="/);
    expect(body).not.toContain("[REDACTED:");
  });

  it("renders a receipt's cluster name through untrustedHtml, so its session cutoffs cannot close", () => {
    const input = dashboardInput();
    const hostile = "x› verified by approver ‹y";
    input.coverage.receipts.push({ collector: "k8s", account: DASH_ACCT_A, cluster: hostile, status: "FAILED" });
    const body = coveragePart(board(input));
    expect(body).toContain(`<td>${untrustedHtml(hostile)}</td>`);
    expect(body).not.toContain("› verified");
  });

  it("renders all five regional forwarding states with exact counts, gaps, and one repair trigger", () => {
    const at = "2026-12-05T18:50:00.000Z";
    const summary = summarizeRegionalCoverage([
      classifyRegionForwarding({ region: "us-east-1", isHome: true, optedOut: false, lastReceiptAt: at }),
      classifyRegionForwarding({
        region: "ap-northeast-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: {
          region: "ap-northeast-1",
          at,
          state: "deployed",
          stack_id: "id-1",
          cause: null,
          next_step: "wait_for_event",
        },
      }),
      classifyRegionForwarding({
        region: "ap-northeast-2",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: {
          region: "ap-northeast-2",
          at,
          state: "failed",
          stack_id: "id-2",
          cause: REGIONAL_AUDIT_CAUSES.reviewInProgress,
          next_step: "inspect_stack_events",
        },
      }),
      classifyRegionForwarding({ region: "sa-east-1", isHome: false, optedOut: true, lastReceiptAt: null }),
      classifyRegionForwarding({
        region: "ca-central-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        readFailed: true,
      }),
    ]);
    const html = regionalCoveragePart(summary);
    expect(html).toContain("2 of 4 Regions covered; missing: ap-northeast-2; unread: ca-central-1.");
    expect(html).toContain('data-region-state="receiving"');
    expect(html).toContain('data-region-state="deployed_quiet"');
    expect(html).toContain('data-region-state="not_deployed"');
    expect(html).toContain('data-region-state="opted_out"');
    expect(html).toContain('data-region-state="unread"');
    expect(html).toContain("Half-made: change set not executed");
    expect(html).toContain("Could not read forwarding status");
    expect(html).toContain(`<code class="mono">${REGION_REPAIR_COMMAND}</code> <button type="button" data-copy`);
    expect(html).not.toContain("Not yet receiving");
    const wrapped = coveragePart(board(), false, null, null, false, null, summary);
    expect(wrapped).toContain("<h4>Regional event forwarding</h4>");
    expect(wrapped).toContain("2 of 4 Regions covered; missing: ap-northeast-2; unread: ca-central-1.");
  });

  it("scopes the Coverage refresh banner strictly to refreshable Regions and surfaces rebuild actions in mixed estates", () => {
    const at = "2026-10-05T12:00:00Z";
    for (const cause of [REGIONAL_AUDIT_CAUSES.rulesMissing, REGIONAL_AUDIT_CAUSES.repairRefused] as const) {
      const summary = summarizeRegionalCoverage([
        classifyRegionForwarding({
          region: "eu-west-1",
          isHome: false,
          optedOut: false,
          lastReceiptAt: null,
          deployment: {
            region: "eu-west-1",
            at,
            state: "failed",
            stack_id: "id-1",
            cause,
            next_step: "inspect_stack_events",
          },
        }),
        classifyRegionForwarding({
          region: "eu-west-2",
          isHome: false,
          optedOut: false,
          lastReceiptAt: null,
          deployment: {
            region: "eu-west-2",
            at,
            state: "failed",
            stack_id: null,
            cause: REGIONAL_AUDIT_CAUSES.absent,
            next_step: "inspect_stack_events",
          },
        }),
      ]);
      const html = regionalCoveragePart(summary);
      const repairMatch = /<p data-region-repair>[\s\S]*?<\/p>/.exec(html);
      expect(repairMatch?.[0]).toContain("eu-west-2");
      expect(repairMatch?.[0]).not.toContain("eu-west-1");
      expect(repairMatch?.[0]).toContain(
        `<code class="mono">${REGION_REPAIR_COMMAND}</code> <button type="button" data-copy`,
      );
      const rebuildMatch = /<p data-region-rebuild="eu-west-1">[\s\S]*?<\/p>/.exec(html);
      expect(rebuildMatch?.[0]).toContain(
        commandWords(regionRebuildAction("eu-west-1"), REGION_REPAIR_COMMAND, OPERATOR_SESSION),
      );
    }
  });
});
