import { describe, expect, it } from "vitest";
import { PRICES } from "../../setup/cost.js";
import { mergeLifecycle } from "../../vulns/lifecycle.js";
import { advisory, affect } from "../../vulns/match/__fixtures__/feed.js";
import { ec2ImageRecord, eksClusterRecord, lifeOf, vulnInput } from "../__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V048 } from "./V-048.js";

// V-048 through the real normaliser and the real lifecycle merge: an eks.cluster record as the collector's page
// normalises, dates from AWS's DescribeClusterVersions and from the feed's lifecycle advisory, AWS winning, and the
// monthly cost the finding states. The run's clock is 2026-09-08.

const feedLife = advisory({
  id: "LIFE-eks-1.29",
  source: "aws_lifecycle",
  kind: "lifecycle",
  affects: [affect({ aws_engine: "eks/1.29" }, [], { lifecycle: { eol: "2026-03-23", extended: "2027-03-23" } })],
});

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V048], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-048 joins", () => {
  it("a cluster in extended support: AWS's end-of-standard date wins over the feed's, and the cost is in the finding", () => {
    const cluster = eksClusterRecord({ version: "1.29", upgradePolicy: { supportType: "EXTENDED" } });
    const lifeDates = feedLife.affects[0]?.lifecycle;
    const merged = mergeLifecycle({ support_ends: "2026-03-30" }, lifeDates);
    expect(merged).toEqual({ support_ends: "2026-03-30", extended_ends: "2027-03-23", source: "aws" });
    const out = run(
      vulnInput([cluster], {
        lifecycle: [
          lifeOf(cluster, {
            check: "EKS_SUPPORT",
            product: "eks",
            ...(merged ?? { source: "aws" }),
            in_extended: true,
          }),
        ],
      }),
    );
    const f = out.findings[0];
    expect(f?.severity.assigned).toBe("medium");
    expect(f?.facts).toMatchObject({
      source: "aws",
      days_left: Math.round((Date.parse("2026-03-30") - Date.parse("2026-09-08")) / 86_400_000),
      extended_extra_month_usd: Math.round(
        (PRICES.eksExtendedSupportHour - PRICES.eksStandardSupportHour) * PRICES.hoursPerMonth,
      ),
    });
    // The cited record's own enums are read back from it by the cluster's page, not the finding.
    expect(f?.evidence[0]?.ref).toBe(cluster.eid);
    expect(f?.evidence[0]?.ahash_at_eval).toBe(cluster.ahash);
  });

  it("an AMI from the real record: its creation time decides, and the cluster's name never reaches a finding", () => {
    const ami = ec2ImageRecord({ CreationDate: "2025-01-02T00:00:00Z" });
    const out = run(
      vulnInput([ami], {
        lifecycle: [
          lifeOf(ami, { check: "AMI_OLD", product: "ami", since: String(ami.material.CreationDate) as never }),
        ],
      }),
    );
    expect(out.findings[0]?.facts).toMatchObject({ age_days: 614, max_age_days: 180 });
    expect(JSON.stringify(out.findings)).not.toContain("ami-0123456789abcdef0");
  });

  it("a cluster whose support was not read raises nothing and is not called supported", () => {
    const cluster = eksClusterRecord();
    const out = run(vulnInput([cluster], { lifecycle: [] }));
    expect(out.findings).toEqual([]);
    expect(out.skipped).toEqual([]);
  });
});
