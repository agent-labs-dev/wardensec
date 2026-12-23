import { describe, expect, it } from "vitest";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { baseInput, healthyReceipts } from "../../rules/__fixtures__/estate.js";
import { h, organizationRecord, TRAIL2_ARN_H, trailRecord } from "../../rules/__fixtures__/V-002.js";
import { CHECKS as AUDIT_CHECKS, type CheckId, V002 } from "../../rules/core/V-002.js";
import { buildRuleCtx, RuleCtxInput } from "../../rules/ctx.js";
import { PRICES } from "../../setup/cost.js";
import { DEMO_FEATURES } from "../__fixtures__/demo-estate.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { advisorSection } from "../pages/insights.js";
import { PROACTIVE_WORDS } from "../words/proactive.js";
import { ADVISOR_FEATURES, ADVISOR_PRICES, advise, boardFeatureStates } from "./advisor.js";

// (item 7): the advisor of AWS features that would let Warden see or act more. The list, what each adds and its
// price are code; what the read role already reads only says which are on.

describe("the advisor", () => {
  it("lists the eight features 4.1 names, each with what it adds and its price", () => {
    expect(ADVISOR_FEATURES.map((f) => f.id)).toEqual([
      "org-trail",
      "data-events",
      "eks-audit",
      "vpc-flow-logs",
      "guardduty-runtime",
      "bedrock-access",
      "recon-rule",
      "cost-tag",
    ]);
    for (const f of ADVISOR_FEATURES) {
      expect(f.title.length, f.id).toBeGreaterThan(5);
      expect(f.adds.length, f.id).toBeGreaterThan(20);
      expect(f.price, f.id).toMatch(/\$|free|no charge/i);
      expect(f.enable.length, f.id).toBeGreaterThan(10);
    }
    // Prices come from the same list the install card and the Footprint page use, where that list has them.
    expect(ADVISOR_PRICES).toEqual({
      logsPerGb: PRICES.logsPerGb,
      eventBridgeCrossAccountPerMillion: PRICES.eventBridgeCrossAccountPerMillion,
    });
    const logs = ADVISOR_FEATURES.find((f) => f.id === "eks-audit");
    expect(logs?.price).toContain(`$${PRICES.logsPerGb.toFixed(2)} per GB`);
  });

  it("says unknown, never off, for a feature nothing has read, and orders off, partly on, unknown, then on", () => {
    const none = advise(null);
    expect(none.every((r) => r.state === "unknown")).toBe(true);
    const rows = advise([
      { feature_id: "org-trail", state: "on" },
      { feature_id: "eks-audit", state: "partial" },
      { feature_id: "vpc-flow-logs", state: "off" },
    ]);
    expect(rows.map((r) => r.state)).toEqual([
      "off",
      "partial",
      "unknown",
      "unknown",
      "unknown",
      "unknown",
      "unknown",
      "on",
    ]);
    expect(rows[0]?.id).toBe("vpc-flow-logs");
  });

  it("folds per-role model access and per-service data events into one row each", () => {
    const rows = advise(DEMO_FEATURES);
    const by = Object.fromEntries(rows.map((r) => [r.id, r.state]));
    // lead and triage on, hunt off: partly on.
    expect(by["bedrock-access"]).toBe("partial");
    expect(by["data-events"]).toBe("partial");
    expect(by["org-trail"]).toBe("off");
    expect(advise([{ feature_id: "bedrock-lead", state: "on" }]).find((r) => r.id === "bedrock-access")?.state).toBe(
      "on",
    );
  });

  it("takes only the state from what is read: a source cannot add a row or change its words or price", () => {
    const rows = advise([
      { feature_id: "turn-off-warden", state: "off" },
      { feature_id: "org-trail", state: "off" },
    ]);
    expect(rows).toHaveLength(ADVISOR_FEATURES.length);
    expect(rows.map((r) => r.id)).not.toContain("turn-off-warden");
    const trail = rows.find((r) => r.id === "org-trail");
    expect(trail?.title).toBe(ADVISOR_FEATURES.find((f) => f.id === "org-trail")?.title);
  });
});

const agentFacts = (check: CheckId, organizationTrail?: boolean): string =>
  [
    JSON.stringify(`- check = ${check} - Which clause of the rule produced this finding`),
    ...(organizationTrail === undefined
      ? []
      : [JSON.stringify(`- organization_trail = ${organizationTrail} - Read from the trail record`)]),
  ].join("\n");

describe("Make Warden better from the last full scan", () => {
  type Row = DashboardInput["findings"][number];
  type Cluster = { account: string; region: string; name: string };
  const ONE: Cluster = {
    account: "123456789012",
    region: "us-east-1",
    name: "prod-eks",
  };
  // The scan's audit read comes back OK with no reason when a cluster's audit logging is off: it is never "on".
  const scan = (
    clusters: readonly Cluster[],
    open: readonly { check: CheckId; title: string; state?: Row["state"] }[],
  ): DashboardInput => {
    const base = dashboardInput();
    const row = base.findings[0] as Row;
    return {
      ...base,
      coverage: {
        ...base.coverage,
        organization: { role: "member", directory: "complete" },
        cluster_rows: clusters.map((c) => ({
          ...c,
          observation: "watched",
          observed_from_aws: true,
        })),
        receipts: clusters.map((c) => ({
          collector: "eks-audit",
          account: c.account,
          region: c.region,
          cluster: c.name,
          status: "OK",
        })),
      },
      findings: open.map((f, i) => ({
        ...row,
        fid: dashFid(900 + i),
        rule_id: "V-002",
        title: f.title,
        agent: agentFacts(f.check),
        state: f.state ?? "PERSISTING",
        // V-002 files both checks at high.
        severity: "high",
      })),
    };
  };
  const card = (html: string, id: string) => {
    const at = html.indexOf(`data-key="${id}"`);
    return at < 0 ? "" : html.slice(at, html.indexOf("</li>", at));
  };
  const page = async (board: DashboardInput) =>
    advisorSection({ ...(await new DemoScenario("quiet").snapshot()), features: [] }, board);
  const AUDIT_OFF = "EKS audit logging disabled";

  it("takes Off from the open finding that says so, linked, and Not checked where no open finding speaks", async () => {
    const html = await page(
      scan(
        [ONE],
        [
          { check: "org_trail", title: "No multi-region organization trail" },
          { check: "eks_audit_logging", title: AUDIT_OFF },
        ],
      ),
    );
    expect(card(html, "org-trail")).toContain(">Off<");
    expect(card(html, "org-trail")).toContain("No multi-region organization trail");
    expect(card(html, "eks-audit")).toContain(">Off<");
    expect(card(html, "eks-audit")).toContain(AUDIT_OFF);
    expect(card(html, "vpc-flow-logs")).toContain(">Not checked<");
    expect(html).not.toContain("already on");
    expect(html).toContain(PROACTIVE_WORDS.features_from_scan);
    expect(html).not.toContain(`>${PROACTIVE_WORDS.features_unchecked}</p>`);
  });

  it("never says On from a cluster's audit read: with no open finding the card stays Not checked", async () => {
    const html = await page(scan([ONE], []));
    expect(html.match(/>Not checked</g)).toHaveLength(1);
    expect(html).not.toContain("already on");
    expect(html).toContain(PROACTIVE_WORDS.features_unchecked);
  });

  it("a suppressed finding leaves the card Not checked, never gone among what is on", async () => {
    const html = await page(scan([ONE], [{ check: "eks_audit_logging", title: AUDIT_OFF, state: "SUPPRESSED" }]));
    expect(html.match(/>Not checked</g)).toHaveLength(1);
    expect(html).not.toContain("already on");
  });

  it("two clusters of one name in two accounts: one open finding is Off, none is Not checked, never On", async () => {
    const two = [ONE, { ...ONE, account: "210987654321" }];
    expect(card(await page(scan(two, [{ check: "eks_audit_logging", title: AUDIT_OFF }])), "eks-audit")).toContain(
      ">Off<",
    );
    const none = await page(scan(two, []));
    expect(none.match(/>Not checked</g)).toHaveLength(1);
    expect(none).not.toContain("already on");
  });
});

describe("Make Warden better states what the last full scan's open findings state, and only that", () => {
  type Row = DashboardInput["findings"][number];
  const ORG = "No multi-region organization trail";
  const AUDIT = "EKS audit logging disabled";
  const S3 = "S3 data events not recorded for a sensitive bucket";
  const GD_ABSENT = "GuardDuty detector absent in an enabled region";
  const GD_OFF = "GuardDuty detector disabled";
  const ORG_NOTE = "Organization trail requirement unobserved";
  const EKS_NOTE = "EKS control-plane logging unobserved";
  const CHECK_BY_TITLE: Readonly<Record<string, CheckId>> = {
    [ORG]: "org_trail",
    [AUDIT]: "eks_audit_logging",
    [S3]: "trail_data_events",
    [GD_ABSENT]: "gd_detector_absent",
    [GD_OFF]: "gd_disabled",
    [ORG_NOTE]: "org_trail_unobserved",
    [EKS_NOTE]: "eks_logging_unobserved",
    "GuardDuty protection feature disabled": "gd_feature_off",
  };
  // Each at the severity V-002 files it.
  const SEVERITY: Readonly<Record<string, Row["severity"]>> = {
    [ORG]: "high",
    [AUDIT]: "high",
    [S3]: "high",
    [GD_ABSENT]: "critical",
    [GD_OFF]: "critical",
    [ORG_NOTE]: "high",
    [EKS_NOTE]: "high",
  };
  const board = (rows: readonly { title: string; state: Row["state"]; check?: CheckId }[]): DashboardInput => {
    const base = dashboardInput();
    const row = base.findings[0] as Row;
    // Without the scan's DescribeCluster read, so only the findings decide.
    const receipts = base.coverage.receipts.filter((r) => r.collector !== "eks");
    return {
      ...base,
      coverage: { ...base.coverage, organization: { role: "member", directory: "complete" }, receipts },
      findings: rows.map((f, i) => {
        const ch = f.check ?? CHECK_BY_TITLE[f.title];
        return {
          ...row,
          fid: dashFid(950 + i),
          rule_id: "V-002",
          title: f.title,
          ...(ch === undefined ? {} : { agent: agentFacts(ch) }),
          state: f.state,
          severity: SEVERITY[f.title] ?? "medium",
        };
      }),
    };
  };
  const card = (html: string, id: string) => {
    const at = html.indexOf(`data-key="${id}"`);
    return at < 0 ? "" : html.slice(at, html.indexOf("</li>", at));
  };
  const page = async (b: DashboardInput) =>
    advisorSection({ ...(await new DemoScenario("quiet").snapshot()), features: [] }, b);
  const notOn = (html: string) => {
    expect(html).not.toContain(">On<");
    expect(html).not.toContain("already on");
  };

  it("a first scan's open finding (baseline) says Off, linked, as a later scan's does", async () => {
    const html = await page(
      board([
        { title: ORG, state: "BASELINE" },
        { title: AUDIT, state: "BASELINE" },
      ]),
    );
    expect(card(html, "org-trail")).toContain(">Off<");
    expect(card(html, "org-trail")).toContain(
      `${PROACTIVE_WORDS.feature_finding}: <a href="/${dashFid(950)}">${ORG}</a>`,
    );
    expect(card(html, "eks-audit")).toContain(">Off<");
    expect(html).toContain(PROACTIVE_WORDS.features_from_scan);
  });

  it("a fixed, suppressed, unobserved or shadow finding states nothing: never On, never Off", async () => {
    for (const state of ["RESOLVED", "SUPPRESSED", "UNOBSERVED", "SHADOW"] as const) {
      const html = await page(
        board([
          { title: ORG, state },
          { title: AUDIT, state },
        ]),
      );
      expect(html.match(/>Not checked</g), state).toHaveLength(1);
      expect(card(html, "org-trail"), state).not.toContain(ORG);
      notOn(html);
      expect(html, state).toContain(PROACTIVE_WORDS.features_unchecked);
    }
  });

  it("the scan's own notes, filed unobserved, leave the cards Not checked beside a fixed finding", async () => {
    const html = await page(
      board([
        { title: ORG, state: "RESOLVED" },
        { title: ORG_NOTE, state: "UNOBSERVED" },
        { title: AUDIT, state: "RESOLVED" },
        { title: EKS_NOTE, state: "UNOBSERVED" },
      ]),
    );
    expect(html.match(/>Not checked</g)).toHaveLength(1);
    notOn(html);
  });

  it("one cluster's open finding is Off beside another's fixed, suppressed or unobserved one", async () => {
    for (const state of ["RESOLVED", "SUPPRESSED", "UNOBSERVED"] as const) {
      const html = await page(
        board([
          { title: AUDIT, state },
          { title: AUDIT, state: "PERSISTING" },
        ]),
      );
      expect(card(html, "eks-audit"), state).toContain(">Off<");
      expect(card(html, "eks-audit"), state).toContain(`href="/${dashFid(951)}"`);
    }
  });

  it("a finding about one bucket or one region stays Not checked and is shown as what the scan found", async () => {
    const html = await page(
      board([
        { title: S3, state: "BASELINE" },
        { title: GD_ABSENT, state: "BASELINE" },
      ]),
    );
    expect(card(html, "data-events")).toContain(
      `${PROACTIVE_WORDS.feature_fact}: <a href="/${dashFid(950)}">${S3}</a>`,
    );
    expect(card(html, "guardduty-runtime")).toContain(
      `${PROACTIVE_WORDS.feature_fact}: <a href="/${dashFid(951)}">${GD_ABSENT}</a>`,
    );
    // Nothing is decided, so the lead says every card is Not checked.
    expect(html).toContain(PROACTIVE_WORDS.features_unchecked);
    const twins = await page(
      board([
        { title: S3, state: "SUPPRESSED" },
        { title: GD_OFF, state: "UNOBSERVED" },
      ]),
    );
    expect(card(twins, "data-events")).not.toContain(S3);
    expect(card(twins, "guardduty-runtime")).not.toContain(GD_OFF);
    // V-002's protection-feature finding also links on guardduty-runtime.
    const featureTitle = "GuardDuty protection feature disabled";
    const featureHtml = await page(board([{ title: featureTitle, state: "BASELINE" }]));
    expect(card(featureHtml, "guardduty-runtime")).toContain(
      `${PROACTIVE_WORDS.feature_fact}: <a href="/${dashFid(950)}">${featureTitle}</a>`,
    );
  });

  it("a card nothing decides stays Not checked, and the lead says so only of those", async () => {
    const html = await page(board([{ title: ORG, state: "BASELINE" }]));
    for (const id of ["bedrock-access", "recon-rule", "cost-tag", "vpc-flow-logs", "data-events", "eks-audit"]) {
      expect(card(html, id)).toContain(">Not checked<");
    }
    expect(html).toContain(PROACTIVE_WORDS.features_from_scan);
    expect(html).not.toContain(`>${PROACTIVE_WORDS.features_unchecked}</p>`);
  });
});

describe("Make Warden better says On where the last full scan read the setting completely and found nothing", () => {
  type Row = DashboardInput["findings"][number];
  type Receipt = DashboardInput["coverage"]["receipts"][number];
  const ACCT = "123456789012";
  const READS: Receipt[] = [
    {
      collector: "eks",
      account: ACCT,
      region: "us-east-1",
      cluster: "prod-eks",
      status: "OK",
    },
    { collector: "orgs", account: ACCT, status: "OK" },
    {
      collector: "cloudtrail-posture",
      account: ACCT,
      region: "us-east-1",
      status: "OK",
    },
  ];
  const CHECK_OF: Readonly<Record<string, CheckId>> = {
    "EKS audit logging disabled": "eks_audit_logging",
    "EKS control-plane logging unobserved": "eks_logging_unobserved",
    "Multi-region trail coverage unobserved": "trail_coverage_unobserved",
    "Organization trail requirement unobserved": "org_trail_unobserved",
    "CloudTrail trail not logging": "trail_logging",
  };
  const board = (
    over: {
      receipts?: Receipt[];
      clusters?: [number, number];
      role?: "management" | "member" | "none";
    } = {},
    rows: readonly {
      title: string;
      state: Row["state"];
      check?: CheckId;
      organizationTrail?: boolean;
      rule_id?: string;
    }[] = [],
  ): DashboardInput => {
    const base = dashboardInput();
    const row = base.findings[0] as Row;
    return {
      ...base,
      coverage: {
        ...base.coverage,
        organization: { role: over.role ?? "member", directory: "complete" },
        clusters: over.clusters ?? [1, 1],
        receipts: over.receipts ?? READS,
      },
      findings: rows.map((f, i) => {
        const ch = f.check ?? CHECK_OF[f.title];
        return {
          ...row,
          fid: dashFid(970 + i),
          rule_id: f.rule_id ?? "V-002",
          title: f.title,
          ...(ch === undefined ? {} : { agent: agentFacts(ch, f.organizationTrail) }),
          state: f.state,
        };
      }),
    };
  };
  const page = async (b: DashboardInput) =>
    advisorSection({ ...(await new DemoScenario("quiet").snapshot()), features: [] }, b);
  const shown = (html: string, id: string) => html.includes(`data-key="${id}"`);

  it("a complete trail, organization and cluster read with no finding is On, counted among what is on", async () => {
    const html = await page(board());
    expect(shown(html, "org-trail")).toBe(false);
    expect(shown(html, "eks-audit")).toBe(false);
    expect(html).toContain("2 already on.");
    expect(html).toContain(PROACTIVE_WORDS.features_from_scan);
    // A finding fixed today was read again and found fixed.
    const fixed = await page(board({}, [{ title: "EKS audit logging disabled", state: "RESOLVED" }]));
    expect(fixed).toContain("2 already on.");
  });

  it("an organization trail read complete but stopped is Off, linked to the stop, and not counted on", async () => {
    // Run V-002 itself with a multi-region org trail present and IsLogging false, reads complete.
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          evidence: [
            organizationRecord(),
            trailRecord(h("org-trail"), { organization: true, multi_region: true, logging: false }),
          ],
          receipts: healthyReceipts(),
        }),
      ),
    );
    const v002Findings = V002.evaluate(ctx);
    const stoppedFinding = v002Findings.find((f) => f.facts.check === "trail_logging");
    expect(stoppedFinding).toBeDefined();
    expect(stoppedFinding?.facts.organization_trail).toBe(true);
    expect(v002Findings.some((f) => f.facts.check === "org_trail")).toBe(false);

    const b = board({}, [
      {
        title: stoppedFinding?.title ?? "",
        state: "NEW",
        check: "trail_logging",
        organizationTrail: Boolean(stoppedFinding?.facts.organization_trail),
      },
    ]);
    expect(boardFeatureStates(b).get("org-trail")?.state).toBe("off");
    const html = await page(b);
    const at = html.indexOf('data-key="org-trail"');
    const card = html.slice(at, html.indexOf("</li>", at));
    expect(card).toContain(">Off<");
    expect(card).toContain(`<a href="/${dashFid(970)}">${stoppedFinding?.title}</a>`);
    expect(html).toContain("1 already on.");
    expect(html).not.toContain("Every feature Warden can use is on.");
    // Even with every other feature observed on, a stopped org trail keeps "Every feature Warden can use is on." off.
    const allOthersOn = advisorSection(
      {
        ...(await new DemoScenario("quiet").snapshot()),
        features: ADVISOR_FEATURES.filter((f) => f.id !== "org-trail").map((f) => ({
          feature_id: f.id,
          title: f.title,
          state: "on" as const,
          adds: f.adds,
          usd_month: null,
          price_basis: f.price,
          how: f.enable,
        })),
      },
      b,
    );
    expect(allOthersOn).not.toContain("Every feature Warden can use is on.");
    expect(allOthersOn).toContain('data-key="org-trail"');
    // A trail whose logging status was not read is not On either.
    const unread = await page(
      board({}, [
        {
          title: "Multi-region trail coverage unobserved",
          state: "UNOBSERVED",
        },
      ]),
    );
    expect(unread).toContain("1 already on.");
  });

  it("shows On when a healthy logging organization trail coexists with a stopped account-level trail", async () => {
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          evidence: [
            organizationRecord(),
            trailRecord(h("org-trail"), { organization: true, multi_region: true, logging: true }),
            trailRecord(h("acct-trail"), {
              arn_h: TRAIL2_ARN_H,
              organization: false,
              multi_region: true,
              logging: false,
            }),
          ],
          receipts: healthyReceipts(),
        }),
      ),
    );
    const v002Findings = V002.evaluate(ctx);
    const acctStop = v002Findings.find((f) => f.facts.check === "trail_logging");
    expect(acctStop?.facts.organization_trail).toBe(false);
    expect(v002Findings.some((f) => f.facts.check === "org_trail")).toBe(false);

    const b = board({}, [
      {
        title: acctStop?.title ?? "",
        state: "NEW",
        check: "trail_logging",
        organizationTrail: false,
      },
    ]);
    expect(boardFeatureStates(b).get("org-trail")).toEqual({ state: "on" });
    expect(
      boardFeatureStates({ ...b, findings: b.findings.map((f) => ({ ...f, agent: "" })) }, [
        { finding_id: dashFid(970), rule_id: "V-002", facts: acctStop?.facts ?? {} },
      ]).get("org-trail"),
    ).toEqual({ state: "on" });
    const html = await page(b);
    expect(shown(html, "org-trail")).toBe(false);
    expect(html).toContain("2 already on.");
  });

  it("never shows org-trail Off on a standalone account (organization.role none) even with a stopped trail", async () => {
    const b = board({ role: "none" }, [
      { title: "CloudTrail trail not logging", state: "NEW", check: "trail_logging", organizationTrail: false },
      { title: "CloudTrail trail not logging", state: "NEW", check: "trail_logging", organizationTrail: true },
    ]);
    expect(boardFeatureStates(b).get("org-trail")).toBeUndefined();
    const html = await page(b);
    const at = html.indexOf('data-key="org-trail"');
    const card = html.slice(at, html.indexOf("</li>", at));
    expect(card).toContain(">Not checked<");
    expect(card).not.toContain(">Off<");
  });

  it("matches on f.rule_id === V-002 and check ids so changing AUDIT_CHECKS titles or other rules' titles does not change the advisor", () => {
    const checks: Record<CheckId, { title: string }> = AUDIT_CHECKS;
    const saved = {
      orgTitle: checks.org_trail.title,
      log: checks.trail_logging.title,
      eks: checks.eks_audit_logging.title,
      s3: checks.trail_data_events.title,
    };
    try {
      checks.org_trail.title = "Custom renamed org trail check";
      checks.trail_logging.title = "Custom renamed trail logging check";
      checks.eks_audit_logging.title = "Custom renamed eks audit check";
      checks.trail_data_events.title = "Custom renamed s3 data events check";

      const b = board({}, [
        { title: checks.org_trail.title, state: "NEW", check: "org_trail" },
        { title: checks.eks_audit_logging.title, state: "NEW", check: "eks_audit_logging" },
        { title: checks.trail_data_events.title, state: "NEW", check: "trail_data_events" },
      ]);
      const states = boardFeatureStates(b);
      expect(states.get("org-trail")?.state).toBe("off");
      expect(states.get("eks-audit")?.state).toBe("off");
      expect(states.get("data-events")).toEqual({
        state: "unknown",
        finding: { fid: dashFid(972), title: "Custom renamed s3 data events check" },
      });

      // A non-V-002 finding with the original V-002 title and check is ignored.
      const nonV002 = board({}, [{ title: saved.orgTitle, state: "NEW", check: "org_trail", rule_id: "V-015" }]);
      expect(boardFeatureStates(nonV002).get("org-trail")).toEqual({ state: "on" });
    } finally {
      checks.org_trail.title = saved.orgTitle;
      checks.trail_logging.title = saved.log;
      checks.eks_audit_logging.title = saved.eks;
      checks.trail_data_events.title = saved.s3;
    }
  });

  it("an incomplete read, a finding in any state but fixed, no cluster or no organization is never On", async () => {
    const partial = READS.map((r) => (r.collector === "eks" ? { ...r, status: "PARTIAL", reason: "Throttled" } : r));
    const cases: DashboardInput[] = [
      board({ receipts: partial }),
      board({
        receipts: READS.filter((r) => r.collector !== "cloudtrail-posture"),
      }),
      board({ clusters: [0, 0], role: "none" }),
      board({}, [{ title: "EKS control-plane logging unobserved", state: "UNOBSERVED" }]),
      board({}, [{ title: "EKS audit logging disabled", state: "SUPPRESSED" }]),
      board({}, [
        {
          title: "Organization trail requirement unobserved",
          state: "UNOBSERVED",
        },
      ]),
    ];
    const on = [];
    for (const b of cases) on.push((await page(b)).match(/(\d) already on\./)?.[1] ?? "0");
    expect(on).toEqual(["1", "1", "0", "1", "1", "1"]);
  });
});

describe("what decides each row", () => {
  it("names, for every improvement, the scan verdict or read behind its state, or that none reads it", async () => {
    for (const f of ADVISOR_FEATURES) expect(f.basis, f.id).toMatch(/^(The scan |No scan check )/);
    const costTag = ADVISOR_FEATURES.find((f) => f.id === "cost-tag");
    expect(costTag?.basis).not.toMatch(/Footprint|billed cost/i);
    const html = advisorSection({ ...(await new DemoScenario("quiet").snapshot()), features: [] }, null);
    for (const f of ADVISOR_FEATURES.filter((x) => x.id !== "bedrock-access")) {
      expect(html).toContain(`data-basis>${f.basis.replaceAll("'", "&#39;")}</p>`);
    }
  });

  it("derives guardduty-runtime from complete guardduty reads and recon-rule from signed policy", () => {
    const base = dashboardInput();
    const cleanGd: DashboardInput = {
      ...base,
      coverage: {
        ...base.coverage,
        receipts: [
          ...base.coverage.receipts.filter((r) => r.collector !== "guardduty"),
          { collector: "guardduty", account: "123456789012", region: "us-east-1", status: "OK" },
        ],
      },
      findings: [],
    };
    const fold = {
      install_records: {
        params: [
          { stack: "hub", name: "ReconEnabled", shown: "no", value_sha256: "0".repeat(64), by: null, until_ms: null },
        ],
      },
    } as never;
    const states = boardFeatureStates(cleanGd, null, fold);
    expect(states.get("guardduty-runtime")?.state).toBe("on");
    expect(states.get("recon-rule")?.state).toBe("off");
  });
});
