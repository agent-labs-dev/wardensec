import { describe, expect, it } from "vitest";
import { admitValue, withFindingHasher } from "../../fieldpolicy/finding-value.js";
import { type Finding, Finding as FindingSchema, findingIdFor, fingerprintFor, sevRank } from "../../model/index.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { laneFlooded } from "../../selfcheck/lane.js";
import {
  ACCOUNT,
  baseInput,
  CLUSTER,
  control,
  findingFrom,
  OTHER_ACCOUNT,
  plannedReceipts,
  REGION,
  receipt,
} from "../__fixtures__/estate.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import {
  ADVISORIES_STALE_CAUSES,
  BASELINE_UNVERIFIED_REASONS,
  CLUSTER_WATCHED_FROM_AWS,
  CRD_GROUPS_AGGREGATE,
  SELF_CODES,
} from "../selfcodes.js";
import { EVENT_READ_STARVED_SUBJECT, eventReadSignals, V025 } from "./V-025.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ receipts: plannedReceipts(), ...input })));
  const out = withFindingHasher(keyedHasher(), () => runEngine([V025], ctx, "meta"));
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

describe("V-025 coverage & self-integrity", () => {
  it("is silent on a healthy estate", () => {
    expect(run()).toEqual([]);
  });

  it("grades receipts: FAILED/SUSPECT_ZERO high, unexpected PARTIAL medium, expected caps low, unexpected skips low", () => {
    const findings = run({
      receipts: [
        ...plannedReceipts().filter((r) => !["kms", "s3", "cloudtrail-events", "k8s", "ec2"].includes(r.collector)),
        receipt("kms", { status: "FAILED", reason: "AccessDenied", expected_actions_denied: ["kms:ListKeys"] }),
        receipt("s3", { status: "SUSPECT_ZERO", reason: "ControlFailed" }),
        receipt("cloudtrail-events", { status: "PARTIAL", reason: "HighVolumeSkipped" }),
        receipt("ec2", { status: "PARTIAL", reason: "DeliveryLag" }),
        receipt("k8s", { cluster: CLUSTER, status: "SKIPPED", reason: "ReadFailed" }),
      ],
    });
    const by = (collector: string, code = "COVERAGE_GAP") =>
      findings.find((f) => f.facts.collector === collector && f.facts.code === code)?.severity.assigned;
    expect(by("kms")).toBe("high");
    expect(by("s3")).toBe("high");
    expect(by("cloudtrail-events")).toBe("low");
    expect(by("k8s")).toBe("low");
    expect(by("ec2", "DELIVERY_LAG")).toBe("medium");
    expect(by("kms", "EXPECTED_PERMISSION_MISSING")).toBe("high");
    expect(findings.find((f) => f.facts.collector === "kms")?.region).toBe(REGION);
    expect(findings.find((f) => f.facts.collector === "k8s")?.cluster).toBe(CLUSTER);
  });

  it("files no EXPECTED_PERMISSION_MISSING for a denial the estate's layers refuse: the gap stands, the allow set is not short", () => {
    // paginate.ts names no action for an SCP, VPC endpoint or resource-policy denial (outsideAllowSet); the
    // receipt carries the cause on its error and nothing for R-14 to widen.
    const findings = run({
      receipts: [
        ...plannedReceipts().filter((r) => r.collector !== "rds"),
        {
          ...receipt("rds", { status: "FAILED", reason: "AccessDenied", expected_actions_denied: [] }),
          errors: [{ api: "rds:DescribeDBInstances", code: "AccessDeniedException", count: 1, cause: "ScpDeny" }],
        },
      ],
    });
    const rds = findings.filter((f) => f.facts.collector === "rds");
    expect(rds.map((f) => f.facts.code)).toEqual(["COVERAGE_GAP"]);
    expect(rds[0]?.severity.assigned).toBe("high");
  });

  // The receipt and the manifest carry an expected skip; a board entry for it names nothing an operator can fix.
  // An exclusion written down in the register is such a skip; a cluster nobody read is not (covered below).
  it("files nothing for a skip the install's shape guarantees, and still a HIGH gap for a planned cluster with no receipt", () => {
    const others = ["cluster-b", "cluster-c", "cluster-d", "cluster-e"];
    const clusters = [
      { account: ACCOUNT, region: REGION, name: CLUSTER, resident: true },
      ...others.map((name) => ({
        account: ACCOUNT,
        region: REGION,
        name,
        resident: false,
        observation: "excluded" as const,
      })),
    ];
    const skips = others.flatMap((name) => [
      receipt("k8s", { cluster: name, status: "SKIPPED", reason: "ByPolicy" }),
      receipt("eks-audit", { cluster: name, status: "SKIPPED", reason: "ByPolicy" }),
    ]);
    const expected = [
      ...plannedReceipts().filter((r) => r.collector !== "orgs"),
      ...skips,
      receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" }),
      receipt("ec2", { region: "eu-west-1", status: "SKIPPED", reason: "ByPolicy" }),
    ];
    expect(run({ clusters, receipts: expected })).toEqual([]);
    // Empty is still not zero: a planned cluster whose receipt never arrived is a gap, whatever the others say.
    const absent = run({
      clusters,
      receipts: [...plannedReceipts(), ...skips.filter((r) => !(r.collector === "k8s" && r.cluster === "cluster-b"))],
    });
    expect(absent).toHaveLength(1);
    expect(absent[0]).toMatchObject({ cluster: "cluster-b", facts: { code: "COVERAGE_GAP", status: "ABSENT" } });
    expect(absent[0]?.severity.assigned).toBe("high");
  });

  // The three clusters this Warden does not run in are counted, named and
  // on the board — one COVERAGE_GAP each, at `low`, which is board-and-ratios and not the Slack channel. This is
  // the line that would read "files nothing"; three named low rows is the whole point of the register.
  it("files one named low gap per cluster Warden does not run inside, and never one for the home cluster", () => {
    const others = ["batch", "reports", "web"];
    const clusters = [
      { account: ACCOUNT, region: REGION, name: CLUSTER, resident: true, observation: "resident" as const },
      ...others.map((name) => ({
        account: ACCOUNT,
        region: "eu-central-1" as const,
        name,
        resident: false,
        observation: "aws" as const,
      })),
    ];
    const findings = run({
      clusters,
      receipts: [
        ...plannedReceipts(),
        ...others.map((name) => receipt("k8s", { cluster: name, status: "SKIPPED", reason: "NoInClusterReader" })),
        ...others.map((name) => receipt("eks-audit", { cluster: name })),
      ],
    });
    expect(findings.map((f) => f.cluster).sort()).toEqual([...others].sort());
    expect([...new Set(findings.map((f) => f.severity.assigned))]).toEqual(["low"]);
    for (const f of findings) {
      expect(f.facts).toMatchObject({ code: "COVERAGE_GAP", collector: "k8s", reason: "NoInClusterReader" });
      // By design, not a collector that broke: the title says which, and it is one the rule declares.
      expect(f.title).toBe("Cluster watched from AWS only: Warden does not run inside it");
      expect(V025.titles).toContain(f.title);
    }
  });

  // The title changed and the identity did not. The fingerprint is (code, account, scope, subject) and carries no
  // title, so an entry filed as "Coverage gap: collector receipt not OK" before this build is the same entry after
  // it: no RESOLVED for the old words, no NEW for the new ones, and a suppression written against it still matches.
  it("keeps the identity of a cluster watched from AWS only: same fingerprint and finding id as under the old title", () => {
    const clusters = [
      { account: ACCOUNT, region: REGION, name: CLUSTER, resident: true, observation: "resident" as const },
      { account: ACCOUNT, region: REGION, name: "batch", resident: false, observation: "aws" as const },
    ];
    const gap = (reason: "NoInClusterReader" | "ReadFailed") => {
      const found = run({
        clusters,
        receipts: [
          ...plannedReceipts(),
          receipt("k8s", { cluster: "batch", status: "SKIPPED", reason }),
          receipt("eks-audit", { cluster: "batch" }),
        ],
      });
      expect(found).toHaveLength(1);
      const f = found[0];
      if (f === undefined) throw new Error("fixture");
      return f;
    };
    const watched = gap("NoInClusterReader");
    // The same receipt under any other reason is the code's own title: the inputs the fingerprint is built from.
    const generic = gap("ReadFailed");
    expect(generic.title).toBe(SELF_CODES.COVERAGE_GAP.title);
    expect(watched.title).toBe(CLUSTER_WATCHED_FROM_AWS.title);
    expect(watched.fingerprint).toBe(generic.fingerprint);
    expect(watched.finding_id).toBe(generic.finding_id);
    // And it is exactly what this rule has always hashed for a k8s receipt on that cluster.
    const expected = fingerprintFor("V-025", 1, ["COVERAGE_GAP", ACCOUNT, "batch", "k8s"]);
    expect(watched.fingerprint).toBe(expected);
    expect(watched.finding_id).toBe(findingIdFor(expected));
    expect(V025.fingerprint(watched)).toBe(expected);
    expect(watched.severity.assigned).toBe("low");
  });

  it("keeps the code's own title for every other receipt that is not OK, the home cluster's failed read included", () => {
    const findings = run({
      receipts: [
        ...plannedReceipts().filter((r) => r.collector !== "k8s"),
        receipt("k8s", { cluster: CLUSTER, status: "FAILED", reason: "NoInClusterReader" }),
      ],
    });
    expect(findings.map((f) => f.title)).toEqual([SELF_CODES.COVERAGE_GAP.title]);
  });

  // A key policy refusing everyone is a declared gap on an OK receipt: one counted coverage line, never a
  // finding a day. The reason stays graded low for a collector that cannot count what refused it.
  it("files nothing for an OK receipt with a declared gap; a genuine PARTIAL(ResourcePolicy) stays low", () => {
    const gap = { code: "KeyPolicyRefusedRead", subject: "keys", counted: 2, total: 9, members_hash: "f".repeat(64) };
    const others = plannedReceipts().filter((r) => r.collector !== "kms");
    expect(run({ receipts: [...others, { ...receipt("kms"), declared: [gap] }] })).toEqual([]);
    const findings = run({ receipts: [...others, receipt("kms", { status: "PARTIAL", reason: "ResourcePolicy" })] });
    expect(findings.map((f) => [f.facts.code, f.severity.assigned])).toEqual([["COVERAGE_GAP", "low"]]);
  });

  // One fact, one finding. The control's own FAIL is the finding; a COVERAGE_GAP beside it counts the same
  // unverified footprint twice, which would double every such self-finding.
  it("files no coverage gap for a receipt whose only defect is an unverified footprint", () => {
    const findings = run({
      receipts: [
        ...plannedReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", {
          status: "PARTIAL",
          reason: "FootprintUnverified",
          controls: [control("C1", "FAIL")],
        }),
      ],
    });
    expect(findings.filter((f) => f.facts.code === "COVERAGE_GAP")).toEqual([]);
    expect(findings.map((f) => f.facts.code)).toContain("CONTROL_FAILED");
    // C1b's FAIL is the same shape: the control's own finding, and no gap line for the receipt it marked.
    const quiet = run({
      receipts: [
        ...plannedReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", {
          status: "PARTIAL",
          reason: "WriteStreamQuiet",
          controls: [control("C1b", "FAIL")],
        }),
      ],
    });
    expect(quiet.map((f) => [f.facts.code, f.facts.subject])).toEqual([["CONTROL_FAILED", "C1b"]]);
  });

  it("reports every planned scope with no receipt as a gap (empty is not zero)", () => {
    const findings = run({ receipts: [], regions_by_account: { [ACCOUNT]: [REGION, "eu-west-1"] } });
    const gaps = findings.filter((f) => f.facts.status === "ABSENT");
    expect(gaps.map((f) => f.facts.collector)).toContain("iam");
    expect(gaps.map((f) => f.facts.collector)).toContain("orgs");
    // A regional collector's absent cells are one finding per account, the regions in the facts and on the note.
    const ec2 = gaps.filter((f) => f.facts.collector === "ec2");
    expect(ec2).toHaveLength(1);
    expect(ec2[0]?.region).toBeUndefined();
    expect(ec2[0]?.facts).toEqual({
      code: "COVERAGE_GAP",
      subject: "ec2",
      collector: "ec2",
      status: "ABSENT",
      regions_absent: 2,
      regions_planned: 2,
      absent_us_east_1: true,
      absent_eu_west_1: true,
    });
    expect(ec2[0]?.coverage_note).toBe("no ec2 receipt in 2 of 2 regions: us-east-1, eu-west-1");
    expect(gaps.find((f) => f.facts.collector === "k8s")?.cluster).toBe(CLUSTER);
    // The s3 slice runs once per account at the home region: one gap per account, never one per region.
    const s3 = gaps.filter((f) => f.facts.collector === "s3");
    expect(s3).toHaveLength(1);
    expect(s3[0]?.account).toBe(ACCOUNT);
    expect(s3[0]?.region).toBeUndefined();
    expect(gaps.every((f) => f.severity.assigned === "high")).toBe(true);
  });

  it("aggregates a regional collector's absent cells per account: bounded count, stable identity, capped note", () => {
    const regions = [REGION, "eu-west-1", "eu-central-1"];
    const withEc2At = (region: string) =>
      run({
        receipts: [...plannedReceipts().filter((r) => r.collector !== "ec2"), receipt("ec2", { region })],
        regions_by_account: { [ACCOUNT]: regions },
      }).filter((f) => f.facts.collector === "ec2" && f.facts.status === "ABSENT");
    const [gap] = withEc2At(REGION);
    expect(gap).toMatchObject({
      account: ACCOUNT,
      severity: { assigned: "high" },
      facts: { regions_absent: 2, regions_planned: 3, absent_eu_west_1: true, absent_eu_central_1: true },
      coverage_note: "no ec2 receipt in 2 of 3 regions: eu-west-1, eu-central-1",
    });
    expect(gap?.facts.absent_us_east_1).toBeUndefined();
    // The absent set moved; the finding did not (no region in the fingerprint), so the board carries one entry.
    const [moved] = withEc2At("eu-west-1");
    expect(moved?.finding_id).toBe(gap?.finding_id);
    expect(moved?.facts).toMatchObject({ absent_us_east_1: true, absent_eu_central_1: true });

    // A run with no receipt at all yields one gap per (collector, account) whatever the region count.
    const many = Array.from({ length: 8 }, (_, i) => `eu-west-${i + 1}`);
    const gaps = run({
      receipts: [],
      regions_by_account: { [ACCOUNT]: many, [OTHER_ACCOUNT]: many },
    }).filter((f) => f.facts.status === "ABSENT");
    // 20 regional collectors x 2 accounts (the 13 the run plans since are in the table), iam, s3 and account-contacts
    // per account, orgs once, k8s and eks-audit per cluster.
    expect(gaps).toHaveLength(20 * 2 + 2 + 2 + 2 + 1 + 2);
    expect(gaps.filter((f) => f.region !== undefined && f.region !== "global")).toEqual([]);
    const kms = gaps.find((f) => f.facts.collector === "kms" && f.account === OTHER_ACCOUNT);
    expect(kms?.facts.regions_absent).toBe(8);
    expect(kms?.coverage_note).toBe(
      "no kms receipt in 8 of 8 regions: eu-west-1, eu-west-2, eu-west-3, eu-west-4, eu-west-5, eu-west-6 (+2 more)",
    );
  });

  it("an s3 receipt at any region of the account satisfies the account-level expectation", () => {
    const findings = run({
      receipts: [...plannedReceipts().filter((r) => r.collector !== "s3"), receipt("s3", { region: "eu-west-1" })],
      regions_by_account: { [ACCOUNT]: [REGION, "eu-west-1"] },
    });
    expect(findings.filter((f) => f.facts.collector === "s3")).toEqual([]);
  });

  it("reports failed controls, C7 as provisional coverage, C1b at medium, and ignores NA", () => {
    const findings = run({
      receipts: [
        receipt("iam", { controls: [control("C3", "FAIL"), control("C2", "NA"), control("C7", "FAIL")] }),
        receipt("cloudtrail-events", { controls: [control("C1b", "FAIL", { account: ACCOUNT, region: REGION })] }),
        ...plannedReceipts().filter((r) => r.collector !== "iam" && r.collector !== "cloudtrail-events"),
      ],
    });
    expect(findings.find((f) => f.facts.control === "C3")).toMatchObject({
      severity: { assigned: "high" },
      facts: { code: "CONTROL_FAILED" },
    });
    expect(findings.find((f) => f.facts.control === "C1b")?.severity.assigned).toBe("medium");
    expect(findings.find((f) => f.facts.control === "C7")?.facts.code).toBe("COVERAGE_PROVISIONAL");
    expect(findings.find((f) => f.facts.control === "C2")).toBeUndefined();
  });

  // The planner does not plan a literal-named k8s cell when the home cluster cannot be resolved.
  // The issue it files instead has to be loud, or deleting the fallback would trade a mis-keyed run for a quiet one.
  it("grades an unresolved home cluster HIGH, under the k8s subject", () => {
    const findings = run({
      self: { signals: [{ code: "COVERAGE_GAP", account: ACCOUNT, subject: "k8s", facts: { resident: false } }] },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: { assigned: "high" },
      facts: { code: "COVERAGE_GAP", subject: "k8s", resident: false },
    });
  });

  it("turns self-check signals into pinned findings and drops boot-fatal codes", () => {
    const findings = run({
      self: {
        signals: [
          { code: "SELF_DRIFT", account: ACCOUNT, region: REGION, subject: "vap" },
          { code: "CRD_GROUPS_UNREADABLE", account: ACCOUNT, cluster: CLUSTER, subject: "group-a" },
          {
            code: "CRD_GROUPS_UNREADABLE",
            account: ACCOUNT,
            cluster: CLUSTER,
            subject: "group-b",
            security_relevant: true,
          },
          { code: "ADMISSION_MANAGERS_UNSET", account: ACCOUNT },
          { code: "IDENTITY_MODE_IRSA", account: ACCOUNT },
        ],
      },
    });
    const drift = findingFrom(findings, "SELF_DRIFT");
    expect(drift).toMatchObject({
      severity: { floor: "critical", ceiling: "critical", assigned: "critical" },
      mode: "meta",
    });
    expect(drift?.title).toBe(SELF_CODES.SELF_DRIFT.title);
    const crd = findings
      .filter((f) => f.facts.code === "CRD_GROUPS_UNREADABLE")
      .map((f) => f.severity.assigned)
      .sort();
    expect(crd).toEqual(["high", "info"]);
    expect(findingFrom(findings, "ADMISSION_MANAGERS_UNSET")).toBeUndefined();
    expect(findingFrom(findings, "IDENTITY_MODE_IRSA")?.severity.assigned).toBe("high");
  });

  // model trouble is a low line, and medium once it has stood three consecutive runs. The count rides the finding's own
  // facts from the chained board, so a run that saw the model again starts it over.
  it("grades LLM_UNAVAILABLE low, then medium on the third consecutive run, and restarts after a resolved run", () => {
    const signal = { code: "LLM_UNAVAILABLE", account: ACCOUNT, subject: "model" } as const;
    const once = (baseline: Finding[]) =>
      findingFrom(run({ self: { signals: [signal] }, history: { baseline, resolved: [] } }), "LLM_UNAVAILABLE");
    const first = once([]);
    expect(first).toMatchObject({ severity: { assigned: "low" }, facts: { streak: 1 } });
    const second = once([first as Finding]);
    expect(second).toMatchObject({ severity: { assigned: "low" }, facts: { streak: 2 } });
    expect(second?.fingerprint).toBe(first?.fingerprint);
    const third = once([second as Finding]);
    expect(third).toMatchObject({ severity: { assigned: "medium" }, facts: { streak: 3 } });
    expect(once([third as Finding])).toMatchObject({ severity: { assigned: "medium" }, facts: { streak: 4 } });
    // A run that had the model back resolved the line: the next outage is the first again.
    const resolved = { ...(third as Finding), state: "RESOLVED" as const, resolved_at: (third as Finding).last_seen };
    expect(once([resolved])).toMatchObject({ severity: { assigned: "low" }, facts: { streak: 1 } });
    // A streak the board cannot vouch for counts as one run before this one.
    const odd = { ...(second as Finding), facts: { ...(second as Finding).facts, streak: "many" } };
    expect(once([odd])).toMatchObject({ facts: { streak: 2 } });
    expect(SELF_CODES.LLM_UNAVAILABLE.band).toEqual(["low", "medium"]);
  });

  // starve is medium, high when it stands on two consecutive runs for one account-region, critical when tamper did not
  // drain; never folded into the receipt's PARTIAL line.
  it("grades EVENT_READ_STARVED medium, high on the second consecutive run, critical when tamper is undrained", () => {
    const starved = (tamper: boolean) =>
      eventReadSignals(ACCOUNT, REGION, {
        starved: { names: 3, slices: tamper ? ["tamper"] : ["rest"], throttles: 4, tamper },
        flooded: [],
      });
    const once = (signals: ReturnType<typeof starved>, baseline: Finding[]) =>
      findingFrom(run({ self: { signals }, history: { baseline, resolved: [] } }), "EVENT_READ_STARVED");
    const first = once(starved(false), []);
    expect(first).toMatchObject({
      region: REGION,
      severity: { assigned: "medium" },
      facts: { subject: EVENT_READ_STARVED_SUBJECT, fix: "trail_stream", names_starved: 3, consecutive_runs: 1 },
    });
    const second = once(starved(false), [first as Finding]);
    expect(second).toMatchObject({ severity: { assigned: "high" }, facts: { consecutive_runs: 2 } });
    expect(second?.fingerprint).toBe(first?.fingerprint);
    const resolved = { ...(second as Finding), state: "RESOLVED" as const, resolved_at: (second as Finding).last_seen };
    expect(once(starved(false), [resolved])).toMatchObject({ severity: { assigned: "medium" } });
    expect(once(starved(true), [])).toMatchObject({ severity: { assigned: "critical" } });
    expect(SELF_CODES.EVENT_READ_STARVED).toMatchObject({ band: ["medium", "critical"], runbook: "R-14" });
  });

  it("grades EVENT_READ_FLOODED high for tamper, alert_cut, ember_probe and the org trail, medium otherwise", () => {
    const flood = (subject: string) => ({ subject, names: 1, top_name_rows: 200, top_principal_rows: 200 });
    const signals = eventReadSignals(ACCOUNT, REGION, {
      flooded: ["tamper", "alert_cut", "ember_probe", "org_trail", "identity"].map(flood),
    });
    const findings = run({ self: { signals } }).filter((f) => f.facts.code === "EVENT_READ_FLOODED");
    expect(Object.fromEntries(findings.map((f) => [f.facts.subject, f.severity.assigned]))).toEqual({
      tamper: "high",
      alert_cut: "high",
      ember_probe: "high",
      org_trail: "high",
      identity: "medium",
    });
    expect(findings).toHaveLength(5);
  });

  it("grades the lane's silence codes: LANE_FLOODED high only with tamper, the rest at their pinned band", () => {
    const lane = laneFlooded({
      hub_account: ACCOUNT,
      home_region: REGION,
      receipts: [
        { ...FLOOD_RECEIPT, received: 30_000 },
        { ...FLOOD_RECEIPT, received: 30_000, hits_by_rule: { "LR-02": 1 } },
      ],
    }).signals;
    const stalled = { code: "LANE_STALLED" as const, account: ACCOUNT, region: REGION, subject: "queue_backlog" };
    const tampered = { code: "FORWARDER_TAMPERED" as const, account: ACCOUNT, region: REGION, subject: "pattern" };
    const gap = { code: "LANE_GAP" as const, account: ACCOUNT, region: REGION, subject: "write_events_missing" };
    const findings = run({ self: { signals: [...lane, stalled, tampered, gap] } });
    const sev = (code: string) => findings.filter((f) => f.facts.code === code).map((f) => f.severity.assigned);
    expect(sev("LANE_FLOODED").sort()).toEqual(["high", "medium"]);
    expect(sev("LANE_STALLED")).toEqual(["high"]);
    expect(sev("LANE_GAP")).toEqual(["high"]);
    expect(sev("FORWARDER_TAMPERED")).toEqual(["critical"]);
  });

  it("grades the cadence's codes: a missed tick medium, a sweep overrun medium and high from the third in a row", () => {
    const skipped = { code: "TICK_SKIPPED" as const, account: ACCOUNT, region: REGION, subject: "no_tick" };
    const overrun = (streak: number) => ({
      code: "SWEEP_OVERRUN" as const,
      account: ACCOUNT,
      region: REGION,
      subject: `streak_${streak}`,
      facts: { streak, over_seconds: 30 },
    });
    const findings = run({ self: { signals: [skipped, overrun(1), overrun(3)] } });
    const sev = (code: string) =>
      findings
        .filter((f) => f.facts.code === code)
        .map((f) => f.severity.assigned)
        .sort();
    expect(sev("TICK_SKIPPED")).toEqual(["medium"]);
    expect(sev("SWEEP_OVERRUN")).toEqual(["high", "medium"]);
  });

  it("files the starve or flood, not a second generic gap, for the cloudtrail-events PARTIAL it explains", () => {
    const others = plannedReceipts().filter((r) => r.collector !== "cloudtrail-events");
    const partial = (reason: "Throttled" | "PaginationIncomplete" | "BudgetExhausted") => [
      ...others,
      receipt("cloudtrail-events", { status: "PARTIAL", reason }),
    ];
    const starve = eventReadSignals(ACCOUNT, REGION, {
      starved: { names: 1, slices: ["rest"], throttles: 3, tamper: false },
      flooded: [],
    });
    const flood = eventReadSignals(ACCOUNT, REGION, {
      flooded: [{ subject: "identity", names: 1, top_name_rows: 200, top_principal_rows: 200 }],
    });
    const codes = (receipts: ReturnType<typeof partial>, signals: typeof starve) =>
      run({ receipts, self: { signals } })
        .map((f) => f.facts.code)
        .sort();
    expect(codes(partial("Throttled"), starve)).toEqual(["EVENT_READ_STARVED"]);
    expect(codes(partial("PaginationIncomplete"), flood)).toEqual(["EVENT_READ_FLOODED"]);
    // A cause the signal does not name keeps its gap; without a signal the PARTIAL is the gap it always was.
    expect(codes(partial("BudgetExhausted"), starve)).toEqual(["COVERAGE_GAP", "EVENT_READ_STARVED"]);
    expect(codes(partial("Throttled"), [])).toEqual(["COVERAGE_GAP"]);
  });

  // Housekeeping is one line per condition, however many items it covers: 48 stale suppressions were 48 lows on a
  // real board, and the fact they state is one fact about one file.
  it("files every stale suppression as one finding: the count as a fact, the first ids on the note, a stable identity", () => {
    const stale = (ids: string[]) =>
      run({ engine: { orphan_suppressions: ids } }).filter((f) => f.facts.code === "SUPPRESSION_ORPHAN");
    expect(stale([])).toEqual([]);

    const ids = Array.from({ length: 48 }, (_, i) => `S-${String(i + 1).padStart(4, "0")}`);
    const many = stale([...ids].reverse());
    expect(many).toHaveLength(1);
    expect(many[0]).toMatchObject({
      account: ACCOUNT,
      title: SELF_CODES.SUPPRESSION_ORPHAN.title,
      severity: { floor: "low", ceiling: "low", assigned: "low" },
      facts: { code: "SUPPRESSION_ORPHAN", subject: "suppressions", entries: 48 },
      coverage_note:
        "48 suppressions matching no current finding: S-0001, S-0002, S-0003, S-0004, S-0005, S-0006 (+42 more)",
    });
    // No id reaches the facts (I5): the count, the code and the static subject are all there is.
    expect(Object.keys(many[0]?.facts ?? {}).sort()).toEqual(["code", "entries", "subject"]);

    // Half of them cleared and a new one went stale: the count moved, the board entry did not.
    const [moved] = stale([...ids.slice(24), "S-0900"]);
    expect(moved?.fingerprint).toBe(many[0]?.fingerprint);
    expect(moved?.facts.entries).toBe(25);

    // A console decision's id is 28 characters; the note names as many as it has room for and stays a valid note.
    const decisions = Array.from({ length: 9 }, (_, i) => `D-01J9Q9ABCDEFGHJKMNPQRSTV${String(i).padStart(2, "0")}`);
    const [long] = stale(decisions);
    expect(long?.facts.entries).toBe(9);
    expect(long?.coverage_note?.length).toBeLessThanOrEqual(200);
    const note = `9 suppressions matching no current finding: ${decisions.slice(0, 4).join(", ")} (+5 more)`;
    expect(long?.coverage_note).toBe(admitValue(note, undefined, keyedHasher()));
  });

  it("folds a cluster's INFO unreadable CRD groups into one finding and keeps each security-relevant group its own", () => {
    const group = (subject: string, cluster: string = CLUSTER, security_relevant = false) => ({
      code: "CRD_GROUPS_UNREADABLE" as const,
      account: ACCOUNT,
      cluster,
      subject,
      security_relevant,
    });
    const crd = (signals: ReturnType<typeof group>[]) =>
      run({ self: { signals } }).filter((f) => f.facts.code === "CRD_GROUPS_UNREADABLE");
    expect(crd([])).toEqual([]);

    const names = Array.from({ length: 15 }, (_, i) => `op-${String(i + 1).padStart(2, "0")}.example.invalid`);
    const many = crd(names.map((n) => group(n)));
    expect(many).toHaveLength(1);
    expect(many[0]).toMatchObject({
      account: ACCOUNT,
      cluster: CLUSTER,
      title: CRD_GROUPS_AGGREGATE.title,
      severity: { floor: "info", ceiling: "info", assigned: "info" },
      facts: { code: "CRD_GROUPS_UNREADABLE", subject: "crd_groups", groups: 15 },
    });
    expect(many[0]?.coverage_note).toBe(
      `15 CRD groups outside the cluster role: ${names.slice(0, 6).join(", ")} (+9 more)`,
    );
    // No group name reaches the facts (I5): a served group is text any CRD registrant chooses.
    expect(Object.keys(many[0]?.facts ?? {}).sort()).toEqual(["code", "groups", "subject"]);

    // An operator was removed and another installed: the count moved, the board entry did not.
    const [moved] = crd([...names.slice(5), "new.example.invalid"].map((n) => group(n)));
    expect(moved?.fingerprint).toBe(many[0]?.fingerprint);
    expect(moved?.facts.groups).toBe(11);

    // One finding per cluster; a group the operator named as security-relevant is HIGH under its own identity.
    const mixed = crd([
      group("a.example.invalid"),
      group("b.example.invalid", "cluster-b"),
      group("policy.example.invalid", CLUSTER, true),
    ]);
    expect(mixed.map((f) => [f.cluster, f.facts.subject, f.severity.assigned, f.title]).sort()).toEqual([
      ["cluster-b", "crd_groups", "info", CRD_GROUPS_AGGREGATE.title],
      [CLUSTER, "crd_groups", "info", CRD_GROUPS_AGGREGATE.title],
      [CLUSTER, "policy.example.invalid", "high", SELF_CODES.CRD_GROUPS_UNREADABLE.title],
    ]);

    // A group that is not note-shaped (the collector's static fallback, or a Token the note's alphabet refuses) is
    // counted and never printed; with none printable the note is the count alone.
    const [unprintable] = crd([group("crd_group"), group("crd_group"), group("wild*.example.invalid")]);
    expect(unprintable?.facts.groups).toBe(3);
    expect(unprintable?.coverage_note).toBe("3 CRD groups outside the cluster role");
    const [one] = crd([group("crd_group"), group("a.example.invalid")]);
    expect(one?.coverage_note).toBe("2 CRD groups outside the cluster role: a.example.invalid (+1 more)");
  });

  // The previous run's pod ageing out is the cluster keeping house, not a failure; what is left of the code is
  // graded by its cause, and each cause is titled so the digest names the fix. SUSPECT is untouched.
  it("a full scan's unread change-check boards are a medium gap that says a finding may be announced twice", () => {
    const signal = {
      code: "COVERAGE_GAP" as const,
      account: ACCOUNT,
      subject: "log_boards",
      facts: { unread: 1, truncated: false },
    };
    const [f] = run({ self: { signals: [signal] } });
    expect(f?.severity).toMatchObject({ assigned: "medium" });
    expect(f?.title).toBe("Earlier change checks' boards not read whole: a finding may be announced twice");
    // Any other gap keeps its own title and band.
    const [k8s] = run({ self: { signals: [{ ...signal, subject: "state_bucket", facts: {} }] } });
    expect(k8s?.title).not.toBe(f?.title);
  });

  it("titles ADVISORIES_STALE by its cause: no verified release and a first day before the first fetch are not an age", () => {
    const one = (facts: Record<string, string | number>) => {
      const findings = run({
        self: { signals: [{ code: "ADVISORIES_STALE", account: ACCOUNT, subject: "advisories", facts }] },
      });
      expect(findings).toHaveLength(1);
      return findings[0];
    };
    // A run before the first signature: no approved release, so no root chain and no knowledge (run/vuln-chain.ts).
    expect(one({ level: "medium", mode: "live", hours: 0, reason: "no_root", root: "release_unknown" })).toMatchObject({
      severity: { assigned: "medium" },
      title: "Advisories are matched after your first signature",
    });
    // After it, a release whose signatures did not check is not called a missing signature: it may be tampering.
    for (const root of ["release_unverified", "release_unread", "no_builtin_root"]) {
      const f = one({ level: "medium", mode: "live", hours: 0, reason: "no_root", root });
      expect(f?.title).toBe("Advisories not matched: this release's signatures could not be checked");
      expect(CHECK_COPY[`V-025::${f?.title}`]?.fix).toMatch(/^Treat it as possible tampering/);
    }
    // No advisory source reachable at all: not matched either, never filed under the age title.
    expect(one({ level: "medium", mode: "live", hours: 0, reason: "no_source" })?.title).toBe(
      ADVISORIES_STALE_CAUSES.unchecked.title,
    );
    expect(CHECK_COPY[`V-025::${ADVISORIES_STALE_CAUSES.first_signature.title}`]?.label).not.toMatch(
      /unsigned|no signed/,
    );
    // The first day before the first accepted fetch: the age check's info grade.
    expect(one({ level: "info", mode: "live", hours: 0 })).toMatchObject({
      severity: { assigned: "info" },
      title: ADVISORIES_STALE_CAUSES.not_fetched.title,
    });
    expect(CHECK_COPY[`V-025::${ADVISORIES_STALE_CAUSES.not_fetched.title}`]?.label).toBe(
      "this scan ran before the first advisory list was fetched",
    );
    expect(CHECK_COPY[`V-025::${ADVISORIES_STALE_CAUSES.first_signature.title}`]?.what).toBe(
      "This scan matched no advisories because it had no release whose signatures it could check. That does not mean nothing is vulnerable. Before your first signature this is expected.",
    );
    // The age entry explains the age; it does not send the reader to other pages or explain reasons filed elsewhere.
    expect(CHECK_COPY[`V-025::${SELF_CODES.ADVISORIES_STALE.title}`]?.what).not.toMatch(/Settings ›|no_root/);
    // An age past the mode's bound keeps the code's own title.
    expect(one({ level: "medium", mode: "live", hours: 30 })?.title).toBe(SELF_CODES.ADVISORIES_STALE.title);
    for (const t of [...Object.values(ADVISORIES_STALE_CAUSES).map((c) => c.title), SELF_CODES.ADVISORIES_STALE.title])
      expect(CHECK_COPY[`V-025::${t}`]?.label, t).not.toMatch(/older than/);
  });

  it("grades BASELINE_UNVERIFIED by its reason and titles each cause; BASELINE_SUSPECT stays critical", () => {
    const run_id = "01J9Q9ABCDEFGHJKMNPQRSTVWX";
    const signal = (reason?: string) => ({
      code: "BASELINE_UNVERIFIED" as const,
      account: ACCOUNT,
      subject: run_id,
      ...(reason === undefined ? {} : { facts: { reason } }),
    });
    const one = (reason?: string) => {
      const findings = run({ self: { signals: [signal(reason)] } });
      expect(findings).toHaveLength(1);
      return findings[0];
    };
    const unreadable = one("UNREADABLE");
    expect(unreadable?.severity).toMatchObject({ floor: "medium", ceiling: "medium", assigned: "medium" });
    expect(unreadable?.title).toBe(BASELINE_UNVERIFIED_REASONS.UNREADABLE.title);
    expect(one("UNSTAMPED")).toMatchObject({
      severity: { assigned: "info" },
      title: BASELINE_UNVERIFIED_REASONS.UNSTAMPED.title,
    });
    expect(one("POD_GONE")).toMatchObject({
      severity: { assigned: "info" },
      title: BASELINE_UNVERIFIED_REASONS.POD_GONE.title,
    });
    // No reason, or one the table does not know, is the code's own title at the top of its band — never HIGH.
    expect(one()).toMatchObject({ severity: { assigned: "medium" }, title: SELF_CODES.BASELINE_UNVERIFIED.title });
    expect(one("SOMETHING_ELSE")).toMatchObject({ severity: { assigned: "medium" } });
    // The cause changes the sentence, not the identity: one board entry however the reason moves between runs.
    expect(one("UNREADABLE")?.finding_id).toBe(one("POD_GONE")?.finding_id);
    expect(one("UNREADABLE")?.facts.reason).toBe("UNREADABLE");
    const suspect = run({ self: { signals: [{ code: "BASELINE_SUSPECT", account: ACCOUNT, subject: run_id }] } });
    expect(suspect[0]).toMatchObject({
      severity: { floor: "critical", ceiling: "critical", assigned: "critical" },
      title: SELF_CODES.BASELINE_SUSPECT.title,
    });
  });

  it("turns engine and policy feedback into RULE_ERROR, CONFIG_INVALID, orphan and demotion lines", () => {
    const findings = run({
      policy: { invalid_suppressions: [{ index: 2, issues: [{ path: "expires", message: "too long" }] }] },
      self: { learning_families: [{ account: ACCOUNT, family: "identity", days_observed: 9 }] },
      engine: {
        errors: [{ rule_id: "V-004", error: "TypeError" }],
        rejected: [
          {
            rule_id: "V-009",
            finding_id: "f/6Yt3Bn9Kq2",
            violations: [{ invariant: "I5", rule_id: "V-009", finding_id: "f/6Yt3Bn9Kq2", detail: "x" }],
          },
          {
            rule_id: "V-009",
            finding_id: "f/2Rk8Vn4Dc7",
            violations: [{ invariant: "I1", rule_id: "V-009", finding_id: "f/2Rk8Vn4Dc7", detail: "y" }],
          },
        ],
        orphan_suppressions: ["S-0007"],
        policy_delta: {
          config_changed: false,
          suppressions: { added: 1, removed: 0, changed: 0 },
          allowlists: { added: 0, removed: 0, changed: 0 },
          demotes_critical: true,
        },
      },
    });
    const errors = findings.filter((f) => f.facts.code === "RULE_ERROR");
    expect(errors.map((f) => f.facts.subject).sort()).toEqual(["V-004", "V-009"]);
    expect(errors.find((f) => f.facts.subject === "V-009")?.facts).toMatchObject({ rejected: 2, invariant: "I5" });
    expect(findingFrom(findings, "CONFIG_INVALID")?.facts.subject).toBe("suppressions.2");
    expect(findingFrom(findings, "SUPPRESSION_ORPHAN")).toMatchObject({
      facts: { subject: "suppressions", entries: 1 },
      severity: { assigned: "low" },
      coverage_note: "1 suppression matching no current finding: S-0007",
    });
    expect(findingFrom(findings, "POLICY_DEMOTES_CRITICAL")?.severity.assigned).toBe("critical");
    expect(findingFrom(findings, "WARMUP")).toMatchObject({
      facts: { family: "identity", days_observed: 9 },
      severity: { assigned: "info" },
    });
  });

  it("emits schema-valid, pinned, band-bounded findings with stable fingerprints and no evidence", () => {
    const input: Partial<Input> = {
      receipts: [
        receipt("kms", { status: "FAILED", reason: "Timeout" }),
        ...plannedReceipts().filter((r) => r.collector !== "kms"),
      ],
      self: { signals: [{ code: "NODE_NOT_DEDICATED", account: ACCOUNT, cluster: CLUSTER }] },
    };
    const a = run(input);
    const b = run(input);
    expect(a.map((f) => f.finding_id)).toEqual(b.map((f) => f.finding_id));
    for (const f of a) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(f.severity.floor).toBe(f.severity.ceiling);
      expect(sevRank(f.severity.assigned)).toBeGreaterThanOrEqual(sevRank(V025.band[0]));
      expect(sevRank(f.severity.assigned)).toBeLessThanOrEqual(sevRank(V025.band[1]));
      expect(f.evidence).toEqual([]);
      expect(V025.fingerprint(f)).toBe(f.fingerprint);
    }
  });
});

describe("V-025 console edge codes", () => {
  const SECRET = "wardensec/abcdefgh/bootstrap-operator";

  it("files each edge signal pinned at its contract band, scoped where it was seen", () => {
    const findings = run({
      self: {
        signals: [
          {
            code: "CONSOLE_EDGE_BINDING",
            account: ACCOUNT,
            cluster: CLUSTER,
            subject: "default/wardensec-signer",
            facts: { target: "signer", namespace_pinned: false, networking_block: false },
          },
          {
            code: "CONSOLE_EDGE_SUBNET",
            account: ACCOUNT,
            region: REGION,
            subject: "eni-0123456789abcdef0",
            facts: { eni_kind: "instance", requester_managed: false },
          },
          {
            code: "EDGE_DELEGATION_DRIFT",
            account: ACCOUNT,
            subject: "wardensec.example.com",
            facts: { answer: "different", expected_servers: 4, observed_servers: 4, shared_servers: 2 },
          },
        ],
      },
    });
    expect(findings).toHaveLength(3);
    expect(findingFrom(findings, "CONSOLE_EDGE_BINDING")).toMatchObject({
      cluster: CLUSTER,
      severity: { floor: "critical", ceiling: "critical", assigned: "critical" },
      title: SELF_CODES.CONSOLE_EDGE_BINDING.title,
      facts: { subject: "default/wardensec-signer", namespace_pinned: false },
    });
    expect(findingFrom(findings, "CONSOLE_EDGE_SUBNET")).toMatchObject({
      region: REGION,
      severity: { assigned: "high" },
      facts: { subject: "eni-0123456789abcdef0", eni_kind: "instance" },
    });
    expect(findingFrom(findings, "EDGE_DELEGATION_DRIFT")).toMatchObject({
      severity: { assigned: "high" },
      facts: { subject: "wardensec.example.com", answer: "different" },
    });
    for (const f of findings) expect(FindingSchema.safeParse(f).success).toBe(true);
  });

  it("grades SETUP_PLANE_OPEN info on day 3 and medium on day 8 as one board entry, and medium without a day count", () => {
    const at = (days?: number) =>
      run({
        self: {
          signals: [
            {
              code: "SETUP_PLANE_OPEN",
              account: ACCOUNT,
              region: REGION,
              subject: SECRET,
              ...(days === undefined ? {} : { facts: { days_open: days } }),
            },
          ],
        },
      });
    const day3 = at(3);
    const day8 = at(8);
    expect(day3).toHaveLength(1);
    expect(day3[0]?.severity).toMatchObject({ floor: "info", ceiling: "info", assigned: "info" });
    expect(day3[0]?.title).toBe(SELF_CODES.SETUP_PLANE_OPEN.title);
    expect(day8[0]?.severity).toMatchObject({ floor: "medium", ceiling: "medium", assigned: "medium" });
    expect(at()[0]?.severity.assigned).toBe("medium");
    expect(day3[0]?.finding_id).toBe(day8[0]?.finding_id);
  });

  it("names an unread bootstrap secret on its coverage gap; a clean read files nothing and other gaps carry no sentence", () => {
    const denied = {
      ...receipt("secretsmanager", {
        status: "FAILED",
        reason: "AccessDenied",
        expected_actions_denied: ["secretsmanager:DescribeSecret"],
      }),
      errors: [{ api: "secretsmanager:DescribeSecret", code: "AccessDeniedException", count: 1 }],
    };
    const findings = run({ receipts: [...plannedReceipts(), denied] });
    const gap = findings.find((f) => f.facts.code === "COVERAGE_GAP" && f.facts.collector === "secretsmanager");
    expect(gap).toMatchObject({
      severity: { assigned: "high" },
      coverage_note: "Warden could not check whether setup is still open (AccessDenied on DescribeSecret)",
    });
    expect(FindingSchema.safeParse(gap).success).toBe(true);
    expect(findingFrom(findings, "EXPECTED_PERMISSION_MISSING")?.facts.subject).toBe("secretsmanager");
    expect(run({ receipts: [...plannedReceipts(), receipt("secretsmanager")] })).toEqual([]);
    const kms = run({
      receipts: [
        ...plannedReceipts().filter((r) => r.collector !== "kms"),
        receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(kms.map((f) => f.coverage_note)).toEqual([undefined]);
  });
});

const FLOOD_RECEIPT = {
  cycle_id: "20261020T080000Z-0a0b0c0d",
  started: "2026-10-20T08:00:00Z",
  ended: "2026-10-20T08:04:30Z",
  received: 0,
  persisted: 0,
  deleted: 0,
  rejected: 0,
  oldest_age_s: 0,
  newest_event_time: null,
  per_scope: [],
  hits_by_rule: {},
  cases_seeded: 0,
  plans_requested: 0,
  budget_stops: 0,
};
