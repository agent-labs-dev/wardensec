import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { diffEvidence } from "../../diff/evidence.js";
import { computeLifecycle } from "../../diff/lifecycle.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { eidFor, findingIdFor } from "../../model/index.js";
import { ACCOUNT, baseInput, CLUSTER, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import { ADMIN_H, APP_SA_H, hourlyEstate, INTRUDER_H, MANAGER_H, runWithManagers } from "../__fixtures__/V-029.js";
import { operatorEstate, personEstate, quietEstate, V030_FIXTURES, v030Input, write } from "../__fixtures__/V-030.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine, unobservedFromBaseline } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE, runDetection } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { V029 } from "./V-029.js";
import { CODES, TITLES, V030 } from "./V-030.js";

// V-030 GitOps drift: the audit stream's workload, job and webhook writes held against admission.managers.

function run(input: ReturnType<typeof v030Input>): { findings: Finding[]; skipped: { rule_id: string }[] } {
  const out = runEngine([V030], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const one = (evidence: EvidenceRecord[]) => run(v030Input(evidence)).findings;
const codes = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.code)).sort();

describe("V-030 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V030)).toEqual([]);
    expect(RULES).toContain(V030);
    expect(RULES_INTRODUCED_HERE).toContain("V-030");
    expect(catalogMismatches(V030, catalogEntry(loadCatalog(), "V-030"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V030_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V030, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("who is outside the GitOps identity", () => {
  it.each([V029, V030])("keeps a prior regional audit identity through upgrade for $id", (rule) => {
    const evidence = rule.id === "V-029" ? hourlyEstate() : personEstate();
    const input = RuleCtxInput.parse(v030Input(evidence));
    const baseline = runEngine([rule], buildRuleCtx(input), "detect").findings.map((f) => {
      const { cluster_region: _region, ...facts } = f.facts;
      const fingerprint = rule.fingerprint({ ...f, facts });
      return { ...f, facts, fingerprint, finding_id: findingIdFor(fingerprint) };
    });
    const again = runEngine([rule], buildRuleCtx({ ...input, history: { ...input.history, baseline } }), "detect");
    expect(again.rejected).toEqual([]);
    expect(again.findings.map((f) => f.fingerprint).sort()).toEqual(baseline.map((f) => f.fingerprint).sort());
    expect(again.findings.every((f) => rule.fingerprint(f) === f.fingerprint)).toBe(true);
  });

  it.each([V029, V030])("expires retired audit windows while retaining a failed regional read for $id", (rule) => {
    const start = RuleCtxInput.parse(v030Input(rule.id === "V-029" ? hourlyEstate() : personEstate()));
    const baseline = runEngine([rule], buildRuleCtx(start), "detect").findings;
    const region = baseline[0]?.region;
    if (!region) throw new Error("missing regional fixture");
    const audit = (status: "FAILED" | "SKIPPED" | "OK", reason?: "AccessDenied" | "ByPolicy" | "AuditLogAbsent") => ({
      ...receipt("eks-audit", { cluster: CLUSTER, status, ...(reason ? { reason } : {}) }),
      cluster_region: region,
    });
    const listed = { account: ACCOUNT, region, api: "eks:ListClusters" as const, status: "OK", clusters: 0 };
    for (const { state, receipts: scope, listings, expires, explicit, present } of [
      { state: "no audit receipt", receipts: [], listings: [] },
      { state: "unvisited", receipts: [], listings: [{ ...listed, clusters: 1 }], present: true },
      { state: "failed spoke", receipts: [receipt("eks-audit", { region: "global", status: "FAILED" })], listings: [] },
      {
        state: "failed listing",
        receipts: [receipt("eks", { region, status: "FAILED" })],
        listings: [{ ...listed, status: "FAILED" }],
      },
      { state: "missing audit group", receipts: [audit("FAILED", "AuditLogAbsent")], listings: [] },
      { state: "failed", receipts: [audit("FAILED", "AccessDenied")], listings: [] },
      { state: "unrelated listing", receipts: [], listings: [{ ...listed, region: "eu-west-1" }] },
      { state: "deleted", receipts: [], listings: [listed], expires: true },
      { state: "excluded", receipts: [audit("SKIPPED", "ByPolicy")], listings: [], expires: true },
      {
        state: "independent rule gap",
        receipts: [audit("SKIPPED", "ByPolicy"), { ...audit("OK"), cluster: "other" }],
        listings: [],
        explicit: true,
      },
    ]) {
      const receipts = [
        ...healthyReceipts().filter((r) => r.collector !== "eks-audit" && r.collector !== "eks"),
        ...scope,
      ];
      const ctx = RuleCtxInput.parse(
        v030Input([], {
          receipts,
          history: { baseline },
          clock: { now: "2026-09-12T06:00:00Z" },
          clusters: present ? [{ account: ACCOUNT, region, name: CLUSTER, resident: false }] : [],
        }),
      );
      const out = runDetection({
        ctx,
        clusterListings: listings,
        rules: [
          explicit
            ? {
                ...rule,
                unobserved: () => [
                  {
                    rule_id: rule.id,
                    need: "eksaudit.workload_write" as const,
                    status: "ABSENT" as const,
                  },
                ],
              }
            : rule,
        ],
        window: ["2026-09-11T06:00:00Z", ctx.clock.now],
        lifecycle: (current, view, observation) =>
          computeLifecycle({
            current,
            baseline,
            receipts,
            now: view.clock.now,
            diff: diffEvidence({ current: [], baseline: [], receipts }),
            ...observation,
          }).findings,
      });
      expect
        .soft(
          out.findings.map((f) => f.state),
          state,
        )
        .toEqual(expires ? [] : baseline.map(() => "UNOBSERVED"));
    }
  });

  it.each([V029, V030])("isolates same-named cluster findings and recovery by region for $id", (rule) => {
    const primary = rule.id === "V-029" ? hourlyEstate() : personEstate();
    const region = "eu-west-1";
    const secondary = primary.map((r) => ({
      ...r,
      eid: eidFor(r.kind, r.source.account, region, r.eid),
      source: { ...r.source, region },
    }));
    const detect = (evidence: EvidenceRecord[], failed: boolean) => {
      const receipts = healthyReceipts().flatMap((r) =>
        r.collector !== "eks-audit"
          ? [r]
          : [
              { ...r, cluster_region: primary[0]?.source.region ?? "us-east-1" },
              {
                ...r,
                cluster_region: region,
                ...(failed ? { status: "FAILED" as const, reason: "ReadFailed" as const } : {}),
              },
            ],
      );
      return runEngine([rule], buildRuleCtx(RuleCtxInput.parse(v030Input(evidence, { receipts }))), "detect");
    };
    const first = detect(primary, false).findings;
    expect(first.length).toBeGreaterThan(0);
    const together = detect([...primary, ...secondary], false).findings;
    expect(together).toHaveLength(2 * first.length);
    expect(new Set(together.map((f) => f.fingerprint)).size).toBe(together.length);
    for (const f of together) expect(rule.fingerprint(f)).toBe(f.fingerprint);
    const follow = detect([], true);
    const held = unobservedFromBaseline(together, [], follow.unobserved);
    expect(held.map((f) => f.region)).toEqual(first.map(() => region));
  });

  it("files a person's writes, one finding per kind of object, and none for the GitOps identity", () => {
    expect(codes(one(personEstate()))).toEqual([CODES.CRONJOB, CODES.WEBHOOK, CODES.WORKLOAD]);
    expect(one([write({ user: MANAGER_H, identity: "service_account", resource: "deployments" })])).toEqual([]);
  });

  it("holds a service account to the list: the same name is the deployer only as a pod-bound service account", () => {
    // The manager's keyed username on a row IAM vouched for is somebody mapped to that name, not the deployer.
    const f = one([write({ user: MANAGER_H, identity: "iam_mapped", resource: "deployments" })]);
    expect(f).toHaveLength(1);
    expect(f[0]?.facts).toMatchObject({ identity: "iam_mapped" });
  });

  it("never files the control plane or a node", () => {
    expect(
      one([
        write({ user: ADMIN_H, identity: "control_plane", resource: "deployments", verb: "patch" }),
        write({ user: ADMIN_H, identity: "node", resource: "jobs" }),
      ]),
    ).toEqual([]);
  });

  it("files an anonymous write: nobody authenticated is the GitOps identity", () => {
    const f = one([write({ user: ADMIN_H, identity: "anonymous", resource: "deployments" })]);
    expect(f).toHaveLength(1);
  });

  it("ignores a refused write, an error answer and an object that is not a workload, job or webhook", () => {
    expect(one(quietEstate()).filter((f) => f.facts.identity !== "service_account")).toEqual([]);
  });
});

describe("the findings", () => {
  it("grades a Deployment MEDIUM, a DaemonSet, a CronJob and a webhook HIGH", () => {
    const f = one([...personEstate(), ...operatorEstate()]);
    const floor = (code: string, principal: string) =>
      f.find((x) => x.facts.code === code && x.facts.principal_h === principal)?.severity.floor;
    expect(floor(CODES.WORKLOAD, ADMIN_H)).toBe("medium");
    expect(floor(CODES.CRONJOB, ADMIN_H)).toBe("high");
    expect(floor(CODES.WEBHOOK, ADMIN_H)).toBe("high");
    expect(floor(CODES.WORKLOAD, APP_SA_H)).toBe("high");
    expect(floor(CODES.WORKLOAD, INTRUDER_H)).toBe("medium");
  });

  it("counts requests and kinds of object and says whether anything was created", () => {
    const f = one(operatorEstate()).find((x) => x.facts.principal_h === APP_SA_H);
    expect(f?.facts).toMatchObject({
      requests: 2,
      rows: 2,
      kinds_of_object: 2,
      created: true,
      daemonset: true,
      identity: "service_account",
    });
    expect(f?.title).toBe(TITLES.WORKLOAD_OUTSIDE_GITOPS);
  });

  it("cites the rows it counted and no name", () => {
    const [f] = one([write({ user: ADMIN_H, identity: "iam_mapped", resource: "cronjobs", namespace: "payments" })]);
    expect(f?.evidence[0]?.fields).toContain("material.resource");
    expect(JSON.stringify(f)).not.toContain("payments");
  });

  it("keeps a finding's fingerprint when the counts move, and moves it with the identity and the kind", () => {
    const a = one([write({ user: ADMIN_H, identity: "iam_mapped", resource: "deployments", count: 1 })]);
    const b = one([write({ user: ADMIN_H, identity: "iam_mapped", resource: "deployments", count: 9, verb: "patch" })]);
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    const c = one([write({ user: INTRUDER_H, identity: "iam_mapped", resource: "deployments" })]);
    const d = one([write({ user: ADMIN_H, identity: "iam_mapped", resource: "cronjobs" })]);
    expect(c[0]?.fingerprint).not.toBe(a[0]?.fingerprint);
    expect(d[0]?.fingerprint).not.toBe(a[0]?.fingerprint);
  });
});

describe("coverage", () => {
  it("is UNOBSERVED, never a list of every write, when no GitOps identity is configured", () => {
    const { findings, skipped } = run(baseInput({ evidence: personEstate() }));
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped.filter((s) => s.rule_id === "V-030")).not.toEqual([]);
  });

  it("is unwired in the hourly run, which never reads the classes rows", () => {
    const input = v030Input(personEstate(), { run: { ...runWithManagers(), profile: "log" } });
    const { findings, skipped } = run(input);
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("is UNOBSERVED when the audit receipt failed", () => {
    const input = baseInput({
      run: runWithManagers(),
      evidence: personEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "eks-audit"),
        receipt("eks-audit", { cluster: CLUSTER, status: "FAILED", reason: "AuditLogAbsent" }),
      ],
    });
    const { findings, skipped } = run(input);
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });
});
