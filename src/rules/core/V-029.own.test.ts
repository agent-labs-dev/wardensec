import { describe, expect, it } from "vitest";
import { buildCaseSeeds } from "../../intel/cases.js";
import { buildEvidenceStore } from "../../intel/store.js";
import type { Finding, IsoDateTime, KeyedHash } from "../../model/index.js";
import { EXTERNAL_SECRETS_CONTROLLER, installKubeWorks, keyedKubeWorks } from "../../run/kube-own.js";
import { ACCOUNT, baseInput, NOW, RUN_ID } from "../__fixtures__/estate.js";
import { APP_SA_H, h, NODE_H, type RequestOpts, request, runWithManagers } from "../__fixtures__/V-029.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { decidingEvidence } from "../evidence-view.js";
import { FINDING_CHECKS } from "../finding-checks.js";
import { legendFor } from "../legend.js";
import type { KubeWorkKeyed } from "../types.js";
import { CODES, installOwn, type Request, V029 } from "./V-029.js";

// The install's own work in its namespace: each write a healthy install makes there in normal running, by the identity
// proven for that work and on an object the release's chart declares for it, is shown at INFO and opens no case. The
// same identity on another object, another identity on the same object, and a verb the work never uses are judged as
// before.

const LANE_H = h("system:serviceaccount:wardensec:wardensec");
const ESO_H = h(EXTERNAL_SECRETS_CONTROLLER);
const LBC_H = h("system:serviceaccount:kube-system:aws-load-balancer-controller");
const GATE_H = h("wardensec-gate");
const SECRET_READER = "wardensec-secrets-reader";
const n = (name: string): KeyedHash => h(name);

const WORKS = keyedKubeWorks(installKubeWorks({ external_secrets: EXTERNAL_SECRETS_CONTROLLER }), h);

// The works as a run hands them to the rule context.
const input = (works: readonly KubeWorkKeyed[]) =>
  works.map(({ verbs, names_h, ...rest }) => ({
    ...rest,
    verbs: [...verbs],
    ...(names_h === undefined ? {} : { names_h: [...names_h] }),
  }));

function run(evidence: Input["evidence"], works: readonly KubeWorkKeyed[] | null = WORKS) {
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      baseInput({
        run: { ...runWithManagers(), ...(works === null ? {} : { self_kube_works: input(works) }) },
        evidence,
      }),
    ),
  );
  const out = runEngine([V029], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const own = (o: Omit<RequestOpts, "namespace">) =>
  request("eksaudit.self_admission", { namespace: "wardensec", ...o, impersonated: o.impersonated ?? false });

const lane = { user: LANE_H, identity: "service_account" as const };
const eso = { user: ESO_H, identity: "service_account" as const };
const lbc = { user: LBC_H, identity: "service_account" as const };
const node = { user: NODE_H, identity: "node" as const };
const ES = "external-secrets.io";
const TGB = "elbv2.k8s.aws";
const COORD = "coordination.k8s.io";

// One healthy hour of a fresh install after its first signature: every write its own controllers make.
function healthyHour() {
  const declared = ["wardensec-secrets", "wardensec-embers", "wardensec-push-staged"];
  return [
    own({ ...lane, verb: "update", apiGroup: COORD, resource: "leases", name_h: n("wardensec-lane"), count: 180 }),
    own({ ...lane, verb: "create", apiGroup: COORD, resource: "leases", name_h: n("wardensec-lane") }),
    ...["wardensec", "wardensec-console", "wardensec-egress"].map((sa) =>
      own({ ...node, verb: "create", apiGroup: "", resource: "serviceaccounts", subresource: "token", name_h: n(sa) }),
    ),
    own({ ...node, verb: "patch", resource: "pods", subresource: "status" }),
    own({
      ...eso,
      verb: "create",
      resource: "serviceaccounts",
      subresource: "token",
      name_h: n("wardensec-secrets-reader"),
      count: 60,
    }),
    ...declared.flatMap((name) => [
      own({
        ...eso,
        verb: "update",
        apiGroup: ES,
        resource: "externalsecrets",
        subresource: "status",
        name_h: n(name),
      }),
      own({ ...eso, verb: "create", resource: "secrets", name_h: n(name) }),
      own({ ...eso, verb: "update", resource: "secrets", name_h: n(name) }),
    ]),
    own({
      ...eso,
      verb: "update",
      apiGroup: ES,
      resource: "secretstores",
      subresource: "status",
      name_h: n("wardensec-sm"),
    }),
    own({ ...eso, verb: "create", resource: "events", name_h: n("wardensec-secrets.18f2a") }),
    own({ ...eso, verb: "patch", resource: "events", name_h: n("wardensec-secrets.18f2a") }),
    own({ ...lbc, verb: "update", apiGroup: TGB, resource: "targetgroupbindings", name_h: n("wardensec-console") }),
    own({
      ...lbc,
      verb: "update",
      apiGroup: TGB,
      resource: "targetgroupbindings",
      subresource: "status",
      name_h: n("wardensec-console"),
    }),
    own({ ...lbc, verb: "create", apiGroup: "events.k8s.io", resource: "events", name_h: n("wardensec-console.9a") }),
  ];
}

const judged = (fs: readonly Finding[]) => fs.filter((f) => f.severity.ceiling !== "info");
const selfWrites = (fs: readonly Finding[]) =>
  fs.filter((f) => f.facts.code === CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER);

function casesOf(findings: Finding[], grouped = false) {
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "log",
    aws_now: NOW,
    horizon: NOW,
    evidence: [],
    events: [],
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-west-2"] }, clusters: [] },
    watching_since: "2026-01-01T00:00:00.000Z" as IsoDateTime,
    deployment: [],
  });
  // Grouped: every finding in one candidate group, as a principal's group would hold them.
  const groups = grouped
    ? [
        {
          gid: "g-01",
          key: { kind: "principal" as const, h: ESO_H },
          window: [NOW, NOW] as [string, string],
          fids: findings.map((f) => f.finding_id),
          tids: [],
          chain: [],
        },
      ]
    : [];
  return buildCaseSeeds(store, groups).cases;
}

describe("V-029 the install's own work in its namespace", () => {
  it("shows a healthy install's hour at INFO, every write of it, and opens no case", () => {
    const fs = run(healthyHour());
    expect(judged(fs)).toEqual([]);
    const shown = selfWrites(fs);
    // One per writer and resource: the lane's lease, the node's tokens, the controller's five, the binding and events.
    expect(shown.length).toBeGreaterThanOrEqual(8);
    for (const f of shown) {
      expect(f.severity).toMatchObject({ floor: "info", ceiling: "info", assigned: "info" });
      expect(f.facts.install_own).toBe(true);
    }
    expect(casesOf(fs)).toEqual([]);
  });

  it("files the same hour High, as before, when the run proves no work", () => {
    const fs = run(healthyHour(), null);
    expect(judged(fs).length).toBeGreaterThanOrEqual(5);
    expect(fs.every((f) => f.facts.install_own === undefined)).toBe(true);
    expect(casesOf(fs).length).toBeGreaterThan(0);
    // Still judged, and each says it could not tell the install's own writes apart.
    const writes = judged(fs).filter((f) => f.facts.code === CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER);
    expect(writes.length).toBeGreaterThan(0);
    for (const f of writes) {
      expect(f.facts.own_works).toBe("unproven");
      expect(f.coverage_note).toContain("could not be told apart");
    }
    expect(FINDING_CHECKS["V-029"]?.fields).toContain("own_works");
    expect(decidingEvidence("V-029", CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER)?.fields).toContain("own_works");
    expect(legendFor("V-029", ["own_works"])?.own_works?.means).toContain("unproven");
  });

  it("files the controller writing a Secret the chart does not declare High, beside its own work in the same hour", () => {
    const fs = run([
      own({ ...eso, verb: "update", resource: "secrets", name_h: n("wardensec-secrets") }),
      own({ ...eso, verb: "create", resource: "secrets", name_h: n("wardensec-stolen") }),
    ]);
    const filed = judged(fs);
    expect(filed).toHaveLength(1);
    expect(filed[0]).toMatchObject({ severity: { floor: "high", assigned: "high" } });
    expect(filed[0]?.facts.install_own).toBeUndefined();
    expect(filed[0]?.facts.own_works).toBeUndefined();
    expect(filed[0]?.evidence).toHaveLength(1);
    expect(selfWrites(fs).filter((f) => f.facts.install_own === true)).toHaveLength(1);
    expect(casesOf(fs).length).toBe(1);
    // The own write joins no case, even grouped with the judged one.
    const grouped = casesOf(fs, true);
    expect(grouped).toHaveLength(1);
    expect(grouped[0]?.seed_findings).toEqual([filed[0]?.finding_id]);
  });

  it("files another service account writing a declared Secret High", () => {
    const fs = run([
      own({
        user: APP_SA_H,
        identity: "service_account",
        verb: "update",
        resource: "secrets",
        name_h: n("wardensec-secrets"),
      }),
    ]);
    expect(judged(fs)).toHaveLength(1);
    expect(judged(fs)[0]?.severity.floor).toBe("high");
  });

  it("files the controller deleting a declared Secret, and impersonated as the controller, High", () => {
    const fs = run([
      own({ ...eso, verb: "delete", resource: "secrets", name_h: n("wardensec-push-staged") }),
      own({
        user: ESO_H,
        identity: "other",
        verb: "update",
        resource: "secrets",
        name_h: n("wardensec-secrets"),
        impersonated: true,
      }),
    ]);
    // One writer on one resource is one finding: both rows judged, neither shown as the install's own.
    expect(judged(fs)).toHaveLength(1);
    expect(judged(fs)[0]?.evidence).toHaveLength(2);
    expect(fs.some((f) => f.facts.install_own === true)).toBe(false);
  });

  it("files the lane's account on anything but its lease, and a node minting a token for an account no pod runs as", () => {
    const fs = run([
      own({ ...lane, verb: "update", apiGroup: COORD, resource: "leases", name_h: n("kube-scheduler") }),
      own({ ...lane, verb: "update", resource: "secrets", name_h: n("wardensec-secrets") }),
      own({ ...lane, verb: "update", resource: "configmaps", name_h: n("wardensec-config") }),
      own({
        ...node,
        verb: "create",
        resource: "serviceaccounts",
        subresource: "token",
        name_h: n("wardensec-secrets-reader"),
      }),
      own({ ...lbc, verb: "update", resource: "secrets", name_h: n("wardensec-secrets") }),
    ]);
    expect(judged(fs).filter((f) => f.facts.code === CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER)).toHaveLength(5);
    expect(fs.some((f) => f.facts.install_own === true)).toBe(false);
  });

  it("judges a Warden account deleting a role binding, and the gate's cluster identity, exactly as without the works", () => {
    const evidence = [
      request("eksaudit.rbac_write", { ...lane, verb: "delete", resource: "rolebindings", namespace: "wardensec" }),
      request("eksaudit.rbac_write", { ...lane, verb: "delete", resource: "clusterrolebindings" }),
      own({
        ...lane,
        verb: "delete",
        apiGroup: "rbac.authorization.k8s.io",
        resource: "rolebindings",
        name_h: n("scanner-runs"),
      }),
      own({
        user: GATE_H,
        identity: "iam_mapped",
        verb: "patch",
        apiGroup: ES,
        resource: "externalsecrets",
        name_h: n("wardensec-secrets"),
      }),
      own({
        user: GATE_H,
        identity: "iam_mapped",
        verb: "update",
        resource: "secrets",
        name_h: n("wardensec-secrets"),
      }),
    ];
    const shape = (fs: readonly Finding[]) =>
      fs.map((f) => [f.facts.code, f.facts.key, f.severity.floor, f.facts.install_own ?? null]).sort();
    const withWorks = run(evidence);
    expect(shape(withWorks)).toEqual(shape(run(evidence, null)));
    expect(
      withWorks.find((f) => f.facts.code === CODES.RBAC_WRITE_BY_NON_DEPLOYER && f.severity.floor === "critical"),
    ).toBeDefined();
    expect(withWorks.some((f) => f.facts.install_own === true)).toBe(false);
  });

  it("follows the controller identity the install signed, not the release's default", () => {
    const other = "system:serviceaccount:platform:eso";
    const works = keyedKubeWorks(installKubeWorks({ external_secrets: other }), h);
    const write = (user: KeyedHash) =>
      own({ user, identity: "service_account", verb: "update", resource: "secrets", name_h: n("wardensec-secrets") });
    expect(judged(run([write(h(other))], works))).toEqual([]);
    expect(judged(run([write(ESO_H)], works))).toHaveLength(1);
  });

  it("holds every part of a work: one field off and the write is judged", () => {
    const base: Request = {
      username_h: ESO_H,
      identity: "service_account",
      verb: "update",
      apiGroup: ES,
      resource: "externalsecrets",
      subresource: "status",
      self_namespace: true,
      decision: "allow",
      code: 200,
      impersonated: false,
      name_h: n("wardensec-push-staged"),
    };
    expect(installOwn(base, WORKS)).toBe(true);
    const off: [string, Request][] = [
      ["another namespace", { ...base, self_namespace: false }],
      ["impersonated", { ...base, impersonated: true }],
      ["impersonation unknown", { ...base, impersonated: undefined }],
      ["refused", { ...base, decision: "forbid" }],
      ["an error answer", { ...base, code: 422 }],
      ["another identity class", { ...base, identity: "other" }],
      ["another account", { ...base, username_h: APP_SA_H }],
      ["another group", { ...base, apiGroup: "evil.example.com" }],
      ["another resource", { ...base, resource: "secretstores" }],
      ["the object, not its status", { ...base, subresource: undefined }],
      ["another verb", { ...base, verb: "delete" }],
      ["another name", { ...base, name_h: n("wardensec-config") }],
      ["no name", { ...base, name_h: undefined }],
    ];
    for (const [why, m] of off) expect(installOwn(m, WORKS), why).toBe(false);
    expect(installOwn(base, [])).toBe(false);
    // A node is proven by its class alone, and only on its pods' accounts' tokens.
    const token: Request = {
      ...base,
      username_h: NODE_H,
      identity: "node",
      verb: "create",
      apiGroup: undefined,
      resource: "serviceaccounts",
      subresource: "token",
      name_h: n("wardensec-console"),
    };
    expect(installOwn(token, WORKS)).toBe(true);
    expect(installOwn({ ...token, identity: "iam_mapped" }, WORKS)).toBe(false);
    expect(installOwn({ ...token, name_h: n(SECRET_READER) }, WORKS)).toBe(false);
  });
});
