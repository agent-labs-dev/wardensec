import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import {
  type EventRecord,
  type EvidenceRecord,
  type Finding,
  Finding as FindingSchema,
  sevRank,
} from "../../model/index.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { installContextOf, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { at, deployInput, keyed, windowClose, windowOpen } from "../__fixtures__/deployment.js";
import {
  ACCOUNT,
  baseInput,
  CLUSTER,
  healthyReceipts,
  NOW,
  OTHER_ACCOUNT,
  PRINCIPAL_H2,
  REGION,
  receipt,
} from "../__fixtures__/estate.js";
import {
  ADMIN_ROLE_H,
  accessEntryRecord,
  allSas,
  anonymous,
  authenticated,
  awsAuthRecord,
  baselineLegacyFinding,
  bindingRecord,
  CLUSTER_ADMIN_POLICY,
  driftInput,
  eksClusterRecord,
  eksEvent,
  group,
  masters,
  metricsRecord,
  NODE_ROLE_H,
  newRecord,
  roleRecord,
  SECRETS_READ,
  sa,
  selfSa,
  user,
  V012_FIXTURES,
  VIEW_POLICY,
  v012CleanEstate,
  v012EksEstate,
  v012Estate,
  v012Events,
  v012RbacChanges,
  v012RbacEstate,
  v012SelfWidenedEstate,
  WILDCARD,
} from "../__fixtures__/V-012.js";
import { buildRuleCtx, collectorForNeed, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { runDetection } from "../index.js";
import type { SelfDefendSessionKeyed } from "../types.js";
import { TITLES, V012 } from "./V-012.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V012], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const facet = (findings: readonly Finding[], name: string): Finding[] => findings.filter((f) => f.facts.facet === name);
const one = (findings: readonly Finding[], pred: (f: Finding) => boolean): Finding => {
  const hits = findings.filter(pred);
  expect(hits).toHaveLength(1);
  return hits[0] as Finding;
};

describe("V-012 cluster-admin surface: RBAC bindings and roles", () => {
  const out = run({ evidence: v012RbacEstate(), changes: v012RbacChanges() });
  const findings = out.findings;

  it("tracks only complete ServiceAccount identities at the matching subject positions", () => {
    const key = { ns: "kube-system", name: PRINCIPAL_H2 };
    const b = bindingRecord("joined", { clusterAdmin: true, subjects: [user(), sa(), sa()] });
    for (const subjects of [
      [{}, key, key],
      [key, {}, key],
      [{}, key],
      [{}, key, { ns: "default" }],
      [{}, key, { ns: "default", name: "raw" }],
    ]) {
      const record = { ...b, volatile: { ...b.volatile, join: { subjects } } };
      const f = one(run({ evidence: [record] }).findings, (f) => f.facts.facet === "binding");
      const complete = subjects[1] === key && subjects[2] === key;
      expect(f.facts.sa_identity_tracked).toBe(complete);
      expect(f.coverage_note === undefined).toBe(complete);
    }
  });

  it("flags bindings to cluster-admin or a wildcard role and bindings to everyone; names exempt nothing", () => {
    const bindings = facet(findings, "binding");
    expect(bindings).toHaveLength(9);
    expect(bindings.every((f) => f.cluster === CLUSTER && f.region === undefined)).toBe(true);
    const named = one(
      bindings,
      (f) =>
        f.facts.role_cluster_admin === true &&
        f.facts.everyone === false &&
        f.facts.binding_scope === "Cluster" &&
        f.facts.system_named === false,
    );
    expect(named).toMatchObject({ title: TITLES.binding_admin, severity: { floor: "high", assigned: "high" } });
    expect(named.facts).toMatchObject({ group_subjects: 1, subject_count: 1, role_known: true, role_joined: true });
    expect(named.coverage_note).toBeUndefined();
    // The cluster-admin definition is cited beside the binding.
    expect(named.evidence).toHaveLength(2);
    expect(named.evidence[1]?.fields).toEqual(["material.rules", "material.scope", "material.aggregation_rule"]);
    const everyone = one(bindings, (f) => f.facts.authenticated === true && f.facts.role_cluster_admin === true);
    expect(everyone).toMatchObject({ title: TITLES.binding_admin_everyone, severity: { assigned: "critical" } });
    const allSa = one(bindings, (f) => f.facts.all_serviceaccounts === true);
    expect(allSa).toMatchObject({
      title: TITLES.binding_admin_everyone,
      severity: { assigned: "critical" },
      facts: { serviceaccount_subjects: 1, sa_identity_tracked: false },
    });
    expect(allSa.coverage_note).toMatch(/subject identities unobserved/);
    const anon = one(bindings, (f) => f.facts.anonymous === true);
    expect(anon).toMatchObject({
      title: TITLES.binding_anonymous,
      severity: { assigned: "critical" },
      facts: { role_cluster_admin: false, role_known: true, role_secrets_read: false },
      attack: { attck: ["T1078.001"] },
    });
    expect(anon.coverage_note).toBeUndefined();
    const authn = one(
      bindings,
      (f) =>
        f.facts.authenticated === true && f.facts.admin_equivalent === false && f.facts.role_secrets_read === false,
    );
    expect(authn).toMatchObject({ title: TITLES.binding_authenticated, severity: { assigned: "high" } });
    const rb = one(bindings, (f) => f.facts.binding_scope === "Namespace");
    expect(rb).toMatchObject({
      title: TITLES.binding_admin,
      severity: { assigned: "high" },
      facts: { user_subjects: 1 },
    });
    // `system:evil` is a name, not a bootstrap shape: graded like any other cluster-admin binding.
    const evil = one(bindings, (f) => f.facts.system_named === true);
    expect(evil).toMatchObject({ title: TITLES.binding_admin, severity: { assigned: "high" } });
    expect(evil.facts).toMatchObject({ role_cluster_admin: true, user_subjects: 1 });
    // A binding to a */* ClusterRole is admin through the join.
    const wildcard = one(bindings, (f) => f.facts.role_wildcard === true && f.facts.role_cluster_admin === false);
    expect(wildcard).toMatchObject({
      title: TITLES.binding_admin,
      severity: { assigned: "high" },
      facts: { role_cluster_admin: false, admin_equivalent: true, role_joined: true },
    });
    // Every authenticated principal reading every secret is CRITICAL through the joined role's capability.
    const secrets = one(bindings, (f) => f.facts.everyone_capability === true && f.facts.admin_equivalent === false);
    expect(secrets).toMatchObject({
      title: TITLES.binding_authenticated,
      severity: { assigned: "critical" },
      facts: { authenticated: true, role_secrets_read: true, role_joined: true },
    });
  });

  // The operators whose job is the grant: one step lower, the step stated, never dropped — and only for the
  // operator's own ServiceAccount. Anyone else beside it, a CRITICAL shape, or the scanner's own binding keeps its floor.
  it("lowers a well-known operator's own binding and role by one step, stating the step; a look-alike beside a user does not", () => {
    const eso = bindingRecord("external-secrets", {
      role: "external-secrets",
      subjects: [sa()],
      operator: "external_secrets",
    });
    const esoRole = roleRecord("external-secrets", { rules: [SECRETS_READ] });
    const out = run({ evidence: [eso, esoRole] });
    const binding = out.findings.find((f) => f.facts.facet === "role");
    expect(binding).toMatchObject({
      title: TITLES.role_secrets,
      severity: { floor: "medium", assigned: "medium" },
      facts: { well_known_operator: "external_secrets", floor_without_operator: "high", bindings: 1 },
    });
    // Argo CD's controller applies every manifest: cluster-admin to it is its job, one step lower and still on the board.
    const argo = bindingRecord("argocd-application-controller", {
      clusterAdmin: true,
      subjects: [sa()],
      operator: "argocd",
    });
    const argoFinding = one(run({ evidence: [argo] }).findings, (f) => f.facts.facet === "binding");
    expect(argoFinding).toMatchObject({
      title: TITLES.binding_admin,
      severity: { floor: "medium", assigned: "medium" },
      facts: { well_known_operator: "argocd", floor_without_operator: "high" },
    });
    // The collector emits no operator for a binding that names anyone but the operator's ServiceAccount.
    const plain = bindingRecord("argocd-and-ops", { clusterAdmin: true, subjects: [sa(), user()] });
    const plainFinding = one(run({ evidence: [plain] }).findings, (f) => f.facts.facet === "binding");
    expect(plainFinding.severity.assigned).toBe("high");
    expect(plainFinding.facts.well_known_operator).toBeUndefined();
    // A CRITICAL shape is never lowered, whoever the subject is said to be.
    const everyone = bindingRecord("argocd-everyone", {
      clusterAdmin: true,
      subjects: [authenticated()],
      operator: "argocd",
    });
    expect(one(run({ evidence: [everyone] }).findings, (f) => f.facts.facet === "binding").severity.assigned).toBe(
      "critical",
    );
    // A role bound to the operator and to someone else keeps its floor.
    const shared = roleRecord("shared-secrets", { rules: [SECRETS_READ] });
    const b1 = bindingRecord("shared-eso", { role: "shared-secrets", subjects: [sa()], operator: "external_secrets" });
    const b2 = bindingRecord("shared-ops", { role: "shared-secrets", subjects: [user()] });
    const sharedFinding = one(run({ evidence: [shared, b1, b2] }).findings, (f) => f.facts.facet === "role");
    expect(sharedFinding.severity.assigned).toBe("high");
  });

  // KEDA's external-metrics reader is `*` on `*` inside external.metrics.k8s.io: that group's full grant, not
  // cluster-admin. The wildcard capability needs the core group or every group.
  it("reads a */* inside one API group as that group's grant, not as a wildcard role", () => {
    const keda = roleRecord("keda-operator-external-metrics-reader", {
      rules: [{ apiGroups: ["external.metrics.k8s.io"], resources: ["*"], verbs: ["*"] }],
    });
    const bound = bindingRecord("keda-hpa", { role: "keda-operator-external-metrics-reader", subjects: [sa()] });
    expect(run({ evidence: [keda, bound] }).findings).toEqual([]);
    const every = roleRecord("every-group", { rules: [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }] });
    expect(one(run({ evidence: [every] }).findings, (f) => f.facts.facet === "role").facts.wildcard).toBe(true);
    const core = roleRecord("core-only", { rules: [{ apiGroups: [""], resources: ["*"], verbs: ["*"] }] });
    expect(one(run({ evidence: [core] }).findings, (f) => f.facts.facet === "role").facts.wildcard).toBe(true);
  });

  it("flags ClusterRoles with wildcard, secrets-read, escalation and exec grants, with their bindings joined", () => {
    const roles = facet(findings, "role");
    expect(roles).toHaveLength(4);
    expect(roles.every((f) => f.severity.assigned === "high" && f.facts.subjects_known === true)).toBe(true);
    expect(roles.every((f) => f.coverage_note === undefined)).toBe(true);
    expect(roles.map((f) => f.title).sort()).toEqual(
      [TITLES.role_wildcard, TITLES.role_secrets, TITLES.role_escalation, TITLES.role_exec].sort(),
    );
    const wildcard = one(roles, (f) => f.facts.wildcard === true);
    expect(wildcard.facts).toMatchObject({ secrets_read: true, escalate: true, bindings: 1, bound_everyone: false });
    expect(wildcard.evidence).toHaveLength(2);
    expect(wildcard.resources).toHaveLength(2);
    const secrets = one(roles, (f) => f.title === TITLES.role_secrets);
    expect(secrets.attack.attck).toEqual(["T1552.007"]);
    expect(secrets.facts).toMatchObject({ bindings: 1, bound_everyone: true });
    expect(one(roles, (f) => f.title === TITLES.role_escalation).facts).toMatchObject({
      escalate: true,
      bind: true,
      bindings: 0,
    });
    expect(one(roles, (f) => f.title === TITLES.role_exec).attack.attck).toEqual(["T1609"]);
  });

  // The current gate has no escalation capability. Keep detection of roles with extra grants.
  it("files Warden's own gate role in the chart's shape as Warden's property, and anything wider as any role", () => {
    const chart = readChart(new URL("../../../charts/wardensec", import.meta.url).pathname);
    const objects = renderChart(chart, chartValues(chart)).objects;
    const manifest = objects.find(
      (o) => o.kind === "ClusterRole" && (o.metadata as { name: string }).name === "wardensec-gate",
    );
    if (manifest === undefined) throw new Error("the chart did not render the gate role");
    const gateRules = manifest.rules as Parameters<typeof roleRecord>[1]["rules"];
    const current = roleRecord("wardensec-gate", { rules: gateRules });
    expect(current.volatile.chart_gate_role).toBe(true);
    expect(run({ evidence: [current] }).findings.filter((f) => f.facts.facet === "role")).toEqual([]);
    const widenedNames = [
      ...gateRules,
      {
        apiGroups: ["rbac.authorization.k8s.io"],
        resources: ["clusterroles"],
        resourceNames: ["cluster-admin"],
        verbs: ["escalate"],
      },
    ];
    for (const name of ["wardensec-gate", "wardensec-sync"]) {
      const changed = roleRecord(name, { rules: widenedNames });
      expect(one(run({ evidence: [changed] }).findings, (f) => f.facts.facet === "role")).toMatchObject({
        title: TITLES.role_escalation,
        severity: { assigned: "high" },
      });
    }
    // The same name holding an unnamed escalate, or a secrets read, is judged as any other role: high.
    const wide = roleRecord("wardensec-gate", {
      rules: [{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] }],
    });
    expect(one(run({ evidence: [wide] }).findings, (f) => f.facts.facet === "role")).toMatchObject({
      title: TITLES.role_escalation,
      severity: { assigned: "high" },
    });
    const reads = roleRecord("wardensec-gate", { rules: [...gateRules, SECRETS_READ] });
    expect(one(run({ evidence: [reads] }).findings, (f) => f.facts.facet === "role").severity.assigned).toBe("high");
    const other = roleRecord("ops-gate", { rules: widenedNames });
    expect(one(run({ evidence: [other] }).findings, (f) => f.facts.facet === "role")).toMatchObject({
      title: TITLES.role_escalation,
      severity: { assigned: "high" },
    });
  });

  it("reports each aws-auth system:masters mapping and the first observation of legacy token use", () => {
    const auth = facet(findings, "aws_auth");
    expect(auth).toHaveLength(2);
    expect(auth.map((f) => f.facts.entry_kind).sort()).toEqual(["role", "user"]);
    const role = one(auth, (f) => f.facts.entry_kind === "role");
    expect(role).toMatchObject({
      title: TITLES.aws_auth_masters,
      severity: { assigned: "high" },
      facts: { principal_h: ADMIN_ROLE_H, masters_count: 2, map_roles: 2, map_users: 1, entries: 1 },
    });
    // Entries sort by keyed hash: the admin role's hash sorts before the node role's.
    expect(role.evidence[0]?.fields).toEqual(["material.map_roles[0]"]);
    const legacy = one(findings, (f) => f.facts.facet === "legacy_tokens");
    expect(legacy).toMatchObject({
      title: TITLES.legacy_tokens,
      severity: { assigned: "high" },
      facts: {
        legacy_tokens_total: 3,
        stale_tokens_total: 1,
        counter_moved: false,
        first_seen: true,
        delta_known: false,
      },
      attack: { attck: ["T1550.001"] },
    });
    expect(legacy.coverage_note).toBeUndefined();
    expect(legacy.evidence[0]?.fields[0]).toBe("material.serviceaccount_legacy_tokens_total");
    expect(findings).toHaveLength(16);
  });

  it("emits schema-valid findings inside the band with reproducible fingerprints", () => {
    for (const f of findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(V012.fingerprint(f)).toBe(f.fingerprint);
      expect(sevRank(f.severity.assigned)).toBeGreaterThanOrEqual(sevRank(V012.band[0]));
      expect(sevRank(f.severity.assigned)).toBeLessThanOrEqual(sevRank(V012.band[1]));
      expect(f.remediation_template).toBe("R-09");
      expect(V012.titles).toContain(f.title);
    }
    expect(new Set(findings.map((f) => f.fingerprint)).size).toBe(findings.length);
    const again = run({ evidence: v012RbacEstate(), changes: v012RbacChanges() }).findings;
    expect(again.map((f) => f.finding_id)).toEqual(findings.map((f) => f.finding_id));
  });

  it("keeps the reconciled shapes silent: bootstrap bindings, the cluster-admin→system:masters CRB, platform default roles", () => {
    const quiet = run({
      evidence: [
        bindingRecord("system:discovery", {
          systemRole: true,
          subjects: [authenticated()],
          bootstrapDefault: true,
        }),
        bindingRecord("cluster-admin", { clusterAdmin: true, subjects: [masters()] }),
        // A Role named cluster-admin is a namespaced role, not the ClusterRole.
        bindingRecord("ns-role", { scope: "Namespace", roleKind: "Role", clusterAdmin: true, subjects: [user()] }),
        roleRecord("system:controller:expand-controller", { rules: [SECRETS_READ] }),
        roleRecord("eks:addon-manager", {
          rules: [
            { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate", "bind"] },
          ],
        }),
        roleRecord("edit", { aggregation: true, rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get"] }] }),
        roleRecord("ns-wild", { scope: "Namespace", rules: [WILDCARD] }),
        roleRecord("named-secret", {
          rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"], resourceNames: ["one"] }],
        }),
        roleRecord("apps-wild-verbs", { rules: [{ apiGroups: ["apps"], resources: ["deployments"], verbs: ["*"] }] }),
      ],
    });
    expect(quiet.findings).toEqual([]);
  });

  it("grades a system: or eks: name on its grant: the prefix is color, the exact reconciled shape is the exemption", () => {
    const graded = run({
      evidence: [
        // A platform-named wildcard role is still a wildcard role.
        roleRecord("eks:az-poller", { rules: [WILDCARD] }),
        // Not in the platform's exact set: its secrets read is graded.
        roleRecord("eks:evil", { rules: [SECRETS_READ] }),
        roleRecord("system:controller:evil", { rules: [SECRETS_READ] }),
        // A bootstrap name whose subjects moved is not the reconciled shape.
        bindingRecord("system:discovery", { systemRole: true, subjects: [authenticated(), anonymous()] }),
        bindingRecord("system:evil", { clusterAdmin: true, subjects: [user()] }),
        // cluster-admin to system:masters plus anyone else is not the reconciled bootstrap binding.
        bindingRecord("cluster-admin", { clusterAdmin: true, subjects: [masters(), group()] }),
      ],
    });
    expect(graded.findings.map((f) => f.title).sort()).toEqual(
      [
        TITLES.role_wildcard,
        TITLES.role_secrets,
        TITLES.role_secrets,
        TITLES.binding_anonymous,
        TITLES.binding_admin,
        TITLES.binding_admin,
      ].sort(),
    );
    const azPoller = one(graded.findings, (f) => f.facts.wildcard === true);
    expect(azPoller.facts).toMatchObject({ eks_named: true, platform_default: true });
    expect(graded.findings.filter((f) => f.facts.system_named === true)).toHaveLength(3);
  });

  it("holds the scanner's own binding and reader to their expected shape; any widening is CRITICAL", () => {
    const out2 = run({ evidence: v012SelfWidenedEstate() });
    const binding = one(out2.findings, (f) => f.facts.self_binding === true);
    expect(binding).toMatchObject({
      title: TITLES.self_binding_widened,
      severity: { floor: "critical", assigned: "critical" },
      facts: { role_cluster_admin: true, role_self_reader: false, foreign_subjects: 0 },
    });
    const role = one(out2.findings, (f) => f.facts.self_reader === true);
    expect(role).toMatchObject({
      title: TITLES.self_role_widened,
      severity: { assigned: "critical" },
      facts: { secrets_read: true, read_only: true },
    });
    expect(out2.findings).toHaveLength(4);
    // The expected shape: the reader role bound to the scanner's SA and nothing else.
    const expected = run({
      evidence: [
        bindingRecord("wardensec-reader", { selfReader: true, subjects: [selfSa()], selfBinding: true }),
        roleRecord("wardensec-reader", {
          selfReader: true,
          rules: [{ apiGroups: [""], resources: ["pods", "configmaps"], verbs: ["get", "list", "watch"] }],
        }),
      ],
    });
    expect(expected.findings).toEqual([]);
    // A foreign subject beside the scanner's SA, or a write verb on the reader, widens it.
    const foreign = run({
      evidence: [
        bindingRecord("wardensec-reader", { selfReader: true, subjects: [selfSa(), group()], selfBinding: true }),
        roleRecord("wardensec-reader", {
          selfReader: true,
          rules: [{ apiGroups: [""], resources: ["pods"], verbs: ["get", "list", "delete"] }],
        }),
      ],
    });
    expect(foreign.findings.map((f) => f.title).sort()).toEqual(
      [TITLES.self_binding_widened, TITLES.self_role_widened].sort(),
    );
    expect(one(foreign.findings, (f) => f.facts.self_binding === true).facts.foreign_subjects).toBe(1);
    expect(one(foreign.findings, (f) => f.facts.self_reader === true).facts.read_only).toBe(false);
  });

  it("names the role rules unobserved when the binding's role is absent from the snapshot", () => {
    const out2 = run({ evidence: [bindingRecord("everyone-edit", { role: "edit", subjects: [authenticated()] })] });
    const f = out2.findings[0] as Finding;
    expect(f).toMatchObject({ title: TITLES.binding_authenticated, severity: { assigned: "high" } });
    expect(f.facts).toMatchObject({ role_known: false, role_joined: false });
    expect(f.coverage_note).toMatch(/role rules unobserved/);
    expect(f.evidence).toHaveLength(1);
  });

  it("passes EKS's KMS storage migrator only in the shape EKS ships and bound as EKS binds it", () => {
    const rules = [
      { apiGroups: [""], resources: ["configmaps", "secrets"], verbs: ["get", "list", "patch", "watch"] },
      { apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["create", "get", "list", "watch"] },
    ];
    const role = roleRecord("eks:kms-storage-migrator", { rules });
    const binding = bindingRecord("eks:kms-storage-migrator", { subjects: [user()] });
    const shipped = { ...role, volatile: { shipped: true } };
    const asShipped = { ...binding, volatile: { shipped_subjects: true } };
    const secrets = (evidence: EvidenceRecord[]) =>
      facet(run({ evidence }).findings, "role").map((f) => [f.title, f.severity.assigned]);
    expect(secrets([shipped, asShipped])).toEqual([]);
    // A role of that name in any other shape, or bound to anyone else, is judged like any role.
    expect(secrets([role, asShipped])).toEqual([[TITLES.role_secrets, "high"]]);
    expect(secrets([shipped, { ...binding, volatile: { shipped_subjects: false } }])).toEqual([
      [TITLES.role_secrets, "high"],
    ]);
  });

  it("files HIGH an aws-auth mapping to a name Kubernetes or EKS keep for their own components", () => {
    const record = awsAuthRecord({
      roles: [
        { arn_h: ADMIN_ROLE_H, groups: [] },
        { arn_h: NODE_ROLE_H, groups: ["system:nodes"] },
      ],
    });
    // The collector names which sorted entries take a reserved name: here the first.
    const out = run({ evidence: [{ ...record, volatile: { reserved: { map_roles: [0], map_users: [] } } }] });
    const named = facet(out.findings, "aws_auth_reserved_name");
    expect(named.map((f) => [f.facts.principal_h, f.severity.assigned])).toEqual([[ADMIN_ROLE_H, "high"]]);
    expect(V012.fingerprint(named[0] as Finding)).toBe(named[0]?.fingerprint);
    expect(facet(run({ evidence: [record] }).findings, "aws_auth_reserved_name")).toEqual([]);
  });

  it("treats an unparseable aws-auth as undecidable and groups invalid entries", () => {
    const out2 = run({
      evidence: [
        awsAuthRecord({
          parse_ok: false,
          roles: [
            { arn_h: "invalid", groups: ["system:masters"] },
            { arn_h: "invalid", groups: ["system:masters"] },
          ],
        }),
      ],
    });
    const unparsed = one(out2.findings, (f) => f.facts.facet === "aws_auth_unparsed");
    expect(unparsed).toMatchObject({ title: TITLES.aws_auth_unparsed, severity: { assigned: "high" } });
    expect(unparsed.coverage_note).toMatch(/undecidable/);
    const invalid = one(out2.findings, (f) => f.facts.facet === "aws_auth");
    expect(invalid.facts).toMatchObject({ principal_h: "invalid", entries: 2 });
    expect(invalid.evidence[0]?.fields).toEqual(["material.map_roles[0]", "material.map_roles[1]"]);
    expect(V012.fingerprint(invalid)).toBe(invalid.fingerprint);
  });
});

describe("V-012 cluster-admin surface: EKS access entries, creator admin and control-plane events", () => {
  const out = run({ evidence: v012EksEstate(), events: v012Events() });
  const findings = out.findings;

  // allowlists.cluster_admins: a named human's standing admin takes one step while the entry is live, states the
  // floor it would have had (I10), and takes nothing once the review has run out.
  it("lowers an access entry and an aws-auth mapping a live cluster_admins entry names by one step, a lapsed entry by none", () => {
    const evidence = [...v012EksEstate(), ...v012RbacEstate()];
    const live = [{ h: ADMIN_ROLE_H, reviewed: "2026-09-01", expires: "2026-11-30" }];
    const out = run({ evidence, policy: { cluster_admins_h: live } });
    const entry = one(facet(out.findings, "access_entry"), (f) => f.facts.principal_h === ADMIN_ROLE_H);
    expect(entry).toMatchObject({
      severity: { floor: "medium", assigned: "medium" },
      facts: {
        cluster_admin: true,
        cluster_admin_expires: "2026-11-30",
        floor_without_allowlist: "high",
      },
    });
    const mapping = one(facet(out.findings, "aws_auth"), (f) => f.facts.principal_h === ADMIN_ROLE_H);
    expect(mapping).toMatchObject({
      severity: { floor: "medium", assigned: "medium" },
      facts: { cluster_admin: true, floor_without_allowlist: "high" },
    });
    // Another principal's entry lowers nothing here.
    expect(
      facet(out.findings, "aws_auth")
        .filter((f) => f.facts.principal_h !== ADMIN_ROLE_H)
        .every((f) => f.severity.assigned === "high"),
    ).toBe(true);
    // Lapsed: named on the finding, the floor back where it was.
    const lapsed = run({
      evidence,
      policy: { cluster_admins_h: [{ h: ADMIN_ROLE_H, reviewed: "2026-05-01", expires: "2026-07-30" }] },
    });
    const stale = one(facet(lapsed.findings, "access_entry"), (f) => f.facts.principal_h === ADMIN_ROLE_H);
    expect(stale.severity.assigned).toBe("high");
    expect(stale.facts).toMatchObject({ cluster_admin: false, cluster_admin_expired: true });
    expect(stale.facts.floor_without_allowlist).toBeUndefined();
  });

  it("flags cluster-admin and admin access entries, never view-only or node entries", () => {
    const entries = facet(findings, "access_entry");
    expect(entries).toHaveLength(2);
    expect(entries.every((f) => f.region === REGION && f.cluster === undefined)).toBe(true);
    const admin = one(entries, (f) => f.facts.cluster_admin_policy === true);
    expect(admin).toMatchObject({
      title: TITLES.access_entry_cluster_admin,
      severity: { assigned: "high" },
      facts: { system_masters: true, entry_type: "STANDARD", principal_h: ADMIN_ROLE_H, policies: 1, groups: 1 },
    });
    const nsAdmin = one(entries, (f) => f.facts.admin_policy === true && f.facts.cluster_admin_policy === false);
    expect(nsAdmin).toMatchObject({
      title: TITLES.access_entry_admin,
      facts: { admin_policy_cluster_scope: false, system_masters: false },
    });
    const creator = one(findings, (f) => f.facts.facet === "bootstrap_admin");
    expect(creator).toMatchObject({
      title: TITLES.bootstrap_admin,
      severity: { assigned: "high" },
      facts: { authentication_mode: "API_AND_CONFIG_MAP", creator_entry_visible: true },
    });
    expect(creator.evidence[0]?.fields).toEqual(["material.accessConfig"]);
  });

  it("groups successful access-entry writes per principal and event, elevating non-deployer admin grants", () => {
    const events = facet(findings, "event");
    expect(events).toHaveLength(4);
    expect(events.every((f) => f.mode === "log" && f.region === REGION)).toBe(true);
    const created = one(events, (f) => f.facts.event_name === "CreateAccessEntry");
    expect(created).toMatchObject({
      title: TITLES.access_entry_event,
      severity: { floor: "critical", assigned: "critical" },
      facts: { deployer: false, system_masters: true, admin_policy: false, events: 1, in_org: true },
    });
    expect(created.resources[0]).toMatchObject({ handle: "user-7", asset_class: "identity" });
    expect(created.evidence[0]?.fields).toEqual(["event_name", "principal.is_deployer", "request"]);
    const associated = one(events, (f) => f.facts.event_name === "AssociateAccessPolicy" && f.facts.deployer === false);
    expect(associated).toMatchObject({
      severity: { assigned: "critical" },
      facts: { admin_policy: true, cluster_scope: true },
    });
    const byDeployer = one(events, (f) => f.facts.deployer === true);
    expect(byDeployer).toMatchObject({
      title: TITLES.access_entry_event_deployer,
      severity: { floor: "high", assigned: "high" },
      facts: { admin_policy: false, cluster_scope: false, principal_h: PRINCIPAL_H2 },
    });
    // The denied UpdateAccessEntry produced nothing; the successful one widening to system:masters is CRITICAL.
    const updated = one(events, (f) => f.facts.event_name === "UpdateAccessEntry");
    expect(updated).toMatchObject({
      title: TITLES.access_entry_event,
      severity: { assigned: "critical" },
      facts: { deployer: false, system_masters: true, events: 1 },
    });
    for (const f of events) expect(V012.fingerprint(f)).toBe(f.fingerprint);
    expect(findings).toHaveLength(7);
  });

  it("marks an out-of-org caller as an external principal and takes the +1", () => {
    const out2 = run({
      events: [
        {
          ...eksEvent({ name: "CreateAccessEntry", request: { "kubernetesGroups.systemMasters": false } }),
          principal: { ...eksEvent().principal, in_org: false },
        },
      ],
    });
    const f = out2.findings[0] as Finding;
    expect(f.exposure).toEqual({ internet: false, external_principal: true });
    expect(f.facts.in_org).toBe(false);
    expect(f.severity.floor).toBe("high");
  });

  it("injection: attacker-controlled request strings and names never flip the verdict or the severity", () => {
    // A customer policy ARN arrives as a handle; a Token that merely names the admin policy is not an AWS-owned ARN.
    const evil = run({
      events: [
        eksEvent({
          name: "AssociateAccessPolicy",
          request: { policyArn: "res-4242", "accessScope.type": "cluster", clusterName: "res-1" },
        }),
      ],
    });
    const f = evil.findings[0] as Finding;
    expect(f.facts).toMatchObject({ admin_policy: false, cluster_scope: true });
    expect(f.severity.assigned).toBe("high");
    const honest = run({
      events: [
        eksEvent({
          name: "AssociateAccessPolicy",
          request: { policyArn: CLUSTER_ADMIN_POLICY, "accessScope.type": "cluster" },
        }),
      ],
    });
    expect(honest.findings[0]?.severity.assigned).toBe("critical");
    // The same estate with every untrusted string rewritten: identical verdicts, severities and facts.
    const plain = run(v012Estate()).findings;
    const rewritten = run({
      ...v012Estate(),
      evidence: v012Estate().evidence?.map((r) => ({
        ...r,
        untrusted: Object.fromEntries(Object.keys(r.untrusted).map((k, i) => [k, `STR#${9000 + i}`])),
      })),
    }).findings;
    const shape = (f: Finding) => ({
      title: f.title,
      assigned: f.severity.assigned,
      facts: f.facts,
      fingerprint: f.fingerprint,
    });
    expect(rewritten.map(shape)).toEqual(plain.map(shape));
    expect(JSON.stringify(plain)).not.toMatch(/STR#|‹/);
  });
});

describe("V-012 cluster-admin surface: diff clauses", () => {
  it("emits the aws-auth drift finding keyed on the drifted content and the legacy delta against the baseline", () => {
    const ctx = buildRuleCtx(RuleCtxInput.parse(driftInput()));
    const out = runEngine([V012], ctx, "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    const drift = one(out.findings, (f) => f.facts.facet === "aws_auth_drift");
    expect(drift).toMatchObject({
      title: TITLES.aws_auth_drift,
      mode: "diff",
      severity: { assigned: "high" },
      facts: { changed_paths: 2, masters_changed: true, masters_count: 1, map_roles: 2 },
    });
    expect(drift.evidence[0]?.fields).toContain("material.map_roles");
    expect(V012.fingerprint(drift)).toBe(drift.fingerprint);
    const legacy = one(out.findings, (f) => f.facts.facet === "legacy_tokens");
    expect(legacy.facts).toMatchObject({ legacy_tokens_total: 8, counter_moved: true, delta_known: true, delta: 5 });
    expect(legacy.coverage_note).toBeUndefined();
    // The standing masters entry is still its own finding, so the differ can mark it CHANGED on the cited path.
    expect(one(out.findings, (f) => f.facts.facet === "aws_auth").facts.principal_h).toBe(ADMIN_ROLE_H);
    // The drift fingerprint follows the drifted content: another content is another finding.
    const otherContent = { ...driftInput() };
    const [auth] = otherContent.evidence ?? [];
    if (auth === undefined) throw new Error("drift input carries the aws-auth record first");
    otherContent.evidence = [{ ...auth, ahash: "f".repeat(64) }, ...(otherContent.evidence ?? []).slice(1)];
    const other = runEngine([V012], buildRuleCtx(RuleCtxInput.parse(otherContent)), "detect");
    expect(other.findings.find((f) => f.facts.facet === "aws_auth_drift")?.fingerprint).not.toBe(drift.fingerprint);
  });

  it("gates the legacy finding on a first observation or a counter that moved up, keyed on the metrics record", () => {
    const metrics = metricsRecord({ legacy: 5 });
    const prior = baselineLegacyFinding(metrics, 5);
    // A quiet counter: no finding, so the board's copy RESOLVES.
    expect(run({ evidence: [metrics], history: { baseline: [prior] } }).findings).toEqual([]);
    // The record's first observation.
    const first = run({ evidence: [metrics], changes: [newRecord(metrics)] }).findings;
    expect(first[0]?.facts).toMatchObject({ first_seen: true, counter_moved: false, delta_known: false });
    expect(first[0]?.coverage_note).toBeUndefined();
    expect(run({ evidence: [metrics], run: { ...baseInput().run, bootstrap: true } }).findings).toHaveLength(1);
    // The counter moved but not up (a replica restart): nothing.
    const moved = (record: typeof metrics) => [
      {
        eid: record.eid,
        kind: "CHANGED" as const,
        changed_paths: [
          { path: "material.serviceaccount_legacy_tokens_total", from_hash: "1".repeat(64), to_hash: "2".repeat(64) },
        ],
      },
    ];
    expect(run({ evidence: [metrics], changes: moved(metrics), history: { baseline: [prior] } }).findings).toEqual([]);
    // Moved up against the baseline's copy: the same fingerprint carries the delta.
    const seven = metricsRecord({ legacy: 7 });
    const out = run({ evidence: [seven], changes: moved(seven), history: { baseline: [prior] } });
    expect(out.findings[0]?.fingerprint).toBe(prior.fingerprint);
    expect(out.findings[0]?.facts).toMatchObject({
      delta_known: true,
      delta: 2,
      counter_moved: true,
      first_seen: false,
    });
    // Moved with no baseline copy: the delta is unknown and the note says so.
    const unknown = run({ evidence: [seven], changes: moved(seven) });
    expect(unknown.findings[0]?.coverage_note).toMatch(/no baseline counter/);
  });

  it("ignores rotation-only changes and changes outside the aws-auth principal set", () => {
    const auth = awsAuthRecord({ roles: [{ arn_h: NODE_ROLE_H, groups: ["system:nodes"] }] });
    const rotated = run({
      evidence: [auth],
      changes: [
        {
          eid: auth.eid,
          kind: "CHANGED",
          reason: "fingerprint_key_rotated",
          changed_paths: [{ path: "material.map_roles[0].arn_h", from_hash: "1".repeat(64), to_hash: "2".repeat(64) }],
        },
      ],
    });
    expect(rotated.findings).toEqual([]);
  });
});

describe("V-012 cluster-admin surface: negative, empty and contract", () => {
  it("is silent on a clean cluster", () => {
    expect(run(v012CleanEstate()).findings).toEqual([]);
  });

  it("is UNOBSERVED, never clean, when the k8s, eks or events collector failed (I9)", () => {
    const failed = (collector: "k8s" | "eks" | "cloudtrail-events") => [
      ...healthyReceipts().filter((r) => r.collector !== collector),
      collector === "k8s"
        ? receipt("k8s", { cluster: CLUSTER, status: "FAILED", reason: "AccessDenied" })
        : receipt(collector, { status: "FAILED", reason: "AccessDenied" }),
    ];
    for (const collector of ["k8s", "eks", "cloudtrail-events"] as const) {
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ ...v012Estate(), receipts: failed(collector) })));
      const out = runEngine([V012], ctx, "detect");
      // Per check: exactly the checks that read the failed collector are skipped and say nothing; the others judge what
      // was read.
      const blind = (V012.checks ?? [])
        .filter((c) => c.needs.some((n) => collectorForNeed(n) === collector))
        .map((c) => c.id);
      expect(out.skipped.map((x) => x.check)).toEqual(blind);
      expect(out.findings.filter((f) => blind.includes(String(f.facts.facet)))).toEqual([]);
      expect(out.unobserved.some((u) => u.rule_id === "V-012" && u.status === "FAILED")).toBe(true);
    }
    const k8s = runEngine(
      [V012],
      buildRuleCtx(RuleCtxInput.parse(baseInput({ ...v012Estate(), receipts: failed("k8s") }))),
      "detect",
    );
    expect(k8s.skipped.flatMap((x) => x.missing).sort()).toEqual([
      "k8s.aws_auth",
      "k8s.aws_auth",
      "k8s.aws_auth",
      "k8s.aws_auth",
      "k8s.metrics",
      "k8s.rbac_binding",
      "k8s.rbac_role",
      "k8s.rbac_role",
    ]);
  });

  it("does not claim a namespace-scoped admin policy or a view policy is admin", () => {
    const out = run({
      evidence: [
        accessEntryRecord("viewer", {
          principal_h: PRINCIPAL_H2,
          policies: [{ policyArn: VIEW_POLICY, scope: "cluster" }],
        }),
        eksClusterRecord("no-config"),
        eksClusterRecord("config-map-mode", { mode: "CONFIG_MAP" }),
      ],
    });
    expect(out.findings).toEqual([]);
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-012.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class|\.labels|\.tags/);
  });

  it("agrees with the rule contract and its catalog row", () => {
    expect(V012).toMatchObject({
      id: "V-012",
      title: "Cluster-admin surface",
      pack: "core",
      band: ["medium", "critical"],
      remediation: "R-09",
      eventWatch: ["CreateAccessEntry", "AssociateAccessPolicy", "UpdateAccessEntry"],
    });
    expect([...V012.mode].sort()).toEqual(["diff", "log", "state"]);
    expect(V012.needs).toContain("ev:eks");
    expect(V012.titles).toEqual(Object.values(TITLES));
  });

  it("passes every fixture scenario through the fixture runner, and the files on disk match the scenarios", () => {
    for (const spec of V012_FIXTURES) {
      const fixture = RuleFixture.parse(spec.fixture);
      expect(runFixture(V012, fixture).failures, spec.rel).toEqual([]);
      const onDisk = loadRuleFixture(spec.rel);
      expect(onDisk, spec.rel).toEqual(fixture);
    }
    const kinds = V012_FIXTURES.map((f) => f.fixture.kind);
    expect(kinds).toContain("positive");
    expect(kinds).toContain("negative");
    expect(kinds).toContain("empty");
    const declared = [...V012.fixtures.positive, ...V012.fixtures.negative, ...V012.fixtures.empty].sort();
    expect(declared).toEqual(V012_FIXTURES.map((f) => f.rel).sort());
    expect(allSas().class).toBe("all_serviceaccounts");
  });
});

it("keeps signed access-entry suspend and undo out of event findings while still reporting risky posture", () => {
  const role = "1".repeat(32);
  const key = "2".repeat(32);
  const target = { arn_h: "3".repeat(32), type: "AWS::EKS::AccessEntry", handle: "res-991" };
  const update = {
    ...eksEvent({
      name: "UpdateAccessEntry",
      time: NOW,
      type: "AssumedRole",
      session_issuer_h: role,
      access_key_h: key,
      request: { "kubernetesGroups.systemMasters": true },
    }),
    resources: [target],
  };
  const associate = {
    ...eksEvent({
      name: "AssociateAccessPolicy",
      time: NOW,
      type: "AssumedRole",
      session_issuer_h: role,
      access_key_h: key,
      request: { policyArn: CLUSTER_ADMIN_POLICY },
    }),
    resources: [target],
  };
  const session = {
    act12: "a".repeat(12),
    mode: "revert" as const,
    account: ACCOUNT,
    role_h: role,
    key_h: key,
    targets_h: [target.arn_h],
    apis: ["eks:UpdateAccessEntry", "eks:AssociateAccessPolicy"],
    from: new Date(Date.parse(NOW) - 60_000).toISOString(),
    to: new Date(Date.parse(NOW) + 60_000).toISOString(),
  };
  const evaluate = (events: EventRecord[], s: SelfDefendSessionKeyed = session) => {
    const estate = baseInput({ evidence: v012EksEstate(), events });
    return run({
      ...estate,
      run: {
        ...estate.run,
        self_defend_sessions: [{ ...s, apis: [...s.apis], targets_h: [...s.targets_h] }],
      },
    }).findings;
  };
  const suspend = { ...update, request: {} };
  expect(facet(evaluate([suspend], { ...session, mode: "act" }), "event")).toEqual([]);
  const signed = evaluate([update, associate]);
  expect(facet(signed, "event")).toEqual([]);
  expect(facet(signed, "access_entry")).toHaveLength(2);
  for (const e of [update, associate]) {
    for (const wrong of [
      { ...session, key_h: "4".repeat(32) },
      { ...session, role_h: "5".repeat(32) },
      { ...session, targets_h: ["6".repeat(32)] },
      { ...session, account: OTHER_ACCOUNT },
      { ...session, apis: ["eks:DescribeAccessEntry"] },
      { ...session, to: session.from },
    ]) {
      expect(facet(evaluate([e], wrong), "event")).toMatchObject([{ severity: { assigned: "critical" } }]);
    }
  }
  const create = { ...update, event_name: "CreateAccessEntry" };
  expect(facet(evaluate([create], { ...session, apis: ["eks:CreateAccessEntry"] }), "event")).toMatchObject([
    { severity: { assigned: "critical" } },
  ]);
});

it("matches an association without a resource ARN only when the snapshot identifies the exact entry", () => {
  const keyed = keyedHasher();
  const principal = keyed("operator");
  const entry: EvidenceRecord = {
    ...accessEntryRecord("operator", { principal_h: principal }),
    cluster_attribution: { basis: "eks_api", cluster: CLUSTER },
  };
  const key = keyed("session key");
  const role = keyed("act role");
  const event = eksEvent({
    name: "AssociateAccessPolicy",
    time: NOW,
    type: "AssumedRole",
    session_issuer_h: role,
    access_key_h: key,
    request: {
      policyArn: CLUSTER_ADMIN_POLICY,
      "accessEntry.principal_h": principal,
      "accessEntry.cluster_h": keyed(CLUSTER),
    },
  });
  const evaluate = (evidence: EvidenceRecord[]) => {
    const estate = baseInput({ events: [event], evidence });
    return runDetection({
      rules: [V012],
      ctx: RuleCtxInput.parse({
        ...estate,
        run: {
          ...estate.run,
          self_defend_sessions: [
            {
              act12: "a".repeat(12),
              mode: "revert",
              account: ACCOUNT,
              role_h: role,
              key_h: key,
              targets_h: [entry.resource.stable_id_h],
              apis: ["eks:AssociateAccessPolicy"],
              from: NOW,
              to: NOW,
            },
          ],
        },
      }),
      iamPosture: {
        keyed,
        arn: () => undefined,
        pattern: () => undefined,
        incomplete: () => false,
        orgPath: () => undefined,
      },
    });
  };
  expect(facet(evaluate([entry]).findings, "event")).toEqual([]);
  const stale = { ...entry, observed_at: new Date(Date.parse(NOW) - 1000).toISOString() };
  const other = { ...entry, cluster_attribution: { basis: "eks_api" as const, cluster: "another-cluster" } };
  for (const record of [stale, other]) {
    expect(facet(evaluate([record]).findings, "event")).toMatchObject([{ severity: { assigned: "critical" } }]);
  }
});

describe("installation access entries", () => {
  let n = 0;
  const create = (role: string, groups: string[], extra: Record<string, unknown> = {}) => {
    const raw = normaliseCloudTrailRecord(
      {
        eventID: `01200002-1234-4abc-8def-${String(++n).padStart(12, "0")}`,
        eventTime: at(-98),
        eventName: "CreateAccessEntry",
        eventSource: "eks.amazonaws.com",
        awsRegion: REGION,
        readOnly: false,
        recipientAccountId: ACCOUNT,
        userIdentity: {
          type: "AssumedRole",
          accountId: ACCOUNT,
          arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Deploy/AWSCloudFormation`,
          invokedBy: "cloudformation.amazonaws.com",
          sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy` } },
        },
        requestParameters: {
          principalArn: `arn:aws:iam::${ACCOUNT}:role/${role}`,
          clusterName: CLUSTER,
          kubernetesGroups: groups,
          ...extra,
        },
      },
      {
        keyed,
        handles: new HandleTable(),
        orgAccounts: new Set([ACCOUNT]),
        ipClass: new IpClassifier([]),
        ...installContextOf("aws", ACCOUNT, [], "1", "eks"),
      },
    );
    if (!raw.ok) throw new Error(raw.detail);
    return raw.record;
  };
  const check = (entries: EventRecord[], window = true, stack = true, readEnd?: string) => {
    const open = windowOpen(-100).map((e) =>
      e.event_name === "TagRole" && stack
        ? {
            ...e,
            request: {
              ...e.request,
              "deployWindow.stack_h.0": keyed(`${REGION} wardensec-cluster`),
              "deployWindow.stack_h.1": keyed(`${REGION} wardensec-gate`),
            },
          }
        : e,
    );
    const input = deployInput(
      window ? [...open, ...entries, ...(readEnd ? [] : windowClose(-90))] : entries,
      readEnd ? { read_end: readEnd } : {},
    );
    return facet(
      run({ ...input, run: { ...input.run, self_access_clusters: [{ region: REGION, name_h: keyed(CLUSTER) }] } })
        .findings,
      "event",
    );
  };
  it.each([
    ["Wardensec-Defend-K8s", "wardensec-defend"],
    ["Wardensec-Gate-Kube", "wardensec-gate"],
    ["Wardensec-Gate-Retire-Kube", "wardensec-retire"],
    ["Wardensec-Installer", "wardensec-installers"],
  ])("proves only the exact entry for %s", (role, group) => {
    const valid = create(role, [group], {
      username:
        role === "Wardensec-Defend-K8s"
          ? "wardensec-defend:{{SessionName}}"
          : role === "Wardensec-Installer"
            ? "wardensec-installer"
            : group,
    });
    expect(check([valid], true, true, at(-91))).toMatchObject([
      { facts: { install_own: true }, severity: { assigned: "info" } },
    ]);
    expect(check([valid], true, true, at(-80))[0]?.severity.assigned).toBe("high");
    expect(check([valid], true, false, at(-91))[0]?.severity.assigned).toBe("high");
    expect(check([valid], true, false)[0]?.severity.assigned).toBe("high");
    expect(check([valid])).toMatchObject([{ facts: { install_own: true }, severity: { assigned: "info" } }]);
    expect(check([valid], false)[0]?.severity.assigned).toBe("high");
    for (const wrong of [
      create("Other", [group]),
      create(role, ["wrong"]),
      create(role, [group, "system:masters"]),
      create(role, [group], { policyArn: CLUSTER_ADMIN_POLICY }),
      create(role, [group], { clusterName: "elsewhere" }),
      create(role, [group], { username: "other" }),
    ]) {
      const rows = check([valid, wrong]);
      expect(rows).toHaveLength(2);
      expect(rows.find((f) => f.facts.install_own)?.evidence.map((c) => c.ref)).toEqual([valid.tid]);
      expect(rows.some((f) => ["high", "critical"].includes(f.severity.assigned))).toBe(true);
    }
  });
});
