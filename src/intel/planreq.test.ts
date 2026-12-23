import { describe, expect, it } from "vitest";
import { compositeHash } from "../correlate/lineage.js";
import type { ExactTarget } from "../defend/case-input.js";
import { ACCOUNT, event, evidence, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type EvidenceRecord, eidFor } from "../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { KeyedHash } from "../model/primitives.js";
import { readTarget } from "../verifier/parse.js";
import { instanceTarget, keyTarget, podTarget, roleTarget, userTarget } from "../verifier/testing/case-input.js";
import { type Actor, type ActorId, type ActorKind, actorIdOf } from "./actor.js";
import { buildCase, type CaseInput, type CaseStatement } from "./casefile.js";
import { buildCaseSeeds, type CaseSeed } from "./cases.js";
import { type Claim, type CodeClaim, checkClaim, checkCodeClaim } from "./claims.js";
import { buildPlanRequest, type PlanRequestInput, requestForDefend, statementIdOf } from "./planreq.js";
import type { CodeStatement } from "./status.js";
import { buildEvidenceStore, type EvidenceStore, type EvidenceStoreInput } from "./store.js";

// The CasePlanRequest is pure code. Targets come only from the fixed map over confirmed
// statements and lineage actors with an exact target; linked and network actors are context; the shared-role test keeps
// a role other callers use out of the request. A confirmed host finding can name an instance independently of
// role lineage. A pod is never proposed.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();

const U7 = h("1");
const U8 = h("2");
const U9 = h("3");
const RS = h("4"); // the lineage's session principal of role ops
const K7 = h("5");
const K8 = h("6");
const K_S = h("7");
const K9 = h("8");
const IP = h("9");
const R_OPS = h("a"); // session issuer: role ops
const R_SH = h("b"); // session issuer: role shared
const RS2 = h("c"); // the lineage's session principal of role shared
const K_S2 = h("d");
const RX = h("e"); // someone else's session of role shared
const KX = h("f");

function ev(n: number, min: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]>) {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(min),
      request: {},
      response_ref: undefined,
      resources: [],
      src: { ip_class: "tor_exit", ip_h: IP },
      ...over,
      principal: { ...base.principal, ...principal },
    }),
  ) as EventRecord;
}

const as7 = { arn_h: U7, handle: "user-7", access_key_h: K7 };
const as8 = { arn_h: U8, handle: "user-8", access_key_h: K8 };
const asOps = {
  arn_h: RS,
  handle: "user-10",
  type: "AssumedRole" as const,
  access_key_h: K_S,
  session_issuer_h: R_OPS,
  session_issuer_type: "Role" as const,
};
const asShared = { ...asOps, arn_h: RS2, handle: "user-11", access_key_h: K_S2, session_issuer_h: R_SH };
const E = {
  mint: ev(
    1,
    0,
    {
      event_name: "CreateAccessKey",
      response_ref: { access_key_h: K8 },
      resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
    },
    as7,
  ),
  use8: ev(2, 5, { event_name: "ListUsers", read_only: true }, as8),
  assume: ev(
    3,
    10,
    { event_source: "sts.amazonaws.com", event_name: "AssumeRole", response_ref: { access_key_h: K_S } },
    as8,
  ),
  cut: ev(4, 180, { event_source: "guardduty.amazonaws.com", event_name: "DeleteDetector" }, asOps),
  assume2: ev(
    5,
    20,
    { event_source: "sts.amazonaws.com", event_name: "AssumeRole", response_ref: { access_key_h: K_S2 } },
    as8,
  ),
  cut2: ev(6, 182, { event_source: "guardduty.amazonaws.com", event_name: "DeleteDetector" }, asShared),
  // Someone else's work through role shared, outside the lineage.
  bystander: ev(
    7,
    170,
    { event_name: "ListBuckets", read_only: true },
    {
      ...asShared,
      arn_h: RX,
      handle: "user-12",
      access_key_h: KX,
    },
  ),
  // Someone else from the same address.
  other: ev(8, 40, { event_name: "ListUsers", read_only: true }, { arn_h: U9, handle: "user-9", access_key_h: K9 }),
};
const EVENTS = Object.values(E);

function fnd(n: number, rule: string, tids: string[], at: string, facts: Finding["facts"] = {}): Finding {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`pr-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    first_seen: at,
    last_seen: at,
    evidence: tids.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts,
  } as Finding;
}
const FINDINGS = [
  fnd(1, "V-004", [E.mint.tid], T(0)),
  fnd(2, "V-024", [E.assume.tid, E.cut.tid], T(180), { check: "ALERT_CUT_EVENT" }),
  fnd(3, "V-024", [E.assume2.tid, E.cut2.tid], T(182), { check: "ALERT_CUT_EVENT" }),
];

const ACTIVITY = [
  { account: ACCOUNT, region: "us-east-1", read_from: T(-48 * 60), read_events: true, swept_keys_h: [] },
];
function store(activity: unknown[] = ACTIVITY): EvidenceStore {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T(200),
    horizon: T(190),
    evidence: [],
    events: EVENTS,
    findings: FINDINGS,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: {
      receipts: [],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
      activity,
    },
  } as EvidenceStoreInput);
}
const STORE = store();
const SEEDS = buildCaseSeeds(STORE, []).cases;
const SEED = SEEDS.find((s) => s.seed_refs.includes(E.mint.tid)) as CaseSeed;
const CLOSURE = {
  closure: [...SEED.seed_handles, ...EVENTS.map((e) => e.tid), "user-7", "user-8", "user-9", "user-10", "user-11"],
};

function stmt(claim: Claim): CaseStatement {
  const o = checkClaim(claim, CLOSURE, STORE);
  return { claim, status: o.status, proposed_by: "code", cites: o.cites };
}
function codeStmt(claim: CodeClaim): CodeStatement {
  const o = checkCodeClaim(claim, CLOSURE, STORE);
  return { claim, status: o.status, cites: o.cites };
}
const S = {
  minted: stmt({ t: "minted", parent: "user-7", child: E.use8.tid }),
  same_source: stmt({ t: "same_source", a: E.mint.tid, b: E.other.tid }),
};
const C = {
  ops: codeStmt({ t: "seen_active", subject: E.cut.tid }),
  shared: codeStmt({ t: "seen_active", subject: E.cut2.tid }),
};

function caseInput(statements: readonly CaseStatement[]): CaseInput {
  return {
    seed: SEED,
    statements,
    decided: {
      status: "active_attack",
      severity: "critical",
      severity_because: null,
      confidence: {
        level: "strong",
        basis: { statements_confirmed: 3, claim_kinds: 2, evidence_records: 5, independent_sources: 1, undecidable: 0 },
      },
    },
    prior: [],
    holds: [],
    coverage: { tick_ms: 300_000, verified: true, source_dark: false },
  };
}
const CASE = buildCase(caseInput(Object.values(S)), STORE);
const id = (kind: ActorKind, x: KeyedHash): ActorId => actorIdOf(kind, x);

const OPS = roleTarget("ops", ACCOUNT);
const SHARED = roleTarget("shared", ACCOUNT);
const EXACT: Record<string, ExactTarget> = {
  [id("principal", U7)]: { kind: "iam.user", target: userTarget("seven", ACCOUNT) },
  [id("principal", U8)]: { kind: "iam.user", target: userTarget("eight", ACCOUNT) },
  [id("principal", RS)]: { kind: "iam.role", target: OPS },
  [id("principal", RS2)]: { kind: "iam.role", target: SHARED },
  [id("principal", U9)]: { kind: "iam.user", target: userTarget("nine", ACCOUNT) },
  [id("access_key", K7)]: { kind: "iam.access_key", target: keyTarget("seven", "k7", ACCOUNT) },
  [id("access_key", K8)]: { kind: "iam.access_key", target: keyTarget("eight", "k8", ACCOUNT) },
  [id("access_key", K9)]: { kind: "iam.access_key", target: keyTarget("nine", "k9", ACCOUNT) },
  [id("session", K_S)]: { kind: "sts.session", issuer: OPS },
  [id("session", K_S2)]: { kind: "sts.session", issuer: SHARED },
};

function input(over: Partial<PlanRequestInput> = {}): PlanRequestInput {
  return {
    case: CASE,
    case_sha256: "c".repeat(64),
    built_at: T(200),
    statements: Object.values(S),
    code: Object.values(C),
    exact: EXACT,
    protected_arns: [],
    ...over,
  };
}
const items = (r: ReturnType<typeof buildPlanRequest>) =>
  (r?.requests ?? []).map((x) => `${x.action} ${String(x.target.arn)}${x.target.key_id ? ` ${x.target.key_id}` : ""}`);
const reason = (r: ReturnType<typeof buildPlanRequest>, a: ActorId) =>
  r?.not_suggested.filter((n) => n.actor_id === a).map((n) => n.reason);

describe("the scenario is real checker output", () => {
  it("confirms the statements and builds one case with lineage and linked actors", () => {
    expect([S.minted.status, S.same_source.status, C.ops.status, C.shared.status]).toEqual([
      "confirmed",
      "confirmed",
      "confirmed",
      "confirmed",
    ]);
    const entry = (a: ActorId) => CASE.actors.find((x) => x.actor_id === a)?.entry;
    expect(entry(id("access_key", K8))).toBe("lineage");
    expect(entry(id("session", K_S))).toBe("lineage");
    expect(entry(id("session", K_S2))).toBe("lineage");
    expect(entry(id("principal", U9))).toBe("linked");
  });
});

describe("buildPlanRequest: the fixed code map", () => {
  const r = buildPlanRequest(input(), STORE);

  it("deactivates the minted key, quarantines the lineage users and the session's role once", () => {
    expect(r?.urgency).toBe("active_attack");
    expect(items(r).sort()).toEqual(
      [
        `aws.iam.access_key.deactivate arn:aws:iam::${ACCOUNT}:user/eight ${String(keyTarget("eight", "k8", ACCOUNT).key_id)}`,
        `aws.iam.role.quarantine ${OPS.arn}`,
        `aws.iam.user.quarantine arn:aws:iam::${ACCOUNT}:user/eight`,
        `aws.iam.user.quarantine arn:aws:iam::${ACCOUNT}:user/seven`,
      ].sort(),
    );
    // The same role through its principal and its session is one item.
    expect(reason(r, id("session", K_S))?.concat(reason(r, id("principal", RS)) ?? [])).toEqual(["same_target"]);
  });

  it("cites at least one confirmed statement per item, by stable id", () => {
    expect(r?.requests.length).toBeGreaterThan(0);
    for (const [i, it] of (r?.requests ?? []).entries()) {
      expect(r?.because[i]?.length, it.action).toBeGreaterThan(0);
    }
    const key = r?.requests.findIndex((x) => x.action === "aws.iam.access_key.deactivate") ?? -1;
    expect(r?.because[key]).toContain(statementIdOf(S.minted.claim));
    const role = r?.requests.findIndex((x) => x.action === "aws.iam.role.quarantine") ?? -1;
    expect(r?.because[role]).toContain(statementIdOf(C.ops.claim));
  });

  it("time boxes each item with the catalog's default", () => {
    const box = Object.fromEntries((r?.requests ?? []).map((x) => [x.action, x.time_box_s]));
    expect(box["aws.iam.role.quarantine"]).toBe(3600);
    expect(box["aws.iam.access_key.deactivate"]).toBe(24 * 3600);
  });

  it("keeps a role someone else used in the last 24 hours out: the shared-role test", () => {
    expect(items(r).some((x) => x.includes("role/shared"))).toBe(false);
    expect(reason(r, id("session", K_S2))).toEqual(["shared_role"]);
    expect(reason(r, id("principal", RS2))).toEqual(["shared_role"]);
  });

  it("fails the shared-role test closed when key activity is not read for the whole 24 hours", () => {
    const short = store([{ ...ACTIVITY[0], read_from: T(0) }]);
    const q = buildPlanRequest(input(), short);
    expect(items(q).some((x) => x.includes("role.quarantine"))).toBe(false);
    expect(reason(q, id("session", K_S))).toEqual(["shared_role_unverified"]);
    const none = buildPlanRequest(input(), store([]));
    expect(reason(none, id("principal", RS))).toEqual(["shared_role_unverified"]);
  });

  it("leaves the origin's key alone when it was neither minted nor seen active", () => {
    expect(reason(r, id("access_key", K7))).toEqual(["key_not_minted_or_active"]);
  });

  it("passes the linked actor as context only", () => {
    expect(r?.context.map((c) => c.actor_id)).toContain(id("principal", U9));
    expect(reason(r, id("principal", U9))).toEqual(["linked"]);
    expect(r?.requests.some((x) => x.actor_id === id("principal", U9))).toBe(false);
  });

  it("asks for nothing on an actor without an exact target, and never on a protected ARN", () => {
    const { [id("principal", U7)]: _, ...rest } = EXACT;
    expect(reason(buildPlanRequest(input({ exact: rest }), STORE), id("principal", U7))).toEqual(["no_exact_target"]);
    const p = buildPlanRequest(input({ protected_arns: [String(OPS.arn)] }), STORE);
    expect(items(p).some((x) => x.includes("role/ops"))).toBe(false);
    expect(reason(p, id("session", K_S))).toEqual(["protected"]);
  });

  it("needs a confirmed statement: an unconfirmed one adds no target", () => {
    const weak = buildPlanRequest(
      input({
        statements: [{ ...S.minted, status: "undecidable" }],
        code: [{ ...C.ops, status: "undecidable" }],
      }),
      STORE,
    );
    expect(weak?.requests).toEqual([]);
    expect(reason(weak, id("access_key", K8))).toEqual(["key_not_minted_or_active"]);
    expect(reason(weak, id("session", K_S))).toEqual(["session_not_active"]);
  });

  it("asks for nothing on a contained or closed case", () => {
    for (const status of ["contained", "closed"] as const) {
      expect(buildPlanRequest(input({ case: { ...CASE, status } }), STORE)).toBeNull();
    }
    expect(buildPlanRequest(input({ case: { ...CASE, status: "suspected" } }), STORE)?.urgency).toBe("suspected");
  });
});

describe("workloads and network actors", () => {
  const extra = (actor_id: ActorId, kind: ActorKind, entry: Actor["entry"] = "lineage"): Actor => ({
    actor_id,
    kind,
    value: "res-9" as Actor["value"],
    first_seen: T(0),
    last_seen: T(0),
    entry,
    role_in_case: "child",
    evidence: [E.cut.tid],
  });
  const W1 = "a/w1" as ActorId;
  const W2 = "a/w2" as ActorId;
  const POD = "a/w3" as ActorId;
  const NET = "a/n1" as ActorId;
  const ASN = "a/n2" as ActorId;
  const actors = [
    ...CASE.actors,
    extra(W1, "workload"),
    extra(W2, "workload"),
    extra(POD, "workload"),
    extra(NET, "source_ip"),
    extra(ASN, "asn"),
  ];
  const vpc = "vpc-0123456789abcdef0";
  const exact: Record<string, ExactTarget> = {
    ...EXACT,
    [W1]: { kind: "ec2.instance", target: instanceTarget("i-0123456789abcdef0", ACCOUNT), vpc_id: vpc, role: OPS },
    [W2]: {
      kind: "ec2.instance",
      target: instanceTarget("i-0123456789abcdef1", ACCOUNT),
      vpc_id: vpc,
      role: roleTarget("web", ACCOUNT),
    },
    [POD]: { kind: "k8s.pod", target: podTarget("api"), node: null, role: OPS },
    [NET]: { kind: "ip", address: "203.0.113.7" },
  };
  const r = buildPlanRequest(input({ case: { ...CASE, actors }, exact }), STORE);

  const instance = "i-0123456789abcdef1";
  const region = "us-east-1";
  const record: EvidenceRecord = {
    ...evidence(),
    eid: eidFor("ec2.instance", ACCOUNT, region, instance),
    kind: "ec2.instance",
    source: { ...evidence().source, api: "ec2:DescribeInstances", region, request: {} },
    resource: { ...evidence().resource, type: "AWS::EC2::Instance", handle: "res-9" },
    volatile: {},
    untrusted: {},
    fingerprints: {},
    material: { "State.Name": "running" },
    asset_class: "none",
  };
  const host: Finding = {
    ...fnd(4, "V-047", [], T(180), { check: "EXPLOITATION_HERE", exploited: "here", network_vector: true }),
    region,
    resources: [{ type: record.resource.type, handle: record.resource.handle, asset_class: record.asset_class }],
    evidence: [{ ref: record.eid, fields: ["material.State.Name"], ahash_at_eval: record.ahash }],
    exposure: { internet: true, external_principal: false },
  };
  const hostStore = (f: Finding = host, records = [record]) =>
    buildEvidenceStore({
      run_id: RUN_ID,
      profile: "full",
      aws_now: T(200),
      horizon: T(190),
      history: STORE.history,
      aggregates: null,
      coverage: STORE.coverage,
      evidence: records,
      events: [],
      findings: [f],
    });
  const workload = { ...extra(W2, "workload"), evidence: [record.eid] };
  const standalone = input({
    case: { ...CASE, actors: [workload], findings: [host.finding_id] },
    statements: [],
    code: [],
    exact,
    host_findings: { [W2]: host },
  });

  it("drafts a bounded isolation for the exact ECS task cited by the image and runtime incident", () => {
    const id = h("a"),
      cluster = h("b"),
      runtime = h("c");
    const arn = `arn:aws:ecs:${region}:${ACCOUNT}:task/web/${"1".repeat(32)}`;
    const target = readTarget({ cloud: "aws", type: "ecs.task", account: ACCOUNT, region, arn });
    const task = { task_h: id, cluster_h: cluster, runtime_ids_h: [runtime], eni_h: h("e"), created_at: T(120) };
    const image: EvidenceRecord = {
      ...record,
      kind: "sw.image",
      eid: eidFor("sw.image", ACCOUNT, region, "image"),
      material: { ecs_tasks: [task] },
    };
    const gd: EvidenceRecord = {
      ...record,
      kind: "guardduty.finding",
      eid: eidFor("guardduty.finding", ACCOUNT, region, "gd"),
      observed_at: T(190),
      material: {
        AccountId: ACCOUNT,
        Region: region,
        Type: "Execution:Runtime/Process",
        Service: { Archived: false },
        Resource: {
          ResourceType: "ECSCluster",
          EcsClusterDetails: { Arn_h: cluster, TaskDetails: { Arn_h: id, TaskCreatedAt: T(120) } },
          ContainerDetails: { Id_h: runtime },
        },
      },
      volatile: { Service: { EventFirstSeen: T(150), EventLastSeen: T(155) } },
    };
    const f = {
      ...host,
      evidence: [image, gd].map((r) => ({ ref: r.eid, fields: ["material"], ahash_at_eval: r.ahash })),
    };
    const actor_id = actorIdOf("workload", compositeHash(ACCOUNT, region, id));
    const subject = { ...workload, actor_id, value: image.resource.handle, evidence: [image.eid, gd.eid] };
    const request: PlanRequestInput = {
      ...standalone,
      case: { ...standalone.case, actors: [subject] },
      exact: { [actor_id]: { kind: "ecs.task", target } },
      host_findings: { [actor_id]: f },
      task_arns: new Map([[id, arn]]),
    };
    const sealed = hostStore(f, [image, gd]);
    expect(buildPlanRequest(request, sealed)?.requests).toEqual([
      { action: "aws.ecs.task.isolate", target, actor_id, time_box_s: 900 },
    ]);
    expect(buildPlanRequest({ ...request, task_arns: new Map([[id, arn + "a"]]) }, sealed)?.requests).toEqual([]);
    expect(buildPlanRequest({ ...request, protected_arns: [arn] }, sealed)?.requests).toEqual([]);
    expect(buildPlanRequest(request, hostStore(f, [image]))?.requests).toEqual([]);
    const otherContainer = { ...image, material: { ecs_tasks: [{ ...task, runtime_ids_h: [h("d")] }] } };
    expect(buildPlanRequest(request, hostStore(f, [otherContainer, gd]))?.requests).toEqual([]);
  });

  it("drafts isolation for the exact V-047 host without a lineage role or a session", () => {
    const plan = buildPlanRequest(standalone, hostStore());
    expect(plan?.requests).toEqual([
      expect.objectContaining({
        actor_id: W2,
        target: instanceTarget("i-0123456789abcdef1", ACCOUNT),
        action: "aws.ec2.instance.isolate",
        time_box_s: 3600,
      }),
    ]);
    expect(plan?.because[0]).toEqual([statementIdOf({ t: "host_vulnerability", finding_id: host.finding_id })]);
    expect(buildPlanRequest({ ...standalone, host_findings: {} }, hostStore())?.requests).toEqual([]);
  });

  it("skips a protected V-047 host even when its finding independently qualifies for isolation", () => {
    const target = instanceTarget("i-0123456789abcdef1", ACCOUNT);
    const plan = buildPlanRequest({ ...standalone, protected_arns: [String(target.arn)] }, hostStore());
    expect(plan?.requests).toEqual([]);
    expect(reason(plan, W2)).toEqual(["protected"]);
  });

  it("requires the case and current store to identify the same host finding", () => {
    const absent = { ...standalone.case, findings: [] };
    expect(buildPlanRequest({ ...standalone, case: absent }, hostStore())?.requests).toEqual([]);
    expect(buildPlanRequest(standalone, STORE)?.requests).toEqual([]);
    expect(buildPlanRequest(standalone, hostStore(host, []))?.requests).toEqual([]);
    const other = {
      kind: "ec2.instance",
      target: instanceTarget("i-0123456789abcdef0", ACCOUNT),
      role: null,
      vpc_id: vpc,
    } as const;
    expect(buildPlanRequest({ ...standalone, exact: { [W2]: other } }, hostStore())?.requests).toEqual([]);
    const target = instanceTarget(instance, ACCOUNT);
    for (const moved of [
      instanceTarget(instance, "111111111111"),
      { ...target, region: "us-west-2", arn: String(target.arn).replace(region, "us-west-2") },
    ]) {
      const exact = { [W2]: { ...other, target: moved } };
      expect(buildPlanRequest({ ...standalone, exact }, hostStore())?.requests).toEqual([]);
    }
    for (const actor of [
      { ...workload, evidence: [] },
      { ...workload, value: "res-2" },
    ]) {
      const changed = { ...standalone.case, actors: [actor] };
      expect(buildPlanRequest({ ...standalone, case: changed }, hostStore())?.requests).toEqual([]);
    }
  });

  it("rejects inconsistent inventory and evidence from a different run", () => {
    for (const stale of [
      { ...record, collector_run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP" },
      { ...record, source: { ...record.source, account: "111111111111" } },
      { ...record, source: { ...record.source, region: "us-west-2" } },
      { ...record, kind: "iam.user" as const },
    ])
      expect(buildPlanRequest(standalone, hostStore(host, [stale]))?.requests).toEqual([]);
  });

  it.each([
    ["different rule", { rule_id: "V-004" }],
    ["different check", { facts: { ...host.facts, check: "EXPLOITED_EXPOSED" } }],
    ["no local activity", { facts: { ...host.facts, exploited: "wild" } }],
    ["historical activity", { facts: { ...host.facts, before_install: true } }],
    ["local vector", { facts: { ...host.facts, network_vector: false } }],
    ["inside host", { exposure: { ...host.exposure, internet: false } }],
    ["closed", { state: "RESOLVED", resolved_at: T(185) }],
    ["different Region", { region: "us-west-2" }],
    ["different account", { account: "111111111111" }],
    ["changed evidence", { evidence: [{ ...host.evidence[0], ahash_at_eval: "b".repeat(64) }] }],
  ] as const)("refuses a supplied isolation reason when the stored finding shows %s", (_reason, change) => {
    const plan = buildPlanRequest(standalone, hostStore({ ...host, ...change } as Finding));
    expect(plan?.requests).toEqual([]);
    expect(reason(plan, W2)).toEqual(["no_confirmed_statement"]);
  });

  it("requires role lineage for an instance without a host finding", () => {
    expect(r?.requests.some((x) => x.actor_id === W1 && x.action === "aws.ec2.instance.isolate")).toBe(true);
    expect(reason(r, W2)).toEqual(["instance_role_not_lineage"]);
    const quiet = buildPlanRequest(
      input({ case: { ...CASE, actors }, exact, code: [{ ...C.ops, status: "undecidable" }] }),
      STORE,
    );
    expect(reason(quiet, W1)).toEqual(["instance_role_not_lineage"]);
  });

  it("never asks to isolate a pod", () => {
    expect(reason(r, POD)).toEqual(["pod_by_keeper"]);
  });

  it("passes source address and network actors as context, never as requests", () => {
    expect(r?.context.map((c) => c.actor_id)).toEqual(expect.arrayContaining([NET, ASN]));
    expect(r?.requests.some((x) => x.actor_id === NET || x.actor_id === ASN)).toBe(false);
  });

  it("narrows to Defend's request items: act, lineage actor, statements", () => {
    const d = requestForDefend(r as NonNullable<typeof r>);
    expect(d.items.length).toBe(r?.requests.length);
    for (const [i, it] of d.items.entries()) {
      expect(it.act).toBe(r?.requests[i]?.action);
      expect(it.statement_ids.length).toBeGreaterThan(0);
      expect(CASE.actors.concat(actors).find((a) => a.actor_id === it.actor_id)?.entry).toBe("lineage");
    }
  });
});
