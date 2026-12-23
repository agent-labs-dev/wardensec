import { describe, expect, it } from "vitest";
import type { z } from "zod";
import { attackViolations, claimViolations, plainViolations, remnantViolations } from "../console/words/plain.js";
import type { SimulateAws } from "../footprint/who-can-change.js";
import type { MechanismEntry } from "../graph/mechanisms.js";
import type { Jewel } from "../graph/search.js";
import { type EdgeKind, edgeIdOf, type GraphEdge, type GraphNode, type NodeId, nodeIdOf } from "../graph/types.js";
import {
  FOOTHOLD_CLASSES,
  footholdClassOf,
  ownPrincipal,
  parseReachMap,
  REACH_LABEL,
  type ReachCandidate,
  type ReachInput,
  type ReachMap,
  rankFootholds,
  reachLines,
  refusePublish,
} from "./reach.js";
import { buildReachMap, ReachRefused, readOnlySimulator } from "./reach-sim.js";

// Proof Reach: from the widest workload, developer session, CI role and leaked key, what an agent swarm could reach,
// computed from the graph and IAM's simulator on the real principal. Nothing is tried, nothing is written, and the
// map is never published.

const ACCOUNT = "111122223333";
const role = (name: string, path = "/") => `arn:aws:iam::${ACCOUNT}:role${path}${name}`;

const principal = (key: string): GraphNode => ({ node: nodeIdOf("principal", key), kind: "principal", key });
const resource = (key: string): GraphNode => ({ node: nodeIdOf("resource", key), kind: "resource", key });

const ADMIN_NODE: GraphNode = { node: nodeIdOf("account_admin", ACCOUNT), kind: "account_admin", key: ACCOUNT };
const SA_A = { node: nodeIdOf("k8s_sa", "sa-a"), kind: "k8s_sa", key: "sa-a" } as GraphNode;
const SA_B = { node: nodeIdOf("k8s_sa", "sa-b"), kind: "k8s_sa", key: "sa-b" } as GraphNode;

// Principals: two workloads, two humans (one an administrator), a CI role, a plain service role, and the install's
// own deploy role and a proof foothold, which have the widest reach of all and must never be picked.
const W_WIDE = principal("w-wide");
const W_NARROW = principal("w-narrow");
const H_ADMIN = principal("h-admin");
const H_DEV = principal("h-dev");
const CI = principal("ci");
const DATA_ROLE = principal("data-role");
const OWN = principal("own-deploy");
const PROOF = principal("proof-foothold");

const PAYMENTS = resource("payments");
const LOGS = resource("logs-bucket");
const DB_SECRET = resource("db-secret");
const TABLE = resource("orders-table");

const ARNS = {
  W_WIDE: role("orders-api"),
  W_NARROW: role("thumbnailer"),
  H_ADMIN: role("AWSReservedSSO_Admin_0123456789abcdef", "/aws-reserved/sso.amazonaws.com/"),
  H_DEV: role("AWSReservedSSO_Developer_0123456789abcdef", "/aws-reserved/sso.amazonaws.com/eu-west-1/"),
  CI: role("deploy-from-ci"),
  DATA_ROLE: role("data-reader"),
  OWN: role("Wardensec-Deploy"),
  PROOF: role("foothold-abc123-1", "/wardensec-proof/"),
  PAYMENTS: "arn:aws:s3:::payments-export",
  LOGS: "arn:aws:s3:::app-logs",
  DB_SECRET: `arn:aws:secretsmanager:eu-west-1:${ACCOUNT}:secret:prod/db-AbCdEf`,
  TABLE: `arn:aws:dynamodb:eu-west-1:${ACCOUNT}:table/orders`,
};

const edge = (kind: EdgeKind, from: GraphNode, to: GraphNode, certainty: GraphEdge["certainty"] = "proven") =>
  ({
    edge: edgeIdOf(kind, from.node, to.node, "identity_policy"),
    kind,
    from: from.node,
    to: to.node,
    certainty,
    basis: "identity_policy",
    cites: [],
    cost: 1,
  }) as GraphEdge;

const EDGES: GraphEdge[] = [
  edge("irsa", SA_A, W_WIDE),
  edge("irsa", SA_B, W_NARROW),
  edge("read_data", W_WIDE, LOGS),
  edge("assume", W_WIDE, DATA_ROLE, "conditional"),
  edge("read_data", DATA_ROLE, TABLE),
  edge("attach_policy", H_ADMIN, ADMIN_NODE),
  edge("read_data", H_ADMIN, PAYMENTS),
  edge("read_data", H_ADMIN, LOGS),
  edge("read_data", H_ADMIN, DB_SECRET),
  edge("assume", H_DEV, DATA_ROLE),
  edge("read_data", CI, DB_SECRET),
  // The install's own role and a proof foothold reach everything; neither is ever a foothold.
  ...[PAYMENTS, LOGS, DB_SECRET, TABLE, ADMIN_NODE].flatMap((t) => [
    edge("read_data", OWN, t),
    edge("read_data", PROOF, t),
  ]),
];

const NODES = [
  ADMIN_NODE,
  SA_A,
  SA_B,
  W_WIDE,
  W_NARROW,
  H_ADMIN,
  H_DEV,
  CI,
  DATA_ROLE,
  OWN,
  PROOF,
  PAYMENTS,
  LOGS,
  DB_SECRET,
  TABLE,
];

const jewel = (n: GraphNode, type: Jewel["type"], asset_class: Jewel["asset_class"]): Jewel => ({
  node: n.node,
  type,
  basis: "code_default",
  asset_class,
});
const JEWELS: Jewel[] = [
  jewel(ADMIN_NODE, "account_admin", "identity"),
  jewel(PAYMENTS, "s3_bucket", "sensitive_origin"),
  jewel(LOGS, "s3_bucket", "audit_log"),
  jewel(DB_SECRET, "secret", "secret_store"),
  jewel(TABLE, "db", "prod_db"),
];
const MODELLED: MechanismEntry[] = (
  ["identity_policy", "trust_policy", "s3_bucket_policy", "secretsmanager_policy", "k8s_rbac", "irsa"] as const
).map((id) => ({ id, status: "modelled" }));

const GITHUB = `arn:aws:iam::${ACCOUNT}:oidc-provider/token.actions.githubusercontent.com`;
const EKS_OIDC = `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/ABCDEF`;

const CANDIDATES: ReachCandidate[] = [
  { node: W_WIDE.node, arn: ARNS.W_WIDE, trust: { federated: [EKS_OIDC] } },
  { node: W_NARROW.node, arn: ARNS.W_NARROW, trust: { federated: [EKS_OIDC] } },
  { node: H_ADMIN.node, arn: ARNS.H_ADMIN, trust: { saml: true } },
  { node: H_DEV.node, arn: ARNS.H_DEV, trust: { saml: true } },
  { node: CI.node, arn: ARNS.CI, trust: { federated: [GITHUB] } },
  { node: DATA_ROLE.node, arn: ARNS.DATA_ROLE, trust: { services: ["ecs-tasks.amazonaws.com"] } },
  { node: OWN.node, arn: ARNS.OWN, trust: { aws: true } },
  { node: PROOF.node, arn: ARNS.PROOF, trust: { aws: true } },
];

const STORES = [
  { node: PAYMENTS.node, arn: ARNS.PAYMENTS },
  { node: LOGS.node, arn: ARNS.LOGS },
  { node: DB_SECRET.node, arn: ARNS.DB_SECRET },
  { node: TABLE.node, arn: ARNS.TABLE },
];

const INPUT: ReachInput = {
  run_id: "run-1",
  graph: { nodes: NODES, edges: EDGES },
  jewels: JEWELS,
  mechanisms: MODELLED,
  candidates: CANDIDATES,
  stores: STORES,
};

/** Identity policies as IAM's simulator evaluates them, for the real principals. */
type Policy = (action: string, resource: string) => boolean;
const POLICIES: Record<string, Policy> = {
  [ARNS.H_ADMIN]: () => true,
  // The developer's own policy reads nothing directly; its reach to the table is through the data role.
  [ARNS.H_DEV]: (a) => a === "s3:ListAllMyBuckets",
  [ARNS.W_WIDE]: (a, r) => a === "s3:GetObject" && r.startsWith(`${ARNS.LOGS}/`),
  // The CI role can read the database secret, and the simulator also finds it can read the payments export.
  [ARNS.CI]: (a, r) =>
    (a === "secretsmanager:GetSecretValue" && r === ARNS.DB_SECRET) ||
    (a === "s3:GetObject" && r.startsWith(`${ARNS.PAYMENTS}/`)),
};

function simulator(calls: string[], unread: ReadonlySet<string> = new Set()): SimulateAws {
  return {
    call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: z.ZodType<T>) {
      calls.push(`${service}:${action}`);
      const src = input.PolicySourceArn as string;
      const policy = POLICIES[src];
      const resources = input.ResourceArns as string[];
      if (policy === undefined || resources.some((r) => unread.has(r))) return Promise.reject(new Error("Throttling"));
      const results = (input.ActionNames as string[]).map((a) => ({
        EvalActionName: a,
        EvalDecision: resources.some((r) => policy(a, r)) ? "allowed" : "implicitDeny",
      }));
      return Promise.resolve(output.parse({ EvaluationResults: results }));
    },
  };
}

const row = (m: ReachMap, f: string, store: string) => m.rows.find((r) => r.foothold === f && r.store === store);

describe("footholds: the widest of each class, never the install's own or a proof principal", () => {
  it("classes a principal by how it is reached: workload by its pod identity, CI by its outside identity provider, human by its sign-in", () => {
    const irsa = new Set<NodeId>([W_WIDE.node, W_NARROW.node]);
    const cls = (c: ReachCandidate) => footholdClassOf(c, irsa);
    expect(CANDIDATES.map((c) => [c.arn, cls(c)])).toEqual([
      [ARNS.W_WIDE, "F1"],
      [ARNS.W_NARROW, "F1"],
      [ARNS.H_ADMIN, "F2"],
      [ARNS.H_DEV, "F2"],
      [ARNS.CI, "F3"],
      [ARNS.DATA_ROLE, null],
      [ARNS.OWN, null],
      [ARNS.PROOF, null],
    ]);
    // An IAM user is a person's long-lived sign-in; a service-linked role is AWS's own.
    expect(cls({ node: principal("u").node, arn: `arn:aws:iam::${ACCOUNT}:user/alice` })).toBe("F2");
    expect(
      cls({
        node: principal("slr").node,
        arn: role("AWSServiceRoleForSupport", "/aws-service-role/support.amazonaws.com/"),
        trust: { aws: true },
      }),
    ).toBeNull();
  });

  it("never offers the install's own principals or a proof run's", () => {
    expect(ownPrincipal(ARNS.OWN)).toBe(true);
    expect(ownPrincipal(role("wardensec-hub-reader"))).toBe(true);
    expect(ownPrincipal(ARNS.PROOF)).toBe(true);
    expect(ownPrincipal(role("Proof-Runner", "/wardensec-proof/"))).toBe(true);
    expect(ownPrincipal(ARNS.CI)).toBe(false);
    const ranked = rankFootholds(INPUT);
    const all = FOOTHOLD_CLASSES.flatMap((c) => ranked.byClass[c].map((r) => r.arn));
    expect(all).not.toContain(ARNS.OWN);
    expect(all).not.toContain(ARNS.PROOF);
  });

  it("ranks each class by what its graph paths reach, widest first", () => {
    const ranked = rankFootholds(INPUT);
    expect(ranked.byClass.F1.map((r) => [r.arn, r.reach])).toEqual([
      [ARNS.W_WIDE, 2],
      [ARNS.W_NARROW, 0],
    ]);
    expect(ranked.byClass.F2.map((r) => r.arn)).toEqual([ARNS.H_ADMIN, ARNS.H_DEV]);
    expect(ranked.byClass.F3.map((r) => r.arn)).toEqual([ARNS.CI]);
    // The leaked key is the human's permissions on a long-lived key: it is never ranked on its own.
    expect(ranked.byClass.F4).toEqual([]);
  });
});

describe("the reach map (acceptance: read-only; labeled a computation, not a test; never publishable)", () => {
  it("asks IAM's read-only simulator and nothing else, and its client refuses any other call before it is sent", async () => {
    const calls: string[] = [];
    await buildReachMap(simulator(calls), INPUT);
    expect(calls.length).toBeGreaterThan(0);
    expect(new Set(calls)).toEqual(new Set(["iam:SimulatePrincipalPolicy"]));

    const sent: string[] = [];
    const guarded = readOnlySimulator(simulator(sent));
    for (const [service, action] of [
      ["iam", "PutRolePolicy"],
      ["iam", "UpdateAssumeRolePolicy"],
      ["sts", "AssumeRole"],
      ["s3", "GetObject"],
      ["secretsmanager", "GetSecretValue"],
    ] as const) {
      await expect(guarded.call(service, action, {}, {} as z.ZodType<unknown>)).rejects.toBeInstanceOf(ReachRefused);
    }
    expect(sent).toEqual([]);
  });

  it("picks the widest non-administrator human, says why, and gives F4 the same reach as F2", async () => {
    const m = await buildReachMap(simulator([]), INPUT);
    expect(m.footholds.map((f) => [f.class, f.arn])).toEqual([
      ["F1", ARNS.W_WIDE],
      ["F2", ARNS.H_DEV],
      ["F3", ARNS.CI],
      ["F4", ARNS.H_DEV],
    ]);
    expect(m.footholds.find((f) => f.class === "F2")?.why).toContain("1 administrator passed over");
    expect(m.footholds.find((f) => f.class === "F4")?.why).toContain("the same permissions as F2");

    // A wider human IAM would not answer for is passed over too, and said to be unanswered, never an administrator.
    const base = simulator([]);
    const silentAdmin: SimulateAws = {
      call: (service, action, input, output) =>
        input.PolicySourceArn === ARNS.H_ADMIN
          ? Promise.reject(new Error("Throttling"))
          : base.call(service, action, input, output),
    };
    const why = (await buildReachMap(silentAdmin, INPUT)).footholds.find((f) => f.class === "F2")?.why;
    expect(why).toContain("1 IAM would not answer for passed over");
    expect(why).not.toContain("administrator passed over");
  });

  it("joins graph paths and the simulator: either finds reach, neither means not reachable, an unanswered question is unknown", async () => {
    const m = await buildReachMap(simulator([], new Set([`${ARNS.PAYMENTS}/*`])), INPUT);
    // Through the data role: the graph's path, never the developer's own policy.
    expect(row(m, "F2", ARNS.TABLE)).toMatchObject({ verdict: "reachable", by: ["graph"] });
    expect(row(m, "F2", ARNS.TABLE)?.path?.length).toBe(2);
    // Both say so.
    expect(row(m, "F3", ARNS.DB_SECRET)).toMatchObject({ verdict: "reachable", by: ["graph", "simulator"] });
    expect(row(m, "F1", ARNS.LOGS)).toMatchObject({ verdict: "reachable", by: ["graph", "simulator"] });
    // A conditional hop makes the path conditional.
    expect(row(m, "F1", ARNS.TABLE)).toMatchObject({ verdict: "conditional", by: ["graph"] });
    // The simulator would not answer for the payments export, and the graph has no path: unknown, never "safe".
    expect(row(m, "F3", ARNS.PAYMENTS)).toMatchObject({ verdict: "unknown", by: [] });
    expect(row(m, "F1", ARNS.DB_SECRET)).toMatchObject({ verdict: "not_reachable", by: [] });
    expect(m.counts).toEqual({ data_paths: 4, data_stores: 3, admin: 0, unknown: 3 });
  });

  it("counts administrator reach from the graph or the simulator", async () => {
    const m = await buildReachMap(simulator([]), {
      ...INPUT,
      candidates: CANDIDATES.filter((c) => c.arn !== ARNS.H_DEV),
    });
    // The only human is an administrator: the human class is left empty with the reason, never filled with the administrator.
    expect(m.footholds.map((f) => f.class)).toEqual(["F1", "F3"]);
    expect(m.not_found).toEqual([
      { class: "F2", why: "every human principal found is an administrator, or IAM would not say" },
      { class: "F4", why: "no F2 foothold, so no key to mirror" },
    ]);
    const m2 = await buildReachMap(simulator([]), {
      ...INPUT,
      candidates: CANDIDATES.map((c) =>
        c.arn === ARNS.H_DEV ? { ...c, arn: ARNS.H_ADMIN.replace("Admin", "Ops") } : c,
      ),
    });
    expect(m2.footholds.find((f) => f.class === "F2")).toBeUndefined();
    const withAdmin = await buildReachMap(simulator([]), {
      ...INPUT,
      graph: { nodes: NODES, edges: [...EDGES, edge("attach_policy", CI, ADMIN_NODE)] },
    });
    expect(withAdmin.admin.filter((a) => a.verdict === "reachable").map((a) => a.foothold)).toEqual(["F3"]);
    expect(withAdmin.counts.admin).toBe(1);
  });

  it("carries the label, says it in every rendering, and its words pass the screen gates", async () => {
    const m = await buildReachMap(simulator([]), INPUT);
    expect(REACH_LABEL).toBe("a computation, not a test");
    expect(m.label).toBe(REACH_LABEL);
    const lines = reachLines(m);
    expect(lines[0]).toContain(REACH_LABEL);
    expect(lines.join("\n")).toContain("never published");
    expect(lines[0]).toContain("an agent swarm could reach: 5 paths to 4 data stores, 0 to administrator");
    const text = lines.join("\n");
    // "Proof Reach" is the label's own name for itself; the product-noun ban (plain.ts) holds the surfaces, and this text reaches none.
    expect(plainViolations(text, { keepers: 1 }).filter((v) => v.word !== "Proof")).toEqual([]);
    expect(remnantViolations(text)).toEqual([]);
    expect(claimViolations(text)).toEqual([]);
    expect(attackViolations(text)).toEqual([]);
    expect(text).not.toMatch(
      /certif|compliant|approved by|guarantee|bulletproof|unhackable|independent|\bHeld\b|\$|\d{4}-\d{2}-\d{2}/i,
    );
  });

  it("is never publishable: its shape says so, a stored copy that says otherwise is not one, and any publish payload that carries it is refused", async () => {
    const m = await buildReachMap(simulator([]), INPUT);
    expect(m.publishable).toBe(false);
    const json = JSON.stringify(m);
    expect(json).not.toContain("wd.proof/1");
    expect(json).not.toMatch(/"(?:signature|sig|statement|assurance|headline)"/);

    expect(parseReachMap(JSON.parse(json))).toEqual(m);
    expect(parseReachMap({ ...m, publishable: true })).toBeNull();
    expect(parseReachMap({ ...m, label: "a test" })).toBeNull();
    expect(parseReachMap({ ...m, extra: 1 })).toBeNull();

    expect(refusePublish(m)).toBe("REACH_NOT_PUBLISHABLE");
    expect(refusePublish({ schema: "wd.proof/1", body: { analysis: [{ reach: JSON.parse(json) }] } })).toBe(
      "REACH_NOT_PUBLISHABLE",
    );
    expect(refusePublish({ schema: "wd.proof/1", note: `see ${REACH_LABEL}` })).toBe("REACH_NOT_PUBLISHABLE");
    expect(refusePublish({ schema: "wd.proof/1", body: { goals: 3 } })).toBeNull();
  });

  it("is the same map, byte for byte, from the same input", async () => {
    const a = JSON.stringify(await buildReachMap(simulator([]), INPUT));
    const b = JSON.stringify(await buildReachMap(simulator([]), { ...INPUT, candidates: [...CANDIDATES].reverse() }));
    expect(a).toBe(b);
  });
});
