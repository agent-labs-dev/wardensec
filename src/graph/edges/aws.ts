import type { AccountId, EvidenceCitation, EvidenceRecord, KeyedHash } from "../../model/index.js";
import {
  type EvalDecision,
  type EvalPrincipal,
  type EvalResource,
  evaluate,
  type PatternFacts,
  type PolicyDoc,
  type ResourcePolicyMechanism,
  type Tri,
  triAnd,
  triOr,
  trustExtras,
} from "../eval.js";
import type { OpCounter } from "../glob.js";
import {
  type EdgeBasis,
  type EdgeKind,
  edgeIdOf,
  type GraphEdge,
  type GraphNode,
  type NodeId,
  nodeIdOf,
} from "../types.js";

export { type GraphEdge, type GraphNode, nodeIdOf } from "../types.js";

// AWS edges.

export const MODELLED = [
  "identity_policy",
  "trust_policy",
  "boundary",
  "kms_key_policy",
  "kms_grant",
  "s3_bucket_policy",
  "s3_acl",
  "lambda_policy",
  "sqs_policy",
  "sns_policy",
  "ecr_policy",
  "backup_vault_policy",
  "secretsmanager_policy",
] as const;

// Leave room for the other graph builders and the search index in the scanner heap.
const MAX_EDGES = 250_000;

export interface AwsEdgeInput {
  evidence: readonly EvidenceRecord[];
  patterns: PatternFacts;
  rcpServices?: ReadonlySet<string>;
  // Organisation facts per account; absent ⇒ no SCP or RCP is applied.
  orgFacts?: ReadonlyMap<AccountId, { scps: readonly (readonly PolicyDoc[])[] | "unread"; management: boolean }>;
  budget?: OpCounter;
  /** A caller may lower the construction cap. */
  maxEdges?: number;
}

export interface AwsGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  modelled: readonly (typeof MODELLED)[number][];
  // False when the operation or edge budget bounded construction.
  complete: boolean;
}

// The cost of each edge kind for the search (1 cheapest to 5): how much an attacker must do to take it.
const COST: Partial<Record<EdgeKind, GraphEdge["cost"]>> = {
  assume: 1,
  kms_grant: 1,
  decrypt: 1,
  sign: 1,
  read_data: 1,
  public_read: 1,
  mint_key: 2,
  set_login: 2,
  attach_policy: 2,
  put_policy: 2,
  update_trust: 2,
  update_code: 2,
  pass_role_via_service: 3,
  launch_with_role: 3,
  set_default_version: 3,
  set_tag: 4,
};

// pass_role_via_service: a launch action and the service principal the passed role must trust.
const SERVICE_LAUNCH: readonly { actions: readonly string[]; service: string }[] = [
  {
    actions: ["cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:CreateChangeSet"],
    service: "cloudformation.amazonaws.com",
  },
  { actions: ["lambda:CreateFunction"], service: "lambda.amazonaws.com" },
  { actions: ["codebuild:StartBuild"], service: "codebuild.amazonaws.com" },
  { actions: ["glue:CreateDevEndpoint", "glue:UpdateDevEndpoint"], service: "glue.amazonaws.com" },
  { actions: ["ecs:RunTask"], service: "ecs-tasks.amazonaws.com" },
];

// A statement standing for a policy the run did not read: it may allow anything, and nothing can decide it.
const UNREAD: PolicyDoc = {
  Statement: [
    {
      Effect: "Allow",
      Action: ["*"],
      Resource: ["*"],
      Condition: [{ op: "Unread", key: "wardensec:unread", values: [] }],
    },
  ],
};
// The same, as a resource's own policy: it names every principal, so an in-estate edge through it is conditional.
const UNREAD_RESOURCE: PolicyDoc = {
  Statement: [{ ...(UNREAD.Statement?.[0] as NonNullable<PolicyDoc["Statement"]>[number]), Principal: { Any: true } }],
};
// An attacker's own account: its principals may do anything their own account allows.
const ALLOW_ALL: PolicyDoc = { Statement: [{ Effect: "Allow", Action: ["*"], Resource: ["*"] }] };
// A keyed hash no estate value has: a principal or resource no exact policy entry can name.
const NOBODY: KeyedHash = "f".repeat(32);
const OUTSIDE: AccountId = "000000000000";
const ANYONE_KEY = "anyone";

// The resource-policy kinds: the edge each one's own policy can open, over that edge's concrete actions.
type PolicyKind =
  | "lambda.function"
  | "sqs.queue"
  | "sns.topic"
  | "ecr.repository"
  | "backup.vault"
  | "secretsmanager.secret";
const POLICY_KINDS: Readonly<
  Record<PolicyKind, { mechanism: ResourcePolicyMechanism & EdgeBasis; edge: EdgeKind; actions: readonly string[] }>
> = {
  "lambda.function": { mechanism: "lambda_policy", edge: "update_code", actions: ["lambda:UpdateFunctionCode"] },
  "sqs.queue": { mechanism: "sqs_policy", edge: "read_data", actions: ["sqs:ReceiveMessage"] },
  "sns.topic": { mechanism: "sns_policy", edge: "read_data", actions: ["sns:Subscribe"] },
  "ecr.repository": { mechanism: "ecr_policy", edge: "read_data", actions: ["ecr:BatchGetImage"] },
  "backup.vault": { mechanism: "backup_vault_policy", edge: "read_data", actions: ["backup:CopyFromBackupVault"] },
  "secretsmanager.secret": {
    mechanism: "secretsmanager_policy",
    edge: "read_data",
    actions: ["secretsmanager:GetSecretValue"],
  },
};
const isPolicyKind = (k: string): k is PolicyKind => Object.hasOwn(POLICY_KINDS, k);

type Tree = Record<string, unknown>;

const asTree = (v: unknown): Tree | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Tree) : undefined;
const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const asDoc = (v: unknown): PolicyDoc | undefined => {
  const t = asTree(v);
  return t !== undefined && Array.isArray(t.Statement) ? (t as PolicyDoc) : undefined;
};
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
// An ARN field as material holds it: literal when AWS owns it, keyed otherwise.
const arnKey = (t: Tree | undefined, field: string): string | undefined =>
  t === undefined ? undefined : (str(t[field]) ?? str(t[`${field}_h`]));

function cite(r: EvidenceRecord, field?: string): EvidenceCitation {
  return { ref: r.eid, fields: [field === undefined ? "material" : `material.${field}`], ahash_at_eval: r.ahash };
}

interface ManagedPolicy {
  rec: EvidenceRecord;
  doc: PolicyDoc;
  versions: number;
}

interface Principal {
  rec: EvidenceRecord;
  node: NodeId;
  ev: EvalPrincipal;
  // As a target: its ARN and, for a role, its trust.
  target: EvalResource;
  role: boolean;
  instanceProfile: boolean;
  // Managed policies it holds (directly or through a group), by the key material names them with.
  holds: Set<string>;
}

interface Collected {
  principals: Principal[];
  policies: Map<string, ManagedPolicy>;
  keys: { rec: EvidenceRecord; node: NodeId; res: EvalResource; signing: boolean }[];
  grants: EvidenceRecord[];
  buckets: { rec: EvidenceRecord; node: NodeId; arn?: string; res: EvalResource }[];
  accountPab: Map<AccountId, Tree>;
  // Lambda functions, queues, topics, repositories and vaults with their own policies.
  policied: { rec: EvidenceRecord; node: NodeId; kind: PolicyKind; res: EvalResource }[];
}

function defaultDoc(m: Tree): { doc: PolicyDoc; versions: number } | undefined {
  const versions = asList(m.PolicyVersionList).map(asTree);
  const def = versions.find((v) => v?.IsDefaultVersion === true);
  const doc = asDoc(def?.Document);
  return doc === undefined ? undefined : { doc, versions: versions.length };
}

function collect(input: AwsEdgeInput): Collected {
  const policies = new Map<string, ManagedPolicy>();
  const groups = new Map<string, { docs: PolicyDoc[]; attached: string[] }>();
  const out: Collected = {
    principals: [],
    policies,
    keys: [],
    grants: [],
    buckets: [],
    accountPab: new Map(),
    policied: [],
  };
  // In eid order: the graph is the same whatever order the collectors finished in.
  const evidence = [...input.evidence].sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
  for (const r of evidence) {
    const m = r.material as Tree;
    if (r.kind === "iam.policy") {
      const key = arnKey(m, "Arn");
      const d = defaultDoc(m);
      if (key !== undefined && d !== undefined) policies.set(key, { rec: r, ...d });
    } else if (r.kind === "iam.group") {
      const name = str(m.GroupName_h);
      if (name === undefined) continue;
      groups.set(name, {
        docs: asList(m.GroupPolicyList).flatMap((p) => asDoc(asTree(p)?.PolicyDocument) ?? []),
        attached: attachedOf(m),
      });
    } else if (r.kind === "s3.account_pab") {
      const pab = asTree(m.PublicAccessBlockConfiguration);
      if (pab !== undefined) out.accountPab.set(r.source.account, pab);
    } else if (r.kind === "kms.grant") out.grants.push(r);
  }
  for (const r of evidence) {
    const m = r.material as Tree;
    if (r.kind === "iam.user" || r.kind === "iam.role") {
      const arnH = str(m.Arn_h);
      if (arnH === undefined) continue;
      const role = r.kind === "iam.role";
      const inline = asList(m[role ? "RolePolicyList" : "UserPolicyList"]).flatMap(
        (p) => asDoc(asTree(p)?.PolicyDocument) ?? [],
      );
      const holds = new Set(attachedOf(m));
      const identity: PolicyDoc[] = [...inline];
      for (const g of asList(m.GroupList_h)) {
        const grp = typeof g === "string" ? groups.get(g) : undefined;
        if (grp === undefined) {
          identity.push(UNREAD);
          continue;
        }
        identity.push(...grp.docs);
        for (const a of grp.attached) holds.add(a);
      }
      for (const key of holds) identity.push(policies.get(key)?.doc ?? UNREAD);
      const boundaryKey = arnKey(asTree(m.PermissionsBoundary), "PermissionsBoundaryArn");
      const boundary = boundaryKey === undefined ? undefined : (policies.get(boundaryKey)?.doc ?? UNREAD);
      const raw = input.patterns.arnOf(arnH);
      const username = !role && raw !== undefined ? raw.slice(raw.lastIndexOf("/") + 1) : undefined;
      const account = r.source.account;
      const org = input.orgFacts?.get(account);
      const ev: EvalPrincipal = {
        kind: role ? "role_session" : "user",
        arn_h: arnH,
        account,
        identity,
        ...(boundary === undefined ? {} : { boundary }),
        ...(username === undefined ? {} : { vars: { username } }),
        ...(role && m.RoleClass === "service_linked" ? { service_linked: true } : {}),
        ...(org === undefined ? {} : { org }),
      };
      const trust = role ? asDoc(m.AssumeRolePolicyDocument) : undefined;
      out.principals.push({
        rec: r,
        node: nodeIdOf("principal", r.resource.stable_id_h),
        ev,
        target: {
          arn_h: arnH,
          account,
          ...(trust === undefined ? {} : { policy: { doc: trust, mechanism: "trust_policy" as const } }),
        },
        role,
        instanceProfile: asList(m.InstanceProfileList).length > 0,
        holds,
      });
    } else if (r.kind === "kms.key") {
      const arnH = str(m.Arn_h);
      const doc = asDoc(m.Policy);
      if (arnH === undefined) continue;
      out.keys.push({
        rec: r,
        node: nodeIdOf("resource", r.resource.stable_id_h),
        // A key whose policy was not read: the key policy is required, so nothing can be decided without it.
        res: { arn_h: arnH, account: r.source.account, policy: { doc: doc ?? UNREAD, mechanism: "kms_key_policy" } },
        signing: m.KeyUsage === "SIGN_VERIFY",
      });
    } else if (r.kind === "s3.bucket") {
      const arnH = str(m.Arn_h);
      const arn = arnH === undefined ? undefined : input.patterns.arnOf(arnH);
      const doc = asDoc(m.Policy);
      out.buckets.push({
        rec: r,
        node: nodeIdOf("resource", r.resource.stable_id_h),
        ...(arn === undefined ? {} : { arn }),
        // The objects under the bucket: an ARN no collected record has, matched directly against each pattern.
        res: {
          arn_h: NOBODY,
          ...(arn === undefined ? {} : { arn: `${arn}/*` }),
          account: r.source.account,
          ...(doc === undefined ? {} : { policy: { doc, mechanism: "s3_bucket_policy" as const } }),
        },
      });
    } else if (isPolicyKind(r.kind)) {
      const arnH = str(m.Arn_h);
      if (arnH === undefined) continue;
      const mechanism = POLICY_KINDS[r.kind].mechanism;
      // "absent": AWS said the resource has no policy, so only identity policies can grant. Anything else that is not a
      // readable policy (refused, failed, a document normalise could not hold) may allow anything.
      const doc =
        m.PolicyRead === "present"
          ? (asDoc(m.Policy) ?? UNREAD_RESOURCE)
          : m.PolicyRead === "absent"
            ? undefined
            : UNREAD_RESOURCE;
      out.policied.push({
        rec: r,
        node: nodeIdOf("resource", r.resource.stable_id_h),
        kind: r.kind,
        res: { arn_h: arnH, account: r.source.account, ...(doc === undefined ? {} : { policy: { doc, mechanism } }) },
      });
    }
  }
  return out;
}

function attachedOf(m: Tree): string[] {
  return asList(m.AttachedManagedPolicies).flatMap((a) => arnKey(asTree(a), "PolicyArn") ?? []);
}

class Builder {
  readonly nodes = new Map<NodeId, GraphNode>();
  readonly edges = new Map<string, GraphEdge>();
  private refused = false;
  private readonly limit: number;

  constructor(
    readonly input: AwsEdgeInput,
    readonly c: Collected,
  ) {
    this.limit = input.maxEdges !== undefined && input.maxEdges < MAX_EDGES ? input.maxEdges : MAX_EDGES;
  }

  get halted(): boolean {
    const budget = this.input.budget;
    return this.refused || this.edges.size >= this.limit || (budget !== undefined && budget.used >= budget.limit);
  }

  node(n: GraphNode): NodeId {
    if (!this.nodes.has(n.node)) this.nodes.set(n.node, n);
    return n.node;
  }

  // Runs one decision under the budget. null when the budget ran out: the pair is dropped and the graph incomplete.
  decide<T>(f: () => T): T | null {
    if (this.halted) return null;
    const b = this.input.budget;
    if (b === undefined) return f();
    b.refused = false;
    const before = b.used;
    const out = f();
    if (refusedOf(b)) {
      this.refused = true;
      return null;
    }
    // Even a decision without a glob match consumes work.
    if (b.used === before) b.used++;
    return out;
  }

  ask(p: EvalPrincipal, action: string, r: EvalResource): EvalDecision {
    return evaluate(
      { principal: p, action, resource: r },
      {
        patterns: this.input.patterns,
        ...(this.input.budget === undefined ? {} : { budget: this.input.budget }),
        ...(this.input.rcpServices === undefined ? {} : { rcpServices: this.input.rcpServices }),
      },
    );
  }

  // The best answer over the kind's concrete actions, and the decision it came from.
  anyAction(p: EvalPrincipal, actions: readonly string[], r: EvalResource): EvalDecision {
    let best: EvalDecision = { allowed: "no", via: [] };
    for (const a of actions) {
      const d = this.ask(p, a, r);
      if (rank(d.allowed) > rank(best.allowed)) best = d;
      if (best.allowed === "yes") break;
    }
    return best;
  }

  add(
    kind: EdgeKind,
    from: NodeId,
    to: NodeId,
    allowed: Tri,
    basis: EdgeBasis,
    cites: EvidenceCitation[],
    extra: Partial<GraphEdge> = {},
    discriminator = "",
  ): void {
    if (allowed === "no" || from === to || this.edges.size >= this.limit) return;
    const edge: GraphEdge = {
      edge: edgeIdOf(kind, from, to, basis, discriminator),
      kind,
      from,
      to,
      certainty: allowed === "yes" ? "proven" : "conditional",
      basis,
      cites: dedupeCites(cites).slice(0, 4),
      cost: COST[kind] ?? 5,
      ...extra,
    };
    const have = this.edges.get(edge.edge);
    if (have === undefined || (have.certainty !== "proven" && edge.certainty === "proven"))
      this.edges.set(edge.edge, edge);
  }
}

// Read through a call: the flag is set inside f, which narrowing cannot see.
function refusedOf(b: OpCounter): boolean {
  return b.refused === true;
}

const rank = (t: Tri): number => (t === "yes" ? 2 : t === "maybe" ? 1 : 0);

function dedupeCites(cites: EvidenceCitation[]): EvidenceCitation[] {
  const seen = new Set<string>();
  return cites.filter((c) => {
    if (seen.has(c.ref)) return false;
    seen.add(c.ref);
    return true;
  });
}

// The mechanism an edge rests on: the resource's own policy when it took part, else the identity policy.
function basisOf(d: EvalDecision, fallback: EdgeBasis = "identity_policy"): EdgeBasis {
  for (const v of d.via) {
    if (
      v === "trust_policy" ||
      v === "kms_key_policy" ||
      v === "s3_bucket_policy" ||
      v === "kms_grant" ||
      v === "lambda_policy" ||
      v === "sqs_policy" ||
      v === "sns_policy" ||
      v === "ecr_policy" ||
      v === "backup_vault_policy" ||
      v === "secretsmanager_policy"
    )
      return v;
  }
  return fallback;
}

function principalNode(b: Builder, p: Principal): NodeId {
  return b.node({ node: p.node, kind: "principal", key: p.rec.resource.stable_id_h, account: p.ev.account });
}

// The principals outside the estate that a trust names or opens to: anyone, and each external account.
function outsiders(b: Builder, role: Principal, estate: ReadonlySet<string>): void {
  const trust = role.target.policy?.doc;
  if (trust === undefined) return;
  const anyone: EvalPrincipal = { kind: "root", arn_h: NOBODY, account: OUTSIDE, identity: [ALLOW_ALL] };
  const opened = b.decide(() => b.ask(anyone, "sts:AssumeRole", role.target));
  if (opened !== null && opened.allowed !== "no") {
    const from = b.node({ node: nodeIdOf("anyone", ANYONE_KEY), kind: "anyone", key: ANYONE_KEY });
    b.add("assume", from, principalNode(b, role), opened.allowed, "trust_policy", [
      cite(role.rec, "AssumeRolePolicyDocument"),
    ]);
  }
  if (b.halted) return;
  const accounts = new Set<string>();
  for (const st of trust.Statement ?? []) {
    for (const ref of st.Principal?.AWS ?? []) {
      if (typeof ref.account === "string" && !estate.has(ref.account)) accounts.add(ref.account);
    }
  }
  for (const account of [...accounts].sort()) {
    if (b.halted) break;
    const roots = (trust.Statement ?? []).flatMap((st) =>
      (st.Principal?.AWS ?? []).filter((r) => r.account === account),
    );
    // The external account's own admin controls every principal there: any one named stands for the account.
    let best: Tri = "no";
    for (const ref of roots) {
      if (b.halted) break;
      const ext: EvalPrincipal = {
        kind: ref.kind === "user" ? "user" : ref.kind === "role" ? "role_session" : "root",
        arn_h: ref.h,
        account: account as AccountId,
        identity: [ALLOW_ALL],
      };
      const d = b.decide(() => b.ask(ext, "sts:AssumeRole", role.target));
      if (d !== null) best = triOr(best, d.allowed);
    }
    const from = b.node({
      node: nodeIdOf("external_account", account),
      kind: "external_account",
      key: account,
      account: account as AccountId,
    });
    b.add("assume", from, principalNode(b, role), best, "trust_policy", [cite(role.rec, "AssumeRolePolicyDocument")]);
  }
}

function serviceTrusts(b: Builder, role: Principal, service: string): Tri {
  const svc: EvalPrincipal = { kind: "service", arn_h: NOBODY, account: role.ev.account, service, identity: [] };
  return b.decide(() => b.ask(svc, "sts:AssumeRole", role.target).allowed) ?? "no";
}

function principalEdges(b: Builder, p: Principal, c: Collected): void {
  const from = principalNode(b, p);
  const src = cite(p.rec);
  for (const t of c.principals) {
    if (b.halted) break;
    if (t === p) continue;
    const to = principalNode(b, t);
    const both = [src, cite(t.rec, t.role ? "AssumeRolePolicyDocument" : undefined)];
    // IAM writes on the target: its ARN is the resource and no resource policy applies (a trust governs assuming only).
    const bare: EvalResource = { arn_h: t.target.arn_h, account: t.target.account };
    const one = (kind: EdgeKind, actions: readonly string[]): void => {
      const d = b.decide(() => b.anyAction(p.ev, actions, bare));
      if (d !== null) b.add(kind, from, to, d.allowed, "identity_policy", [src, cite(t.rec)]);
    };
    if (t.role) {
      const d = b.decide(() => b.ask(p.ev, "sts:AssumeRole", t.target));
      if (d !== null && d.allowed !== "no") {
        const extras = b.decide(() =>
          trustExtras(p.ev, t.target, {
            patterns: b.input.patterns,
            ...(b.input.budget === undefined ? {} : { budget: b.input.budget }),
          }),
        );
        b.add("assume", from, to, d.allowed, "trust_policy", both, extras === null ? {} : { session: extras });
      }
      // PassRole on the role: the caller's identity and the role's ARN; the trust is asked of the service below.
      const pass = b.decide(() => b.ask(p.ev, "iam:PassRole", bare).allowed);
      if (pass !== null && pass !== "no") {
        let via: Tri = "no";
        for (const l of SERVICE_LAUNCH) {
          const launch = b.decide(() => b.anyAction(p.ev, l.actions, newResource(p)).allowed);
          if (launch === null || launch === "no") continue;
          via = triOr(via, triAnd(launch, serviceTrusts(b, t, l.service)));
        }
        b.add("pass_role_via_service", from, to, triAnd(pass, via), "identity_policy", both);
        if (t.instanceProfile) {
          const run = b.decide(() => b.ask(p.ev, "ec2:RunInstances", newResource(p)).allowed);
          if (run !== null) {
            b.add(
              "launch_with_role",
              from,
              to,
              triAnd(triAnd(pass, run), serviceTrusts(b, t, "ec2.amazonaws.com")),
              "identity_policy",
              both,
            );
          }
        }
      }
      one("attach_policy", ["iam:AttachRolePolicy"]);
      one("put_policy", ["iam:PutRolePolicy"]);
      one("update_trust", ["iam:UpdateAssumeRolePolicy"]);
      one("set_tag", ["iam:TagRole"]);
    } else {
      one("mint_key", ["iam:CreateAccessKey"]);
      one("set_login", ["iam:CreateLoginProfile", "iam:UpdateLoginProfile"]);
      one("attach_policy", ["iam:AttachUserPolicy"]);
      one("put_policy", ["iam:PutUserPolicy"]);
      one("set_tag", ["iam:TagUser"]);
    }
    // Rewriting a customer managed policy the target holds: a new default version, or a switch to another one.
    for (const key of [...t.holds].sort()) {
      if (b.halted) break;
      const pol = c.policies.get(key);
      if (pol === undefined || !/^[0-9a-f]{32}$/.test(key)) continue;
      const res: EvalResource = { arn_h: key, account: pol.rec.source.account };
      const cites = [src, cite(pol.rec), cite(t.rec)];
      const write = b.decide(() => b.ask(p.ev, "iam:CreatePolicyVersion", res).allowed);
      if (write !== null) b.add("put_policy", from, to, write, "identity_policy", cites, {}, key);
      if (pol.versions > 1) {
        const flip = b.decide(() => b.ask(p.ev, "iam:SetDefaultPolicyVersion", res).allowed);
        if (flip !== null) b.add("set_default_version", from, to, flip, "identity_policy", cites, {}, key);
      }
    }
  }
}

// A resource the principal would create (a function, a stack, an instance): only "*" or a pattern can name it.
function newResource(p: Principal): EvalResource {
  return { arn_h: NOBODY, account: p.ev.account };
}

function kmsEdges(b: Builder, p: Principal, c: Collected): void {
  const from = principalNode(b, p);
  for (const k of c.keys) {
    if (b.halted) break;
    const to = b.node({ node: k.node, kind: "resource", key: k.rec.resource.stable_id_h, account: k.res.account });
    const cites = [cite(p.rec), cite(k.rec, "Policy")];
    const dec = b.decide(() => b.ask(p.ev, "kms:Decrypt", k.res));
    if (dec !== null) b.add("decrypt", from, to, dec.allowed, basisOf(dec), cites);
    if (k.signing) {
      const sign = b.decide(() => b.ask(p.ev, "kms:Sign", k.res));
      if (sign !== null) b.add("sign", from, to, sign.allowed, basisOf(sign), cites);
    }
  }
}

// KMS grants (ListGrants): an edge from the grantee to the key, proven unless an encryption-context constraint makes it
// conditional.
function grantEdges(b: Builder, c: Collected): void {
  const keys = new Map(c.keys.map((k) => [k.rec.resource.stable_id_h, k]));
  const byArn = new Map(c.principals.map((p) => [p.ev.arn_h, p]));
  for (const g of c.grants) {
    if (b.halted) break;
    const m = g.material as Tree;
    const key = keys.get(str(m.KeyId_h) ?? "");
    const grantee = byArn.get(str(m.GranteePrincipal_h) ?? "");
    if (key === undefined || grantee === undefined) continue;
    const constraints = asTree(m.Constraints);
    const constrained = constraints !== undefined && Object.keys(constraints).length > 0;
    const ops = asList(m.Operations).filter((o): o is string => typeof o === "string");
    const res: EvalResource = {
      ...key.res,
      kms_grants: [{ grant_h: g.resource.stable_id_h, grantee_h: grantee.ev.arn_h, operations: ops, constrained }],
    };
    let best: Tri = "no";
    for (const op of ops) {
      if (b.halted) break;
      const d = b.decide(() => b.ask(grantee.ev, `kms:${op}`, res));
      if (d?.via.includes("kms_grant")) best = triOr(best, d.allowed);
    }
    const to = b.node({
      node: key.node,
      kind: "resource",
      key: key.rec.resource.stable_id_h,
      account: key.res.account,
    });
    b.add(
      "kms_grant",
      principalNode(b, grantee),
      to,
      best,
      "kms_grant",
      [cite(g), cite(key.rec, "Policy"), cite(grantee.rec)],
      {},
      g.resource.stable_id_h,
    );
  }
}

function s3Edges(b: Builder, p: Principal, c: Collected): void {
  const from = principalNode(b, p);
  for (const bk of c.buckets) {
    if (b.halted) break;
    const to = b.node({ node: bk.node, kind: "resource", key: bk.rec.resource.stable_id_h, account: bk.res.account });
    const d = b.decide(() => b.ask(p.ev, "s3:GetObject", bk.res));
    if (d !== null) b.add("read_data", from, to, d.allowed, basisOf(d), [cite(p.rec), cite(bk.rec, "Policy")]);
  }
}

// A principal's way into each resource its own policy governs, decided through that policy.
function policiedEdges(b: Builder, p: Principal, c: Collected): void {
  const from = principalNode(b, p);
  for (const r of c.policied) {
    if (b.halted) break;
    const k = POLICY_KINDS[r.kind];
    const to = b.node({ node: r.node, kind: "resource", key: r.rec.resource.stable_id_h, account: r.res.account });
    const d = b.decide(() => b.anyAction(p.ev, k.actions, r.res));
    if (d !== null) b.add(k.edge, from, to, d.allowed, basisOf(d), [cite(p.rec), cite(r.rec, "Policy")]);
  }
}

// Anyone: a resource whose own policy opens the edge's action to every principal.
function publicPolicied(b: Builder, c: Collected): void {
  const anyone: EvalPrincipal = { kind: "root", arn_h: NOBODY, account: OUTSIDE, identity: [ALLOW_ALL] };
  for (const r of c.policied) {
    if (b.halted) break;
    if (r.res.policy === undefined || r.rec.material.PolicyRead !== "present" || r.res.policy.doc === UNREAD_RESOURCE)
      continue;
    const k = POLICY_KINDS[r.kind];
    const d = b.decide(() => b.anyAction(anyone, k.actions, r.res));
    if (d === null || d.allowed === "no") continue;
    const from = b.node({ node: nodeIdOf("anyone", ANYONE_KEY), kind: "anyone", key: ANYONE_KEY });
    const to = b.node({ node: r.node, kind: "resource", key: r.rec.resource.stable_id_h, account: r.res.account });
    b.add(k.edge === "read_data" ? "public_read" : k.edge, from, to, d.allowed, k.mechanism, [cite(r.rec, "Policy")]);
  }
}

const PUBLIC_GROUPS = new Set([
  "http://acs.amazonaws.com/groups/global/AllUsers",
  "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
]);

// public_read from anyone: a bucket policy open to everyone (unless RestrictPublicBuckets, on the bucket or the
// account), or an ACL grant to everyone (unless IgnorePublicAcls, or ACLs are disabled by BucketOwnerEnforced).
function publicEdges(b: Builder, c: Collected): void {
  const anyone: EvalPrincipal = { kind: "root", arn_h: NOBODY, account: OUTSIDE, identity: [ALLOW_ALL] };
  for (const bk of c.buckets) {
    if (b.halted) break;
    const m = bk.rec.material as Tree;
    const pab = asTree(m.PublicAccessBlockConfiguration) ?? {};
    const acct = c.accountPab.get(bk.res.account) ?? {};
    const on = (k: string): boolean => pab[k] === true || acct[k] === true;
    const to = b.node({ node: bk.node, kind: "resource", key: bk.rec.resource.stable_id_h, account: bk.res.account });
    const from = (): NodeId => b.node({ node: nodeIdOf("anyone", ANYONE_KEY), kind: "anyone", key: ANYONE_KEY });
    if (bk.res.policy !== undefined && !on("RestrictPublicBuckets")) {
      const d = b.decide(() => b.ask(anyone, "s3:GetObject", bk.res));
      if (d !== null && d.allowed !== "no")
        b.add("public_read", from(), to, d.allowed, "s3_bucket_policy", [cite(bk.rec, "Policy")]);
    }
    if (!on("IgnorePublicAcls") && m.Ownership !== "BucketOwnerEnforced") {
      const grants = asList(asTree(m.Acl)?.Grants).map(asTree);
      const open = grants.some(
        (g) =>
          PUBLIC_GROUPS.has(str(asTree(g?.Grantee)?.URI) ?? "") &&
          (g?.Permission === "READ" || g?.Permission === "FULL_CONTROL"),
      );
      if (open) b.add("public_read", from(), to, "yes", "s3_acl", [cite(bk.rec, "Acl")]);
    }
  }
}

export function buildAwsEdges(input: AwsEdgeInput): AwsGraph {
  const c = collect(input);
  const b = new Builder(input, c);
  const estate = new Set<string>(c.principals.map((p) => p.ev.account));
  for (const p of c.principals) principalNode(b, p);
  for (const p of c.principals) {
    if (b.halted) break;
    if (p.role) outsiders(b, p, estate);
    principalEdges(b, p, c);
    kmsEdges(b, p, c);
    s3Edges(b, p, c);
    policiedEdges(b, p, c);
  }
  if (!b.halted) grantEdges(b, c);
  publicEdges(b, c);
  publicPolicied(b, c);
  const nodes = [...b.nodes.values()].sort((x, y) => (x.node < y.node ? -1 : x.node > y.node ? 1 : 0));
  const edges = [...b.edges.values()].sort((x, y) => (x.edge < y.edge ? -1 : x.edge > y.edge ? 1 : 0));
  return { nodes, edges, modelled: MODELLED, complete: !b.halted };
}
