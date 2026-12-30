import { describe, expect, it } from "vitest";
import type { EvidenceKind, EvidenceRecord } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { type GlobRegistries, newGlobRegistries } from "../normalise/globs.js";
import { HandleTable } from "../normalise/handles.js";
import { Rand } from "../testing/rng.js";
import { type AwsGraph, buildAwsEdges, type GraphEdge, nodeIdOf } from "./edges/aws.js";
import { loadRcpServices, patternFacts } from "./eval.js";
import { opCounter, resolveGlobs } from "./glob.js";
import { MAX_BUILDER_EDGES } from "./types.js";

// AWS edges: the graph's AWS nodes and edges, built from the run's evidence records as normalise left them and decided
// by the evaluator. Records here go through the real normaliser.

const keyed = keyedHasher();
const A = "111111111111";
const EXT = "999999999999";
const iamArn = (kind: "user" | "role" | "policy" | "group", name: string, acct = A) =>
  `arn:aws:iam::${acct}:${kind}/${name}`;
const root = (acct: string) => `arn:aws:iam::${acct}:root`;

let g: GlobRegistries;
let records: EvidenceRecord[];
let n = 0;

function ctx(region = "global"): NormaliseContext {
  return {
    run_id: "01J00000000000000000000000" as never,
    account: A,
    region: region as never,
    observed_at: "2026-10-22T00:00:00.000Z" as never,
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      page: 1,
      response_sha256: "0".repeat(64) as never,
      request: {},
    },
    keyed,
    handles: new HandleTable({ rng: seededRng(1) }),
    globs: g,
  };
}

function add(kind: EvidenceKind, raw: Record<string, unknown>, region = "global"): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, ctx(region));
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  records.push(r.record);
  return r.record;
}

const policy = (...Statement: unknown[]) => ({ Version: "2012-10-17", Statement });
const allow = (Action: unknown, Resource: unknown = "*", extra: object = {}) => ({
  Effect: "Allow",
  Action,
  Resource,
  ...extra,
});

function user(name: string, inline: unknown[] = [], over: Record<string, unknown> = {}): EvidenceRecord {
  return add("iam.user", {
    UserName: name,
    UserId: `AIDA${name.toUpperCase().padEnd(16, "X")}`,
    Arn: iamArn("user", name),
    Path: "/",
    CreateDate: "2026-01-01T00:00:00Z",
    UserPolicyList: inline.map((d, i) => ({ PolicyName: `p${i}`, PolicyDocument: d })),
    ...over,
  });
}

function role(
  name: string,
  trust: unknown,
  inline: unknown[] = [],
  over: Record<string, unknown> = {},
): EvidenceRecord {
  return add("iam.role", {
    RoleName: name,
    RoleId: `AROA${name.toUpperCase().padEnd(16, "X")}`,
    Arn: iamArn("role", name),
    Path: "/",
    CreateDate: "2026-01-01T00:00:00Z",
    AssumeRolePolicyDocument: trust,
    RolePolicyList: inline.map((d, i) => ({ PolicyName: `p${i}`, PolicyDocument: d })),
    RoleLastUsed: {},
    ...over,
  });
}

const trustAws = (principal: unknown, extra: object = {}) =>
  policy({ Effect: "Allow", Principal: { AWS: principal }, Action: "sts:AssumeRole", ...extra });
const trustService = (service: string) =>
  policy({ Effect: "Allow", Principal: { Service: service }, Action: "sts:AssumeRole" });

function build(opts: { budget?: number; maxEdges?: number } = {}): AwsGraph {
  const resolution = resolveGlobs(g, opCounter(1_000_000));
  return buildAwsEdges({
    evidence: records,
    patterns: patternFacts(g, resolution),
    rcpServices: loadRcpServices(),
    ...(opts.maxEdges === undefined ? {} : { maxEdges: opts.maxEdges }),
    ...(opts.budget === undefined ? {} : { budget: opCounter(opts.budget) }),
  });
}

function fresh(): void {
  g = newGlobRegistries();
  records = [];
  n++;
}

const node = (kind: Parameters<typeof nodeIdOf>[0], r: EvidenceRecord | string) =>
  nodeIdOf(kind, typeof r === "string" ? r : r.resource.stable_id_h);

function edges(graph: AwsGraph, kind: GraphEdge["kind"], from?: string, to?: string): GraphEdge[] {
  return graph.edges.filter(
    (e) => e.kind === kind && (from === undefined || e.from === from) && (to === undefined || e.to === to),
  );
}

describe("nodes", () => {
  it("are keyed by immutable ids and stable across runs and record order", () => {
    fresh();
    const alice = user("alice", [policy(allow("sts:AssumeRole"))]);
    const admin = role("admin", trustAws(root(A)));
    const first = build();
    const id = node("principal", alice);
    expect(id).toMatch(/^n\/[1-9A-HJ-NP-Za-km-z]{10}$/);
    expect(first.nodes.map((x) => x.node)).toContain(id);
    expect(first.nodes.find((x) => x.node === node("principal", admin))).toMatchObject({
      kind: "principal",
      account: A,
    });
    records = new Rand(n).shuffle(records);
    const second = build();
    expect(second.nodes).toEqual(first.nodes);
    expect(second.edges).toEqual(first.edges);
    for (const e of second.edges) {
      expect(e.edge).toMatch(/^p\/[1-9A-HJ-NP-Za-km-z]{10}$/);
      expect(e.cites.length).toBeGreaterThanOrEqual(1);
      expect(e.cites.length).toBeLessThanOrEqual(4);
      expect(e.cost).toBeGreaterThanOrEqual(1);
      expect(e.cost).toBeLessThanOrEqual(5);
    }
  });
});

describe("assume", () => {
  it("a root trust needs the caller's identity allow; the edge cites both records", () => {
    fresh();
    const alice = user("alice", [policy(allow("sts:AssumeRole", iamArn("role", "admin")))]);
    const bob = user("bob");
    const admin = role("admin", trustAws(root(A)));
    const graph = build();
    const [e] = edges(graph, "assume", node("principal", alice), node("principal", admin));
    expect(e).toMatchObject({ certainty: "proven", basis: "trust_policy" });
    expect(e?.cites.map((c) => c.ref).sort()).toEqual([alice.eid, admin.eid].sort());
    expect(edges(graph, "assume", node("principal", bob), node("principal", admin))).toEqual([]);
  });

  it("a trust naming a user grants without an identity allow, and records TagSession on the edge", () => {
    fresh();
    const bob = user("bob");
    const ops = role(
      "ops",
      policy({
        Effect: "Allow",
        Principal: { AWS: iamArn("user", "bob") },
        Action: ["sts:AssumeRole", "sts:TagSession"],
      }),
    );
    const [e] = edges(build(), "assume", node("principal", bob), node("principal", ops));
    expect(e).toMatchObject({ certainty: "proven", session: { tag_session: "yes", set_source_identity: "no" } });
  });

  it("from anyone and from an external account, and conditional under an undecidable condition", () => {
    fresh();
    const open = role("open", policy({ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }));
    const vendor = role("vendor", trustAws(root(EXT), { Condition: { StringEquals: { "sts:ExternalId": "x" } } }));
    const partner = role("partner", trustAws(root(EXT)));
    const graph = build();
    expect(edges(graph, "assume", nodeIdOf("anyone", "anyone"), node("principal", open))[0]?.certainty).toBe("proven");
    const ext = nodeIdOf("external_account", EXT);
    expect(graph.nodes.find((x) => x.node === ext)).toMatchObject({ kind: "external_account", account: EXT });
    expect(edges(graph, "assume", ext, node("principal", partner))[0]?.certainty).toBe("proven");
    expect(edges(graph, "assume", ext, node("principal", vendor))[0]?.certainty).toBe("conditional");
    // anyone does not reach a role that trusts one account only
    expect(edges(graph, "assume", nodeIdOf("anyone", "anyone"), node("principal", partner))).toEqual([]);
  });

  it("an explicit Deny removes the edge; a policy that was not read makes it conditional, never absent", () => {
    fresh();
    const admin = role("admin", trustAws(root(A)));
    const denied = user("denied", [
      policy(allow("sts:AssumeRole")),
      policy({ Effect: "Deny", Action: "sts:*", Resource: "*" }),
    ]);
    const unread = user("unread", [], {
      AttachedManagedPolicies: [{ PolicyArn: iamArn("policy", "not-collected"), PolicyName: "not-collected" }],
    });
    const graph = build();
    expect(edges(graph, "assume", node("principal", denied), node("principal", admin))).toEqual([]);
    expect(edges(graph, "assume", node("principal", unread), node("principal", admin))[0]?.certainty).toBe(
      "conditional",
    );
  });

  it("reads attached managed policies (default version only), groups and the boundary", () => {
    fresh();
    add("iam.policy", {
      PolicyName: "assume-all",
      PolicyId: "ANPA00000000000000001",
      Arn: iamArn("policy", "assume-all"),
      DefaultVersionId: "v2",
      PolicyVersionList: [
        { VersionId: "v1", IsDefaultVersion: false, Document: policy(allow("iam:*")) },
        { VersionId: "v2", IsDefaultVersion: true, Document: policy(allow("sts:AssumeRole")) },
      ],
    });
    add("iam.group", {
      GroupName: "ops",
      GroupId: "AGPA00000000000000001",
      Arn: iamArn("group", "ops"),
      Path: "/",
      CreateDate: "2026-01-01T00:00:00Z",
      AttachedManagedPolicies: [{ PolicyArn: iamArn("policy", "assume-all"), PolicyName: "assume-all" }],
    });
    add("iam.policy", {
      PolicyName: "only-ec2",
      PolicyId: "ANPA00000000000000002",
      Arn: iamArn("policy", "only-ec2"),
      DefaultVersionId: "v1",
      PolicyVersionList: [{ VersionId: "v1", IsDefaultVersion: true, Document: policy(allow("ec2:*")) }],
    });
    const member = user("member", [], { GroupList: ["ops"] });
    const bounded = user("bounded", [], {
      GroupList: ["ops"],
      PermissionsBoundary: { PermissionsBoundaryArn: iamArn("policy", "only-ec2") },
    });
    const admin = role("admin", trustAws(root(A)));
    const graph = build();
    expect(edges(graph, "assume", node("principal", member), node("principal", admin))[0]?.certainty).toBe("proven");
    expect(edges(graph, "assume", node("principal", bounded), node("principal", admin))).toEqual([]);
    // v1 (iam:*) is not the default version: no IAM-write edge from it
    expect(edges(graph, "attach_policy", node("principal", member))).toEqual([]);
  });
});

describe("privilege escalation edges", () => {
  it("pass_role_via_service needs PassRole, a launch action and a role that trusts that service", () => {
    fresh();
    const dev = user("dev", [policy(allow(["iam:PassRole", "lambda:CreateFunction"]))]);
    const fnRole = role("fn", trustService("lambda.amazonaws.com"));
    const ec2Role = role("box", trustService("ec2.amazonaws.com"), [], {
      InstanceProfileList: [{ Arn: `arn:aws:iam::${A}:instance-profile/box` }],
    });
    const graph = build();
    expect(edges(graph, "pass_role_via_service", node("principal", dev), node("principal", fnRole))[0]?.certainty).toBe(
      "proven",
    );
    expect(edges(graph, "pass_role_via_service", node("principal", dev), node("principal", ec2Role))).toEqual([]);
    expect(edges(graph, "launch_with_role", node("principal", dev))).toEqual([]);
    fresh();
    const ops = user("ops", [policy(allow(["iam:PassRole", "ec2:RunInstances"]))]);
    const box = role("box", trustService("ec2.amazonaws.com"), [], {
      InstanceProfileList: [{ Arn: `arn:aws:iam::${A}:instance-profile/box` }],
    });
    expect(edges(build(), "launch_with_role", node("principal", ops), node("principal", box))).toHaveLength(1);
  });

  it("IAM writes on a principal are edges to it", () => {
    fresh();
    const helpdesk = user("helpdesk", [
      policy(
        allow(["iam:CreateAccessKey", "iam:UpdateLoginProfile"], iamArn("user", "*")),
        allow(
          ["iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:TagRole"],
          iamArn("role", "app"),
        ),
      ),
    ]);
    const carol = user("carol");
    const app = role("app", trustService("ecs-tasks.amazonaws.com"));
    const other = role("other", trustService("ecs-tasks.amazonaws.com"));
    const graph = build();
    const h = node("principal", helpdesk);
    expect(edges(graph, "mint_key", h, node("principal", carol))).toHaveLength(1);
    expect(edges(graph, "set_login", h, node("principal", carol))).toHaveLength(1);
    for (const k of ["attach_policy", "put_policy", "update_trust", "set_tag"] as const) {
      expect(edges(graph, k, h, node("principal", app)), k).toHaveLength(1);
      expect(edges(graph, k, h, node("principal", other)), k).toEqual([]);
    }
    // No edge from a principal to itself.
    expect(graph.edges.every((e) => e.from !== e.to)).toBe(true);
  });

  it("CreatePolicyVersion and SetDefaultPolicyVersion on an attached policy reach its holders", () => {
    fresh();
    add("iam.policy", {
      PolicyName: "app-policy",
      PolicyId: "ANPA00000000000000003",
      Arn: iamArn("policy", "app-policy"),
      DefaultVersionId: "v1",
      PolicyVersionList: [
        { VersionId: "v1", IsDefaultVersion: true, Document: policy(allow("s3:ListBucket")) },
        { VersionId: "v2", IsDefaultVersion: false, Document: policy(allow("*")) },
      ],
    });
    const writer = user("writer", [
      policy(allow(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], iamArn("policy", "app-policy"))),
    ]);
    const app = role("app", trustService("ecs-tasks.amazonaws.com"), [], {
      AttachedManagedPolicies: [{ PolicyArn: iamArn("policy", "app-policy"), PolicyName: "app-policy" }],
    });
    const graph = build();
    expect(edges(graph, "put_policy", node("principal", writer), node("principal", app))).toHaveLength(1);
    expect(edges(graph, "set_default_version", node("principal", writer), node("principal", app))).toHaveLength(1);
  });
});

describe("KMS", () => {
  const KEY = `arn:aws:kms:us-east-1:${A}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
  function key(policyDoc: unknown, usage = "ENCRYPT_DECRYPT"): EvidenceRecord {
    return add(
      "kms.key",
      {
        KeyId: "1234abcd-12ab-34cd-56ef-1234567890ab",
        Arn: KEY,
        KeyUsage: usage,
        AWSAccountId: A,
        KeyManager: "CUSTOMER",
        Policy: JSON.stringify(policyDoc),
      },
      "us-east-1",
    );
  }

  it("decrypt through a key policy that delegates to the root, and sign on a signing key", () => {
    fresh();
    const app = role("app", trustService("ecs-tasks.amazonaws.com"), [policy(allow(["kms:Decrypt", "kms:Sign"]))]);
    const k = key(
      policy({ Effect: "Allow", Principal: { AWS: root(A) }, Action: "kms:*", Resource: "*" }),
      "SIGN_VERIFY",
    );
    const graph = build();
    expect(graph.nodes.find((x) => x.node === node("resource", k))).toMatchObject({ kind: "resource", account: A });
    expect(edges(graph, "sign", node("principal", app), node("resource", k))[0]).toMatchObject({
      certainty: "proven",
      basis: "kms_key_policy",
    });
    expect(edges(graph, "decrypt", node("principal", app), node("resource", k))).toHaveLength(1);
  });

  it("a key policy that names nobody leaves identity grants without effect", () => {
    fresh();
    const app = role("app", trustService("ecs-tasks.amazonaws.com"), [policy(allow("kms:*"))]);
    const k = key(
      policy({ Effect: "Allow", Principal: { AWS: iamArn("role", "keyadmin") }, Action: "kms:*", Resource: "*" }),
    );
    expect(edges(build(), "decrypt", node("principal", app), node("resource", k))).toEqual([]);
  });

  it("a grant is its own edge citing the grant record; a constraint makes it conditional", () => {
    fresh();
    const app = role("app", trustService("ecs-tasks.amazonaws.com"));
    const k = key(policy({ Effect: "Allow", Principal: { AWS: root(A) }, Action: "kms:DescribeKey", Resource: "*" }));
    const grant = add(
      "kms.grant",
      {
        GrantId: "g1",
        KeyId: "1234abcd-12ab-34cd-56ef-1234567890ab",
        GranteePrincipal: iamArn("role", "app"),
        Operations: ["Decrypt"],
      },
      "us-east-1",
    );
    add(
      "kms.grant",
      {
        GrantId: "g2",
        KeyId: "1234abcd-12ab-34cd-56ef-1234567890ab",
        GranteePrincipal: iamArn("role", "app"),
        Operations: ["Sign"],
        Constraints: { EncryptionContextSubset: { a: "b" } },
      },
      "us-east-1",
    );
    const all = edges(build(), "kms_grant", node("principal", app), node("resource", k));
    expect(all.map((e) => e.certainty).sort()).toEqual(["conditional", "proven"]);
    const proven = all.find((e) => e.certainty === "proven");
    expect(proven).toMatchObject({ basis: "kms_grant" });
    expect(proven?.cites.map((c) => c.ref)).toContain(grant.eid);
  });
});

describe("S3", () => {
  function bucket(name: string, over: Record<string, unknown> = {}): EvidenceRecord {
    return add("s3.bucket", { Name: name, Arn: `arn:aws:s3:::${name}`, ...over }, "us-east-1");
  }
  const open = {
    BlockPublicAcls: false,
    IgnorePublicAcls: false,
    BlockPublicPolicy: false,
    RestrictPublicBuckets: false,
  };
  const publicPolicy = (name: string) =>
    JSON.stringify(
      policy({ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: `arn:aws:s3:::${name}/*` }),
    );

  it("read_data from an identity grant on the bucket's objects", () => {
    fresh();
    const reader = user("reader", [policy(allow("s3:GetObject", "arn:aws:s3:::data*/*"))]);
    const data = bucket("data-1", { PublicAccessBlockConfiguration: open });
    const logs = bucket("logs", { PublicAccessBlockConfiguration: open });
    const graph = build();
    expect(edges(graph, "read_data", node("principal", reader), node("resource", data))[0]?.certainty).toBe("proven");
    expect(edges(graph, "read_data", node("principal", reader), node("resource", logs))).toEqual([]);
  });

  it("public_read from anyone through the bucket policy, unless the public access block restricts it", () => {
    fresh();
    const pub = bucket("pub", { Policy: publicPolicy("pub"), PublicAccessBlockConfiguration: open });
    const restricted = bucket("restricted", {
      Policy: publicPolicy("restricted"),
      PublicAccessBlockConfiguration: { ...open, RestrictPublicBuckets: true },
    });
    const graph = build();
    const anyone = nodeIdOf("anyone", "anyone");
    expect(edges(graph, "public_read", anyone, node("resource", pub))[0]).toMatchObject({
      certainty: "proven",
      basis: "s3_bucket_policy",
    });
    expect(edges(graph, "public_read", anyone, node("resource", restricted))).toEqual([]);
  });

  it("public_read through an ACL grant to everyone (s3_acl), unless ACLs are ignored", () => {
    fresh();
    const acl = {
      Grants: [
        { Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" },
      ],
    };
    const shared = bucket("shared", { Acl: acl, PublicAccessBlockConfiguration: open });
    const ignored = bucket("ignored", {
      Acl: acl,
      PublicAccessBlockConfiguration: { ...open, IgnorePublicAcls: true },
    });
    const graph = build();
    const anyone = nodeIdOf("anyone", "anyone");
    expect(edges(graph, "public_read", anyone, node("resource", shared))[0]).toMatchObject({ basis: "s3_acl" });
    expect(edges(graph, "public_read", anyone, node("resource", ignored))).toEqual([]);
    expect(graph.modelled).toContain("s3_acl");
    expect(graph.modelled).not.toContain("s3_access_point");
  });

  it("an account-level public access block applies to every bucket in the account", () => {
    fresh();
    const pub = bucket("pub", { Policy: publicPolicy("pub"), PublicAccessBlockConfiguration: open });
    add(
      "s3.account_pab",
      {
        PublicAccessBlockConfiguration: {
          BlockPublicAcls: true,
          IgnorePublicAcls: true,
          BlockPublicPolicy: true,
          RestrictPublicBuckets: true,
        },
      },
      "us-east-1",
    );
    expect(edges(build(), "public_read", nodeIdOf("anyone", "anyone"), node("resource", pub))).toEqual([]);
  });
});

describe("budget", () => {
  it("charges decisions even when neither principal has a policy to match", () => {
    fresh();
    user("alice");
    user("bob");
    expect(build()).toMatchObject({ complete: true, edges: [] });
    expect(build({ budget: 1 })).toMatchObject({ complete: false, edges: [] });
  });

  it("stops inside a principal pair and returns a deterministic bounded subset", () => {
    fresh();
    for (let i = 0; i < 5; i++) user(`u${i}`, [policy(allow("iam:*"))]);
    const full = build();
    expect(full.edges.length).toBeGreaterThan(3);
    const cut = build({ maxEdges: 3 });
    expect(cut.complete).toBe(false);
    expect(cut.edges).toHaveLength(3);
    for (const edge of cut.edges) expect(full.edges).toContainEqual(edge);
    expect(build({ maxEdges: 3 })).toEqual(cut);
    expect(build({ budget: 0 })).toMatchObject({ edges: [], complete: false });
  });

  it("still stops at the hard cap when the cap it is given is not a number", () => {
    fresh();
    for (let i = 0; i < 230; i++) user(`u${i}`, [policy(allow("iam:*"))]);
    // Five ways into each other user.
    expect(230 * 229 * 5).toBeGreaterThan(MAX_BUILDER_EDGES);
    const g = build({ maxEdges: Number.NaN });
    expect(g.complete).toBe(false);
    expect(g.edges).toHaveLength(MAX_BUILDER_EDGES);
  });

  it("stops at the graph_ops budget, says the graph is incomplete, and never throws", () => {
    fresh();
    for (let i = 0; i < 6; i++) user(`u${i}`, [policy(allow("iam:*", iamArn("user", "u*")))]);
    const full = build();
    expect(full.complete).toBe(true);
    const cut = build({ budget: 50 });
    expect(cut.complete).toBe(false);
    expect(cut.edges.length).toBeLessThan(full.edges.length);
    for (const e of cut.edges) expect(full.edges).toContainEqual(e);
  });
});
