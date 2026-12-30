import {
  CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  type DescribeLogStreamsCommandInput,
  GetQueryResultsCommand,
  type GetQueryResultsCommandInput,
  StartQueryCommand,
  type StartQueryCommandInput,
  StopQueryCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ACCOUNT, RUN_ID } from "../../model/__fixtures__/samples.js";
import { type EvidenceKind, EvidenceRecord, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { identityClass } from "../../normalise/eks-audit.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { EksAuditJoin } from "../../run/pages/eks-audit.js";
import { makeCtx, offlineClients } from "./__fixtures__/context.js";
import { collectEksAudit, type EksAuditOptions, HOURLY_WINDOW_HOURS, logGroupFor } from "./eks-audit.js";
import {
  AUDIT_CLASSES_QUERY,
  HOURLY_QUERIES,
  NODE_IDENTITY_QUERY,
  QUERY_TEXT,
  type QueryName,
  RBAC_USE_QUERY,
  SELF_ADMISSION_QUERY,
} from "./eks-audit-queries.js";
import type { RawPage } from "./types.js";

// Kubernetes identity is decided by what the authenticator attached to a request, never by a name prefix, and the
// hourly run reads a fourth narrow query, `self_admission`: impersonation of a service account, writes into the
// install's own namespace, and TokenRequests by anything that does not claim a node name. Every node claim is read
// daily with its source address, so V-029 can hold it to EC2 evidence.

const logs = mockClient(CloudWatchLogsClient);
const REGION = "us-west-2";
const CLUSTER = "web";
const NOW = "2026-09-16T12:00:00.000Z";
const T0 = "2026-09-16 11:00:00.000";
const T1 = "2026-09-16 11:59:59.000";
const GITOPS = "system:serviceaccount:gitops:application-controller";
const NODE_ROLE = `arn:aws:iam::${ACCOUNT}:role/web-nodes`;

type Row = { field: string; value: string }[];
const row = (o: Record<string, string>): Row => Object.entries(o).map(([field, value]) => ({ field, value }));

function base(over: Record<string, string>): Record<string, string> {
  return {
    "user.username": "alice",
    verb: "create",
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "201",
    has_credential: "0",
    bound: "0",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    iam_mapped: "1",
    pod_bound: "0",
    scheduler: "0",
    apiserver: "0",
    iam_arn: `arn:aws:iam::${ACCOUNT}:role/admin`,
    n: "2",
    first: T0,
    last: T1,
    sources: "1",
    ...over,
  };
}

const SELF_ROWS: Row[] = [
  // An administrator impersonating the GitOps service account: what the VAP cannot tell from the real controller.
  row(
    base({
      verb: "patch",
      "objectRef.resource": "validatingadmissionpolicies",
      "objectRef.apiGroup": "admissionregistration.k8s.io",
      "objectRef.name": "wardensec-guard",
      impersonated: "1",
      "impersonatedUser.username": GITOPS,
    }),
  ),
  // A TokenRequest for a kube-system account by an IAM-mapped caller.
  row(
    base({
      "objectRef.resource": "serviceaccounts",
      "objectRef.subresource": "token",
      "objectRef.namespace": "kube-system",
      "objectRef.name": "aws-node",
    }),
  ),
  // A write in the install's own namespace, impersonating one of its accounts.
  row(
    base({
      verb: "update",
      "objectRef.resource": "configmaps",
      "objectRef.namespace": "wardensec",
      "objectRef.name": "wardensec-config",
      impersonated: "1",
      "impersonatedUser.username": "system:serviceaccount:wardensec:keeper",
    }),
  ),
  // A row the filter does not cover (a read elsewhere): dropped in process, whatever Insights answered.
  row(base({ verb: "get", "objectRef.resource": "pods", "objectRef.namespace": "payments" })),
  // A kubelet's TokenRequest: the node identity's own business, never a self-admission row.
  row(
    base({
      "user.username": "system:node:ip-10-0-1-5.us-west-2.compute.internal",
      "objectRef.resource": "serviceaccounts",
      "objectRef.subresource": "token",
      "objectRef.namespace": "kube-system",
      "objectRef.name": "aws-node",
    }),
  ),
];

const NODE_ROWS: Row[] = [
  row({
    "user.username": "system:node:ip-10-0-1-5.us-west-2.compute.internal",
    "sourceIPs.0": "10.0.1.5",
    iam_mapped: "1",
    impersonated: "0",
    iam_arn: NODE_ROLE,
    n: "900",
    first: T0,
    last: T1,
  }),
  // A node name claimed with no IAM behind it (a certificate or a static token): never a node.
  row({
    "user.username": "system:node:ip-10-0-1-6.us-west-2.compute.internal",
    "sourceIPs.0": "203.0.113.9",
    iam_mapped: "0",
    impersonated: "0",
    n: "3",
    first: T0,
    last: T1,
  }),
  // Not a node claim at all: the row grammar refuses it.
  row({ "user.username": "alice", iam_mapped: "1", impersonated: "0", n: "1", first: T0, last: T1 }),
];

function install(rows: Partial<Record<QueryName, Row[]>>): StartQueryCommandInput[] {
  const started: StartQueryCommandInput[] = [];
  const queries = new Map<string, QueryName>();
  logs.on(DescribeLogStreamsCommand).callsFake((input: DescribeLogStreamsCommandInput) => {
    if (input.logGroupName !== logGroupFor(CLUSTER)) throw new Error("wrong group");
    return { logStreams: [{ logStreamName: `${input.logStreamNamePrefix}0` }] };
  });
  logs.on(StartQueryCommand).callsFake((input: StartQueryCommandInput) => {
    started.push(input);
    const name = (Object.keys(QUERY_TEXT) as QueryName[]).find((q) => QUERY_TEXT[q] === input.queryString);
    if (name === undefined) throw new Error("unknown query text");
    const id = `q-${started.length}`;
    queries.set(id, name);
    return { queryId: id };
  });
  logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => {
    const name = queries.get(input.queryId ?? "") as QueryName;
    const results =
      name === "probe"
        ? [row({ "@logStream": "kube-apiserver-audit-a", n: "4000", bytes: "1000", first: T0, last: T1 })]
        : (rows[name] ?? []);
    return { status: "Complete", results, statistics: { bytesScanned: 1000, recordsMatched: results.length } };
  });
  logs.on(StopQueryCommand).resolves({ success: true });
  return started;
}

function opts(over: Partial<EksAuditOptions> = {}): EksAuditOptions {
  return {
    cluster: CLUSTER,
    now: NOW,
    window_hours: HOURLY_WINDOW_HOURS,
    streams: ["audit"],
    scan_budget_bytes: 2 * 2 ** 30,
    cadence: "hourly",
    ...over,
  };
}

const nameOf = (s: StartQueryCommandInput): QueryName =>
  (Object.keys(QUERY_TEXT) as QueryName[]).find((q) => QUERY_TEXT[q] === s.queryString) as QueryName;

const keyed = keyedHasher();
function normalise(kind: EvidenceKind, raw: unknown) {
  const r = normaliseEvidence(kind, raw, {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    cluster: CLUSTER,
    clusters: [CLUSTER],
    observed_at: NOW,
    source: { api: "logs:GetQueryResults", page: 1, response_sha256: sha256Hex("page"), request: {} },
    keyed,
    handles: new HandleTable({ rng: seededRng(7) }),
  });
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  expect(EvidenceRecord.safeParse(r.record).success).toBe(true);
  return r.record;
}

async function collectedItems(over: Partial<EksAuditOptions>, rows: Partial<Record<QueryName, Row[]>>) {
  const started = install(rows);
  const { ctx, sink, pages } = makeCtx({ region: REGION });
  const result = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts(over));
  const join = new EksAuditJoin();
  const items = pages.flatMap((p: RawPage) => join.absorb(p));
  return { started, result, items };
}

describe("Kubernetes identity classes (intelligence 3.20)", () => {
  it("are decided by the authenticator's fields, never by a name prefix", () => {
    const req = (o: Record<string, unknown>) =>
      identityClass({
        iam_mapped: false,
        bound: false,
        pod_bound: false,
        impersonated: false,
        agent_class: "other",
        credential_type: "other",
        ...o,
      });
    // aws-auth maps any role to any username: an IAM caller is iam_mapped whatever it is called.
    expect(
      req({ username: "system:kube-controller-manager", iam_mapped: true, agent_class: "controller_manager" }),
    ).toBe("iam_mapped");
    expect(req({ username: "system:kube-scheduler", iam_mapped: true, agent_class: "scheduler" })).toBe("iam_mapped");
    expect(req({ username: "kubernetes-admin", iam_mapped: true })).toBe("iam_mapped");
    // A node name through IAM is a node claim, held to its address by V-029; without IAM it is nothing.
    expect(req({ username: "system:node:ip-10-0-1-5", iam_mapped: true })).toBe("node");
    expect(req({ username: "system:node:ip-10-0-1-5" })).toBe("other");
    // A service account needs a pod-bound token: pod name and pod uid, and no impersonation.
    expect(req({ username: "system:serviceaccount:payments:api", pod_bound: true })).toBe("service_account");
    expect(req({ username: "system:serviceaccount:payments:api" })).toBe("other");
    expect(req({ username: "system:serviceaccount:payments:api", pod_bound: true, impersonated: true })).toBe("other");
    // Control plane: an exact name, the agent the list names for it, the credential that component holds, no IAM, no
    // impersonation. The caller writes its own agent, so the agent alone is no proof.
    const scheduler = { username: "system:kube-scheduler", agent_class: "scheduler" };
    const cert = { credential_type: "client_certificate" };
    expect(req({ ...scheduler, ...cert })).toBe("control_plane");
    expect(req(scheduler)).toBe("other");
    expect(req({ ...scheduler, credential_type: "service_account_token" })).toBe("other");
    expect(req({ ...scheduler, ...cert, bound: undefined })).toBe("other");
    expect(req({ ...scheduler, ...cert, agent_class: "other" })).toBe("other");
    expect(req({ ...scheduler, ...cert, agent_class: "controller_manager" })).toBe("other");
    expect(req({ ...scheduler, ...cert, impersonated: true })).toBe("other");
    expect(req({ ...scheduler, ...cert, username: "system:kube-scheduler-x" })).toBe("other");
    const controller = {
      username: "system:serviceaccount:kube-system:replicaset-controller",
      agent_class: "controller_manager",
    };
    const jwt = { credential_type: "service_account_token" };
    expect(req({ ...controller, ...jwt })).toBe("control_plane");
    expect(req({ ...controller, ...jwt, username: "system:serviceaccount:kube-system:aws-node" })).toBe("other");
    // A token bound to a pod is a pod's, whatever agent it sends; one bound to a node alone is no controller's either.
    expect(req({ ...controller, ...jwt, bound: true, pod_bound: true })).toBe("service_account");
    expect(req({ ...controller, ...jwt, bound: true })).toBe("other");
    // A Secret's token has no credential id, a certificate is no service account's, and unknown is not unbound.
    expect(req(controller)).toBe("other");
    expect(req({ ...controller, ...cert })).toBe("other");
    expect(req({ ...controller, ...jwt, bound: undefined })).toBe("other");
    expect(req({ ...controller, ...jwt, pod_bound: undefined })).toBe("other");
    expect(req({ ...controller, ...jwt, iam_mapped: true })).toBe("iam_mapped");
    // EKS's own components: exact names from the bootstrap bindings, agent not yet known (V18); never through IAM.
    expect(req({ username: "eks:addon-manager" })).toBe("control_plane");
    expect(req({ username: "eks:addon-manager", iam_mapped: true })).toBe("iam_mapped");
    expect(req({ username: "eks:addon-manager", agent_class: "scheduler" })).toBe("other");
    // Unknown impersonation reads as impersonation.
    expect(identityClass({ username: "system:kube-scheduler", agent_class: "scheduler" })).toBe("other");
    expect(req({ username: "system:anonymous" })).toBe("anonymous");
  });

  it("read the authenticator's fields in every request query, and keep IAM-vouched system: names in RBAC use", () => {
    for (const q of [AUDIT_CLASSES_QUERY, ...HOURLY_QUERIES.map((h) => QUERY_TEXT[h])]) {
      expect(q).toContain("ispresent(user.extra.arn.0) or ispresent(user.extra.canonicalArn.0)");
      expect(q).toContain(") as iam_mapped");
      expect(q).toContain(
        "(ispresent(`user.extra.authentication.kubernetes.io/pod-name.0`) and ispresent(`user.extra.authentication.kubernetes.io/pod-uid.0`)) as pod_bound",
      );
      expect(q).toContain('strcontains(userAgent, "kube-scheduler/") as scheduler');
      expect(q).toMatch(/by user\.username, .*iam_mapped, pod_bound, scheduler, apiserver, iam_arn, jwt, client_cert/);
    }
    expect(RBAC_USE_QUERY).toContain("or user.username like /^system:serviceaccount:/ or (ispresent(user.extra.arn.0)");
  });
});

describe("the self_admission query", () => {
  beforeEach(() => logs.reset());
  afterEach(() => logs.reset());

  it("is fixed text: service-account impersonation, own-namespace writes, TokenRequests by non-node claims", () => {
    expect([...HOURLY_QUERIES]).toEqual(["rbac_write", "awsauth_write", "anonymous", "self_admission"]);
    expect(SELF_ADMISSION_QUERY).toContain(
      "(impersonated and impersonatedUser.username like /^system:serviceaccount:/)",
    );
    expect(SELF_ADMISSION_QUERY).toContain('(objectRef.namespace = "wardensec" and verb in [');
    expect(SELF_ADMISSION_QUERY).toContain(
      '(objectRef.resource = "serviceaccounts" and objectRef.subresource = "token" and verb = "create" and not (user.username like /^system:node:/))',
    );
    expect(SELF_ADMISSION_QUERY.split("\n").at(-2)).toMatch(
      /, jwt, client_cert, objectRef\.name, impersonatedUser\.username, machinery$/,
    );
    expect(SELF_ADMISSION_QUERY.split("\n").at(-1)).toBe("| sort impersonated desc, machinery asc, n desc");
    expect(SELF_ADMISSION_QUERY).not.toMatch(/\$\{|<|>/);
    expect(SELF_ADMISSION_QUERY).not.toContain("gitops");
    expect(NODE_IDENTITY_QUERY.split("\n")[0]).toContain("and user.username like /^system:node:/");
    expect(NODE_IDENTITY_QUERY).toContain("by user.username, sourceIPs.0, iam_mapped, impersonated, iam_arn");
  });

  it("runs hourly after the class slices, and its rows reach the boundary as eksaudit.self_admission, keyed", async () => {
    const { started, result, items } = await collectedItems({}, { self_admission: SELF_ROWS });
    expect(started.map(nameOf)).toEqual(["probe", "rbac_write", "awsauth_write", "anonymous", "self_admission"]);
    expect(result.rows.self_admission).toBe(3);
    const self = items.filter((i) => i.kind === "eksaudit.self_admission");
    expect(self).toHaveLength(3);
    const [imp, token, own] = self.map((i) => normalise(i.kind, i.raw));
    expect(imp?.material).toMatchObject({
      identity: "iam_mapped",
      impersonated: true,
      impersonated_user_h: keyed(GITOPS),
      impersonates_wardensec: false,
      name_h: keyed("wardensec-guard"),
      iam_arn_h: keyed(`arn:aws:iam::${ACCOUNT}:role/admin`),
    });
    expect(token?.material).toMatchObject({
      identity: "iam_mapped",
      resource: "serviceaccounts",
      subresource: "token",
      namespace: "kube-system",
      token_subject_h: keyed("system:serviceaccount:kube-system:aws-node"),
    });
    expect(own?.material).toMatchObject({
      namespace_h: keyed("wardensec"),
      self_namespace: true,
      impersonates_wardensec: true,
    });
    expect(token?.material.self_namespace).toBe(false);
    for (const r of [imp, token, own]) {
      const text = JSON.stringify(r);
      expect(text).not.toContain("application-controller");
      expect(text).not.toContain("aws-node");
      expect(text).not.toContain("role/admin");
    }
  });

  it("the full run reads it too, and every node claim with its address", async () => {
    const { started, items } = await collectedItems(
      { cadence: "daily", window_hours: 24 },
      { self_admission: SELF_ROWS, node_identity: NODE_ROWS },
    );
    expect(started.map(nameOf)).toEqual(["probe", "audit_classes", "rbac_use", "self_admission", "node_identity"]);
    const nodes = items.filter((i) => i.kind === "eksaudit.node_identity").map((i) => normalise(i.kind, i.raw));
    expect(nodes).toHaveLength(2);
    expect(nodes[0]?.material).toMatchObject({
      identity: "node",
      source_h: keyed("10.0.1.5"),
      iam_arn_h: keyed(NODE_ROLE),
      username_h: keyed("system:node:ip-10-0-1-5.us-west-2.compute.internal"),
    });
    expect(nodes[1]?.material).toMatchObject({ identity: "other", iam_mapped: false, source_h: keyed("203.0.113.9") });
    expect(JSON.stringify(nodes)).not.toContain("10.0.1.5");
  });

  it("every request kind carries the authenticator-decided identity", async () => {
    const { items } = await collectedItems(
      {},
      {
        rbac_write: [
          row(
            base({
              "user.username": "system:kube-controller-manager",
              verb: "patch",
              "objectRef.resource": "clusterrolebindings",
              controller_manager: "1",
            }),
          ),
        ],
      },
    );
    const write = items.find((i) => i.kind === "eksaudit.rbac_write");
    expect(write).toBeDefined();
    const rec = normalise("eksaudit.rbac_write", write?.raw);
    // Named like the controller manager, carrying its agent string, vouched for by IAM: iam_mapped, never control plane.
    expect(rec.material).toMatchObject({ identity: "iam_mapped", agent_class: "controller_manager", iam_mapped: true });
  });
});
