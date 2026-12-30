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
import { makeCtx, offlineClients } from "../../collectors/aws/__fixtures__/context.js";
import { runInsights } from "../../collectors/aws/__fixtures__/insights.js";
import { collectEksAudit, logGroupFor } from "../../collectors/aws/eks-audit.js";
import { QUERY_TEXT } from "../../collectors/aws/eks-audit-queries.js";
import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { admissionManagersKeyed } from "../../run/analyse.js";
import { EksAuditJoin } from "../../run/pages/eks-audit.js";
import { ACCOUNT, baseInput, healthyReceipts, RUN_ID, receipt } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES as K8S_WRITES, V029 } from "./V-029.js";
import { V030, CODES as WORKLOADS } from "./V-030.js";

// A caller writes its own User-Agent. Whoever holds a kube-system controller's token, taken from a pod, minted by a
// TokenRequest or read from a Secret, sends `kube-controller-manager/` with it and asks to be taken for the cluster's
// own machinery. The API server records what the caller cannot choose: the kind of credential, and the pod or node a
// token is bound to. These tests write audit events as the API server does (audit.k8s.io/v1) and run them through the
// real query texts, collector, page join, normaliser and rules.

const logs = mockClient(CloudWatchLogsClient);
const REGION = "us-west-2";
const CLUSTER = "web";
const NOW = "2026-09-08T06:00:00.000Z";
const AT = "2026-09-08 05:30:00.000";
const CONTROLLER = "system:serviceaccount:kube-system:clusterrole-aggregation-controller";
const KCM_AGENT = `kube-controller-manager/v1.33.2 (linux/amd64) kubernetes/5864a46/${CONTROLLER}`;
const SCHEDULER_AGENT = "kube-scheduler/v1.33.2 (linux/amd64) kubernetes/5864a46/scheduler";
const keyed = keyedHasher();

const X = "authentication.kubernetes.io";
type Extra = Record<string, string[]>;
const jwt: Extra = { [`${X}/credential-id`]: ["JTI=0f0f0f0f-0000-4000-8000-000000000001"] };
const certificate: Extra = { [`${X}/credential-id`]: ["X509SHA256=0a1b2c3d4e5f"] };
const onNode: Extra = { [`${X}/node-name`]: ["ip-10-0-1-5.us-west-2.compute.internal"] };
const inPod: Extra = {
  [`${X}/pod-name`]: ["tool-0"],
  [`${X}/pod-uid`]: ["0f0f0f0f-0000-4000-8000-000000000002"],
  ...onNode,
};

interface Who {
  readonly username: string;
  readonly userAgent: string;
  readonly extra: Extra;
}
const controller = (extra: Extra, over: Partial<Who> = {}): Who => ({
  username: CONTROLLER,
  userAgent: KCM_AGENT,
  extra,
  ...over,
});

interface Ask {
  readonly verb: string;
  readonly resource: string;
  readonly apiGroup?: string;
  readonly namespace?: string;
  readonly name?: string;
}
const RBAC: Ask = { verb: "create", resource: "clusterrolebindings", apiGroup: "rbac.authorization.k8s.io", name: "x" };
const AWS_AUTH: Ask = { verb: "update", resource: "configmaps", namespace: "kube-system", name: "aws-auth" };
const WORKLOAD: Ask = { verb: "create", resource: "daemonsets", apiGroup: "apps", namespace: "shop", name: "x" };

let seq = 0;
function audit(who: Who, ask: Ask): Record<string, unknown> {
  seq += 1;
  const { verb, ...objectRef } = ask;
  return {
    "@logStream": "kube-apiserver-audit-0123456789abcdef",
    "@timestamp": AT,
    kind: "Event",
    apiVersion: "audit.k8s.io/v1",
    auditID: `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    stage: "ResponseComplete",
    verb,
    user: { username: who.username, extra: who.extra },
    sourceIPs: ["10.0.1.77"],
    userAgent: who.userAgent,
    objectRef,
    responseStatus: { metadata: {}, code: verb === "create" ? 201 : 200 },
    annotations: { "authorization.k8s.io/decision": "allow" },
  };
}

function install(events: readonly Record<string, unknown>[]): void {
  const queries = new Map<string, string>();
  logs.on(DescribeLogStreamsCommand).callsFake((input: DescribeLogStreamsCommandInput) => {
    if (input.logGroupName !== logGroupFor(CLUSTER)) throw new Error("wrong group");
    return { logStreams: [{ logStreamName: `${input.logStreamNamePrefix}0` }] };
  });
  logs.on(StartQueryCommand).callsFake((input: StartQueryCommandInput) => {
    const queryId = `q-${queries.size + 1}`;
    queries.set(queryId, input.queryString ?? "");
    return { queryId };
  });
  logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => {
    const text = queries.get(input.queryId ?? "") ?? "";
    const rows: Record<string, string>[] =
      text === QUERY_TEXT.probe
        ? [{ "@logStream": "kube-apiserver-audit-a", n: "4000", bytes: "1000", first: AT, last: AT }]
        : runInsights(text, [...events]).map((r) => ({ ...r, first: AT, last: AT }));
    const results = rows.map((r) => Object.entries(r).map(([field, value]) => ({ field, value })));
    return { status: "Complete", results, statistics: { bytesScanned: 1000, recordsMatched: results.length } };
  });
  logs.on(StopQueryCommand).resolves({ success: true });
}

async function records(events: readonly Record<string, unknown>[], cadence: "daily" | "hourly") {
  logs.reset();
  install(events);
  const { ctx, sink, pages } = makeCtx({ region: REGION });
  await collectEksAudit(ctx, { clients: offlineClients() }, sink, {
    cluster: CLUSTER,
    now: NOW,
    window_hours: cadence === "daily" ? 24 : 2,
    streams: ["audit"],
    scan_budget_bytes: 2 * 2 ** 30,
    cadence,
  });
  const join = new EksAuditJoin();
  const handles = new HandleTable({ rng: seededRng(29) });
  return pages
    .flatMap((p: RawPage) => join.absorb(p))
    .map((i): EvidenceRecord => {
      const r = normaliseEvidence(i.kind, i.raw, {
        run_id: RUN_ID,
        account: ACCOUNT,
        region: REGION,
        cluster: CLUSTER,
        clusters: [CLUSTER],
        observed_at: NOW,
        source: { api: "logs:GetQueryResults", page: 1, response_sha256: sha256Hex(i.kind), request: {} },
        keyed,
        handles,
      });
      if (!r.ok) throw new Error(`${i.kind}: ${r.reason}: ${r.detail}`);
      return r.record;
    });
}

// As the run does (run/collect.ts dedupeEvidence): the first record of each id is the one the rules read.
function deduped(all: readonly EvidenceRecord[]): EvidenceRecord[] {
  return [...new Map([...all].reverse().map((r) => [r.eid, r] as const)).values()];
}

async function findings(events: readonly Record<string, unknown>[], cadence: "daily" | "hourly"): Promise<Finding[]> {
  const input = baseInput({
    run: {
      run_id: RUN_ID,
      hub_account: ACCOUNT,
      profile: cadence === "daily" ? "full" : "log",
      admission_managers_h: admissionManagersKeyed(["system:serviceaccount:gitops:application-controller"], keyed),
    },
    clusters: [{ account: ACCOUNT, region: REGION, name: CLUSTER, resident: false }],
    receipts: [
      ...healthyReceipts().filter((r) => r.collector !== "eks-audit"),
      receipt("eks-audit", { cluster: CLUSTER }),
    ],
    evidence: deduped(await records(events, cadence)),
  });
  const out = runEngine([V029, V030], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings as Finding[];
}
const codes = (all: readonly Finding[]) => all.map((f) => `${f.rule_id} ${String(f.facts.code)}`).sort();

const RBAC_WRITE = `V-029 ${K8S_WRITES.RBAC_WRITE_BY_NON_DEPLOYER}`;
const AUTH_WRITE = `V-029 ${K8S_WRITES.AWSAUTH_WRITE}`;
const UNBOUND_TOKEN = `V-029 ${K8S_WRITES.LEGACY_TOKEN_USE}`;
const WORKLOAD_WRITE = `V-030 ${WORKLOADS.WORKLOAD}`;

beforeEach(() => logs.reset());
afterEach(() => logs.reset());

describe("a controller's name and agent with another credential does not pass for the controller", () => {
  const FORGED: readonly (readonly [string, Who])[] = [
    ["a token bound to a pod", controller({ ...jwt, ...inPod })],
    ["a token bound to a node", controller({ ...jwt, ...onNode })],
    ["a Secret's token, which has no credential id", controller({})],
    ["a client certificate naming the account", controller(certificate)],
    [
      "an IAM role mapped to the name",
      controller({
        arn: [`arn:aws:sts::${ACCOUNT}:assumed-role/x/s`],
        canonicalArn: [`arn:aws:iam::${ACCOUNT}:role/x`],
      }),
    ],
    [
      "the scheduler's name with a token",
      { username: "system:kube-scheduler", userAgent: SCHEDULER_AGENT, extra: jwt },
    ],
    [
      "the controller manager's name with a pod-bound token",
      controller({ ...jwt, ...inPod }, { username: "system:kube-controller-manager" }),
    ],
  ];

  it.each(FORGED)("V-029 and V-030 judge every write by %s", async (_, who) => {
    const hourly = await findings([audit(who, RBAC), audit(who, AWS_AUTH)], "hourly");
    expect(codes(hourly)).toEqual([AUTH_WRITE, RBAC_WRITE].sort());
    const daily = await findings([audit(who, RBAC), audit(who, AWS_AUTH), audit(who, WORKLOAD)], "daily");
    // A credential that names a service account and is no pod's is also reported as such, once a day.
    const unbound = codes(daily).filter((c) => c === UNBOUND_TOKEN);
    expect(unbound.length).toBeLessThanOrEqual(1);
    expect(codes(daily).filter((c) => c !== UNBOUND_TOKEN)).toEqual([AUTH_WRITE, RBAC_WRITE, WORKLOAD_WRITE].sort());
    for (const f of daily) {
      expect(["high", "critical"]).toContain(f.severity.assigned);
      expect(f.facts.identity).not.toBe("control_plane");
    }
  });

  it("the components themselves, with the credentials they hold, stay quiet", async () => {
    const real = [
      controller(jwt),
      controller(certificate, { username: "system:kube-controller-manager" }),
      { username: "system:kube-scheduler", userAgent: SCHEDULER_AGENT, extra: certificate },
    ];
    for (const who of real) {
      const events = [audit(who, RBAC), audit(who, WORKLOAD)];
      expect(codes(await findings(events, "daily")), who.username).toEqual([]);
      expect(codes(await findings(events, "hourly")), who.username).toEqual([]);
    }
  });

  it.each(["hourly", "daily"] as const)(
    "keeps each RBAC object and credential distinct on the %s run",
    async (cadence) => {
      const events = [controller(jwt), controller(certificate)].flatMap((who) => [
        audit(who, RBAC),
        audit(who, { ...RBAC, name: "y" }),
      ]);
      const rows = (await records(events, cadence)).filter((r) => r.kind === "eksaudit.rbac_write");
      expect(new Set(rows.map((r) => r.eid)).size).toBe(4);
      expect(new Set(rows.map((r) => r.material.name_h))).toEqual(new Set([keyed("x"), keyed("y")]));
      const expected = [RBAC_WRITE, RBAC_WRITE];
      if (cadence === "daily") expected.push(UNBOUND_TOKEN);
      expect(codes(await findings(events, cadence))).toEqual(expected.sort());
    },
  );

  // The run keeps the first record of an id. The same request by the real controller must not stand in for the forged.
  it("a forged request is its own record beside the controller's identical one, whichever comes first", async () => {
    const forged = controller({ ...jwt, ...inPod });
    for (const order of [
      [controller(jwt), forged],
      [forged, controller(jwt)],
    ]) {
      const events = order.flatMap((who) => [audit(who, RBAC), audit(who, WORKLOAD)]);
      const rbac = (await records(events, "daily")).filter((r) => r.kind === "eksaudit.rbac_write");
      expect(new Set(rbac.map((r) => r.eid)).size).toBe(2);
      expect(rbac.map((r) => r.material.identity).sort()).toEqual(["control_plane", "service_account"]);
      expect(codes(await findings(events, "daily"))).toEqual([RBAC_WRITE, WORKLOAD_WRITE]);
    }
  });
});

describe("a service account's token kept in a kube-system Secret", () => {
  const TOKEN = `V-029 ${K8S_WRITES.TOKEN_FOR_SYSTEM_SA}`;
  const kcm = controller(certificate, { username: "system:kube-controller-manager" });
  const person: Who = {
    username: "admin",
    userAgent: "kubectl/v1.33.2",
    extra: {
      arn: [`arn:aws:sts::${ACCOUNT}:assumed-role/admin/ops`],
      canonicalArn: [`arn:aws:iam::${ACCOUNT}:role/admin`],
    },
  };
  const secret = (verb: string, name: string, namespace = "kube-system"): Ask => ({
    verb,
    resource: "secrets",
    namespace,
    name,
  });

  it.each(["hourly", "daily"] as const)("its creation is reported on the %s run, keyed and high", async (cadence) => {
    const all = await findings(
      [audit(person, secret("create", "cicd-token")), audit(kcm, secret("update", "cicd-token"))],
      cadence,
    );
    const token = all.filter((f) => f.facts.code === K8S_WRITES.TOKEN_FOR_SYSTEM_SA);
    expect(codes(token)).toEqual([TOKEN]);
    expect(token[0]?.severity.assigned).toBe("high");
    expect(token[0]?.facts).toMatchObject({ identity: "iam_mapped", resource: "secrets", kube_system: true });
    expect(JSON.stringify(token)).not.toContain("cicd-token");
  });

  it("another Secret, another namespace, and a token fill somebody else claims are not", async () => {
    const tokens = async (events: Record<string, unknown>[]) =>
      codes((await findings(events, "hourly")).filter((f) => f.facts.code === K8S_WRITES.TOKEN_FOR_SYSTEM_SA));
    // A chart's release record: made, and never filled by the token controller.
    expect(await tokens([audit(person, secret("create", "sh.helm.release.v1.cni.v1"))])).toEqual([]);
    expect(await tokens([audit(person, secret("create", "a")), audit(kcm, secret("update", "another"))])).toEqual([]);
    expect(
      await tokens([audit(person, secret("create", "a", "shop")), audit(kcm, secret("update", "a", "shop"))]),
    ).toEqual([]);
    const forged = controller({ ...jwt, ...inPod }, { username: "system:kube-controller-manager" });
    expect(await tokens([audit(person, secret("create", "a")), audit(forged, secret("update", "a"))])).toEqual([]);
  });
});
