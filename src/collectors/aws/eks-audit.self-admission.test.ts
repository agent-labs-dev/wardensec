import { describe, expect, it } from "vitest";
import { ACCOUNT } from "../../model/__fixtures__/samples.js";
import { runInsights } from "./__fixtures__/insights.js";
import { isSelfAdmission, QUERY_LIMIT, SELF_ADMISSION_QUERY, SelfAdmissionRow } from "./eks-audit-queries.js";

// The self-admission query over audit records in the shapes the API server writes them (audit.k8s.io/v1 Event, as the
// control-plane log carries it): one day of the chart's own CronJobs stays far under the result cap, every request
// the query exists for is still kept, and the query text and the in-process filter keep the same records.

const NS = "wardensec";
const T = "2026-09-16 11:00:00.000";
const NODE_ROLE = `arn:aws:iam::${ACCOUNT}:role/web-nodes`;
const KCM = "system:serviceaccount:kube-system:";
const AGENT = {
  kcm: (sa: string) => `kube-controller-manager/v1.31.2 (linux/amd64) kubernetes/5864a46/${KCM}${sa}`,
  scheduler: "kube-scheduler/v1.31.2 (linux/amd64) kubernetes/5864a46/scheduler",
  kubelet: "kubelet/v1.31.2 (linux/amd64) kubernetes/5864a46",
  kubectl: "kubectl/v1.31.2 (linux/amd64) kubernetes/5864a46",
};
type Who = { user: Record<string, unknown>; userAgent: string };
const controller = (sa: string): Who => ({
  user: {
    username: `${KCM}${sa}`,
    groups: ["system:serviceaccounts", "system:serviceaccounts:kube-system", "system:authenticated"],
    extra: { "authentication.kubernetes.io/credential-id": [`JTI=${sa}-0001`] },
  },
  userAgent: AGENT.kcm(sa),
});
const SCHEDULER: Who = {
  user: {
    username: "system:kube-scheduler",
    groups: ["system:authenticated"],
    extra: { "authentication.kubernetes.io/credential-id": ["X509SHA256=0a1b2c3d4e5f"] },
  },
  userAgent: AGENT.scheduler,
};
const node = (i: number): Who => ({
  user: {
    username: `system:node:ip-10-0-1-${i}.us-west-2.compute.internal`,
    groups: ["system:bootstrappers", "system:nodes", "system:authenticated"],
    extra: {
      arn: [`arn:aws:sts::${ACCOUNT}:assumed-role/web-nodes/i-0000000000000000${i}`],
      canonicalArn: [NODE_ROLE],
      sessionName: [`i-0000000000000000${i}`],
    },
  },
  userAgent: AGENT.kubelet,
});
const ADMIN: Who = {
  user: {
    username: "admin",
    groups: ["system:authenticated"],
    extra: {
      arn: [`arn:aws:sts::${ACCOUNT}:assumed-role/admin/ops`],
      canonicalArn: [`arn:aws:iam::${ACCOUNT}:role/admin`],
    },
  },
  userAgent: AGENT.kubectl,
};
const podToken = (sa: string, ns: string): Who => ({
  user: {
    username: `system:serviceaccount:${ns}:${sa}`,
    groups: ["system:serviceaccounts", "system:authenticated"],
    extra: {
      "authentication.kubernetes.io/credential-id": ["JTI=pod-0001"],
      "authentication.kubernetes.io/pod-name": [`${sa}-0`],
      "authentication.kubernetes.io/pod-uid": ["0f0f0f0f-0000-4000-8000-000000000001"],
      "authentication.kubernetes.io/node-name": ["ip-10-0-1-1.us-west-2.compute.internal"],
    },
  },
  userAgent: AGENT.kubectl,
});

let seq = 0;
function event(
  who: Who,
  verb: string,
  resource: string,
  name: string,
  o: { sub?: string; group?: string; ns?: string; as?: string } = {},
): Record<string, unknown> {
  seq += 1;
  return {
    "@logStream": "kube-apiserver-audit-0123456789abcdef",
    kind: "Event",
    apiVersion: "audit.k8s.io/v1",
    level: "Metadata",
    auditID: `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    stage: "ResponseComplete",
    verb,
    user: who.user,
    ...(o.as === undefined ? {} : { impersonatedUser: { username: o.as } }),
    sourceIPs: ["10.0.0.10"],
    userAgent: who.userAgent,
    objectRef: {
      resource,
      namespace: o.ns ?? NS,
      ...(name === "" ? {} : { name }),
      ...(o.group === undefined ? {} : { apiGroup: o.group }),
      ...(o.sub === undefined ? {} : { subresource: o.sub }),
    },
    responseStatus: { metadata: {}, code: verb === "create" ? 201 : 200 },
    annotations: { "authorization.k8s.io/decision": "allow" },
  };
}

const hex = (n: number) => (0x17f0a000 + n).toString(16);
// One Job of a chart CronJob end to end: the CronJob controller makes it and later deletes the oldest past its
// history limit, the Job controller makes its pod and tracks it, the scheduler binds it, the node's kubelet runs it and
// the garbage collector removes the deleted Job's pod.
function job(cron: string, i: number): Record<string, unknown>[] {
  const name = `${cron}-${29000000 + i}`;
  const pod = `${name}-x${i % 97}`;
  const old = `${cron}-${29000000 + i - 3}-x${(i - 3) % 97}`;
  const kubelet = node(1 + (i % 3));
  const ev = (who: Who, on: string, k: number) => event(who, "create", "events", `${on}.${hex(i * 16 + k)}`);
  const cronjob = controller("cronjob-controller");
  const jobs = controller("job-controller");
  return [
    event(cronjob, "create", "jobs", name, { group: "batch" }),
    ev(cronjob, cron, 0),
    event(cronjob, "update", "cronjobs", cron, { group: "batch", sub: "status" }),
    event(cronjob, "update", "cronjobs", cron, { group: "batch", sub: "status" }),
    ev(cronjob, cron, 1),
    event(cronjob, "delete", "jobs", `${cron}-${29000000 + i - 3}`, { group: "batch" }),
    ev(cronjob, cron, 2),
    // A Job's pod is created by generated name: the request names no object.
    event(jobs, "create", "pods", ""),
    ev(jobs, name, 3),
    event(jobs, "update", "jobs", name, { group: "batch", sub: "status" }),
    event(jobs, "update", "jobs", name, { group: "batch", sub: "status" }),
    event(jobs, "patch", "pods", pod),
    event(jobs, "update", "jobs", name, { group: "batch", sub: "status" }),
    ev(jobs, name, 4),
    event(SCHEDULER, "create", "pods", pod, { sub: "binding" }),
    {
      ...ev(SCHEDULER, pod, 5),
      objectRef: { resource: "events", apiGroup: "events.k8s.io", namespace: NS, name: `${pod}.${hex(i * 16 + 5)}` },
    },
    event(kubelet, "create", "serviceaccounts", cron, { sub: "token" }),
    event(kubelet, "patch", "pods", pod, { sub: "status" }),
    ev(kubelet, pod, 6),
    ev(kubelet, pod, 7),
    ev(kubelet, pod, 8),
    event(kubelet, "patch", "pods", pod, { sub: "status" }),
    event(kubelet, "patch", "pods", pod, { sub: "status" }),
    event(controller("generic-garbage-collector"), "delete", "pods", old),
    event(podToken(NS, NS), "update", "leases", "wardensec-lane", { group: "coordination.k8s.io" }),
  ];
}
// The chart's schedules: `wardensec` every five minutes, `wardensec-preview` every minute.
const DAY = [
  ...Array.from({ length: 288 }, (_, i) => job("wardensec", i)),
  ...Array.from({ length: 1440 }, (_, i) => job("wardensec-preview", i)),
].flat();

// What the collector does with one query row: parse it fail-closed and re-read the filter.
const asRow = (r: Record<string, string>) => SelfAdmissionRow.parse({ ...r, first: T, last: T });
const inProcess = (rec: Record<string, unknown>): boolean => {
  const rows = runInsights(SELF_ADMISSION_QUERY.replace(/\| filter (?!@).*\n/, ""), [rec]);
  return rows.length === 1 && isSelfAdmission(asRow(rows[0] as Record<string, string>));
};
const byQuery = (rec: Record<string, unknown>): boolean => runInsights(SELF_ADMISSION_QUERY, [rec]).length === 1;
// Kept by the query text and by the collector's own re-read alike.
const kept = (rec: Record<string, unknown>): boolean => {
  expect(byQuery(rec)).toBe(inProcess(rec));
  return byQuery(rec);
};

describe("the self-admission query on a day of the chart's own Jobs", () => {
  it("one day of the chart's CronJobs is under a fifth of the result cap", () => {
    expect(DAY.length).toBeGreaterThan(40_000);
    const groups = runInsights(SELF_ADMISSION_QUERY, DAY);
    expect(groups.length * 5).toBeLessThan(QUERY_LIMIT);
  });

  it("the query text and the collector's own re-read keep the same records", () => {
    const sample = [...DAY.slice(0, 200), ...SIGNALS.flatMap(([, recs]) => recs)];
    for (const rec of sample) expect(byQuery(rec)).toBe(inProcess(rec));
  });

  it("past the cap the kept rows are impersonation first, then anyone but the cluster's machinery", () => {
    const noise = Array.from({ length: QUERY_LIMIT + 50 }, (_, i) =>
      event(podToken(NS, NS), "create", "events", `wardensec-0.${hex(i)}`),
    );
    const admin = event(ADMIN, "patch", "configmaps", "wardensec-config");
    const imp = event(ADMIN, "create", "pods", "wardensec-x", { as: `${KCM}job-controller` });
    const rows = runInsights(SELF_ADMISSION_QUERY, [...noise, admin, imp], QUERY_LIMIT);
    expect(rows).toHaveLength(QUERY_LIMIT);
    expect(rows[0]).toMatchObject({ "user.username": "admin", impersonated: "1" });
    expect(rows[1]).toMatchObject({ "user.username": "admin", "objectRef.resource": "configmaps" });
  });

  it("a forged controller agent is never sorted behind outsiders", () => {
    const noise = Array.from({ length: QUERY_LIMIT + 50 }, (_, i) =>
      event(podToken(NS, NS), "create", "events", `wardensec-0.${hex(i)}`),
    );
    const forged = event(
      { ...podToken("tool", "default"), userAgent: AGENT.kcm("job-controller") },
      "patch",
      "configmaps",
      "wardensec-config",
    );
    const rows = runInsights(SELF_ADMISSION_QUERY, [...noise, forged], QUERY_LIMIT);
    expect(rows[0]).toMatchObject({ "user.username": "system:serviceaccount:default:tool", machinery: "0" });
  });
});

const JOBC = controller("job-controller");
const SIGNALS: [string, Record<string, unknown>[]][] = [
  [
    "a write in the namespace by anyone but the routine machinery",
    [
      event(ADMIN, "patch", "configmaps", "wardensec-config"),
      event(podToken("deployer", "gitops"), "create", "jobs", "wardensec-manual", { group: "batch" }),
    ],
  ],
  [
    "an impersonated request, a controller's routine work included",
    [
      event(ADMIN, "create", "pods", "wardensec-x", { as: `${KCM}job-controller` }),
      event({ ...JOBC }, "create", "pods", "wardensec-y", { as: `${KCM}job-controller` }),
      event(node(1), "patch", "pods", "wardensec-z", {
        sub: "status",
        as: "system:node:ip-10-0-1-1.us-west-2.compute.internal",
      }),
    ],
  ],
  [
    "a token create, by the controller's own credential too",
    [
      event(JOBC, "create", "serviceaccounts", "wardensec", { sub: "token" }),
      event(ADMIN, "create", "serviceaccounts", "aws-node", { sub: "token", ns: "kube-system" }),
    ],
  ],
  [
    "a secret write, by the controller's own credential too",
    [
      event(JOBC, "create", "secrets", "wardensec-x"),
      event(controller("generic-garbage-collector"), "delete", "secrets", "wardensec-secrets"),
    ],
  ],
  [
    "a controller's identity outside its routine verbs",
    [
      event(controller("cronjob-controller"), "patch", "cronjobs", "wardensec", { group: "batch" }),
      event(JOBC, "create", "configmaps", "wardensec-x"),
      event(JOBC, "update", "jobs", "wardensec-1", { group: "batch" }),
      event(controller("cronjob-controller"), "create", "pods", "wardensec-x"),
      event(SCHEDULER, "create", "pods", "wardensec-x"),
      event(node(1), "delete", "pods", "wardensec-x"),
      event(controller("generic-garbage-collector"), "delete", "configmaps", "wardensec-x"),
      event(controller("replicaset-controller"), "create", "pods", "wardensec-x"),
      event(JOBC, "create", "pods", "wardensec-x", { sub: "exec" }),
      event(JOBC, "create", "pods", "wardensec-x", { sub: "attach" }),
      event(JOBC, "create", "pods", "wardensec-x", { sub: "portforward" }),
      event(JOBC, "create", "rolebindings", "wardensec-x", { group: "rbac.authorization.k8s.io" }),
      event(SCHEDULER, "create", "rolebindings", "wardensec-x", { group: "rbac.authorization.k8s.io" }),
    ],
  ],
  [
    "a routine verb on a resource of another group under the same name",
    [
      event(JOBC, "patch", "pods", "wardensec-x", { group: "example.io" }),
      event(controller("cronjob-controller"), "delete", "jobs", "wardensec-1", { group: "example.io" }),
      event(node(1), "patch", "pods", "wardensec-x", { sub: "status", group: "example.io" }),
    ],
  ],
  [
    "every create of a Job or its pod, a controller's own included",
    [
      event(controller("cronjob-controller"), "create", "jobs", "wardensec-1", { group: "batch" }),
      event(JOBC, "create", "pods", ""),
    ],
  ],
  [
    "a controller's name without the credential only the real one holds",
    [
      event(
        { ...podToken("job-controller", "kube-system"), userAgent: AGENT.kcm("job-controller") },
        "patch",
        "pods",
        "a",
      ),
      event(
        { ...ADMIN, user: { ...ADMIN.user, username: `${KCM}job-controller` }, userAgent: AGENT.kcm("job-controller") },
        "patch",
        "pods",
        "b",
      ),
      event({ ...JOBC, user: { ...JOBC.user, extra: {} } }, "patch", "pods", "c"),
      event({ ...JOBC, userAgent: AGENT.kubectl }, "patch", "pods", "d"),
      event({ ...SCHEDULER, user: { ...SCHEDULER.user, extra: JOBC.user.extra } }, "create", "pods", "e", {
        sub: "binding",
      }),
      event({ ...SCHEDULER, userAgent: AGENT.kubectl }, "create", "pods", "f", { sub: "binding" }),
      event({ ...SCHEDULER, user: { ...SCHEDULER.user, extra: {} } }, "create", "pods", "h", { sub: "binding" }),
      event({ ...node(1), user: { ...node(1).user, extra: {} } }, "patch", "pods", "g", { sub: "status" }),
    ],
  ],
];

describe("every request the self-admission query exists for is still kept", () => {
  it("a controller token someone minted: its creates are kept, and so is the mint; its patches and deletes are not", () => {
    const mint = event(ADMIN, "create", "serviceaccounts", "job-controller", { sub: "token", ns: "kube-system" });
    expect(kept(mint)).toBe(true);
    expect(kept(event(JOBC, "create", "pods", ""))).toBe(true);
    expect(kept(event(JOBC, "patch", "pods", "wardensec-0"))).toBe(false);
  });

  for (const [what, recs] of SIGNALS)
    it(what, () => {
      for (const rec of recs) expect(kept(rec), JSON.stringify(rec.objectRef)).toBe(true);
    });

  it("the routine work it leaves out is the real machinery's, and nothing else", () => {
    const routine = job("wardensec", 7).filter(
      (r) => (r.objectRef as { subresource?: string }).subresource !== "token",
    );
    const leftOut = routine.filter((r) => !kept(r));
    // Kept: the Job's create, its pod's create and the install's own lease.
    expect(leftOut.length).toBe(routine.length - 3);
    expect(kept(routine.find((r) => (r.objectRef as { resource: string }).resource === "leases") as never)).toBe(true);
  });
});
