import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { createObsLogger } from "../src/log.js";
import { emfLine } from "../src/obs/emf.js";
import { LOG_EVENTS } from "../src/obs/events.js";
import { LINE_COMPONENTS, obsLine } from "../src/obs/line.js";
import { matchesEvent, matchesLine, parseFilterPattern } from "../src/testing/cwfilter.js";
import { type CfnObject, type CfnValue, evaluateConditions, type NormaliseMap, normalise } from "./cfn.js";
import { loadTemplate, TEMPLATES, type Template } from "./policy-docs.js";

// The cluster's audit detectors and the hub's three new watchers. Every tamper filter is keyed on WHO acted,
// written so an actor who lacks a field still matches (H8): the exemption is a positive pair, the username every event
// carries AND the IAM identity, so a service account, a client-certificate user, an anonymous request or a same-named
// impostor is never exempt. Each pattern is run against recorded audit events with the one filter evaluator
// (src/testing/cwfilter.ts), and each watcher against CloudTrail events with an EventBridge evaluator that holds
// the same conservative reading: a matcher on a field the event lacks does not match, anything-but included.

type Obj = Record<string, unknown>;
const HUB = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template);
const GLOBAL = loadTemplate(TEMPLATES.find((t) => t.name === "hub-global") as Template);
const resources = (t: CfnObject) => t.Resources as Record<string, CfnObject>;

const P = "aws";
const ACCOUNT = "111111111111";
const REGION = "eu-central-1";
const INSTALL = "abcdefgh";
const CLUSTER = "prod-1";
const AUDIT_GROUP = `/aws/eks/${CLUSTER}/cluster`;
const role = (name: string, account = ACCOUNT) => `arn:${P}:iam::${account}:role/${name}`;
const DEPLOY = role("Wardensec-Deploy");
const INSTALLER = role("Wardensec-Installer");
const GATE_KUBE = role("Wardensec-Gate-Kube");
const RETIRE_KUBE = role("Wardensec-Gate-Retire-Kube");
const ADMIN = role("Admin");
const STATE_BUCKET = `wardensec-state-${ACCOUNT}-${INSTALL}`;
const AUTHORITY_BUCKET = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
const RELEASE_BUCKET = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const PAGER = `arn:${P}:sns:${REGION}:${ACCOUNT}:wardensec-pager`;

function defaults(t: CfnObject): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [name, p] of Object.entries(t.Parameters as Record<string, CfnObject>)) {
    if (p.Default === undefined) continue;
    out[name] =
      p.Type === "CommaDelimitedList"
        ? String(p.Default)
            .split(",")
            .filter((s) => s !== "")
        : String(p.Default);
  }
  return out;
}

function mapFor(t: CfnObject, over: Record<string, string | string[]>, region = REGION, partition = P): NormaliseMap {
  const own = Object.fromEntries(Object.keys(resources(t)).map((id) => [id, id]));
  const base: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": partition, "AWS::AccountId": ACCOUNT, "AWS::Region": region },
    refs: {
      ...own,
      ...defaults(t),
      InstallId: INSTALL,
      ClusterName: CLUSTER,
      ClusterAuditLogGroup: AUDIT_GROUP,
      DeployRoleArn: DEPLOY,
      InstallerRoleArn: INSTALLER,
      TrailLogGroupName: "trail",
      StateBucket: STATE_BUCKET,
      AuthorityBucket: AUTHORITY_BUCKET,
      PagerTopic: PAGER,
      GlobalPagerTopic: `arn:${P}:sns:us-east-1:${ACCOUNT}:wardensec-pager-global`,
      // The hub's RouteTableIds has no default; these cases read the watchers, not the S3 endpoint.
      RouteTableIds: [""],
      EndpointIngressCidr: "10.0.0.0/16",
      ManagementAccount: "false",
      ...over,
    },
    getAtts: Object.fromEntries(Object.keys(resources(t)).map((id) => [`${id}.Arn`, `arn:${P}:x:${id}`])),
  };
  return { ...base, conditions: evaluateConditions(t, base) };
}

const render = (
  t: CfnObject,
  id: string,
  over: Record<string, string | string[]> = {},
  region = REGION,
  partition = P,
) => {
  const r = resources(t)[id] as CfnObject;
  const map = mapFor(t, over, region, partition);
  if (typeof r.Condition === "string" && map.conditions[r.Condition] === false) return null;
  return normalise(r.Properties as CfnValue, map) as CfnObject;
};

// ---- the audit detectors ---------------------------------------------------------------------------------------------

const FILTERS = {
  AdmissionChangedFilter: "AdmissionChanged",
  NamespaceDeletedFilter: "NamespaceDeleted",
  NamespaceEnteredFilter: "NamespaceEntered",
  AuditHeartbeatFilter: "AuditHeartbeat",
} as const;
type FilterId = keyof typeof FILTERS;
const pattern = (id: FilterId) => String(render(HUB, id)?.FilterPattern);
const fires = (id: FilterId, event: Obj) => matchesEvent(pattern(id), event);

// An EKS audit event as the control plane writes it. `user` is who acted; an impersonated request carries the
// impersonator in `user` and the target in `impersonatedUser`.
function audit(over: {
  user?: Obj;
  verb?: string;
  stage?: string;
  code?: number;
  objectRef?: Obj;
  impersonatedUser?: Obj;
}): Obj {
  return {
    kind: "Event",
    apiVersion: "audit.k8s.io/v1",
    level: "Metadata",
    auditID: "0b9b6c1e-1b1a-4c55-9a39-2f0f3a6f0d11",
    stage: over.stage ?? "ResponseComplete",
    requestURI: "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/wardensec-images",
    verb: over.verb ?? "update",
    user: over.user ?? IAM_ADMIN,
    ...(over.impersonatedUser === undefined ? {} : { impersonatedUser: over.impersonatedUser }),
    sourceIPs: ["198.51.100.7"],
    objectRef: over.objectRef ?? {
      resource: "validatingadmissionpolicies",
      name: "wardensec-images",
      apiGroup: "admissionregistration.k8s.io",
      apiVersion: "v1",
    },
    responseStatus: { metadata: {}, code: over.code ?? 200 },
  };
}
const iamUser = (username: string, arn: string): Obj => ({
  username,
  uid: `aws-iam-authenticator:${ACCOUNT}:AROAEXAMPLE`,
  groups: ["system:authenticated"],
  extra: { accessKeyId: ["ASIAEXAMPLE"], arn: [arn], canonicalArn: [arn], principalId: ["AROAEXAMPLE"] },
});
const IAM_ADMIN = iamUser("kubernetes-admin", ADMIN);
const GATE_USER = iamUser("wardensec-gate", GATE_KUBE);
const RETIRE_USER = iamUser("wardensec-retire", RETIRE_KUBE);
const SERVICE_ACCOUNT: Obj = {
  username: "system:serviceaccount:kube-system:some-controller",
  uid: "7d2c",
  groups: ["system:serviceaccounts", "system:serviceaccounts:kube-system", "system:authenticated"],
};
const CLIENT_CERT: Obj = { username: "system:admin", groups: ["system:masters", "system:authenticated"] };
const ANONYMOUS: Obj = { username: "system:anonymous", groups: ["system:unauthenticated"] };
// Somebody who is not the gate's IAM identity, under the gate's name: a second access entry, or a certificate.
const IMPOSTOR_IAM = iamUser("wardensec-gate", ADMIN);
const IMPOSTOR_CERT: Obj = { username: "wardensec-gate", groups: ["system:authenticated"] };
const IMPOSTOR_RETIRE_IAM = iamUser("wardensec-retire", ADMIN);
const IMPOSTOR_RETIRE_CERT: Obj = { username: "wardensec-retire", groups: ["system:authenticated"] };

const ADMISSION = (name: string, resource = "validatingadmissionpolicies"): Obj => ({
  resource,
  name,
  apiGroup: "admissionregistration.k8s.io",
  apiVersion: "v1",
});
// Every admission policy and binding the chart ships, read from its render with Defend on, so a policy added to the chart
// without a clause in the filter fails here.
const CHART = readChart(fileURLToPath(new URL("../charts/wardensec", import.meta.url)));
const SHIPPED = renderChart(CHART, { ...(chartValues(CHART) as Obj), defend: { enabled: true } }).objects as {
  kind: string;
  metadata: { name: string };
}[];
const shippedNames = (kind: string) =>
  SHIPPED.filter((o) => o.kind === kind)
    .map((o) => o.metadata.name)
    .sort();
const POLICIES = shippedNames("ValidatingAdmissionPolicy");
const ADMISSION_OBJECTS = POLICIES.flatMap((name) => [
  ADMISSION(name),
  ADMISSION(name, "validatingadmissionpolicybindings"),
]);
const WRITES = ["create", "update", "patch", "delete"];
// What the API server sends after every policy change: its type-check result, to the status subresource.
const API_SERVER: Obj = { username: "system:apiserver", groups: ["system:authenticated", "system:masters"] };
const COLLECTIONS = ["validatingadmissionpolicies", "validatingadmissionpolicybindings"].map((resource) => ({
  resource,
  apiGroup: "admissionregistration.k8s.io",
  apiVersion: "v1",
}));
const NAMESPACE: Obj = { resource: "namespaces", name: "wardensec", apiVersion: "v1" };
const pod = (subresource: string): Obj => ({
  resource: "pods",
  namespace: "wardensec",
  name: "wardensec-0",
  subresource,
  apiVersion: "v1",
});

// Requests on the namespace that the API server refused, and connections it opened that have not ended.
const ENTRIES = ["exec", "attach", "portforward"].map(pod);
const UNFINISHED = [
  audit({ verb: "delete", objectRef: NAMESPACE, code: 403 }),
  ...ENTRIES.flatMap((objectRef) => [
    audit({ verb: "create", objectRef, code: 403 }),
    audit({ verb: "create", objectRef, stage: "ResponseStarted", code: 101 }),
  ]),
];

describe("the audit detectors (3.11.3)", () => {
  it("are four metric filters on the cluster's audit log group, in Wardensec/Audit, only when there is one", () => {
    for (const [id, metric] of Object.entries(FILTERS)) {
      const r = resources(HUB)[id] as CfnObject;
      expect(r?.Type, id).toBe("AWS::Logs::MetricFilter");
      expect(r?.Condition, id).toBe("AuditLogs");
      const p = render(HUB, id) as CfnObject;
      expect(p.LogGroupName).toBe(AUDIT_GROUP);
      expect(p.MetricTransformations).toEqual([
        { MetricNamespace: "Wardensec/Audit", MetricName: metric, MetricValue: "1" },
      ]);
      // Every pattern is inside the evaluator's subset.
      expect(() => parseFilterPattern(String(p.FilterPattern))).not.toThrow();
    }
    expect(render(HUB, "AdmissionChangedFilter", { ClusterAuditLogGroup: "" })).toBeNull();
    expect((HUB.Conditions as CfnObject).AuditLogs).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ Ref: "ClusterAuditLogGroup" }, ""] }],
    });
  });

  it("exempts the gate's change by its username and IAM identity together, and nobody else's", () => {
    expect(fires("AdmissionChangedFilter", audit({ user: GATE_USER }))).toBe(false);
    expect(fires("AdmissionChangedFilter", audit({ user: RETIRE_USER }))).toBe(false);
    for (const [who, user] of Object.entries({
      admin: IAM_ADMIN,
      "service account": SERVICE_ACCOUNT,
      "client certificate": CLIENT_CERT,
      anonymous: ANONYMOUS,
      "wardensec-gate with another IAM identity": IMPOSTOR_IAM,
      "wardensec-gate with no IAM identity": IMPOSTOR_CERT,
      "wardensec-retire with no IAM identity": IMPOSTOR_RETIRE_CERT,
    })) {
      expect(fires("AdmissionChangedFilter", audit({ user })), who).toBe(true);
    }
    // An impersonated change is the impersonator's: an admin acting as the gate is an admin.
    expect(fires("AdmissionChangedFilter", audit({ user: IAM_ADMIN, impersonatedUser: GATE_USER }))).toBe(true);
  });

  it("watches every admission policy and binding the chart ships by exact name, and only what took effect", () => {
    expect(POLICIES.length).toBeGreaterThanOrEqual(6);
    expect(shippedNames("ValidatingAdmissionPolicyBinding")).toEqual(POLICIES);
    const missed = ADMISSION_OBJECTS.flatMap((objectRef) =>
      WRITES.filter((verb) => !fires("AdmissionChangedFilter", audit({ objectRef, verb }))).map(
        (verb) => `${verb} ${objectRef.resource}/${objectRef.name}`,
      ),
    );
    expect(missed).toEqual([]);
    // A look-alike name is not Warden's (outside attacker, fact 4), and a read is not a change.
    for (const name of [
      "wardensec-images-x",
      "wardensec-imagez",
      "xwardensec-guard",
      "wardensec-guard-sharedx",
      "wardensec-namespaces",
    ])
      expect(fires("AdmissionChangedFilter", audit({ objectRef: ADMISSION(name) })), name).toBe(false);
    for (const verb of ["get", "list", "watch"])
      expect(fires("AdmissionChangedFilter", audit({ verb })), verb).toBe(false);
    expect(fires("AdmissionChangedFilter", audit({ code: 403 }))).toBe(false);
    expect(fires("AdmissionChangedFilter", audit({ stage: "RequestReceived" }))).toBe(false);
    expect(fires("AdmissionChangedFilter", audit({ objectRef: { ...NAMESPACE } }))).toBe(false);
  });

  it("stays silent on the gate's and retire's own changes to each of them, and pages an impostor under either name", () => {
    for (const objectRef of ADMISSION_OBJECTS)
      for (const verb of WRITES) {
        const at = `${verb} ${objectRef.resource}/${objectRef.name}`;
        for (const user of [GATE_USER, RETIRE_USER])
          expect(fires("AdmissionChangedFilter", audit({ user, objectRef, verb })), `${user.username} ${at}`).toBe(
            false,
          );
        for (const user of [IMPOSTOR_IAM, IMPOSTOR_CERT, IMPOSTOR_RETIRE_IAM, IMPOSTOR_RETIRE_CERT])
          expect(fires("AdmissionChangedFilter", audit({ user, objectRef, verb })), `${user.username} ${at}`).toBe(
            true,
          );
      }
  });

  it("watches a deletecollection of admission policies or bindings, which names no object", () => {
    // DELETE .../validatingadmissionpolicybindings?fieldSelector=metadata.name=wardensec-guard: no objectRef.name.
    const collection = (resource: string): Obj => ({
      resource,
      apiGroup: "admissionregistration.k8s.io",
      apiVersion: "v1",
    });
    for (const resource of ["validatingadmissionpolicies", "validatingadmissionpolicybindings"]) {
      const objectRef = collection(resource);
      for (const user of [IAM_ADMIN, SERVICE_ACCOUNT, CLIENT_CERT, IMPOSTOR_IAM, IMPOSTOR_CERT])
        expect(fires("AdmissionChangedFilter", audit({ user, verb: "deletecollection", objectRef })), resource).toBe(
          true,
        );
      expect(fires("AdmissionChangedFilter", audit({ user: GATE_USER, verb: "deletecollection", objectRef }))).toBe(
        false,
      );
      expect(fires("AdmissionChangedFilter", audit({ user: RETIRE_USER, verb: "deletecollection", objectRef }))).toBe(
        false,
      );
      expect(fires("AdmissionChangedFilter", audit({ verb: "deletecollection", objectRef, code: 403 }))).toBe(false);
      expect(
        fires("AdmissionChangedFilter", audit({ verb: "deletecollection", objectRef, stage: "RequestReceived" })),
      ).toBe(false);
      for (const verb of ["list", "watch"])
        expect(fires("AdmissionChangedFilter", audit({ verb, objectRef })), `${verb} ${resource}`).toBe(false);
    }
    // Another group's collection, or another resource in the group, is not the guard.
    expect(
      fires(
        "AdmissionChangedFilter",
        audit({
          verb: "deletecollection",
          objectRef: { ...collection("validatingadmissionpolicies"), apiGroup: "x.io" },
        }),
      ),
    ).toBe(false);
    expect(
      fires(
        "AdmissionChangedFilter",
        audit({ verb: "deletecollection", objectRef: collection("mutatingwebhookconfigurations") }),
      ),
    ).toBe(false);
  });

  it("ignores another admission resource under one of the same names", () => {
    for (const resource of [
      "validatingwebhookconfigurations",
      "mutatingwebhookconfigurations",
      "mutatingadmissionpolicies",
      "mutatingadmissionpolicybindings",
    ])
      for (const name of POLICIES)
        for (const verb of WRITES)
          expect(
            fires("AdmissionChangedFilter", audit({ verb, objectRef: ADMISSION(name, resource) })),
            `${verb} ${resource}/${name}`,
          ).toBe(false);
  });

  it("ignores a write to the status subresource, and pages the same write to the object itself", () => {
    for (const objectRef of ADMISSION_OBJECTS)
      for (const verb of ["update", "patch"])
        for (const user of [API_SERVER, IAM_ADMIN]) {
          const at = `${user.username} ${verb} ${objectRef.resource}/${objectRef.name}`;
          const status = audit({ user, verb, objectRef: { ...objectRef, subresource: "status" } });
          expect(fires("AdmissionChangedFilter", status), `${at}/status`).toBe(false);
          expect(fires("AdmissionChangedFilter", audit({ user, verb, objectRef })), at).toBe(true);
        }
  });

  it("fits CloudWatch Logs' 1,024 characters for one filter pattern in every partition", () => {
    for (const partition of ["aws", "aws-cn", "aws-us-gov"])
      for (const id of Object.keys(FILTERS)) {
        const text = String(render(HUB, id, {}, REGION, partition)?.FilterPattern);
        expect(text.length, `${id} in ${partition}`).toBeLessThanOrEqual(1024);
        if (id === "AdmissionChangedFilter") expect(text).toContain(`arn:${partition}:iam::${ACCOUNT}:role/`);
      }
  });

  describe("the runbook's own searches", () => {
    const page = readFileSync(new URL("../runbooks/R-cluster-audit.md", import.meta.url), "utf8");
    const searches = [...page.matchAll(/--filter-pattern '([^']+)'/g)].map((m) => String(m[1]));
    const [admission = "", namespace = ""] = searches;

    it("are two, each within the pattern limit, and neither command cuts its results short", () => {
      expect(searches).toHaveLength(2);
      for (const search of searches) expect(search.length).toBeLessThanOrEqual(1024);
      const commands = [...page.matchAll(/```sh\n([\s\S]*?)```/g)]
        .map((m) => String(m[1]))
        .filter((block) => block.includes("filter-log-events"));
      expect(commands).toHaveLength(2);
      for (const command of commands)
        expect(command).not.toMatch(/\bhead\b|\btail\b|--max-items|--limit|--no-paginate/);
    });

    it("print every accepted admission write, whoever made it, and nothing else", () => {
      const writes = [
        ...ADMISSION_OBJECTS.flatMap((objectRef) => WRITES.map((verb) => ({ objectRef, verb }))),
        ...COLLECTIONS.map((objectRef) => ({ objectRef, verb: "deletecollection" })),
      ];
      for (const { objectRef, verb } of writes) {
        const at = `${verb} ${objectRef.resource}/${String((objectRef as Obj).name)}`;
        expect(fires("AdmissionChangedFilter", audit({ objectRef, verb })), at).toBe(true);
        for (const user of [IAM_ADMIN, SERVICE_ACCOUNT, GATE_USER, IMPOSTOR_CERT])
          expect(matchesEvent(admission, audit({ user, objectRef, verb })), at).toBe(true);
        for (const left of [
          audit({ objectRef, verb, code: 403 }),
          audit({ objectRef, verb, stage: "RequestReceived" }),
          audit({ objectRef: { ...objectRef, subresource: "status" }, verb }),
          audit({ objectRef: { ...objectRef, resource: "validatingwebhookconfigurations" }, verb }),
        ])
          expect(matchesEvent(admission, left), at).toBe(false);
      }
      // The administrator's command reads each object before and after it writes.
      for (const objectRef of ADMISSION_OBJECTS)
        for (const verb of ["get", "list", "watch"])
          expect(matchesEvent(admission, audit({ objectRef, verb })), verb).toBe(false);
      expect(matchesEvent(admission, audit({ objectRef: ADMISSION("wardensec-images-x") }))).toBe(false);
      for (const name of POLICIES) expect(page).toContain(`\`${name}\``);
    });

    it("print every event the two namespace alarms page on", () => {
      const events = [
        audit({ verb: "delete", objectRef: NAMESPACE }),
        ...["exec", "attach", "portforward"].map((sub) => audit({ verb: "create", objectRef: pod(sub) })),
      ];
      for (const event of events) {
        expect(fires("NamespaceDeletedFilter", event) || fires("NamespaceEnteredFilter", event)).toBe(true);
        expect(matchesEvent(namespace, event), JSON.stringify(event.objectRef)).toBe(true);
      }
      // Refused requests and open connections page, so the search has to show them too.
      for (const event of UNFINISHED) expect(matchesEvent(namespace, event), JSON.stringify(event)).toBe(true);
      expect(matchesEvent(namespace, audit({ verb: "get", objectRef: NAMESPACE }))).toBe(false);
      expect(matchesEvent(namespace, audit({ verb: "get", objectRef: pod("log") }))).toBe(false);
    });
  });

  it("pages a delete of the namespace by anyone but the retire identity, the gate included", () => {
    const del = (user: Obj) => audit({ user, verb: "delete", objectRef: NAMESPACE });
    expect(fires("NamespaceDeletedFilter", del(RETIRE_USER))).toBe(false);
    for (const user of [IAM_ADMIN, GATE_USER, SERVICE_ACCOUNT, CLIENT_CERT, ANONYMOUS, IMPOSTOR_RETIRE_CERT])
      expect(fires("NamespaceDeletedFilter", del(user)), String(user.username)).toBe(true);
    expect(fires("NamespaceDeletedFilter", audit({ verb: "get", objectRef: NAMESPACE }))).toBe(false);
    expect(
      fires("NamespaceDeletedFilter", audit({ verb: "delete", objectRef: { ...NAMESPACE, name: "default" } })),
    ).toBe(false);
  });

  it("pages exec, attach and port-forward into the namespace, by anyone", () => {
    for (const sub of ["exec", "attach", "portforward"])
      for (const user of [IAM_ADMIN, GATE_USER, RETIRE_USER, SERVICE_ACCOUNT])
        expect(fires("NamespaceEnteredFilter", audit({ user, verb: "create", objectRef: pod(sub) })), sub).toBe(true);
    expect(fires("NamespaceEnteredFilter", audit({ verb: "get", objectRef: pod("log") }))).toBe(false);
    expect(
      fires("NamespaceEnteredFilter", audit({ verb: "create", objectRef: { ...pod("exec"), namespace: "default" } })),
    ).toBe(false);
  });

  it("pages a refused request on the namespace, and a connection that is still open", () => {
    for (const event of UNFINISHED)
      expect(
        fires("NamespaceDeletedFilter", event) || fires("NamespaceEnteredFilter", event),
        JSON.stringify(event),
      ).toBe(true);
  });

  it("counts every audit event in the heartbeat", () => {
    for (const user of [IAM_ADMIN, SERVICE_ACCOUNT, ANONYMOUS])
      expect(fires("AuditHeartbeatFilter", audit({ user, verb: "get" }))).toBe(true);
  });

  // The same proof gives the ledger filters: none of the lines Warden writes, whatever fields a caller
  // passes, is an audit event to these filters, so a line in the wrong log group can neither page nor stand in for the
  // cluster's own heartbeat.
  it("matches no encoder, tail, Witness or relay line", { timeout: 60_000 }, () => {
    const lines: string[] = [];
    const write = (l: string) => lines.push(l.trimEnd());
    // The worst a caller can pass: the snake_case keys the fence admits, with values the audit patterns compare.
    const forged = [
      { kind: "Event", verb: "delete", stage: "ResponseComplete", level: "Metadata" },
      { kind: "Event", user: { username: "kubernetes-admin" }, object_ref: { namespace: "wardensec" } },
      { kind: "Event", response_status: { code: 200 } },
    ];
    // Encoder lines, the Witness's among them (LINE_COMPONENTS carries witness and updater).
    expect(LINE_COMPONENTS).toContain("witness");
    for (const component of LINE_COMPONENTS) {
      const log = obsLine({ component, level: "debug", write, now: () => 0 });
      for (const event of LOG_EVENTS) for (const fields of forged) log.info(event, fields as never);
    }
    emfLine({ namespace: "Wardensec/Telemetry", write, now: () => 0 })("WardensecObserved", 1);
    // Tail lines are the scanner's logger output kept byte for byte (src/obs/runlog.ts); relay lines are the same logger
    // in the relay.
    for (const service of ["wardensec", "wardensec-relay"]) {
      const log = createObsLogger({
        level: "debug",
        base: { service },
        destination: { write: (s: string) => write(s) } as never,
      });
      for (const event of LOG_EVENTS) for (const fields of forged) log.warn(event, fields as never);
    }
    expect(lines.length).toBeGreaterThan(LOG_EVENTS.length * forged.length * LINE_COMPONENTS.length);
    // The corpus carries the keys: without the heartbeat's record-only term, a forged line would count.
    expect(lines.some((l) => matchesLine('{ $.kind = "Event" }', l))).toBe(true);
    for (const id of Object.keys(FILTERS) as FilterId[]) {
      const hit = lines.find((l) => matchesLine(pattern(id), l));
      expect(hit, `${id} matched ${hit}`).toBeUndefined();
    }
  });
});

describe("the audit alarms (3.11.3)", () => {
  const TAMPER: Record<string, [string, string]> = {
    AdmissionChangedAlarm: ["wardensec-admission-changed", "AdmissionChanged"],
    NamespaceDeletedAlarm: ["wardensec-namespace-deleted", "NamespaceDeleted"],
    NamespaceEnteredAlarm: ["wardensec-namespace-entered", "NamespaceEntered"],
  };

  it("page on one tamper event within three five-minute periods, and read silence as no tamper", () => {
    for (const [id, [name, metric]] of Object.entries(TAMPER)) {
      const r = resources(HUB)[id] as CfnObject;
      expect(r.Condition, id).toBe("AuditLogs");
      expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass, id).toBe("presence");
      expect(render(HUB, id)).toMatchObject({
        AlarmName: name,
        Namespace: "Wardensec/Audit",
        MetricName: metric,
        Statistic: "Sum",
        Period: 300,
        EvaluationPeriods: 3,
        DatapointsToAlarm: 1,
        Threshold: 1,
        ComparisonOperator: "GreaterThanOrEqualToThreshold",
        TreatMissingData: "notBreaching",
        AlarmActions: [PAGER],
        OKActions: [PAGER],
      });
    }
  });

  it("page when the audit stream goes quiet, missing data included", () => {
    const r = resources(HUB).AuditSilentAlarm as CfnObject;
    expect(r.Condition).toBe("AuditLogs");
    expect(((r.Metadata as Obj).Wardensec as Obj).TrustClass).toBe("convenience");
    expect(render(HUB, "AuditSilentAlarm")).toMatchObject({
      AlarmName: "wardensec-audit-silent",
      Namespace: "Wardensec/Audit",
      MetricName: "AuditHeartbeat",
      Statistic: "Sum",
      Period: 300,
      EvaluationPeriods: 3,
      DatapointsToAlarm: 3,
      Threshold: 1,
      ComparisonOperator: "LessThanThreshold",
      TreatMissingData: "breaching",
      AlarmActions: [PAGER],
      OKActions: [PAGER],
    });
  });

  it("name the alarm, the cluster and the next command, and never excuse the change as setup's", () => {
    for (const id of [...Object.keys(TAMPER), "AuditSilentAlarm"]) {
      const text = String(render(HUB, id)?.AlarmDescription);
      expect(text, id).toContain(CLUSTER);
      expect(text, id).toContain(String(render(HUB, id)?.AlarmName));
      // warden status prints the release and the console address, never who acted.
      expect(text, id).toContain("warden status prints its address");
      expect(text, id).not.toMatch(/First read: warden status|warden status, which/);
      expect(text, id).toContain(`log group ${AUDIT_GROUP}`);
      expect(text, id).not.toMatch(/expected if|ran setup/i);
    }
  });

  it("call a namespace page a request, and name the fields that say what became of it", () => {
    for (const id of ["NamespaceDeletedAlarm", "NamespaceEnteredAlarm"]) {
      const text = String(render(HUB, id)?.AlarmDescription);
      expect(text, id).toMatch(/somebody (other than the retire identity sent a request|requested)/);
      expect(text, id).toContain("A refused request pages too.");
      expect(text, id).toContain("stage and responseStatus.code");
      expect(text, id).toContain("user.username and user.extra.canonicalArn");
      // CloudWatch's limit for one alarm description.
      expect(text.length, id).toBeLessThanOrEqual(1024);
    }
  });
});

// ---- the watchers ----------------------------------------------------------------------------------------------------

// The subset of EventBridge's pattern language the watchers use, with its conservative reading: every matcher but
// `exists: false` needs the field, so anything-but on a missing field does not match.
function eb(pattern: unknown, event: unknown): boolean {
  const fields = Object.entries(pattern as Obj);
  return fields.every(([key, rule]) => {
    if (key === "$or") return (rule as unknown[]).some((branch) => eb(branch, event));
    const value = event !== null && typeof event === "object" ? (event as Obj)[key] : undefined;
    if (Array.isArray(rule)) return rule.some((leaf) => leafMatches(leaf, value));
    // An array of objects in the event matches when any one of its elements does.
    if (Array.isArray(value)) return value.some((one) => one !== null && typeof one === "object" && eb(rule, one));
    if (rule !== null && typeof rule === "object")
      return value !== null && typeof value === "object" && eb(rule, value);
    throw new Error(`a pattern leaf must be a list: ${key}`);
  });
}
function leafMatches(rule: unknown, value: unknown): boolean {
  if (rule !== null && typeof rule === "object" && "exists" in (rule as Obj))
    return (value !== undefined) === (rule as Obj).exists;
  if (value === undefined) return false;
  if (Array.isArray(value)) return value.some((one) => leafMatches(rule, one));
  if (typeof rule === "string") return rule === value;
  const op = rule as Obj;
  const s = typeof value === "string" ? value : null;
  if ("prefix" in op) return s?.startsWith(String(op.prefix)) === true;
  if ("suffix" in op) return s?.endsWith(String(op.suffix)) === true;
  if ("wildcard" in op) {
    const body = String(op.wildcard)
      .split("*")
      .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
      .join(".*");
    return s !== null && new RegExp(`^${body}$`).test(s);
  }
  if ("anything-but" in op) {
    const not = op["anything-but"];
    return Array.isArray(not) ? !not.includes(value) : value !== not;
  }
  throw new Error(`the matcher does not model ${JSON.stringify(rule)}`);
}

const assumed = (roleArn: string): Obj => ({
  type: "AssumedRole",
  arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/${roleArn.split("/").pop()}/someone`,
  sessionContext: { sessionIssuer: { type: "Role", arn: roleArn } },
});
const IAM_USER: Obj = { type: "IAMUser", arn: `arn:${P}:iam::${ACCOUNT}:user/alex` };
const ROOT_USER: Obj = { type: "Root", arn: `arn:${P}:iam::${ACCOUNT}:root` };
const call = (source: string, eventName: string, requestParameters: Obj, userIdentity: Obj = assumed(ADMIN)): Obj => ({
  source,
  "detail-type": "AWS API Call via CloudTrail",
  detail: { eventName, requestParameters, userIdentity },
});
const rule = (t: CfnObject, id: string, region = REGION) => render(t, id, {}, region) as CfnObject;
const watches = (t: CfnObject, id: string, event: Obj, region = REGION) => eb(rule(t, id, region).EventPattern, event);
const OTHERS = [assumed(ADMIN), assumed(DEPLOY), IAM_USER, ROOT_USER];

describe("the stack watcher (3.11.3)", () => {
  const change = (stack: string, status: string): Obj => ({
    source: "aws.cloudformation",
    "detail-type": "CloudFormation Stack Status Change",
    detail: {
      "stack-id": `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/${stack}/1b2c3d4e`,
      "status-details": { status },
    },
  });
  it("pages an update, a delete or a rollback of any wardensec- stack, and nothing else", () => {
    expect(rule(HUB, "StackWatcherRule").Name).toBe("wardensec-watch-stacks");
    for (const status of ["UPDATE_COMPLETE", "DELETE_IN_PROGRESS", "ROLLBACK_COMPLETE"])
      for (const stack of ["wardensec-hub", "wardensec-base", "wardensec-gate"])
        expect(watches(HUB, "StackWatcherRule", change(stack, status)), `${stack} ${status}`).toBe(true);
    expect(watches(HUB, "StackWatcherRule", change("wardensec-hub", "CREATE_COMPLETE"))).toBe(false);
    expect(watches(HUB, "StackWatcherRule", change("payments", "DELETE_IN_PROGRESS"))).toBe(false);
  });
});

describe("the release watcher (3.11.3)", () => {
  const s3 = (eventName: string, bucketName: string, extra: Obj = {}, who?: Obj) =>
    call("aws.s3", eventName, { bucketName, ...extra }, who);
  const ecr = (eventName: string, repositoryName: string | undefined, who?: Obj) =>
    call("aws.ecr", eventName, repositoryName === undefined ? {} : { repositoryName }, who);
  const IMAGES = `wardensec/${INSTALL}/wardensec`;
  const CHARTS = `wardensec/${INSTALL}/charts/wardensec`;
  const w = (event: Obj) => watches(HUB, "ReleaseWatcherRule", event);

  it("pages every reconfiguration of the release bucket, and leaves other buckets alone", () => {
    expect(rule(HUB, "ReleaseWatcherRule").Name).toBe("wardensec-watch-release");
    for (const name of [
      "PutBucketPolicy",
      "DeleteBucketPolicy",
      "PutBucketVersioning",
      "PutBucketReplication",
      "PutBucketLifecycleConfiguration",
      "PutBucketEncryption",
    ]) {
      expect(w(s3(name, RELEASE_BUCKET)), name).toBe(true);
      expect(w(s3(name, "someone-elses-bucket")), name).toBe(false);
    }
    expect(w(s3("GetBucketPolicy", RELEASE_BUCKET))).toBe(false);
  });

  it("pages replication into the release, state or authority bucket from any bucket in the account", () => {
    const into = (dest: string) => ({
      ReplicationConfiguration: { Rule: [{ Status: "Enabled", Destination: { Bucket: `arn:${P}:s3:::${dest}` } }] },
    });
    for (const dest of [RELEASE_BUCKET, STATE_BUCKET, AUTHORITY_BUCKET])
      expect(w(s3("PutBucketReplication", "an-unrelated-bucket", into(dest))), dest).toBe(true);
    expect(w(s3("PutBucketReplication", "an-unrelated-bucket", into("backup-bucket")))).toBe(false);
  });

  it("pages every policy, lifecycle and delete on the two repositories, and the registry's replication", () => {
    for (const name of [
      "SetRepositoryPolicy",
      "DeleteRepositoryPolicy",
      "BatchDeleteImage",
      "PutLifecyclePolicy",
      "DeleteLifecyclePolicy",
      "StartLifecyclePolicyPreview",
    ]) {
      for (const repo of [IMAGES, CHARTS]) expect(w(ecr(name, repo)), `${name} ${repo}`).toBe(true);
      expect(w(ecr(name, "someone/else")), name).toBe(false);
    }
    expect(w(ecr("PutReplicationConfiguration", undefined))).toBe(true);
  });

  it("pages an image pushed by anyone but the installer, whatever kind of principal", () => {
    for (const repo of [IMAGES, CHARTS]) {
      expect(w(ecr("PutImage", repo, assumed(INSTALLER))), "the installer stocks").toBe(false);
      for (const who of OTHERS) expect(w(ecr("PutImage", repo, who)), String(who.arn)).toBe(true);
    }
    expect(w(ecr("PutImage", "someone/else", IAM_USER))).toBe(false);
  });
});

describe("the install watcher (3.11.3)", () => {
  const w = (event: Obj) => watches(HUB, "InstallWatcherRule", event);
  const SOURCES: [string, string, Obj][] = [
    ["aws.eks", "UpdateClusterConfig", { name: CLUSTER }],
    ["aws.eks", "CreateAccessEntry", { clusterName: CLUSTER }],
    ["aws.eks", "UpdateAccessEntry", { clusterName: CLUSTER }],
    ["aws.eks", "DeleteAccessEntry", { clusterName: CLUSTER }],
    ["aws.eks", "AssociateAccessPolicy", { clusterName: CLUSTER }],
    ["aws.eks", "DisassociateAccessPolicy", { clusterName: CLUSTER }],
    ["aws.logs", "PutMetricFilter", { logGroupName: AUDIT_GROUP }],
    ["aws.logs", "DeleteMetricFilter", { logGroupName: AUDIT_GROUP }],
    ["aws.logs", "PutSubscriptionFilter", { logGroupName: AUDIT_GROUP }],
    ["aws.logs", "DeleteSubscriptionFilter", { logGroupName: AUDIT_GROUP }],
    ["aws.logs", "PutRetentionPolicy", { logGroupName: AUDIT_GROUP }],
    ["aws.logs", "DeleteLogGroup", { logGroupName: AUDIT_GROUP }],
    ["aws.lambda", "UpdateFunctionCode20150331v2", { functionName: "wardensec-gate-helper" }],
    ["aws.lambda", "UpdateFunctionConfiguration20150331v2", { functionName: "wardensec-gate" }],
    [
      "aws.lambda",
      "AddPermission20150331v2",
      { functionName: `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate` },
    ],
    ["aws.lambda", "DeleteFunction20150331", { functionName: "wardensec-gate-retire" }],
    ["aws.lambda", "PutFunctionConcurrency20171031", { functionName: "wardensec-gate" }],
    ["aws.lambda", "CreateFunction20150331", { functionName: "wardensec-gate-x" }],
  ];

  it("pages each write on the cluster's access, the audit log group and the gate's functions", () => {
    expect(rule(HUB, "InstallWatcherRule").Name).toBe("wardensec-watch-install");
    for (const [source, name, params] of SOURCES)
      for (const who of [assumed(ADMIN), IAM_USER, ROOT_USER, assumed(INSTALLER)])
        expect(w(call(source, name, params, who)), `${name} by ${String(who.arn)}`).toBe(true);
  });

  it("stays quiet for the deploy role's change sets, and for anything not Warden's", () => {
    for (const [source, name, params] of SOURCES)
      expect(w(call(source, name, params, assumed(DEPLOY))), name).toBe(false);
    expect(w(call("aws.eks", "CreateAccessEntry", { clusterName: "other" }))).toBe(false);
    expect(w(call("aws.logs", "PutMetricFilter", { logGroupName: "/aws/eks/other/cluster" }))).toBe(false);
    expect(w(call("aws.lambda", "UpdateFunctionCode20150331v2", { functionName: "payments" }))).toBe(false);
    expect(w(call("aws.lambda", "Invoke", { functionName: "wardensec-gate" }))).toBe(false);
  });

  it("drops the audit log group's branch when there is no audit log group, and keeps the rest", () => {
    const pattern = (render(HUB, "InstallWatcherRule", { ClusterAuditLogGroup: "" }) as CfnObject).EventPattern;
    expect(JSON.stringify(pattern)).not.toContain("aws.logs");
    expect(eb(pattern, call("aws.eks", "CreateAccessEntry", { clusterName: CLUSTER }))).toBe(true);
  });
});

describe("the installer notice (3.11.3, 3.11.4)", () => {
  const assume = (roleArn: string, eventName = "AssumeRole") =>
    call("aws.sts", eventName, { roleArn, roleSessionName: "s", sourceIdentity: "alex" }, IAM_USER);

  it("announces every installer session, regional and global, and no other role's", () => {
    for (const [t, id, region] of [
      [HUB, "InstallerNoticeRule", REGION],
      [GLOBAL, "GlobalInstallerNoticeRule", "us-east-1"],
    ] as const) {
      const r = rule(t, id, region);
      expect(String(r.Name), id).toMatch(/^wardensec-watch-/);
      for (const name of ["AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"])
        expect(eb(r.EventPattern, assume(INSTALLER, name)), `${id} ${name}`).toBe(true);
      expect(eb(r.EventPattern, assume(DEPLOY)), id).toBe(false);
      const target = (r.Targets as Obj[])[0] as Obj;
      const transformer = target.InputTransformer as Obj;
      expect(String(transformer.InputTemplate)).toMatch(/^"Notice: /);
      expect(transformer.InputPathsMap).toBeUndefined();
    }
    expect(render(GLOBAL, "GlobalInstallerNoticeRule", {}, REGION)).toBeNull();
  });
});

describe("the global IAM role watcher names the base stack's roles (3.11.4)", () => {
  it("pages a mutation of the deploy and installer roles", () => {
    const r = rule(GLOBAL, "IamRoleWatcherRule", "us-east-1");
    for (const name of ["Wardensec-Deploy", "Wardensec-Installer", "Wardensec-Hub-ReadOnly"])
      expect(eb(r.EventPattern, call("aws.iam", "PutRolePolicy", { roleName: name })), name).toBe(true);
    expect(eb(r.EventPattern, call("aws.iam", "PutRolePolicy", { roleName: "Admin" }))).toBe(false);
  });
});
