import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { renderChartLite } from "../../chart/render-lite.js";
import { envtestPlan, type KubeObject, type KubeResponse, startApiServer } from "../../testing/apiserver.js";
import type { Obj } from "./common.js";
import { object, quarantine } from "./containment.js";
import { kubeHand } from "./kube.js";

const chart = readChart(fileURLToPath(new URL("../../../charts/wardensec", import.meta.url)));
const values = chartValues(chart) as Record<string, unknown>;
const enabled = { ...values, nodes: { group: "ops-dedicated" }, defend: { enabled: true } };
const defend = (o: KubeObject) => String(o.metadata?.name).startsWith("wardensec-defend");
const objects = renderChart(chart, enabled).objects.filter(defend);
const group = "wardensec-defend";
const guard = "wardensec-defend-guard";

it("renders nothing for Watch and binds only the four scoped rules for Defend", () => {
  expect(renderChart(chart, values).objects.filter(defend)).toEqual([]);
  expect(renderChartLite(chart, enabled).objects.filter(defend)).toEqual(objects);
  expect(objects).toHaveLength(4);
  const get = (kind: string) => objects.find((o) => o.kind === kind);
  const apiGroup = "rbac.authorization.k8s.io";
  expect(get("ClusterRole")).toMatchObject({
    metadata: { name: group },
    rules: [
      { apiGroups: [""], resources: ["pods", "nodes"], verbs: ["get", "patch"] },
      { apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["get", "list", "create", "delete"] },
      { apiGroups: ["batch"], resources: ["cronjobs"], verbs: ["get", "patch"] },
    ],
  });
  expect(get("ClusterRoleBinding")).toMatchObject({
    metadata: { name: group },
    roleRef: { apiGroup, kind: "ClusterRole", name: group },
    subjects: [{ apiGroup, kind: "Group", name: group }],
  });
  expect(get("ValidatingAdmissionPolicy")).toMatchObject({
    metadata: { name: guard },
    spec: {
      failurePolicy: "Fail",
      matchConditions: [
        {
          name: "defend-group",
          expression:
            "'wardensec-defend' in request.userInfo.groups || (request.dryRun && request.operation == 'CREATE' && request.resource.resource == 'networkpolicies' &&\n request.namespace == 'default' && request.name == 'wardensec-quarantine-00000000-0000-0000-0000-000000000000-000000000000')",
        },
      ],
    },
  });
  expect(get("ValidatingAdmissionPolicyBinding")?.spec).toEqual({ policyName: guard, validationActions: ["Deny"] });
  expect(() => renderChart(chart, { ...values, defend: { enabled: "yes" } })).toThrow();
});

const responder = { user: "test-responder", groups: [group] };
const as = {
  ...responder,
  arn: "arn:aws:sts::000000000000:assumed-role/Wardensec-Defend-K8s/wd-a-0123456789ab-0123456789abcdef0123456789abcdef",
};
const patchOptions = { as, patchType: "merge-patch+json" } as const;
function status(r: KubeResponse, code: number) {
  expect(r.status, JSON.stringify(r.body).slice(0, 900)).toBe(code);
  return r.body as KubeObject;
}

it.skipIf(envtestPlan().mode === "skip")(
  "the API server admits reversible changes only on the named fields",
  { timeout: 90000 },
  async () => {
    const api = await startApiServer();
    try {
      for (const obj of objects) status(await api.create(obj), 201);
      const create = async (obj: KubeObject) => status(await api.create(obj), 201);
      const patch = (path: string, body: unknown) => api.request("PATCH", path, body, patchOptions);
      const nodePath = "/api/v1/nodes/worker";
      await create({ apiVersion: "v1", kind: "Node", metadata: { name: "worker", labels: { pool: "applications" } } });
      await create({
        apiVersion: "v1",
        kind: "Node",
        metadata: { name: "protected", labels: { dedicated: "wardensec-lane" } },
      });
      const podSpec = { containers: [{ name: "test", image: "registry.invalid/test:v1" }], restartPolicy: "Never" };
      const pod = await create({
        apiVersion: "v1",
        kind: "Pod",
        metadata: { namespace: "default", name: "app", labels: { app: "api", [quarantine]: "legacy" } },
        spec: podSpec,
      });
      // The reserved label predates admission on this Pod.
      for (const obj of renderChart(chart, enabled).objects.filter(
        (o: KubeObject) => o.metadata?.name === "wardensec-guard-shared",
      ))
        status(await api.create(obj), 201);
      const uid = String(pod.metadata?.uid);
      const path = "/api/v1/namespaces/default/pods/app";
      await create({
        apiVersion: "batch/v1",
        kind: "CronJob",
        metadata: { namespace: "default", name: "run" },
        spec: { schedule: "0 1 * * *", jobTemplate: { spec: { template: { spec: podSpec } } } },
      });
      // Both RBAC and the admission plugin watch for new objects asynchronously.
      for (let i = 0; i < 100; i++) {
        const r = await api.request(
          "PATCH",
          nodePath,
          { metadata: { labels: { bad: "label" } } },
          { ...patchOptions, dryRun: true },
        );
        if (r.status === 403 && JSON.stringify(r.body).includes(guard)) break;
        if (i === 99) throw new Error(JSON.stringify(r.body).slice(0, 900));
        await delay(100);
      }
      for (const identity of [
        responder,
        { ...as, arn: as.arn.replace("Defend-K8s", "Other") },
        { ...as, arn: as.arn.replace("000000000000", "111122223333") },
      ]) {
        const denied = await api.request(
          "PATCH",
          nodePath,
          { spec: { unschedulable: true } },
          { ...patchOptions, as: identity, dryRun: true },
        );
        expect.soft(denied.status, "group membership alone must not authorize a change").toBe(403);
      }
      for (const [i, key] of [
        "dedicated",
        "node-group",
        "eks.amazonaws.com/nodegroup",
        "wardensec.ai/node-group",
      ].entries()) {
        const name = `worker-${i}`;
        const value = "ops-dedicated";
        for (const [suffix, binding] of [
          ["label", { metadata: { labels: { [key]: value } } }],
          ["taint", { spec: { taints: [{ key, value, effect: "NoSchedule" }] } }],
        ] as const) {
          const node = `${name}-${suffix}`;
          await create({
            apiVersion: "v1",
            kind: "Node",
            ...binding,
            metadata: { name: node, ...("metadata" in binding ? binding.metadata : {}) },
          });
          const result = await patch(`/api/v1/nodes/${node}`, { spec: { unschedulable: true } });
          expect.soft(result.status, `custom group ${key} ${suffix}`).toBe(403);
        }
      }
      // Exercise the hand against real managedFields, then transfer each field to a different writer.
      const cron = "/apis/batch/v1/namespaces/default/cronjobs/run";
      for (const [kind, name, url, field, op] of [
        ["Node", "worker", nodePath, "unschedulable", "cordon_node"],
        ["CronJob", "run", cron, "suspend", "suspend_cronjob"],
      ] as const) {
        const getObject = async (path: string): Promise<Obj> => {
          const body = status(await api.request("GET", path, undefined, { as }), 200);
          if (!object(body)) throw Error("resource unread");
          return body;
        };
        const metadata = (await getObject(url)).metadata as Obj;
        const account = "000000000000";
        const region = "eu-west-1";
        const cluster_arn = `arn:aws:eks:${region}:${account}:cluster/prod`;
        const target: Obj = {
          cloud: "k8s",
          kind,
          name,
          uid: String(metadata.uid),
          cluster_arn,
          ...(kind === "Node" ? {} : { namespace: "default" }),
        };
        let elapsed = 0;
        const hand = kubeHand({
          target,
          reader: { getObject },
          nodeGroupHash: undefined,
          writer: () => ({
            async write(method, path, body) {
              status(await api.request(method, path, body, patchOptions), 200);
            },
          }),
          now: () => elapsed,
          sleep: (ms) => {
            elapsed += ms;
            return Promise.resolve();
          },
        });
        const draft = {
          account,
          region,
          resource_arn: cluster_arn,
          item: 0,
          step: 0,
          op,
          params: { [kind === "Node" ? "Unschedulable" : "Suspend"]: true },
        };
        const hash = "a".repeat(64);
        const call = { ...draft, recorded_prior: (await hand.prior(hash, draft)) ?? null };
        const inverse = hand.inverse(hash, call);
        if (!inverse) throw Error("no inverse");
        expect(await hand.call(hash, call)).toEqual({ outcome: "ok" });
        expect(await hand.call(hash, { ...inverse })).toEqual({ outcome: "ok" });
        expect(await hand.call(hash, call)).toEqual({ outcome: "ok" });
        for (const value of [false, true]) {
          status(
            await api.request(
              "PATCH",
              `${url}?fieldManager=other-controller`,
              { spec: { [field]: value } },
              { patchType: "merge-patch+json" },
            ),
            200,
          );
        }
        expect(await hand.call(hash, { ...inverse })).toEqual({ outcome: "TargetChanged" });
        expect((await getObject(url)).spec).toMatchObject({ [field]: true });
      }
      status(await patch(nodePath, { spec: { unschedulable: true } }), 200);
      status(await patch(nodePath, { spec: { unschedulable: null } }), 200);
      status(await patch(nodePath, { spec: { podCIDR: "10.0.0.0/24" } }), 403);
      status(await patch(nodePath, { metadata: { annotations: { other: "yes" } } }), 403);
      status(await patch("/api/v1/nodes/protected", { spec: { unschedulable: true } }), 403);
      status(await patch(cron, { spec: { suspend: true } }), 200);
      status(await patch(cron, { spec: { suspend: false } }), 200);
      status(await patch(cron, { spec: { schedule: "0 2 * * *" } }), 403);
      const labels = { [quarantine]: `${uid}-0123456789ab` };
      const changeLabel = (value: string | null) => ({ metadata: { labels: { [quarantine]: value } } });
      await api.eventually(async () => {
        const r = await api.create(
          { apiVersion: "v1", kind: "Pod", metadata: { namespace: "default", name: "forged", labels }, spec: podSpec },
          { dryRun: true },
        );
        return r.status === 403 && JSON.stringify(r.body).includes("wardensec-guard-shared") ? true : undefined;
      });
      const normal = { patchType: "merge-patch+json" as const };
      status(await api.request("PATCH", path, changeLabel("changed"), normal), 403);
      status(await api.request("PATCH", path, changeLabel(null), normal), 403);
      status(await api.request("PATCH", path, { metadata: { labels: { other: "ok" } } }, normal), 200);
      status(await api.request("PATCH", path + "/status", { status: { message: "Ready" } }, normal), 200);
      status(await api.request("PATCH", path + "/status", { metadata: { labels } }, normal), 403);
      status(await patch(path, changeLabel("invalid")), 403);
      status(await patch(path, { metadata: { labels } }), 200);
      for (const value of ["changed", null]) {
        const denied = status(await api.request("PATCH", path + "/status", changeLabel(value), normal), 403);
        expect(denied.message).toContain("wardensec-guard-shared");
      }
      status(await patch(path, changeLabel(`${uid}-abcdef123456`)), 403);
      status(await patch(path, changeLabel("legacy")), 403);
      const revert = {
        ...patchOptions,
        as: { ...as, arn: as.arn.split("/wd-")[0] + "/wd-r-0123456789ab-" + uid.replaceAll("-", "") },
      };
      status(await api.request("PATCH", path, changeLabel("legacy"), revert), 200);
      status(await patch(path, { metadata: { labels } }), 200);
      status(await patch(path, { metadata: { labels: { app: null } } }), 403);
      status(await patch(path, { metadata: { annotations: { other: "yes" } } }), 403);
      status(await patch(path, { spec: { containers: [{ name: "test", image: "registry.invalid/test:v2" }] } }), 403);
      status(await patch(path, { metadata: { labels: { [quarantine]: null } } }), 200);
      const name = `wardensec-quarantine-${labels[quarantine]}`;
      const policy = {
        apiVersion: "networking.k8s.io/v1",
        kind: "NetworkPolicy",
        metadata: {
          name,
          namespace: "default",
          labels,
          ownerReferences: [{ apiVersion: "v1", kind: "Pod", name: "app", uid }],
        },
        spec: { podSelector: { matchLabels: labels }, policyTypes: ["Ingress", "Egress"] },
      };
      const policyPath = `/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/${name}`;
      status(await api.create({ ...policy, spec: { ...policy.spec, podSelector: {} } }, { as }), 403);
      status(await api.create({ ...policy, metadata: { ...policy.metadata, namespace: "kube-system" } }, { as }), 403);
      status(await api.create(policy, { as }), 201);
      // Repeating the admitted policy shape would pass admission. The role itself must refuse patch.
      const refusal = status(await patch(policyPath, { spec: policy.spec }), 403);
      expect(refusal.message).toContain('cannot patch resource "networkpolicies"');
      expect(refusal.message).not.toContain(guard);
      const finalizer = "networking.k8s.aws/resources";
      const foreign = "example.test/foreign";
      const withFinalizer = (key: string) => ({ ...policy, metadata: { ...policy.metadata, finalizers: [key] } });
      const setFinalizer = (key: string) =>
        api.request("PATCH", policyPath, { metadata: { finalizers: [key] } }, { patchType: "merge-patch+json" });
      status(await api.create(withFinalizer(finalizer), { as, dryRun: true }), 403);
      status(await api.create(withFinalizer(foreign), { as, dryRun: true }), 403);
      status(await setFinalizer(foreign), 200);
      const blocked = status(await api.request("DELETE", policyPath, undefined, { as }), 403);
      expect(blocked.message).toContain(guard);
      status(await setFinalizer(finalizer), 200);
      const deleted = await api.request("DELETE", policyPath, undefined, { as });
      expect([200, 202], JSON.stringify(deleted.body)).toContain(deleted.status);
      const terminating = status(await api.request("GET", policyPath, undefined, { as }), 200);
      expect(terminating.metadata?.deletionTimestamp).toBeTruthy();
      status(await api.request("DELETE", path, undefined, { as }), 403);
      // The access removal command deletes the Defend binding and role before the shared guard.
      for (const kind of ["ClusterRoleBinding", "ClusterRole"]) {
        const removed = await api.delete("rbac.authorization.k8s.io/v1", kind, group);
        expect([200, 202], JSON.stringify(removed.body)).toContain(removed.status);
      }
      status(
        await api.get("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", "wardensec-guard-shared"),
        200,
      );
    } finally {
      await api.stop();
    }
  },
);
