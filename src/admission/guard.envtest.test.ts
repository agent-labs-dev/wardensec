import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { listOutgoingGeneration } from "../install/kube/admission-generations.js";
import { type ApiServer, envtestPlan, type Identity, type KubeResponse, startApiServer } from "../testing/apiserver.js";

// The guard, rendered from the chart with the images policy
// beside it, on the pinned local API server (src/testing/apiserver.ts). Every identity here also holds system:masters,
// the bootstrap access the gate's hands have before the chart's RBAC exists, so what refuses is the guard and nothing
// else; each refusal is checked to name the policy that made it.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CHART = readChart(join(ROOT, "charts", "wardensec"));
const RELEASE = `registry.invalid/wardensec@sha256:${"1".repeat(64)}`;

type Obj = Record<string, unknown> & {
  kind: string;
  metadata: { name: string; namespace?: string; [k: string]: unknown };
};
const values = chartValues(CHART) as { image: { ref: string }; admission: { allowedImageRefsBySa: unknown } };
values.image.ref = RELEASE;
// The scanner's list holds a second reference, a rollout's union, so an image swap to it passes the images policy and
// the guard's own no-swap rule is what answers.
const ROLLOUT = `registry.invalid/wardensec@sha256:${"9".repeat(64)}`;
values.admission.allowedImageRefsBySa = {
  wardensec: [RELEASE],
  "wardensec-console": [RELEASE],
  "wardensec-egress": [RELEASE],
};
const OBJECTS = renderChart(CHART, values).objects.map((o) =>
  listOutgoingGeneration(o, { sha256: "9".repeat(64), image: ROLLOUT }),
) as Obj[];

const masters = (user: string, ...groups: string[]): Identity => ({ user, groups: [...groups, "system:masters"] });
const GATE = masters("wardensec-gate", "wardensec-gate");
const BREAKGLASS = masters("keeper-1", "wardensec-breakglass");
const RETIRE = masters("wardensec-retire", "wardensec-retire");
const INSTALLER = masters("wardensec-installer", "wardensec-installers");
const GITOPS = masters("system:serviceaccount:gitops:application-controller", "system:serviceaccounts");
const SOMEONE = masters("someone");

const GUARD = "ValidatingAdmissionPolicy 'wardensec-guard'";
const SHARED = "ValidatingAdmissionPolicy 'wardensec-guard-shared'";
const CONNECT = "ValidatingAdmissionPolicy 'wardensec-guard-connect'";
const by = (policy: string) => (r: KubeResponse) => r.status >= 400 && JSON.stringify(r.body).includes(policy);
const refusedByGuard = (r: KubeResponse) => by(GUARD)(r) || by(SHARED)(r);
const admitted = (r: KubeResponse) => r.status === 200 || r.status === 201;
// What the API server answered, for an assertion's message: its status and the first of its text.
const said = (r: KubeResponse): string => `${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;

const NS = "wardensec";
const rbac = "rbac.authorization.k8s.io/v1";
const GUARDED: Obj[] = [
  { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "wardensec-x", namespace: NS }, data: {} },
  { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: "wardensec-x", namespace: NS } },
  { apiVersion: rbac, kind: "Role", metadata: { name: "x", namespace: NS }, rules: [] },
  {
    apiVersion: rbac,
    kind: "RoleBinding",
    metadata: { name: "x", namespace: NS },
    roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "x" },
    subjects: [{ kind: "Group", name: "envtest-group" }],
  },
  { apiVersion: rbac, kind: "ClusterRole", metadata: { name: "wardensec-installer-read" }, rules: [] },
  {
    apiVersion: rbac,
    kind: "ClusterRoleBinding",
    metadata: { name: "wardensec-breakglass" },
    roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "wardensec-x" },
    subjects: [{ kind: "Group", name: "envtest-group" }],
  },
  {
    apiVersion: "v1",
    kind: "Service",
    metadata: { name: "wardensec-x", namespace: NS },
    spec: { ports: [{ port: 80 }], selector: { app: "x" } },
  },
  {
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: { name: "wardensec-x", namespace: NS },
    spec: { podSelector: {} },
  },
  OBJECTS.find((o) => o.kind === "CronJob" && o.metadata.name === "wardensec") as Obj,
];

type PodSpec = { containers: ({ env?: Record<string, unknown>[] } & Record<string, unknown>)[] } & Record<
  string,
  unknown
>;
function scannerPod(name: string, edit: (s: PodSpec) => void = () => undefined): Obj {
  const cron = OBJECTS.find((o) => o.kind === "CronJob" && o.metadata.name === "wardensec") as unknown as {
    spec: { jobTemplate: { spec: { template: { metadata: { labels: unknown }; spec: PodSpec } } } };
  };
  const spec = structuredClone(cron.spec.jobTemplate.spec.template.spec);
  edit(spec);
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name,
      namespace: NS,
      labels: structuredClone(cron.spec.jobTemplate.spec.template.metadata.labels),
      ownerReferences: [
        { apiVersion: "batch/v1", kind: "Job", name: "wardensec-1", uid: "00000000-0000-0000-0000-000000000001" },
      ],
    },
    spec,
  };
}
const withEnv = (name: string, entry: Record<string, unknown>) =>
  scannerPod(name, (s) => {
    const c = s.containers[0] as { env?: Record<string, unknown>[] };
    c.env = [...(c.env ?? []), entry];
  });

const plan = envtestPlan();
describe.skipIf(plan.mode === "skip")(
  `the guard on a local API server${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  () => {
    let server: ApiServer;
    const dry = (o: Obj, as: Identity) => server.create(o, { as, dryRun: true });

    beforeAll(async () => {
      server = await startApiServer();
      for (const o of OBJECTS.filter((x) => x.kind === "Namespace"))
        expect(admitted(await server.create(o))).toBe(true);
      for (const o of OBJECTS.filter((x) => x.kind.startsWith("ValidatingAdmissionPolicy"))) {
        expect(admitted(await server.create(o)), `${o.kind} ${o.metadata.name}`).toBe(true);
      }
      for (const [kind, policy] of [
        ["ConfigMap", GUARD],
        ["ClusterRole", SHARED],
      ] as const) {
        const object = GUARDED.find((candidate) => candidate.kind === kind);
        if (!object) throw new Error(`Missing ${kind} admission probe`);
        await server.eventually(async () => (by(policy)(await dry(object, SOMEONE)) ? true : undefined));
      }
    }, 120_000);
    afterAll(async () => {
      await server?.stop();
    });

    it("refuses everyone but the managers on every guarded kind, the installer and an unnamed GitOps account included", async () => {
      for (const o of GUARDED) {
        for (const who of [SOMEONE, INSTALLER, GITOPS, RETIRE]) {
          const answer = await dry(o, who);
          expect(refusedByGuard(answer), `${who.user} ${o.kind}: ${said(answer)}`).toBe(true);
        }
      }
    });

    it("names the matched group and admits the scoped remedy", async () => {
      const broad: Obj = {
        apiVersion: rbac,
        kind: "RoleBinding",
        metadata: { name: "fixture-workload", namespace: "default" },
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "view" },
        subjects: [{ kind: "Group", name: "system:serviceaccounts" }],
      };
      const refused = await dry(broad, GATE);
      expect(by(SHARED)(refused), said(refused)).toBe(true);
      const bodyText = JSON.stringify(refused.body);
      expect(bodyText).toContain("Warden policy wardensec-guard-shared:");
      expect(bodyText).toContain("Matched system:serviceaccounts.");
      expect(bodyText).toContain("Request for RoleBinding fixture-workload by wardensec-gate.");
      expect(bodyText).toContain("Scope this binding to the ServiceAccount that needs it.");
      expect(bodyText).toContain("https://wardensec.ai/docs/install-checks");
      const fixed = await dry(
        { ...broad, subjects: [{ kind: "ServiceAccount", namespace: "default", name: "workload" }] },
        GATE,
      );
      expect(admitted(fixed), said(fixed)).toBe(true);
    });

    it("admits group wardensec-gate, and break glass as the gate, on every guarded kind", async () => {
      for (const o of GUARDED) {
        for (const who of [GATE, BREAKGLASS]) expect(admitted(await dry(o, who)), `${who.user} ${o.kind}`).toBe(true);
      }
    });

    it("admits updates to the existing service account issuer discovery binding", async () => {
      const read = await server.get(rbac, "ClusterRoleBinding", "system:service-account-issuer-discovery");
      expect(read.status, said(read)).toBe(200);
      const live = read.body as Obj;
      expect(live.kind).toBe("ClusterRoleBinding");
      const readback = await server.update(
        { ...live, metadata: { ...live.metadata, annotations: { "fixture.example/checked": "yes" } } },
        { as: SOMEONE, dryRun: true },
      );
      expect(admitted(readback), said(readback)).toBe(true);
    });

    it("admits a bounded customer secret search and refuses unbounded searches and Warden ARNs", async () => {
      const crds = JSON.parse(
        readFileSync(new URL("../gate/kube/__fixtures__/controller-crds.json", import.meta.url), "utf8"),
      ) as Obj[];
      const crd = crds.find((o) => o.metadata.name === "externalsecrets.external-secrets.io") as Obj;
      expect((await server.create(crd)).status).toBe(201);
      const namespace = "customer";
      expect((await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: namespace } })).status).toBe(
        201,
      );
      const externalSecret = {
        apiVersion: "external-secrets.io/v1",
        kind: "ExternalSecret",
        metadata: { name: "customer-secret", namespace },
        spec: { dataFrom: [{ find: { path: "customer/", tags: { team: "web" } } }] },
      };
      await server
        .eventually(async () => {
          const result = await dry(externalSecret, SOMEONE).catch(() => null);
          return result !== null && result.status !== 404 ? result : undefined;
        })
        .then((result) => expect(admitted(result), said(result)).toBe(true));
      for (const regexp of ["^customer-", ".*"]) {
        const scoped = { ...externalSecret, spec: { dataFrom: [{ find: { path: "customer/", name: { regexp } } }] } };
        const result = await dry(scoped, SOMEONE);
        expect(admitted(result), said(result)).toBe(true);
      }
      const stored = await server.create(externalSecret, { as: SOMEONE });
      expect(admitted(stored), said(stored)).toBe(true);
      const live = stored.body as Obj;
      const update = await server.update(
        { ...live, metadata: { ...live.metadata, annotations: { "force-sync": "1" } } },
        { as: SOMEONE, dryRun: true },
      );
      expect(admitted(update), said(update)).toBe(true);
      const key = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:WarDenSec/console";
      for (const spec of [
        { data: [{ secretKey: "test", remoteRef: { key } }] },
        { dataFrom: [{ extract: { key } }] },
        { dataFrom: [{ find: { tags: { team: "web" } } }] },
        { dataFrom: [{ find: { name: { regexp: ".*" } } }] },
        ...["!zz", "!wardensec/", "ward", "WARDENSEC", "Wardensec/private", key, "customer/.*", ""].map((path) => ({
          dataFrom: [{ find: { path, name: { regexp: ".*" } } }],
        })),
        { dataFrom: [{ find: { path: "!zz", tags: { team: "web" } } }] },
        { dataFrom: [{ find: { path: "wardensec/private", tags: { team: "web" } } }] },
      ]) {
        const reserved = await dry({ ...externalSecret, spec }, SOMEONE);
        expect(refusedByGuard(reserved), said(reserved)).toBe(true);
      }
    });

    it("refuses a rule change to Warden's gate role even under the bootstrap identity", async () => {
      const role = OBJECTS.find((o) => o.kind === "ClusterRole" && o.metadata.name === "wardensec-gate") as Obj;
      const created = await server.create(role, { as: GATE });
      expect(admitted(created), said(created)).toBe(true);
      const changed = await server.update(
        { ...(created.body as Obj), rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get"] }] },
        { as: GATE, dryRun: true },
      );
      expect(refusedByGuard(changed), said(changed)).toBe(true);
    });

    it("admits group wardensec-retire for deletes only, and nobody else's delete", async () => {
      const cm: Obj = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "wardensec-gone", namespace: NS } };
      expect(admitted(await server.create(cm, { as: GATE }))).toBe(true);
      expect(refusedByGuard(await server.update({ ...cm, data: { a: "b" } }, { as: RETIRE }))).toBe(true);
      for (const who of [GATE, BREAKGLASS, SOMEONE, INSTALLER]) {
        const r = await server.delete("v1", "ConfigMap", "wardensec-gone", NS, { as: who, dryRun: true });
        expect(refusedByGuard(r), who.user).toBe(true);
      }
      expect(admitted(await server.delete("v1", "ConfigMap", "wardensec-gone", NS, { as: RETIRE }))).toBe(true);
    });

    // The EKS network policy controller enforces a NetworkPolicy only after it holds its finalizer on it, and removes the
    // finalizer once the policy's PolicyEndpoints are gone. Refused either write, Warden's policies are never enforced
    // or never finish deleting.
    it("admits the EKS network policy controller's finalizer add and remove on a wardensec NetworkPolicy, and nothing else of it", async () => {
      const FIN = "networking.k8s.aws/resources";
      const NPC = masters("eks:network-policy-controller", "system:authenticated");
      const LBC = masters("system:serviceaccount:kube-system:aws-load-balancer-controller", "system:serviceaccounts");
      type Np = Obj & { metadata: Obj["metadata"] & { finalizers?: string[]; deletionTimestamp?: string } };
      const np = OBJECTS.find((o) => o.kind === "NetworkPolicy") as Np;
      const fresh: Np = {
        ...structuredClone(np),
        metadata: { ...structuredClone(np.metadata), name: "wardensec-npc", namespace: NS },
      };
      const made = await server.create(fresh, { as: GATE });
      expect(made.status, said(made)).toBe(201);
      let live = made.body as Np;
      const fins = (o: Np, f: string[]): Np => ({ ...o, metadata: { ...o.metadata, finalizers: f } });
      const upd = (o: Np, who: Identity, dryRun = true) => server.update(o, { as: who, dryRun });

      // Anyone else's finalizer add is refused, the load balancer controller's included.
      for (const who of [SOMEONE, INSTALLER, GITOPS, RETIRE, LBC, masters("eks:network-policy-controller-x")]) {
        expect(refusedByGuard(await upd(fins(live, [FIN]), who)), who.user).toBe(true);
      }
      // The controller's own write is refused when it carries anything beyond that one finalizer.
      const withSpec = fins({ ...live, spec: { podSelector: {}, policyTypes: ["Ingress"] } }, [FIN]);
      const withLabel = fins({ ...live, metadata: { ...live.metadata, labels: { x: "y" } } }, [FIN]);
      const withAnnotation = fins(
        { ...live, metadata: { ...live.metadata, annotations: { "networking.k8s.aws/x": "y" } } },
        [FIN],
      );
      const withOwner = fins(
        {
          ...live,
          metadata: {
            ...live.metadata,
            ownerReferences: [
              { apiVersion: "v1", kind: "ConfigMap", name: "x", uid: "00000000-0000-0000-0000-00000000000a" },
            ],
          },
        },
        [FIN],
      );
      for (const [label, o] of [
        ["spec change", withSpec],
        ["spec change alone", { ...live, spec: { podSelector: {}, policyTypes: ["Ingress"] } }],
        ["label", withLabel],
        ["annotation", withAnnotation],
        ["owner reference", withOwner],
        ["another finalizer", fins(live, ["networking.k8s.aws/other"])],
        ["a second finalizer beside it", fins(live, [FIN, "example.com/hold"])],
        ["no change", live],
      ] as [string, Np][]) {
        const r = await upd(o, NPC);
        expect(refusedByGuard(r), `${label}: ${said(r)}`).toBe(true);
      }
      expect(
        refusedByGuard(
          await server.create(
            { ...fresh, metadata: { ...fresh.metadata, name: "wardensec-npc-2" } },
            { as: NPC, dryRun: true },
          ),
        ),
      ).toBe(true);
      expect(
        refusedByGuard(
          await server.delete("networking.k8s.io/v1", "NetworkPolicy", "wardensec-npc", NS, { as: NPC, dryRun: true }),
        ),
      ).toBe(true);

      // The add.
      const added = await upd(fins(live, [FIN]), NPC, false);
      expect(added.status, said(added)).toBe(200);
      live = added.body as Np;
      expect(live.metadata.finalizers).toEqual([FIN]);
      // Once held, the controller may not add anything beside it or change the spec.
      expect(refusedByGuard(await upd(fins(live, [FIN, "example.com/hold"]), NPC))).toBe(true);
      expect(refusedByGuard(await upd({ ...live, spec: { podSelector: {}, policyTypes: ["Ingress"] } }, NPC))).toBe(
        true,
      );
      // A removal on a live policy is admitted too (the controller drops it when it stops enforcing).
      expect(admitted(await upd(fins(live, []), NPC))).toBe(true);

      // Retire's delete leaves the policy terminating on the finalizer; only the controller's removal lets it go.
      const gone = await server.delete("networking.k8s.io/v1", "NetworkPolicy", "wardensec-npc", NS, { as: RETIRE });
      expect(admitted(gone), said(gone)).toBe(true);
      const path = await server.path("networking.k8s.io/v1", "NetworkPolicy", NS, "wardensec-npc");
      const terminating = (await server.request("GET", path)).body as Np;
      expect(terminating.metadata.deletionTimestamp).toBeTruthy();
      for (const who of [SOMEONE, INSTALLER, RETIRE, LBC]) {
        expect(refusedByGuard(await upd(fins(terminating, []), who)), who.user).toBe(true);
      }
      expect(
        refusedByGuard(
          await upd(fins({ ...terminating, spec: { podSelector: {}, policyTypes: ["Ingress"] } }, []), NPC),
        ),
      ).toBe(true);
      const released = await upd(fins(terminating, []), NPC, false);
      expect(admitted(released), said(released)).toBe(true);
      await server.eventually(async () => ((await server.request("GET", path)).status === 404 ? true : undefined));
    });

    it("names the group and command needed for the refused operation when gate deletes or retire creates", async () => {
      const statusMessage = (r: KubeResponse): string =>
        String((r.body as { message?: unknown } | null)?.message ?? "");
      const cm: Obj = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "wardensec-op-check", namespace: NS } };
      const cr: Obj = {
        apiVersion: rbac,
        kind: "ClusterRole",
        metadata: { name: "wardensec-installer-read" },
        rules: [],
      };
      expect(admitted(await server.create(cm, { as: GATE }))).toBe(true);
      expect(admitted(await server.create(cr, { as: GATE }))).toBe(true);
      try {
        const gateDeleteNs = await server.delete("v1", "ConfigMap", "wardensec-op-check", NS, {
          as: GATE,
          dryRun: true,
        });
        expect(by(GUARD)(gateDeleteNs), said(gateDeleteNs)).toBe(true);
        expect(statusMessage(gateDeleteNs)).toBe(
          "configmaps \"wardensec-op-check\" is forbidden: ValidatingAdmissionPolicy 'wardensec-guard' with binding 'wardensec-guard' denied request: " +
            "Warden policy wardensec-guard: wardensec objects are created and updated only by groups wardensec-gate and wardensec-breakglass, except that wardensec-retire can suspend the two writer CronJobs. Only wardensec-retire deletes them, and the load balancer controller changes only a console TargetGroupBinding's metadata. " +
            "Request for ConfigMap wardensec-op-check by wardensec-gate, who is not in group wardensec-retire required for DELETE. Warden removes its own objects through warden uninstall. See https://wardensec.ai/docs/install-checks",
        );

        const gateDeleteCluster = await server.delete(rbac, "ClusterRole", "wardensec-installer-read", undefined, {
          as: GATE,
          dryRun: true,
        });
        expect(by(SHARED)(gateDeleteCluster), said(gateDeleteCluster)).toBe(true);
        expect(statusMessage(gateDeleteCluster)).toBe(
          "clusterroles.rbac.authorization.k8s.io \"wardensec-installer-read\" is forbidden: ValidatingAdmissionPolicy 'wardensec-guard-shared' with binding 'wardensec-guard-shared' denied request: " +
            "Warden policy wardensec-guard-shared: wardensec objects are created and updated only by groups wardensec-gate and wardensec-breakglass and deleted only by group wardensec-retire, and the load balancer controller changes only a console TargetGroupBinding's metadata. " +
            "Request for ClusterRole wardensec-installer-read by wardensec-gate, who is not in group wardensec-retire required for DELETE. Warden removes its own objects through warden uninstall. See https://wardensec.ai/docs/install-checks",
        );

        const retireCreateNs = await dry(
          { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "wardensec-retire-create", namespace: NS } },
          RETIRE,
        );
        expect(by(GUARD)(retireCreateNs), said(retireCreateNs)).toBe(true);
        expect(statusMessage(retireCreateNs)).toBe(
          "configmaps \"wardensec-retire-create\" is forbidden: ValidatingAdmissionPolicy 'wardensec-guard' with binding 'wardensec-guard' denied request: " +
            "Warden policy wardensec-guard: wardensec objects are created and updated only by groups wardensec-gate and wardensec-breakglass, except that wardensec-retire can suspend the two writer CronJobs. Only wardensec-retire deletes them, and the load balancer controller changes only a console TargetGroupBinding's metadata. " +
            "Request for ConfigMap wardensec-retire-create by wardensec-retire, who is not in group wardensec-gate or wardensec-breakglass required for CREATE. Warden changes its own objects through warden upgrade. See https://wardensec.ai/docs/install-checks",
        );

        const retireCreateCluster = await dry(
          { apiVersion: rbac, kind: "ClusterRole", metadata: { name: "wardensec-retire" }, rules: [] },
          RETIRE,
        );
        expect(by(SHARED)(retireCreateCluster), said(retireCreateCluster)).toBe(true);
        expect(statusMessage(retireCreateCluster)).toBe(
          "clusterroles.rbac.authorization.k8s.io \"wardensec-retire\" is forbidden: ValidatingAdmissionPolicy 'wardensec-guard-shared' with binding 'wardensec-guard-shared' denied request: " +
            "Warden policy wardensec-guard-shared: wardensec objects are created and updated only by groups wardensec-gate and wardensec-breakglass and deleted only by group wardensec-retire, and the load balancer controller changes only a console TargetGroupBinding's metadata. " +
            "Request for ClusterRole wardensec-retire by wardensec-retire, who is not in group wardensec-gate or wardensec-breakglass required for CREATE. Warden changes its own objects through warden upgrade. See https://wardensec.ai/docs/install-checks",
        );
      } finally {
        await server.delete("v1", "ConfigMap", "wardensec-op-check", NS, { as: RETIRE });
        await server.delete(rbac, "ClusterRole", "wardensec-installer-read", undefined, { as: RETIRE });
      }
    });

    it("admits the chart's own scanner pod, and so the chart's NODE_OPTIONS (it sets none)", async () => {
      expect(admitted(await dry(scannerPod("as-rendered"), GATE))).toBe(true);
    });

    it("refuses NODE_DEBUG, AWS_SDK_JS_LOG, any DEBUG variable and any NODE_OPTIONS the chart does not set", async () => {
      const refusedEntries: Record<string, unknown>[] = [
        { name: "NODE_DEBUG", value: "http,tls" },
        { name: "AWS_SDK_JS_LOG", value: "1" },
        { name: "DEBUG", value: "*" },
        { name: "DEBUG_DEPTH", value: "10" },
        { name: "NODE_OPTIONS", value: "--require /tmp/x.js" },
        { name: "NODE_OPTIONS", value: "" },
        { name: "NODE_OPTIONS", valueFrom: { fieldRef: { fieldPath: "metadata.name" } } },
        { name: "NODE_EXTRA_CA_CERTS", value: "/tmp/ca.pem" },
      ];
      for (const e of refusedEntries) {
        for (const who of [GATE, BREAKGLASS]) {
          expect(refusedByGuard(await dry(withEnv("env", e), who)), `${JSON.stringify(e)} ${who.user}`).toBe(true);
        }
      }
      expect(admitted(await dry(withEnv("env", { name: "WARDEN_EXTRA", value: "1" }), GATE))).toBe(true);
    });

    it("allows ordinary Pod status changes but protects the quarantine label in Warden", async () => {
      const pod = scannerPod("status-check");
      const stored = await server.create(pod, { as: GATE });
      expect(admitted(stored), said(stored)).toBe(true);
      const path = await server.path("v1", "Pod", NS, "status-check");
      const status = (body: unknown) =>
        server.request("PATCH", path + "/status", body, { as: SOMEONE, patchType: "merge-patch+json", dryRun: true });
      const normal = await status({ status: { message: "Ready" } });
      expect(admitted(normal), said(normal)).toBe(true);
      const blocked = await status({ metadata: { labels: { "wardensec.ai/quarantine": "forged" } } });
      expect(by(GUARD)(blocked), said(blocked)).toBe(true);
      expect(JSON.stringify(blocked.body)).toContain("quarantine label");
    });

    it("refuses an image swap on update and any ephemeral container, whoever asks", async () => {
      expect(admitted(await server.create(scannerPod("stored"), { as: GATE }))).toBe(true);
      const path = await server.path("v1", "Pod", NS, "stored");
      const current = (await server.request("GET", path)).body as { spec: PodSpec };
      const swapped = structuredClone(current);
      (swapped.spec.containers[0] as { image: string }).image = ROLLOUT;
      const ns = structuredClone(OBJECTS.find((o) => o.kind === "Namespace")) as Obj;
      ns.metadata.annotations = {
        "wardensec.ai/current-generation": "9".repeat(64),
        "wardensec.ai/scanner-generation": "9".repeat(64),
        "wardensec.ai/leaving-generation": "0".repeat(64),
      };
      expect(admitted(await server.update(ns))).toBe(true);
      await server.eventually(async () =>
        admitted(
          await dry(
            scannerPod("allowed-target", (s) => {
              (s.containers[0] as { image: string }).image = ROLLOUT;
            }),
            GATE,
          ),
        )
          ? true
          : undefined,
      );
      const swap = await server.request("PUT", path, swapped, { as: BREAKGLASS });
      expect(refusedByGuard(swap), said(swap)).toBe(true);
      const originalNamespace = OBJECTS.find((o) => o.kind === "Namespace") as Obj;
      expect(admitted(await server.update(originalNamespace))).toBe(true);
      await server.eventually(async () => (admitted(await dry(scannerPod("allowed-again"), GATE)) ? true : undefined));
      const eph = structuredClone(current);
      eph.spec.ephemeralContainers = [
        {
          name: "debug",
          image: RELEASE,
          securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] }, runAsNonRoot: true },
        },
      ];
      const debug = await server.request("PUT", `${path}/ephemeralcontainers`, eph, { as: GATE });
      expect(refusedByGuard(debug), said(debug)).toBe(true);
    });

    // Whether the guard evaluates CONNECT is unconfirmed until a real API server answers; the local one answers it here.
    it("refuses exec, attach and port-forward in wardensec to everyone outside break glass", async () => {
      const base = await server.path("v1", "Pod", NS, "stored");
      for (const sub of ["exec?command=true&stdout=true", "attach?stdout=true", "portforward?ports=8080"]) {
        for (const who of [GATE, SOMEONE]) {
          const denied = await server.request("POST", `${base}/${sub}`, undefined, { as: who });
          expect(by(CONNECT)(denied), `${sub}: ${said(denied)}`).toBe(true);
        }
        expect(by(CONNECT)(await server.request("POST", `${base}/${sub}`, undefined, { as: BREAKGLASS })), sub).toBe(
          false,
        );
      }
    });
  },
);
