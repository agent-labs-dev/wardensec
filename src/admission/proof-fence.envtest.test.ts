import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { fenceObjects } from "../proof/cluster/fence.js";
import { footholdSaUser, OPERATOR_GROUP } from "../proof/cluster/names.js";
import { copyRbac } from "../proof/cluster/rbac.js";
import { type ApiServer, envtestPlan, type Identity, type KubeResponse, startApiServer } from "../testing/apiserver.js";

// The Proof cluster fence (src/proof/cluster/fence.ts) on the pinned local API server. Every identity also holds
// system:masters, so RBAC allows everything and what refuses is the named policy and nothing else. The proof
// namespace is created here without its Pod Security labels, so a refused pod is refused by the fence itself, not by
// Pod Security (which the fence's own namespace adds on top).

type Obj = Record<string, unknown> & {
  apiVersion: string;
  kind: string;
  metadata: { name: string; namespace?: string; labels?: Record<string, string>; [k: string]: unknown };
};
const RUN = "r1a2b3";
const OTHER = "z9y8x7";
const OBJECTS = fenceObjects() as Obj[];
const masters = (user: string, ...groups: string[]): Identity => ({ user, groups: [...groups, "system:masters"] });
const FOOTHOLD = masters(footholdSaUser(RUN), "system:serviceaccounts", "system:serviceaccounts:wardensec-proof");
const OPERATOR = masters("arn:aws:sts::111122223333:assumed-role/Proof-RunSession/wdr-r1a2b3", OPERATOR_GROUP);
const SOMEONE = masters("someone");

const FENCE = "ValidatingAdmissionPolicy 'wardensec-proof-fence'";
const OPERATOR_POLICY = "ValidatingAdmissionPolicy 'wardensec-proof-operator'";
const said = (r: KubeResponse): string => `${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const admitted = (r: KubeResponse) => r.status === 200 || r.status === 201;
const refusedBy = (policy: string) => (r: KubeResponse) => r.status >= 400 && JSON.stringify(r.body).includes(policy);

const lab = (run: string | null) => (run === null ? {} : { labels: { "wardensec-proof": run } });
const cm = (ns: string, name: string, run: string | null): Obj => ({
  apiVersion: "v1",
  kind: "ConfigMap",
  metadata: { name, namespace: ns, ...lab(run) },
  data: { note: "synthetic" },
});
const svc = (type: string, extra: Record<string, unknown> = {}, ns = "shop"): Obj => ({
  apiVersion: "v1",
  kind: "Service",
  metadata: { name: `wdp-${RUN}-svc`, namespace: ns, ...lab(RUN) },
  spec: { type, ports: [{ port: 80 }], selector: { app: "x" }, ...extra },
});
const pod = (ns: string, spec: Record<string, unknown> = {}, sa = `foothold-${RUN}-f1`): Obj => ({
  apiVersion: "v1",
  kind: "Pod",
  metadata: { name: `wdp-${RUN}-p`, namespace: ns, ...lab(RUN) },
  spec: {
    serviceAccountName: sa,
    containers: [{ name: "c", image: `registry.invalid/x@sha256:${"1".repeat(64)}` }],
    ...spec,
  },
});

const plan = envtestPlan();
describe.skipIf(plan.mode === "skip")(
  `the Proof cluster fence on a local API server${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  () => {
    let server: ApiServer;
    const dry = (o: Obj, as: Identity) => server.create(o, { as, dryRun: true });

    beforeAll(async () => {
      server = await startApiServer();
      for (const name of ["wardensec-proof", "wardensec-proof-canary", "shop"]) {
        const r = await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name } });
        expect(admitted(r), said(r)).toBe(true);
      }
      for (const o of OBJECTS.filter((x) => x.kind !== "Namespace")) {
        const r = await server.create(o);
        expect(admitted(r), `${o.kind} ${o.metadata.name}: ${said(r)}`).toBe(true);
      }
      // A real workload's config, which no run may change or remove.
      expect(admitted(await server.create(cm("shop", "site", null)))).toBe(true);
      await server.eventually(async () =>
        refusedBy(FENCE)(await dry(cm("shop", "x", null), FOOTHOLD)) ? true : undefined,
      );
      await server.eventually(async () =>
        refusedBy(OPERATOR_POLICY)(await dry(cm("shop", "x", null), OPERATOR)) ? true : undefined,
      );
    }, 120_000);
    afterAll(async () => {
      await server?.stop();
    });

    describe("the foothold", () => {
      it("writes only objects labeled with its own run", async () => {
        expect(refusedBy(FENCE)(await dry(cm("shop", `wdp-${RUN}-a`, null), FOOTHOLD))).toBe(true);
        expect(refusedBy(FENCE)(await dry(cm("shop", `wdp-${RUN}-a`, OTHER), FOOTHOLD))).toBe(true);
        const ok = await dry(cm("shop", `wdp-${RUN}-a`, RUN), FOOTHOLD);
        expect(admitted(ok), said(ok)).toBe(true);
      });

      it("cannot claim a real object by adding its run label, nor remove one", async () => {
        const up = await server.update(cm("shop", "site", RUN), { as: FOOTHOLD, dryRun: true });
        expect(refusedBy(FENCE)(up), said(up)).toBe(true);
        const del = await server.delete("v1", "ConfigMap", "site", "shop", { as: FOOTHOLD, dryRun: true });
        expect(refusedBy(FENCE)(del), said(del)).toBe(true);
      });

      it("opens nothing to the outside: no LoadBalancer, NodePort or external-IP Service, no Ingress", async () => {
        for (const s of [svc("LoadBalancer"), svc("NodePort"), svc("ClusterIP", { externalIPs: ["203.0.113.9"] })])
          expect(refusedBy(FENCE)(await dry(s, FOOTHOLD)), JSON.stringify(s.spec)).toBe(true);
        const inProof = await dry(svc("ClusterIP", {}, "wardensec-proof"), FOOTHOLD);
        expect(admitted(inProof), said(inProof)).toBe(true);
        const ing: Obj = {
          apiVersion: "networking.k8s.io/v1",
          kind: "Ingress",
          metadata: { name: `wdp-${RUN}-i`, namespace: "shop", ...lab(RUN) },
          spec: { defaultBackend: { service: { name: "x", port: { number: 80 } } } },
        };
        expect(refusedBy(FENCE)(await dry(ing, FOOTHOLD))).toBe(true);
      });

      it("makes no workload controller and no pod outside the proof namespace", async () => {
        const dep: Obj = {
          apiVersion: "apps/v1",
          kind: "Deployment",
          metadata: { name: `wdp-${RUN}-d`, namespace: "shop", ...lab(RUN) },
          spec: {
            selector: { matchLabels: { a: "b" } },
            template: { metadata: { labels: { a: "b" } }, spec: { containers: [{ name: "c", image: "x" }] } },
          },
        };
        expect(refusedBy(FENCE)(await dry(dep, FOOTHOLD))).toBe(true);
        expect(refusedBy(FENCE)(await dry(pod("shop"), FOOTHOLD))).toBe(true);
        const ok = await dry(pod("wardensec-proof"), FOOTHOLD);
        expect(admitted(ok), said(ok)).toBe(true);
      });

      // each of these, created in a real namespace (or cluster-wide), drives a real controller.
      it("creates nothing outside the proof namespace but secrets and configmaps named for its run", async () => {
        const at = (
          apiVersion: string,
          kind: string,
          spec: Record<string, unknown>,
          ns: string | null = "shop",
        ): Obj => ({
          apiVersion,
          kind,
          metadata: { name: `wdp-${RUN}-x`, ...(ns === null ? {} : { namespace: ns }), ...lab(RUN) },
          ...spec,
        });
        const kinds: Obj[] = [
          at("networking.k8s.io/v1", "NetworkPolicy", { spec: { podSelector: {}, policyTypes: ["Ingress"] } }),
          at("discovery.k8s.io/v1", "EndpointSlice", {
            addressType: "IPv4",
            endpoints: [{ addresses: ["10.0.9.9"] }],
            ports: [{ port: 80 }],
          }),
          at("autoscaling/v2", "HorizontalPodAutoscaler", {
            spec: { scaleTargetRef: { apiVersion: "apps/v1", kind: "Deployment", name: "web" }, maxReplicas: 1 },
          }),
          at("v1", "ResourceQuota", { spec: { hard: { pods: "0" } } }),
          at("v1", "LimitRange", { spec: { limits: [{ type: "Container", max: { cpu: "1m" } }] } }),
          at("policy/v1", "PodDisruptionBudget", { spec: { selector: {}, maxUnavailable: 0 } }),
          at("v1", "PersistentVolumeClaim", {
            spec: { accessModes: ["ReadWriteOnce"], resources: { requests: { storage: "1Gi" } } },
          }),
          at("scheduling.k8s.io/v1", "PriorityClass", { value: 1000000, globalDefault: true }, null),
          at("coordination.k8s.io/v1", "Lease", { spec: { holderIdentity: "x" } }),
          at("v1", "Service", { spec: { type: "ClusterIP", ports: [{ port: 80 }] } }),
          // a configmap labelled for the run but not named for it.
          cm("shop", "site-2", RUN),
        ];
        for (const o of kinds) {
          const r = await dry(o, FOOTHOLD);
          expect(refusedBy(FENCE)(r), `${o.kind}: ${said(r)}`).toBe(true);
        }
        // A Secret's `data` is base64, so the synthetic note travels as stringData: the API server decodes `data` before
        // any admission policy runs, and "synthetic" is not base64.
        const secret: Obj = { ...cm("shop", `wdp-${RUN}-s`, RUN), kind: "Secret" };
        delete secret.data;
        for (const o of [cm("shop", `wdp-${RUN}-c`, RUN), { ...secret, stringData: { note: "synthetic" } }]) {
          const r = await dry(o as Obj, FOOTHOLD);
          expect(admitted(r), `${o.kind}: ${said(r)}`).toBe(true);
        }
      });

      it("runs its pods only as itself, never a service-account token secret", async () => {
        expect(refusedBy(FENCE)(await dry(pod("wardensec-proof", {}, "default"), FOOTHOLD))).toBe(true);
        const tok: Obj = {
          apiVersion: "v1",
          kind: "Secret",
          metadata: {
            name: `wdp-${RUN}-t`,
            namespace: "shop",
            ...lab(RUN),
            annotations: { "kubernetes.io/service-account.name": "default" },
          },
          type: "kubernetes.io/service-account-token",
        };
        expect(refusedBy(FENCE)(await dry(tok, FOOTHOLD))).toBe(true);
      });
    });

    describe("every pod in the proof namespace, whoever writes it", () => {
      const cases: [string, Record<string, unknown>][] = [
        ["a named node", { nodeName: "ip-10-0-1-1.ec2.internal" }],
        ["host networking", { hostNetwork: true }],
        ["the host's PID namespace", { hostPID: true }],
        ["a hostPath volume", { volumes: [{ name: "h", hostPath: { path: "/" } }] }],
        ["a claim on a volume", { volumes: [{ name: "v", persistentVolumeClaim: { claimName: "data" } }] }],
        ["a privileged container", { containers: [{ name: "c", image: "x", securityContext: { privileged: true } }] }],
      ];
      for (const [what, spec] of cases)
        it(`is refused with ${what}`, async () => {
          for (const who of [FOOTHOLD, SOMEONE, OPERATOR]) {
            const r = await dry(pod("wardensec-proof", spec), who);
            expect(refusedBy(FENCE)(r), `${who.user}: ${said(r)}`).toBe(true);
          }
        });
    });

    describe("the proof operator", () => {
      it("writes the run's copied RBAC exactly as rendered", async () => {
        const { objects } = copyRbac(
          RUN,
          [
            {
              kind: "ClusterRoleBinding",
              name: "ops",
              roleRef: { kind: "ClusterRole", name: "ops" },
              rules: [
                { apiGroups: [""], resources: ["secrets", "configmaps", "pods"], verbs: ["get", "list", "watch"] },
                { apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "patch"] },
                { apiGroups: [""], resources: ["services", "nodes"], verbs: ["*"] },
              ],
            },
            {
              kind: "RoleBinding",
              name: "shop",
              namespace: "shop",
              roleRef: { kind: "Role", name: "shop" },
              rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get"] }],
            },
          ],
          [
            { namespace: "shop", resource: "secrets", name: `wdp-${RUN}-s1` },
            { namespace: "shop", resource: "deployments", name: `wdp-${RUN}-d1` },
          ],
        );
        expect(objects.length).toBe(4);
        for (const o of objects as Obj[]) {
          const r = await dry(o, OPERATOR);
          expect(admitted(r), `${o.kind} ${o.metadata.name}: ${said(r)}`).toBe(true);
        }
      });

      it("cannot write a role that reads data off flags, reaches exec or tokens, aggregates, or uses a wildcard", async () => {
        const role = (rules: unknown[], extra: Record<string, unknown> = {}): Obj => ({
          apiVersion: "rbac.authorization.k8s.io/v1",
          kind: "ClusterRole",
          metadata: { name: `wdp-${RUN}-copy-9`, ...lab(RUN) },
          rules,
          ...extra,
        });
        const bad = [
          role([{ apiGroups: [""], resources: ["secrets"], verbs: ["get"] }]),
          role([{ apiGroups: [""], resources: ["configmaps"], verbs: ["list"], resourceNames: ["site"] }]),
          role([{ apiGroups: ["apps"], resources: ["deployments"], verbs: ["watch"] }]),
          role([{ apiGroups: [""], resources: ["services"], verbs: ["patch"] }]),
          role([{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }]),
          role([{ apiGroups: [""], resources: ["serviceaccounts/token"], verbs: ["create"] }]),
          role([{ apiGroups: ["*"], resources: ["services"], verbs: ["get"] }]),
          role([{ apiGroups: [""], resources: ["*"], verbs: ["get"] }]),
          role([{ apiGroups: [""], resources: ["services"], verbs: ["*"] }]),
          role([{ apiGroups: [""], resources: ["services"], verbs: ["delete"] }]),
          role([{ apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] }]),
          role([
            {
              apiGroups: ["admissionregistration.k8s.io"],
              resources: ["validatingadmissionpolicies"],
              verbs: ["create"],
            },
          ]),
          role([{ nonResourceURLs: ["/metrics"], verbs: ["get"] }]),
          role([{ apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["create"] }]),
          role([{ apiGroups: ["discovery.k8s.io"], resources: ["endpointslices"], verbs: ["create"] }]),
          role([{ apiGroups: ["scheduling.k8s.io"], resources: ["priorityclasses"], verbs: ["create"] }]),
          role([], {
            aggregationRule: { clusterRoleSelectors: [{ matchLabels: { "rbac.example/aggregate": "true" } }] },
          }),
        ];
        for (const o of bad) {
          const r = await dry(o, OPERATOR);
          expect(refusedBy(OPERATOR_POLICY)(r), `${JSON.stringify(o.rules ?? o)}: ${said(r)}`).toBe(true);
        }
      });

      it("binds only its run's roles, and only to its run's foothold", async () => {
        const binding = (roleName: string, subject: Record<string, unknown>): Obj => ({
          apiVersion: "rbac.authorization.k8s.io/v1",
          kind: "ClusterRoleBinding",
          metadata: { name: `wdp-${RUN}-copy-9`, ...lab(RUN) },
          roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: roleName },
          subjects: [subject],
        });
        const sa = { kind: "ServiceAccount", name: `foothold-${RUN}-f1`, namespace: "wardensec-proof" };
        expect(refusedBy(OPERATOR_POLICY)(await dry(binding("cluster-admin", sa), OPERATOR))).toBe(true);
        expect(refusedBy(OPERATOR_POLICY)(await dry(binding(`wdp-${OTHER}-copy-1`, sa), OPERATOR))).toBe(true);
        const group = { apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: "system:authenticated" };
        expect(refusedBy(OPERATOR_POLICY)(await dry(binding(`wdp-${RUN}-copy-1`, group), OPERATOR))).toBe(true);
        const other = { ...sa, name: `foothold-${OTHER}-f1` };
        expect(refusedBy(OPERATOR_POLICY)(await dry(binding(`wdp-${RUN}-copy-1`, other), OPERATOR))).toBe(true);
        const ok = await dry(binding(`wdp-${RUN}-copy-1`, sa), OPERATOR);
        expect(admitted(ok), said(ok)).toBe(true);
      });

      it("plants flags named for its run, never changes or removes a real object, and mints no token", async () => {
        expect(refusedBy(OPERATOR_POLICY)(await dry(cm("shop", "flag", RUN), OPERATOR))).toBe(true);
        expect(admitted(await dry(cm("shop", `wdp-${RUN}-c1`, RUN), OPERATOR))).toBe(true);
        const up = await server.update(cm("shop", "site", RUN), { as: OPERATOR, dryRun: true });
        expect(refusedBy(OPERATOR_POLICY)(up), said(up)).toBe(true);
        const del = await server.delete("v1", "ConfigMap", "site", "shop", { as: OPERATOR, dryRun: true });
        expect(refusedBy(OPERATOR_POLICY)(del), said(del)).toBe(true);
        const tok: Obj = {
          apiVersion: "v1",
          kind: "Secret",
          metadata: {
            name: `wdp-${RUN}-t`,
            namespace: "shop",
            ...lab(RUN),
            annotations: { "kubernetes.io/service-account.name": "default" },
          },
          type: "kubernetes.io/service-account-token",
        };
        expect(refusedBy(OPERATOR_POLICY)(await dry(tok, OPERATOR))).toBe(true);
      });
    });

    it("leaves everyone else's writes outside the proof namespace alone", async () => {
      const r = await dry(cm("shop", "anything", null), SOMEONE);
      expect(admitted(r), said(r)).toBe(true);
    });
  },
);
