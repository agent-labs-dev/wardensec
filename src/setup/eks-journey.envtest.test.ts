import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { packChart } from "../../tools/release/chart-pack.js";
import { ACCOUNT, ENV, INSTALL, REGION } from "../gate/__fixtures__/head-world.js";
import { BUILT_IN } from "../gate/__fixtures__/stocked.js";
import { CLUSTER_KEY, createHands, handsFromEnv } from "../gate/kube/hands.js";
import { valuesForRender } from "../install/__fixtures__/value-env.js";
import { AwsCallError } from "../install/aws-call.js";
import { KubeClient, refOf } from "../install/kube/client.js";
import { DEFEND_ACCESS, defendAccessIndex } from "../install/kube/identity.js";
import { exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
import { envtestPlan, startApiServer } from "../testing/apiserver.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { approvedBootstrapClose } from "./__fixtures__/bootstrap-close.js";
import { installControllers } from "./__fixtures__/eks-controllers.js";
import { accessOn, installClusterPrerequisites } from "./__fixtures__/eks-journey-cluster.js";
import { closeBootstrap, runA11 } from "./a11.js";
import { cliJourney } from "./bootstrap/__fixtures__/eks-cli-journey.js";
import { stackActs, walkAct, walkGateBindings } from "./bootstrap/__fixtures__/eks-stack-walk.js";
import { freshEksBootstrap } from "./bootstrap/__fixtures__/fresh-eks.js";
import { accessReceipts, checkEksAccess, createEksAccess, eksAccessManifest, eksAccessSha256 } from "./eks-access.js";
import { headGateClient } from "./gate-client.js";
import type { GoPort } from "./go.js";

const EDGE_LINE = JSON.stringify(valuesForRender)
  .replaceAll("eu-central-1", REGION)
  .replaceAll("111111111111", ACCOUNT)
  .replaceAll("abcdefgh", INSTALL)
  .replace("targetgroup/wardensec-edge-con/", `targetgroup/wardensec-edge-con-${INSTALL}/`);

it.skipIf(envtestPlan().mode === "skip")(
  "installs the approved embedded EKS release across sessions and closes the bootstrap window",
  async () => {
    const server = await startApiServer();
    try {
      const { installer, accessAdmin } = await accessOn(server);
      const created = Date.UTC(2026, 9, 5, 10);
      const { estate, approval } = await freshEksBootstrap(created, {
        admin: accessAdmin,
        async verify(manifest, receipts) {
          expect(
            await checkEksAccess(manifest, (ref) => installer.get(ref), receipts, {
              installId: ENV.INSTALL_ID,
              networkInstall: ENV.INSTALL_ID,
            }),
          ).toEqual({ state: "applied" });
        },
      });
      for (const identity of [
        { user: "hands", groups: ["wardensec-gate"] },
        { user: "installer", groups: ["wardensec-installers"] },
        { user: "retire", groups: ["wardensec-retire"] },
        { user: "system:serviceaccount:wardensec:wardensec" },
      ]) {
        expect(
          await server.can(identity, {
            verb: "create",
            resource: "clusterrolebindings",
            group: "rbac.authorization.k8s.io",
          }),
        ).toBe(false);
      }
      let now = created + 3600000;
      const clock = () => now;
      const observe = await installControllers(server);
      const controllerErrors: unknown[] = [];
      const gate = server.clientOptions({ user: "hands", groups: ["wardensec-gate"] });
      estate.world.functions.set(
        "wardensec-gate-kube",
        createHands(
          handsFromEnv(ENV, {
            s3Transport: estate.world.transport,
            builtInRoot: BUILT_IN,
            allowTestRoots: true,
            kubeTransport: () => async (req) => {
              const response = await gate.transport({
                ...req,
                host: gate.host,
                headers: { ...req.headers, authorization: `Bearer ${await gate.token()}` },
              });
              if (
                response.status < 300 &&
                ["POST", "PATCH", "PUT"].includes(req.method) &&
                !req.queryString.includes("dryRun")
              ) {
                try {
                  await observe(JSON.parse(response.body.toString()));
                } catch (e) {
                  controllerErrors.push(e);
                }
              }
              return response;
            },
          }),
        ),
      );
      expect(estate.world.release.latest(CLUSTER_KEY)).toBeUndefined();
      const read = await headGateClient(estate.invokeAt(clock)).send({
        op: "kube.admission",
        release_sha256: estate.releaseSha256,
      });
      expect(read).toMatchObject({ ok: true, op: "kube.admission", images: { read: true } });
      expect(estate.world.release.latest(CLUSTER_KEY)).toBeTruthy();
      estate.world.outputsOnCreate.set("wardensec-hub", {
        SecretsReaderRoleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-secrets-reader`,
        StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
        StateRetentionDays: "400",
        LedgerLogGroupArn: `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}:*`,
        AuthorityBucketName: ENV.AUTHORITY_BUCKET,
        PagerTopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
        ProxiedRegions: REGION,
        WorkloadEgressHosts: "",
        VpceIds: "vpce-0123456789abcdef1",
      });

      estate.world.outputsOnCreate.set("wardensec-edge", {
        ValuesForRender: EDGE_LINE,
        ConsoleTargetGroupArn: JSON.parse(EDGE_LINE).tg_console_arn,
      });
      estate.world.outputsOnCreate.set("wardensec-cluster", {
        ...estate.world.outputsOnCreate.get("wardensec-cluster"),
        NodeGroupName: "wardensec",
      });
      await installClusterPrerequisites(server);
      if (!approval) throw new Error("Missing whole-plan approval");
      const stacks = [...stackActs(), { id: "A10b", stack: "edge" as const }];
      let simulateLostAcknowledgement = true;

      const execute: GoPort["apply"] = async (planned) => {
        if (planned.id === "A11 close") {
          const closed = await closeBootstrap({
            ...approvedBootstrapClose(estate),
            gate: headGateClient(estate.invokeAt(clock)),
            releaseSha256: estate.releaseSha256,
            image: estate.world.rel.m.image,
            confirm: async () => true,
            sleep: async () => undefined,
          });
          expect(closed, JSON.stringify(closed)).toEqual({ state: "closed" });
          expect(estate.world.live("gate").GateBootstrap).toBe("no");
          return { code: 0 };
        }
        if (planned.id === "A11") {
          const resumePlan = approval.pendingChartPlan();
          if (!resumePlan) {
            const firstGate = headGateClient(estate.invokeAt(clock));

            const interrupted = await runA11({
              gate: {
                executor: "gate",
                send: async (request) => {
                  const answer = await firstGate.send(request);
                  if (answer.ok && answer.op === "kube.apply" && answer.phase === "union") {
                    expect(answer.applied, JSON.stringify(answer)).toBeGreaterThan(1);
                    return { ok: false, code: "GATE_ANSWER_INVALID", detail: "The setup session ended after union." };
                  }
                  return answer;
                },
              },
              releaseSha256: estate.releaseSha256,
              confirm: (plan) => {
                expect(approval?.allows("A11")).toBe(true);
                expect(plan.release_sha256).toBe(estate.releaseSha256);
                approval.saveChartPlan(plan.plan_sha256);
                return Promise.resolve(true);
              },
            });
            expect(interrupted, JSON.stringify(interrupted)).toMatchObject({
              state: "refused",
              stage: "union",
              detail: "The setup session ended after union.",
            });
            expect(controllerErrors).toEqual([]);
            return { code: 75 };
          }
          const apply = await runA11({
            gate: headGateClient(estate.invokeAt(clock)),
            releaseSha256: estate.releaseSha256,
            resumePlan,
            confirm: () => {
              throw new Error("Resume must retain the approved chart plan");
            },
            now: clock,
            sleep: () => {
              now += 1_800_000;
              return Promise.resolve();
            },
          });
          expect(controllerErrors).toEqual([]);
          expect(apply, JSON.stringify(apply)).toMatchObject({ state: "applied", controllers: "settled" });
          return { code: 0 };
        }
        if (planned.id === "A06c") {
          expect(await walkGateBindings(estate, clock)).toMatchObject({ state: "done" });
          return { code: 0 };
        }
        const act = stacks.find((a) => a.id === planned.id);
        if (!act) throw new Error(`Unexpected approved step ${planned.id}`);
        if (act.id === "A05" && simulateLostAcknowledgement) {
          simulateLostAcknowledgement = false;
          const first = await walkAct(estate, clock, act.id, act.stack, {
            beforeExecute: () => {
              throw new AwsCallError("cloudformation", "ExecuteChangeSet", "Timeout", null);
            },
          });
          expect(first.out.state).toBe("refused");
          expect(estate.world.executed).toHaveLength(0);
          return { code: 75 };
        }
        const result = await walkAct(estate, clock, act.id, act.stack);
        expect(result.out, act.id + JSON.stringify(result)).toMatchObject({ state: "applied" });
        if (act.id === "A10") {
          const edge = estate.world.stacks.get("wardensec-edge");
          if (!edge) throw new Error("Missing edge stack");
          // CloudFormation resolves AWS::StackId and the base-owned pool and client in the edge output.
          const base = estate.world.stacks.get("wardensec-base")?.outputs;
          const rendered = {
            ...JSON.parse(EDGE_LINE),
            stack_id: edge.id,
            user_pool_id: base?.EdgeUserPoolId,
            client_id: base?.EdgeClientId,
          };
          edge.outputs.ValuesForRender = JSON.stringify(rendered);
          edge.outputs.UserPoolId = rendered.user_pool_id;
        }

        return { code: 0 };
      };
      const insideCluster = await approval.run(execute);
      expect(insideCluster.result, insideCluster.lines.join("\n")).toEqual({ state: "stopped", code: 75 });
      now += 900_000;
      let remaining = 60_000;
      const between = await approval.run(
        async (act) => {
          expect(act.id).toBe("A05");
          const step = await execute(act);
          remaining = 0;
          return step;
        },
        () => remaining,
      );
      expect(between.result, between.lines.join("\n")).toEqual({
        state: "stopped",
        code: exitCodeForStopClass(STOP_CLASSES.GO_SESSION_ENDED),
      });
      expect(between.lines.join("\n")).toContain("GO_SESSION_ENDED");
      now += 900_000;
      const insideChart = await approval.run(execute);
      expect(insideChart.result, insideChart.lines.join("\n")).toEqual({ state: "stopped", code: 75 });
      now += 900_000;
      const finished = await approval.run(execute);
      expect(finished.result, finished.lines.join("\n")).toMatchObject({ state: "finished" });
    } finally {
      await server.stop();
    }
  },
  120_000,
);

it.skipIf(envtestPlan().mode === "skip").each([
  [false, false],
  [true, false],
  [true, true],
] as const)(
  "runs the signed EKS install through the CLI (mid-install expiry: %s, proposal crash: %s)",
  async (expiry, crash) => {
    const server = await startApiServer();
    try {
      await cliJourney(server, expiry, crash);
    } finally {
      await server.stop();
    }
  },
  240_000,
);

it.skipIf(envtestPlan().mode === "skip")(
  "proves Defend admission before granting access and reads all four objects as the gate and installer",
  async () => {
    const server = await startApiServer();
    try {
      const { installer, accessAdmin } = await accessOn(server);
      const { tgz, tgzSha256 } = packChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)), 1);
      const manifest = eksAccessManifest(
        tgz,
        tgzSha256,
        INSTALL,
        "1.35",
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        { account: ACCOUNT, nodeGroup: "custom-workers" },
      );
      const digest = eksAccessSha256(manifest);
      const receipts = accessReceipts("/journal", ENV.CLUSTER_ARN, digest, memoryIo());
      const events: string[] = [];
      const result = await createEksAccess(manifest, digest, receipts, {
        ...accessAdmin,
        async dryRunApply(object, mode) {
          expect(mode).toBe("create");
          const response = await accessAdmin.dryRunApply(object, mode);
          if (!response.ok) events.push(response.admission?.policy ?? response.reason);
          return response;
        },
        createAccessObject(object) {
          const ref = refOf(object);
          if (defendAccessIndex(ref) >= 0) events.push(ref.kind);
          return accessAdmin.createAccessObject(object);
        },
      });
      expect(result, JSON.stringify(events)).toBeNull();
      expect(events).toEqual([
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "wardensec-defend-guard",
        "ClusterRole",
        "wardensec-defend-guard",
        "ClusterRoleBinding",
      ]);
      const gate = new KubeClient(server.clientOptions({ user: "gate", groups: ["wardensec-gate"] }));
      for (const client of [gate, installer])
        for (const ref of DEFEND_ACCESS)
          expect(await client.get(ref)).toMatchObject({ metadata: { uid: receipts.uid(ref) } });
      expect(await checkEksAccess(manifest, installer.get.bind(installer), receipts)).toEqual({ state: "applied" });

      const as = {
        user: "responder",
        groups: ["wardensec-defend"],
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Defend-K8s/wd-a-0123456789ab-0123456789abcdef0123456789abcdef`,
      };
      const uid = "11111111-2222-3333-4444-555555555555";
      const id = `${uid}-abcdef012345`;
      const labels = { "wardensec.ai/quarantine": id };
      const policy = {
        apiVersion: "networking.k8s.io/v1",
        kind: "NetworkPolicy",
        metadata: {
          name: `wardensec-quarantine-${id}`,
          namespace: "default",
          labels,
          ownerReferences: [{ apiVersion: "v1", kind: "Pod", name: "app", uid }],
        },
        spec: { podSelector: { matchLabels: labels }, policyTypes: ["Ingress", "Egress"] },
      };
      const path = await server.path(policy.apiVersion, policy.kind, "default", policy.metadata.name);
      const cni = "networking.k8s.aws/resources";
      const foreign = "example.test/other";
      const denied = (response: { status: number; body: unknown }) => {
        expect(response.status).toBe(403);
        expect(JSON.stringify(response.body)).toContain("wardensec-defend-guard");
      };
      await server.eventually(
        async () =>
          (await server.can(as, {
            verb: "create",
            group: "networking.k8s.io",
            resource: "networkpolicies",
            namespace: "default",
          })) || undefined,
      );
      for (const finalizers of [[cni], [foreign], [cni, foreign]])
        denied(await server.create({ ...policy, metadata: { ...policy.metadata, finalizers } }, { as, dryRun: true }));
      expect((await server.create(policy, { as })).status).toBe(201);
      const patch = (finalizers: string[]) =>
        server.request("PATCH", path, { metadata: { finalizers } }, { patchType: "merge-patch+json" });
      // The group has no patch grant. Exercise UPDATE admission independently through the test cluster administrator.
      const update = () =>
        server.request(
          "PATCH",
          path,
          { spec: policy.spec },
          { as: { ...as, user: "cluster-owner" }, patchType: "merge-patch+json", dryRun: true },
        );
      const remove = () => server.request("DELETE", path, undefined, { as, dryRun: true });
      for (const finalizers of [[foreign], [cni, foreign]]) {
        expect((await patch(finalizers)).status).toBe(200);
        denied(await update());
        denied(await remove());
      }
      expect((await patch([cni])).status).toBe(200);
      const updated = await update();
      expect(updated.status, JSON.stringify(updated.body)).toBe(200);
      const deleted = await server.request("DELETE", path, undefined, { as });
      expect([200, 202], JSON.stringify(deleted.body)).toContain(deleted.status);
      expect((await server.request("GET", path)).body).toMatchObject({
        metadata: { deletionTimestamp: expect.any(String) },
      });
      expect((await patch([])).status).toBe(200);
      expect((await server.request("GET", path)).status).toBe(404);
    } finally {
      await server.stop();
    }
  },
);
