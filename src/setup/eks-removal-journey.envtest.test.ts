import { fileURLToPath } from "node:url";
import { expect, it, vi } from "vitest";
import { parseAllDocuments } from "yaml";
import { z } from "zod";
import { ADMIN, afterGo, JOURNAL, run, stoppedAfterA02 } from "../../fixtures/setup/stopped-estate.js";
import { packChart } from "../../tools/release/chart-pack.js";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { ADMISSION_OBSERVE_MS } from "../gate/kube/admission-observed.js";
import { KubeDeleter } from "../gate/retire/kube.js";
import { openHeldWindow } from "../install/deploy-window-caller.js";
import { journalWindowPort } from "../install/journal-window-port.js";
import * as address from "../install/kube/address.js";
import { objectPath } from "../install/kube/address.js";
import { type KubeObject, refOf } from "../install/kube/client.js";
import { stoppedCluster } from "../install/stopped-cluster.js";
import { callerWindowJournal } from "../install/window-journal-caller.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { envtestPlan, type KubeResponse, startApiServer } from "../testing/apiserver.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_NOW } from "./__fixtures__/bootstrap-estate.js";
import { memoryNamesIo } from "./__fixtures__/retained-estate.js";
import { sdkLoader } from "./__fixtures__/sdk.js";
import { answersPath } from "./answers.js";
import { setupDispatch } from "./dispatch.js";
import { accessReceipts, eksAccessManifest, eksAccessSha256, removeEksAccess } from "./eks-access.js";
import { openJournal } from "./journal.js";
import { readNames } from "./uninstall/names.js";
import { stoppedDepsOf, type UninstallEntryDeps } from "./uninstall-entry.js";

it.skipIf(envtestPlan().mode === "skip").each(["A03", "A05", "A07", "A11", "interrupted namespace removal"] as const)(
  "removes the estate stopped after %s, then removes the recorded administrator access",
  async (stage) => {
    const server = await startApiServer();
    try {
      const admin = { user: "cluster-administrator", groups: ["cluster-administrators"] };
      expect(
        (
          await server.create({
            apiVersion: "rbac.authorization.k8s.io/v1",
            kind: "ClusterRoleBinding",
            metadata: { name: "cluster-administrators" },
            roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
            subjects: [{ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: admin.groups[0] }],
          })
        ).status,
      ).toBe(201);
      const kube = new KubeDeleter(server.clientOptions(admin));
      const deadline = Date.now() + 30_000;
      const clock = {
        now: Date.now,
        sleep: () => {
          throw new Error("unexpected wait");
        },
      };
      const beforeWrite = () => {
        throw new Error("unexpected write");
      };
      let preview: readonly string[] | undefined;
      await stoppedCluster(
        kube,
        "abcd2345",
        {
          deadline,
          preview: (rows) => {
            preview = rows;
          },
        },
        clock,
      );
      expect(preview).toEqual([]);
      await stoppedCluster(kube, "abcd2345", { deadline, beforeWrite, expected: [] }, clock);
      await stoppedCluster(kube, "abcd2345", { deadline, remove: true, beforeWrite, expected: [] }, clock);
      const chart = packChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)), 1);
      const image = `registry.invalid/wardensec@sha256:${"0".repeat(64)}`;
      const manifest = eksAccessManifest(chart.tgz, chart.tgzSha256, "abcd2345", "1.32", image);
      const receipts = accessReceipts("/journal", "demo", eksAccessSha256(manifest), memoryIo());
      receipts.offer();
      const paths = new Map<string, string>();
      const seeded = new Map<string, string>();
      const pins: Record<string, string> = {};
      for (const doc of parseAllDocuments(manifest)) {
        const object = doc.toJS() as KubeObject;
        const ref = refOf(object);
        const result = await server.create(object, { as: admin });
        expect(result.status, JSON.stringify(result.body)).toBe(201);
        const live = await kube.get(ref);
        if (!live) throw new Error("seed disappeared");
        receipts.record(ref, live.uid);
        paths.set(objectPath(ref), live.uid);
        seeded.set(`${ref.kind}/${ref.name}`, live.uid);
        pins[[ref.kind, ref.namespace ?? "", ref.name].join("/")] = live.uid;
      }
      const bootstrap = JSON.stringify(pins);
      await stoppedCluster(
        kube,
        "abcd2345",
        {
          deadline,
          bootstrap,
          preview: (rows) => {
            preview = rows;
          },
        },
        clock,
      );
      expect(preview).toContainEqual(expect.stringMatching(/^Namespace\/wardensec /));
      await stoppedCluster(kube, "abcd2345", { deadline, bootstrap, beforeWrite, expected: preview ?? [] }, clock);
      const approved = new Set(preview);
      expect(
        [...seeded]
          .filter(([name, uid]) => !approved.has(`${name} ${uid}`))
          .map(([name]) => name)
          .sort(),
      ).toEqual([
        "ClusterRole/wardensec-retire",
        "ClusterRoleBinding/wardensec-retire",
        "ValidatingAdmissionPolicy/wardensec-guard-shared",
        "ValidatingAdmissionPolicy/wardensec-namespace",
        "ValidatingAdmissionPolicyBinding/wardensec-namespace",
      ]);
      // eks-access grants product identities access. The administrator brings their own cluster access.
      const unmapped = new KubeDeleter(server.clientOptions({ user: "unmapped-administrator", groups: [] }));
      await expect(stoppedCluster(unmapped, "abcd2345", { deadline, bootstrap }, clock)).rejects.toMatchObject({
        code: "KUBE_FORBIDDEN",
        subject: "Namespace/wardensec",
      });
      // Envtest has no garbage collector or namespace controller. Settle only accepted deletions of these
      // fixture UIDs, whose objects have no dependants, and only the two controllers' own finalizers.
      const pending = new Set<string>();
      const deletes: string[] = [];
      const options = server.clientOptions(admin);
      const removal = new KubeDeleter({
        ...options,
        transport: async (req) => {
          const answer = await options.transport(req);
          if (req.method === "DELETE" && [200, 202].includes(answer.status)) pending.add(req.path);
          return answer;
        },
      });
      const settle = async () => {
        for (const path of pending) {
          const result = await server.request("GET", path);
          if (result.status === 404) {
            pending.delete(path);
            continue;
          }
          expect(result.status).toBe(200);
          const obj = result.body as {
            metadata: { uid: string; resourceVersion: string; deletionTimestamp?: string; finalizers?: string[] };
            spec?: { finalizers?: string[] };
          };
          expect(obj.metadata.uid).toBe(paths.get(path));
          expect(obj.metadata.deletionTimestamp).toBeTruthy();
          if (obj.metadata.finalizers?.length) {
            expect(obj.metadata.finalizers.every((f) => ["orphan", "foregroundDeletion"].includes(f))).toBe(true);
            const answer = await server.request(
              "PATCH",
              path,
              [
                { op: "test", path: "/metadata/resourceVersion", value: obj.metadata.resourceVersion },
                { op: "replace", path: "/metadata/finalizers", value: [] },
              ],
              { patchType: "json-patch+json" },
            );
            expect(answer.status, JSON.stringify(answer.body)).toBe(200);
          } else if (path === "/api/v1/namespaces/wardensec" && obj.spec?.finalizers?.length) {
            expect(obj.spec.finalizers).toEqual(["kubernetes"]);
            expect(
              (await server.request("PUT", path + "/finalize", { ...obj, spec: { ...obj.spec, finalizers: [] } }))
                .status,
            ).toBe(200);
          }
        }
        await new Promise((r) => setTimeout(r, 100));
      };
      const sentinel = await server.get("v1", "Namespace", "default");
      const deploymentPath = "/apis/apps/v1/namespaces/wardensec/deployments/wardensec-lane";
      const cronPath = "/apis/batch/v1/namespaces/wardensec/cronjobs/wardensec";
      const jobPath = "/apis/batch/v1/namespaces/wardensec/jobs/wardensec-12345";
      let activeJob: string | undefined;
      let drained = false;
      if (stage === "A11") {
        const files = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
        const values = chartValues(files) as {
          aws: { installId: string };
          cluster: { kubernetesMinor: string };
          admission: { allowedImageRefsBySa: Record<string, string[]> };
        };
        values.aws.installId = "abcd2345";
        values.cluster.kubernetesMinor = "v1.32";
        for (const name of Object.keys(values.admission.allowedImageRefsBySa))
          values.admission.allowedImageRefsBySa[name] = [image];
        const gateUser = { user: "wardensec-gate", groups: ["wardensec-gate"] };
        const objects = renderChart(files, values).objects;
        const scanner = objects.find((object) => object.kind === "CronJob" && refOf(object).name === "wardensec");
        if (!scanner) throw new Error("The release chart has no scanner CronJob");
        const deniedByImages = (response: KubeResponse) =>
          response.status === 403 &&
          JSON.stringify(response.body).includes("ValidatingAdmissionPolicy 'wardensec-images'");
        // Check that admission sees an unselected namespace before asking the gate to select it.
        await server.eventually(async () => {
          const answer = await server.create(scanner, { as: gateUser, dryRun: true });
          if (deniedByImages(answer)) return true;
          expect(answer.status, JSON.stringify(answer.body)).toBe(201);
          return undefined;
        });
        const namespace = objects.find((object) => object.kind === "Namespace");
        if (!namespace) throw new Error("The release chart has no namespace");
        const { annotations } = namespace.metadata as { annotations: Record<string, string> };
        const patch = await server.request(
          "PATCH",
          objectPath(refOf(namespace)),
          { metadata: { annotations } },
          { as: gateUser, patchType: "merge-patch+json" },
        );
        expect(patch.status, JSON.stringify(patch.body)).toBe(200);
        for (const obj of objects) {
          const r = refOf(obj);
          if (
            !(r.kind === "Deployment" && r.name === "wardensec-lane") &&
            !(r.kind === "CronJob" && r.name === "wardensec")
          )
            continue;
          // Use the gate's admission readback before creating a workload. A stored Namespace update may
          // still be behind the API server's admission cache.
          const admissionDeadline = Date.now() + ADMISSION_OBSERVE_MS;
          const dryRun = () => server.create(obj, { as: gateUser, dryRun: true });
          let admission = await dryRun();
          while (deniedByImages(admission) && Date.now() + 1_000 <= admissionDeadline) {
            await new Promise((resolve) => setTimeout(resolve, 1_000));
            admission = await dryRun();
          }
          expect(
            admission.status,
            `Admission did not accept ${r.kind}/${r.name} after the gate selected the namespace generation: ${JSON.stringify(admission.body)}`,
          ).toBe(201);
          const created = await server.create(obj, { as: gateUser });
          expect(created.status, JSON.stringify(created.body)).toBe(201);
          const stored = created.body as {
            metadata: { uid: string; generation: number };
            spec: {
              replicas: number;
              jobTemplate: { metadata: Record<string, unknown>; spec: Record<string, unknown> };
            };
          };
          paths.set(objectPath(r), stored.metadata.uid);
          if (r.kind === "Deployment") {
            expect(
              (
                await server.request(
                  "PATCH",
                  deploymentPath + "/status",
                  {
                    status: {
                      observedGeneration: stored.metadata.generation,
                      replicas: stored.spec.replicas,
                      readyReplicas: stored.spec.replicas,
                      availableReplicas: stored.spec.replicas,
                    },
                  },
                  { patchType: "merge-patch+json" },
                )
              ).status,
            ).toBe(200);
          } else {
            const template = stored.spec.jobTemplate;
            const job = await server.create(
              {
                apiVersion: "batch/v1",
                kind: "Job",
                metadata: {
                  ...template.metadata,
                  name: "wardensec-12345",
                  namespace: "wardensec",
                  ownerReferences: [
                    {
                      apiVersion: "batch/v1",
                      kind: "CronJob",
                      name: r.name,
                      uid: stored.metadata.uid,
                      controller: true,
                    },
                  ],
                },
                spec: template.spec,
              },
              { as: { user: "system:serviceaccount:kube-system:cronjob-controller" } },
            );
            expect(job.status, JSON.stringify(job.body)).toBe(201);
            activeJob = (job.body as { metadata: { uid: string } }).metadata.uid;
            expect(
              (
                await server.request(
                  "PATCH",
                  jobPath + "/status",
                  { status: { active: 1 } },
                  { patchType: "merge-patch+json" },
                )
              ).status,
            ).toBe(200);
          }
        }
        expect(activeJob).toBeTruthy();
      }
      // Reconcile workload status only after the real freeze has scaled the deployment and suspended the schedule.
      const reconcile = async () => {
        if (activeJob && !drained) {
          const deployment = (await server.request("GET", deploymentPath)).body as {
            metadata: { generation: number };
            spec: { replicas: number };
          };
          const cron = (await server.request("GET", cronPath)).body as { spec: { suspend: boolean } };
          if (deployment.spec.replicas === 0 && cron.spec.suspend) {
            expect(
              (
                await server.request(
                  "PATCH",
                  deploymentPath + "/status",
                  {
                    status: {
                      observedGeneration: deployment.metadata.generation,
                      replicas: 0,
                      availableReplicas: 0,
                      readyReplicas: 0,
                    },
                  },
                  { patchType: "merge-patch+json" },
                )
              ).status,
            ).toBe(200);
            const at = new Date().toISOString();
            const closed = await server.request(
              "PATCH",
              jobPath + "/status",
              {
                status: {
                  active: 0,
                  succeeded: 1,
                  startTime: at,
                  completionTime: at,
                  conditions: ["SuccessCriteriaMet", "Complete"].map((type) => ({
                    type,
                    status: "True",
                    lastTransitionTime: at,
                  })),
                },
              },
              { patchType: "merge-patch+json" },
            );
            expect(closed.status, JSON.stringify(closed.body)).toBe(200);
            drained = true;
          }
        }
        if (activeJob && drained && pending.has(cronPath)) {
          const deletion = await server.request("DELETE", jobPath, {
            apiVersion: "v1",
            kind: "DeleteOptions",
            preconditions: { uid: activeJob },
            propagationPolicy: "Background",
          });
          expect([200, 202, 404]).toContain(deletion.status);
        }
        await settle();
      };
      const later =
        stage === "A07" || stage === "A11" ? await afterGo({ front: stage === "A11", suppliedZone: true }) : undefined;
      const { e, world } = later ?? (await stoppedAfterA02(true, stage === "A05"));
      const clusterStack = e.stacks.get("wardensec-cluster");
      const region = later ? "us-east-1" : "eu-central-1";
      const addOn = "demo|eks-pod-identity-agent";
      const oidc = `arn:aws:iam::${ESTATE_ACCOUNT}:oidc-provider/oidc.eks.${region}.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF`;
      if (clusterStack && stage !== "A07")
        clusterStack.resources = {
          ...clusterStack.resources,
          OidcProvider: { type: "AWS::IAM::OIDCProvider", physical: oidc, status: "CREATE_COMPLETE" },
          PodIdentityAgent: { type: "AWS::EKS::Addon", physical: addOn, status: "CREATE_COMPLETE" },
        };
      const auditRegion = "ap-northeast-3";
      const audit = `wardensec-member-audit-${auditRegion}`;
      const regional = bootstrapEstate();
      regional.home(auditRegion);
      if (later) {
        const hub = e.stacks.get("wardensec-hub");
        if (!hub) throw new Error("missing hub stack");
        hub.parameters.RegionalAuditRegions = auditRegion;
        regional.stacks.set(audit, {
          status: "REVIEW_IN_PROGRESS",
          parameters: {},
          outputs: {},
          resources: {},
          tags: {},
        });
      }
      const unownedRegion = "eu-west-1";
      const unownedAudit = `wardensec-member-audit-${unownedRegion}`;
      const unowned = bootstrapEstate();
      unowned.home(unownedRegion);
      const unrecordable = "arn:aws:example:us-east-1:111122223333:archive/demo";
      if (stage === "A11") {
        const hub = e.stacks.get("wardensec-hub");
        if (!hub) throw new Error("missing hub stack");
        hub.parameters.RegionalAuditRegions = `${auditRegion},${unownedRegion}`;
        hub.resources = {
          ...hub.resources,
          SignedCodeBucket: { type: "AWS::Example::Archive", physical: unrecordable, status: "CREATE_COMPLETE" },
        };
        unowned.stacks.set(unownedAudit, {
          status: "REVIEW_IN_PROGRESS",
          parameters: {},
          outputs: {},
          resources: {},
          tags: {},
        });
      }
      if (stage === "A05") {
        const journal = callerWindowJournal(e.aws, ESTATE_ACCOUNT, "abcd2345", "eu-central-1");
        await journal.initialize();
        const opened = await openHeldWindow(journalWindowPort(world.port(), journal));
        if (!opened.ok) throw new Error("expected to open the interrupted install window");
        await opened.held.mark({ region: "eu-central-1", stack: "wardensec-cluster", token: "a".repeat(64) });
        world.stack("eu-central-1", "wardensec-cluster", "CREATE_COMPLETE");
        world.nowMs = (opened.held.lease.expires + 301) * 1000;
        expect(world.open()).toBe(true);
        world.op("eu-central-1", "wardensec-cluster", "a".repeat(64));
        const raw = world.sdk();
        const sdk = sdkLoader(
          {
            ...raw,
            "cloudformation:DescribeStacks": (input) =>
              input.StackName === "wardensec-base"
                ? e.aws.call("cloudformation", "DescribeStacks", input, z.unknown())
                : raw["cloudformation:DescribeStacks"]?.(input),
            "s3:GetObject": (input) => e.aws.call("s3", "GetObject", input, z.unknown()),
            "s3:PutObject": (input) => e.aws.call("s3", "PutObject", input, z.unknown()),
          },
          { Account: ESTATE_ACCOUNT, Arn: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Admin/recovery` },
        );
        const files = memoryIo();
        files.write(
          answersPath("/j"),
          JSON.stringify({
            v: 2,
            region: "eu-central-1",
            cluster: "demo",
            zone: "warden.example.com",
            whereDnsLives: "elsewhere",
            firstOperatorEmail: "owner@example.com",
            stateRetentionDays: "30",
            watchScope: "this-account",
          }),
        );
        const lines: string[] = [];
        const code = await setupDispatch(["setup", "recover", "--window"], {
          env: { AWS_REGION: "us-east-1", WARDEN_JOURNAL_DIR: "/j" },
          stdout: (text) => lines.push(text),
          stderr: (text) => lines.push(text),
          isTTY: false,
          exists: () => false,
          files,
          loader: sdk.loader,
          now: () => world.nowMs,
          sleep: world.port().sleep,
        });
        expect(code, lines.join("\n")).toBe(0);
        expect(lines.join("\n")).toContain("Journal settlement bracket");
        expect(world.open()).toBe(false);
      }
      if (stage === "A03") e.stacks.delete("wardensec-cluster");
      const gate = e.stacks.get("wardensec-gate");
      if (!gate) throw new Error("missing gate stack");
      gate.parameters.BootstrapObjectUIDs = bootstrap;
      const arn = `arn:aws:eks:${region}:${ESTATE_ACCOUNT}:cluster/demo`;
      const loader = sdkLoader({
        "eks:DescribeCluster": () => ({
          cluster: {
            arn,
            endpoint: server.url,
            certificateAuthority: { data: Buffer.from(server.servingPair().cert).toString("base64") },
          },
        }),
      }).loader;
      const start = Date.now();
      const deps = stoppedDepsOf(
        {
          account: ESTATE_ACCOUNT,
          partition: "aws",
          region,
          loader,
          credentials: CREDS,
          now: () => ESTATE_NOW + Date.now() - start,
          sleep: reconcile,
        } as unknown as UninstallEntryDeps,
        null,
      );
      // The local API server uses its token authenticator in place of EKS's IAM authenticator.
      const auth = vi.spyOn(address, "kubeTransport").mockImplementation(() => async (req) => {
        expect(req.headers.authorization?.startsWith("Bearer k8s-aws-v1.")).toBe(true);
        const answer = await options.transport({
          ...req,
          headers: { ...req.headers, authorization: `Bearer ${await options.token()}` },
        });
        if (req.method === "DELETE" && [200, 202].includes(answer.status)) {
          pending.add(req.path);
          deletes.push(req.path);
        }
        return answer;
      });
      try {
        const names = memoryNamesIo();
        if (later) {
          const opened = openJournal(
            JOURNAL,
            {
              install_id: "01J0000000000000000000000A",
              actor: ADMIN,
              account: ESTATE_ACCOUNT,
              release: "v1.0.0",
              sessionExpires: null,
              capabilitiesSha256: null,
              actsSha256: null,
            },
            {
              ...names,
              read: (path) => names.read(path) ?? "",
              exists: (path) => names.read(path) !== null,
              append: (path, line) => names.write(path, (names.read(path) ?? "") + line),
            },
          );
          if (!opened.ok) throw new Error("could not open the setup journal");
          const plan = { act_id: "A06", plan_sha256: "a".repeat(64) };
          opened.journal.append(
            { ...plan, event: "planned", parameters: { InstallId: "abcd2345" }, status: "no such stack" },
            new Date(ESTATE_NOW),
          );
          opened.journal.append(
            {
              ...plan,
              event: "submitted",
              status: "CREATE",
              stack_id: regional.stackIdOf(audit),
              change_set_id: `arn:aws:cloudformation:${auditRegion}:${ESTATE_ACCOUNT}:changeSet/wardensec-a06/00000000-0000-0000-0000-000000000002`,
              client_token: "wardensec-a06-0123456789ab",
            },
            new Date(ESTATE_NOW),
          );
        }
        const args = {
          region,
          now: ESTATE_NOW,
          ...(later ? { world: later.w } : {}),
          regionalAws: (target: string) => {
            if (target === auditRegion) return regional.aws;
            return target === unownedRegion ? unowned.aws : null;
          },
          names,
        };
        const verify = deps.verifyFrozenCluster;
        if (!verify) throw new Error("missing stopped uninstall cluster verification");
        const shared = "ValidatingAdmissionPolicyBinding/wardensec-guard-shared ";
        if (stage === "interrupted namespace removal") {
          let legacyDenial: KubeResponse | undefined;
          const first = await run(e, world, "abcd2345", {
            ...args,
            verifyFrozenCluster: async (name, scope, controls) => {
              // The earlier preview recorded the namespaced resources and namespace before the cluster grants.
              if (controls?.preview) {
                const preview = controls.preview;
                return verify(name, scope, {
                  ...controls,
                  preview: (rows) => preview(rows.filter((row) => !row.startsWith(shared))),
                });
              }
              if (!controls?.remove) return verify(name, scope, controls);
              const docs = parseAllDocuments(manifest).map((doc) => refOf(doc.toJS()));
              const ns = docs.find((ref) => ref.kind === "Namespace");
              if (!ns) throw new Error("namespace missing from fixture");
              for (const ref of [...docs.filter((ref) => ref.namespace === "wardensec"), ns]) {
                const live = await removal.get(ref);
                if (!live) throw new Error("object missing from fixture");
                expect(controls.expected).toContain(`${ref.kind}/${ref.name} ${live.uid}`);
                if (ref.kind === "Namespace") {
                  expect(await removal.inventory(ref.name)).toEqual([]);
                  await removal.deleteWithIdentity(ref, live.uid, live.version, controls.beforeWrite);
                } else await removal.delete(ref, live.uid, live.version, controls.beforeWrite);
                await server.eventually(async () => {
                  await settle();
                  return (await removal.get(ref)) === null ? true : undefined;
                });
              }
              legacyDenial = await server.delete(
                "rbac.authorization.k8s.io/v1",
                "ClusterRoleBinding",
                "wardensec-gate",
                undefined,
                { as: admin, dryRun: true },
              );
              throw new Error("previous removal stopped after namespace deletion");
            },
          });
          expect(first.r.state).toBe("stopped");
          expect(legacyDenial).toMatchObject({
            status: 422,
            body: { reason: "Invalid", message: expect.stringContaining("wardensec-guard-shared") },
          });

          expect((await server.get("v1", "Namespace", "wardensec")).status).toBe(404);
          expect(
            (
              await server.get(
                "admissionregistration.k8s.io/v1",
                "ValidatingAdmissionPolicyBinding",
                "wardensec-guard-shared",
              )
            ).status,
          ).toBe(200);
          const saved = JSON.parse(names.read("/home/.warden/journal/abcd2345/uninstall-stopped-approval") ?? "{}") as {
            kubeWriters: string[];
          };
          expect(saved.kubeWriters).toContain(`Namespace/wardensec ${pins["Namespace//wardensec"]}`);
          expect(saved.kubeWriters.some((row) => row.startsWith(shared))).toBe(false);
          deletes.length = 0;
          const before = names.ops.length;
          const declineQuestions: string[] = [];
          const declined = await run(e, world, "cancel", {
            ...args,
            verifyFrozenCluster: verify,
            asks: declineQuestions,
          });
          expect(declined.r.state).toBe("not_executed");
          expect(declineQuestions).toHaveLength(1);
          expect(names.ops).toHaveLength(before);
          expect(deletes).toEqual([]);
        }
        const asks: string[] = [];
        const result = await run(e, world, "abcd2345", { ...args, verifyFrozenCluster: verify, asks });
        const diagnostic = "detail" in result.r ? result.r.detail : result.text.split("\n").slice(-4).join("\n");
        expect(result.r.state, diagnostic).toBe("removed");
        expect(e.stacks.size).toBe(0);
        if (later) {
          expect(result.beforeAsk).toContain("(an empty stack record and its unexecuted proposals)");
          expect(regional.stacks.has(audit)).toBe(false);
        }
        if (stage !== "A03" && stage !== "A07") {
          const record = readNames(names, JOURNAL, "abcd2345", {
            account: ESTATE_ACCOUNT,
            region,
            stopped: true,
          });
          expect(record).toMatchObject({
            state: "read",
            record: {
              rows: expect.arrayContaining([
                expect.objectContaining({
                  verb: "keep",
                  reason: "keeper_decides",
                  kind: "AWS::EKS::Addon",
                  name: addOn,
                }),
                expect.objectContaining({
                  verb: "keep",
                  reason: "keeper_decides",
                  kind: "AWS::IAM::OIDCProvider",
                  name: oidc,
                }),
              ]),
            },
          });
        }
        if (stage === "A05") {
          expect(world.attached.size).toBe(0);
          expect(world.leases()).toEqual([]);
          expect(world.markers()).toEqual([]);
        }
        if (stage === "A11") {
          expect(drained).toBe(true);
          expect(result.r).toMatchObject({
            state: "removed",
            left: expect.arrayContaining([unrecordable, unowned.stackIdOf(unownedAudit)]),
          });
          expect(result.beforeAsk).toContain("Will be left in place");
          expect(result.text).toContain("Left in place");
          expect(result.text).toContain(`SignedCodeBucket (AWS::Example::Archive) ${unrecordable}`);
          expect(result.text).toContain("not proven to be this install's");
          expect(unowned.stacks.has(unownedAudit)).toBe(true);
        }
        if (stage === "interrupted namespace removal") {
          expect(asks).toHaveLength(1);
          expect(result.text).toContain("Kubernetes objects to remove that the earlier approval did not list");
          expect(result.text).toContain("Continuing the approved stopped-install removal");
          expect(deletes.slice(0, 2).map((path) => path.split("/").at(-1))).toEqual([
            "wardensec-guard-shared",
            "wardensec-guard",
          ]);
        }
      } finally {
        auth.mockRestore();
      }
      const removed = await removeEksAccess(manifest, eksAccessSha256(manifest), receipts, removal, settle);
      expect(removed.sort()).toEqual([
        "ClusterRole/wardensec-retire",
        "ClusterRoleBinding/wardensec-retire",
        "ValidatingAdmissionPolicy/wardensec-guard-shared",
        "ValidatingAdmissionPolicy/wardensec-namespace",
        "ValidatingAdmissionPolicyBinding/wardensec-namespace",
      ]);
      for (const doc of parseAllDocuments(manifest)) expect(await removal.get(refOf(doc.toJS()))).toBeNull();
      expect(await server.get("v1", "Namespace", "default")).toEqual(sentinel);
    } finally {
      await server.stop();
    }
  },
  120_000,
);
