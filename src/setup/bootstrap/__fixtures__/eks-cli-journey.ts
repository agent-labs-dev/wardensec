import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, vi } from "vitest";
import { z } from "zod";
import { TransportError } from "../../../awslite/http.js";
import { ACCOUNT, ENV, HeadWorld, REGION } from "../../../gate/__fixtures__/head-world.js";
import { BUILT_IN } from "../../../gate/__fixtures__/stocked.js";
import { GATE_STACK_NAMES, type GateStack } from "../../../gate/api.js";
import { invokeGate } from "../../../gate/handler.js";
import { CLUSTER_KEY } from "../../../gate/kube/hands.js";
import { readServedApis } from "../../../install/kube/prerequisites.js";
import { judgeWorkloads, kubeWorkloads } from "../../../install/kube/workloads.js";
import { BootstrapEstate } from "../../../testing/__fixtures__/fake-estate.js";
import type { ApiServer } from "../../../testing/apiserver.js";
import { signJourneyDirectory } from "../../__fixtures__/eks-cli-release.js";
import { installControllers } from "../../__fixtures__/eks-controllers.js";
import { accessOn, installClusterPrerequisites } from "../../__fixtures__/eks-journey-cluster.js";
import { type GateClient, headGateClient } from "../../gate-client.js";
import { GO_RESUME_EXIT } from "../../go.js";
import { goAccount } from "./go-account.js";

export async function cliJourney(server: ApiServer, expireBetweenActs: boolean, crashAfterProposal: boolean) {
  const { admin, installer, accessAdmin } = await accessOn(server);
  await installClusterPrerequisites(server);
  const controllerName = "aws-load-balancer-controller";
  expect(
    await server.create({
      apiVersion: "v1",
      kind: "ServiceAccount",
      metadata: {
        name: controllerName,
        namespace: "kube-system",
        annotations: { "eks.amazonaws.com/role-arn": `arn:aws:iam::${ACCOUNT}:role/fixture-load-balancer-controller` },
      },
    }),
  ).toMatchObject({ status: 201 });
  const lbPod = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      name: "load-balancer-controller-test",
      namespace: "kube-system",
      labels: { "app.kubernetes.io/name": "aws-load-balancer-controller" },
    },
    spec: {
      serviceAccountName: controllerName,
      containers: [
        {
          name: "controller",
          image: "controller:test",
          env: [{ name: "AWS_ROLE_ARN", value: `arn:aws:iam::${ACCOUNT}:role/fixture-load-balancer-controller` }],
        },
      ],
    },
  };
  expect((await server.create(lbPod)).status).toBe(201);
  expect(
    (
      await server.request(
        "PATCH",
        "/api/v1/namespaces/kube-system/pods/load-balancer-controller-test/status",
        { status: { phase: "Running" } },
        { patchType: "merge-patch+json" },
      )
    ).status,
  ).toBe(200);
  const cniSpec = {
    containers: [
      {
        name: "aws-node",
        image: "cni:test",
        env: [
          { name: "ENABLE_POD_ENI", value: "true" },
          { name: "POD_SECURITY_GROUP_ENFORCING_MODE", value: "standard" },
        ],
      },
    ],
  };
  expect(
    (
      await server.create({
        apiVersion: "apps/v1",
        kind: "DaemonSet",
        metadata: { name: "aws-node", namespace: "kube-system" },
        spec: {
          selector: { matchLabels: { app: "aws-node" } },
          template: { metadata: { labels: { app: "aws-node" } }, spec: cniSpec },
        },
      })
    ).status,
  ).toBe(201);
  expect(
    (
      await server.create({
        apiVersion: "v1",
        kind: "Pod",
        metadata: { name: "coredns-test", namespace: "kube-system", labels: { "k8s-app": "kube-dns" } },
        spec: { containers: [{ name: "dns", image: "dns:test" }] },
      })
    ).status,
  ).toBe(201);
  expect(
    (
      await server.request(
        "PATCH",
        "/api/v1/namespaces/kube-system/pods/coredns-test/status",
        { status: { podIP: "10.0.1.15", phase: "Running", conditions: [{ type: "Ready", status: "True" }] } },
        { patchType: "merge-patch+json" },
      )
    ).status,
  ).toBe(200);
  let now: () => number = Date.now;
  const node = "ip-10-0-1-32.ec2.internal";
  let leaseCreated = false;
  const heartbeat = async () => {
    const spec = { holderIdentity: node, renewTime: new Date(now()).toISOString().replace("Z", "000Z") };
    const response = leaseCreated
      ? await server.request(
          "PATCH",
          `/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/${node}`,
          { spec },
          { patchType: "merge-patch+json" },
        )
      : await server.create({
          apiVersion: "coordination.k8s.io/v1",
          kind: "Lease",
          metadata: { name: node, namespace: "kube-node-lease" },
          spec,
        });
    expect(response.status, JSON.stringify(response.body)).toBe(leaseCreated ? 200 : 201);
    leaseCreated = true;
  };
  let activeStep = "";
  const admissions = new Set<string>();
  const pods: { app: string; ip: string }[] = [];
  let gate: GateClient | null = null;
  const h = goAccount(false, false, undefined, "eks", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    countSettles: true,
    admittedEks: true,
    peerEdge: true,
    clusterApi: {
      region: REGION,
      name: "prod-eks",
      onStep: (id) => {
        activeStep = id;
      },
      podIps: () => pods,
      overrides: (isInstaller) => {
        const kube = isInstaller ? installer : admin;
        return {
          embeddedDns: () => kube.embeddedDnsObjects(),
          nodeLeaseRenewal: async (_cluster, name) => {
            await heartbeat();
            return kube.nodeLeaseRenewal(name);
          },
          controllerPods: () => kube.controllerPodBindings(),
          installPods: () => kube.installPods(),
          clusterApis: () => () => readServedApis(kube),
          workloads: () => () => judgeWorkloads(kubeWorkloads(kube)),
          eksAccessReader: () => kube.get.bind(kube),
          eksAccessAdmin: () => accessAdmin,
          controllerAccountReader: () => kube.get.bind(kube),
          gate: () => gate,
        };
      },
    },
  });
  try {
    now = h.now;
    const release = await signJourneyDirectory(h.release.dir);
    const world = new HeadWorld(release);
    // The installer's SDK and the head's awslite transport read the same logs endpoint and network interfaces.
    world.vpces.splice(0, world.vpces.length, {
      id: "vpce-0123456789abcdef9",
      service: `com.amazonaws.${REGION}.logs`,
      enis: ["eni-0123456789abcdef9"],
    });
    world.enis.push({
      id: "eni-0123456789abcdef9",
      ip: "10.0.1.42",
      d: "VPC Endpoint Interface vpce-0123456789abcdef9",
      t: "vpc_endpoint",
      sub: "subnet-0123456789abcdef0",
    });
    const estate = new BootstrapEstate(h.now(), world);
    world.release.objects.splice(0);
    world.stacks.clear();
    const wire = world.transport;
    vi.spyOn(world, "transport").mockImplementation(async (req) => {
      if (req.host !== `api.ecr.${REGION}.amazonaws.com`) return wire(req);
      const op = req.headers["x-amz-target"]?.split(".").at(-1);
      const action = h.release.ecr.handlers[`ecr:${op}`];
      if (!action) throw new Error("Unexpected ECR request");
      return {
        status: 200,
        headers: {},
        body: Buffer.from(JSON.stringify(await action(JSON.parse(req.body.toString())))),
      };
    });
    const hands = server.clientOptions({ user: "hands", groups: ["wardensec-gate"] });
    const observe = await installControllers(server, (app, ip) => pods.push({ app, ip }));
    const controllerErrors: unknown[] = [];
    world.functions.set("wardensec-gate-kube", (payload) =>
      invokeGate(
        payload,
        {
          functionName: "wardensec-gate-kube",
          invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-kube:live`,
          getRemainingTimeInMillis: () => 890_000,
        },
        ENV,
        {
          builtInRoot: BUILT_IN,
          allowTestRoots: true,
          transport: world.transport,
          kubeTransport: () => async (req) => {
            const reply = await hands.transport({
              ...req,
              host: hands.host,
              headers: { ...req.headers, authorization: `Bearer ${await hands.token()}` },
            });
            if (
              reply.status < 300 &&
              ["POST", "PUT", "PATCH"].includes(req.method) &&
              !req.queryString.includes("dryRun")
            ) {
              try {
                await observe(JSON.parse(reply.body.toString()));
              } catch (error) {
                controllerErrors.push(error);
              }
            }
            return reply;
          },
        },
      ),
    );
    const calls: string[] = [];
    let lost = false;
    const sync = async () => {
      for (const [key, bytes] of h.release.ecr.bodies)
        if (!world.release.latest(key)) world.putBytes(world.release, key, Buffer.from(bytes));
      for (const [key, object] of h.estate.objects)
        if (!world.release.latest(key)) world.putBytes(world.release, key, Buffer.from(object.bytes));
      for (const [key, name] of Object.entries(GATE_STACK_NAMES)) {
        const live = h.estate.stacks.get(name);
        if (!live) continue;
        const raw = await h.estate.aws.call(
          "cloudformation",
          "DescribeStacks",
          { StackName: name },
          z.object({ Stacks: z.array(z.object({ StackId: z.string(), CreationTime: z.date() })) }),
        );
        const explained = raw.Stacks[0];
        if (!explained) throw new Error(`Missing stack ${name}`);
        world.stack(key as GateStack, live.parameters, live.outputs, explained.CreationTime.toISOString());
        const projected = world.stacks.get(name);
        if (projected)
          Object.assign(projected, {
            id: explained.StackId,
            status: live.status,
            ...(live.role ? { role: live.role } : {}),
          });
      }
    };
    const wireInvoke = estate.invokeAt(h.now);
    const applies: { phase: unknown; resume: boolean; plan: unknown }[] = [];
    const head = headGateClient(async (request) => {
      const result = await wireInvoke(request);
      if (request.op === "kube.apply") {
        applies.push({ phase: request.phase, resume: request.resume_only === true, plan: request.plan_sha256 });
        if (
          expireBetweenActs &&
          request.phase === "union" &&
          !lost &&
          z.object({ ok: z.literal(true) }).safeParse(result).success
        ) {
          lost = true;
          throw new TransportError("network", "Lost installer response after union completion");
        }
      }
      return result;
    });
    gate = {
      executor: "gate",
      async send(request) {
        await sync();
        const op = z.object({ op: z.string() }).parse(request).op;
        if (op === "kube.admission" && !calls.includes(op)) expect(world.release.latest(CLUSTER_KEY)).toBeUndefined();
        if (op === "kube.admission" && activeStep === "A05" && !admissions.has(activeStep)) {
          expect(world.release.latest(CLUSTER_KEY)).toBeUndefined();
        }
        if (op === "kube.admission") admissions.add(activeStep);
        calls.push(op);
        const result = await head.send(request);
        if (op === "kube.admission" && result.ok) expect(world.release.latest(CLUSTER_KEY)).toBeDefined();
        return result;
      },
    };
    const check = async (opts: Parameters<typeof h.run>[0], expected: number) => {
      const res = await h.run(opts);
      expect(res.code, `${res.errors}\n${res.text.slice(-1800)}`).toBe(expected);
      return res;
    };
    const review = await check({ eksAccess: true }, 0);
    const networkSha = /setup eks-access --plan-sha ([0-9a-f]{64})/.exec(review.text.replace(/\\\n */g, ""))?.[1];
    if (!networkSha) throw new Error("Missing reviewed network digest");
    await check({ eksAccess: true, sha: networkSha }, 0);
    await check({ eksAccess: true, sha: networkSha }, 0);
    const waiting = await h.run({ tty: true });
    const accessSha =
      /Cluster administrator runs before approval:\s+warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([0-9a-f]{64})/.exec(
        (waiting.text + waiting.errors).replace(/\\\n */g, ""),
      )?.[1];
    if (!accessSha) throw new Error(`Missing cluster approval: ${waiting.errors.slice(-1400)}`);
    await check({ eksAccess: true, sha: accessSha }, 0);
    const first = "ab".repeat(12),
      fresh = "cd".repeat(12);
    const expires = new Date(h.now() + 3600000).toISOString();
    const approval = await check({ tty: true, view: "compact", approve: true, runId: `${first}:plan`, expires }, 74);
    expect(approval.asked.filter((question) => question.startsWith("Approve:"))).toHaveLength(1);
    const sha = readFileSync(join(h.root, `go-${first}.sha`), "utf8").split(" ")[0];
    if (!sha || !/^[0-9a-f]{64}$/.test(sha)) throw new Error("Missing approved plan hash");
    await check({ sha, runId: `${first}:0`, expires }, GO_RESUME_EXIT);
    const run = { sha, installer: true, approvedBootstrap: true as const };
    if (!expireBetweenActs) {
      await check({ ...run, runId: `${first}:0`, expires }, 0);
      expect(h.estate.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("no");
      expect(controllerErrors).toEqual([]);
      expect(h.settleWaits).toHaveLength(10);
      return;
    }
    let clusterId: string | undefined;
    if (crashAfterProposal) {
      const proposed = await h.run({ ...run, runId: `${first}:0`, expires, crashAfterClusterProposal: true });
      expect(proposed.interrupted, `${proposed.errors}\n${proposed.text.slice(-1500)}`).toBe(true);
      expect(h.estate.stacks.get("wardensec-cluster")?.status).toBe("REVIEW_IN_PROGRESS");
      clusterId = h.estate.stackIdOf("wardensec-cluster");
    }
    const a05 = await h.run({ ...run, runId: `${first}:0`, expires, interruptBefore: "A06" });
    expect(a05.interrupted, `${a05.errors}\n${a05.text.slice(-2200)}`).toBe(true);
    expect(calls).toContain("kube.admission");
    expect(h.estate.stacks.get("wardensec-cluster")?.status).toBe("CREATE_COMPLETE");
    if (crashAfterProposal) expect(h.estate.stackIdOf("wardensec-cluster")).toBe(clusterId);
    h.setNow(h.now() + 70 * 60000 + 700);
    h.setSourceTimeOffset(-200);
    const renewed = new Date(Math.floor(h.now() / 1000) * 1000 + 3600000).toISOString();
    await check({ sha, runId: `${fresh}:plan`, expires: renewed }, 74);
    const resumed = { ...run, runId: `${fresh}:0`, expires: renewed };
    // An intervening base replacement must invalidate the recorded source before A06 can use it.
    const base = "wardensec-base";
    const originalId = h.estate.stackUuids.get(base);
    h.beforeApprovedBaseRead(() => h.estate.stackUuids.set(base, "00000000-0000-0000-0000-999999999999"));
    const changed = await h.run(resumed);
    expect(changed.code, changed.errors).toBe(65);
    expect(changed.errors).toContain("The A02 base stack for the approved hub archive bucket could not be verified");
    expect(h.estate.stacks.has("wardensec-hub")).toBe(false);
    if (originalId === undefined) h.estate.stackUuids.delete(base);
    else h.estate.stackUuids.set(base, originalId);
    const interrupted = await h.run(resumed);
    expect(lost, `${interrupted.errors}\n${interrupted.text.slice(-2200)}`).toBe(true);
    expect(interrupted.code).not.toBe(0);
    const journal = () =>
      z
        .array(
          z.object({
            event: z.string(),
            act_id: z.string(),
            status: z.string().optional(),
            plan_sha256: z.string().optional(),
            kube_plan_sha256: z.string().optional(),
          }),
        )
        .parse(
          h
            .journal()
            .trim()
            .split("\n")
            .map((line) => JSON.parse(line)),
        );
    const started = journal()
      .filter((line) => line.status === "chart-started")
      .at(-1);
    expect(started).toMatchObject({ event: "approved", act_id: "A11", plan_sha256: sha });
    await check(resumed, 0);
    expect(applies).toEqual([
      { phase: "union", resume: false, plan: started?.kube_plan_sha256 },
      { phase: "union", resume: true, plan: started?.kube_plan_sha256 },
      { phase: "narrow", resume: false, plan: started?.kube_plan_sha256 },
    ]);
    expect(
      journal()
        .filter((line) => line.status === "chart-finished")
        .at(-1),
    ).toMatchObject({
      event: "executed",
      act_id: "A11",
      plan_sha256: sha,
      kube_plan_sha256: started?.kube_plan_sha256,
    });
    expect(
      journal().filter((line) => line.act_id === "-" && line.status === "go" && line.event === "approved"),
    ).toHaveLength(1);
    for (const step of ["A05", "A06", "A06c", "A07", "A08", "A10", "A10b", "A11", "A11 close"]) {
      expect(admissions.has(step), `Admission read for ${step}; observed ${[...admissions].join(", ")}`).toBe(true);
    }
    expect(h.settleWaits).toHaveLength(crashAfterProposal ? 11 : 10);
    expect(controllerErrors).toEqual([]);
    expect(h.estate.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("no");
  } finally {
    h.restore();
  }
}
