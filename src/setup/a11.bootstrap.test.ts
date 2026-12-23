import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import type { HttpRequest } from "../awslite/http.js";
import { seedEmbeddedAccess } from "../gate/__fixtures__/embedded-access.js";
import {
  ACCOUNT,
  ENV,
  HeadWorld,
  headRelease,
  INSTALL,
  REGION,
  startingValues,
} from "../gate/__fixtures__/head-world.js";
import { invokeGate } from "../gate/handler.js";
import { FakeCluster } from "../gate/kube/__fixtures__/apiserver-defaults.js";
import { apiServerTransport } from "../gate/kube/__fixtures__/apiserver-http.js";
import { rolloutController, rolloutListReply } from "../gate/kube/__fixtures__/rollout-controller.js";
import { kubePlanKey } from "../gate/kube/hands.js";
import { cacheRepositoryOf } from "../gate/pullthrough.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { valuesForRender } from "../install/__fixtures__/value-env.js";
import { AwsCallError } from "../install/aws-call.js";
import { GRANT_PROPAGATION_MS, WINDOW_CLOSURE_SETTLEMENT_MS } from "../install/deploy-window.js";
import { declaredImages, setGenerationLiteral } from "../install/kube/admission-generations.js";
import type { KubeObject } from "../install/kube/client.js";
import { CLUSTER_KEY, parseClusterRecord } from "../install/kube/cluster-record.js";
import {
  ESO_PODS_COMMAND,
  esoNotReconcilingSentence,
  LBC_PODS_COMMAND,
  SETTLE_WAIT_MS,
} from "../install/kube/controllers.js";
import { EXTERNAL_SECRETS } from "../install/kube/prerequisites.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { installImageRepositoryUri } from "../release/image-source.js";
import { closeScenarios } from "../testing/__fixtures__/bootstrap-close-rows.js";
import { BootstrapEstate } from "../testing/__fixtures__/fake-estate.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { approvedBootstrapClose, bootstrapRoleClose } from "./__fixtures__/bootstrap-close.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import {
  a11AppliedLines,
  a11PlanLines,
  a11RefusalLines,
  bootstrapHeldAfterGenesis,
  chartReleaseBefore,
  closeBootstrap,
  closeBootstrapLines,
  closeChangeLines,
  ROLLOUT_WAIT_MS,
  runA11,
} from "./a11.js";
import {
  type GateClient,
  type GateResponse,
  type HeadKubePlanView,
  headGateClient,
  type Ledger,
  transportFor,
} from "./gate-client.js";
import { CLOSE, runGo } from "./go.js";
import { cleanGoLog, goLog } from "./go-output.js";

// (wiring audit 2 B4 and B9; builder decisions): act A11 before genesis, over the gate's real handler on the fake
// estate whose installer boundary is modelled (every CloudFormation write the installer signs is denied, and the
// installer has no route to the cluster at all). The gate renders the verified release's chart with its own reads, its
// hands (the same handler, as wardensec-gate-kube) dry-run and apply it to an API server over HTTP, union then narrow;
// then setup closes the bootstrap window with GateBootstrap=no through the gate's own plan.

it("describes the bootstrap close as an install service control on both hostings and rejects misleading shipped copy", () => {
  const misleading =
    /remove(?:s|d)? (?:the )?temporary permissions|has given up its first-install permissions|takes back the grants it held only to start|scheduled check closes it|sweep set GateBootstrap=no and closed the install window|reverts on its own|bootstrap-only\s+(?:(?:GateRole|IAM)\s+)*condition|(?:aws|iam):(?:Principal|Resource|Request)Tag\/wardensec:gate-bootstrap/i;
  const findings = ["src", "docs", "infra", "runbooks"].flatMap((root) =>
    readdirSync(root, { recursive: true, encoding: "utf8" })
      .filter(
        (path) => /\.(?:ts|md|yaml|json)$/.test(path) && !path.endsWith(".test.ts") && !path.includes("__fixtures__"),
      )
      .filter((path) => misleading.test(readFileSync(join(root, path), "utf8")))
      .map((path) => join(root, path)),
  );
  expect(findings).toEqual([]);
  for (const hosting of ["eks", "ecs"] as const) {
    const text = closeChangeLines([], hosting).join(" ");
    expect(text).toContain("sets GateBootstrap=no");
    expect(text).toContain("tag on GateRole");
    expect(text).toContain("The install service uses this marker to refuse unsigned bootstrap operations");
    expect(text).toContain("GateRole’s attached policy statements stay in place.");
  }
});

const HOUR = 3_600_000;
const CREATED = new Date("2026-10-05T10:00:00Z").getTime();
type O = Record<string, unknown>;

const EDGE_LINE = JSON.stringify(valuesForRender)
  .replaceAll("eu-central-1", REGION)
  .replaceAll("111111111111", ACCOUNT)
  .replaceAll("abcdefgh", INSTALL)
  .replace("targetgroup/wardensec-edge-con/", `targetgroup/wardensec-edge-con-${INSTALL}/`);

/** Which cluster controllers act on what the gate applies: both running (the default), or none. */
type Controllers = "running" | "none";

/** The estate after A10: every first-install stack applied by the gate, with the outputs CloudFormation reports. */
/**
 * A lost handoff leaves the union's content-addressed ConfigMaps unrecorded; they are never adopted. The cluster
 * administrator runs each printed UID-conditional delete (the UID checked first), then A11 runs again.
 */
async function afterConfigDeletes(
  cluster: { live: Map<string, { metadata?: unknown }> },
  run: () => ReturnType<typeof runA11>,
): ReturnType<typeof runA11> {
  for (let attempt = 0; attempt < 8; attempt++) {
    const out = await run();
    const detail = out.state === "refused" ? String((out as { detail?: unknown }).detail ?? "") : "";
    const held =
      /ConfigMap wardensec\/(\S+) \(fingerprint [0-9a-f]+\) \(UID ([0-9a-f-]+)\) has unfinished creation/.exec(detail);
    const key = held ? `ConfigMap/wardensec/${held[1]}` : "";
    if (!held || (cluster.live.get(key)?.metadata as { uid?: string } | undefined)?.uid !== held[2]) return out;
    cluster.live.delete(key);
  }
  return run();
}

function estate(controllers: Controllers = "running", world?: HeadWorld) {
  const e = new BootstrapEstate(CREATED, world);
  const w = e.world;
  // The embedded close removes the signed recovery grants and closes the role marker.
  w.changesOf.set("wardensec-gate", [bootstrapRoleClose()]);
  w.live("gate").AuthorityBucket = ENV.AUTHORITY_BUCKET;
  (w.stacks.get("wardensec-base") as { outputs: Record<string, string> }).outputs = { InstallId: INSTALL };
  (w.stacks.get("wardensec-gate") as { outputs: Record<string, string> }).outputs = {
    ImageCacheRepositoryUri: cacheRepositoryOf(ENV.CLUSTER_ARN) as string,
  };
  w.stack("cluster", startingValues("cluster"), { NodeGroupName: "wardensec" });
  w.stack("hub", startingValues("hub", { ProxiedRegions: REGION }), {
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
  w.stack("edge", startingValues("edge"), { ValuesForRender: EDGE_LINE });
  w.stack("address", startingValues("address"));

  const cluster = new FakeCluster();
  // The administrator knows the prefix before A02. A11 obtains the suffix only from the edge output.
  seedEmbeddedAccess(w, cluster);
  const rollout = rolloutController(cluster);
  const apiServer = apiServerTransport(cluster, (object) => {
    if (controllers !== "running" || object.kind !== "Deployment") return;
    const metadata = object.metadata as O;
    const held = cluster.rollouts.get(`Deployment/wardensec/${metadata.name}`);
    rollout.observe(object);
    if (held !== undefined) {
      metadata.generation = 1;
      object.status = held;
    }
  });
  let afterRequest: ((req: HttpRequest) => void) | undefined;
  cluster.controllers = controllers;
  cluster.live.set("Service/default/kubernetes", {
    apiVersion: "v1",
    kind: "Service",
    metadata: { name: "kubernetes", namespace: "default" },
    spec: { clusterIP: "172.20.0.1" },
  });
  cluster.slice = {
    apiVersion: "discovery.k8s.io/v1",
    kind: "EndpointSlice",
    metadata: { name: "kubernetes", namespace: "default", labels: { "kubernetes.io/service-name": "kubernetes" } },
    addressType: "IPv4",
    endpoints: [{ addresses: ["10.0.1.10"] }, { addresses: ["10.0.2.10"] }],
  };
  let now = CREATED + 2 * HOUR;
  const at = () => now;
  w.functions.set("wardensec-gate-kube", (payload) =>
    invokeGate(
      payload,
      {
        functionName: "wardensec-gate-kube",
        invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-kube:live`,
        getRemainingTimeInMillis: () => 890_000,
      },
      ENV,
      {
        transport: w.transport,
        kubeTransport: () => async (req) => {
          const answer = rolloutListReply(req.path.split("/").at(-1) ?? "", rollout, true) ?? (await apiServer(req));
          afterRequest?.(req);
          return answer;
        },
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: at,
        // The hands' settle wait spends the estate's clock.
        sleep: (ms: number) => {
          now += ms;
          return Promise.resolve();
        },
      },
    ),
  );
  const gate = () => {
    const t = transportFor("pre_genesis", { aws: e.aws, gate: headGateClient(e.invokeAt(at)) });
    if (t.kind !== "gate" || t.bootstrap !== true) throw new Error("not the bootstrap transport");
    return t.client;
  };
  return {
    e,
    w,
    cluster,
    gate,
    setNow: (t: number) => (now = t),
    afterKubeRequest: (hook?: typeof afterRequest) => {
      afterRequest = hook;
    },
  };
}

/** The release's image as the close holds the images policy to it: its signed index digest. */
const imageOf = (e: BootstrapEstate) => ({ index: e.world.rel.m.image.index });

const clusterRecord = (e: BootstrapEstate) => {
  const held = e.world.release.latest(CLUSTER_KEY);
  return held === undefined || held.kind === "delete_marker" ? null : parseClusterRecord(new Uint8Array(held.body));
};

it.each(["eks", "ecs"] as const)("%s close says what changes and which policies stay", (hosting) => {
  const copy = closeChangeLines([], hosting).join(" ");
  expect(copy).toContain("sets GateBootstrap=no");
  expect(copy).toContain("wardensec:gate-bootstrap tag on GateRole to no");
  expect(copy).toContain("attached policy statements stay in place");
  expect(copy).not.toMatch(/takes back the grants|removes? temporary permissions/i);
});

describe("A11 through the install service's bootstrap window", () => {
  it("deploys the verified release's chart as the install service renders it, and the installer writes nothing", async () => {
    const { e, cluster, gate } = estate();
    const shown: string[] = [];
    const out = await runA11({
      gate: gate(),
      releaseSha256: e.releaseSha256,
      confirm: (plan) => {
        shown.push(plan.values_sha256);
        expect(plan.release_sha256).toBe(e.releaseSha256);
        expect(plan.delivery).toBe("setup");
        expect(plan.objects.some((o) => o.kind === "Deployment" && o.name === "wardensec-console")).toBe(true);
        return Promise.resolve(true);
      },
    });
    expect(out, JSON.stringify(out)).toMatchObject({ state: "applied", controllers: "settled" });
    expect(shown).toHaveLength(1);
    if (out.state === "applied") expect(a11AppliedLines(out)[2]).toMatch(/^Both cluster controllers answered/);
    // What the controllers answered is kept beside the cluster's endpoint, for R11.
    expect(clusterRecord(e)?.controllers).toMatchObject({
      eso: { state: "settled" },
      lbc: { state: "settled" },
      measured_at: new Date(CREATED + 2 * HOUR).toISOString(),
    });
    // The setup asked for the release alone: no value and no object travelled from this workstation.
    expect(e.sent.map((p) => Object.keys(p).sort())).toContainEqual(["index_chain", "op", "release_sha256"]);
    expect(e.sent.filter((p) => p.op === "kube.apply").map((p) => p.phase)).toEqual(["union", "narrow"]);
    // The objects are the gate's render: its derived config.yaml, the console's genesis facts from the verified release
    // and the gate stack's owner address, never the chart's placeholders.
    expect(cluster.calls).toContain("APPLY Namespace//wardensec");
    expect(cluster.live.get("Namespace//wardensec")).toMatchObject({
      metadata: { annotations: { "wardensec.ai/console-target-arn": JSON.parse(EDGE_LINE).tg_console_arn } },
    });
    const config = [...cluster.live.values()].find(
      (o) => o.kind === "ConfigMap" && String((o.metadata as O).name).startsWith("wardensec-config-"),
    );
    const doc = JSON.parse(((config?.data ?? {}) as Record<string, string>)["config.yaml"] as string);
    expect(doc).toMatchObject({ instance_id: INSTALL, state: { bucket: `wardensec-state-${ACCOUNT}-${INSTALL}` } });
    const consoleEnv = JSON.stringify(cluster.live.get("Deployment/wardensec/wardensec-console"));
    expect(consoleEnv).toContain(e.releaseSha256);
    expect(consoleEnv).toContain(ENV.OWNER_EMAIL);
    expect(consoleEnv).not.toContain("owner@example.invalid");
    // The boundary held: nothing the installer signed wrote a stack.
    expect(e.installerDenied).toEqual([]);
    expect(e.world.requests.filter((r) => (r.headers.authorization ?? "").includes("ASIAINSTALLER"))).toEqual([]);
  });

  it("syncs all ExternalSecrets before any optional setting is configured", async () => {
    const { e, gate, cluster } = estate();
    expect(await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "applied",
    });
    const secrets = [...cluster.live.values()].filter((object) => object.kind === "ExternalSecret");
    expect(secrets).toHaveLength(3);
    for (const secret of secrets) {
      expect(secret.status).toMatchObject({
        conditions: [{ type: "Ready", status: "True", reason: "SecretSynced" }],
      });
    }
  });

  it("keeps an absent provider version visible as an ExternalSecret sync error", async () => {
    const { e, gate, cluster } = estate();
    cluster.emptySecrets.add(`wardensec/${INSTALL}/push-staged`);
    const out = await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true });
    expect(out).toMatchObject({ state: "refused", code: "GATE_KUBE_ESO_NOT_READY" });
    expect(cluster.live.get("ExternalSecret/wardensec/wardensec-push-staged")?.status).toMatchObject({
      conditions: [{ type: "Ready", status: "False", reason: "SecretSyncedError" }],
    });
  });

  it("keeps the bootstrap lease when the executor disconnects and continues its apply", async () => {
    const { e, w, gate, cluster, setNow } = estate();
    const name = "wardensec-gate-kube";
    const original = w.functions.get(name);
    if (original === undefined) throw new Error("no executor");
    let resume: (() => void) | undefined;
    const paused = new Promise<void>((resolve) => {
      resume = resolve;
    });
    let detached: Promise<unknown> | undefined;
    let applies = 0;
    w.functions.set(name, (payload) => {
      if ((payload as O).op === "apply" && applies++ === 0) {
        setNow(CREATED + 2 * HOUR + 14 * 60_000);
        detached = paused.then(() => original(payload));
        return Promise.reject(new Error("executor connection broke"));
      }
      return original(payload);
    });
    const a11 = { gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true };
    try {
      const lost = await runA11(a11);
      setNow(CREATED + 2 * HOUR + 16 * 60_000);
      const retry = await runA11(a11);
      expect(applies).toBe(1);
      expect(retry).toMatchObject({ state: "refused", code: "GATE_DEPLOY_WINDOW_BUSY" });
      expect(lost.state === "refused" && a11RefusalLines(lost, "c").join("\n")).toContain("Wait until");
    } finally {
      resume?.();
      await detached;
    }
    expect(cluster.calls).toContain("APPLY Namespace//wardensec");
    setNow(CREATED + 2 * HOUR + 26 * 60_000);
    expect(await afterConfigDeletes(cluster, () => runA11(a11))).toMatchObject({ state: "applied" });
  });

  // the narrow takes the old release out of the images policy, so it waits for the console's rollout and says why
  // when the rollout stopped, instead of leaving R11 to wait on a console that never finishes.
  const CONSOLE = "Deployment/wardensec/wardensec-console";
  const rolling = {
    observedGeneration: 1,
    replicas: 2,
    updatedReplicas: 1,
    availableReplicas: 2,
    unavailableReplicas: 0,
    conditions: [
      { type: "Available", status: "True", reason: "MinimumReplicasAvailable" },
      { type: "Progressing", status: "True", reason: "ReplicaSetUpdated" },
    ],
  };
  const stalled = {
    ...rolling,
    conditions: [
      { type: "Available", status: "True", reason: "MinimumReplicasAvailable" },
      { type: "Progressing", status: "False", reason: "ProgressDeadlineExceeded" },
    ],
  };
  const ownedRollout = async () => {
    const w = new HeadWorld(headRelease({ minLauncher: 3 }));
    const setup = estate("running", w);
    const { cluster, e, gate } = setup;
    const planSha = "e".repeat(64);
    const release = e.releaseSha256;
    // A plan request writes the cluster endpoint before checking the image store.
    await gate().send({ op: "kube.plan", release_sha256: release, index_chain: [] });
    w.putBytes(w.release, kubePlanKey(planSha), Buffer.from(JSON.stringify({ plan: { release_sha256: release } })));
    cluster.live.set(CONSOLE, {
      kind: "Deployment",
      apiVersion: "apps/v1",
      metadata: {
        name: "wardensec-console",
        namespace: "wardensec",
        uid: "deployment",
        generation: 2,
        resourceVersion: "10",
      },
      spec: {
        replicas: 2,
        template: {
          spec: {
            serviceAccountName: "wardensec-console",
            containers: [
              { name: "console", image: `${installImageRepositoryUri(ACCOUNT, REGION, INSTALL)}@${imageOf(e).index}` },
            ],
          },
        },
      },
      status: stalled,
    });
    return {
      ...setup,
      narrow: () => gate().send({ op: "kube.apply", plan_sha256: planSha, phase: "narrow" }),
    };
  };

  it("stops on Progressing=False even when the install-owned Deployment generation is unobserved", async () => {
    const { narrow, w } = await ownedRollout();
    expect(await narrow()).toMatchObject({
      ok: false,
      code: "GATE_KUBE_ROLLOUT_STALLED",
      detail: expect.stringContaining("Progressing=False (ProgressDeadlineExceeded)"),
    });
    const payloads = w.requests.filter((r) => r.path.endsWith("/wardensec-gate-kube/invocations"));
    expect(payloads.map((r) => JSON.parse(r.body.toString()).op)).toEqual(["read"]);
  });

  it("polls a temporarily unreadable install-owned Deployment through the head", async () => {
    const { narrow, afterKubeRequest } = await ownedRollout();
    afterKubeRequest((req) => {
      if (req.method === "GET" && req.path.endsWith("/deployments/wardensec-console")) {
        afterKubeRequest();
        throw new Error("Deployment not readable this time");
      }
    });
    expect(await narrow()).toMatchObject({
      ok: false,
      code: "GATE_KUBE_ROLLOUT_PENDING",
      detail: expect.stringContaining("the console Deployment could not be read"),
    });
    expect(await narrow()).toMatchObject({ ok: false, code: "GATE_KUBE_ROLLOUT_STALLED" });
  });

  const imagesPolicyLists = (cluster: ReturnType<typeof estate>["cluster"]) => {
    const p = cluster.live.get("ValidatingAdmissionPolicy//wardensec-images") as O;
    return declaredImages(p.spec)?.["wardensec-console"];
  };

  it("refuses with the Deployment's reason when the console rollout stalls, and leaves both releases admitted", async () => {
    const { e, gate, cluster } = estate();
    cluster.rollouts.set(CONSOLE, stalled);
    const out = await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true });
    expect(out).toMatchObject({ state: "refused", code: "GATE_KUBE_ROLLOUT_STALLED" });
    const detail = (out as { detail: string }).detail;
    expect(detail).toContain("console rollout stalled");
    expect(detail).toContain("Progressing=False (ProgressDeadlineExceeded)");
    expect(detail).toContain("1 of 2 replicas updated");
    expect(detail).toContain("kubectl -n wardensec get events");
    expect(e.sent.filter((p) => p.op === "kube.apply").map((p) => p.phase)).toEqual(["union", "narrow"]);
    const lines = a11RefusalLines(out as Extract<typeof out, { state: "refused" }>, "c").join("\n");
    expect(lines).toContain("A11 did not confirm the images policy was narrowed.");
    expect(lines).not.toContain("Nothing further was applied");
  });

  it("holds the narrow for a stalled egress rollout too", async () => {
    const { e, gate, cluster } = estate();
    cluster.rollouts.set("Deployment/wardensec/wardensec-egress", stalled);
    const out = await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true });
    expect(out).toMatchObject({ state: "refused", code: "GATE_KUBE_ROLLOUT_STALLED" });
    expect((out as { detail: string }).detail).toContain("egress rollout stalled");
  });

  it("asks for the narrow again while the console rolls, and narrows once it has finished", async () => {
    const { e, gate, cluster } = estate();
    cluster.rollouts.set(CONSOLE, rolling);
    let at = 0;
    const slept: number[] = [];
    const out = await runA11({
      gate: gate(),
      releaseSha256: e.releaseSha256,
      confirm: async () => true,
      now: () => at,
      sleep: (ms) => {
        slept.push(ms);
        at += ms;
        if (slept.length === 3)
          (cluster.live.get(CONSOLE) as O).status = { ...rolling, updatedReplicas: 2, readyReplicas: 2 };
        return Promise.resolve();
      },
    });
    expect(out.state).toBe("applied");
    expect(slept).toEqual([10_000, 10_000, 10_000]);
    expect(e.sent.filter((p) => p.op === "kube.apply").map((p) => p.phase)).toEqual([
      "union",
      "narrow",
      "narrow",
      "narrow",
      "narrow",
    ]);
    expect(imagesPolicyLists(cluster)).toHaveLength(1);
  });

  it("stops with the pending rollout's counts when the wait is spent", async () => {
    const { e, gate, cluster } = estate();
    cluster.rollouts.set(CONSOLE, rolling);
    let at = 0;
    const out = await runA11({
      gate: gate(),
      releaseSha256: e.releaseSha256,
      confirm: async () => true,
      now: () => at,
      sleep: (ms) => {
        at += ms * 6;
        return Promise.resolve();
      },
    });
    expect(out).toMatchObject({ state: "refused", code: "GATE_KUBE_ROLLOUT_PENDING" });
    expect((out as { detail: string }).detail).toContain("1 of 2 replicas updated, 2 available");
    // The wait is over: the stop says how long A11 waited, and never "ask again".
    expect((out as { waitedMs?: number }).waitedMs).toBeGreaterThanOrEqual(ROLLOUT_WAIT_MS);
    const lines = a11RefusalLines(out as Extract<typeof out, { state: "refused" }>, "c").join("\n");
    expect(lines).toMatch(
      /^A11 stopped: GATE_KUBE_ROLLOUT_PENDING: A11 waited 2[0-9] minutes for the rollout, and it is still not finished: the console rollout is not finished: 1 of 2 replicas updated/,
    );
    expect(lines).not.toContain("ask again");
  });

  it("waits two progress deadlines and a minute for a roll that keeps progressing, and names the Deployment that stalled", () => {
    expect(ROLLOUT_WAIT_MS).toBe(2 * 600_000 + 60_000);
    const egress = a11RefusalLines(
      {
        state: "refused",
        code: "GATE_KUBE_ROLLOUT_STALLED",
        detail: "the egress rollout stalled: Progressing=False (X); 1 of 2",
        stage: "narrow",
        applied: 9,
      },
      "c",
    );
    expect(egress.join("\n")).toContain("It is safe to rerun setup once the rollout is healthy");
    expect(egress.join("\n")).not.toContain("console");
  });

  it("says the controllers were not measured when its apply left their objects as they were", () => {
    const out = {
      state: "applied",
      plan_sha256: "a".repeat(64),
      objects: 3,
      policyWrites: 0,
      controllers: "unmeasured",
    } as const;
    expect(a11AppliedLines(out)[2]).toBe(
      "The install service did not measure whether both cluster controllers still act on Warden's objects: its apply left the SecretStore, ExternalSecrets or TargetGroupBinding as they were, so their status is from an earlier apply.",
    );
  });

  it("closes the bootstrap window with GateBootstrap=no once R11 answers, and the install service deploys no more", async () => {
    const { e, gate } = estate();
    const applied = await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true });
    expect(applied.state).toBe("applied");
    const rows: string[] = [];
    const closed = await closeBootstrap({
      ...approvedBootstrapClose(e),
      gate: gate(),
      releaseSha256: e.releaseSha256,
      image: imageOf(e),
      confirm: (r) => {
        rows.push(...r.map((x) => `${x.action} ${x.logicalId}`));
        return Promise.resolve(true);
      },
      sleep: () => Promise.resolve(),
    });
    expect(closed, JSON.stringify(closed)).toEqual({ state: "closed" });
    expect(e.world.live("gate").GateBootstrap).toBe("no");
    expect(e.installerDenied).toEqual([]);
    expect(await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "refused",
      code: "GATE_BOOTSTRAP_CLOSED",
    });
  });

  it("reports intact GateRole detail refusal before journal settlement and still closes the window", async () => {
    const { e, gate } = estate();
    const client = gate();
    expect(await runA11({ gate: client, releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "applied",
    });
    const window = new WindowWorld(ACCOUNT);
    const started = window.nowMs;
    const port = window.port();
    const events: string[] = [];
    const original = approvedBootstrapClose(e, true, "changed boundary", window);
    const initial = original.initial;
    assert(initial);
    const confirm = vi.fn(async () => true);
    const result = await runGo(
      {
        catalogue: {
          release: "v1.4.2",
          sha256: e.releaseSha256,
          acts: [],
          templates: new Map(),
          parameters: new Map(),
          typed: new Map(),
          fixed: new Map(),
          defaults: new Map(),
          notes: new Map(),
        },
        states: () =>
          Promise.resolve(
            new Map([
              ["A00", "done" as const],
              ["A01", "done" as const],
            ]),
          ),
        progress: {
          begin: vi.fn(),
          done: vi.fn(),
          say(line) {
            events.push(line);
            expect(window.nowMs - started).toBeLessThan(120_000);
          },
        },
        freshLine: () => Promise.resolve("warden setup go"),
        remainingMs: () => null,
        sleep: () => Promise.resolve(),
        delegate: () => Promise.resolve(false),
        say: vi.fn(),
        fail: vi.fn(),
        async apply() {
          const outcome = await closeBootstrap({
            ...original,
            initial: {
              ...initial,
              issue: async (...args) => {
                const ops = await initial.issue(...args);
                return (
                  ops && { ...ops, window: { ...port, recordWrite: vi.fn(), settling: () => events.push("settling") } }
                );
              },
            },
            gate: client,
            releaseSha256: e.releaseSha256,
            image: imageOf(e),
            confirm,
            sleep: (ms) => {
              window.nowMs += ms;
              return Promise.resolve();
            },
          });
          expect(outcome.state).toBe("refused");
          return { code: 1 };
        },
      },
      {
        v: 1,
        account: ACCOUNT,
        region: REGION,
        watch_scope: "this-account",
        organization_id: "",
        release: "v1.4.2",
        release_sha256: e.releaseSha256,
        acts_sha256: e.releaseSha256,
        usd_per_month: 0,
        acts: [
          {
            id: CLOSE,
            title: "Close setup access",
            does: "close",
            committed: { stack: "wardensec-gate" },
            derived: [],
            irreversible: [],
            usd_per_month: 0,
          },
        ],
      },
      () => 0,
    );
    expect(result.state).toBe("stopped");
    expect(events).toEqual([expect.stringMatching(/refused/i), "settling"]);
    expect(window.nowMs - started).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
    expect(confirm).not.toHaveBeenCalled();
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    expect(window.attached.size).toBe(0);
    expect(window.tags.size).toBe(0);
  });

  it.each(closeScenarios)("checks the captured GateRole close through setup (%s)", async (scenario) => {
    const { e, gate } = estate();
    const client = gate();
    expect(await runA11({ gate: client, releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "applied",
    });
    const confirm = vi.fn(async () => true);
    const window = new WindowWorld(ACCOUNT);
    const started = window.nowMs;
    const result = await closeBootstrap({
      ...approvedBootstrapClose(e, true, scenario, window),
      gate: client,
      releaseSha256: e.releaseSha256,
      image: imageOf(e),
      confirm,
      sleep: (ms) => {
        window.nowMs += ms;
        return Promise.resolve();
      },
    });
    expect(window.nowMs - started).toBeLessThan(120_000);
    const accepted = scenario === "tag only";
    // No settle: the only waits are the IAM propagation of the grants each window attached (the plan's, then the
    // apply's when the close is accepted).
    expect(window.nowMs - started).toBe((accepted ? 2 : 1) * GRANT_PROPAGATION_MS);
    expect(result.state, JSON.stringify(result)).toBe(accepted ? "closed" : "refused");
    expect(confirm).toHaveBeenCalledTimes(accepted ? 1 : 0);
    expect(e.world.live("gate").GateBootstrap).toBe(accepted ? "no" : "yes");
  });

  it.each([
    ["AccessDenied", 403, "HTTP 403"],
    ["Throttling", 429, "HTTP 429"],
    ["ValidationError", 400, "HTTP 400"],
    ["Timeout", null, "HTTP status unavailable"],
  ])(
    "keeps bootstrap close unread on DescribeStacks %s and reports only its safe facts",
    async (code, status, fact) => {
      const read = vi
        .fn()
        .mockRejectedValue(
          new AwsCallError("cloudformation", "DescribeStacks", code, status, "private provider detail"),
        );
      const confirm = vi.fn(async () => true);
      const result = await closeBootstrap({
        aws: { call: read },
        gate: null,
        releaseSha256: "1".repeat(64),
        image: { index: "2".repeat(64) },
        confirm,
        sleep: async () => undefined,
      });
      expect(result).toMatchObject({
        state: "unread",
        detail: expect.stringContaining(`cloudformation:DescribeStacks (${fact}, ${code})`),
        window: null,
      });
      expect(JSON.stringify(result)).not.toContain("private provider detail");
      expect(read).toHaveBeenCalledTimes(1);
      expect(confirm).not.toHaveBeenCalled();
    },
  );

  it("can close after the gate timer lapses through a current approved setup session", async () => {
    const { e, gate, setNow } = estate();
    const client = gate();
    expect(await runA11({ gate: client, releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "applied",
    });
    setNow(CREATED + 73 * 3_600_000);
    const result = await closeBootstrap({
      ...approvedBootstrapClose(e),
      gate: client,
      releaseSha256: e.releaseSha256,
      image: imageOf(e),
      confirm: async () => true,
      sleep: () => Promise.resolve(),
    });
    expect(result).toEqual({ state: "closed" });
    expect(e.world.live("gate").GateBootstrap).toBe("no");
  });

  it("closes through the approved setup session and refuses an extra CloudFormation change", async () => {
    const { e, gate } = estate();
    const client = gate();
    expect(
      await runA11({ gate: client, releaseSha256: e.releaseSha256, confirm: () => Promise.resolve(true) }),
    ).toMatchObject({ state: "applied" });
    const url = "https://protected.example.test/templates/gate?versionId=pinned";
    let logicalId = "GateFunction";
    const deploy = vi.fn(() => {
      e.world.live("gate").GateBootstrap = "no";
      return Promise.resolve();
    });
    const close = () =>
      closeBootstrap({
        aws: {
          call: (service, action, input, output, opts) =>
            action === "DescribeChangeSet"
              ? Promise.resolve(
                  output.parse({
                    ChangeSetId: input.ChangeSetName,
                    Parameters: Object.entries({ ...e.world.live("gate"), GateBootstrap: "no" }).map(
                      ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
                    ),
                    Status: "CREATE_COMPLETE",
                    ExecutionStatus: "AVAILABLE",
                    Changes: [
                      {
                        Type: "Resource",
                        ResourceChange: {
                          LogicalResourceId: logicalId,
                          ResourceType: "AWS::IAM::Role",
                          Action: "Modify",
                          Replacement: "False",
                          Scope: ["Properties"],
                          Details: [],
                          BeforeContext: bootstrapRoleClose().before,
                          AfterContext: bootstrapRoleClose().after,
                        },
                      },
                    ],
                  }),
                )
              : e.aws.call(service, action, input, output, opts),
        },
        gate: {
          ...client,
          send: (request) => {
            if (
              request &&
              typeof request === "object" &&
              "op" in request &&
              (request.op === "plan" || request.op === "apply")
            ) {
              throw new Error("Gate should only read");
            }
            return client.send(request);
          },
        },
        initial: {
          region: REGION,
          url,
          verifyInputs: () => Promise.resolve({ stackId: "gate-id" }),
          issue: (name) =>
            Promise.resolve({
              window: new WindowWorld(ACCOUNT).port(),
              residual: "approved setup",
              createChangeSet: (input) => {
                expect(input.TemplateURL).toBe(url);
                expect(input.Parameters).toContainEqual({ ParameterKey: "GateBootstrap", ParameterValue: "no" });
                return Promise.resolve({
                  id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/${name}/00000000-0000-0000-0000-000000000001`,
                  stackId: "gate-id",
                });
              },
              executeChangeSet: deploy,
              deleteChangeSet: () => Promise.resolve(),
            }),
        },
        releaseSha256: e.releaseSha256,
        image: imageOf(e),
        confirm: () => Promise.resolve(true),
        sleep: () => Promise.resolve(),
      });
    expect(await close()).toMatchObject({ state: "refused" });
    expect(deploy).not.toHaveBeenCalled();
    logicalId = "GateRole";
    expect(await close()).toEqual({ state: "closed" });
    expect(deploy).toHaveBeenCalledTimes(1);
  });

  it("keeps the bootstrap window open after external policy drift and closes it after a fresh approval", async () => {
    const { e, gate, cluster } = estate();
    expect((await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).state).toBe(
      "applied",
    );
    const POLICY = "ValidatingAdmissionPolicy//wardensec-images";
    const policy = cluster.live.get(POLICY) as O;
    const lists = () => declaredImages(policy.spec);
    const approved = structuredClone(policy.spec);
    const widened = lists();
    const ours = widened?.["wardensec-console"]?.[0];
    if (!ours || !widened?.["wardensec-console"]) throw new Error("missing console pins");
    const older = ours.replace(/@sha256:[0-9a-f]{64}$/, `@sha256:${"9".repeat(64)}`);
    widened["wardensec-console"].push(older);
    setGenerationLiteral(policy.spec, { [e.releaseSha256]: widened });
    const read = await gate().send({ op: "kube.admission" });
    expect(read).toMatchObject({ ok: true, op: "kube.admission", images: { read: true, policy: "foreign" } });
    const close = () =>
      closeBootstrap({
        ...approvedBootstrapClose(e),
        now: () => CREATED,
        gate: gate(),
        releaseSha256: e.releaseSha256,
        image: imageOf(e),
        confirm: () => Promise.resolve(true),
        sleep: () => Promise.resolve(),
      });
    // The narrow never ran over this state: the window stays open, and nothing was planned.
    const never = await close();
    expect(never).toMatchObject({
      state: "not_narrowed",
      detail: expect.stringContaining("different validation rules"),
    });
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    expect(e.sent.some((p) => p.op === "plan")).toBe(false);
    const said = closeBootstrapLines(never).join("\n");
    expect(said).toMatch(/^\nFAILED: the bootstrap window was not closed, because A11 is not finished: /);
    expect(said).toContain("Rerun setup once the pods are ready");
    expect(said).not.toContain("remains open");
    // A11 cannot repair an administrator-owned object. Restore the reviewed bytes before retrying.
    expect((await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).state).toBe(
      "refused",
    );
    policy.spec = approved;
    expect(
      (
        await afterConfigDeletes(cluster, () =>
          runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true }),
        )
      ).state,
    ).toBe("applied");
    expect(lists()?.["wardensec-console"]).toEqual([ours]);
    expect(await close()).toEqual({ state: "closed" });
    expect(e.world.live("gate").GateBootstrap).toBe("no");
    expect(e.installerDenied).toEqual([]);
  });

  it("refuses the close if the policy widens during confirmation", async () => {
    const { e, gate, cluster, setNow } = estate();
    const release = e.releaseSha256;
    expect((await runA11({ gate: gate(), releaseSha256: release, confirm: async () => true })).state).toBe("applied");
    const out = await closeBootstrap({
      ...approvedBootstrapClose(e),
      gate: gate(),
      releaseSha256: release,
      image: imageOf(e),
      confirm: () => {
        const policy = cluster.live.get("ValidatingAdmissionPolicy//wardensec-images") as O;
        const refs = declaredImages(policy.spec);
        if (!refs) throw new Error("missing image generation");
        const current = refs["wardensec-console"]?.[0];
        if (current === undefined) throw new Error("the console's image list is empty");
        const other = current.replace(/@sha256:[0-9a-f]{64}$/, `@sha256:${"9".repeat(64)}`);
        refs["wardensec-console"] = [current, other];
        setGenerationLiteral(policy.spec, { [release]: refs });
        return Promise.resolve(true);
      },
      sleep: () => Promise.resolve(),
    });
    expect(out).toMatchObject({
      state: "not_narrowed",
      detail: expect.stringContaining("different validation rules"),
    });
    expect(e.world.live("gate").GateBootstrap).toBe("yes");

    setNow(CREATED + 73 * HOUR);
    e.world.changesOf.set("wardensec-gate", [bootstrapRoleClose()]);
    expect(await e.invokeAt(() => CREATED + 73 * HOUR)({ op: "sweep" })).toMatchObject({
      ok: true,
      reverts: [],
      issues: [],
    });
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    // The readback also checks drift if the narrow was applied through the approved setup session.
    e.world.live("gate").GateBootstrap = "no";
    const closed = await closeBootstrap({
      ...approvedBootstrapClose(e),
      gate: gate(),
      releaseSha256: release,
      image: imageOf(e),
      confirm: () => {
        throw new Error("a closed window needs no confirmation");
      },
      sleep: () => Promise.resolve(),
    });
    expect(closed).toMatchObject({
      state: "closed_unverified",
      detail: expect.stringContaining("different validation rules"),
    });
    expect(closeBootstrapLines(closed).join("\n")).toContain("warden uninstall and start again from A02");
  });

  it("checks the policy and binding as rendered, including the namespace match and the guard", async () => {
    const { e, gate, cluster } = estate();
    expect((await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).state).toBe(
      "applied",
    );
    const policy = "ValidatingAdmissionPolicy//wardensec-images";
    const binding = "ValidatingAdmissionPolicyBinding//wardensec-images";
    const guard = "ValidatingAdmissionPolicy//wardensec-guard";
    const changeSpec = (key: string, field: string, value: unknown) => (o: KubeObject) => {
      cluster.live.set(key, { ...o, spec: { ...(o.spec as O), [field]: value } });
    };
    const cases = [
      [binding, () => cluster.live.delete(binding), "binding is missing"],
      [binding, changeSpec(binding, "validationActions", ["Audit"]), "Deny action"],
      [binding, changeSpec(binding, "policyName", "another-policy"), "points to a different policy"],
      [
        binding,
        changeSpec(binding, "matchResources", { namespaceSelector: { matchLabels: { other: "yes" } } }),
        "binding has a different scope",
      ],
      [policy, changeSpec(policy, "validations", [{ expression: "true" }]), "different validation rules"],
      [policy, changeSpec(policy, "failurePolicy", "Ignore"), "different failure handling"],
      [policy, changeSpec(policy, "matchConstraints", {}), "different match rules or scope"],
      [guard, () => cluster.live.delete(guard), "guard policy is missing"],
    ] as const;
    const read = () => gate().send({ op: "kube.admission" });
    const rendered = cluster.live.get(policy) as KubeObject;
    const constraints = (rendered.spec as O).matchConstraints as O;
    changeSpec(policy, "matchConstraints", {
      ...constraints,
      objectSelector: {},
      matchPolicy: "Equivalent",
      resourceRules: constraints.resourceRules,
    })(rendered);
    expect(await read()).toMatchObject({ ok: true, images: { read: true, policy: "present" } });
    cluster.live.set(policy, rendered);
    for (const [key, mutate, detail] of cases) {
      const original = cluster.live.get(key) as KubeObject;
      mutate(original);
      expect(await read()).toMatchObject({
        ok: true,
        images: { read: true, policy: "foreign", detail: expect.stringContaining(detail) },
      });
      cluster.live.set(key, original);
    }
  });

  it("tells the truth when the operator declines the close: the install service window stays open, nothing closes by itself", async () => {
    const { e, gate } = estate();
    expect((await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).state).toBe(
      "applied",
    );
    const out = await closeBootstrap({
      ...approvedBootstrapClose(e),
      gate: gate(),
      releaseSha256: e.releaseSha256,
      image: imageOf(e),
      confirm: () => Promise.resolve(false),
      sleep: () => Promise.resolve(),
    });
    expect(out).toMatchObject({ state: "not_executed" });
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    const said = closeBootstrapLines(out).join("\n");
    expect(said).not.toContain("remains open");
    expect(said).toContain("Run warden setup go to close the stack with an approved setup session");
    expect(said).toContain("Approve a fresh plan if the approval expired");
    expect(said).not.toMatch(/by itself/);
  });

  it("refuses a close after the approval window until setup has a fresh approved session", async () => {
    const { e, gate, setNow } = estate();
    expect((await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).state).toBe(
      "applied",
    );
    setNow(CREATED + 73 * HOUR);
    e.world.changesOf.set("wardensec-gate", [bootstrapRoleClose()]);
    const out = await closeBootstrap({
      ...approvedBootstrapClose(e, false),
      now: () => CREATED + 73 * HOUR,
      gate: gate(),
      releaseSha256: e.releaseSha256,
      image: imageOf(e),
      confirm: () => Promise.resolve(true),
      sleep: () => Promise.resolve(),
    });
    expect(out).toMatchObject({
      state: "refused",
      detail: expect.stringContaining("approved setup session could not be issued"),
    });
    expect(e.world.live("gate").GateBootstrap).toBe("yes");
    expect(e.installerDenied).toEqual([]);
    const lines = closeBootstrapLines(out);
    expect(lines[1]).toMatch(/^FAILED: /);
    expect(lines.join("\n")).toContain(
      `The 72-hour install window expired at ${new Date(CREATED + 72 * HOUR).toISOString()}`,
    );
    expect(lines.join("\n")).toContain("The stack marker still reads yes");
    expect(lines.join("\n")).toContain("Run warden setup go to close the stack with an approved setup session");
    expect(lines.join("\n")).not.toContain("remains open");
  });

  it("after the first signature, an install service stack still at GateBootstrap=yes is reported as a failure, and at no as nothing", async () => {
    const { e } = estate();
    const held = await bootstrapHeldAfterGenesis(e.aws);
    expect(held[1]).toMatch(/^FAILED: .*GateBootstrap=yes/);
    expect(held.join("\n")).toContain("upgrade --to <release>");
    e.world.live("gate").GateBootstrap = "no";
    expect(await bootstrapHeldAfterGenesis(e.aws)).toEqual([]);
  });

  it("refuses after the window has passed, and plans nothing", async () => {
    const { e, gate, setNow, cluster } = estate();
    setNow(CREATED + 73 * HOUR);
    expect(await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "refused",
      code: "GATE_BOOTSTRAP_CLOSED",
    });
    expect(cluster.calls).toEqual([]);
  });

  it("refuses a release whose gate zip the install service does not run", async () => {
    const { e, gate } = estate();
    e.world.live("gate").GateZipSha256 = "7".repeat(64);
    expect(await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true })).toMatchObject({
      state: "refused",
      code: "GATE_OP_UNAVAILABLE",
    });
  });

  it("applies nothing when the operator does not type A11", async () => {
    const { e, gate, cluster } = estate();
    expect(await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => false })).toEqual({
      state: "not_executed",
    });
    expect(cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
  });

  const rejected = "Deployment/wardensec/wardensec-console";
  const upstreamReason = "SyntheticCredentialMarker";
  const upstreamMessage = "Authorization: Bearer fixture-value-not-a-credential";
  const retry = "  warden setup";
  const ready = "It is safe to rerun setup";
  const report = (out: Awaited<ReturnType<typeof runA11>>) =>
    out.state === "refused" ? a11RefusalLines(out, "demo-eks") : [];

  it("reports an admission refusal during planning and retries from a fresh plan", async () => {
    const { e, gate, cluster } = estate();
    const namespace = "Namespace//wardensec";
    cluster.refusals.set(namespace, {
      ok: false,
      why: "refused",
      status: 403,
      reason: upstreamReason,
      fenced: `admission webhook "policy.example.test" denied the request: ${upstreamMessage}`,
    });
    const a11 = { gate: gate(), releaseSha256: e.releaseSha256 };
    const out = await runA11({
      ...a11,
      confirm: () => Promise.reject(new Error("a refused plan must never be approved")),
    });
    const lines = report(out);
    expect(lines[0]).toContain("dry run of Namespace wardensec: an admission webhook refused the object");
    expect(lines[1]).toBe("A11 stopped at planning. Nothing was applied.");
    expect(lines.at(-2)).toContain(ready);
    expect(lines.at(-1)).toBe(retry);
    expect(lines.join("\n")).not.toContain(upstreamReason);
    expect(lines.join("\n")).not.toContain(upstreamMessage);
    expect(cluster.calls.some((call) => call.startsWith("APPLY "))).toBe(false);
    cluster.refusals.delete(namespace);
    expect(await runA11({ ...a11, confirm: async () => true })).toMatchObject({ state: "applied" });
  });

  function storedCreate(request: HttpRequest, collection: string, name: string): boolean {
    if (
      request.method !== "POST" ||
      !request.path.endsWith(`/${collection}`) ||
      request.queryString?.includes("dryRun=All")
    )
      return false;
    const body = JSON.parse(request.body.toString("utf8")) as { metadata?: { name?: string } };
    return body.metadata?.name === name;
  }

  it("keeps upstream canaries out of setup output, both gate logs and the controller run record", async () => {
    const { e, gate, cluster, afterKubeRequest } = estate();
    const logs: string[] = [];
    const stdout = lineStdout.write;
    lineStdout.write = (line) => void logs.push(line);
    const journalKey = "SecretStore/wardensec/wardensec-sm";
    const terminal: string[] = [];
    const manager = `sk-${"examplefixture".repeat(2)}`;
    try {
      afterKubeRequest((request) => {
        if (storedCreate(request, "secretstores", "wardensec-sm")) {
          const held = cluster.live.get(journalKey);
          if (held === undefined) throw new Error("no SecretStore");
          held.status = {
            conditions: [{ type: "Ready", status: "False", reason: upstreamReason, message: upstreamMessage }],
          };
        }
      });
      const a11 = { gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true };
      const controller = await runA11(a11);
      expect(controller).toMatchObject({
        state: "refused",
        code: "GATE_KUBE_ESO_NOT_READY",
        detail: expect.stringContaining("not Ready (Unknown)"),
      });
      terminal.push(...report(controller));

      const held = cluster.live.get(journalKey);
      if (held === undefined) throw new Error("no controller record source");
      (held.metadata as O).managedFields = [{ manager, operation: "Apply" }];
      const foreign = await runA11(a11);
      expect(foreign).toMatchObject({
        state: "refused",
        code: "GATE_KUBE_FOREIGN_MANAGER",
        detail: expect.stringContaining("[REDACTED:sk_prefix_key]"),
      });
      terminal.push(...report(foreign));

      const close = await closeBootstrap({
        aws: e.aws,
        gate: headGateClient(async () => ({
          ok: true,
          op: "kube.admission",
          policy: "foreign",
          images: [],
          detail: manager,
        })),
        releaseSha256: e.releaseSha256,
        image: imageOf(e),
        confirm: async () => true,
        sleep: () => Promise.resolve(),
      });
      expect(close).toMatchObject({ state: "not_narrowed", detail: "[REDACTED:sk_prefix_key]" });
      terminal.push(...closeBootstrapLines(close));
    } finally {
      lineStdout.write = stdout;
    }
    expect(logs.join("")).toContain('"fn":"head"');
    expect(logs.join("")).toContain('"fn":"kube"');
    expect(clusterRecord(e)?.controllers?.eso).toMatchObject({ state: "not_ready", reason: "Unknown" });
    const record = e.world.release.latest(CLUSTER_KEY);
    expect(record?.kind).toBe("version");
    const recordText = record?.kind === "version" ? Buffer.from(record.body).toString("utf8") : "";
    for (const surface of [logs.join(""), terminal.join("\n"), recordText]) {
      for (const canary of [upstreamReason, upstreamMessage, manager]) expect(surface).not.toContain(canary);
    }
  });

  it.each([
    {
      fault: "schema",
      status: 422,
      message: "Deployment.apps is invalid: spec.template: Invalid value:",
      words: "refused (422 Invalid)",
    },
    {
      fault: "image admission",
      status: 403,
      message: `deployments.apps "example-console" is forbidden: ValidatingAdmissionPolicy 'wardensec-images' with binding 'wardensec-images' denied request:`,
      words: "Warden's images policy refused the workload (403 Forbidden)",
    },
  ])("reports exact partial progress and safely retries a $fault refusal", async ({ status, message, words }) => {
    const { e, gate, cluster } = estate();
    const a11 = { gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true };
    const before = cluster.live.size;
    cluster.applyRefusals.set(rejected, {
      ok: false,
      why: "refused",
      status,
      reason: upstreamReason,
      fenced: `${message} ${upstreamMessage}`,
    });
    const out = await runA11(a11);
    expect(cluster.calls.filter((c) => c === "APPLY Namespace//wardensec")).toHaveLength(1);
    const count = cluster.live.size - before + 1;
    expect(count).toBeGreaterThan(0);
    expect(cluster.live.has(rejected)).toBe(false);
    expect(e.sent.filter((request) => request.op === "kube.apply").map((request) => request.phase)).toEqual(["union"]);
    const lines = report(out);
    expect(lines[1]).toBe(`A11 stopped during the object apply. Apply requests acknowledged: ${count}.`);
    expect(lines[0]).toMatch(/the apply of Deployment wardensec\/wardensec-console \(fingerprint [0-9a-f]{12}\)/);
    expect(lines[0]).toContain(words);
    expect(lines[2]).toBe("A11 did not start narrowing the images policy.");
    expect(lines.at(-2)).toContain(ready);
    expect(lines.at(-1)).toBe(retry);
    expect(lines.join("\n")).not.toContain(upstreamReason);
    expect(lines.join("\n")).not.toContain(upstreamMessage);

    cluster.applyRefusals.delete(rejected);
    expect(
      await afterConfigDeletes(cluster, () =>
        runA11({
          ...a11,
          confirm: (plan) => {
            expect(
              plan.objects.find((object) => object.name === "wardensec-console" && object.kind === "Deployment"),
            ).toMatchObject({ action: "create" });
            expect(plan.objects.find((object) => object.kind === "Namespace")).toMatchObject({ action: "unchanged" });
            return Promise.resolve(true);
          },
        }),
      ),
    ).toMatchObject({ state: "applied" });
  });

  it("reports confirmed progress when the API connection breaks after writing an object and replans from readback", async () => {
    const { e, gate, cluster, afterKubeRequest } = estate();
    const a11 = { gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true };
    const before = cluster.live.size;
    afterKubeRequest((request) => {
      if (storedCreate(request, "deployments", "wardensec-console")) throw new Error(upstreamMessage);
    });
    const gateLines: string[] = [];
    const stdout = lineStdout.write;
    lineStdout.write = (line) => gateLines.push(line);
    const out = await runA11(a11).finally(() => {
      lineStdout.write = stdout;
    });
    expect(cluster.live.has(rejected)).toBe(true);
    // One acknowledged Namespace update and one unconfirmed new Deployment.
    expect(cluster.calls.filter((c) => c === "APPLY Namespace//wardensec")).toHaveLength(1);
    const confirmed = cluster.live.size - before;
    const lines = report(out);
    expect(lines[0]).toMatch(
      /Deployment wardensec\/wardensec-console \(fingerprint [0-9a-f]{12}\) the create request was not confirmed\. Cluster error KUBE_UNAVAILABLE/,
    );
    const fingerprint = /fingerprint ([0-9a-f]{12})/.exec(lines[0] ?? "")?.[1];
    expect(fingerprint).toMatch(/^[0-9a-f]{12}$/);
    const path = join(makeTempDir("wd-a11-refusal-"), "run.log");
    goLog(path, false)(cleanGoLog(lines.join("\n"), [], new Set()));
    expect(readFileSync(path, "utf8")).toContain(`Deployment wardensec/wardensec-console (fingerprint ${fingerprint})`);
    const refusalEvents = gateLines.filter((line) => line.includes('"outcome":"create_write_unconfirmed"'));
    expect(refusalEvents.map((line) => JSON.parse(line) as unknown)).toMatchObject([
      { msg: "install_gate.kube_ownership", object: fingerprint, attempt: 1, outcome: "create_write_unconfirmed" },
    ]);
    expect(refusalEvents.join("")).not.toContain("wardensec-console");
    expect(lines[1]).toBe(`A11 stopped during the object apply. Apply requests acknowledged: ${confirmed}.`);
    expect(lines[2]).toBe("The result of the last apply request is unknown.");
    expect(lines[3]).toBe("A11 did not start narrowing the images policy.");
    expect(lines.at(-2)).toContain(`${ready} once the cluster API is reachable`);
    expect(lines.at(-1)).toBe(retry);
    expect(lines.join("\n")).not.toContain(upstreamMessage);
    expect(e.sent.filter((request) => request.op === "kube.apply").map((request) => request.phase)).toEqual(["union"]);

    afterKubeRequest();
    const held = cluster.live.get(rejected);
    if (!held) throw new Error("lost POST did not store the Deployment");
    const metadata = held.metadata as O;
    const uid = metadata.uid;
    expect(metadata.managedFields).toContainEqual(
      expect.objectContaining({ manager: "wardensec-gate", operation: "Update" }),
    );
    expect(
      (metadata.managedFields as O[]).some(
        (field) => field.manager === "wardensec-gate" && field.operation === "Apply",
      ),
    ).toBe(false);
    // The native API rejects SSA over this orphan's POST ownership, as the local apiserver recovery test checks.
    cluster.refusals.set(rejected, {
      ok: false,
      why: "conflict",
      status: 409,
      reason: "Conflict",
      fenced: upstreamMessage,
    });
    const orphan = await afterConfigDeletes(cluster, () =>
      runA11({
        ...a11,
        confirm: () => Promise.reject(new Error("the unjournaled object must refuse before approval")),
      }),
    );
    expect(orphan).toMatchObject({ state: "refused", stage: "plan", code: "GATE_KUBE_REFUSED" });
    const recovery = report(orphan).join("\n");
    expect(recovery).toMatch(/Deployment wardensec\/wardensec-console \(fingerprint [0-9a-f]{12}\)/);
    expect(recovery).toContain(`(UID ${uid})`);
    expect(recovery).toContain("kubectl delete --raw");
    const precondition = /"preconditions":\{"uid":"([^"]+)"\}/.exec(recovery)?.[1];
    expect(precondition).toBe(uid);
    expect(cluster.calls.filter((call) => call === `APPLY ${rejected}`)).toHaveLength(1);
    // The cluster administrator uses the displayed UID precondition. The hands have no delete.
    if (precondition === (cluster.live.get(rejected)?.metadata as O | undefined)?.uid) cluster.live.delete(rejected);
    cluster.refusals.delete(rejected);
    expect(
      await runA11({
        ...a11,
        confirm: (plan) => {
          expect(
            plan.objects.find((object) => object.name === "wardensec-console" && object.kind === "Deployment"),
          ).toMatchObject({ action: "create" });
          return Promise.resolve(true);
        },
      }),
    ).toMatchObject({ state: "applied" });
    expect(cluster.calls.filter((call) => call === `APPLY ${rejected}`)).toHaveLength(2);
  });

  // a cluster without the External Secrets Operator answers the chart's SecretStore and ExternalSecrets with a
  // bare 404. A11 says the prerequisite's fixed sentence and its command, never GATE_KUBE_REFUSED, and applies nothing.
  it("names the missing External Secrets Operator in its fixed sentence, with the command, and applies nothing", async () => {
    const { e, gate, cluster } = estate();
    const notServed = { ok: false, why: "not_served", status: 404, reason: "NotFound", fenced: "" } as const;
    cluster.refusals.set("SecretStore/wardensec/wardensec-sm", notServed);
    for (const n of ["wardensec-secrets", "wardensec-embers", "wardensec-push-staged"]) {
      cluster.refusals.set(`ExternalSecret/wardensec/${n}`, notServed);
    }
    const out = await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true });
    const expected = `${EXTERNAL_SECRETS.sentence} Object SecretStore wardensec/wardensec-sm (fingerprint 9ee93a66853d).`;
    expect(out).toEqual({
      state: "refused",
      code: "GATE_KUBE_PREREQUISITE",
      detail: expected,
      stage: "plan",
      applied: 0,
    });
    expect(cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
    if (out.state !== "refused") return;
    expect(a11RefusalLines(out, "prod-eks")).toEqual([
      `A11 stopped: ${expected}`,
      "A11 stopped at planning. Nothing was applied.",
      "Check the prerequisite or controller first:",
      `  ${EXTERNAL_SECRETS.command("prod-eks")}`,
      "Rerun setup once the prerequisite or controller is ready. Setup reads the current step and asks you to approve a fresh plan if another apply is needed. If bootstrap access expired 72 hours after A02 and the install is unfinished, the account administrator runs warden uninstall and starts again from A02.",
      "  warden setup",
    ]);
    expect(a11RefusalLines({ ...out, detail: "not one of the fixed sentences" }, "prod-eks")).toEqual([
      "A11 stopped: GATE_KUBE_PREREQUISITE: not one of the fixed sentences.",
      "A11 stopped at planning. Nothing was applied.",
      "It is safe to rerun setup. Setup reads the current step and asks you to approve a fresh plan if another apply is needed. If bootstrap access expired 72 hours after A02 and the install is unfinished, the account administrator runs warden uninstall and starts again from A02.",
      "  warden setup",
    ]);
  });

  // The CRDs are there and no controller runs (the charts uninstalled, their CRDs left): the gate applies the objects,
  // reads no status on them for its whole wait, and stops before the narrow with each controller's code and command.
  it("refuses with each controller's code when no controller acts on what it applied, and keeps that measurement", async () => {
    const { e, gate, cluster } = estate("none");
    const out = await runA11({ gate: gate(), releaseSha256: e.releaseSha256, confirm: async () => true });
    expect(out).toEqual({
      state: "refused",
      code: "GATE_KUBE_ESO_NOT_RECONCILING",
      detail: esoNotReconcilingSentence("SecretStore wardensec-sm", SETTLE_WAIT_MS / 1000),
      stage: "union",
      applied: 0,
      phaseApplied: cluster.calls.filter((call) => call.startsWith("APPLY ")).length,
    });
    expect(e.sent.filter((p) => p.op === "kube.apply").map((p) => p.phase)).toEqual(["union"]);
    expect(clusterRecord(e)?.controllers).toMatchObject({
      eso: { state: "not_reconciling", object: "SecretStore wardensec-sm" },
      lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console" },
    });
    if (out.state !== "refused") return;
    expect(a11RefusalLines(out, "prod-eks")).toEqual([
      `A11 stopped: ${out.detail}`,
      `A11 stopped during the object apply. Apply requests acknowledged: ${out.phaseApplied}.`,
      "A11 did not start narrowing the images policy.",
      "Check the prerequisite or controller first:",
      `  ${ESO_PODS_COMMAND}`,
      "Rerun setup once the prerequisite or controller is ready. Setup reads the current step and asks you to approve a fresh plan if another apply is needed. If bootstrap access expired 72 hours after A02 and the install is unfinished, the account administrator runs warden uninstall and starts again from A02.",
      "  warden setup",
    ]);
  });

  // The load balancer controller installed and scaled to zero: its webhooks fail closed, so the API server refuses the
  // console's Service and binding and names the webhook. At a first install the namespace is new, so the refusal comes
  // at the union's dry run of the Service; once the namespace exists it comes at the plan.
  it("identifies the refused console object and the controller command without exposing server text", async () => {
    const canary = "CustomerPrivate-Value-9922-DoNotReturn";
    const failed = {
      ok: false,
      why: "webhook_unreachable",
      status: 500,
      reason: "InternalError",
      webhook: "mservice.elbv2.k8s.aws",
      fenced:
        'Internal error occurred: failed calling webhook "mservice.elbv2.k8s.aws": failed to call webhook: Post "https://aws-load-balancer-webhook-service.kube-system.svc:443/mutate-v1-service?timeout=10s": no endpoints available for service "aws-load-balancer-webhook-service"' +
        canary,
    } as const;
    const first = estate();
    // The controller stops after the plan was shown: the union's dry run of the deferred Service meets its webhook.
    const events: string[] = [];
    const priorLog = lineStdout.write;
    lineStdout.write = (line) => events.push(line);
    const out = await runA11({
      gate: first.gate(),
      releaseSha256: first.e.releaseSha256,
      confirm: () => {
        first.cluster.refusals.set("Service/wardensec/wardensec-console", failed);
        return Promise.resolve(true);
      },
    }).finally(() => {
      lineStdout.write = priorLog;
    });
    const response =
      "The admission request was refused (500 InternalError) because the AWS Load Balancer Controller did not answer.";
    const expected = `${response} Object Service wardensec/wardensec-console (fingerprint c8c5ed28c033).`;
    expect(out).toEqual({
      state: "refused",
      code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
      detail: expected,
      stage: "union",
      applied: 0,
      phaseApplied: first.cluster.calls.filter((call) => call.startsWith("APPLY ")).length,
    });
    expect(first.e.sent.filter((p) => p.op === "kube.apply").map((p) => p.phase)).toEqual(["union"]);
    expect(first.cluster.calls).not.toContain("APPLY TargetGroupBinding/wardensec/wardensec-console");
    expect(JSON.stringify(out)).not.toContain(canary);
    const ownershipEvents = events.filter(
      (line) => line.includes('"msg":"install_gate.kube_ownership"') && line.includes('"object":"c8c5ed28c033"'),
    );
    expect(ownershipEvents).toHaveLength(1);
    expect(ownershipEvents[0]).toContain('"outcome":"create_preview_refused"');
    expect(ownershipEvents[0]).toContain('"object":"c8c5ed28c033"');
    expect(events.join("")).not.toContain(canary);
    if (out.state !== "refused") return;
    const logPath = join(makeTempDir("wd-a11-webhook-"), "run.log");
    goLog(logPath, false)(cleanGoLog(a11RefusalLines(out, "prod-eks").join("\n"), [], new Set()));
    expect(readFileSync(logPath, "utf8")).not.toContain(canary);
    expect(a11RefusalLines(out, "prod-eks")).toEqual([
      `A11 stopped: ${expected}`,
      `A11 stopped during the object apply. Apply requests acknowledged: ${out.phaseApplied}.`,
      "A11 did not start narrowing the images policy.",
      "Check the prerequisite or controller first:",
      `  ${LBC_PODS_COMMAND}`,
      "Rerun setup once the prerequisite or controller is ready. Setup reads the current step and asks you to approve a fresh plan if another apply is needed. If bootstrap access expired 72 hours after A02 and the install is unfinished, the account administrator runs warden uninstall and starts again from A02.",
      "  warden setup",
    ]);

    const again = estate();
    again.cluster.refusals.set("Service/wardensec/wardensec-console", failed);
    const planned = await runA11({
      gate: again.gate(),
      releaseSha256: again.e.releaseSha256,
      confirm: () => Promise.reject(new Error("a refused plan is never shown for approval")),
    });
    expect(planned).toMatchObject({ state: "refused", code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE" });
    expect(again.cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
  });
});

// the first live install applied 56 objects, then its narrow met the install service's pod-level proof three
// seconds before the Deployments' pods were all ready; that unsettled proof was answered GATE_KUBE_DRIFT and A11
// stopped for good, saying "Nothing further was applied". The install service now answers a rollout still converging
// with GATE_KUBE_ROLLOUT_PENDING (src/gate/kube/hands.ts narrowHold), which A11 asks again inside its wait, and keeps
// GATE_KUBE_DRIFT for a real difference, which stops at once; the stop says what was applied.
describe("A11's narrow against the pod-level proof", () => {
  const RELEASE = "e".repeat(64);
  const PLAN: HeadKubePlanView = {
    v: 1,
    executor: "gate",
    plan_sha256: "f".repeat(64),
    release_sha256: RELEASE,
    values_sha256: "d".repeat(64),
    cluster_arn: "arn:aws:eks:us-east-1:111122223333:cluster/demo-eks",
    delivery: "setup",
    objects: Array.from({ length: 56 }, (_, i) => ({
      kind: "ConfigMap",
      namespace: "wardensec",
      name: `o${i}`,
      action: "create" as const,
    })),
  };
  it("discloses protection outside the namespace and lists the planned objects", () => {
    const plan: HeadKubePlanView = {
      ...PLAN,
      objects: [
        ...PLAN.objects,
        { kind: "ValidatingAdmissionPolicy", namespace: null, name: "wardensec-guard", action: "create" },
      ],
    };
    const lines = a11PlanLines(plan);
    expect(lines).toContain("  create ValidatingAdmissionPolicy wardensec-guard (cluster-wide)");
    expect(lines.join("\n")).toContain("Outside wardensec, the guard protects Warden cluster roles and bindings");
    expect(lines.filter((line) => line.startsWith("  create "))).toHaveLength(plan.objects.length);
    expect(lines.join("\n")).toContain(`${plan.objects.length} objects: ${plan.objects.length} to create`);
  });

  const PENDING =
    "the live pod rollout is not finished for console, egress, lane: not every pod is ready on this release's image yet; both images remain admitted; ask again";
  /** The install service: the union applies 56, then each narrow answers in turn. */
  const service = (narrows: GateResponse[]) => {
    const sent: string[] = [];
    const gate: GateClient = clientShaped({
      executor: "gate",
      send: (r) => {
        const req = r as { op: string; phase?: string };
        sent.push(req.phase ?? req.op);
        if (req.op === "kube.plan") return Promise.resolve({ ok: true, op: "kube.plan", plan: PLAN });
        if (req.phase === "union") {
          return Promise.resolve({
            ok: true,
            op: "kube.apply",
            phase: "union",
            applied: 56,
            progress: { acknowledged: 56 },
            controllers: "settled",
          });
        }
        return Promise.resolve(
          narrows.shift() ?? {
            ok: true,
            op: "kube.apply",
            phase: "narrow",
            applied: 1,
            progress: { acknowledged: 1 },
            controllers: null,
          },
        );
      },
    });
    return { gate, sent };
  };

  it("finishes the step when the pods are proved a few seconds after the first narrow", async () => {
    const { gate, sent } = service([{ ok: false, code: "GATE_KUBE_ROLLOUT_PENDING", detail: PENDING }]);
    let at = 0;
    const out = await runA11({
      gate,
      releaseSha256: RELEASE,
      confirm: async () => true,
      now: () => at,
      sleep: (ms) => {
        at += ms;
        return Promise.resolve();
      },
    });
    expect(out).toEqual({
      state: "applied",
      plan_sha256: PLAN.plan_sha256,
      objects: 56,
      policyWrites: 1,
      controllers: "settled",
    });
    expect(sent).toEqual(["kube.plan", "union", "narrow", "narrow"]);
  });

  it("stops at once on a real difference, in its own words, and says what it applied", async () => {
    const detail =
      "the live pods differ from the release: wardensec-console: a pod of its current ReplicaSet runs an image this release does not sign; both images remain admitted";
    const { gate, sent } = service([{ ok: false, code: "GATE_KUBE_DRIFT", detail }]);
    const out = await runA11({
      gate,
      releaseSha256: RELEASE,
      confirm: async () => true,
      sleep: () => Promise.reject(),
    });
    expect(out).toEqual({ state: "refused", code: "GATE_KUBE_DRIFT", detail, stage: "narrow", applied: 56 });
    expect(sent).toEqual(["kube.plan", "union", "narrow"]);
    if (out.state !== "refused") return;
    const lines = a11RefusalLines(out, "demo-eks");
    expect(lines[0]).toBe(`A11 stopped: GATE_KUBE_DRIFT: ${detail.split("; both")[0]}.`);
    expect(lines[1]).toBe("A11 finished the object apply. Apply requests acknowledged: 56.");
    expect(lines.join("\n")).toContain("It is safe to rerun setup after checking the reported difference");
    expect(lines.join("\n")).not.toContain("Nothing further was applied");
  });

  it("tells the operator how to retry after the runtime could not pull the signed image", async () => {
    const { gate, sent } = service([
      {
        ok: false,
        code: "GATE_KUBE_ROLLOUT_STALLED",
        detail:
          "the console rollout stalled: wardensec-console: pod wardensec-console-x cannot pull the signed image (ErrImagePull); both images remain admitted. Read the cause: kubectl -n wardensec describe deployment wardensec-console, and kubectl -n wardensec get events --sort-by=.lastTimestamp",
        progress: { acknowledged: 0 },
      },
    ]);
    const out = await runA11({ gate, releaseSha256: RELEASE, confirm: async () => true });
    if (out.state !== "refused") throw new Error("the rollout must stop");
    const lines = a11RefusalLines(out, "demo-eks");
    expect(lines.at(-2)).toContain("It is safe to rerun setup once the runtime can pull the signed image");
    expect(lines.at(-1)).toBe("  warden setup");
    expect(lines[0]).toContain("cannot pull the signed image (ErrImagePull)");
    expect(lines.join("\n")).not.toContain("kubectl");
    expect(lines[1]).toContain("Apply requests acknowledged: 56");
    expect(lines).toContain("A11 did not confirm the images policy was narrowed.");
    expect(sent).toEqual(["kube.plan", "union", "narrow"]);
    expect(await runA11({ gate, releaseSha256: RELEASE, confirm: async () => true })).toMatchObject({
      state: "applied",
    });
    expect(sent).toEqual(["kube.plan", "union", "narrow", "kube.plan", "union", "narrow"]);
  });

  it("keeps confirmed zero policy writes when its rollout wait expires", async () => {
    const pending = {
      ok: false,
      code: "GATE_KUBE_ROLLOUT_PENDING",
      detail: PENDING,
      progress: { acknowledged: 0 },
    } as const;
    const { gate } = service([pending, pending]);
    let at = 0;
    const out = await runA11({
      gate,
      releaseSha256: RELEASE,
      confirm: async () => true,
      now: () => at,
      sleep: () => {
        at += ROLLOUT_WAIT_MS;
        return Promise.resolve();
      },
    });
    expect(out).toMatchObject({ state: "refused", stage: "narrow", phaseApplied: 0, waitedMs: ROLLOUT_WAIT_MS });
    if (out.state !== "refused") throw new Error("the rollout must stop");
    expect(a11RefusalLines(out, "demo-eks")).toContain(
      "A11 was waiting for the rollout before the first policy write. Apply requests acknowledged: 0.",
    );
  });

  it("says, after its wait is spent, how long it waited, what is still not ready, and that the objects were applied", async () => {
    const still =
      "the live pod rollout is not finished for console, scheduled workloads: wardensec-console: pod wardensec-console-6f7d8-x2k9q is Running, not ready, runtime image sha256:5cded9221111; scheduled workloads: pod wardensec-29380260-abcde is Pending, not ready, runtime image not reported yet (of Job wardensec-29380260, 1 active); both images remain admitted";
    const answers = Array.from(
      { length: 200 },
      (): GateResponse => ({
        ok: false,
        code: "GATE_KUBE_ROLLOUT_PENDING",
        detail: `${still}; ask again`,
      }),
    );
    const { gate } = service(answers);
    let at = 0;
    const out = await runA11({
      gate,
      releaseSha256: RELEASE,
      confirm: async () => true,
      now: () => at,
      sleep: (ms) => {
        at += ms;
        return Promise.resolve();
      },
    });
    expect(out).toEqual({
      state: "refused",
      code: "GATE_KUBE_ROLLOUT_PENDING",
      detail: still,
      stage: "narrow",
      applied: 56,
      waitedMs: ROLLOUT_WAIT_MS,
    });
    if (out.state !== "refused") return;
    expect(a11RefusalLines(out, "demo-eks")).toEqual([
      `A11 stopped: GATE_KUBE_ROLLOUT_PENDING: A11 waited 21 minutes for the rollout, and it is still not finished: ${still.split("; both")[0]}.`,
      "A11 finished the object apply. Apply requests acknowledged: 56.",
      "Policy pass. Apply requests acknowledged: unknown.",
      "A11 did not confirm the images policy was narrowed.",
      "It is safe to rerun setup once the rollout is healthy. Setup reads the current step and asks you to approve a fresh plan if another apply is needed. If bootstrap access expired 72 hours after A02 and the install is unfinished, the account administrator runs warden uninstall and starts again from A02.",
      "  warden setup",
    ]);
    // A pending answer read once, with no wait spent, is the service's words as they are.
    const once = a11RefusalLines(
      { state: "refused", code: "GATE_KUBE_ROLLOUT_PENDING", detail: PENDING, stage: "narrow", applied: 56 },
      "demo-eks",
    );
    expect(once[0]).toBe(`A11 stopped: GATE_KUBE_ROLLOUT_PENDING: ${PENDING}.`);
  });
});

// R11 holds the pods to the verified release only while the window is open, before the first signature.
describe("the release R11 holds the pods to", () => {
  const index = `sha256:${"5".repeat(64)}`;
  const arm = `sha256:${"6".repeat(64)}`;
  const cfg = `sha256:${"7".repeat(64)}`;
  const verified = {
    text: { release: "0.0.0-beta.45", image: { index, platforms: { arm64: { manifest: arm, config: cfg } } } },
  };
  const at = (ledger: Ledger) => () => Promise.resolve(ledger);

  it("is the verified release while the window is open before genesis, and none after genesis or with no release", async () => {
    const { e } = estate();
    expect(await chartReleaseBefore(verified, at("pre_genesis"), e.aws)?.()).toEqual({
      name: "0.0.0-beta.45",
      index,
      platforms: [arm],
      configs: [cfg],
    });
    expect(await chartReleaseBefore(verified, at("genesis"), e.aws)?.()).toBeNull();
    expect(chartReleaseBefore(null, at("pre_genesis"), e.aws)).toBeNull();
  });

  // after genesis R11 compares too, given the adopted release, and says whether this one is it.
  it("after genesis is the verified release, marked adopted or not, and none without the adopted read", async () => {
    const { e } = estate();
    const mine = { ...verified, release_sha256: "a".repeat(64) };
    const adopted = (sha: string | null) => () => Promise.resolve(sha);
    expect(await chartReleaseBefore(mine, at("genesis"), e.aws, adopted("a".repeat(64)))?.()).toMatchObject({
      name: "0.0.0-beta.45",
      index,
      adopted: true,
    });
    expect(await chartReleaseBefore(mine, at("genesis"), e.aws, adopted("b".repeat(64)))?.()).toMatchObject({
      adopted: false,
    });
    expect(await chartReleaseBefore(mine, at("genesis"), e.aws, adopted(null))?.()).toMatchObject({ adopted: null });
    expect(await chartReleaseBefore(mine, at("genesis"), e.aws)?.()).toBeNull();
    expect(await chartReleaseBefore(mine, at("pre_genesis"), e.aws, adopted("b".repeat(64)))?.()).not.toHaveProperty(
      "adopted",
    );
  });

  it("still names the release so R11 can check the policy after the window closes before the first signature", async () => {
    const { e } = estate();
    e.world.live("gate").GateBootstrap = "no";
    expect(await chartReleaseBefore(verified, at("pre_genesis"), e.aws)?.()).toMatchObject({
      index,
      bootstrapClosed: true,
    });
  });

  it("is unknown, never none, when the ledger or the gate stack is unread", async () => {
    const { e } = estate();
    expect(await chartReleaseBefore(verified, at({ unread: "position 0 read was refused" }), e.aws)?.()).toEqual({
      unread: "the ledger: position 0 read was refused",
    });
    const failing = { call: () => Promise.reject(new Error("Throttling")) } as unknown as typeof e.aws;
    expect(await chartReleaseBefore(verified, at("pre_genesis"), failing)?.()).toEqual({ unread: "wardensec-gate" });
  });
});
