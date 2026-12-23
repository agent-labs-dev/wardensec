import { fileURLToPath } from "node:url";
import { packChart } from "../../../tools/release/chart-pack.js";
import type { AdoptionView, InstallParamValue } from "../../authority/kernel/fold.js";
import { fullEnv } from "../../install/__fixtures__/value-env.js";
import { isObject } from "../../install/kube/address.js";
import { listOutgoingGeneration, selectedImages } from "../../install/kube/admission-generations.js";
import { clusterRecordBytes } from "../../install/kube/cluster-record.js";
import type { ControllerMeasurement } from "../../install/kube/controllers.js";
import { type AdoptDeps, chartFilesOf, type Delivery, renderRelease } from "../adopt.js";
import type { GateCode } from "../api.js";
import type { FloorFacts } from "../apply/rollback.js";
import { FakeCluster } from "../kube/__fixtures__/apiserver-defaults.js";
import { rolloutController } from "../kube/__fixtures__/rollout-controller.js";
import { CLUSTER_KEY, createHands, type HandsDeps } from "../kube/hands.js";
import { cacheRepositoryOf } from "../pullthrough.js";
import { verifyStocked } from "../release-load.js";
import { BUILT_IN, Bucket, indexText, type Rel, release, stock } from "./stocked.js";

// test world: a release bucket stocked with real signed releases, the gate's real hands (createHands) over an in-memory
// API server, and the head's ports built from the production functions (renderRelease over the gate's whole estate of
// values and the release's packed chart; headKubePlan and headKubeApply through the hands' Invoke). Only the stacks
// port and the AWS reads are stand-ins.

export const CLUSTER = "arn:aws:eks:eu-central-1:111111111111:cluster/prod-eks";
export const CACHE = cacheRepositoryOf(CLUSTER) as string;
const PEM = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0E=\n-----END CERTIFICATE-----\n";
const ENDPOINT = "https://0123456789ABCDEF0123456789ABCDEF.gr7.eu-central-1.eks.amazonaws.com";
const enc = (v: unknown) => new Uint8Array(Buffer.from(JSON.stringify(v)));

const packed = packChart(fileURLToPath(new URL("../../../charts/wardensec", import.meta.url)), 1_700_000_000);
export const CHART_TGZ = new Uint8Array(packed.tgz);
export const CHART_SHA = packed.tgzSha256;

export interface World {
  readonly bucket: Bucket;
  readonly cluster: FakeCluster;
  readonly releases: { readonly old: Rel; readonly next: Rel };
  readonly index: Map<string, string>;
  readonly deps: AdoptDeps;
  readonly invokes: string[];
  /** Each union's measurement of the cluster controllers, as the head was handed it to keep. */
  readonly measured: { kube_plan_sha256: string; m: ControllerMeasurement }[];
  /** The hands' clock (ms): their waits spend it, never the wall clock. */
  readonly clock: { now: number };
  readonly stackCalls: string[];
  /** What the stacks port answers next, by release. */
  readonly stackRefusals: Map<string, GateCode[]>;
  /** Overrides the gate's values for the next renders (a keeper choice, a missing read). */
  env: (e: ReturnType<typeof fullEnv>) => void;
}

/** Two signed releases (seq 15 running, seq 16 adopted), stocked under one index, and the hands over a fresh cluster. */
export async function world(o: { nextSeq?: number } = {}): Promise<World> {
  const bucket = new Bucket();
  const old = release({ seq: 15, name: "v1.15.0" });
  const next = release({ seq: o.nextSeq ?? 16, name: "v1.16.0" });
  stock(bucket, old, [indexText({ serial: 1, releases: [old, next] })]);
  stock(bucket, next, [indexText({ serial: 1, releases: [old, next] })]);
  const index = new Map<string, string>();
  for (const r of [old, next]) {
    const v = await verifyStocked(bucket, r.sha, BUILT_IN, true);
    if (!v.ok) throw new Error(v.detail);
    index.set(r.sha, v.release.text.image.index);
  }
  bucket.objects.set(
    CLUSTER_KEY,
    enc({ v: 1, cluster_arn: CLUSTER, endpoint: ENDPOINT, certificate_authority: btoa(PEM) }),
  );
  const cluster = new FakeCluster();
  const controller = rolloutController(cluster);
  const apply = cluster.apply.bind(cluster);
  const kube = Object.assign(cluster, {
    rolloutObjects: async () => controller.snapshot(),
    apply: async (...args: Parameters<FakeCluster["apply"]>) => {
      const result = await apply(...args);
      if (result.ok) controller.observe(result.object);
      return result;
    },
  });
  cluster.controllers = "running";
  const clock = { now: Date.UTC(2026, 9, 20) };
  const measured: World["measured"] = [];
  const hands: HandsDeps = {
    clusterArn: CLUSTER,
    imageRepository: CACHE,
    store: bucket,
    builtInRoot: BUILT_IN,
    allowTestRoots: true,
    kube: () => kube,
    clock: {
      now: () => clock.now,
      sleep: (ms) => {
        clock.now += ms;
        return Promise.resolve();
      },
    },
  };
  const run = createHands(hands);
  const invokes: string[] = [];
  const stackCalls: string[] = [];
  const stackRefusals = new Map<string, GateCode[]>();
  const w: World = {
    bucket,
    cluster,
    releases: { old, next },
    index,
    invokes,
    measured,
    clock,
    stackCalls,
    stackRefusals,
    env: () => undefined,
    deps: {
      head: {
        store: bucket,
        invoke: async (payload) => {
          invokes.push(payload);
          return JSON.stringify(await run(JSON.parse(payload)));
        },
        controllers: (kube_plan_sha256, m) => {
          measured.push({ kube_plan_sha256, m });
          bucket.objects.set(
            CLUSTER_KEY,
            clusterRecordBytes({
              cluster_arn: CLUSTER,
              endpoint: ENDPOINT,
              certificate_authority: btoa(PEM),
              controllers: { ...m, kube_plan_sha256, measured_at: new Date(clock.now).toISOString() },
            }),
          );
          return Promise.resolve();
        },
      },
      render: (sha: string, delivery: Delivery, previous?: string) => {
        const env = fullEnv();
        Object.assign(env, { context: { region: "eu-central-1", accountId: "111111111111" } });
        env.release["image index"] = index.get(sha);
        env.release["release sha256"] = sha;
        env.outputs.gate = { ImageCacheRepositoryUri: CACHE };
        w.env(env);
        const result = renderRelease({
          chart: chartFilesOf(CHART_TGZ, CHART_SHA),
          env,
          cluster_arn: CLUSTER,
          release_sha256: sha,
          delivery,
          keeper_values: [],
        });
        if (result.ok && previous && previous !== sha)
          return Promise.resolve({ ...result, render: { ...result.render, previous_release_sha256: previous } });
        return Promise.resolve(result);
      },
      stacks: (sha: string) => {
        stackCalls.push(sha);
        return Promise.resolve(stackRefusals.get(sha) ?? []);
      },
    },
  };
  return w;
}

/** An effective adoption as the fold lists it: genesis at position 0, a `release.adopt` after. */
export function adoption(r: Rel, at: number, body: string | null): AdoptionView {
  return {
    body_sha256: body,
    seq: at,
    version: r.m.release,
    release_sha256: r.sha,
    release_seq: r.m.seq,
    rollback: false,
    below_floor: false,
    lane: "effective",
    active_ms: null,
    effective_at: at,
  };
}

/** Floor facts the gate would load for a fixture release. */
export function facts(r: Rel, over: Partial<FloorFacts> = {}): FloorFacts {
  const schema = { authority: 1, config: 1, ledger: 1, state: 1 };
  return {
    release_sha256: r.sha,
    version: r.m.release,
    seq: r.m.seq,
    rollback_floor: 0,
    schema,
    reads_min: schema,
    ...over,
  };
}

export const NO_PARAMS: readonly InstallParamValue[] = [];

export const imagesPolicyRefs = (w: World) => {
  const ns = w.cluster.live.get("Namespace//wardensec")?.metadata;
  return selectedImages(
    w.cluster.live.get("ValidatingAdmissionPolicy//wardensec-images")?.spec,
    isObject(ns) ? ns.annotations : null,
  );
};

export function installScannerProbe(w: World): void {
  const dryRun = w.cluster.dryRunApply.bind(w.cluster);
  w.cluster.dryRunApply = (obj) => {
    if (obj.kind === "CronJob" && isObject(obj.metadata) && obj.metadata.name === "wardensec-writer-probe") {
      const pin = (obj.spec as { jobTemplate: { spec: { template: { spec: { containers: { image: string }[] } } } } })
        .jobTemplate.spec.template.spec.containers[0]?.image;
      if (!pin || !imagesPolicyRefs(w)?.wardensec?.includes(pin))
        return Promise.resolve({
          ok: false,
          why: "refused",
          status: 403,
          reason: "Forbidden",
          fenced: "wardensec-images",
        });
    }
    return dryRun(obj);
  };
}

// These delivery tests start after the customer administrator has staged the
// reviewed access objects. Keep staging explicit so a gate read cannot repair drift.
export async function stageAccess(w: World, sha: string, delivery: "setup" | "gitops", prior?: string) {
  const r = await w.deps.render(sha, delivery, prior);
  if (!r.ok) throw new Error(r.detail);
  for (const obj of r.render.objects) {
    if (obj.kind === "Namespace" && !w.cluster.live.has("Namespace//wardensec")) {
      const ns = structuredClone(obj);
      delete (ns.metadata as Record<string, unknown>).annotations;
      w.cluster.put(ns);
    }
    if (
      [
        "Role",
        "RoleBinding",
        "ClusterRole",
        "ClusterRoleBinding",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
      ].includes(String(obj.kind))
    )
      w.cluster.put(
        listOutgoingGeneration(obj, prior ? { sha256: prior, image: `${CACHE}@${w.index.get(prior)}` } : undefined),
      );
  }
  if (prior) installScannerProbe(w);
}
