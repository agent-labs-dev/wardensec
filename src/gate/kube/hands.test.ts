import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import type { HttpRequest, HttpResponse, Transport } from "../../awslite/http.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { admissionAccounts, setGenerationLiteral } from "../../install/kube/admission-generations.js";
import { KubeClientError, type KubeEndpoint, type KubeObject, type KubeRef } from "../../install/kube/client.js";
import { SETTLE_WAIT_MS } from "../../install/kube/controllers.js";
import { apiServerClusterIp, endpointSliceAddresses } from "../../install/values-sources.js";
import { lineStdout } from "../../obs/line.js";
import { BUILT_IN, Bucket, hex, indexText, release, stock } from "../__fixtures__/stocked.js";
import { gateObjects } from "../adopt.js";
import { verifyStocked } from "../release-load.js";
import { activeImages, enforceScannerProbe, seedAccess } from "./__fixtures__/admin-access.js";
import { FakeCluster } from "./__fixtures__/apiserver-defaults.js";
import { apiServerTransport } from "./__fixtures__/apiserver-http.js";
import { appliedKey, IMAGES_POLICY, unionRecordBytes } from "./apply.js";
import {
  applyChangeOf,
  CLUSTER_KEY,
  createHands,
  type GateRender,
  type HandsDeps,
  handsFromEnv,
  kubePlanKey,
  parseHandsRequest,
  renderKey,
} from "./hands.js";
import { kubeDryRun, kubePlanSha256 } from "./plan.js";

// The hands take hashes only and re-derive everything from gate-written objects: the render
// hashes to its name, the release it names re-verifies from the built-in root, the render's invariants hold against
// that release, the plan recomputes to its name and binds its render, and the cluster still gives it. Any difference is
// GATE_KUBE_PLAN_FOREIGN and nothing reaches the cluster. The endpoint and CA come from gate/cluster.json; the
// production wiring mints the token and builds the client itself.

type O = Record<string, unknown>;
function legacyImages(obj: KubeObject): KubeObject {
  if (obj.kind !== "ValidatingAdmissionPolicy") return obj;
  const copy = structuredClone(obj);
  const meta = copy.metadata as { annotations?: Record<string, string> };
  delete meta.annotations?.["wardensec.ai/case-notice-writer"];
  if (Object.keys(meta.annotations ?? {}).length === 0) delete meta.annotations;
  return copy;
}

it("logs one inconclusive ownership event when no journaled creation is available", async () => {
  const { deps } = world();
  const output: string[] = [];
  const original = lineStdout.write;
  lineStdout.write = (line) => output.push(line);
  try {
    await expect(createHands(deps)({ op: "ownership", kube_plan_sha256: "a".repeat(64) })).resolves.toMatchObject({
      ok: false,
      refusal: { code: "GATE_KUBE_REFUSED", detail: "No recorded Kubernetes creations belong to this plan." },
    });
    expect(output.map((line) => JSON.parse(line) as unknown)).toMatchObject([
      { msg: "install_gate.kube_ownership", object: null, attempt: 0, outcome: "handoff_journal_unread" },
    ]);
  } finally {
    lineStdout.write = original;
  }
});

const chart = readChart(join(fileURLToPath(new URL(".", import.meta.url)), "../../../charts/wardensec"));
// the render runs the image from the gate stack's pull-through cache (the repository the fixture names changed).
const REPO = "111122223333.dkr.ecr.eu-west-1.amazonaws.com/wardensec-cache/wardensec/wardensec";
const CLUSTER = "arn:aws:eks:eu-west-1:111122223333:cluster/prod";
const BUCKET = "wardensec-release-111122223333-abcd2345";
const PEM = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0E=\n-----END CERTIFICATE-----\n";
const CA = Buffer.from(PEM).toString("base64");
const ENDPOINT = "https://0123456789ABCDEF0123456789ABCDEF.gr7.eu-west-1.eks.amazonaws.com";
const enc = (v: unknown) => new Uint8Array(Buffer.from(JSON.stringify(v)));

function objects(ref: string, guardRef = ref, binding = false, generation = releaseSha): KubeObject[] {
  const v = structuredClone(chartValues(chart)) as O;
  if (binding) {
    ((v.console as O).loadBalancer as O).targetGroupBinding = true;
    ((v.console as O).loadBalancer as O).targetGroupArn =
      "arn:aws:elasticloadbalancing:eu-west-1:111122223333:targetgroup/wardensec-console/0123456789abcdef";
  }
  (v.image as O).ref = ref;
  (v.genesis as O).releaseSha256 = generation;
  (v.admission as O).allowedImageRefsBySa = {
    wardensec: [ref],
    "wardensec-console": [ref],
    "wardensec-egress": [ref],
  };
  const out = renderChart(chart, v).objects as KubeObject[];
  if (guardRef !== ref) {
    const guard = out.find(
      (o) => o.kind === "ValidatingAdmissionPolicy" && (o.metadata as O).name === "wardensec-guard",
    );
    setGenerationLiteral(guard?.spec, {
      [generation]: Object.fromEntries(admissionAccounts.map((sa) => [sa, [guardRef]])),
    });
  }
  return out;
}

let releaseSha = "";
let TARGET = "";

beforeAll(async () => {
  const probe = new Bucket();
  const r = release();
  stock(probe, r, [indexText({ serial: 1, releases: [r] })]);
  const v = await verifyStocked(probe, r.sha, BUILT_IN, true);
  if (!v.ok) throw new Error(v.detail);
  releaseSha = r.sha;
  TARGET = `${REPO}@${v.release.text.image.index}`;
});

interface World {
  bucket: Bucket;
  cluster: FakeCluster;
  endpoints: KubeEndpoint[];
  reads: string[];
  deps: HandsDeps;
}

function world(o: { stocked?: boolean; clusterRecord?: unknown; unseeded?: boolean } = {}): World {
  const bucket = new Bucket();
  if (o.stocked !== false) {
    const r = release();
    stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
  }
  const record =
    "clusterRecord" in o
      ? o.clusterRecord
      : { v: 1, cluster_arn: CLUSTER, endpoint: ENDPOINT, certificate_authority: CA };
  if (record !== null) bucket.objects.set(CLUSTER_KEY, enc(record));
  const cluster = new FakeCluster();
  if (!o.unseeded) seedAccess(cluster, objects(TARGET));
  enforceScannerProbe(cluster);
  const endpoints: KubeEndpoint[] = [];
  const reads: string[] = [];
  const deps: HandsDeps = {
    clusterArn: CLUSTER,
    imageRepository: REPO,
    store: {
      get: (key) => {
        reads.push(key);
        return bucket.get(key);
      },
    },
    builtInRoot: BUILT_IN,
    allowTestRoots: true,
    kube: (e) => {
      endpoints.push(e);
      return cluster;
    },
  };
  return { bucket, cluster, endpoints, reads, deps };
}

function gateRender(over: Partial<GateRender> = {}): GateRender {
  return {
    v: 1,
    cluster_arn: CLUSTER,
    namespace: "wardensec",
    delivery: "setup",
    release_sha256: releaseSha,
    values_sha256: "b".repeat(64),
    keeper_values: [],
    objects: objects(TARGET),
    ...over,
  };
}

/** Writes a render as the head does and returns its name. */
function putRender(w: World, r: GateRender): string {
  const bytes = enc(r);
  const sha = hex(bytes);
  w.bucket.objects.set(renderKey(sha), bytes);
  return sha;
}

/** Plans through the hands and writes the plan record as the head does. */
async function putPlan(w: World, renderSha: string): Promise<string> {
  const a = (await createHands(w.deps)({ op: "dryrun", render_sha256: renderSha })) as O;
  expect(a, JSON.stringify(a).slice(0, 2000)).toMatchObject({ ok: true, op: "dryrun" });
  w.bucket.objects.set(
    kubePlanKey(a.kube_plan_sha256 as string),
    enc({ v: 1, render_sha256: renderSha, plan: a.plan }),
  );
  return a.kube_plan_sha256 as string;
}

const writes = (c: FakeCluster) => c.calls.filter((x) => x.startsWith("APPLY "));
const touched = (c: FakeCluster) => c.calls.length;
const FOREIGN = { ok: false, refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }] };

it("reports ordinary embedded reader priority without a cluster query", async () => {
  const w = world();
  const out = await createHands(w.deps)({ op: "read", what: "lane.priority" });
  expect(out).toMatchObject({
    ok: true,
    objects: [{ name: "wardensec-lane", present: true, spec: { priority: "ordinary" } }],
  });
  expect(w.cluster.calls).toEqual([]);
});

describe("the executor' request is hashes only", () => {
  it("takes the four closed shapes and nothing else", () => {
    const h = "a".repeat(64);
    expect(parseHandsRequest({ op: "dryrun", render_sha256: h })).toEqual({ op: "dryrun", render_sha256: h });
    expect(parseHandsRequest({ op: "apply", kube_plan_sha256: h, phase: "narrow" })).toEqual({
      op: "apply",
      kube_plan_sha256: h,
      phase: "narrow",
    });
    expect(parseHandsRequest({ op: "read", what: "workloads" })).toEqual({ op: "read", what: "workloads" });
    expect(parseHandsRequest({ op: "settle", kube_plan_sha256: h })).toEqual({ op: "settle", kube_plan_sha256: h });
    for (const bad of [
      { op: "settle", kube_plan_sha256: h, objects: [] },
      { op: "settle", kube_plan_sha256: "A".repeat(64) },
      { op: "dryrun", render_sha256: h, objects: [] },
      { op: "apply", kube_plan_sha256: h, phase: "union", plan: {} },
      { op: "apply", kube_plan_sha256: h, phase: "force" },
      { op: "read", what: "secrets" },
      { op: "read", what: "admission", name: "x" },
      { op: "delete", kube_plan_sha256: h },
      { op: "dryrun", render_sha256: "A".repeat(64) },
      null,
      "dryrun",
    ]) {
      expect(parseHandsRequest(bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it("refuses anything else before reading a store or reaching the cluster", async () => {
    const w = world();
    const a = await createHands(w.deps)({ op: "apply", kube_plan_sha256: "a".repeat(64), phase: "union", render: {} });
    expect(a).toMatchObject({ ok: false, refusals: [{ code: "GATE_REQUEST_INVALID" }] });
    expect(w.reads).toEqual([]);
    expect(w.endpoints).toEqual([]);
  });
});

describe("dryrun re-derives from gate/renders", () => {
  it("dry-runs the named render on the cluster gate/cluster.json names, as the plan code does", async () => {
    const w = world();
    const r = gateRender();
    const sha = putRender(w, r);
    const a = (await createHands(w.deps)({ op: "dryrun", render_sha256: sha })) as O;
    expect(a).toMatchObject({ ok: true, op: "dryrun", render_sha256: sha });
    const direct = await kubeDryRun({ ...r, rendered: r.objects, client: w.cluster });
    expect(a.kube_plan_sha256).toBe(direct.kube_plan_sha256);
    expect(w.endpoints).toEqual([
      { host: "0123456789abcdef0123456789abcdef.gr7.eu-west-1.eks.amazonaws.com", port: 443, ca: PEM },
    ]);
    expect(writes(w.cluster)).toEqual([]);
    expect(w.reads.every((k) => /^(gate|stock|sha256)\//.test(k))).toBe(true);
  });

  const cases: [string, (w: World) => string][] = [
    [
      "a render that does not hash to its name",
      (w) => {
        const sha = putRender(w, gateRender());
        w.bucket.objects.set(renderKey(sha), enc(gateRender({ values_sha256: "c".repeat(64) })));
        return sha;
      },
    ],
    ["no render by that name", () => "d".repeat(64)],
    [
      "a render for another cluster",
      (w) => putRender(w, gateRender({ cluster_arn: "arn:aws:eks:eu-west-1:111122223333:cluster/other" })),
    ],
    ["a render in another namespace", (w) => putRender(w, gateRender({ namespace: "kube-system" }))],
    [
      "a render whose images are not the release's index",
      (w) => putRender(w, gateRender({ objects: objects(`${REPO}@sha256:${"9".repeat(64)}`) })),
    ],
    [
      // the release's digest from a stocked registry instead of the cache is refused all the same.
      "a render whose images come from a different repository from the release's image source",
      (w) =>
        putRender(
          w,
          gateRender({
            objects: objects(TARGET.replace("wardensec-cache/wardensec/wardensec", "wardensec/abcd2345/wardensec")),
          }),
        ),
    ],
    [
      "a render whose guard holds other lists than the images policy",
      (w) => putRender(w, gateRender({ objects: objects(TARGET, `${REPO}@sha256:${"9".repeat(64)}`) })),
    ],
    [
      "a render with a kind outside the chart's table",
      (w) =>
        putRender(
          w,
          gateRender({
            objects: [
              ...objects(TARGET),
              { apiVersion: "v1", kind: "Secret", metadata: { name: "x", namespace: "wardensec" } },
            ],
          }),
        ),
    ],
    [
      "a render without an images policy",
      (w) =>
        putRender(w, gateRender({ objects: objects(TARGET).filter((o) => (o.metadata as O).name !== IMAGES_POLICY) })),
    ],
  ];
  for (const [name, setup] of cases) {
    it(`refuses ${name} before reaching the cluster`, async () => {
      const w = world();
      const sha = setup(w);
      expect(await createHands(w.deps)({ op: "dryrun", render_sha256: sha })).toMatchObject(FOREIGN);
      expect(w.endpoints).toEqual([]);
      expect(touched(w.cluster)).toBe(0);
    });
  }

  it("refuses a render whose release is not loaded, or with no built-in root", async () => {
    const w = world({ stocked: false });
    const sha = putRender(w, gateRender());
    expect(await createHands(w.deps)({ op: "dryrun", render_sha256: sha })).toMatchObject(FOREIGN);
    const v = world();
    const sha2 = putRender(v, gateRender());
    expect(await createHands({ ...v.deps, builtInRoot: null })({ op: "dryrun", render_sha256: sha2 })).toMatchObject(
      FOREIGN,
    );
    expect(touched(w.cluster) + touched(v.cluster)).toBe(0);
  });

  it("refuses when the endpoint record is missing, malformed or names another cluster", async () => {
    for (const rec of [
      null,
      {
        v: 1,
        cluster_arn: "arn:aws:eks:eu-west-1:111122223333:cluster/other",
        endpoint: ENDPOINT,
        certificate_authority: CA,
      },
      { v: 1, cluster_arn: CLUSTER, endpoint: "http://plain.example", certificate_authority: CA },
      { v: 1, cluster_arn: CLUSTER, endpoint: ENDPOINT, certificate_authority: "bm90IGEgY2VydA==" },
      { v: 1, cluster_arn: CLUSTER, endpoint: ENDPOINT, certificate_authority: CA, extra: 1 },
    ]) {
      const w = world({ clusterRecord: rec });
      const sha = putRender(w, gateRender());
      expect(await createHands(w.deps)({ op: "dryrun", render_sha256: sha }), JSON.stringify(rec)).toMatchObject(
        FOREIGN,
      );
      expect(w.endpoints).toEqual([]);
    }
  });
});

describe("apply re-derives from gate/plans and its render (the foreign-plan cases)", () => {
  it("applies a plan the head wrote, through the plan's own render", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const plan = await putPlan(w, sha);
    const a = await createHands(w.deps)({ op: "apply", kube_plan_sha256: plan, phase: "union" });
    expect(a, JSON.stringify(a).slice(0, 2000)).toMatchObject({ ok: true, phase: "union", kube_plan_sha256: plan });
    expect(writes(w.cluster).length).toBe(
      gateRender().objects.filter(
        (o) =>
          ![
            "Role",
            "RoleBinding",
            "ClusterRole",
            "ClusterRoleBinding",
            "ValidatingAdmissionPolicy",
            "ValidatingAdmissionPolicyBinding",
          ].includes(String(o.kind)),
      ).length,
    );
  });

  it("refuses a plan the install service never wrote", async () => {
    const w = world();
    expect(await createHands(w.deps)({ op: "apply", kube_plan_sha256: "e".repeat(64), phase: "union" })).toMatchObject({
      ...FOREIGN,
      phase: "union",
      applied: [],
    });
    expect(touched(w.cluster)).toBe(0);
  });

  it("refuses a plan record that does not hash to its name", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const plan = await putPlan(w, sha);
    const rec = JSON.parse(Buffer.from(w.bucket.objects.get(kubePlanKey(plan)) as Uint8Array).toString()) as O;
    (rec.plan as { left_in_place: number }).left_in_place = 7;
    w.bucket.objects.set(kubePlanKey(plan), enc(rec));
    const before = touched(w.cluster);
    expect(await createHands(w.deps)({ op: "apply", kube_plan_sha256: plan, phase: "union" })).toMatchObject(FOREIGN);
    expect(touched(w.cluster)).toBe(before);
  });

  it("refuses a plan whose render pointer names another render", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const plan = await putPlan(w, sha);
    const other = putRender(w, gateRender({ values_sha256: "c".repeat(64) }));
    const rec = JSON.parse(Buffer.from(w.bucket.objects.get(kubePlanKey(plan)) as Uint8Array).toString()) as O;
    w.bucket.objects.set(kubePlanKey(plan), enc({ ...rec, render_sha256: other }));
    expect(await createHands(w.deps)({ op: "apply", kube_plan_sha256: plan, phase: "union" })).toMatchObject(FOREIGN);
    expect(writes(w.cluster)).toEqual([]);
  });

  it("refuses a plan the cluster no longer gives (a replayed plan)", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const plan = await putPlan(w, sha);
    const hands = createHands(w.deps);
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "union" })).toMatchObject({ ok: true });
    const n = writes(w.cluster).length;
    // Without the head's ownership handoff, the union's content-addressed ConfigMaps are unrecorded newborns that are
    // never adopted: the replay is refused with the delete-by-UID instruction, before any write.
    const replay = await hands({ op: "apply", kube_plan_sha256: plan, phase: "union" });
    expect(replay.ok).toBe(false);
    expect(JSON.stringify(replay)).toContain("has unfinished creation ownership");
    expect(JSON.stringify(replay)).toContain("kubectl delete --raw");
    expect(writes(w.cluster).length).toBe(n);
  });

  it("re-derives a narrow as it does a union", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const plan = await putPlan(w, sha);
    const hands = createHands(w.deps);
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "union" })).toMatchObject({ ok: true });
    const n = writes(w.cluster).length;
    // The release is not stocked: a narrow re-verifies it and refuses.
    for (const k of [...w.bucket.objects.keys()].filter((k) => k.startsWith("stock/"))) w.bucket.objects.delete(k);
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "narrow" })).toMatchObject({
      ...FOREIGN,
      phase: "narrow",
    });
    // The render is replaced under its name: refused before any request.
    const v = world();
    const sha2 = putRender(v, gateRender());
    const plan2 = await putPlan(v, sha2);
    expect(await createHands(v.deps)({ op: "apply", kube_plan_sha256: plan2, phase: "union" })).toMatchObject({
      ok: true,
    });
    v.bucket.objects.set(renderKey(sha2), enc(gateRender({ objects: objects(`${REPO}@sha256:${"9".repeat(64)}`) })));
    const m = writes(v.cluster).length;
    expect(await createHands(v.deps)({ op: "apply", kube_plan_sha256: plan2, phase: "narrow" })).toMatchObject(FOREIGN);
    expect(writes(w.cluster).length).toBe(n);
    expect(writes(v.cluster).length).toBe(m);
    // A completed union does not establish running pods.
    const u = world();
    const sha3 = putRender(u, gateRender());
    const plan3 = await putPlan(u, sha3);
    const hu = createHands(u.deps);
    expect(await hu({ op: "apply", kube_plan_sha256: plan3, phase: "union" })).toMatchObject({ ok: true });
    // The head records the completed union (gate/applied/), which the hands now require.
    u.bucket.objects.set(appliedKey(plan3), unionRecordBytes(plan3));
    expect(await hu({ op: "apply", kube_plan_sha256: plan3, phase: "narrow" })).toMatchObject({
      ok: false,
      applied: [],
    });
  });

  // A same-account invoker of the hands must not be able to send a narrow the head never
  // would: one whose union the head did not record, or an older completed plan's while another union stands, which
  // would narrow the images policy to the old release under the new release's rollout.
  it("refuses a narrow with no recorded union, and an older completed plan's narrow replayed under a newer union", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const plan = await putPlan(w, sha);
    const hands = createHands(w.deps);
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "union" })).toMatchObject({ ok: true });
    const n = writes(w.cluster).length;
    // No gate/applied record, or one with other bytes: refused before any request.
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "narrow" })).toMatchObject(FOREIGN);
    w.bucket.objects.set(appliedKey(plan), enc({ kube_plan_sha256: plan, phase: "narrow" }));
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "narrow" })).toMatchObject(FOREIGN);
    expect(writes(w.cluster).length).toBe(n);
    // The union recorded: the narrow goes.
    w.bucket.objects.set(appliedKey(plan), unionRecordBytes(plan));
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "narrow" })).toMatchObject({
      ok: false,
      applied: [],
    });
  });

  it("refuses a plan record for another cluster than its render", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const r = gateRender();
    const p = await kubeDryRun({
      ...r,
      cluster_arn: "arn:aws:eks:eu-west-1:111122223333:cluster/other",
      rendered: r.objects,
      client: new FakeCluster(),
    });
    const name = kubePlanSha256(p.plan);
    w.bucket.objects.set(kubePlanKey(name), enc({ v: 1, render_sha256: sha, plan: p.plan }));
    expect(await createHands(w.deps)({ op: "apply", kube_plan_sha256: name, phase: "union" })).toMatchObject(FOREIGN);
    expect(touched(w.cluster)).toBe(0);
  });
});

// After an apply, the hands read the controllers' status on the render's own objects: Ready on the SecretStore and
// each ExternalSecret, observedGeneration against generation on each TargetGroupBinding. A fake clock spends the wait.
// A status answers the union only for what the union did to the object: the plan's action, and for a change, whether a
// path outside metadata moved the generation.
describe("what the union did to each object, from its plan", () => {
  it("is created, a moved generation, metadata alone, or nothing", () => {
    const of = (action: "create" | "modify" | "unchanged", changed_paths: string[] = []) =>
      applyChangeOf({ action, changed_paths });
    expect(of("create")).toBe("created");
    expect(of("unchanged")).toBe("none");
    expect(of("modify", ["spec.targetGroupARN"])).toBe("generation");
    expect(of("modify", ['metadata.labels["a"]', "spec.refreshInterval"])).toBe("generation");
    expect(of("modify", ['metadata.labels["a"]', 'metadata.annotations["b"]', "metadata"])).toBe("metadata");
    expect(of("modify", [])).toBe("metadata");
  });
});

describe("settle reads whether the two controllers act on the applied objects", () => {
  const ESO = ["SecretStore", "ExternalSecret"];
  const ready = (status: string, reason: string) => ({ conditions: [{ type: "Ready", status, reason }] });
  async function applied(o: { binding?: boolean } = {}) {
    const w = world();
    const sha = putRender(w, gateRender({ objects: objects(TARGET, TARGET, o.binding ?? true) }));
    const plan = await putPlan(w, sha);
    const a = await createHands(w.deps)({ op: "apply", kube_plan_sha256: plan, phase: "union" });
    expect(a, JSON.stringify(a).slice(0, 2000)).toMatchObject({ ok: true });
    let t = 0;
    const slept: number[] = [];
    const deps: HandsDeps = {
      ...w.deps,
      clock: {
        now: () => t,
        sleep: (ms) => {
          slept.push(ms);
          t += ms;
          return Promise.resolve();
        },
      },
    };
    return { w, plan, deps, slept };
  }
  /** Plays a controller: sets `status` on every live object of `kinds`. */
  const play = (c: FakeCluster, kinds: readonly string[], status: (o: O) => unknown) => {
    for (const o of c.live.values()) if (kinds.includes(String(o.kind))) (o as O).status = status(o as O);
  };
  const reconciled = (o: O) => ({ observedGeneration: (o.metadata as O).generation });
  const settle = async (deps: HandsDeps, plan: string) =>
    (await createHands(deps)({ op: "settle", kube_plan_sha256: plan })) as O;

  it("Ready=True everywhere and every binding reconciled: settled at once, nothing written", async () => {
    const { w, plan, deps, slept } = await applied();
    play(w.cluster, ESO, () => ready("True", "Valid"));
    play(w.cluster, ["TargetGroupBinding"], reconciled);
    const before = writes(w.cluster).length;
    expect(await settle(deps, plan)).toEqual({
      ok: true,
      op: "settle",
      kube_plan_sha256: plan,
      controllers: {
        waited_s: 0,
        eso: { state: "settled", object: null, reason: null },
        lbc: { state: "settled", object: null, reason: null },
      },
    });
    expect(slept).toEqual([]);
    expect(writes(w.cluster).length).toBe(before);
  });

  it("no status after the whole wait: neither controller acts, said of the first object", async () => {
    const { plan, deps, slept } = await applied();
    const a = await settle(deps, plan);
    expect(a.controllers).toEqual({
      waited_s: SETTLE_WAIT_MS / 1000,
      eso: { state: "not_reconciling", object: "SecretStore wardensec-sm", reason: null },
      lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console", reason: null },
    });
    expect(slept.reduce((x, y) => x + y, 0)).toBe(SETTLE_WAIT_MS);
  });

  it("status that arrives during the wait settles it", async () => {
    const { w, plan, deps, slept } = await applied();
    const sleep = deps.clock?.sleep;
    const late: HandsDeps = {
      ...deps,
      clock: {
        now: deps.clock?.now ?? (() => 0),
        sleep: async (ms) => {
          await sleep?.(ms);
          play(w.cluster, ESO, () => ready("True", "SecretSynced"));
          play(w.cluster, ["TargetGroupBinding"], reconciled);
        },
      },
    };
    const a = await settle(late, plan);
    expect(a.controllers).toMatchObject({ eso: { state: "settled" }, lbc: { state: "settled" } });
    expect(slept).toHaveLength(1);
  });

  it.each([
    ["ValidationFailed", "ValidationFailed"],
    ["SomethingNew", "Unknown"],
  ])("records Ready=False with a fixed category for %s", async (reason, category) => {
    const { w, plan, deps } = await applied();
    play(w.cluster, ESO, (o) => (o.kind === "SecretStore" ? ready("False", reason) : ready("True", "SecretSynced")));
    play(w.cluster, ["TargetGroupBinding"], reconciled);
    expect((await settle(deps, plan)).controllers).toMatchObject({
      eso: { state: "not_ready", object: "SecretStore wardensec-sm", reason: category },
      lbc: { state: "settled" },
    });
  });

  it("a binding whose observedGeneration is behind its generation is not reconciled", async () => {
    const { w, plan, deps } = await applied();
    play(w.cluster, ESO, () => ready("True", "SecretSynced"));
    play(w.cluster, ["TargetGroupBinding"], (o) => ({ observedGeneration: Number((o.metadata as O).generation) - 1 }));
    for (const o of w.cluster.live.values()) if (o.kind === "TargetGroupBinding") (o.metadata as O).generation = 2;
    expect((await settle(deps, plan)).controllers).toMatchObject({
      eso: { state: "settled" },
      lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console" },
    });
  });

  it("a read the cluster refuses is unread, for that controller only: never settled, never a refusal", async () => {
    const { w, plan, deps } = await applied();
    play(w.cluster, ESO, () => ready("True", "SecretSynced"));
    const refusing: HandsDeps = {
      ...deps,
      kube: (e) => {
        const c = deps.kube(e);
        return {
          ...c,
          get: (ref: KubeRef) =>
            ref.kind === "TargetGroupBinding"
              ? Promise.reject(new KubeClientError("KUBE_FORBIDDEN", "GET TargetGroupBinding was forbidden"))
              : c.get(ref),
        } as ReturnType<HandsDeps["kube"]>;
      },
    };
    const before = w.cluster.calls.length;
    expect((await settle(refusing, plan)).controllers).toMatchObject({
      eso: { state: "settled" },
      lbc: { state: "unread", object: "TargetGroupBinding wardensec-console", reason: null },
    });
    expect(w.cluster.calls.slice(before).filter((c) => c.startsWith("GET ExternalSecret/"))).toHaveLength(3);
  });

  it("objects that do not exist are absent, and a render without a binding has none to read", async () => {
    const { w, plan, deps } = await applied({ binding: false });
    for (const [k, o] of [...w.cluster.live.entries()]) if (ESO.includes(String(o.kind))) w.cluster.live.delete(k);
    expect((await settle(deps, plan)).controllers).toMatchObject({
      eso: { state: "absent", object: "SecretStore wardensec-sm" },
      lbc: { state: "absent", object: null },
    });
  });

  it("refuses a plan the install service never wrote, before reaching the cluster", async () => {
    const w = world();
    const a = await createHands(w.deps)({ op: "settle", kube_plan_sha256: "e".repeat(64) });
    expect(a).toMatchObject({ ok: false, op: "settle", refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN" }] });
    expect(w.endpoints).toEqual([]);
  });

  it("keep get and list on the three kinds in their namespace on the chart's own Role, once cluster-admin is gone", () => {
    const role = objects(TARGET).find((o) => o.kind === "Role" && (o.metadata as O).name === "gate") as O;
    const rules = role.rules as { apiGroups: string[]; resources: string[]; verbs: string[] }[];
    const can = (group: string, resource: string) =>
      rules.some(
        (r) =>
          r.apiGroups.includes(group) &&
          r.resources.includes(resource) &&
          ["get", "list"].every((v) => r.verbs.includes(v)),
      );
    expect((role.metadata as O).namespace).toBe("wardensec");
    expect(can("external-secrets.io", "secretstores")).toBe(true);
    expect(can("external-secrets.io", "externalsecrets")).toBe(true);
    expect(can("elbv2.k8s.aws", "targetgroupbindings")).toBe(true);
  });
});

describe("read serves the scheduled check's fixed GETs and writes nothing", () => {
  it("reads both admission objects and every workload's pod template", async () => {
    const w = world({ unseeded: true });
    const hands = createHands(w.deps);
    const empty = (await hands({ op: "read", what: "admission" })) as { ok: true; objects: O[] };
    expect(empty.ok).toBe(true);
    expect(empty.objects.map((o) => [o.kind, o.name, o.present])).toEqual([
      ["Namespace", "wardensec", false],
      ["ValidatingAdmissionPolicy", "wardensec-images", false],
      ["ValidatingAdmissionPolicyBinding", "wardensec-images", false],
      ["ValidatingAdmissionPolicy", "wardensec-guard", false],
      ["ValidatingAdmissionPolicyBinding", "wardensec-guard", false],
    ]);
    seedAccess(w.cluster, objects(TARGET));
    const plan = await putPlan(w, putRender(w, gateRender()));
    expect(await hands({ op: "apply", kube_plan_sha256: plan, phase: "union" })).toMatchObject({ ok: true });
    const n = writes(w.cluster).length;
    const adm = (await hands({ op: "read", what: "admission" })) as { objects: O[] };
    expect(adm.objects.every((o) => o.present === true)).toBe(true);
    const wl = (await hands({ op: "read", what: "workloads" })) as { ok: true; objects: { kind: string; spec: O }[] };
    expect(wl.ok).toBe(true);
    const kinds = new Set(wl.objects.map((o) => o.kind));
    expect([...kinds].sort()).toEqual(["CronJob", "Deployment"]);
    for (const o of wl.objects) {
      const containers = o.spec.containers as O[];
      expect(containers.length).toBeGreaterThan(0);
      for (const c of containers) {
        expect(c.image).toBe(TARGET);
        expect(Object.keys(c).every((k) => ["name", "image", "command", "args", "volumeMounts"].includes(k))).toBe(
          true,
        );
      }
    }
    expect(writes(w.cluster).length).toBe(n);
    expect(w.cluster.calls.filter((c) => c.startsWith("DRYRUN ")).length).toBeGreaterThan(0);
  });
});

describe("adoption's reads: the API server's addresses and the console's rollout", () => {
  it("reads the kubernetes Service and EndpointSlice as the egress pins take them, and writes nothing", async () => {
    const w = world();
    const hands = createHands(w.deps);
    const absent = (await hands({ op: "read", what: "service.kubernetes" })) as { ok: true; objects: O[] };
    expect(absent.objects.map((o) => [o.kind, o.present])).toEqual([
      ["Service", false],
      ["EndpointSlice", false],
    ]);
    w.cluster.live.set("Service/default/kubernetes", {
      apiVersion: "v1",
      kind: "Service",
      metadata: { name: "kubernetes", namespace: "default", annotations: { note: "{{x}}" } },
      spec: { clusterIP: "172.20.0.1", ports: [{ port: 443 }] },
    });
    w.cluster.slice = {
      apiVersion: "discovery.k8s.io/v1",
      kind: "EndpointSlice",
      metadata: { name: "kubernetes", namespace: "default", labels: { "kubernetes.io/service-name": "kubernetes" } },
      addressType: "IPv4",
      endpoints: [{ addresses: ["10.0.1.10"], conditions: { ready: true } }, { addresses: ["10.0.2.10"] }],
    };
    const r = (await hands({ op: "read", what: "service.kubernetes" })) as { ok: true; objects: O[] };
    expect(r.ok).toBe(true);
    const [svc, slice] = r.objects as [O, O];
    // Fixed projections: nothing else the server sent travels.
    expect(svc.spec).toEqual({ clusterIP: "172.20.0.1" });
    expect(apiServerClusterIp(svc)).toEqual({ ok: true, value: "172.20.0.1" });
    expect(endpointSliceAddresses({ items: [slice.spec] })).toEqual({ ok: true, value: ["10.0.1.10", "10.0.2.10"] });
    expect(writes(w.cluster)).toEqual([]);
  });
});

describe("the production wiring (handsFromEnv)", () => {
  const ENV = {
    RELEASE_BUCKET: BUCKET,
    CLUSTER_ARN: CLUSTER,
    AWS_REGION: "eu-west-1",
    AWS_ACCESS_KEY_ID: "ASIAEXAMPLEEXAMPLE01",
    AWS_SECRET_ACCESS_KEY: "secret-secret-secret-secret-secret-secret",
    AWS_SESSION_TOKEN: "session-token-session-token",
  };

  function s3Over(bucket: Bucket, seen: string[]): Transport {
    return async (req: HttpRequest): Promise<HttpResponse> => {
      expect(req.host).toBe(`${BUCKET}.s3.eu-west-1.amazonaws.com`);
      expect(req.method).toBe("GET");
      const key = decodeURIComponent(req.path.slice(1));
      seen.push(key);
      const body = await bucket.get(key);
      if (body === null) {
        return {
          status: 404,
          headers: { "content-type": "application/xml" },
          body: Buffer.from("<Error><Code>NoSuchKey</Code><Message>x</Message></Error>"),
        };
      }
      return { status: 200, headers: {}, body: Buffer.from(body) };
    };
  }

  it("reads gate/ through the release bucket, takes endpoint and CA from gate/cluster.json, and sends a minted token", async () => {
    const w = world();
    const sha = putRender(w, gateRender());
    const seen: string[] = [];
    const kubeSent: HttpRequest[] = [];
    const cas: KubeEndpoint[] = [];
    const deps = handsFromEnv(ENV, {
      s3Transport: s3Over(w.bucket, seen),
      kubeTransport: (e) => {
        cas.push(e);
        return (req) => {
          kubeSent.push(req);
          return Promise.resolve({ status: 401, headers: {}, body: Buffer.from("{}") });
        };
      },
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
    });
    const a = await createHands(deps)({ op: "dryrun", render_sha256: sha });
    expect(a).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_KUBE_REFUSED", detail: "the cluster: KUBE_UNAUTHORIZED" }],
    });
    expect(seen).toContain(renderKey(sha));
    expect(seen).toContain(CLUSTER_KEY);
    expect(seen.every((k) => /^(gate|stock|sha256)\//.test(k))).toBe(true);
    expect(cas).toEqual([
      { host: "0123456789abcdef0123456789abcdef.gr7.eu-west-1.eks.amazonaws.com", port: 443, ca: PEM },
    ]);
    expect(kubeSent.length).toBe(1);
    expect(kubeSent[0]?.host).toBe(cas[0]?.host);
    expect(kubeSent[0]?.headers.authorization).toMatch(/^Bearer k8s-aws-v1\.[A-Za-z0-9_-]+$/);
  });

  it.each(["setup", "gitops"] as const)(
    "keeps both signed repositories until real pod convergence in both directions (%s)",
    async (delivery) => {
      const w = world({ stocked: false, unseeded: true });
      const old = release({ name: "v0.1.0-alpha.2" });
      const next = release({ seq: 16, name: "v0.1.0-alpha.3", minLauncher: 3 });
      const index = indexText({ serial: 1, releases: [old, next] });
      stock(w.bucket, old, [index]);
      stock(w.bucket, next, [index]);
      const oldRef = `${REPO}@${old.m.image.index}`;
      const nextRepo = "111122223333.dkr.ecr.eu-west-1.amazonaws.com/wardensec/abcd2345/wardensec";
      const nextRef = `${nextRepo}@${next.m.image.index}`;
      const pods: KubeObject[] = [];
      const replicaSets: KubeObject[] = [];
      const jobs: KubeObject[] = [];
      let listDrops = false;
      const kube = apiServerTransport(w.cluster);
      const deps = handsFromEnv(
        { ...ENV, INSTALL_ID: "abcd2345" },
        {
          s3Transport: s3Over(w.bucket, []),
          kubeTransport: () => async (req) => {
            if (/\/(pods|replicasets|jobs)$/.test(req.path)) {
              const isPods = req.path.endsWith("/pods");
              if (isPods && listDrops) return { status: 403, headers: {}, body: Buffer.from("{}") };
              const items = isPods ? pods : req.path.endsWith("/jobs") ? jobs : replicaSets;
              const token = new URLSearchParams(req.queryString).get("continue");
              return {
                status: 200,
                headers: {},
                body: Buffer.from(
                  JSON.stringify({
                    kind: isPods ? "PodList" : req.path.endsWith("/jobs") ? "JobList" : "ReplicaSetList",
                    metadata: { resourceVersion: "42", ...(token === null ? { continue: "rest" } : {}) },
                    // Put the live-event reader on the second page to catch silent truncation.
                    items: token === null ? items.slice(0, 2) : items.slice(2),
                  }),
                ),
              };
            }
            return await kube(req);
          },
          builtInRoot: BUILT_IN,
          allowTestRoots: true,
        },
      );
      const invoke = createHands(deps);
      function roll(ref: string, manifests: typeof old.m.image.platforms, rev: string) {
        pods.length = 0;
        replicaSets.length = 0;
        for (const schedule of objects(ref).filter((o) => o.kind === "CronJob")) {
          const metadata = schedule.metadata as O;
          metadata.uid = metadata.name;
          metadata.resourceVersion = rev;
          w.cluster.live.set(`CronJob/wardensec/${metadata.name}`, schedule);
        }
        const live = objects(ref).filter((o) => o.kind === "Deployment");
        expect(live).toHaveLength(4);
        for (const [offset, d] of live.entries()) {
          const name = (d.metadata as O).name as string;
          const meta = { namespace: "wardensec", annotations: { "deployment.kubernetes.io/revision": rev } };
          const hash = `hash-${rev}-${offset}`;
          const uid = `deploy-${offset}`;
          const rsUid = `rs-${hash}`;
          const spec = d.spec as O;
          const dTemplate = spec.template as O;
          replicaSets.push({
            kind: "ReplicaSet",
            metadata: {
              ...meta,
              name: hash,
              uid: rsUid,
              labels: { "pod-template-hash": hash },
              ownerReferences: [{ kind: "Deployment", uid, controller: true }],
            },
            spec: { replicas: 1, template: { ...dTemplate, metadata: { labels: { "pod-template-hash": hash } } } },
          });
          const podSpec = dTemplate.spec as O;
          (d.metadata as O) = { ...(d.metadata as O), ...meta, uid, generation: Number(rev), resourceVersion: rev };
          spec.replicas = 1;
          d.status = {
            observedGeneration: Number(rev),
            replicas: 1,
            readyReplicas: 1,
            updatedReplicas: 1,
            availableReplicas: 1,
            conditions: [
              { type: "Available", status: "True" },
              { type: "Progressing", status: "True" },
            ],
          };
          w.cluster.live.set(`Deployment/wardensec/${name}`, d);
          pods.push({
            kind: "Pod",
            metadata: {
              ...meta,
              name: hash,
              uid: `pod-${hash}`,
              labels: { app: name, "pod-template-hash": hash },
              ownerReferences: [{ kind: "ReplicaSet", uid: rsUid, controller: true }],
            },
            spec: podSpec,
            status: {
              phase: "Running",
              conditions: [{ type: "Ready", status: "True" }],
              containerStatuses: [
                {
                  name: "container",
                  ready: true,
                  state: { running: {} },
                  imageID: `containerd://${ref.split("@")[0]}@${manifests[offset === 0 ? "linux/amd64" : "linux/arm64"].manifest}`,
                },
              ],
            },
          });
        }
      }
      const previousObjects = objects(oldRef, oldRef, false, old.sha).map(legacyImages);
      seedAccess(w.cluster, previousObjects);
      for (const o of gateObjects(previousObjects, delivery)) expect((await w.cluster.apply(o)).ok).toBe(true);
      roll(oldRef, old.m.image.platforms, "1");
      seedAccess(w.cluster, objects(nextRef, nextRef, false, next.sha).map(legacyImages), {
        sha256: old.sha,
        image: oldRef,
      });
      const policies = (refs: string[]) => {
        for (const name of ["wardensec-images", "wardensec-guard"]) {
          const active = activeImages(w.cluster, name);
          expect(active?.wardensec).toEqual([refs[0]]);
          expect(active?.["wardensec-console"]).toEqual(refs);
          expect(active?.["wardensec-egress"]).toEqual(refs);
        }
      };
      const step = async (target: typeof old, ref: string, predecessor: typeof old) => {
        const r = gateRender({
          release_sha256: target.sha,
          previous_release_sha256: predecessor.sha,
          delivery,
          objects: gateObjects(objects(ref, ref, false, target.sha).map(legacyImages), delivery),
        });
        const hash = putRender(w, r);
        const plan = await invoke({ op: "dryrun", render_sha256: hash });
        if (!plan.ok || !("op" in plan) || plan.op !== "dryrun") throw new Error(JSON.stringify(plan));
        const id = plan.kube_plan_sha256;
        w.bucket.objects.set(kubePlanKey(id), enc({ v: 1, render_sha256: hash, plan: plan.plan }));
        expect(await invoke({ op: "apply", phase: "union", kube_plan_sha256: id })).toMatchObject({ ok: true });
        w.bucket.objects.set(appliedKey(id), unionRecordBytes(id));
        return () => invoke({ op: "apply", phase: "narrow", kube_plan_sha256: id });
      };
      const forward = await step(next, nextRef, old);
      // what holds the narrow is said as it is: a rollout still converging is asked again (PENDING), a real
      // difference from the release stops at once (DRIFT), a stalled roll is STALLED.
      const held = async (run: () => Promise<unknown>) =>
        ((await run()) as { refusals?: { code: string; detail: string }[] }).refusals?.[0];
      policies([nextRef, oldRef]);
      expect(await forward()).toMatchObject({ ok: false });
      policies([nextRef, oldRef]);
      roll(nextRef, next.m.image.platforms, "2");
      const oldSchedule = objects(oldRef).find(
        (o) => o.kind === "CronJob" && (o.metadata as O).name === "wardensec",
      ) as KubeObject;
      const oldJobTemplate = ((oldSchedule.spec as O).jobTemplate as O).spec;
      const currentSchedule = w.cluster.live.get("CronJob/wardensec/wardensec") as KubeObject;
      w.cluster.live.set("CronJob/wardensec/wardensec", {
        ...oldSchedule,
        metadata: currentSchedule.metadata,
      });
      expect(await held(forward)).toEqual({
        code: "GATE_KUBE_DRIFT",
        evidence: { read: "pod census differences", expected: "0", observed: "1" },
        detail:
          "the live pods differ from the release: wardensec: its job template names another image or service account than the release's; both images remain admitted",
      });
      w.cluster.live.set("CronJob/wardensec/wardensec", currentSchedule);
      // An incomplete Job can create a predecessor pod even at active=0.
      const predecessor = {
        kind: "Job",
        metadata: {
          uid: "previous-preview",
          namespace: "wardensec",
          ownerReferences: [{ kind: "CronJob", uid: "wardensec", controller: true }],
        },
        spec: oldJobTemplate,
        status: { active: 0 },
      };
      jobs.push(predecessor);
      expect((await held(forward))?.code).toBe("GATE_KUBE_ROLLOUT_PENDING");
      predecessor.status = {
        active: 0,
        conditions: [{ type: "Complete", status: "True" }],
      } as typeof predecessor.status;
      const reader = pods.find((pod) => ((pod.metadata as O).labels as O).app === "wardensec-lane") as KubeObject;
      const status = reader.status as { containerStatuses: O[] };
      const container = status.containerStatuses[0] as O;
      const readerSet = replicaSets.find(
        (rs) =>
          ((rs.metadata as O).labels as O)["pod-template-hash"] ===
          ((reader.metadata as O).labels as O)["pod-template-hash"],
      ) as KubeObject;
      const rsMetadata = readerSet.metadata as O;
      const annotations = rsMetadata.annotations as O;
      rsMetadata.annotations = { ...annotations, "deployment.kubernetes.io/revision": "1" };
      expect((await held(forward))?.code).toBe("GATE_KUBE_ROLLOUT_PENDING");
      rsMetadata.annotations = annotations;
      const deployment = w.cluster.live.get(
        `Deployment/wardensec/${((reader.metadata as O).labels as O).app}`,
      ) as KubeObject;
      const health = deployment.status as O;
      const conditions = health.conditions;
      health.conditions = [{ type: "Progressing", status: "False", reason: "ProgressDeadlineExceeded" }];
      const failure = await invoke({ op: "rollout", release_sha256: next.sha });
      expect(failure).toMatchObject({ ok: true, proof: { lane: "failed" } });
      expect((await held(forward))?.code).toBe("GATE_KUBE_ROLLOUT_STALLED");
      health.conditions = conditions;
      const expected = container.imageID;
      container.imageID = `${REPO}@${next.m.image.platforms["linux/arm64"].manifest}`;
      expect((await held(forward))?.code).toBe("GATE_KUBE_DRIFT");
      container.imageID = `${nextRepo}@${next.m.image.platforms["linux/arm64"].config}`;
      expect(await held(forward)).toMatchObject({
        detail: expect.stringContaining("runs an image this release does not sign"),
        evidence: {
          read: "pod census",
          expected: next.m.image.index,
          observed: next.m.image.platforms["linux/arm64"].config,
        },
      });
      container.imageID = expected;
      listDrops = true;
      expect(await forward()).toMatchObject({ ok: false });
      listDrops = false;
      policies([nextRef, oldRef]);
      expect(await forward()).toMatchObject({ ok: true });
      policies([nextRef]);

      const backward = await step(old, oldRef, next);
      policies([oldRef, nextRef]);
      expect(await backward()).toMatchObject({ ok: false });
      roll(oldRef, old.m.image.platforms, "3");
      jobs.push({
        ...predecessor,
        spec: JSON.parse(JSON.stringify(oldJobTemplate).replaceAll(oldRef, nextRef)),
        status: { active: 0 },
      });
      expect(await backward()).toMatchObject({ ok: false });
      policies([oldRef, nextRef]);
      jobs.pop();

      const extra = structuredClone(pods[0] as KubeObject);
      Object.assign(extra.metadata as O, { uid: "old-still-terminating", deletionTimestamp: "2026-10-19T00:00:00Z" });
      pods.push(extra);
      expect((await held(backward))?.code).toBe("GATE_KUBE_ROLLOUT_PENDING");
      policies([oldRef, nextRef]);
      pods.pop();
      expect(await backward()).toMatchObject({ ok: true });
      policies([oldRef]);
    },
  );

  it("treats an absent gate object as absent, and refuses a malformed configuration", async () => {
    const w = world();
    const deps = handsFromEnv(ENV, { s3Transport: s3Over(w.bucket, []), builtInRoot: BUILT_IN, allowTestRoots: true });
    expect(await createHands(deps)({ op: "apply", kube_plan_sha256: "f".repeat(64), phase: "union" })).toMatchObject({
      ...FOREIGN,
      refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN", detail: "the install service wrote no plan by that hash" }],
    });
    expect(() => handsFromEnv({ ...ENV, CLUSTER_ARN: "" })).toThrow();
    expect(() => handsFromEnv({ ...ENV, RELEASE_BUCKET: "Not_A_Bucket" })).toThrow();
  });
});
