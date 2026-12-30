import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseAllDocuments } from "yaml";
import { refusedAdoptionReads } from "../../tools/adoption-asks.js";
import { sealApproval } from "../applier/closure.js";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import * as elb from "../awslite/svc/elbv2.js";
import { chartValues, renderChart } from "../chart/render.js";
import { valuesForRender } from "../install/__fixtures__/value-env.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { buildDeploymentReview, deploymentReviewKey, edgeCutover } from "../install/deployment-review.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { canonTemplate } from "../release/canon.js";
import { installImageRepositoryUri } from "../release/image-source.js";
import { stockKey } from "../release/stock.js";
import { cloudFormationUpdates } from "../setup/__fixtures__/observe-update.js";
import { reviewEdgeCutover, reviewUpgradeDeployments } from "../setup/deployment-review.js";
import { eksAccessManifest } from "../setup/eks-access.js";
import { s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { keeperId } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { adoptionImage, adoptionRegistry } from "./__fixtures__/adoption-image.js";
import {
  ACCOUNT,
  CLUSTER_VERSION,
  CONTEXT,
  ENV,
  HeadWorld,
  headRelease,
  INSTALL,
  POOL,
  REGION,
  startingValues,
} from "./__fixtures__/head-world.js";
import { signAdoption as sign } from "./__fixtures__/sign-adoption.js";
import { T0 } from "./__fixtures__/stocked.js";
import { chartFilesOf } from "./adopt.js";
import type { GateResponse } from "./api.js";
import { invokeGate } from "./handler.js";
import { readJournal } from "./journal.js";
import { enforceScannerProbe } from "./kube/__fixtures__/admin-access.js";
import { FakeCluster } from "./kube/__fixtures__/apiserver-defaults.js";
import { apiServerTransport } from "./kube/__fixtures__/apiserver-http.js";
import { rolloutController, rolloutListReply } from "./kube/__fixtures__/rollout-controller.js";
import { rolloutRole } from "./kube/hands.js";
import { cacheRepositoryOf } from "./pullthrough.js";
import * as regional from "./regional-audit-reconcile.js";
import { verifyStocked } from "./release-load.js";

const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
type O = Record<string, unknown>;

beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

const KUBE_CONTEXT = {
  functionName: "wardensec-gate-kube",
  invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-kube:live`,
  getRemainingTimeInMillis: () => 890_000,
};

const EDGE_LINE = JSON.stringify(valuesForRender)
  .replaceAll("eu-central-1", REGION)
  .replaceAll("111111111111", ACCOUNT)
  .replace("wardensec-edge-abcdefgh.auth.", `wardensec-edge-${INSTALL}.auth.`)
  .replace("/wardensec-abcdefgh-e1/", `/wardensec-${INSTALL}-e1/`)
  .replace("wardensec/abcdefgh/", `wardensec/${INSTALL}/`);

const legacyGate = (release: ReturnType<typeof adoptionImage>) => ({
  ...release,
  opts: { ...release.opts, legacyGateArchive: true },
});
const previous = legacyGate(adoptionImage(15, "v1.4.2", false));
const candidate = legacyGate(adoptionImage(16, "v1.4.3", false));
const repository = installImageRepositoryUri(ACCOUNT, REGION, INSTALL);

/** The gate and hands handlers with the deployed chart and controller readbacks. */
async function world(
  { legacy = false, withoutPods = false } = {},
  intercept?: (req: Parameters<HeadWorld["transport"]>[0]) => Awaited<ReturnType<HeadWorld["transport"]>> | undefined,
) {
  const w = new HeadWorld(legacy ? headRelease() : headRelease(previous.opts));
  w.L.t = T0 + 2 * DAY;
  const zip = w.rel.m.files["wardensec-gate.zip"]?.sha256 as string;
  const zipVersion = w.release.latest(`sha256/${zip}`)?.versionId;
  w.stack("base", startingValues("base"), {
    InstallId: INSTALL,
    ImageRepositoryUri: repository,
  });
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
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL, ValuesForRender: EDGE_LINE });
  w.stack(
    "gate",
    startingValues("gate", {
      GateBootstrap: "no",
      AuthorityBucket: ENV.AUTHORITY_BUCKET,
      ...(zipVersion === undefined ? {} : { GateZipKey: "stock", GateZipSha256: zip, GateZipVersion: zipVersion }),
    }),
    {
      ImageCacheRepositoryUri: cacheRepositoryOf(ENV.CLUSTER_ARN) as string,
    },
  );
  if (!legacy)
    w.liveGate = {
      template: Buffer.from(w.rel.contents.get("wardensec-gate.yaml") as Uint8Array).toString(),
      digest: Buffer.from(zip, "hex").toString("base64"),
      version: "1",
    };
  w.genesis();

  const cluster = new FakeCluster();
  cluster.controllers = "running";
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
  let podsReadable = !withoutPods;
  let failCandidate = false;
  const controller = rolloutController(
    cluster,
    (name, image) => failCandidate && name === "wardensec-console" && image.endsWith(candidate.image.index),
  );
  // The administrator's review of `release` over the running `prior`, as setup applies it before the adoption.
  const review = (release: HeadWorld["rel"], chart: Uint8Array, prior: HeadWorld["rel"]) => {
    const arn = JSON.parse(EDGE_LINE).tg_console_arn as string;
    const manifest = eksAccessManifest(
      chart,
      release.m.chart.tgz_sha256,
      INSTALL,
      CLUSTER_VERSION,
      `${repository}@${release.m.image.index}`,
      release.sha,
      { sha256: prior.sha, image: `${repository}@${prior.m.image.index}` },
      arn.slice(0, arn.lastIndexOf("/") + 1),
    );
    for (const doc of parseAllDocuments(manifest)) {
      const obj = doc.toJS();
      if (obj.kind !== "Namespace") cluster.put(obj);
    }
  };
  if (!legacy) {
    const chart = chartFilesOf(previous.opts.chart, w.rel.m.chart.tgz_sha256);
    const values = { ...(chartValues(chart) as O), image: { ref: `${repository}@${previous.image.index}` } };
    Object.assign((values as O).aws as O, { installId: INSTALL });
    const objects = renderChart(chart, values).objects;
    for (const o of objects) cluster.put(rolloutRole(o), controller.observe);
    for (const o of objects.filter((o) => o.kind === "ExternalSecret" || o.kind === "SecretStore")) {
      if (!(await cluster.apply(o)).ok) throw new Error("the fixture's installed secret resources did not reconcile");
    }
    const arn = JSON.parse(EDGE_LINE).tg_console_arn as string;
    const ns = cluster.live.get("Namespace//wardensec");
    if (!ns) throw new Error("missing fixture namespace");
    Object.assign((ns.metadata as { annotations: O }).annotations, {
      "wardensec.ai/current-generation": w.rel.sha,
      "wardensec.ai/scanner-generation": w.rel.sha,
      "wardensec.ai/console-target-arn": arn,
    });
    // Each candidate in this fixture has completed the administrator review before the gate runs.
    const stock = w.addRelease.bind(w);
    w.addRelease = (options) => {
      const release = stock(options);
      if (!options.chart) return release;
      review(release, options.chart, w.rel);
      return release;
    };
    enforceScannerProbe(cluster);
    cluster.calls.length = 0;
  }
  const snapshots: string[] = [];
  const kube = apiServerTransport(cluster, controller.observe);
  let at = w.L.t + MIN;
  const transport: typeof w.transport = async (req) =>
    intercept?.(req) ?? adoptionRegistry(req, ACCOUNT, [candidate, previous]) ?? (await w.transport(req));
  // The requests the install service's head sends as its own role, apart from the hands function's.
  const headRequests: Parameters<typeof w.transport>[0][] = [];
  const hooks = (head = false) => ({
    transport: head
      ? (req: Parameters<typeof w.transport>[0]) => {
          headRequests.push(req);
          return transport(req);
        }
      : transport,
    kubeTransport: () => (req: Parameters<typeof kube>[0]) => {
      const plural = req.path.split("/").at(-1) ?? "";
      const rollout = rolloutListReply(plural, controller, podsReadable);
      if (rollout === undefined) return kube(req);
      snapshots.push(plural);
      return Promise.resolve(rollout);
    },
    allowTestRoots: true,
    builtInRoot: FIXTURE_ROOT_1,
    now: () => at,
    random: (n: number) => new Uint8Array(n).fill((at / MIN) % 251),
    sleep: () => Promise.resolve(),
  });
  w.functions.set("wardensec-gate-kube", (payload) => invokeGate(payload, KUBE_CONTEXT, ENV, hooks()));
  const call = (event: unknown, t?: number, functionVersion?: string) => {
    if (t !== undefined) at = t;
    return invokeGate(event, { ...CONTEXT, functionVersion }, ENV, hooks(true)) as Promise<GateResponse>;
  };
  await call({
    op: "plan",
    release_sha256: w.rel.sha,
    index_chain: w.indexChain,
    stack: "wardensec-hub",
    keeper_params: {},
  });
  return {
    w,
    call,
    headRequests,
    cluster,
    snapshots,
    review,
    at: () => at,
    restorePods: () => {
      podsReadable = true;
    },
    failNext: () => {
      failCandidate = true;
    },
  };
}

const journalOf = (w: HeadWorld) => {
  const keys = w.release.objects.filter((o) => o.key.startsWith("gate/reconcile/")).map((o) => o.key);
  return readJournal(new Uint8Array(w.release.latest([...keys].sort()[0] as string)?.body as Buffer));
};

describe("release.adopt through the gate's handler", () => {
  it("persists the running baseline and checks both physical attachments around each signed Edge transition", async () => {
    const { w, call, cluster } = await world();
    await call({ op: "reconcile" });
    const file = "wardensec-edge.yaml";
    const edge = w.stacks.get("wardensec-edge");
    const original = w.rel.contents.get(file);
    if (!edge || !original) throw new Error("missing Edge stack");
    edge.template = Buffer.from(original).toString();
    Object.assign(edge.params, {
      InstallId: INSTALL,
      Release: w.rel.m.release,
      EdgeGeneration: "1",
      EdgeDeletionProtection: "on",
      EdgeTraffic: "active",
    });
    const incoming = edge.template.replace("Scheme: internet-facing", "Scheme: internal");
    expect(incoming).not.toBe(edge.template);
    const next = w.addRelease({ ...candidate.opts, files: { ...candidate.opts.files, [file]: Buffer.from(incoming) } });
    const store = { get: async (key: string) => w.release.latest(key)?.body ?? null };
    const prior = await verifyStocked(store, w.rel.sha, FIXTURE_ROOT_1, true);
    if (!prior.ok) throw new Error(prior.detail);
    const before = {
      stack_id: edge.id,
      parameters: { ...edge.params },
      template_sha256: sha(canonTemplate(original).toString()),
    };
    const target: DeploymentIntent = {
      v: 2,
      account: ACCOUNT,
      region: REGION,
      install_id: INSTALL,
      release_sha256: next.sha,
      target: { kind: "stack", name: "wardensec-edge" },
      template_sha256: sha(incoming),
      before_sha256: sha("start"),
      code: { SignerFunction: sha("signer") },
      nonce: sha("nonce"),
      parameters: { ...edge.params, Release: next.m.release },
    };
    const phases = reviewEdgeCutover(
      before,
      prior.release,
      target,
      sha(canonTemplate(Buffer.from(incoming)).toString()),
    );
    if (!phases) throw new Error("missing Edge phases");
    const review = buildDeploymentReview(phases);
    if (!review) throw new Error("missing Edge review");
    expect(edgeCutover(review.intents)).toEqual(phases);
    expect(buildDeploymentReview(phases.slice(1))).toBeNull();
    expect(buildDeploymentReview([target, target])).toBeNull();
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    const signed = sign(w, next, w.rel, review.commitment);
    const old = edge.outputs.AlbArn as string;
    const replacement = old.replace("-e1/", "-e2/");
    let groups = [[old], [old]];
    const client = elb.elbV2Client;
    vi.spyOn(elb, "elbV2Client").mockImplementation((opts) => ({
      ...client(opts),
      loadBalancerProtection: async () => edge.params.EdgeDeletionProtection === "on",
      describeTargetGroups: async (_token, arns) => ({
        items: (arns ?? []).map((arn, i) => ({ arn, targetType: "ip", loadBalancerArns: groups[i] ?? [] })),
        next: null,
      }),
    }));
    const sent: DeploymentIntent[] = [];
    const recorded: boolean[] = [];
    w.functions.set("wardensec-applier", (payload) => {
      const request = payload as { intent: string };
      const intent = JSON.parse(request.intent) as DeploymentIntent;
      recorded.push(
        w.release.objects.some((o) => o.key.startsWith(`gate/edge-transfer/${INSTALL}/intent/`)) &&
          w.release.latest(`gate/rollout-baseline/${signed.body_sha256}.txt`)?.body.toString() === w.rel.sha,
      );
      sent.push(intent);
      Object.assign(edge.params, intent.parameters);
      if (intent.parameters.EdgeGeneration === "2") {
        edge.template = incoming;
        edge.outputs.AlbArn = replacement;
      }
      return Promise.resolve({ ok: true });
    });
    let minutes = 0;
    const ring = async (count: number) => {
      await call({ op: "reconcile" }, w.L.t + ++minutes * MIN);
      const j = journalOf(w);
      expect(sent.map(deploymentIntentSha256), JSON.stringify([j?.adoption, j?.refusals?.slice(-2)])).toEqual(
        phases.slice(0, count).map(deploymentIntentSha256),
      );
    };
    const first = phases[0];
    if (!first) throw new Error("missing first change");
    expect(
      await call(
        {
          op: "deploy",
          request: {
            op: "apply",
            intent: canon(first),
            approval_sha256: signed.body_sha256,
            intent_hashes: review.intents.map(deploymentIntentSha256),
          },
        },
        w.L.t + MIN,
      ),
    ).toMatchObject({
      ok: false,
      refusals: [expect.objectContaining({ code: "GATE_EXECUTE_PENDING" })],
    });
    expect(sent).toHaveLength(0);
    await ring(1);
    await ring(2);
    groups = [[], [old]];
    await ring(2);
    groups = [[], []];
    await ring(3);
    await ring(4);
    groups = [[replacement], []];
    await ring(4);
    groups = [[replacement], [replacement]];
    await ring(5);
    expect(recorded).toEqual([true, true, true, true, true]);
    expect(cluster.calls.some((c) => c.startsWith("APPLY "))).toBe(false);
    // A runtime read can record completion before the bell advances the workload.
    await call({ op: "runtime" }, w.L.t + ++minutes * MIN);
    expect(w.release.latest(`gate/edge-transfer/${INSTALL}/complete/2`)).toBeDefined();
    await ring(5);
    expect(journalOf(w)?.adoption).toMatchObject({ phase: "watching", previous_sha256: w.rel.sha });
    expect(cluster.calls).toContain("APPLY Deployment/wardensec/wardensec-console");
  });

  it("leaves the incoming chart to a fresh invocation of the live gate", async () => {
    const { w, call, cluster } = await world();
    await call({ op: "reconcile" });
    const next = w.addRelease({ ...candidate.opts, gateZip: Buffer.from("updated gate renderer") });
    const digest = next.m.files["wardensec-gate.zip"]?.sha256;
    const versionId = w.release.latest(`sha256/${digest}`)?.versionId;
    if (!digest || !versionId) throw new Error("missing updated gate archive");
    const intent: DeploymentIntent = {
      v: 2,
      account: ACCOUNT,
      region: REGION,
      install_id: INSTALL,
      target: { kind: "stack", name: "wardensec-gate" },
      release_sha256: next.sha,
      template_sha256: next.m.files["wardensec-gate.yaml"]?.sha256 ?? "",
      before_sha256: sha("installed gate"),
      nonce: sha("gate upgrade"),
      parameters: { ...w.live("gate"), GateZipSha256: digest, GateZipVersion: versionId },
      code: {},
    };
    const review = buildDeploymentReview([intent]);
    if (!review || !w.liveGate) throw new Error("missing gate fixture");
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    const signed = sign(w, next, w.rel, review.commitment);
    const live = w.liveGate;
    let submissions = 0;
    w.functions.set("wardensec-applier", () => {
      submissions++;
      Object.assign(w.live("gate"), intent.parameters);
      w.liveGate = { ...live, digest: Buffer.from(digest, "hex").toString("base64"), version: "2" };
      return Promise.resolve({ ok: true });
    });
    const hands = w.functions.get("wardensec-gate-kube");
    if (!hands) throw new Error("missing hands fixture");
    const sent: string[] = [];
    w.functions.set("wardensec-gate-kube", (payload) => {
      sent.push((payload as { op: string }).op);
      return hands(payload);
    });
    for (const [index, version] of [undefined, "1"].entries()) {
      await call({ op: "reconcile" }, w.L.t + (index + 1) * MIN, version);
      expect(submissions).toBe(1);
      expect(sent).not.toContain("rollout.prepare");
      expect(sent).not.toContain("dryrun");
      expect(cluster.calls.some((c) => c.startsWith("APPLY "))).toBe(false);
      expect(journalOf(w)?.adoption).toMatchObject({ phase: "applying", code: "GATE_DEPLOY_NOT_SETTLED" });
      expect(w.release.latest(`gate/refusals/${signed.body_sha256}.json`)).toBeUndefined();
    }
    await call({ op: "reconcile" }, w.L.t + 3 * MIN, "2");
    expect(sent).toContain("dryrun");
    expect(journalOf(w)?.adoption).toMatchObject({ phase: "watching", release_sha256: next.sha });
    expect(submissions).toBe(1);
  });

  it("proves the running pods after signed in-place Edge, address, organization and global hub changes", async () => {
    const { w, call, cluster } = await world();
    await call({ op: "reconcile" });
    const names = ["wardensec-edge", "wardensec-address", "wardensec-org", "wardensec-hub-global"] as const;
    const files: Record<string, Uint8Array> = { ...candidate.opts.files };
    for (const name of names) {
      const file = name + ".yaml";
      const old = w.rel.contents.get(file);
      if (!old) throw new Error("missing template " + file);
      files[file] = Buffer.from(Buffer.from(old).toString().replace("Description: >-", "Description: >-\n  Updated."));
    }
    const next = w.addRelease({ ...candidate.opts, files });
    const intents: DeploymentIntent[] = names.map((name) => ({
      v: 2,
      account: ACCOUNT,
      region: name === "wardensec-hub-global" ? "us-east-1" : REGION,
      install_id: INSTALL,
      target: { kind: "stack", name },
      release_sha256: next.sha,
      template_sha256: next.m.files[`${name}.yaml`]?.sha256 ?? "",
      before_sha256: sha("prior " + name),
      nonce: sha(name),
      parameters: { InstallId: INSTALL },
      code: {},
    }));
    const review = buildDeploymentReview(intents);
    if (!review) throw new Error("missing review");
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    const signed = sign(w, next, w.rel, review.commitment);
    w.evidence.index(signed.body_sha256, review.intents.map(deploymentIntentSha256));
    for (const stack of ["address", "org", "hubGlobal"] as const) w.stack(stack, startingValues(stack));
    for (const intent of intents) {
      const stack = w.stacks.get(intent.target.name);
      if (!stack) throw new Error("missing live stack");
      stack.template = Buffer.from(files[`${intent.target.name}.yaml`] ?? []).toString();
      stack.region = intent.region;
      w.evidence.record(signed.body_sha256, canon(intent));
    }
    const edge = w.stacks.get("wardensec-edge");
    if (!edge?.template) throw new Error("missing Edge template");
    const staged = edge.template;
    edge.template = "Resources: {}";
    await call({ op: "reconcile" }, w.L.t + MIN);
    expect(cluster.calls.some((c) => c.startsWith("APPLY "))).toBe(false);
    expect(w.release.latest(`gate/rollout-baseline/${signed.body_sha256}.txt`)).toBeUndefined();
    edge.template = staged;
    await call({ op: "reconcile" }, w.L.t + 2 * MIN);
    const journal = journalOf(w);
    expect(journal?.adoption, JSON.stringify(journal?.refusals.slice(-2))).toMatchObject({
      phase: "watching",
      release_sha256: next.sha,
      previous_sha256: w.rel.sha,
    });
    expect(cluster.calls).toContain("APPLY Deployment/wardensec/wardensec-console");
    expect(w.release.objects.some((o) => o.key.startsWith("gate/edge-transfer/"))).toBe(false);
  });

  it("reserves a regional deployment for its signed release while the applier is waiting", async () => {
    const { w, call } = await world();
    const next = w.addRelease(candidate.opts);
    const region = "us-west-2";
    const intent: DeploymentIntent = {
      v: 2,
      account: ACCOUNT,
      region,
      install_id: INSTALL,
      target: { kind: "stack", name: `wardensec-member-audit-${region}` },
      release_sha256: next.sha,
      template_sha256: sha("audit"),
      before_sha256: sha("before"),
      nonce: sha("nonce"),
      code: {},
      parameters: { InstallId: INSTALL },
    };
    const review = buildDeploymentReview([intent]);
    if (!review) throw Error("missing regional review");
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    sign(w, next, w.rel, review.commitment);
    w.evidence.unread = () => true;
    const repair = vi.spyOn(regional, "reconcileRegionalAudit");
    expect(await call({ op: "reconcile" }, w.L.t + MIN)).toMatchObject({ ok: true });
    expect(repair.mock.calls.at(-1)?.[2]).toEqual(new Set([region]));
  });
  it("settles the reviewed EKS stacks and console while retaining the prepared Defend network", async () => {
    const { w, call, cluster } = await world();
    w.live("cluster").NodeGroupName = "wardensec";
    w.stageSignInFoundation();
    w.stack("defend", startingValues("defend", { DeploymentStage: "prepare" }));
    const held = structuredClone(w.stacks.get("wardensec-defend"));
    await call({ op: "reconcile" });
    const next = w.addRelease(candidate.opts);
    const verified = await verifyStocked(
      { get: (key) => Promise.resolve(w.release.latest(key)?.body ?? null) },
      next.sha,
      FIXTURE_ROOT_1,
      true,
    );
    if (!verified.ok) throw Error("unverified release");
    const review = await reviewUpgradeDeployments({
      account: ACCOUNT,
      region: REGION,
      installId: INSTALL,
      release: verified.release,
      template: (file) => next.contents.get(file) ?? null,
      current: ({ target, region, account }) => {
        const before = w.stacks.get(target.name);
        return Promise.resolve(
          before && ["wardensec-defend", "wardensec-cluster", "wardensec-hub", "wardensec-gate"].includes(target.name)
            ? {
                stack_id: before.id,
                template_sha256: sha(canonTemplate(w.rel.contents.get(target.name + ".yaml") as Uint8Array).toString()),
                parameters: before.params,
              }
            : { stack_id: null, name: target.name, region, account },
        );
      },
      hubPlacement: () => Promise.resolve({ kind: "standalone" }),
      logSettings: () => Promise.resolve({ key: w.live("gate").LogsKeyArn as string, auditor: "" }),
      signing: {},
      codeVersion: (digest) => Promise.resolve(w.release.latest("sha256/" + digest)?.versionId ?? "stocked-version"),
    });
    if (!review) throw Error("missing upgrade review");
    expect(review.intents.map((i) => i.target.name).sort()).toEqual([
      "wardensec-cluster",
      "wardensec-gate",
      "wardensec-hub",
    ]);
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    const approval = sign(w, next, w.rel, review.commitment);
    w.evidence.index(approval.body_sha256, review.intents.map(deploymentIntentSha256));
    for (const intent of review.intents) {
      const stack = w.stacks.get(intent.target.name);
      if (!stack) throw Error("missing reviewed stack");
      stack.template = Buffer.from(next.contents.get(intent.target.name + ".yaml") ?? []).toString();
      Object.assign(stack.params, intent.parameters);
      w.recordDeployment(approval.body_sha256, canon(intent));
    }
    const rollout = await call({ op: "reconcile" }, w.L.t + MIN);
    const observed = journalOf(w);
    expect(
      observed?.adoption,
      JSON.stringify([rollout, observed?.outcome, observed?.adoption_progress, observed?.refusals, observed?.records]),
    ).toMatchObject({ phase: "watching" });
    await call({ op: "reconcile" }, w.L.t + 32 * MIN);
    expect(journalOf(w)?.adoption).toMatchObject({ phase: "settled", release_sha256: next.sha });
    expect(await call({ op: "runtime" }, w.L.t + 33 * MIN)).toMatchObject({ settled_sha256: next.sha, health: "ok" });
    expect(w.live("hub").DefendEnabled).toBe("no");
    expect(w.live("cluster").DefendEnabled).toBe("no");
    expect(cluster.calls).toContain("APPLY Deployment/wardensec/wardensec-console");
    expect(w.stacks.get("wardensec-defend")).toEqual(held);
  });

  it("keeps EKS adoption waiting on a refused signed stack and rechecks the direct result", async () => {
    const { w, call } = await world();
    const next = w.addRelease(candidate.opts);
    const intent: DeploymentIntent = {
      v: 2,
      account: ACCOUNT,
      region: REGION,
      install_id: INSTALL,
      target: { kind: "stack", name: "wardensec-gate" },
      release_sha256: next.sha,
      template_sha256: sha("gate"),
      before_sha256: sha("before"),
      nonce: sha("nonce"),
      code: {},
      parameters: { InstallId: INSTALL },
    };
    const review = buildDeploymentReview([intent]);
    if (!review) throw Error("missing signed gate review");
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    const approval = sign(w, next, w.rel, review.commitment).body_sha256,
      hash = deploymentIntentSha256(intent);
    w.evidence.index(approval, [hash]);
    await sealApproval(
      approval,
      hash,
      "APPLIER_STATE_CHANGED",
      [hash],
      undefined,
      w.L.t,
      (key) => Promise.resolve(w.evidence.objects.get(key) ?? null),
      (key, bytes) => {
        w.evidence.objects.set(key, bytes);
        return Promise.resolve();
      },
    );
    const request = { op: "apply", approval_sha256: approval, intent: canon(intent), intent_hashes: [hash] };
    for (const unavailable of [false, true, false]) {
      w.evidence.unread = () => unavailable;
      await call({ op: "reconcile" }, w.L.t + MIN);
      expect(await call({ op: "deploy", request } as Parameters<typeof call>[0], w.L.t + MIN)).toMatchObject({
        ok: false,
        refusals: [{ code: unavailable ? "GATE_EXECUTE_PENDING" : "GATE_PLAN_STALE" }],
      });
      const journal = journalOf(w);
      expect(journal?.adoption ?? journal?.adoption_progress).toMatchObject({
        phase: "applying",
        code: "GATE_DEPLOY_NOT_SETTLED",
      });
      expect(journal?.records).not.toContainEqual(
        expect.objectContaining({ record_sha256: approval, authority: "gate", refusal: "GATE_PLAN_STALE" }),
      );
      expect(w.release.latest(`gate/refusals/${approval}.json`)).toBeUndefined();
      const runtime = await call({ op: "runtime" }, w.L.t + MIN);
      if (unavailable) expect(runtime).not.toHaveProperty("deployment_state_changed");
      else expect(runtime).toMatchObject({ deployment_state_changed: next.sha, settled_sha256: null });
    }
  });
  it("leaves first EKS delivery unproven until the pod census confirms it", async () => {
    const { w, call, snapshots, restorePods, at } = await world({ withoutPods: true });
    await call({ op: "reconcile" });
    expect(journalOf(w)?.adoption).toBeUndefined();
    expect(journalOf(w)?.adoption_progress).toMatchObject({ phase: "delivered", missing_read: "pod census" });
    expect(snapshots).toEqual(expect.arrayContaining(["pods", "replicasets", "jobs"]));
    restorePods();
    await call({ op: "reconcile" }, at() + MIN);
    expect(journalOf(w)?.adoption?.phase).toBe("settled");
  });

  it("refuses an EKS plan when the signed return lost its binding release facts", async () => {
    const { w, call } = await world({ legacy: true });
    const floor = w.addRelease({ seq: 18, release: "v1.4.5", salt: "floor" });
    sign(w, floor);
    const rollback = sign(w, w.rel, floor);
    const plan = (at: number) =>
      call(
        {
          op: "plan",
          stack: "wardensec-hub",
          keeper_params: {},
          index_chain: [],
          release_sha256: w.rel.sha,
        },
        at,
      );
    expect(await call({ op: "status" }, w.L.t + MIN)).toMatchObject({ adopted: { release_sha256: w.rel.sha } });
    expect(await plan(w.L.t + 2 * MIN)).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    w.putBytes(w.release, stockKey(floor.sha), Buffer.from("unreadable historical stock manifest"));
    expect(await plan(w.L.t + 3 * MIN)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED", detail: expect.stringContaining(floor.sha) }],
    });
    await call({ op: "reconcile" }, w.L.t + 4 * MIN);
    expect(journalOf(w)?.refusals).toContainEqual(
      expect.objectContaining({
        code: "GATE_ADOPT_HEALTH_UNPROVEN",
        detail: expect.stringContaining("release history"),
      }),
    );
    expect(w.release.latest(`gate/refusals/${rollback.body_sha256}.json`)).toBeUndefined();
  });

  it("records a fully measured return below the floor under its own signed hash", async () => {
    const { w, call } = await world();
    const floor = w.addRelease({ seq: 18, release: "v1.4.5", salt: "floor" });
    sign(w, floor);
    const rollback = sign(w, w.rel, floor);
    await call({ op: "reconcile" }, w.L.t + MIN);
    const receipt = {
      authority: "gate",
      record_sha256: rollback.body_sha256,
      outcome: "refused",
      refusal: "ROLLBACK_BELOW_FLOOR",
    };
    expect(
      JSON.parse(w.release.latest(`gate/refusals/${rollback.body_sha256}.json`)?.body.toString() ?? "null"),
    ).toEqual(receipt);
    expect(journalOf(w)?.records).toContainEqual(receipt);
    expect(journalOf(w)?.adoption?.release_sha256).toBe(floor.sha);
  });

  it("refuses legacy EKS adoption even when Deployment counters report it healthy", async () => {
    const { w, call, cluster, at } = await world({ legacy: true });
    await call({ op: "reconcile" });
    const next = w.addRelease({ seq: 16, release: "v1.4.3", salt: "legacy" });
    sign(w, next);
    expect(
      await call(
        {
          op: "plan",
          stack: "wardensec-hub",
          keeper_params: {},
          index_chain: [],
          release_sha256: next.sha,
        },
        w.L.t + MIN,
      ),
    ).toMatchObject({ ok: false, refusals: [{ code: "GATE_ADOPT_DIGEST_EVIDENCE_MISSING" }] });
    await call({ op: "reconcile" }, w.L.t + MIN);
    await call({ op: "reconcile" }, at() + 31 * MIN);
    expect(cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
    expect(journalOf(w)?.records).toContainEqual(
      expect.objectContaining({
        outcome: "refused",
        refusal: "GATE_CODE_MISMATCH",
        evidence: { read: "release format", expected: "present", observed: "absent" },
      }),
    );
  });

  it("renders with the gate's own reads, applies through the hands, and settles after the pod proof", async () => {
    const { w, call, cluster, at } = await world();
    await call({ op: "reconcile" });
    const next = w.addRelease(candidate.opts);
    sign(w, next);
    const start = w.requests.length;
    const r = await call({ op: "reconcile" }, w.L.t + MIN);
    expect(cloudFormationUpdates(w.requests.slice(start))).toEqual([]);
    if (!r.ok || r.op !== "reconcile") throw new Error(JSON.stringify(r));
    expect(journalOf(w)?.adoption).toMatchObject({ phase: "watching", code: null });
    // The health window passes with the console healthy: the bell narrows the images policy to this release.
    await call({ op: "reconcile" }, at() + 31 * MIN);
    const j = journalOf(w);
    expect(j?.adoption, JSON.stringify(j?.adoption)).toMatchObject({
      release_sha256: next.sha,
      phase: "settled",
      code: null,
    });
    // The hands select the namespace generation and apply workloads. The administrator owns the policy.
    const applied = cluster.calls.filter((c) => c.startsWith("APPLY "));
    expect(applied).not.toContain("APPLY ValidatingAdmissionPolicy//wardensec-images");
    expect(applied).toContain("APPLY Namespace//wardensec");
    expect(applied).toContain("APPLY Deployment/wardensec/wardensec-console");
    // The config.yaml it applied is the gate's derived document, with the install's own wiring.
    const configApply = applied.filter((c) => c.startsWith("APPLY ConfigMap/wardensec/wardensec-config-")).at(-1);
    const config = cluster.live.get((configApply ?? "").slice("APPLY ".length));
    const doc = JSON.parse(((config?.data ?? {}) as Record<string, string>)["config.yaml"] as string);
    expect(doc).toMatchObject({ instance_id: INSTALL, state: { bucket: `wardensec-state-${ACCOUNT}-${INSTALL}` } });
    // The console's genesis facts are the verified release's and the owner's, never the chart's placeholders.
    const console = cluster.live.get("Deployment/wardensec/wardensec-console") as O;
    const env = JSON.stringify(console);
    expect(env).toContain(next.sha);
    expect(env).not.toContain("owner@example.invalid");
  });

  it.each([null, "GATE_ADOPT_ROLLED_BACK", "GATE_PARAM_TRANSITION"] as const)(
    "holds a signed hub transition until readback and recognizes the running predecessor after %s",
    async (refusal) => {
      const { w, call, cluster } = await world();
      await call({ op: "reconcile" });
      const file = "wardensec-hub.yaml";
      const hub = w.stacks.get("wardensec-hub");
      const prior = w.rel.contents.get(file);
      if (!hub || !prior) throw new Error("missing hub fixture");
      hub.template = Buffer.from(prior).toString();
      const target = hub.template.replace("\n      TreatMissingData: breaching", "\n      TreatMissingData: missing");
      expect(target).not.toBe(hub.template);
      const files = { ...candidate.opts.files, [file]: Buffer.from(target) };
      let from = w.rel;
      if (refusal) {
        from = w.addRelease({ ...candidate.opts, files });
        const skipped = sign(w, from);
        w.putBytes(
          w.release,
          `gate/refusals/${skipped.body_sha256}.json`,
          Buffer.from(
            JSON.stringify({
              record_sha256: skipped.body_sha256,
              outcome: "refused",
              authority: "gate",
              refusal,
            }),
          ),
        );
      }
      const next = w.addRelease({
        ...candidate.opts,
        files,
        ...(refusal ? { seq: 17, release: "v1.4.4", predecessor: from } : {}),
      });
      sign(w, next, from);
      await call({ op: "reconcile" }, w.L.t + MIN);
      const held = journalOf(w);
      expect(
        held?.adoption,
        JSON.stringify([held?.outcome, held?.adoption_progress, held?.refusals?.slice(-2)]),
      ).toMatchObject({
        release_sha256: next.sha,
        phase: "applying",
        code: "GATE_ADOPT_HEALTH_UNPROVEN",
      });
      expect(held?.plans).toContainEqual(expect.objectContaining({ stack: "hub", executed: false }));
      expect(held?.refusals).toContainEqual(expect.objectContaining({ detail: expect.stringContaining("hub stack") }));
      expect(cluster.calls.filter((c) => c.startsWith("APPLY "))).toEqual([]);
      hub.template = target;
      await call({ op: "reconcile" }, w.L.t + 2 * MIN);
      expect(journalOf(w)?.adoption).toMatchObject({ release_sha256: next.sha, phase: "watching", code: null });
      expect(cluster.calls).toContain("APPLY Deployment/wardensec/wardensec-console");
    },
  );

  it.each([404, 503, 206])("classifies a chart archive HTTP %i before delivery and after repair", async (status) => {
    let key = "";
    const headers: Record<string, string> = status === 206 ? { "content-range": "bytes 0-0/20" } : {};
    const { w, call, cluster } = await world({}, (req) =>
      req.method === "GET" && req.path === key
        ? {
            status,
            headers,
            body:
              status === 206
                ? Buffer.from("x")
                : Buffer.from(
                    status === 404
                      ? "<Error><Code>NoSuchKey</Code></Error>"
                      : "<Error><Code>ServiceUnavailable</Code></Error>",
                  ),
          }
        : undefined,
    );
    await call({ op: "reconcile" });
    const release = w.addRelease(candidate.opts);
    const record = sign(w, release);
    key = `/sha256/${release.m.chart.tgz_sha256}`;
    await call({ op: "reconcile" }, w.L.t + MIN);
    const receipt = w.release.latest(`gate/refusals/${record.body_sha256}.json`);
    if (status === 404)
      expect(receipt && JSON.parse(receipt.body.toString()).evidence).toEqual({
        read: "chart archive",
        expected: "present",
        observed: "absent",
      });
    else {
      expect(receipt).toBeUndefined();
      expect(journalOf(w)?.refusals).toContainEqual(
        expect.objectContaining({ detail: expect.stringContaining("chart archive") }),
      );
    }
    expect(cluster.calls.some((c) => c.startsWith("APPLY "))).toBe(false);
    key = "";
    await call({ op: "reconcile" }, w.L.t + 2 * MIN);
    expect(cluster.calls.some((c) => c.startsWith("APPLY "))).toBe(status !== 404);
  });

  it("rolls back to the release that ran before when the adopted one fails console health", async () => {
    const { w, call, cluster, failNext } = await world();
    failNext();
    await call({ op: "reconcile" });
    // A keeper adopts a later release; its lock passes.
    const next = w.addRelease(candidate.opts);
    sign(w, next);
    await call({ op: "reconcile" }, w.L.t + MIN);
    expect(journalOf(w)?.adoption).toMatchObject({
      release_sha256: next.sha,
      previous_sha256: w.rel.sha,
      phase: "watching",
    });
    const image = (sha: string) =>
      JSON.stringify(cluster.live.get("Deployment/wardensec/wardensec-console")).includes(sha);
    const nextIndex = next.m.image.index.slice("sha256:".length);
    expect(image(nextIndex)).toBe(true);
    // The console's rollout misses its deadline: the next bell puts the previous release back and narrows to it. The
    // scanner's admission closes for the move back, and the census reads no scanner Job or pod still running.
    await call({ op: "reconcile" }, w.L.t + 6 * MIN);
    expect(journalOf(w)?.adoption).toMatchObject({
      release_sha256: w.rel.sha,
      rolled_back_from: next.sha,
      phase: "rolled_back",
      code: "GATE_ADOPT_ROLLED_BACK",
    });
    expect(image(w.rel.m.image.index.slice("sha256:".length))).toBe(true);
    expect(image(nextIndex)).toBe(false);
    const returned = journalOf(w);
    const previousWrites = cluster.calls.filter((operation) => operation.startsWith("APPLY "));
    await call({ op: "reconcile" }, w.L.t + 7 * MIN);
    const after = journalOf(w);
    expect(after?.adoption).toBeUndefined();
    expect(after?.last_verified_adoption).toEqual({ at_ms: returned?.at_ms, adoption: returned?.adoption });
    expect(cluster.calls.filter((operation) => operation.startsWith("APPLY "))).toEqual(previousWrites);
  });

  it.each([
    ["a failed read", 503],
    ["a revocation", null],
  ] as const)("gives %s as the reason the release before is not put back", async (_, status) => {
    let fault = "";
    const { w, call, failNext } = await world({}, (req) =>
      fault !== "" && req.method === "GET" && req.path.endsWith(fault) ? s3Error(status ?? 500, "SlowDown") : undefined,
    );
    failNext();
    await call({ op: "reconcile" });
    // Its own params.json, so that only the earlier release's read can fail.
    const params = Buffer.concat([Buffer.from(w.rel.contents.get("params.json") as Uint8Array), Buffer.from("\n")]);
    const next = w.addRelease({ ...candidate.opts, files: { ...candidate.opts.files, "params.json": params } });
    sign(w, next);
    await call({ op: "reconcile" }, w.L.t + MIN);
    expect(journalOf(w)?.adoption).toMatchObject({ release_sha256: next.sha, phase: "watching" });
    if (status === null) w.offerIndex([w.rel, next], { revokes: [w.rel.m.release] });
    else fault = w.rel.m.params_sha256;
    await call({ op: "reconcile" }, w.L.t + 6 * MIN);
    if (status === null) {
      expect(journalOf(w)?.adoption).toMatchObject({ phase: "held", code: "GATE_ADOPT_UNHEALTHY" });
      expect(journalOf(w)?.adoption_progress).toBeUndefined();
      return;
    }
    expect(journalOf(w)).toMatchObject({
      adoption_progress: {
        phase: "watching",
        release_sha256: next.sha,
        code: "GATE_ADOPT_HEALTH_UNPROVEN",
        missing_read: "release history",
      },
      refusals: expect.arrayContaining([
        expect.objectContaining({ detail: expect.stringContaining("Could not confirm the release history") }),
      ]),
    });
    fault = "";
    await call({ op: "reconcile" }, w.L.t + 7 * MIN);
    expect(journalOf(w)?.adoption).toMatchObject({ phase: "rolled_back", release_sha256: w.rel.sha });
  });

  // the authority form Install › Version drafts for a stocked newer release (its version, release, kernel and
  // guards, and the adopted trust files). Once effective, the gate plans that release's stacks and no other, and the
  // bell delivers its chart.
  it("plans the adopted newer release's stacks, refuses the one before, and delivers its chart", async () => {
    const { w, call, cluster } = await world();
    await call({ op: "reconcile" });
    const next = w.addRelease(candidate.opts);
    const kernel = (next.m.files["authority-kernel.js"] as { sha256: string }).sha256;
    const plan = (release_sha256: string, t: number) =>
      call({ op: "plan", release_sha256, index_chain: [], stack: "wardensec-hub", keeper_params: {} }, t);
    // Before the adoption is effective, N+1 is not planned.
    expect(await plan(next.sha, w.L.t + MIN)).toMatchObject({ ok: false, refusals: [{ code: "GATE_OP_UNAVAILABLE" }] });
    w.L.put(
      "release.adopt",
      keeperId(1),
      {
        version: "1.4.3",
        release_sha256: next.sha,
        kernel_sha256: kernel,
        guards: { ...next.m.guards } as Json,
        trust: trustHashes(ownTrust()) as Json,
      },
      { key: w.k },
    );
    w.L.wait(3 * DAY + 10 * MIN);
    w.syncLedger();
    const after = await plan(next.sha, w.L.t + MIN);
    expect(after, JSON.stringify(after)).toMatchObject({ ok: true, op: "plan" });
    expect(await plan(w.rel.sha, w.L.t + 2 * MIN)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_OP_UNAVAILABLE" }],
    });
    await call({ op: "reconcile" }, w.L.t + 3 * MIN);
    expect(journalOf(w)?.adoption).toMatchObject({ release_sha256: next.sha, previous_sha256: w.rel.sha });
    const console = JSON.stringify(cluster.live.get("Deployment/wardensec/wardensec-console"));
    expect(console).toContain(next.m.image.index.slice("sha256:".length));
  });
});

// The index can stop allowing a release after it was adopted. The adoptions before the one being delivered are history:
// they are read by their signatures, so the way off such a release, up or back, is always open. The release being
// delivered is still held to the newest index.
describe("adoption history the index no longer allows", () => {
  const third = legacyGate(adoptionImage(17, "v1.4.4", false));
  const planOf = (call: Awaited<ReturnType<typeof world>>["call"], release_sha256: string, t: number) =>
    call({ op: "plan", release_sha256, index_chain: [], stack: "wardensec-hub", keeper_params: {} }, t);

  /** The candidate adopted over the base release, delivered and settled, with a third release stocked. */
  async function settledCandidate() {
    const a = await world({}, (req) => adoptionRegistry(req, ACCOUNT, [third, candidate, previous]));
    await a.call({ op: "reconcile" });
    const bad = a.w.addRelease(candidate.opts);
    sign(a.w, bad);
    await a.call({ op: "reconcile" }, a.w.L.t + MIN);
    await a.call({ op: "reconcile" }, a.at() + 31 * MIN);
    expect(journalOf(a.w)?.adoption).toMatchObject({ release_sha256: bad.sha, phase: "settled" });
    const next = a.w.addRelease({ ...third.opts, predecessor: bad });
    a.review(next, third.opts.chart, bad);
    return { ...a, bad, next, all: [a.w.rel, bad, next] };
  }

  it.each([
    ["revoked", { revokes: ["v1.4.3"] }, "GATE_RELEASE_REVOKED"],
    ["withdrawn", { withdraws: [16] }, "GATE_RELEASE_REVOKED"],
    ["below the minimum", { minimum: 17 }, "GATE_INDEX_ROLLBACK"],
  ] as const)("plans and delivers the upgrade off an adopted release now %s", async (_, over, code) => {
    const { w, call, cluster, bad, next, all } = await settledCandidate();
    w.offerIndex(all, over as never);
    // It is still named as adopted, so setup can prepare the move, and nothing more is planned for it.
    expect(await call({ op: "status" }, w.L.t + 40 * MIN)).toMatchObject({ adopted: { release_sha256: bad.sha } });
    expect(await planOf(call, bad.sha, w.L.t + 41 * MIN)).toMatchObject({ ok: false, refusals: [{ code }] });

    sign(w, next, bad);
    const plan = await planOf(call, next.sha, w.L.t + MIN);
    expect(plan, JSON.stringify(plan)).toMatchObject({ ok: true, op: "plan" });
    await call({ op: "reconcile" }, w.L.t + 2 * MIN);
    expect(journalOf(w)?.adoption, JSON.stringify(journalOf(w)?.refusals)).toMatchObject({
      release_sha256: next.sha,
      previous_sha256: bad.sha,
      phase: "watching",
      code: null,
    });
    expect(JSON.stringify(cluster.live.get("Deployment/wardensec/wardensec-console"))).toContain(third.image.index);
  });

  it.each([
    ["revoked", { revokes: ["v1.4.3"] }],
    ["withdrawn", { withdraws: [16] }],
  ] as const)("plans and delivers the return from an adopted release now %s", async (_, over) => {
    const { w, call, cluster, bad, all, review } = await settledCandidate();
    review(w.rel, previous.opts.chart, bad);
    w.offerIndex(all, over as never);
    sign(w, w.rel, bad);
    const plan = await planOf(call, w.rel.sha, w.L.t + MIN);
    expect(plan, JSON.stringify(plan)).toMatchObject({ ok: true, op: "plan" });
    await call({ op: "reconcile" }, w.L.t + 2 * MIN);
    expect(journalOf(w)?.adoption, JSON.stringify(journalOf(w)?.refusals)).toMatchObject({
      release_sha256: w.rel.sha,
      previous_sha256: bad.sha,
      phase: "watching",
    });
    expect(JSON.stringify(cluster.live.get("Deployment/wardensec/wardensec-console"))).toContain(previous.image.index);
  });

  it("plans a return whose history holds a release now below the minimum", async () => {
    const { w, call, bad, next, all } = await settledCandidate();
    sign(w, next, bad);
    sign(w, bad, next);
    w.offerIndex(all, { minimum: 16 });
    const plan = await planOf(call, bad.sha, w.L.t + MIN);
    expect(plan, JSON.stringify(plan)).toMatchObject({ ok: true, op: "plan" });
    // The base release is that history, and cannot itself be gone back to.
    sign(w, w.rel, bad);
    expect(await planOf(call, w.rel.sha, w.L.t + MIN)).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_INDEX_ROLLBACK" }],
    });
  });

  it.each([
    ["revoked", { revokes: ["v1.4.4"] }, "GATE_RELEASE_REVOKED"],
    ["withdrawn", { withdraws: [17] }, "GATE_RELEASE_REVOKED"],
    ["below the minimum", { minimum: 18 }, "GATE_INDEX_ROLLBACK"],
  ] as const)("never plans or delivers a signed target that is %s", async (_, over, code) => {
    const { w, call, cluster, bad, next, all } = await settledCandidate();
    w.offerIndex(all, over as never);
    sign(w, next, bad);
    const applies = () => cluster.calls.filter((c) => c.startsWith("APPLY ")).length;
    const before = applies();
    expect(await planOf(call, next.sha, w.L.t + MIN)).toMatchObject({ ok: false, refusals: [{ code }] });
    await call({ op: "reconcile" }, w.L.t + 2 * MIN);
    expect(applies()).toBe(before);
    expect(JSON.stringify(cluster.live.get("Deployment/wardensec/wardensec-console"))).toContain(candidate.image.index);
  });
});

it.each(["union", "narrow"] as const)(
  "spends the signature when a measured %s refusal cannot be saved",
  async (phase) => {
    const { w, call } = await world();
    await call({ op: "reconcile" });
    const next = w.addRelease(candidate.opts);
    const first = sign(w, next);
    const receipt = `gate/refusals/${first.body_sha256}.json`;
    const hands = w.functions.get("wardensec-gate-kube");
    if (!hands) throw new Error("the installed Kubernetes executor is missing");
    let sends = 0;
    w.functions.set("wardensec-gate-kube", async (payload) => {
      const request = payload as { op: string; phase: string; kube_plan_sha256: string };
      if (request.op === "apply" && request.phase === phase && ++sends === 1) {
        return {
          ok: false,
          phase,
          kube_plan_sha256: request.kube_plan_sha256,
          applied: [],
          progress: { acknowledged: 0 },
          fenced: [],
          refusals: [
            {
              code: "GATE_KUBE_DRIFT",
              detail: "the census differs",
              evidence: { read: "pod census differences", expected: "0", observed: "1" },
            },
          ],
        };
      }
      return await hands(payload);
    });
    const bell = (minutes: number) => call({ op: "reconcile" }, w.L.t + minutes * MIN);
    w.refusedPuts.add(receipt);
    await bell(1);
    if (phase === "narrow") await bell(32);
    expect(sends).toBe(1);
    expect(w.release.latest(receipt)).toBeUndefined();
    w.refusedPuts.delete(receipt);
    for (const minutes of [62, 92]) {
      await bell(minutes);
      expect(sends).toBe(1);
      expect(journalOf(w)?.pending_attempts).toContainEqual({ record_sha256: first.body_sha256 });
      const row = journalOf(w);
      expect((row?.adoption ?? row?.adoption_progress)?.code).toBe("GATE_ATTEMPT_UNKNOWN");
      expect(w.release.latest(receipt)).toBeUndefined();
    }
    const fresh = sign(w, next, next);
    expect(fresh.body_sha256).not.toBe(first.body_sha256);
    await bell(1);
    await bell(32);
    expect(sends, JSON.stringify(journalOf(w))).toBe(2);
    expect(journalOf(w)?.records).toContainEqual({ record_sha256: fresh.body_sha256, outcome: "recorded" });
  },
);

it.each(["unread", "proven"] as const)(
  "recovers a %s narrow after its journal or receipt write fails",
  async (outcome) => {
    let failJournal = false;
    let lost = 0;
    const { w, call } = await world({}, (req) => {
      if (failJournal && req.method === "PUT" && req.path.startsWith("/gate/reconcile/")) {
        lost++;
        return { status: 403, headers: {}, body: Buffer.from("<Error><Code>AccessDenied</Code></Error>") };
      }
      return undefined;
    });
    await call({ op: "reconcile" });
    const next = w.addRelease(candidate.opts);
    const signed = sign(w, next).body_sha256;
    const receipt = `gate/refusals/${signed}.json`;
    const bell = (minutes: number) => call({ op: "reconcile" }, w.L.t + minutes * MIN);
    await bell(1);
    const hands = w.functions.get("wardensec-gate-kube");
    if (!hands) throw new Error("the installed Kubernetes executor is missing");
    let sends = 0;
    w.functions.set("wardensec-gate-kube", async (payload) => {
      const req = payload as { op: string; phase: string; kube_plan_sha256: string };
      if (req.op === "apply" && req.phase === "narrow" && ++sends === 1 && outcome === "unread") {
        return {
          ok: false,
          phase: req.phase,
          kube_plan_sha256: req.kube_plan_sha256,
          applied: [],
          progress: { acknowledged: 0 },
          fenced: [],
          refusals: [{ code: "GATE_KUBE_ROLLOUT_PENDING", detail: "could not read the census" }],
        };
      }
      return await hands(payload);
    });
    failJournal = outcome === "unread";
    w.refusedPuts.add(receipt);
    await bell(32);
    expect(sends).toBe(1);
    if (failJournal) expect(lost).toBeGreaterThan(0);
    expect(w.release.latest(receipt)).toBeUndefined();
    failJournal = false;
    w.refusedPuts.delete(receipt);
    await bell(62);
    await bell(92);
    expect(sends).toBe(1);
    const stored = w.release.latest(receipt);
    if (outcome === "proven")
      expect(stored && JSON.parse(stored.body.toString())).toEqual({
        record_sha256: signed,
        outcome: "applied",
      });
    else expect(journalOf(w)?.pending_attempts).toContainEqual({ record_sha256: signed });
  },
);

it("keeps an unanswered union pending even when the candidate workloads fail", async () => {
  const { w, call, failNext } = await world();
  await call({ op: "reconcile" });
  const signed = sign(w, w.addRelease(candidate.opts)).body_sha256;
  failNext();
  const hands = w.functions.get("wardensec-gate-kube");
  if (!hands) throw new Error("the installed Kubernetes executor is missing");
  let writes = 0;
  w.functions.set("wardensec-gate-kube", async (payload) => {
    const result = await hands(payload);
    if ((payload as { op: string }).op === "apply" && ++writes === 1) throw new Error("the workload reply was lost");
    return result;
  });
  for (const minutes of [1, 32, 62]) {
    await call({ op: "reconcile" }, w.L.t + minutes * MIN);
    expect(writes).toBe(1);
    expect(journalOf(w)?.pending_attempts).toContainEqual({ record_sha256: signed });
  }
});

it.each([false, true])(
  "keeps the rollback observation until its terminal receipt is durable (receipt lost %s)",
  async (lost) => {
    const writes: { key: string; value: string }[] = [];
    const { w, call, failNext } = await world({}, (req) => {
      if (req.method === "PUT" && req.path.startsWith("/gate/refusals/"))
        writes.push({ key: decodeURIComponent(req.path), value: req.body.toString() });
      return undefined;
    });
    failNext();
    await call({ op: "reconcile" });
    const next = w.addRelease(candidate.opts);
    const signed = sign(w, next);
    await call({ op: "reconcile" }, w.L.t + MIN);
    expect(journalOf(w)?.adoption?.phase).toBe("watching");
    const receipt = `gate/refusals/${signed.body_sha256}.json`;
    if (lost) w.refusedPuts.add(receipt);
    writes.length = 0;
    await call({ op: "reconcile" }, w.L.t + 6 * MIN);
    if (lost) {
      expect(writes.filter((w) => w.key.includes(".execution.observe.json/") && w.key.endsWith(".result"))).toEqual([]);
      w.refusedPuts.delete(receipt);
      await call({ op: "reconcile" }, w.L.t + 7 * MIN);
      expect(journalOf(w)?.pending_attempts).toContainEqual({ record_sha256: signed.body_sha256 });
      expect(w.release.latest(receipt)).toBeUndefined();
      return;
    }
    expect(journalOf(w)?.adoption?.phase).toBe("rolled_back");
    const prefix = `/gate/refusals/${signed.body_sha256}`;
    const order = writes
      .filter(
        (r) =>
          r.key === `${prefix}.json` ||
          (r.key.startsWith(`${prefix}.execution.observe.json/`) && r.key.endsWith(".result")),
      )
      .map((r) => (r.key === `${prefix}.json` ? "terminal receipt" : r.value));
    expect(order).toEqual(["terminal receipt", "confirmed"]);
  },
);

// The adoption's reads, as AWS authorizes them: every request the head sent while it adopted a release, read off its
// own clients and asked of Wardensec-Gate's policy and boundary as the gate template renders them
// (tools/adoption-asks.ts), so a grant that names a resource AWS does not check fails here.
it("makes only reads the install service's role may make while it adopts a release", async () => {
  const { w, call, at, headRequests } = await world();
  await call({ op: "reconcile" });
  sign(w, w.addRelease(candidate.opts));
  await call({ op: "reconcile" }, w.L.t + MIN);
  await call({ op: "reconcile" }, at() + 31 * MIN);
  expect(journalOf(w)?.adoption?.phase).toBe("settled");
  const { asked, refused } = refusedAdoptionReads(headRequests, false, {
    partition: "aws",
    region: REGION,
    account: ACCOUNT,
    install: INSTALL,
  });
  expect(refused).toEqual([]);
  // The reads the proof stands on were all made, so the check above is not empty.
  const made = new Set(asked.map((a) => `${a.action} ${a.resource.replace(/[0-9a-f]{64}/, "<sha>")}`));
  for (const read of [
    "lambda:GetAlias arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate",
    "lambda:ListVersionsByFunction arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-retire-kube",
    "lambda:InvokeFunction arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-kube:live",
    "cloudformation:DescribeStacks arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-gate/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
    "cloudformation:GetTemplate arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-gate/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
    "s3:GetObjectVersion arn:<P>:s3:::wardensec-release-<HUB_ACCT>-<INSTALL_ID>/sha256/<sha>",
  ])
    expect(made, read).toContain(read);
});
