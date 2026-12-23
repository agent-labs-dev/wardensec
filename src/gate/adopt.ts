import { createHash } from "node:crypto";
import type { InstallParamValue } from "../authority/kernel/fold.js";
import { type ChartFiles, ChartRenderError, configSha16, renderChartLite } from "../chart/render-lite.js";
import { IPV4 } from "../install/cidr-patterns.js";
import { admissionShapes, gateDocs } from "../install/gate-docs.js";
import { declaresPolicyVariables } from "../install/kube/admission-generations.js";
import type { KubeObject } from "../install/kube/client.js";
import { CONTROLLER_CODES } from "../install/kube/controllers.js";
import { resolveChartValues, type ValueEnv } from "../install/values.js";
import { canonicalJson, type Json } from "../release/canon.js";
import { type AdoptionMismatch, type AdoptionProof, unread } from "./adoption-proof.js";
import type { GateCode } from "./api.js";
import {
  bucketUnionRecords,
  type HandsInvoke,
  type HeadKubeApplyDeps,
  headKubeApply,
  type Replanned,
} from "./kube/apply.js";
import { type GateRender, HANDS_NAMESPACE, kubePlanKey, renderKey } from "./kube/hands.js";
import { type Hex64, type KubePlan, kubePlanSha256 } from "./kube/plan.js";
import { egressConfigPin } from "./kube/rollout.js";
import type { GateStore } from "./lease.js";

// Adopt without a fork. An effective `release.adopt` makes the bell plan the release's stacks and
// its rendered chart and apply them through the hands that already exist: the head renders with the gate's own values
// (src/install/values.ts) and the chart the verified release carries, writes the render under `gate/renders/`, has the
// hands dry-run it, writes their plan under `gate/plans/`, and applies it by `kube.apply` union, then narrow once the
// release is healthy (health-rollback.ts). Nothing new reaches the cluster: the hands re-derive every object from what
// the gate wrote and refuse anything else.
//
// One delivery per install. The delivery is a fact of the signed `install.params`: `gitops` exactly when a keeper
// signed a GitOps service account (the chart derives `install.delivery` from the same keeper choice), else `setup`, the
// default, in which the gate applies everything. In `gitops` the gate applies only what the chart keeps for it
// (every cluster-scoped object and every ConfigMap); the customer's pipeline applies the namespaced workloads, and the
// images policy decides what they may run. Either way the hands refuse to write an object another field manager
// delivers (GATE_KUBE_FOREIGN_MANAGER, plan.ts `foreignManagers`).
//
// Every detail is the gate's own words with codes, hashes and the chart's kinds and names; never a value.

export type Delivery = KubePlan["delivery"];

/** The keeper parameter whose signed value opts an install into GitOps delivery. */
export const GITOPS_PARAM = "GitopsServiceAccount";
/** The keeper parameter whose signed value names the External Secrets controller (config admission.controllers). */
export const ESO_PARAM = "EsoServiceAccount";
const EMPTY_SHA256 = createHash("sha256").update("", "utf8").digest("hex");
const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const enc = (s: string) => new TextEncoder().encode(s);

/** The install's one delivery, from the ledger's signed parameters: gitops when a GitOps service account is signed. */
export function deliveryOf(params: readonly InstallParamValue[]): Delivery {
  const signed = params.filter((p) => p.name === GITOPS_PARAM);
  return signed.some((p) => p.value_sha256 !== EMPTY_SHA256) ? "gitops" : "setup";
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * What the gate applies under a delivery: everything under `setup`; under `helm` or `gitops` every cluster-scoped
 * object and every ConfigMap, in render order.
 */
export function gateObjects(objects: readonly KubeObject[], delivery: Delivery): KubeObject[] {
  if (delivery === "setup") return [...objects];
  return objects.filter((o) => {
    const meta = isRecord(o.metadata) ? o.metadata : {};
    return typeof meta.namespace !== "string" || o.kind === "ConfigMap";
  });
}

// ---- the release's chart -----------------------------------------------------------------------------------------

// One bounded reader for the gate and setup (src/release/blob.ts).
export { ChartArchiveError, chartFilesOf } from "../release/blob.js";

// ---- the render (3.14 steps 1 and 2) -----------------------------------------------------------------------------

export interface RenderInput {
  readonly chart: ChartFiles;
  /** Everything the gate read for the values: its context, the stacks' outputs, its reads, the release, keepers. */
  readonly env: ValueEnv;
  readonly cluster_arn: string;
  readonly release_sha256: Hex64;
  readonly delivery: Delivery;
  readonly keeper_values: KubePlan["keeper_values"];
}

export type RenderOutcome =
  | { readonly ok: true; readonly render: GateRender }
  | { readonly ok: false; readonly code: GateCode; readonly detail: string; readonly proof?: AdoptionProof };

/**
 * The gate's render of a release (3.14 steps 1 and 2): every value from its one source (`resolveChartValues`; a value
 * that cannot be read refuses the render with its `not read: <what>`), the chart rendered with exactly those values,
 * and the objects the install's delivery gives the gate. The values must state the install's one delivery.
 *
 * the gate's documents come from the same reads (install/gate-docs.ts), never from `env.docs`: config.yaml, the log
 * profile's and the egress allow list first, then the admission shapes from a first render of the chart with every
 * other value, since the templates do not read them (a second render with them is the first). Setup's A11 asks the
 * gate for this render and renders nothing itself: no second render checks this one.
 */
export function renderRelease(i: RenderInput): RenderOutcome {
  const notRead = (reasons: readonly string[]): RenderOutcome => ({
    ok: false,
    code: "GATE_PARAM_NOT_READ",
    detail: reasons.slice(0, 8).join("; ").slice(0, 1024),
  });
  const docs = gateDocs(i.env);
  if (!docs.ok) {
    const others = resolveChartValues({ ...i.env, docs: placeholderDocs });
    return notRead([...new Set([...docs.reasons, ...(others.ok ? [] : others.reasons)])].sort());
  }
  const first = renderWith(i, { ...docs.docs, shapes: {} });
  if (!first.ok) return first.outcome;
  const second = renderWith(i, { ...docs.docs, shapes: admissionShapes(first.objects) });
  if (!second.ok) return second.outcome;
  const { values, objects } = second;
  return {
    ok: true,
    render: {
      v: 1,
      cluster_arn: i.cluster_arn,
      namespace: HANDS_NAMESPACE,
      delivery: i.delivery,
      release_sha256: i.release_sha256,
      values_sha256: sha256(canonicalJson(values as Json)),
      keeper_values: [...i.keeper_values],
      objects: gateObjects(objects, i.delivery),
    },
  };
}

// Only so a refused render names every unread input at once: never rendered, never applied.
const placeholderDocs: ValueEnv["docs"] = {
  config: { "config.yaml": "{}\n" },
  logConfig: { "config.yaml": "{}\n" },
  egressConfig: { "egress.json": "\n" },
  shapes: {},
};

type Rendered =
  | { readonly ok: true; readonly values: Record<string, unknown>; readonly objects: KubeObject[] }
  | { readonly ok: false; readonly outcome: RenderOutcome };

function renderWith(i: RenderInput, docs: ValueEnv["docs"]): Rendered {
  const resolved = resolveChartValues({ ...i.env, docs });
  if (!resolved.ok) {
    return {
      ok: false,
      outcome: {
        ok: false,
        code: "GATE_PARAM_NOT_READ",
        detail: resolved.reasons.slice(0, 8).join("; ").slice(0, 1024),
      },
    };
  }
  const install = isRecord(resolved.values.install) ? resolved.values.install : {};
  if (install.delivery !== i.delivery) {
    return {
      ok: false,
      outcome: {
        ok: false,
        code: "GATE_KUBE_REFUSED",
        detail: `the values deliver otherwise than the install's one delivery (${i.delivery})`,
      },
    };
  }
  try {
    const objects = renderChartLite(i.chart, resolved.values, HANDS_NAMESPACE).objects as KubeObject[];
    if (objects.some(declaresPolicyVariables))
      return {
        ok: false,
        outcome: {
          ok: false,
          code: "GATE_KUBE_REFUSED",
          detail: "The release declares unsupported admission policy variables.",
        },
      };
    return { ok: true, values: resolved.values, objects };
  } catch (e) {
    const why = e instanceof ChartRenderError ? e.message : "the chart did not render";
    return { ok: false, outcome: { ok: false, code: "GATE_KUBE_REFUSED", detail: why.slice(0, 1024) } };
  }
}

// ---- kube.plan through the hands (3.14 step 3) -------------------------------------------------------------------

/** The head's reach for kube.plan and kube.apply: its `gate/` prefix, the hands' Invoke, and where a union's
 *  measurement of the cluster controllers is kept. */
export interface HeadKubeDeps {
  readonly store: Pick<GateStore, "get" | "putIfAbsent">;
  readonly invoke: HandsInvoke;
  readonly controllers?: HeadKubeApplyDeps["controllers"];
}

export type HeadKubePlan =
  | { readonly ok: true; readonly render_sha256: Hex64; readonly kube_plan_sha256: Hex64; readonly plan: KubePlan }
  | {
      readonly ok: false;
      readonly refusals: readonly { readonly code: GateCode; readonly detail: string }[];
      readonly fenced: readonly string[];
    };

const HEX = /^[0-9a-f]{64}$/;
const DRY_CODES: readonly string[] = [
  "GATE_KUBE_FOREIGN_MANAGER",
  "GATE_KUBE_PREREQUISITE",
  "GATE_KUBE_PLAN_FOREIGN",
  "GATE_KUBE_UNDECLARED",
  "GATE_KUBE_REFUSED",
  "GATE_KUBE_DRIFT",
  ...CONTROLLER_CODES,
];
const isRefusal = (x: unknown): x is { code: GateCode; detail: string } =>
  isRecord(x) &&
  Object.keys(x).length === 2 &&
  DRY_CODES.includes(x.code as string) &&
  typeof x.detail === "string" &&
  x.detail.length <= 1024;
const isFenced = (x: unknown): x is string => typeof x === "string" && x.length <= 1024 && /^[ -~]*$/.test(x);

/**
 * The hands' dry-run answer, taken strictly: for this render, a plan that hashes to the name it is given and binds
 * this render's cluster, delivery, release and values. Anything else is a refusal in the head's own words.
 */
export function readDryRunAnswer(raw: unknown, render: GateRender, render_sha256: Hex64): HeadKubePlan {
  const bad = (detail: string): HeadKubePlan => ({
    ok: false,
    refusals: [{ code: "GATE_KUBE_REFUSED", detail }],
    fenced: [],
  });
  if (!isRecord(raw) || raw.op !== "dryrun" || raw.render_sha256 !== render_sha256 || typeof raw.ok !== "boolean") {
    return bad("the executor answered something the head does not take");
  }
  if (raw.ok === false) {
    const refusals = Array.isArray(raw.refusals) ? raw.refusals.slice(0, 64) : null;
    const fenced = Array.isArray(raw.fenced) ? raw.fenced.slice(0, 64) : null;
    if (refusals === null || refusals.length === 0 || !refusals.every(isRefusal) || fenced === null) {
      return bad("the executor refused in a shape the head does not take");
    }
    return { ok: false, refusals, fenced: fenced.filter(isFenced) };
  }
  const plan = raw.plan as KubePlan;
  if (
    typeof raw.kube_plan_sha256 !== "string" ||
    !HEX.test(raw.kube_plan_sha256) ||
    !isRecord(plan) ||
    plan.v !== 2 ||
    !Array.isArray(plan.objects)
  ) {
    return bad("the executor answered something the head does not take");
  }
  let named: string;
  try {
    named = kubePlanSha256(plan);
  } catch {
    return bad("the executor' plan is not one the head can name");
  }
  if (named !== raw.kube_plan_sha256) return bad("the executor' plan does not hash to the name they gave it");
  if (
    plan.cluster_arn !== render.cluster_arn ||
    plan.delivery !== render.delivery ||
    plan.release_sha256 !== render.release_sha256 ||
    plan.values_sha256 !== render.values_sha256 ||
    plan.objects.length !== render.objects.length
  ) {
    return bad("the executor planned another cluster, delivery, release or render than the head wrote");
  }
  return { ok: true, render_sha256, kube_plan_sha256: raw.kube_plan_sha256, plan };
}

/**
 * kube.plan (3.14 step 3): write the render under its hash, have the hands dry-run it by that hash alone, and write
 * their plan under its own hash for kube.apply. Both objects are write-once; a second plan of the same render and
 * cluster state names the same objects.
 */
export async function storeRender(store: HeadKubeDeps["store"], render: GateRender): Promise<Hex64> {
  const bytes = enc(canonicalJson(render as unknown as Json));
  const render_sha256 = sha256(bytes);
  await putOnce(store, renderKey(render_sha256), bytes);
  return render_sha256;
}

export async function headKubePlan(deps: HeadKubeDeps, render: GateRender): Promise<HeadKubePlan> {
  const render_sha256 = await storeRender(deps.store, render);
  let raw: unknown;
  try {
    raw = JSON.parse(await deps.invoke(JSON.stringify({ op: "dryrun", render_sha256 })));
  } catch {
    return {
      ok: false,
      refusals: [{ code: "GATE_EXECUTE_PENDING", detail: "Waiting for the Kubernetes installer to return its plan." }],
      fenced: [],
    };
  }
  const answer = readDryRunAnswer(raw, render, render_sha256);
  if (!answer.ok) return answer;
  const record = { v: 1, render_sha256, plan: answer.plan };
  await putOnce(deps.store, kubePlanKey(answer.kube_plan_sha256), enc(canonicalJson(record as unknown as Json)));
  return answer;
}

/** A write-once put that accepts the same bytes already there, and refuses other bytes under the name. */
async function putOnce(store: HeadKubeDeps["store"], key: string, bytes: Uint8Array): Promise<void> {
  if ((await store.putIfAbsent(key, bytes)) === "put") return;
  const there = await store.get(key);
  if (there === null || !Buffer.from(there).equals(Buffer.from(bytes))) {
    throw new Error("an install service object holds bytes the install service did not write under its name");
  }
}

// ---- driving one release -----------------------------------------------------------------------------------------

/** The ports one release's delivery needs; the production wiring passes its awslite reads and the hands' Invoke. */
export interface AdoptDeps {
  readonly head: HeadKubeDeps;
  /** The gate's render of a release (renderRelease over its own reads and the release's verified chart). */
  readonly render: (release_sha256: Hex64, delivery: Delivery, previous?: Hex64) => Promise<RenderOutcome>;
  /**
   * The release's stacks through the same plan and apply every change takes, each with that release's templates; codes
   * of what refused, empty when every stack stands at the release.
   */
  readonly stacks: (release_sha256: Hex64, previous?: Hex64) => Promise<readonly GateCode[] | AdoptionProof>;
}

/**
 * The codes a stack of the release answers when the deploy window did not open for it (src/install/deploy-window.ts),
 * not because the release was refused: nothing moved, the adoption stays applying, and the next ring delivers it again.
 * The hands never open the window, so their dry run may not answer these (DRY_CODES).
 */
export const WINDOW_CODES = [
  "GATE_DEPLOY_WINDOW_BUSY",
  "GATE_DEPLOY_NOT_SETTLED",
] as const satisfies readonly GateCode[];
const WINDOW_DETAIL = "the deploy window did not open for a stack of the release; the next ring delivers it again";

export type Driven =
  | { readonly ok: true; readonly kube_plan_sha256: Hex64 }
  | {
      readonly ok: false;
      readonly code: GateCode;
      readonly detail: string;
      readonly proof?: AdoptionProof;
      readonly kube_plan_sha256: Hex64 | null;
    };

/**
 * Deliver one release: its render first (a release whose chart cannot be rendered with the gate's values moves
 * nothing, not even its stacks), then its stacks, then the chart by kube.plan and a kube.apply union (the images
 * policy then admits the release beside the one running, so the rollout and a rollback both pass admission). The
 * narrow waits for health (health-rollback.ts). Stops at the first refusal.
 */
export async function driveRelease(
  deps: AdoptDeps,
  release_sha256: Hex64,
  delivery: Delivery,
  previous?: Hex64,
): Promise<Driven> {
  const rendered = await deps.render(release_sha256, delivery, previous);
  if (!rendered.ok) return { ...rendered, kube_plan_sha256: null };
  const stackCodes = await deps.stacks(release_sha256, previous);
  if ("kind" in stackCodes)
    return {
      ok: false,
      code: "GATE_ADOPT_HEALTH_UNPROVEN",
      detail: "Could not verify the installed gate.",
      proof: stackCodes,
      kube_plan_sha256: null,
    };
  const stopped = stackCodes[0];
  if (stopped !== undefined) {
    const held = (WINDOW_CODES as readonly GateCode[]).includes(stopped);
    return {
      ok: false,
      code: stopped,
      detail: held ? WINDOW_DETAIL : "a stack of the release was refused",
      kube_plan_sha256: null,
    };
  }
  let replanProof: AdoptionProof | undefined;
  let held: RenderOutcome | null = rendered;
  const plan = async (): Promise<HeadKubePlan> => {
    // The first plan uses the render already made; a replan renders afresh.
    const r = held ?? (await deps.render(release_sha256, delivery, previous));
    held = null;
    if (!r.ok) {
      replanProof = r.proof;
      return { ok: false, refusals: [{ code: r.code, detail: r.detail }], fenced: [] };
    }
    return headKubePlan(deps.head, r.render);
  };
  const first = await plan();
  if (!first.ok) {
    const r = first.refusals[0] ?? { code: "GATE_KUBE_REFUSED" as GateCode, detail: "the plan was refused" };
    return { ok: false, code: r.code, detail: r.detail, kube_plan_sha256: null };
  }
  const replan = async (): Promise<Replanned> => plan();
  const applied = await headKubeApply(
    {
      replan,
      invoke: deps.head.invoke,
      unions: bucketUnionRecords(deps.head.store),
      ...(deps.head.controllers === undefined ? {} : { controllers: deps.head.controllers }),
    },
    { plan_sha256: first.kube_plan_sha256, phase: "union" },
  );
  if (!applied.ok) {
    if (replanProof)
      return {
        ok: false,
        proof: replanProof,
        code: "GATE_ADOPT_HEALTH_UNPROVEN",
        detail: "Could not verify the chart.",
        kube_plan_sha256: first.kube_plan_sha256,
      };
    if (applied.applied === null || applied.progress?.unconfirmed === true)
      return {
        ok: false,
        code: "GATE_EXECUTE_PENDING",
        detail: "Waiting for the Kubernetes installer to confirm the rollout.",
        kube_plan_sha256: first.kube_plan_sha256,
      };
    const r = applied.refusals[0] ?? { code: "GATE_KUBE_REFUSED" as GateCode, detail: "the union was refused" };
    return workloadRefusal(r, first.kube_plan_sha256);
  }
  return { ok: true, kube_plan_sha256: first.kube_plan_sha256 };
}

const EGRESS_PATHS = [
  'spec.template.spec.containers[name="container"].env[name="WARDEN_EGRESS_CONFIG_SHA16"].value',
  'spec.template.spec.volumes[name="allowlist"].configMap.name',
];

const ENDPOINT_RULES = [
  ["wardensec-scanner", 3],
  ["wardensec-lane", 3],
  ["wardensec-preview", 3],
  ["wardensec-console", 5],
] as const;
const ENDPOINT_IP = new RegExp(`^${IPV4}/32$`);
const digest = (value: unknown) => sha256(canonicalJson(value as Json));

export interface EgressTarget {
  readonly applied: GateRender;
  readonly pin: string;
  readonly policies: ReadonlyMap<string, { previous: string; rendered: string }>;
}

/** Rebuild only the chart's HTTPS endpoint peers from attested interfaces. Keep the previous rule list
 * as a precondition, because a change to any rule in this atomic list has the same Kubernetes path. */
export function egressTarget(applied: GateRender, sha: Hex64, pin: string, ips: unknown): EgressTarget | null {
  if (
    applied.release_sha256 !== sha ||
    applied.delivery !== "setup" ||
    applied.namespace !== HANDS_NAMESPACE ||
    !Array.isArray(ips) ||
    !ips.length ||
    !ips.every((ip) => typeof ip === "string" && ENDPOINT_IP.test(ip))
  )
    return null;
  const policies = new Map<string, { previous: string; rendered: string }>();
  for (const [name, index] of ENDPOINT_RULES) {
    const matches = applied.objects.filter(
      (o) =>
        o.kind === "NetworkPolicy" &&
        o.apiVersion === "networking.k8s.io/v1" &&
        isRecord(o.metadata) &&
        o.metadata.namespace === HANDS_NAMESPACE &&
        o.metadata.name === name,
    );
    const policy = matches[0];
    if (matches.length !== 1 || !policy || !isRecord(policy.spec) || !Array.isArray(policy.spec.egress)) return null;
    const egress = [...policy.spec.egress];
    const rule = egress[index];
    if (
      !isRecord(rule) ||
      Object.keys(rule).length !== 2 ||
      !Array.isArray(rule.ports) ||
      !Array.isArray(rule.to) ||
      !rule.to.length ||
      !rule.to.every(
        (peer) =>
          isRecord(peer) &&
          Object.keys(peer).length === 1 &&
          isRecord(peer.ipBlock) &&
          Object.keys(peer.ipBlock).length === 1 &&
          typeof peer.ipBlock.cidr === "string" &&
          ENDPOINT_IP.test(peer.ipBlock.cidr),
      ) ||
      digest(rule.ports) !== digest([{ protocol: "TCP", port: 443 }])
    )
      return null;
    const to = ips.map((cidr) => ({ ipBlock: { cidr } }));
    if (digest(rule.to) === digest(to)) continue;
    egress[index] = { ...rule, to };
    policies.set(name, {
      previous: digest(policy.spec.egress),
      rendered: digest({ ...policy, spec: { ...policy.spec, egress } }),
    });
  }
  return { applied, pin, policies };
}

/** A return to a previous allowlist reuses its existing immutable map. No unrelated field may move. */
function onlyEgressChanged(plan: KubePlan, target: EgressTarget, proxyChanged: boolean) {
  const { pin, policies } = target;
  const pending = new Map(policies);
  let deployment = false;
  let map = false;
  for (const row of plan.objects) {
    if (row.undeclared.length) return false;
    // A previous pass can have moved the Deployment while its old pods still report their pin.
    if (
      row.action === "unchanged" &&
      row.namespace === HANDS_NAMESPACE &&
      row.kind === "Deployment" &&
      row.name === "wardensec-egress"
    ) {
      if (deployment || row.apiVersion !== "apps/v1" || row.changed_paths.length) return false;
      deployment = true;
      continue;
    }
    const here = row.namespace === HANDS_NAMESPACE;
    if (here && row.kind === "NetworkPolicy" && policies.has(row.name)) {
      const expected = pending.get(row.name);
      if (!expected || row.apiVersion !== "networking.k8s.io/v1" || row.rendered_sha256 !== expected.rendered)
        return false;
      pending.delete(row.name);
      // A retry may already have applied this exact policy before another object failed.
      if (row.action === "unchanged" && row.changed_paths.length === 0) continue;
      if (
        row.action !== "modify" ||
        row.changed_paths.length !== 1 ||
        row.changed_paths[0] !== "spec.egress" ||
        row.live_egress_sha256 !== expected.previous
      )
        return false;
    } else if (here && row.kind === "Deployment" && row.name === "wardensec-egress") {
      const paths = proxyChanged ? EGRESS_PATHS : [];
      if (
        deployment ||
        row.apiVersion !== "apps/v1" ||
        row.action !== (proxyChanged ? "modify" : "unchanged") ||
        row.changed_paths.length !== paths.length ||
        !paths.every((path) => row.changed_paths.includes(path))
      )
        return false;
      deployment = true;
    } else if (here && row.kind === "ConfigMap" && row.name === `wardensec-egress-config-${pin}`) {
      if (
        map ||
        row.apiVersion !== "v1" ||
        (row.action !== "unchanged" && !(proxyChanged && row.action === "create")) ||
        row.changed_paths.length
      )
        return false;
      map = true;
    } else if (row.action !== "unchanged" || row.changed_paths.length) return false;
  }
  return deployment && map && pending.size === 0;
}

/** Both dry runs must agree on the proxy pins and the exact endpoint peer transition. */
export async function syncEgress(
  deps: AdoptDeps,
  sha: Hex64,
  target: EgressTarget,
  proxyChanged: boolean,
): Promise<Driven> {
  const { pin } = target;
  const stop = (code: GateCode, kube_plan_sha256: Hex64 | null = null) =>
    ({ ok: false, code, detail: "The signed proxy configuration could not be confirmed.", kube_plan_sha256 }) as const;
  const plan = async (): Promise<HeadKubePlan> => {
    const rendered = await deps.render(sha, "setup");
    const refused = {
      ok: false,
      refusals: [{ code: "GATE_KUBE_DRIFT", detail: "The plan exceeds the verified network changes." }],
      fenced: [],
    } as const;
    if (!rendered.ok) return { ok: false, refusals: [{ code: rendered.code, detail: rendered.detail }], fenced: [] };
    const { render } = rendered;
    if (
      render.release_sha256 !== sha ||
      render.delivery !== "setup" ||
      render.previous_release_sha256 !== undefined ||
      render.namespace !== HANDS_NAMESPACE
    )
      return refused;
    const object = (kind: string, name: string) =>
      render.objects.find(
        (o) =>
          o.kind === kind &&
          isRecord(o.metadata) &&
          o.metadata.namespace === HANDS_NAMESPACE &&
          o.metadata.name === name,
      );
    const map = object("ConfigMap", `wardensec-egress-config-${pin}`);
    const deployment = object("Deployment", "wardensec-egress");
    const spec = deployment?.spec;
    if (
      render.cluster_arn !== target.applied.cluster_arn ||
      !deployment ||
      map?.immutable !== true ||
      !isRecord(map.data) ||
      typeof map.data["egress.json"] !== "string" ||
      Object.keys(map.data).length !== 1 ||
      configSha16({ "egress.json": map.data["egress.json"] }) !== pin ||
      !isRecord(spec) ||
      !isRecord(spec.template) ||
      egressConfigPin(spec.template.spec) !== pin
    )
      return refused;
    // A new bucket or region also changes the console's founding snapshot and scanner config.
    // Keep the last measured objects for everything outside this refresh, so unrelated live drift
    // still appears in the full dry run and no new workload configuration can ride along.
    const objects: KubeObject[] = [];
    for (const prior of target.applied.objects) {
      const meta = prior.metadata;
      if (!isRecord(meta) || meta.namespace !== HANDS_NAMESPACE || typeof meta.name !== "string") {
        objects.push(prior);
      } else if (prior.kind === "Deployment" && meta.name === "wardensec-egress") {
        objects.push(deployment);
      } else if (prior.kind === "ConfigMap" && /^wardensec-egress-config-[0-9a-f]{16}$/.test(meta.name)) {
        objects.push(map);
      } else if (prior.kind === "NetworkPolicy" && target.policies.has(meta.name)) {
        const next = object("NetworkPolicy", meta.name);
        if (!next) return refused;
        objects.push(next);
      } else objects.push(prior);
    }
    const checked = await headKubePlan(deps.head, {
      ...render,
      values_sha256: digest([target.applied.values_sha256, render.values_sha256]),
      objects,
    });
    return checked.ok && !onlyEgressChanged(checked.plan, target, proxyChanged) ? refused : checked;
  };
  const first = await plan();
  if (!first.ok) return stop(first.refusals[0]?.code ?? "GATE_KUBE_REFUSED");
  const hash = first.kube_plan_sha256;
  const applied = await headKubeApply(
    {
      replan: plan,
      invoke: deps.head.invoke,
      unions: bucketUnionRecords(deps.head.store),
      controllers: deps.head.controllers,
    },
    { plan_sha256: hash, phase: "union" },
  );
  if (!applied.ok) return stop(applied.refusals[0]?.code ?? "GATE_KUBE_REFUSED", hash);
  // The render has no predecessor. Narrow checks the already-single generation and waits for the ready pod census.
  return narrowRelease(deps, hash);
}

/** The narrow of a plan whose union completed: the images policy then admits that release alone. */
export async function narrowRelease(deps: AdoptDeps, kube_plan_sha256: Hex64): Promise<Driven> {
  const r = await headKubeApply(
    {
      replan: async () => ({ ok: false, refusals: [], fenced: [] }),
      invoke: deps.head.invoke,
      unions: bucketUnionRecords(deps.head.store),
    },
    { plan_sha256: kube_plan_sha256, phase: "narrow" },
  );
  if (r.ok) return { ok: true, kube_plan_sha256 };
  if (r.applied === null || r.progress?.unconfirmed === true)
    return {
      ok: false,
      code: "GATE_EXECUTE_PENDING",
      detail: "Waiting for the Kubernetes installer to confirm the end of the rollout.",
      kube_plan_sha256,
    };
  const first = r.refusals[0] ?? { code: "GATE_KUBE_REFUSED" as GateCode, detail: "the narrow was refused" };
  return workloadRefusal(first, kube_plan_sha256);
}

function workloadRefusal(
  first: { code: GateCode; detail: string; evidence?: AdoptionMismatch },
  kube_plan_sha256: Hex64,
): Driven {
  return {
    ok: false,
    code: first.code,
    detail: first.detail,
    kube_plan_sha256,
    ...(first.evidence
      ? { proof: { kind: "mismatch", ...first.evidence } as const }
      : first.code === "GATE_KUBE_ROLLOUT_PENDING"
        ? { proof: unread("pod census") }
        : {}),
  };
}
