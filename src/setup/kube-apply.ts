import { createHash } from "node:crypto";
import { z } from "zod";
import type { Credentials } from "../awslite/sigv4.js";
import { type ChartFiles, renderChartLite, yamlDocuments } from "../chart/render-lite.js";
import { kubeApply } from "../gate/kube/apply.js";
import {
  adoptableNewborn,
  CONTENT_ADDRESSED_CONFIG,
  changedPaths,
  kubeDryRun,
  unfinishedCreateUid,
} from "../gate/kube/plan.js";
import { KubeDeleter } from "../gate/retire/kube.js";
import type { FootprintSize } from "../install/footprint-size.js";
import {
  endpointOf,
  KubeClient,
  KubeClientError,
  type KubeObject,
  type KubeRef,
  kubeTransport,
  refOf,
} from "../install/kube/client.js";
import { KUBE_UID } from "../install/kube/identity.js";
import { clusterOfArn, tokenSource } from "../install/kube/token.js";
import { canonicalJson, type Json } from "../release/canon.js";
import type { GateCode, HeadKubePlanView } from "./gate-client.js";
import { raiseSetupRefusal } from "./refusal.js";

// The first install's Kubernetes applier: act A11 before genesis, from the workstation, with the installer's own EKS
// token.

export const FIRST_INSTALL_NAMESPACE = "wardensec";

type Client = Pick<KubeClient, "get" | "list" | "dryRunApply" | "apply" | "create">;

/** Applies rendered objects to the cluster with the installer's own Kubernetes credentials. */
export interface KubeApplier {
  apply(
    objects: readonly Record<string, unknown>[],
    phase: "union" | "narrow",
  ): Promise<{ ok: true; applied: number } | { ok: false; code: GateCode; detail: string }>;
}

const sha256 = (v: unknown): string =>
  createHash("sha256")
    .update(canonicalJson(v as Json))
    .digest("hex");

export function firstInstallApplier(opts: {
  client: Client;
  clusterArn: string;
  releaseSha256: string;
  /** The values the chart was rendered with; their hash binds the plan to them. */
  values: unknown;
}): KubeApplier {
  return {
    async apply(objects, phase) {
      const rendered = objects as readonly KubeObject[];
      const input = {
        rendered,
        namespace: FIRST_INSTALL_NAMESPACE,
        cluster_arn: opts.clusterArn,
        delivery: "setup" as const,
        release_sha256: opts.releaseSha256,
        values_sha256: sha256(opts.values),
        keeper_values: [],
      };
      try {
        const dry = await kubeDryRun({ ...input, client: opts.client });
        if (!dry.ok) {
          const first = dry.refusals[0];
          return {
            ok: false,
            code: first?.code ?? "GATE_KUBE_REFUSED",
            detail: dry.refusals
              .map((r) => r.detail)
              .join("; ")
              .slice(0, 1024),
          };
        }
        const out = await kubeApply({
          ...input,
          client: opts.client,
          plan: dry.plan,
          kube_plan_sha256: dry.kube_plan_sha256,
          phase,
        });
        if (!out.ok) {
          const first = out.refusals[0];
          return { ok: false, code: first?.code ?? "GATE_KUBE_REFUSED", detail: first?.detail ?? "" };
        }
        return { ok: true, applied: out.applied.length };
      } catch (e) {
        if (e instanceof KubeClientError)
          return {
            ok: false,
            code: raiseSetupRefusal("GATE_KUBE_UNAVAILABLE", "APPROVED"),
            detail: e.message,
          };
        throw e;
      }
    },
  };
}

/** The installer's client: the cluster's own endpoint and CA, and an EKS token minted from the installer session. */
export function installerKubeClient(opts: {
  clusterArn: string;
  endpoint: string;
  caBase64: string;
  credentials: () => Promise<Credentials>;
}): KubeClient {
  const endpoint = endpointOf(opts.endpoint, opts.caBase64);
  return new KubeClient({
    transport: kubeTransport(endpoint, process.env),
    host: endpoint.host,
    token: tokenSource(opts.credentials, clusterOfArn(opts.clusterArn)),
  });
}

export function administratorKubeDeleter(opts: Parameters<typeof installerKubeClient>[0]): KubeDeleter {
  const endpoint = endpointOf(opts.endpoint, opts.caBase64);
  return new KubeDeleter({
    transport: kubeTransport(endpoint, process.env),
    host: endpoint.host,
    token: tokenSource(opts.credentials, clusterOfArn(opts.clusterArn)),
  });
}

const CONTENT_SUFFIX = CONTENT_ADDRESSED_CONFIG;

export interface SetupChartObject {
  readonly kind: string;
  readonly namespace: string | null;
  readonly name: string;
  readonly admission?: string;
  readonly action?: "create" | "modify" | "unchanged" | "adopt";
  readonly liveUid?: string;
  readonly annotations?: Readonly<Record<string, string>>;
  readonly defaultAccount?: DefaultServiceAccountPlan;
}

const ContentAddress = "content digest";

function chartObjectName(kind: string, name: string): string {
  return kind === "ConfigMap" && CONTENT_SUFFIX.test(name) ? `${name.slice(0, -16)}<${ContentAddress}>` : name;
}

export interface DefaultServiceAccountPlan {
  readonly uid: string;
  readonly fields: { readonly automountServiceAccountToken: false; readonly labels: Readonly<Record<string, string>> };
  readonly paths: readonly string[];
}

export const DefaultAccountReview = z.strictObject({
  uid: z.string().regex(KUBE_UID),
  fields: z.strictObject({
    automountServiceAccountToken: z.literal(false),
    labels: z.record(z.string(), z.string()),
  }),
  paths: z.array(z.string()),
});

export function planDefaultServiceAccount(live: unknown, installId: string): DefaultServiceAccountPlan | null {
  const read = z
    .object({
      apiVersion: z.literal("v1"),
      kind: z.literal("ServiceAccount"),
      metadata: z.object({
        namespace: z.literal(FIRST_INSTALL_NAMESPACE),
        name: z.literal("default"),
        uid: z.string().regex(KUBE_UID),
        labels: z.record(z.string(), z.string()).optional(),
      }),
      automountServiceAccountToken: z.boolean().optional(),
    })
    .safeParse(live);
  if (!read.success) return null;
  const actual = read.data;
  const labels = { "app.kubernetes.io/part-of": "wardensec", "wardensec.ai/install-id": installId };
  const priorLabels = actual.metadata.labels;
  const before = {
    ...(priorLabels === undefined ? {} : { metadata: { labels: priorLabels } }),
    ...(actual.automountServiceAccountToken === undefined
      ? {}
      : {
          automountServiceAccountToken: actual.automountServiceAccountToken,
        }),
  };
  const paths = changedPaths(
    { metadata: before.metadata ?? {}, ...before },
    { metadata: { labels: { ...priorLabels, ...labels } }, automountServiceAccountToken: false },
  );
  return { uid: actual.metadata.uid, fields: { automountServiceAccountToken: false, labels }, paths };
}

export const APPROVED_CONSOLE_TARGET = "<A10 ConsoleTargetGroupArn>";
const CONSOLE_TARGET_KEY = "wardensec.ai/console-target-arn";

export function bootstrapNamespaceAnnotations(releaseSha256: string, target: string): Readonly<Record<string, string>> {
  return {
    [CONSOLE_TARGET_KEY]: target,
    "wardensec.ai/current-generation": releaseSha256,
    "wardensec.ai/scanner-generation": releaseSha256,
    "wardensec.ai/leaving-generation": "",
  };
}

export function renderSetupChart(chart: ChartFiles, size: FootprintSize): KubeObject[] {
  const values = z
    .object({
      footprint: z.object({ size: z.string() }).passthrough(),
      console: z
        .object({
          loadBalancer: z.object({
            targetGroupBinding: z.boolean(),
            targetGroupArn: z.string(),
            targetGroupArnPrefix: z.string().optional(),
            vpcId: z.string(),
          }),
        })
        .passthrough(),
    })
    .passthrough()
    .parse(yamlDocuments(chart.valuesYaml, "values.yaml")[0]);
  values.footprint.size = size;
  // These are produced by the edge stack. Their identities do not control the chart's object names.
  values.console.loadBalancer = {
    targetGroupBinding: true,
    ...(values.console.loadBalancer.targetGroupArnPrefix === undefined
      ? {}
      : {
          targetGroupArnPrefix: "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con/",
        }),
    targetGroupArn:
      "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con/0000000000000000",
    vpcId: "vpc-00000000",
  };
  return renderChartLite(chart, values, FIRST_INSTALL_NAMESPACE).objects as KubeObject[];
}

const objectKey = (kind: string, namespace: string | null, name: string) => [kind, namespace ?? "", name].join("/");

/**
 * Objects an earlier run created whose creation receipt was lost (the run stopped between the create and its record):
 * their UIDs, by kind, namespace and name. Each is shown as an adoption of exactly that UID and needs a new approval.
 */
export async function setupChartNewborns(
  chart: ChartFiles,
  size: FootprintSize,
  get: (ref: KubeRef) => Promise<KubeObject | null>,
): Promise<Readonly<Record<string, string>>> {
  const found: Record<string, string> = {};
  for (const object of renderSetupChart(chart, size)) {
    const ref = refOf(object);
    if (!adoptableNewborn(ref)) continue;
    const live = await get(ref).catch(() => null);
    const uid = live === null ? null : unfinishedCreateUid(ref, object, live);
    if (uid !== null) found[objectKey(ref.kind, ref.namespace, ref.name)] = uid;
  }
  return found;
}

export function setupChartObjects(
  chart: ChartFiles,
  size: FootprintSize,
  bootstrap?: {
    readonly uids: Readonly<Record<string, string>>;
    readonly releaseSha256: string;
    readonly defaultAccount: DefaultServiceAccountPlan;
    readonly newborns?: Readonly<Record<string, string>>;
  },
): SetupChartObject[] {
  const schema = z.object({
    kind: z.string(),
    metadata: z.object({ name: z.string(), namespace: z.string().optional() }),
    spec: z
      .object({
        matchConstraints: z.object({ namespaceSelector: z.unknown().optional() }).optional(),
      })
      .optional(),
  });
  return renderSetupChart(chart, size)
    .map((object) => {
      const { kind, metadata, spec } = schema.parse(object);
      const namespace = metadata.namespace ?? null;
      const constraints = spec?.matchConstraints;
      const defaultAccount =
        kind === "ServiceAccount" && namespace === FIRST_INSTALL_NAMESPACE && metadata.name === "default"
          ? bootstrap?.defaultAccount
          : undefined;
      const seeded = defaultAccount?.uid ?? bootstrap?.uids[objectKey(kind, namespace, metadata.name)];
      const newborn =
        seeded === undefined ? bootstrap?.newborns?.[objectKey(kind, namespace, metadata.name)] : undefined;
      const liveUid = seeded ?? newborn;
      const modify = kind === "Namespace" && liveUid !== undefined && metadata.name === FIRST_INSTALL_NAMESPACE;
      const action: NonNullable<SetupChartObject["action"]> =
        newborn !== undefined
          ? "adopt"
          : liveUid === undefined
            ? "create"
            : modify || (defaultAccount?.paths.length ?? 0) > 0
              ? "modify"
              : "unchanged";
      return {
        kind,
        ...(bootstrap === undefined
          ? {}
          : {
              action,
              ...(liveUid === undefined ? {} : { liveUid }),
              ...(defaultAccount === undefined ? {} : { defaultAccount }),
              ...(modify
                ? { annotations: bootstrapNamespaceAnnotations(bootstrap.releaseSha256, APPROVED_CONSOLE_TARGET) }
                : {}),
            }),
        name: chartObjectName(kind, metadata.name),
        namespace,
        ...(kind === "ValidatingAdmissionPolicy"
          ? {
              admission:
                constraints?.namespaceSelector === undefined
                  ? "admission match has no namespace selector"
                  : `admission selector ${JSON.stringify(constraints.namespaceSelector)}`,
            }
          : {}),
      };
    })
    .sort(
      (a, b) =>
        Number(a.namespace !== null) - Number(b.namespace !== null) ||
        a.kind.localeCompare(b.kind) ||
        a.name.localeCompare(b.name),
    );
}

export function setupChartDifference(
  expected: readonly SetupChartObject[],
  actual: HeadKubePlanView["objects"],
  targetGroup?: string,
  contentNames?: ReadonlyMap<string, string>,
): string | null {
  const key = (r: SetupChartObject) => `${r.namespace ?? ""}\n${r.kind}\n${r.name}`;
  const label = (r: SetupChartObject) => `${r.kind} ${r.namespace ? `${r.namespace}/` : ""}${r.name}`;
  const wanted = new Map(
    expected.map((row) => {
      if (contentNames === undefined || row.kind !== "ConfigMap") return [key(row), row];
      const prefix = [...contentNames.keys()].find((stem) => row.name === stem + "<" + ContentAddress + ">");
      const name = prefix === undefined ? undefined : contentNames.get(prefix);
      const resolved = name === undefined ? row : { ...row, name };
      return [key(resolved), resolved];
    }),
  );
  if (wanted.size !== expected.length) return "the approved Kubernetes object list has a duplicate";
  for (const object of actual) {
    const name = key({
      ...object,
      name: contentNames === undefined ? chartObjectName(object.kind, object.name) : object.name,
    });
    const row = wanted.get(name);
    if (!row) return `unexpected ${label(object)}`;
    if (object.action !== (row.action ?? "create")) return `${label(row)} action differs from the approved plan`;
    if (object.live_uid !== row.liveUid) return `${label(row)} UID differs from the approved plan`;
    if (row.annotations) {
      const annotations = {
        ...row.annotations,
        [CONSOLE_TARGET_KEY]: targetGroup ?? "",
      };
      const changed = object.changed_paths ?? [];
      const fields = Object.keys(annotations).map(
        (annotation) => `metadata.annotations[${JSON.stringify(annotation)}]`,
      );
      if (
        targetGroup === undefined ||
        object.annotations_sha256 !== sha256(annotations) ||
        (!(changed.length === 1 && changed[0] === "metadata.annotations") &&
          (changed.length !== fields.length || !fields.every((path) => changed.includes(path))))
      )
        return `${label(row)} annotations differ from the approved plan`;
    }
    if (row.defaultAccount) {
      const changed = object.changed_paths ?? [];
      if (
        object.fields_sha256 !== sha256(row.defaultAccount.fields) ||
        changed.length !== row.defaultAccount.paths.length ||
        !row.defaultAccount.paths.every((path) => changed.includes(path))
      )
        return `${label(row)} settings differ from the approved plan`;
    }
    wanted.delete(name);
  }
  const first = wanted.values().next().value;
  return first ? `missing ${label(first)}` : null;
}

export function setupChartMatches(expected: readonly SetupChartObject[], actual: HeadKubePlanView["objects"]): boolean {
  return setupChartDifference(expected, actual) === null;
}

export function setupChartLines(objects: readonly SetupChartObject[]): string[] {
  return objects.flatMap((o) => [
    `  ${o.namespace ?? "cluster scope"} · ${o.kind} ${o.name}${o.action === undefined ? "" : ` · ${o.action}`}${o.liveUid === undefined ? "" : ` · UID ${o.liveUid}`}${o.admission === undefined ? "" : ` · ${o.admission}`}`,
    ...(o.action === "adopt"
      ? ["    created by an earlier setup run that stopped before recording it; approving adopts exactly this UID"]
      : []),
    ...Object.entries(o.annotations ?? {}).map(([key, value]) => `    ${key} = ${value === "" ? "(empty)" : value}`),
    ...(o.defaultAccount?.paths.length
      ? [
          "    automountServiceAccountToken = false",
          ...Object.entries(o.defaultAccount.fields.labels).map(([key, value]) => `    ${key} = ${value}`),
        ]
      : []),
  ]);
}
