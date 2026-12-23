import { configSha16 } from "../chart/render-lite.js";
import { verifiedConsoleTargetPrefix } from "../model/console-target.js";
import { installImageRepositoryUri, usesInstallImage } from "../release/image-source.js";
import { IPV4 } from "./cidr-patterns.js";
import { readEdgeValues } from "./edge-values.js";
import { DEFAULT_FOOTPRINT_SIZE, FOOTPRINT_SIZES } from "./footprint-size.js";
import { endpointServedGlobalHosts } from "./gate-docs.js";
import { chartObjectKey, DEFEND_ACCESS, KUBE_UID } from "./kube/identity.js";
import {
  derived,
  estate,
  fixed,
  out,
  outOr,
  Resolver,
  SCAN_SCHEDULE,
  same,
  type ValueEnv,
  type ValueSource,
} from "./param-sources.js";
import { installParamsSnapshot } from "./params-snapshot.js";
import { s as z } from "./schema-lite.js";

// Every chart value and every template parameter has exactly one source.

export * from "./param-sources.js";

// ---- schemas ----

const Ipv4 = z.string().regex(new RegExp(`^${IPV4}$`));
const Ip32List = z.array(z.string().regex(new RegExp(`^${IPV4}/32$`))).min(1);
const CidrList = z.array(z.string().regex(new RegExp(`^${IPV4}/([0-9]|[12][0-9]|3[0-2])$`))).min(1);
const ImageRef = z.string().regex(/^[a-z0-9.-]+(:[0-9]+)?\/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$/);
const Sha16 = z.string().regex(/^[0-9a-f]{16}$/);
const Files = z.record(z.string().regex(/^[A-Za-z0-9._-]{1,253}$/), z.string().regex(/^[\t\n -~]*$/));
const Shapes = z.record(z.string().regex(/^[a-z0-9-]{1,63}$/), z.string().regex(/^[ -~]*$/));
const TgArn = z
  .string()
  .regex(/^(arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup\/[A-Za-z0-9-]{1,32}\/[0-9a-f]{16})?$/);

// the genesis facts refuse the chart's placeholders (model/genesis-placeholders.ts; values.test.ts holds the two forms
// to each other): the zero hash, an address under a reserved TLD, and the bare version 0.0.0 (a candidate's
// 0.0.0-beta.N is a release's name).
const Hex64 = z.string().regex(/^(?!0{64}$)[0-9a-f]{64}$/);
const Email = z
  .string()
  .regex(/^[^\s@<>"A-Z]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}$/)
  .regex(/^(?!.*\.(?:invalid|localhost)$)/);
const Version = z
  .string()
  .regex(/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}(-[a-z0-9.]{1,32})?$/)
  .regex(/^(?!0\.0\.0$)/);
const Seq = z.string().regex(/^[1-9][0-9]{0,8}$/);
const ParamsJson = z.string().regex(/^\[[ -~]*\]$/);
// ---- derivations ----

const GLOBAL_SERVICES = new Set(["iam", "organizations", "account"]);
const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * NO_PROXY: the Pod Identity agent, the API server's ClusterIP, every home-region host an interface endpoint serves and
 * the two S3 gateway forms. A global service rides the proxy, except where the hub's interface endpoint serves its
 * host (private DNS resolves it inside the VPC, an address the proxy refuses): then that host is listed here and is
 * not on the egress allowlist (endpoint-hosts.ts).
 */
export function noProxyOf(region: string, apiServerClusterIp: string, services: readonly string[]): string {
  const suffix = region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  const listed = [...new Set(services)].filter((s) => !GLOBAL_SERVICES.has(s) && s !== "s3").sort(byteOrder);
  const s3 = `s3.${region}.${suffix}`;
  const global = suffix === "amazonaws.com" ? endpointServedGlobalHosts(region, services) : [];
  return [
    "169.254.170.23",
    apiServerClusterIp,
    ...listed.map((s) => `${s}.${region}.${suffix}`),
    ...global,
    s3,
    `.${s3}`,
    `.bedrock-runtime.${region}.vpce.${suffix}`,
  ].join(",");
}

/** The edge stack's ValuesForRender line, held to this account and region. */
function edgeValues(raw: string, ctx: ValueEnv["context"]) {
  const v = readEdgeValues(raw, ctx.hosting);
  if (v === null || v.region !== ctx.region || v.account !== ctx.accountId) return undefined;
  return v;
}

const sha16Of = (args: readonly unknown[]) => configSha16(args[0] as Record<string, string>);
const one = (args: readonly unknown[]) => [args[0]];
// The administrator can seed access before the signed activation creates an EKS access entry.
// Keep that inventory in the render through stand-down so retirement can still verify its UIDs.
function defendAccess(planned: unknown, active = false): boolean | undefined {
  if (!Array.isArray(planned)) return undefined;
  const enabled = planned.find((p) => p?.stack === "cluster" && p.name === "DefendEnabled");
  if (enabled && enabled.shown !== "yes" && enabled.shown !== "no") return undefined;
  const bootstrap = planned.find((p) => p?.stack === "gate" && p.name === "BootstrapObjectUIDs");
  if (!bootstrap || bootstrap.shown === "") return active || enabled?.shown === "yes";
  try {
    const pins = JSON.parse(bootstrap.shown);
    if (!pins || typeof pins !== "object" || Array.isArray(pins)) return undefined;
    const keys = DEFEND_ACCESS.map(chartObjectKey);
    if (!keys.some((key) => Object.hasOwn(pins, key))) return active || enabled?.shown === "yes";
    const uids = keys.map((key) => pins[key]);
    return uids.every((uid) => typeof uid === "string" && KUBE_UID.test(uid)) && new Set(uids).size === keys.length
      ? true
      : undefined;
  } catch {
    return undefined;
  }
}

// ---- the chart ----

/** One source per chart value, keyed by its dotted path in values.schema.json (whose x-wardensec-source agrees). */
export const VALUE_SOURCES: Readonly<Record<string, ValueSource>> = {
  "defend.enabled": derived(
    ["params:planned"],
    ([p], ctx) => ctx.hosting !== "ecs" && defendAccess(p, ctx.residentDefend),
    z.boolean(),
  ),
  "install.delivery": derived(
    ["keeper:gitopsServiceAccount"],
    ([sa]) => (typeof sa === "string" && sa !== "" ? "gitops" : "setup"),
    z.enum(["setup", "gitops"]),
  ),
  "aws.region": estate("gate.region", z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/)),
  "aws.installId": out("base", "InstallId", z.string().regex(/^[a-z2-7]{8}$/)),
  "aws.secretsReaderRoleArn": out(
    "hub",
    "SecretsReaderRoleArn",
    z.string().regex(/^arn:aws[a-z-]*:iam::[0-9]{12}:role\/wardensec-secrets-reader$/),
  ),
  "cluster.kubernetesMinor": estate("eks.kubernetesMinor", z.string().regex(/^v1\.[0-9]{2}$/)),
  "nodes.group": out("cluster", "NodeGroupName", z.string().regex(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/)),
  // Older releases keep their cache reference. The verified launcher floor selects the installed repository.
  "image.ref": derived(
    ["estate:image.repository", "release:image index"],
    ([uri, index]) => `${String(uri)}@${String(index)}`,
    ImageRef,
  ),
  "network.apiServerClusterIp": estate("kubernetes.apiServerClusterIp", Ipv4),
  "network.controlPlaneIps": estate("network.controlPlaneIps", Ip32List),
  "network.vpceIps": estate("network.vpceIps", Ip32List),
  "network.s3PrefixCidrs": estate("network.s3PrefixCidrs", CidrList),
  "network.noProxy": derived(
    ["values:aws.region", "values:network.apiServerClusterIp", "estate:network.endpointServices"],
    ([region, ip, services]) => noProxyOf(String(region), String(ip), services as string[]),
    z.string().regex(/^[a-z0-9.,:/-]*$/),
  ),
  "console.edgeSubnetCidrs": out(
    "edge",
    "ValuesForRender",
    CidrList,
    (raw, ctx) => edgeValues(raw, ctx)?.edge_subnet_cidrs,
  ),
  "console.loadBalancer.targetGroupBinding": out(
    "edge",
    "ValuesForRender",
    z.boolean(),
    (raw, ctx) => edgeValues(raw, ctx) !== undefined || undefined,
  ),
  "console.loadBalancer.targetGroupArnPrefix": out(
    "edge",
    "ValuesForRender",
    z
      .string()
      .regex(
        /^arn:[a-z0-9-]+:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup\/wardensec-edge-con(?:-[a-z2-7]{8})?\/$/,
      ),
    (raw, ctx) => {
      const edge = edgeValues(raw, ctx);
      const id = edge?.setup_secret_name.split("/")[1];
      return edge && id
        ? (verifiedConsoleTargetPrefix(edge.tg_console_arn, ctx.region, ctx.accountId, id) ?? undefined)
        : undefined;
    },
  ),
  "console.loadBalancer.targetGroupArn": out(
    "edge",
    "ValuesForRender",
    TgArn,
    (raw, ctx) => edgeValues(raw, ctx)?.tg_console_arn,
  ),
  "console.loadBalancer.vpcId": estate("eks.vpcId", z.string().regex(/^vpc-[0-9a-f]{8,17}$/)),
  "integrations.externalSecrets": fixed(true, "Secrets come from Secrets Manager through External Secrets."),
  // the cluster stack's FootprintSize, a keeper choice signed with install.params (Install › Placement).
  "footprint.size": outOr("cluster", "FootprintSize", z.enum(FOOTPRINT_SIZES), DEFAULT_FOOTPRINT_SIZE),
  "scan.schedule": SCAN_SCHEDULE,
  "scan.suspended": fixed(false, "The scan runs; only a signed stand-down stops it."),
  "log.suspended": fixed(false, "The log profile is on the due list; only a signed stand-down stops it."),
  "configMaps.config.data": derived(["doc:config"], same, Files),
  "configMaps.config.sha16": derived(["values:configMaps.config.data"], sha16Of, Sha16),
  "configMaps.logConfig.data": derived(["doc:logConfig"], same, Files),
  "configMaps.logConfig.sha16": derived(["values:configMaps.logConfig.data"], sha16Of, Sha16),
  "configMaps.egressConfig.data": derived(["doc:egressConfig"], same, Files),
  "configMaps.egressConfig.sha16": derived(["values:configMaps.egressConfig.data"], sha16Of, Sha16),
  "release.data": { from: "release", line: "bundle", schema: Files },
  "release.sha16": derived(["values:release.data"], sha16Of, Sha16),
  "admission.allowedImageRefsBySa.wardensec": derived(["values:image.ref"], one, z.array(ImageRef)),
  "admission.allowedImageRefsBySa.wardensec-console": derived(["values:image.ref"], one, z.array(ImageRef)),
  "admission.allowedImageRefsBySa.wardensec-egress": derived(["values:image.ref"], one, z.array(ImageRef)),
  "admission.shapes": derived(["doc:shapes"], same, Shapes),
  // What the console's browser genesis signs, set on its Deployment, never typed.
  "genesis.founderEmail": derived(["keeper:ownerEmail"], ([e]) => (typeof e === "string" ? e.toLowerCase() : e), Email),
  "genesis.releaseVersion": derived(
    ["release:release"],
    ([r]) => (typeof r === "string" ? r.replace(/^v/, "") : r),
    Version,
  ),
  "genesis.releaseSha256": { from: "release", line: "release sha256", schema: Hex64 },
  "genesis.releaseSeq": derived(["release:release seq"], ([n]) => (typeof n === "number" ? String(n) : n), Seq),
  "genesis.kernelSha256": { from: "release", line: "file authority-kernel.js", schema: Hex64 },
  "genesis.installParams": derived(["params:planned"], ([p]) => installParamsSnapshot(p), ParamsJson),
  "genesis.acceptedGaps": fixed("", "Setup records no accepted gap for the console's the first signature to carry."),
};

/** Sources for values whose chart template the chart does not carry yet. */
export const AHEAD_VALUE_SOURCES: Readonly<Record<string, ValueSource>> = {
  // ConfigMap `wardensec-witness-key` (observability fit 1.3): the bound key, from the gate's own kernel fold.
  "witnessKey.checkpointSpki": estate("witness.checkpointSpki", z.string().regex(/^[A-Za-z0-9_-]{40,400}$/)),
};

export type Resolved = { ok: true; values: Record<string, unknown> } | { ok: false; reasons: string[] };

/**
 * Every chart value from its one source. Either the whole set, or every reason it cannot be built: `not read: <what>`
 * for a missing input (each named once), `refused: <path>` for a value that fails its own schema.
 */
export function resolveChartValues(env: ValueEnv): Resolved {
  const minimum = env.release["min launcher"];
  const installId = env.outputs.base?.InstallId;
  const useLocal = typeof minimum === "number" && usesInstallImage({ min_launcher: minimum });
  const expected =
    useLocal && installId !== undefined && /^[a-z2-7]{8}$/.test(installId)
      ? installImageRepositoryUri(env.context.accountId, env.context.region, installId)
      : undefined;
  const repository = useLocal
    ? env.outputs.base?.ImageRepositoryUri === expected
      ? expected
      : undefined
    : env.outputs.gate?.ImageCacheRepositoryUri;
  const r = new Resolver(
    {
      ...env,
      estate: {
        ...env.estate,
        "image.repository": repository === undefined ? undefined : { ok: true, value: repository },
      },
    },
    VALUE_SOURCES,
  );
  const reasons = new Set<string>();
  const tree: Record<string, unknown> = {};
  for (const path of Object.keys(VALUE_SOURCES)) {
    const got = r.value(path);
    if (!got.ok) {
      if (got.reason !== null) reasons.add(got.reason);
      continue;
    }
    const keys = path.split(".");
    let at = tree;
    for (const k of keys.slice(0, -1)) {
      at[k] ??= {};
      at = at[k] as Record<string, unknown>;
    }
    at[keys[keys.length - 1] as string] = got.value;
  }
  if (reasons.size > 0) return { ok: false, reasons: [...reasons].sort(byteOrder) };
  return { ok: true, values: tree };
}
