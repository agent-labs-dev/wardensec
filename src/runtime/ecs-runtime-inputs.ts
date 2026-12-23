import { createHash } from "node:crypto";
import { gateRuntimeDocs } from "../install/gate-docs.js";
import type { PlannedParam } from "../install/params-snapshot.js";
import { Resolver, VALUE_SOURCES, type ValueEnv } from "../install/values.js";
import type { Json } from "../release/canon.js";
import { MAX_ECS_SNAPSHOT_BYTES } from "./ecs-snapshot.js";
import { ECS_CONFIG_DOCS, ECS_CONFIG_PREFIX } from "./ecs-workload-render.js";

const FROM_VALUE_SOURCES: Readonly<Record<string, string>> = {
  ConsoleTargetGroupArn: "console.loadBalancer.targetGroupArn",
  EgressConfigSha16: "configMaps.egressConfig.sha16",
  FounderEmail: "genesis.founderEmail",
  ReleaseVersion: "genesis.releaseVersion",
  ReleaseSha256: "genesis.releaseSha256",
  ReleaseSeq: "genesis.releaseSeq",
  KernelSha256: "genesis.kernelSha256",
  InstallParams: "genesis.installParams",
  LogSuspended: "log.suspended",
};

export const runtimeDocKey = (sha: string): string => `${ECS_CONFIG_PREFIX}${sha}`;

export interface RuntimeDocument {
  readonly bytes: Uint8Array;
  readonly key: string;
  readonly sha256: string;
  readonly versionParameter: string;
  readonly label: string;
}

export interface RenderedRuntimeInputs {
  readonly values: Readonly<Record<string, string>>;
  readonly documents: readonly RuntimeDocument[];
}

export type RuntimePublication = Readonly<Record<string, string>>;

/** Hash the sources and the exact render before AWS supplies the document versions. */
export function runtimePublication(
  params: readonly PlannedParam[],
  network: Readonly<Record<string, string>>,
  rendered: RenderedRuntimeInputs,
): RuntimePublication {
  const hash = (value: string) => createHash("sha256").update(value).digest("hex");
  return Object.fromEntries([
    ...params.map(({ stack, name, value_sha256 }) => [`source.${stack}.${name}`, value_sha256]),
    ...Object.entries(network).map(([name, value]) => [`source.runtime.${name}`, hash(value)]),
    ...Object.entries(rendered.values).map(([name, value]) => [`value.${name}`, hash(value)]),
    ...rendered.documents.map(({ versionParameter, sha256 }) => [`document.${versionParameter}`, sha256]),
  ]);
}

export function readRuntimePublication(value: unknown): RuntimePublication | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const rows = Object.entries(value);
  if (rows.length === 0 || rows.length > 384) return null;
  for (const [name, hash] of rows) {
    if (
      !/^(?:source\.(?:hub|hubGlobal|gate|address|edge|cluster|runtime)\.|value\.|document\.)[A-Za-z][A-Za-z0-9]{0,79}$/.test(
        name,
      ) ||
      typeof hash !== "string" ||
      !/^[a-f0-9]{64}$/.test(hash)
    )
      return null;
  }
  return Object.fromEntries(rows);
}

export function runtimePublicationDifference(expected: RuntimePublication, actual: RuntimePublication): string | null {
  for (const [name, hash] of Object.entries(actual)) {
    if (expected[name] !== hash) return name.replace(/^source\./, "");
  }
  return Object.keys(actual).length === Object.keys(expected).length ? null : "source list";
}

export function pinnedRuntimeParameter(parameter: string): boolean {
  return parameter === "InstallParams" || parameter === "FounderEmail";
}

/** Released templates with the original email length limit receive the value they declared. */
export function legacyFounderParameter(template: Json): boolean {
  const parameter = (template as { Parameters?: { FounderEmail?: { MaxLength?: number } } } | null)?.Parameters
    ?.FounderEmail;
  return parameter?.MaxLength === 254;
}

export function runtimeDocumentValue(document: RuntimeDocument, version: string): string {
  return pinnedRuntimeParameter(document.versionParameter)
    ? JSON.stringify({ key: document.key, version, sha256: document.sha256 })
    : version;
}

/** Require the complete Secrets Manager ARN. A partial ARN ending in -staged is ambiguous. */
export function isPushStagedArn(
  arn: string | undefined,
  region: string,
  account: string,
  install: string | undefined,
): arn is string {
  const prefix = `arn:aws:secretsmanager:${region}:${account}:secret:wardensec/${install}/push-staged-`;
  return !!install && !!arn?.startsWith(prefix) && /^[a-zA-Z0-9]{6}$/.test(arn.slice(prefix.length));
}

/** Render exactly the same bytes for Gate publication and independent setup verification. */
export function runtimeInputs(
  env: ValueEnv,
  image: string,
  installParams?: string,
  legacyFounder = false,
): ({ ok: true } & RenderedRuntimeInputs) | { ok: false; detail: string } {
  // Keep revocable webhook and Athena grants out of the immutable task. The proxy checks the
  // gate's latest decision at CONNECT time, including for a sensor already active at deployment.
  const docs = gateRuntimeDocs({
    ...env,
    outputs: { ...env.outputs, hub: { ...env.outputs.hub, WebhookHosts: "", FlowLogsEnabled: "off" } },
  });
  if (!docs.ok) return { ok: false, detail: docs.reasons.slice(0, 8).join("; ").slice(0, 1024) };
  const texts = {
    "wardensec-config-": docs.docs.config["config.yaml"],
    "wardensec-log-config-": docs.docs.logConfig["config.yaml"],
    "wardensec-egress-config-": Object.values(docs.docs.egressConfig)[0],
  };
  const documents: RuntimeDocument[] = [];
  const arn = env.outputs.hub?.PushStagedSecretArn;
  if (!isPushStagedArn(arn, env.context.region, env.context.accountId, env.outputs.base?.InstallId))
    return { ok: false, detail: "The hub's staged push secret ARN does not match the installation." };
  const values: Record<string, string> = { ImageDigest: image, PushStagedSecretArn: arn };
  function document(text: string, versionParameter: string, label: string): RuntimeDocument {
    const bytes = new TextEncoder().encode(text);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const rendered = { bytes, sha256, key: runtimeDocKey(sha256), versionParameter, label };
    documents.push(rendered);
    return rendered;
  }
  const labels = {
    "wardensec-config-": "config",
    "wardensec-log-config-": "log config",
    "wardensec-egress-config-": "allowlist",
  };
  for (const [name, text] of Object.entries(texts) as [keyof typeof ECS_CONFIG_DOCS, string | undefined][]) {
    const param = ECS_CONFIG_DOCS[name];
    if (text === undefined || Object.keys(docs.docs.egressConfig).length !== 1)
      return { ok: false, detail: `not read: the ${labels[name]} document` };
    values[param.sha256] = document(text, param.version, `${labels[name]} document`).sha256;
  }
  const resolver = new Resolver({ ...env, docs: { ...env.docs, ...docs.docs } }, VALUE_SOURCES);
  const unread: string[] = [];
  for (const [param, path] of Object.entries(FROM_VALUE_SOURCES)) {
    const got =
      param === "InstallParams" && installParams !== undefined
        ? { ok: true as const, value: installParams }
        : resolver.value(path);
    if (!got.ok || (typeof got.value !== "string" && typeof got.value !== "boolean")) {
      unread.push(got.ok || got.reason === null ? `not read: ${path}` : got.reason);
    } else if (param === "InstallParams") {
      if (document(String(got.value), param, "install snapshot document").bytes.length > MAX_ECS_SNAPSHOT_BYTES)
        return { ok: false, detail: "the install snapshot exceeds the document bound" };
    } else if (param === "FounderEmail" && !legacyFounder) {
      document(String(got.value), param, "first operator address");
    } else {
      values[param] = String(got.value);
    }
  }
  return unread.length > 0
    ? { ok: false, detail: unread.slice(0, 8).join("; ").slice(0, 1024) }
    : { ok: true, values, documents };
}
