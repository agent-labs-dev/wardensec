import { z } from "zod";
import { BENIGN_DETECTOR_IDS, detect, detectorById } from "../../fieldpolicy/detectors.js";
import type { FieldPolicy } from "../../fieldpolicy/index.js";
import { credentialSegment } from "../../fieldpolicy/packs/core.js";
import type { JsonValue } from "../../model/index.js";
import { emptyReduction, type Reduction, tokens, truncate } from "./meta.js";

// PodSpec reduction shared by live pods (k8s.pod) and workload templates (k8s.workload), the V-001 surface: inline env
// values and command/args are scanned in memory and exist only as fingerprints; env names, image refs, referenced
// Secret/ConfigMap names are untrusted strings; everything else is a boolean, count or enum.

const KeyRef = z.looseObject({
  name: z.string().optional(),
  key: z.string().optional(),
  optional: z.boolean().optional(),
});
const EnvVar = z.looseObject({
  name: z.string(),
  value: z.string().optional(),
  valueFrom: z
    .looseObject({
      secretKeyRef: KeyRef.optional(),
      configMapKeyRef: KeyRef.optional(),
      fieldRef: z.looseObject({ fieldPath: z.string().optional() }).optional(),
      resourceFieldRef: z.looseObject({ resource: z.string().optional() }).optional(),
    })
    .optional(),
});
const EnvFrom = z.looseObject({
  prefix: z.string().optional(),
  configMapRef: z.looseObject({ name: z.string().optional(), optional: z.boolean().optional() }).optional(),
  secretRef: z.looseObject({ name: z.string().optional(), optional: z.boolean().optional() }).optional(),
});
const SecurityContext = z.looseObject({
  privileged: z.boolean().optional(),
  allowPrivilegeEscalation: z.boolean().optional(),
  runAsUser: z.number().optional(),
  runAsNonRoot: z.boolean().optional(),
  readOnlyRootFilesystem: z.boolean().optional(),
  capabilities: z.looseObject({ add: z.array(z.string()).optional(), drop: z.array(z.string()).optional() }).optional(),
});
export const Container = z.looseObject({
  name: z.string(),
  image: z.string().optional(),
  command: z.array(z.string()).optional(),
  args: z.array(z.string()).optional(),
  env: z.array(EnvVar).optional(),
  envFrom: z.array(EnvFrom).optional(),
  securityContext: SecurityContext.optional(),
});
export type Container = z.infer<typeof Container>;

const Volume = z.looseObject({
  name: z.string(),
  secret: z.looseObject({ secretName: z.string().optional() }).optional(),
  configMap: z.looseObject({ name: z.string().optional() }).optional(),
  hostPath: z.looseObject({ path: z.string().optional() }).optional(),
  projected: z
    .looseObject({ sources: z.array(z.looseObject({ serviceAccountToken: z.unknown().optional() })).optional() })
    .optional(),
});

export const PodSpec = z.looseObject({
  serviceAccountName: z.string().optional(),
  serviceAccount: z.string().optional(),
  automountServiceAccountToken: z.boolean().optional(),
  hostNetwork: z.boolean().optional(),
  hostPID: z.boolean().optional(),
  hostIPC: z.boolean().optional(),
  containers: z.array(Container).default([]),
  initContainers: z.array(Container).optional(),
  ephemeralContainers: z.array(Container).optional(),
  volumes: z.array(Volume).optional(),
  securityContext: z.looseObject({ runAsUser: z.number().optional(), runAsNonRoot: z.boolean().optional() }).optional(),
});
export type PodSpec = z.infer<typeof PodSpec>;

export type EnvSource = "value" | "secretKeyRef" | "configMapKeyRef" | "fieldRef" | "resourceFieldRef" | "none";

// A fixed regex over the env name (V-001 "credential-shaped name"); the name itself stays an untrusted string.
const CREDENTIAL_NAME =
  /(secret|token|passw|api[_-]?key|private[_-]?key|credential|access[_-]?key|auth|signing|mnemonic|seed)/i;
export function nameShape(name: string): "credential" | "other" {
  return CREDENTIAL_NAME.test(name) ? "credential" : "other";
}

// A name ending in one of these says where something lives or what is switched on, not what the secret is:
// AWS_WEB_IDENTITY_TOKEN_FILE is the IRSA token's path and rides on every workload that assumes a role.
const LOCATOR_NAME = /_(FILE|PATH|DIR|URI|URL|ENDPOINT|HOST|REGION|BUCKET|ENABLED|REQUIRED|MODE)$/i;
// Two segments, not one leading slash: a base64 value begins `/` about 1.6 % of the time, and a bare `/token`
// is not a path anyone mounts.
const PATH_VALUE = /^\.{0,2}\/[^\s]*\//;
const URI_VALUE = /^[a-z][a-z0-9+.-]{0,31}:\/\//i;
const FLAG_VALUE = /^(true|false|yes|no|on|off|enabled|disabled)$/i;
// A URI names a location only while it is nothing but an endpoint — and that is a question about the URL's structure,
// not about its text.
const OPAQUE_SEGMENT_CHARS = 16;

export function locatorUri(value: string): boolean {
  if (!URI_VALUE.test(value)) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return false;
  return !url.pathname.split("/").some((seg) => seg.length >= OPAQUE_SEGMENT_CHARS && !seg.includes("."));
}
const NUMERIC_VALUE = /^-?[0-9]+(\.[0-9]+)?$/;
// The name of a secret is a location too: `APP_SECRET_MODEL_KEY=prod/app/model-key` says where the key is kept, and the
// pod reads it from Secrets Manager at start.
const SECRET_ARN_VALUE = /^arn:aws[a-z-]*:(secretsmanager|ssm):[a-z0-9-]*:[0-9]{0,12}:(secret|parameter)[:/]/;
const SECRET_NAME_VALUE = /^[A-Za-z0-9_.@-]+(\/[A-Za-z0-9_.@-]+)+$/;
export function secretLocatorValue(value: string): boolean {
  if (SECRET_ARN_VALUE.test(value)) return true;
  return SECRET_NAME_VALUE.test(value) && !credentialSegment(value);
}
// Long enough only to exclude what the flag and numeric clauses already cover.
const MIN_SECRET_CHARS = 5;

// An address is a location too: `SMTP_AUTH_USER=ops@example.com`, `REDIS_AUTH_HOST=10.0.0.1`.
function benignAddressValue(v: string): boolean {
  const hit = detect(v, {});
  if (hit === undefined || !BENIGN_DETECTOR_IDS.has(hit.detector)) return false;
  return detectorById(hit.detector).hashScope === "match" && hit.token.trim() === v;
}

// True when an inline value cannot be the credential its name advertises: a filesystem path, a bare endpoint, a
// secret's name or ARN, a flag, a number, an address, or too short to be any of them.
export function locationOrFlagValue(value: string): boolean {
  const v = value.trim();
  return (
    v.length < MIN_SECRET_CHARS ||
    PATH_VALUE.test(v) ||
    locatorUri(v) ||
    secretLocatorValue(v) ||
    FLAG_VALUE.test(v) ||
    NUMERIC_VALUE.test(v) ||
    benignAddressValue(v)
  );
}

// The shape V-001's name-only clause reads: a credential word in the name, and nothing in the name or the inline value
// that says the value is a location or a flag.
export function envNameShape(name: string, value: string | undefined): "credential" | "other" {
  if (nameShape(name) === "other") return "other";
  // The suffix is a claim about the value, so the value has to back it.
  if (value === undefined) return LOCATOR_NAME.test(name) ? "other" : "credential";
  return locationOrFlagValue(value) ? "other" : "credential";
}

// Host directories a container can use to reach the node: the root, the container runtime's sockets and state, the
// kubelet's state and credentials, the node's configuration, kernel interfaces and devices, logs and home directories.
const SENSITIVE_HOST_PREFIXES: readonly string[] = [
  "/etc",
  "/proc",
  "/sys",
  "/dev",
  "/boot",
  "/root",
  "/home",
  "/usr",
  "/lib",
  "/bin",
  "/sbin",
  "/run",
  "/var/run",
  "/var/log",
  "/var/lib/kubelet",
  "/var/lib/docker",
  "/var/lib/containerd",
  "/var/lib/cni",
  "/var/lib/etcd",
  "/opt/cni",
];
export function sensitiveHostPath(path: string): boolean {
  if (!path.startsWith("/")) return true;
  const parts = path.split("/").filter((seg) => seg !== "");
  if (parts.some((seg) => seg === "." || seg === "..")) return true;
  if (parts.length === 0) return true;
  const norm = `/${parts.join("/")}`;
  // A path is sensitive when it is a listed directory, sits under one, or is a parent of one: mounting /var exposes
  // /var/lib/kubelet, and mounting /opt lets the pod write /opt/cni/bin.
  return SENSITIVE_HOST_PREFIXES.some((p) => norm === p || norm.startsWith(`${p}/`) || p.startsWith(`${norm}/`));
}

function envSource(e: z.infer<typeof EnvVar>): EnvSource {
  if (e.value !== undefined) return "value";
  const from = e.valueFrom;
  if (from?.secretKeyRef !== undefined) return "secretKeyRef";
  if (from?.configMapKeyRef !== undefined) return "configMapKeyRef";
  if (from?.fieldRef !== undefined) return "fieldRef";
  if (from?.resourceFieldRef !== undefined) return "resourceFieldRef";
  return "none";
}

// What V-023 reads from an image reference without ever reading the reference: the registry host it pulls from, keyed
// like every other name; the account when the host is an ECR registry (an account id stays plain); and whether it is
// pinned by digest.
const DIGEST_PINNED = /@sha256:[0-9a-f]{64}$/;
const ECR_HOST = /^(\d{12})\.dkr\.ecr(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$/;
export const DOCKER_HUB = "docker.io";

export function imageRegistryOf(ref: string): string {
  const slash = ref.indexOf("/");
  if (slash <= 0) return DOCKER_HUB;
  const first = ref.slice(0, slash);
  return first.includes(".") || first.includes(":") || first === "localhost" ? first.toLowerCase() : DOCKER_HUB;
}

export function imageFacts(
  ref: string,
  hash: (v: string) => string,
): { image_registry_h: string; image_ecr_account: string | null; image_pinned: boolean } {
  const host = imageRegistryOf(ref);
  return {
    image_registry_h: hash(host),
    image_ecr_account: ECR_HOST.exec(host)?.[1] ?? null,
    image_pinned: DIGEST_PINNED.test(ref),
  };
}

function reduceContainer(
  c: Container,
  policy: FieldPolicy,
  path: string,
): Reduction & { summary: Record<string, JsonValue> } {
  const r = emptyReduction();
  r.untrusted[`${path}.name`] = truncate(c.name);
  if (c.image !== undefined) r.untrusted[`${path}.image`] = truncate(c.image);
  const env: JsonValue[] = [];
  let inline = 0;
  (c.env ?? []).forEach((e, j) => {
    const source = envSource(e);
    r.untrusted[`${path}.env[${j}].name`] = truncate(e.name);
    const ref = e.valueFrom?.secretKeyRef?.name ?? e.valueFrom?.configMapKeyRef?.name;
    if (ref !== undefined) r.untrusted[`${path}.env[${j}].ref`] = truncate(ref);
    if (source === "value") {
      inline += 1;
      const fp = policy.scan(`${path}.env[${j}].value`, e.value, e.name);
      if (fp !== undefined) r.fingerprints[`${path}.env[${j}].value`] = fp;
    }
    env.push({
      source,
      name_shape: envNameShape(e.name, source === "value" ? (e.value ?? "") : undefined),
      inline: source === "value",
    });
  });
  const envFrom: JsonValue[] = [];
  (c.envFrom ?? []).forEach((f, j) => {
    const kind = f.secretRef !== undefined ? "secretRef" : f.configMapRef !== undefined ? "configMapRef" : "none";
    const ref = f.secretRef?.name ?? f.configMapRef?.name;
    if (ref !== undefined) r.untrusted[`${path}.env_from[${j}].name`] = truncate(ref);
    envFrom.push({ kind, optional: f.secretRef?.optional ?? f.configMapRef?.optional ?? false });
  });
  const argv = [...(c.command ?? []), ...(c.args ?? [])].join(" ");
  const argFp = policy.scan(`${path}.args`, argv, c.name);
  if (argFp !== undefined) r.fingerprints[`${path}.args`] = argFp;
  const sc = c.securityContext;
  r.material = {
    // Keyed hash of the image ref: the fleet key rules count by (I3); the ref itself stays an untrusted string.
    image_h: c.image === undefined ? null : policy.keyring.hash(c.image),
    ...(c.image === undefined ? {} : imageFacts(c.image, (v) => policy.keyring.hash(v))),
    env,
    env_from: envFrom,
    env_inline_count: inline,
    env_from_secret_count: envFrom.filter((f) => (f as { kind: string }).kind === "secretRef").length,
    privileged: sc?.privileged ?? false,
    allow_privilege_escalation: sc?.allowPrivilegeEscalation ?? null,
    run_as_root: sc?.runAsUser === undefined ? null : sc.runAsUser === 0,
    run_as_non_root: sc?.runAsNonRoot ?? null,
    read_only_root: sc?.readOnlyRootFilesystem ?? null,
    caps_add: tokens(sc?.capabilities?.add),
    caps_drop_all: (sc?.capabilities?.drop ?? []).includes("ALL"),
  };
  return { ...r, summary: r.material };
}

export interface PodSpecReduction extends Reduction {
  // Per-container summaries in spec order; the caller places them under `containers`/`init_containers`.
  containers: JsonValue[];
  init_containers: JsonValue[];
}

// `prefix` is the field-path root ("material.spec" for pods, "material.template" for workloads).
export function reducePodSpec(spec: PodSpec, policy: FieldPolicy, prefix: string): PodSpecReduction {
  const r: PodSpecReduction = { ...emptyReduction(), containers: [], init_containers: [] };
  const sa = spec.serviceAccountName ?? spec.serviceAccount;
  if (sa !== undefined) r.untrusted[`${prefix}.service_account`] = truncate(sa);
  const ephemeral: JsonValue[] = [];
  for (const [name, containers, summaries] of [
    ["containers", spec.containers, r.containers],
    ["init_containers", spec.initContainers, r.init_containers],
    ["ephemeral_containers", spec.ephemeralContainers, ephemeral],
  ] as const) {
    containers?.forEach((c, i) => {
      const cr = reduceContainer(c, policy, `${prefix}.${name}[${i}]`);
      Object.assign(r.untrusted, cr.untrusted);
      Object.assign(r.fingerprints, cr.fingerprints);
      summaries.push(cr.summary);
    });
  }
  const volumes = { secret: 0, config_map: 0, host_path: 0, host_path_sensitive: 0, projected_sa_token: 0, other: 0 };
  (spec.volumes ?? []).forEach((v, i) => {
    if (v.secret !== undefined) {
      volumes.secret += 1;
      if (v.secret.secretName !== undefined)
        r.untrusted[`${prefix}.volumes[${i}].secret_name`] = truncate(v.secret.secretName);
    } else if (v.configMap !== undefined) volumes.config_map += 1;
    else if (v.hostPath !== undefined) {
      volumes.host_path += 1;
      // A hostPath with no path names nothing the rule can judge; it is not counted sensitive.
      if (v.hostPath.path !== undefined && sensitiveHostPath(v.hostPath.path)) volumes.host_path_sensitive += 1;
      if (v.hostPath.path !== undefined) r.untrusted[`${prefix}.volumes[${i}].host_path`] = truncate(v.hostPath.path);
    } else if (v.projected !== undefined) {
      if ((v.projected.sources ?? []).some((s) => s.serviceAccountToken !== undefined)) volumes.projected_sa_token += 1;
      else volumes.other += 1;
    } else volumes.other += 1;
  });
  r.material = {
    service_account_default: sa === undefined || sa === "default",
    automount_sa_token: spec.automountServiceAccountToken ?? null,
    host_network: spec.hostNetwork ?? false,
    host_pid: spec.hostPID ?? false,
    host_ipc: spec.hostIPC ?? false,
    pod_run_as_root: spec.securityContext?.runAsUser === undefined ? null : spec.securityContext.runAsUser === 0,
    containers: r.containers,
    init_containers: r.init_containers,
    ephemeral_containers: ephemeral.length === 0 ? 0 : ephemeral,
    volumes,
    fingerprint_count: Object.keys(r.fingerprints).length,
  };
  return r;
}
