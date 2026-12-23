import { createPublicKey, X509Certificate } from "node:crypto";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { egressConfigContentAddressed } from "../../egress/address.js";
import { CREDENTIAL_DETECTOR_IDS, detect } from "../../fieldpolicy/detectors.js";
import type { ConfigMapReduction } from "../../fieldpolicy/index.js";
import type { JsonValue } from "../../model/index.js";
import type { ItemDraft, KindSpec, RunCtx } from "./collect.js";
import { groupKey, userKey } from "./keys.js";
import { emptyReduction, iamArnHash, K8sObject, reduceMeta, resourceType, stableId, tokens, truncate } from "./meta.js";

// k8s.configmap under kubernetes.configmap_values: values are scanned in memory by the field policy and survive only as
// fingerprints; keys are untrusted strings.

const ConfigMap = K8sObject.extend({
  data: z.record(z.string(), z.string()).optional(),
  binaryData: z.record(z.string(), z.string()).optional(),
  immutable: z.boolean().optional(),
});
type ConfigMap = z.infer<typeof ConfigMap>;

// The entries V-001 may decline: the ones whose value IS the cluster CA the kubelet mounted into this pod, byte for
// byte.
const BEGIN_CERT = "-----BEGIN CERTIFICATE-----";
const END_CERT = "-----END CERTIFICATE-----";

// Both sides normalised the same way and only the same way: CRLF and CR to LF, then trimmed. A ConfigMap round-trip can
// change line endings and trailing whitespace; it cannot change which certificate this is.
function normaliseCa(text: string): string {
  return text.replace(/\r\n?/g, "\n").trim();
}

// Complete BEGIN..END blocks, and whatever text sits outside them.
function splitBlocks(text: string): { blocks: string[]; rest: string } {
  const blocks: string[] = [];
  const rest: string[] = [];
  let i = 0;
  for (;;) {
    const begin = text.indexOf(BEGIN_CERT, i);
    const end = begin < 0 ? -1 : text.indexOf(END_CERT, begin + BEGIN_CERT.length);
    if (begin < 0 || end < 0) {
      rest.push(text.slice(i));
      return { blocks, rest: rest.join("") };
    }
    rest.push(text.slice(i, begin));
    i = end + END_CERT.length;
    blocks.push(normaliseCa(text.slice(begin, i)));
  }
}

// True only when `value` IS the mounted CA, or is a bundle every block of which is a block of the mounted CA and which
// holds nothing else.
export function isClusterCaValue(value: string, ca: string | undefined): boolean {
  if (ca === undefined) return false;
  const v = normaliseCa(value);
  const c = normaliseCa(ca);
  if (v.length === 0 || c.length === 0) return false;
  if (v === c) return true;
  const known = new Set(splitBlocks(c).blocks);
  if (known.size === 0) return false;
  const { blocks, rest } = splitBlocks(v);
  if (blocks.length === 0 || normaliseCa(rest) !== "") return false;
  return blocks.every((b) => known.has(b));
}

// A value that is nothing but PEM certificate or public key blocks, each of which parses as one: public by design,
// never secret material. A secret wrapped in such a header does not parse, and is judged like any value.
const PUBLIC_PEM = /-----BEGIN (CERTIFICATE|PUBLIC KEY)-----[A-Za-z0-9+/=\s]+?-----END \1-----/g;
// The block's whole body is the one object: a parser that stops at the object's end would let bytes ride behind it.
function parsesAs(block: string, label: string): boolean {
  const body = Buffer.from(block.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, ""), "base64");
  try {
    const der =
      label === "CERTIFICATE"
        ? new X509Certificate(block).raw
        : createPublicKey(block).export({ type: "spki", format: "der" });
    return Buffer.compare(der, body) === 0;
  } catch {
    return false;
  }
}
export function isPublicPem(value: string): boolean {
  const v = normaliseCa(value);
  const blocks = [...v.matchAll(PUBLIC_PEM)];
  if (blocks.length === 0 || v.replace(PUBLIC_PEM, "").trim() !== "") return false;
  return blocks.every((b) => parsesAs(b[0], b[1] ?? ""));
}

const SSH_KEY_FIELDS: Readonly<Record<string, number>> = {
  "ssh-ed25519": 1,
  "ssh-rsa": 2,
  "ecdsa-sha2-nistp256": 2,
  "ecdsa-sha2-nistp384": 2,
  "ecdsa-sha2-nistp521": 2,
};

// One known_hosts line (`host type key [comment]`) or one public key line (`type key [comment]`), the shapes
// `ssh-keyscan` and a `.pub` file print. Comments are judged by the credential detectors: a secret there keeps the value.
function isKnownHostLine(line: string, comments: string[]): boolean {
  const fields = line.trim().split(/[ \t]+/);
  if (fields[0] === "@cert-authority" || fields[0] === "@revoked") fields.shift();
  if (fields[0] !== undefined && SSH_KEY_FIELDS[fields[0]] !== undefined) fields.unshift("*");
  const [host, type, encoded, ...comment] = fields;
  if (comment.length > 0) comments.push(comment.join(" "));
  if (!host || !type || !encoded || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return false;
  if (
    !/^(?:[a-zA-Z0-9.*?!:_-]+|\[[a-zA-Z0-9.:_-]+\]:[0-9]+)(?:,(?:[a-zA-Z0-9.*?!:_-]+|\[[a-zA-Z0-9.:_-]+\]:[0-9]+))*$/.test(
      host,
    )
  ) {
    if (!/^\|1\|[A-Za-z0-9+/]{27}=\|[A-Za-z0-9+/]{27}=$/.test(host)) return false;
  }
  const count = SSH_KEY_FIELDS[type];
  if (!Number.isInteger(count)) return false;
  const key = Buffer.from(encoded, "base64");
  if (key.toString("base64").replace(/=+$/, "") !== encoded.replace(/=+$/, "")) return false;
  const parts: Buffer[] = [];
  let offset = 0;
  for (let i = 0; i <= (count as number); i++) {
    if (offset + 4 > key.length) return false;
    const end = offset + 4 + key.readUInt32BE(offset);
    if (end <= offset + 4 || end > key.length) return false;
    parts.push(key.subarray(offset + 4, end));
    offset = end;
  }
  if (offset !== key.length || !parts[0]?.equals(Buffer.from(type))) return false;
  if (type === "ssh-ed25519") return parts[1]?.length === 32;
  if (type === "ssh-rsa")
    return parts[1]?.length === 3 && parts[1].readUIntBE(0, 3) === 65537 && (parts[2]?.length ?? 0) >= 256;
  const curve = type.slice("ecdsa-sha2-".length);
  const point = parts[2];
  const size = curve === "nistp256" ? 65 : curve === "nistp384" ? 97 : 133;
  return parts[1]?.equals(Buffer.from(curve)) === true && point?.length === size && point[0] === 4;
}

export function isSshKnownHosts(value: string): boolean {
  const lines = normaliseCa(value)
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
  const comments = lines.filter((line) => line.startsWith("#"));
  const keys = lines.filter((line) => !line.startsWith("#"));
  if (keys.length === 0 || !keys.every((line) => isKnownHostLine(line, comments))) return false;
  return comments.every((c) => {
    const hit = detect(c, {});
    return hit === undefined || !CREDENTIAL_DETECTOR_IDS.has(hit.detector);
  });
}

// Indices into the sorted key lists, which is the `i` of the `material.data[i]` / `material.binary_data[i]` fingerprint
// the field policy wrote — not paths: material carries enum-like tokens, counts and booleans only
// (collectors/k8s/types.ts). Only a run that scanned values can decline one.
function clusterCaEntries(
  cm: ConfigMap,
  reduced: ConfigMapReduction,
  ca: string | undefined,
): { data: number[]; binary: number[] } {
  if (ca === undefined || reduced.mode !== "scan-values") return { data: [], binary: [] };
  return entriesWhere(cm, reduced, (raw) => isClusterCaValue(raw, ca));
}

function entriesWhere(
  cm: ConfigMap,
  reduced: ConfigMapReduction,
  test: (raw: string) => boolean,
): { data: number[]; binary: number[] } {
  if (reduced.mode !== "scan-values") return { data: [], binary: [] };
  const pick = (keys: string[], read: (k: string) => string | undefined): number[] =>
    keys.flatMap((k, i) => {
      const raw = read(k);
      return raw !== undefined && test(raw) ? [i] : [];
    });
  return {
    data: pick(reduced.keys, (k) => cm.data?.[k]),
    // binaryData is base64 on the wire; the field policy scans it decoded, and so does this.
    binary: pick(reduced.binary_keys, (k) => {
      const raw = cm.binaryData?.[k];
      return raw === undefined ? undefined : Buffer.from(raw, "base64").toString("utf8");
    }),
  };
}

const AwsAuthEntry = z.looseObject({
  rolearn: z.string().optional(),
  userarn: z.string().optional(),
  username: z.string().optional(),
  groups: z.array(z.string()).optional(),
});

function parseAwsAuthList(text: string | undefined): z.infer<typeof AwsAuthEntry>[] | undefined {
  if (text === undefined) return [];
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch {
    return undefined;
  }
  const parsed = z.array(AwsAuthEntry).safeParse(doc ?? []);
  return parsed.success ? parsed.data : undefined;
}

// The names a node's own mapping takes, filled in by the authenticator from the instance or Fargate session.
const NODE_TEMPLATES: ReadonlySet<string> = new Set([
  "system:node:{{EC2PrivateDNSName}}",
  "system:node:{{SessionName}}",
]);

/** A username in the space Kubernetes and EKS keep for their own components, other than a node's own template. */
export function reservedName(username: string): boolean {
  return (username.startsWith("eks:") || username.startsWith("system:")) && !NODE_TEMPLATES.has(username);
}

export function awsAuthDraft(cm: ConfigMap, ctx: RunCtx): ItemDraft {
  const r = emptyReduction();
  const roles = parseAwsAuthList(cm.data?.mapRoles);
  const users = parseAwsAuthList(cm.data?.mapUsers);
  let accounts: string[] | undefined = [];
  if (cm.data?.mapAccounts !== undefined) {
    try {
      const parsed = z.array(z.string()).safeParse(parseYaml(cm.data.mapAccounts));
      accounts = parsed.success ? parsed.data : undefined;
    } catch {
      accounts = undefined;
    }
  }
  const joins: Record<string, JsonValue> = {};
  const reserved: Record<string, JsonValue> = {};
  const nodes: Record<string, JsonValue> = {};
  const mapEntries = (list: z.infer<typeof AwsAuthEntry>[] | undefined, field: "rolearn" | "userarn", key: string) => {
    const out: { arn_h: string; groups: string[]; username: string | undefined; raw: string[] }[] = [];
    for (const e of list ?? []) {
      const h = iamArnHash(ctx.policy, e[field]);
      out.push({ arn_h: h ?? "invalid", groups: tokens(e.groups), username: e.username, raw: e.groups ?? [] });
    }
    out.sort((a, b) => (a.arn_h < b.arn_h ? -1 : a.arn_h > b.arn_h ? 1 : 0));
    out.forEach((e, i) => {
      if (e.username !== undefined) r.untrusted[`material.${key}[${i}].username`] = truncate(e.username);
    });
    reserved[key] = out.flatMap((e, i) => (e.username !== undefined && reservedName(e.username) ? [i] : []));
    nodes[key] = out.flatMap((e, i) => (e.username !== undefined && NODE_TEMPLATES.has(e.username) ? [i] : []));
    // The attack graph's join keys, entry for entry with the material list (src/collectors/k8s/keys.ts).
    joins[key] = out.map(
      (e): JsonValue => ({
        groups: e.raw.map((g) => groupKey(ctx.policy, g)).sort(),
        ...(e.username === undefined ? {} : { user: userKey(ctx.policy, e.username) }),
      }),
    );
    return out.map(
      (e): JsonValue => ({ arn_h: e.arn_h, groups: e.groups, masters: e.groups.includes("system:masters") }),
    );
  };
  r.material = {
    parse_ok: roles !== undefined && users !== undefined && accounts !== undefined,
    map_roles: mapEntries(roles, "rolearn", "map_roles"),
    map_users: mapEntries(users, "userarn", "map_users"),
    map_accounts_h: (accounts ?? [])
      .filter((a) => /^[0-9]{12}$/.test(a))
      .map((a) => ctx.policy.keyring.hash(a))
      .sort(),
  };
  // Volatile: the record's ahash does not move for the join keys or for which entries take a reserved name.
  r.volatile.join = joins;
  r.volatile.reserved = reserved;
  // The entries a node's own mapping takes (V-029 counts their roles as node roles).
  r.volatile.node_template = nodes;
  r.material.masters_count = [
    ...(r.material.map_roles as { masters: boolean }[]),
    ...(r.material.map_users as { masters: boolean }[]),
  ].filter((e) => e.masters).length;
  return {
    ...r,
    kind: "k8s.aws_auth",
    resource_type: resourceType("v1", "ConfigMap"),
    stable_id: stableId(ctx.scope.cluster, "AwsAuth", "aws-auth", "kube-system"),
    asset_class: "identity",
  };
}

export const configMapsSpec: KindSpec<ConfigMap> = {
  kind: "k8s.configmap",
  api: "k8s:core/v1/configmaps",
  path: "/api/v1/configmaps",
  schema: ConfigMap,
  reduce(cm, _page, ctx) {
    const r = reduceMeta(cm.metadata, ctx.policy);
    const reduced = ctx.policy.configMap(cm.data, cm.binaryData);
    reduced.keys.forEach((k, i) => {
      r.untrusted[`material.keys[${i}]`] = truncate(k);
    });
    reduced.binary_keys.forEach((k, i) => {
      r.untrusted[`material.binary_keys[${i}]`] = truncate(k);
    });
    Object.assign(r.fingerprints, reduced.fingerprints);
    const clusterCa = clusterCaEntries(cm, reduced, ctx.cluster_ca);
    // Volatile, so a reader of this shape moves no record's material hash.
    const pem = entriesWhere(cm, reduced, isPublicPem);
    if (pem.data.length > 0 || pem.binary.length > 0)
      r.volatile.public_pem = { data: pem.data, binary_data: pem.binary };
    const ssh = entriesWhere(cm, reduced, isSshKnownHosts);
    if (ssh.data.length > 0 || ssh.binary.length > 0)
      r.volatile.ssh_public_keys = { data: ssh.data, binary_data: ssh.binary };
    Object.assign(r.material, {
      key_count: reduced.key_count,
      binary_key_count: reduced.binary_key_count,
      scan_mode: reduced.mode,
      immutable: cm.immutable ?? false,
      cluster_ca_data: clusterCa.data,
      cluster_ca_binary_data: clusterCa.binary,
      is_self: cm.metadata.namespace === ctx.self.namespace,
      fingerprint_count: Object.keys(reduced.fingerprints).length,
    });
    // PROXY_ALLOWLIST_DRIFT's run side (selfcheck/proxy.ts): for Warden's own egress allowlist, whether its content
    // is the address its name carries. Hashed here, in memory; only the boolean leaves.
    if (cm.metadata.namespace === ctx.self.namespace) {
      const addressed = egressConfigContentAddressed(cm.metadata.name, cm.data, cm.binaryData);
      if (addressed !== null) r.material.egress_content_addressed = addressed;
    }
    const draft: ItemDraft = {
      ...r,
      kind: "k8s.configmap",
      resource_type: resourceType("v1", "ConfigMap"),
      stable_id: stableId(ctx.scope.cluster, "ConfigMap", cm.metadata.name, cm.metadata.namespace),
      asset_class: "none",
    };
    if (cm.metadata.namespace === "kube-system" && cm.metadata.name === "aws-auth")
      return [draft, awsAuthDraft(cm, ctx)];
    return draft;
  },
};
