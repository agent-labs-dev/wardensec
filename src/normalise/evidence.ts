import { z } from "zod";
import { K8sItem } from "../collectors/k8s/types.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import { parseUnknown } from "../json/parse.js";
import {
  type AccountId,
  type ApiName,
  type AssetClass,
  type ClusterName,
  type Eid,
  type EvidenceIndexEntry,
  type EvidenceKind,
  EvidenceRecord,
  eidFor,
  type Fingerprint,
  type IsoDateTime,
  type JsonValue,
  type KeyedHash,
  type RegionOrGlobal,
  type RunId,
  type Sha256Hex,
  sha256Hex,
  Token,
} from "../model/index.js";
import { AssetClassifier, type Tag } from "./assets.js";
import { ahashFor, canonicalHash, canonicalJson, invalidLeafPaths, vhashFor } from "./canonical.js";
import { clusterAttributionOf } from "./cluster.js";
import {
  callingUserOf,
  completeArn,
  everyResourceOf,
  MINOR_KINDS,
  RESOURCE_KINDS,
  SPARED_KINDS,
  someResourceOf,
} from "./every-resource.js";
import { type GlobRegistries, isPatternText } from "./globs.js";
import { displayNameOf, type HandleTable, type KeyedHasher } from "./handles.js";
import {
  keepUnreadMembers,
  markLostPolicies,
  markPolicyEntries,
  POLICY_ACTION,
  policyDocumentsComplete,
} from "./iam-posture-fields.js";
import { parseCidr } from "./ipclass.js";
import { type FieldSpec, KIND_SPECS, type KindSpec, type TrustedSpec } from "./kinds.js";
import { oidcIssuerKind } from "./oidc.js";
import { parsePolicyJson, policyDocumentKey } from "./policy-json.js";
import { s3ResourceShape } from "./s3-resource.js";
import { trailRead } from "./trail.js";
import { nameShape } from "./untrusted.js";

// Each raw API item becomes one EvidenceRecord. Trust is an allowlist: only the attributes in
// KIND_SPECS survive, every string not marked trusted becomes a handle, content-bearing values go to the field-policy
// detectors in memory and are otherwise never stored.

export type ContentScanner = (fieldPath: string, value: string) => Fingerprint | undefined;

export interface NormaliseSource {
  api: ApiName;
  page: number;
  response_sha256: Sha256Hex;
  request?: Record<string, string | number | boolean>;
}

export interface NormaliseContext {
  run_id: RunId;
  account: AccountId;
  region: RegionOrGlobal;
  cluster?: ClusterName;
  observed_at: IsoDateTime;
  source: NormaliseSource;
  keyed: KeyedHasher;
  handles: HandleTable;
  assets?: AssetClassifier;
  // fieldpolicy/policy.ts; absent → content values are dropped unscanned (never stored).
  scanContent?: ContentScanner;
  // policy kubernetes.configmap_values; anything but scan-values skips ConfigMap values.
  configmapValues?: "scan-values" | "names-only" | "off";
  // allowlists.weak_imds_asgs[].asg_or_lt_tag literals, in policy order: the boundary mark V-013a reads. An
  // ec2.instance whose tags carry an entry gets that policy literal (never the tag) at material.WeakImdsAsgTag.
  weakImdsTags?: readonly string[];
  // The clusters this run's discovery returned for this account and region (run/scope.ts ScopePlan.clusters): the
  // closed vocabulary cluster attribution is matched against (normalise/cluster.ts). Absent ⇒ nothing is attributed, so
  // a caller that does not know the estate fails closed.
  clusters?: readonly ClusterName[];
  // The run's glob registries (normalise/globs.ts): an accepted record's raw policy patterns and its ARN join them for
  // the graph step. Absent ⇒ nothing is registered.
  globs?: GlobRegistries;
}

export const WEAK_IMDS_MARK = "WeakImdsAsgTag";

// "key=value" matches that pair; "key=" matches the key alone (the AssetClassifier's reading of a tag match).
function tagMatches(entry: string, tags: readonly Tag[]): boolean {
  const eq = entry.indexOf("=");
  if (eq <= 0) return false;
  const key = entry.slice(0, eq);
  const value = entry.slice(eq + 1);
  return tags.some((t) => t.key === key && (value === "" || t.value === value));
}

// The first policy entry (policy order) an instance's tags satisfy, as a Token; undefined when none or when the literal
// itself is not token-shaped (material never carries free text).
export function weakImdsMark(entries: readonly string[] | undefined, tags: readonly Tag[]): string | undefined {
  for (const entry of entries ?? []) {
    if (tagMatches(entry, tags)) return isToken(entry) ? entry : undefined;
  }
  return undefined;
}

export type RejectReason = "UnknownKind" | "StableId" | "FieldPolicy" | "Schema";

export interface Rejected {
  reason: RejectReason;
  // Field paths and messages only; never a value.
  detail: string;
}

export type NormaliseResult = { ok: true; record: EvidenceRecord; dropped: string[] } | ({ ok: false } & Rejected);

export interface BatchResult {
  records: EvidenceRecord[];
  rejected: Rejected[];
  duplicates: number;
  dropped_fields: number;
}

type Tree = { [key: string]: JsonValue };

interface Sink {
  material: Tree;
  volatile: Tree;
  untrusted: Record<string, string>;
  fingerprints: Record<string, Fingerprint>;
  dropped: string[];
  // Policy patterns seen in this record, registered only once the record is accepted.
  patterns: PatternSeen[];
}

// A raw policy pattern and the entry the normalised policy carries for it (normalise/globs.ts).
export interface PatternSeen {
  raw: string;
  entry: string;
}

type PatternHook = (seen: PatternSeen) => void;

class FieldPolicyError extends Error {}

const ACCOUNT_RE = /^[0-9]{12}$/;
const AWS_OWNED_ARN = /^arn:[a-z-]+:[a-z0-9-]+:[a-z0-9-]*:aws:/;
const PRINCIPAL_ID_RE = /^(AIDA|AROA)[A-Z0-9]{16,}$/;
const SERVICE_PRINCIPAL_RE = /^[a-z0-9.-]+\.(amazonaws\.com|amazon\.com|facebook\.com|google\.com)$/;
// The non-OIDC web-identity federations: a fixed vocabulary, so the host stays literal and is also the join key
// (host_h) a trust rule matches the condition-key prefix against (V-009).
const WEB_IDENTITY_HOSTS: ReadonlySet<string> = new Set([
  "cognito-identity.amazonaws.com",
  "www.amazon.com",
  "graph.facebook.com",
  "accounts.google.com",
]);
const OIDC_PROVIDER = ":oidc-provider/";

function isToken(v: string): boolean {
  return Token.safeParse(v).success;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const CompleteIso = z.iso.datetime({ offset: true });
const ISO_SECONDS = /T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3}0*)?(?:Z|[+-][0-9]{2}:[0-9]{2})$/;

// Date | ISO string | epoch (s or ms) → ISO 8601 UTC, or null when it is not a timestamp.
function toIso(v: unknown): string | null {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.toISOString();
  if (typeof v === "number" && Number.isFinite(v)) return new Date(v > 1e11 ? v : v * 1000).toISOString();
  if (typeof v === "string" && /^\d{4}-\d{2}-\d{2}/.test(v)) {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : new Date(t).toISOString();
  }
  return null;
}

// Any value → JSON (Dates to ISO, undefined dropped), for digests of collector-shaped sub-documents.
function toJson(v: unknown): JsonValue {
  return parseUnknown(JSON.stringify(v ?? null)) as JsonValue;
}

function pick(obj: Record<string, unknown>, key: string): unknown {
  if (key in obj) return obj[key];
  const lower = key.toLowerCase();
  for (const k of Object.keys(obj)) if (k.toLowerCase() === lower) return obj[k];
  return undefined;
}

function asList(v: unknown): unknown[] {
  return v === undefined || v === null ? [] : Array.isArray(v) ? v : [v];
}

// AWS [{Key, Value}], k8s {k: v}, or [{key, value}] → sorted entries.
export function tagEntries(raw: unknown): Tag[] {
  const out: Tag[] = [];
  if (Array.isArray(raw)) {
    for (const t of raw) {
      if (!isObject(t)) continue;
      const key = t.Key ?? t.key;
      const value = t.Value ?? t.value;
      if (typeof key === "string") out.push({ key, value: value === undefined || value === null ? "" : String(value) });
    }
  } else if (isObject(raw)) {
    for (const [key, value] of Object.entries(raw)) {
      out.push({ key, value: value === undefined || value === null ? "" : String(value) });
    }
  }
  return out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

// ---- path resolution ----

interface Hit {
  at: string;
  value: unknown;
}

// Expands "a.b[].c" over the raw item into concrete paths ("a.b[0].c") and their values.
function resolve(raw: unknown, segments: readonly string[], at: string, out: Hit[]): void {
  if (segments.length === 0) {
    if (raw !== undefined && raw !== null) out.push({ at, value: raw });
    return;
  }
  const [seg, ...rest] = segments as [string, ...string[]];
  const array = seg.endsWith("[]");
  const name = array ? seg.slice(0, -2) : seg;
  const next = name === "" ? raw : isObject(raw) ? raw[name] : undefined;
  const prefix = at === "" ? name : name === "" ? at : `${at}.${name}`;
  if (!array) {
    resolve(next, rest, prefix, out);
    return;
  }
  if (!Array.isArray(next)) return;
  for (let i = 0; i < next.length; i++) resolve(next[i], rest, `${prefix}[${i}]`, out);
}

function hits(raw: Record<string, unknown>, spec: FieldSpec): Hit[] {
  const out: Hit[] = [];
  if (spec.from !== undefined) {
    const value = spec.from(raw);
    // An extractor at an "x[]" path returns a list: one hit per element, at "x[i]", as a resolved path would.
    if (spec.path.endsWith("[]") && Array.isArray(value)) {
      const base = spec.path.slice(0, -2);
      value.forEach((v, i) => {
        if (v !== undefined && v !== null) out.push({ at: `${base}[${i}]`, value: v });
      });
      return out;
    }
    if (value !== undefined && value !== null) out.push({ at: spec.path, value });
    return out;
  }
  resolve(raw, spec.path.split("."), "", out);
  return out;
}

// "a.b[3]" + "_h" → "a.b_h[3]".
function suffixLast(at: string, suffix: string): string {
  const dot = at.lastIndexOf(".");
  const head = dot === -1 ? "" : at.slice(0, dot + 1);
  const last = at.slice(dot + 1);
  const m = /^(.*?)((?:\[\d+\])*)$/.exec(last) as RegExpExecArray;
  return `${head}${m[1]}${suffix}${m[2]}`;
}

function setPath(target: Tree, at: string, value: JsonValue): void {
  const tokens = at.split(".");
  let cur: JsonValue = target;
  const put = (container: JsonValue, key: string | number, v: JsonValue): void => {
    if (Array.isArray(container)) container[key as number] = v;
    else (container as Tree)[key as string] = v;
  };
  const child = (container: JsonValue, key: string | number): JsonValue | undefined =>
    Array.isArray(container) ? container[key as number] : (container as Tree)[key as string];
  tokens.forEach((token, ti) => {
    const m = /^([^[]*)((?:\[\d+\])*)$/.exec(token) as RegExpExecArray;
    const name = m[1] as string;
    const indices = [...(m[2] as string).matchAll(/\[(\d+)\]/g)].map((x) => Number(x[1]));
    const keys: (string | number)[] = [name, ...indices];
    keys.forEach((key, ki) => {
      const last = ti === tokens.length - 1 && ki === keys.length - 1;
      if (last) {
        put(cur, key, value);
        return;
      }
      let next = child(cur, key);
      if (next === undefined || typeof next !== "object" || next === null) {
        next = typeof keys[ki + 1] === "number" ? [] : {};
        put(cur, key, next);
      }
      cur = next;
    });
  });
}

// Array holes (an element whose every field was dropped) become null; scalar arrays are sorted so set-valued lists
// (actions, ids) never diff on order.
function settle(v: JsonValue): JsonValue {
  if (Array.isArray(v)) {
    const present = v.filter((x): x is JsonValue => x !== undefined);
    if (present.every((x) => typeof x !== "object" || x === null)) {
      return present.map(settle).sort((a, b) => {
        const sa = canonicalJson(a);
        const sb = canonicalJson(b);
        return sa < sb ? -1 : sa > sb ? 1 : 0;
      });
    }
    const items: JsonValue[] = [];
    for (let i = 0; i < v.length; i++) items.push(settle(v[i] ?? null));
    return items;
  }
  if (isObject(v)) {
    const out: Tree = {};
    for (const [k, x] of Object.entries(v)) if (x !== undefined) out[k] = settle(x);
    return out;
  }
  return v;
}

// ---- policy documents ----

interface PolicyOut {
  policy: Tree;
  untrusted: Array<{ at: string; value: string }>;
  dropped: string[];
}

// IAM hands a principal list back in whatever order it holds it today; the differ once posted a trust document whose
// two AWS entries had swapped places as CHANGED, "2 worse" on the parent.
function byPrincipalKey(a: Tree, b: Tree): number {
  for (const k of ["kind", "account", "service", "host_h", "h"]) {
    const x = String(a[k] ?? "");
    const y = String(b[k] ?? "");
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function principalEntry(v: string, keyed: KeyedHasher): Tree {
  const account = /(?:^|:)([0-9]{12})(?::|$)/.exec(v)?.[1] ?? null;
  const kind = /:root$/.test(v)
    ? "root"
    : v.includes(":role/")
      ? "role"
      : v.includes(":user/")
        ? "user"
        : v.includes(":assumed-role/")
          ? "assumed_role"
          : ACCOUNT_RE.test(v)
            ? "account"
            : PRINCIPAL_ID_RE.test(v)
              ? "id"
              : "other";
  // The role a role or a role session names, keyed, so a session can be told apart from another role's (V-037).
  const role =
    kind === "role"
      ? v
          .slice(v.indexOf(":role/") + 6)
          .split("/")
          .pop()
      : kind === "assumed_role"
        ? v.slice(v.indexOf(":assumed-role/") + 14).split("/")[0]
        : undefined;
  return role ? { h: keyed(v), account, kind, role_name_h: keyed(role) } : { h: keyed(v), account, kind };
}

// A policy resource as rules read it.
export function resourceEntry(v: string, keyed: KeyedHasher): string {
  if (v === "*") return "*";
  return /[*?]/.test(v) ? `wild:${keyed(v)}` : keyed(v);
}

function conditionValue(v: unknown, keyed: KeyedHasher, onPattern?: PatternHook): JsonValue | undefined {
  if (typeof v === "boolean" || typeof v === "number")
    return Number.isFinite(v) || typeof v === "boolean" ? v : undefined;
  if (typeof v !== "string") return undefined;
  if (v === "*" || v === "true" || v === "false") return v;
  // A policy variable is not a fixed value (AWS's public-policy evaluation): it is marked like a pattern.
  if (v.includes("${") || (v.endsWith("/0") && parseCidr(v)?.bits === 0)) {
    const entry = `wild:${keyed(v)}`;
    onPattern?.({ raw: v, entry });
    return entry;
  }
  return patternEntry(v, keyed, onPattern);
}

// resourceEntry, reporting a pattern (a wildcard or a policy variable) to the registry hook.
function patternEntry(v: string, keyed: KeyedHasher, onPattern?: PatternHook): string {
  const entry = resourceEntry(v, keyed);
  if (onPattern !== undefined && isPatternText(v)) onPattern({ raw: v, entry });
  return entry;
}

const PRINCIPAL_TYPES: ReadonlySet<string> = new Set(["aws", "service", "federated", "canonicaluser"]);

function normalisePrincipal(p: unknown, at: string, keyed: KeyedHasher, dropped: string[]): Tree | undefined {
  if (p === "*") return { Any: true };
  if (!isObject(p)) return undefined;
  const out: Tree = {};
  // A rule reads what is left as the whole list, so an entry that is refused is recorded as lost.
  const strings = (type: string): string[] => {
    const input = pick(p, type);
    if (input === undefined) return [];
    const raw = asList(input);
    const ok = raw.filter((x): x is string => typeof x === "string" && x !== "");
    if (raw.length === 0 || ok.length !== raw.length) dropped.push(`${at}.Principal.${type}`);
    return ok;
  };
  const types = Object.keys(p).map((t) => t.toLowerCase());
  if (types.length === 0 || new Set(types).size !== types.length || types.some((t) => !PRINCIPAL_TYPES.has(t)))
    dropped.push(`${at}.Principal`);
  const aws = strings("AWS");
  if (aws.includes("*")) out.Any = true;
  const awsEntries = aws
    .filter((x) => x !== "*")
    .map((x) => principalEntry(x, keyed))
    .sort(byPrincipalKey);
  if (awsEntries.length > 0) out.AWS = awsEntries;
  const services = strings("Service");
  const serviceTokens = services.filter(isToken).sort();
  if (serviceTokens.length !== services.length) dropped.push(`${at}.Principal.Service`);
  if (serviceTokens.length > 0) out.Service = serviceTokens;
  const federated = strings("Federated");
  if (federated.length > 0) {
    out.Federated = federated
      .map((f): Tree => {
        const oidc = f.indexOf(OIDC_PROVIDER);
        if (oidc !== -1) {
          const host = f.slice(oidc + OIDC_PROVIDER.length);
          // The issuer family rides beside the hashed host, so a trust naming a provider the account does not
          // registers still says whether it was an EKS cluster's (V-041); only the family is literal.
          return { h: keyed(f), kind: "oidc", host_h: keyed(host), host_kind: oidcIssuerKind(host) };
        }
        if (f.includes(":saml-provider/")) return { h: keyed(f), kind: "saml" };
        if (WEB_IDENTITY_HOSTS.has(f)) return { h: keyed(f), kind: "web_identity", service: f, host_h: keyed(f) };
        if (SERVICE_PRINCIPAL_RE.test(f)) return { h: keyed(f), kind: "service", service: f };
        return { h: keyed(f), kind: "other" };
      })
      .sort(byPrincipalKey);
  }
  const canonical = strings("CanonicalUser");
  if (canonical.length > 0) out.CanonicalUser = canonical.map((c): Tree => ({ h: keyed(c) })).sort(byPrincipalKey);
  return out;
}

// A host-prefixed condition key ("<issuer>:sub", "cognito-identity.amazonaws.com:aud"): the part before the last colon
// when it carries a dot; "aws:…", "sts:…", "kms:EncryptionContext:…" have none.
function conditionKeyHost(key: string): string | undefined {
  const i = key.lastIndexOf(":");
  if (i <= 0) return undefined;
  const prefix = key.slice(0, i);
  return prefix.includes(".") ? prefix : undefined;
}

// Keep a wildcard ARN's fixed account (or the fact that an S3 bucket is named), never its resource name.
// Every alternative must carry the same constraint. A variable or a second, open pattern breaks the guarantee.
function arnScope(op: string, key: string, values: unknown[]): string | undefined {
  const name = key.toLowerCase();
  if (name !== "aws:sourcearn" && !name.startsWith("kms:encryptioncontext:")) return undefined;
  if (!values.some((v) => typeof v === "string" && /[*?]/.test(v))) return undefined;
  let scope: string | undefined;
  for (const v of values) {
    if (typeof v !== "string" || v.includes("${")) return undefined;
    const account = /^arn:aws(?:-[a-z]+)*:[a-z0-9-]+:[a-z0-9*?-]*:([0-9]{12}):.+$/.exec(v)?.[1];
    const pin =
      account ??
      (/^arn:aws(?:-[a-z]+)*:s3:[a-z0-9*-]*:\*?:[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(v) ? "bucket" : undefined);
    if (pin === undefined || (scope !== undefined && scope !== pin)) return undefined;
    scope = pin;
  }
  // Preserve the console's exact CloudTrail pattern before hashing. A fixed account alone cannot
  // distinguish this StringLike condition from a wider wildcard or a mix of alternatives.
  if (
    op === "StringLike" &&
    name === "kms:encryptioncontext:aws:cloudtrail:arn" &&
    values.every((v) => v === `arn:aws:cloudtrail:*:${scope}:trail/*`)
  )
    return `trail:${scope}`;
  return scope;
}

// GitHub writes a workflow token's subject as `repo:<owner>/<repo>:<what ran>`. A pattern that spells out the owner and
// the repository admits that repository alone, which its hash cannot say.
const GITHUB_SUBJECT = "token.actions.githubusercontent.com:sub";
const ONE_REPOSITORY = /^repo:[^/:*?$]+\/[^/:*?$]+:/;
function subjectScope(key: string, values: unknown[]): "repo" | undefined {
  return key.toLowerCase() === GITHUB_SUBJECT &&
    values.length > 0 &&
    values.every((v) => typeof v === "string" && ONE_REPOSITORY.test(v))
    ? "repo"
    : undefined;
}

function normaliseCondition(
  c: unknown,
  at: string,
  keyed: KeyedHasher,
  dropped: string[],
  onPattern?: PatternHook,
): JsonValue[] {
  const entries: Array<{
    op: string;
    key: string;
    values: JsonValue[];
    key_prefix_h?: string;
    arn_scope?: string;
    sub_scope?: string;
  }> = [];
  if (!isObject(c)) {
    dropped.push(`${at}.Condition`);
    return [];
  }
  if (Object.keys(c).length === 0) dropped.push(`${at}.Condition`);
  for (const [op, byKey] of Object.entries(c)) {
    if (!isToken(op) || !isObject(byKey) || Object.keys(byKey).length === 0) {
      dropped.push(`${at}.Condition.${op}`);
      continue;
    }
    for (const [key, raw] of Object.entries(byKey)) {
      if (!isToken(key)) {
        dropped.push(`${at}.Condition.${op}`);
        continue;
      }
      const values: JsonValue[] = [];
      const alternatives = asList(raw);
      if (alternatives.length === 0) dropped.push(`${at}.Condition.${op}.${key}`);
      for (const v of alternatives) {
        const cv =
          key.toLowerCase() === "lambda:functionurlauthtype" && (v === "NONE" || v === "AWS_IAM")
            ? v
            : conditionValue(v, keyed, onPattern);
        if (cv === undefined) dropped.push(`${at}.Condition.${op}.${key}`);
        else values.push(cv);
      }
      // The key's host, keyed, so a rule can require it to be the federated provider's (V-009 web identity).
      const host = conditionKeyHost(key);
      const scope = arnScope(op, key, alternatives);
      const subject = subjectScope(key, alternatives);
      entries.push({
        op,
        key,
        values: values.sort(),
        ...(host === undefined ? {} : { key_prefix_h: keyed(host) }),
        ...(scope === undefined ? {} : { arn_scope: scope }),
        ...(subject === undefined ? {} : { sub_scope: subject }),
      });
    }
  }
  return entries
    .sort((a, b) => (a.op === b.op ? (a.key < b.key ? -1 : a.key > b.key ? 1 : 0) : a.op < b.op ? -1 : 1))
    .map((e) => e as unknown as JsonValue);
}

// A role's trust policy and a repository's policy are about the resource they sit on, and name none.
// AWS completes a short ARN in the policies of an identity and an organisation, and not in those of a resource.
type PolicyUse = "identity" | "resource" | "resourceless";
const policyUse = (kind: EvidenceKind, at: string): PolicyUse =>
  kind === "ecr.repository" || at === "AssumeRolePolicyDocument"
    ? "resourceless"
    : /^(?:iam|orgs)\./.test(kind)
      ? "identity"
      : "resource";

// IAM/S3/KMS/VPC-endpoint/SCP policy document (object, JSON string or URL-encoded JSON string) → trusted structure.
export function normalisePolicyDocument(
  doc: unknown,
  at: string,
  keyed: KeyedHasher,
  onPattern?: PatternHook,
  use: PolicyUse = "identity",
): PolicyOut | null {
  let parsed: unknown = doc;
  if (typeof doc === "string") {
    try {
      parsed = parsePolicyJson(doc);
    } catch {
      return null;
    }
  }
  if (!isObject(parsed)) return null;
  const dropped: string[] = [];
  const untrusted: Array<{ at: string; value: string }> = [];
  const policy: Tree = {};
  const version = pick(parsed, "Version");
  if (typeof version === "string" && isToken(version)) policy.Version = version;
  else if (version !== undefined) dropped.push(`${at}.Version`);
  const statements: JsonValue[] = [];
  asList(pick(parsed, "Statement")).forEach((s, i) => {
    const sat = `${at}.Statement[${i}]`;
    if (!isObject(s)) {
      dropped.push(sat);
      return;
    }
    const dropsBefore = dropped.length;
    const st: Tree = {};
    const effect = pick(s, "Effect");
    if (effect === "Allow" || effect === "Deny") st.Effect = effect;
    else dropped.push(`${sat}.Effect`);
    const sid = pick(s, "Sid");
    if (typeof sid === "string") untrusted.push({ at: `${sat}.Sid`, value: sid });
    for (const field of ["Action", "NotAction"] as const) {
      const input = pick(s, field);
      if (input === undefined) continue;
      const raw = asList(input);
      const ok = raw.filter((a): a is string => typeof a === "string" && POLICY_ACTION.test(a));
      if (raw.length === 0 || ok.length !== raw.length) dropped.push(`${sat}.${field}`);
      st[field] = ok.sort();
    }
    for (const field of ["Resource", "NotResource"] as const) {
      const input = pick(s, field);
      if (input === undefined) continue;
      const raw = asList(input);
      const ok = raw.filter((r): r is string => typeof r === "string" && r.trim() !== "");
      if (raw.length === 0 || ok.length !== raw.length) dropped.push(`${sat}.${field}`);
      // Kept as an empty list, the lost member would hide the one beside it: an Allow on everything would grant nothing.
      if (raw.length === 0) continue;
      // All that is said of the entries is said of them as AWS reads them.
      const read = use === "identity" ? ok.map(completeArn) : ok;
      st[field] = read.map((r) => patternEntry(r, keyed, onPattern)).sort();
      const shapes: Tree[] = [];
      for (const r of read) {
        const shape = s3ResourceShape(r, resourceEntry(r, keyed), keyed);
        if (shape !== null) shapes.push(shape);
      }
      if (shapes.length > 0)
        st[`${field}Shape`] = shapes.sort((a, b) => String(a.s3_entry).localeCompare(String(b.s3_entry)));
      const calling = read.flatMap(callingUserOf);
      if (calling.length > 0) st[`${field}Self`] = calling;
      // What a NotResource leaves out, said even where that is every one of no kind: a record without it was not asked.
      if (field === "NotResource") {
        st.NotResourceEvery = read.flatMap((r) => everyResourceOf(r, SPARED_KINDS));
        const some = read.flatMap(someResourceOf);
        if (some.length > 0) st.NotResourceSome = some;
        continue;
      }
      const kinds = effect === "Deny" ? [...RESOURCE_KINDS, ...MINOR_KINDS] : RESOURCE_KINDS;
      const every = read.flatMap((r) => everyResourceOf(r, kinds));
      if (every.length > 0) st.ResourceEvery = every;
      // What the patterns of a grant may name, said even where that is nothing: a record without it was not asked.
      if (use === "identity" && effect === "Allow" && read.some((r) => r !== "*" && /[*?]/.test(r)))
        st.ResourceSome = read.flatMap(someResourceOf);
    }
    for (const field of ["Principal", "NotPrincipal"] as const) {
      const raw = pick(s, field);
      if (raw === undefined) continue;
      const p = normalisePrincipal(raw, sat, keyed, dropped);
      if (p === undefined) dropped.push(`${sat}.${field}`);
      else st[field] = p;
    }
    const cond = pick(s, "Condition");
    if (cond !== undefined) st.Condition = normaliseCondition(cond, sat, keyed, dropped, onPattern);
    // Losing even one exclusion from NotAction can broaden a Deny, and one that names no resource does not say what it
    // covers. Never use a partial statement as proof.
    const unscoped = use !== "resourceless" && st.Resource === undefined && st.NotResource === undefined;
    if (effect === "Deny" && (unscoped || dropped.length !== dropsBefore)) st.incomplete = true;
    statements.push(st);
  });
  policy.Statement = statements;
  return { policy, untrusted, dropped };
}

// ---- trusted specs ----

// Audit names must pass admission before the side table clips them. Rules still join on the original keyed name.
function auditDisplay(kind: EvidenceKind, value: string, field: string, ctx: NormaliseContext): string {
  if (!kind.startsWith("eksaudit.")) return value;
  const admitted = admitValue(value, field, ctx.keyed);
  if (admitted !== value) return admitted;
  // Fence mapping and clipping can create a protected spelling that was absent from the raw name.
  const shown = displayNameOf(value).text;
  if (shown !== value) {
    const display = admitValue(shown, field, ctx.keyed);
    if (display !== shown) return display;
  }
  return admitted;
}

function applySpec(
  kind: EvidenceKind,
  spec: TrustedSpec,
  cls: "material" | "volatile",
  at: string,
  value: unknown,
  ctx: NormaliseContext,
  sink: Sink,
): void {
  const target = sink[cls];
  const drop = (): void => {
    sink.dropped.push(`${cls}.${at}`);
  };
  const hashed = (v: string): KeyedHash => {
    const h = ctx.keyed(v);
    setPath(target, suffixLast(at, "_h"), h);
    return h;
  };
  const named = (v: string): void => {
    hashed(v);
    sink.untrusted[`${cls}.${at}`] = ctx.handles.string(auditDisplay(kind, v, at, ctx));
  };
  switch (spec.t) {
    case "bool": {
      if (typeof value === "boolean") setPath(target, at, value);
      else if (value === "true" || value === "false" || value === "TRUE" || value === "FALSE") {
        setPath(target, at, value.toLowerCase() === "true");
      } else drop();
      return;
    }
    case "int": {
      const n =
        typeof value === "number"
          ? value
          : typeof value === "string" && /^-?\d+$/.test(value)
            ? Number(value)
            : Number.NaN;
      if (Number.isInteger(n)) setPath(target, at, n);
      else drop();
      return;
    }
    case "number": {
      const n =
        typeof value === "number"
          ? value
          : typeof value === "string" && /^-?\d+(\.\d+)?$/.test(value)
            ? Number(value)
            : Number.NaN;
      if (Number.isFinite(n)) setPath(target, at, n);
      else drop();
      return;
    }
    case "timestamp": {
      if (spec.notApplicable === true && value === "N/A") return;
      if (
        spec.completeIso === true &&
        !(value instanceof Date) &&
        (typeof value !== "string" || !ISO_SECONDS.test(value) || !CompleteIso.safeParse(value).success)
      ) {
        drop();
        return;
      }
      const iso = toIso(value);
      if (iso !== null) setPath(target, at, iso);
      else drop();
      return;
    }
    case "enum": {
      if (typeof value === "string" && spec.values.includes(value)) setPath(target, at, value);
      else drop();
      return;
    }
    case "token": {
      if (!spec.trailSelector) {
        if (typeof value === "string" && isToken(value)) setPath(target, at, value);
        else drop();
        return;
      }
      if (typeof value !== "string" || value === "") {
        drop();
        return;
      }
      const bucket = /^arn:[a-z0-9-]+:s3:::([^/]+)\/?$/.exec(value)?.[1];
      // A bucket root joins the policy's keyed bucket list. Other prefixes and suffixes are opaque.
      if (bucket !== undefined) setPath(target, at, `bucket:${ctx.keyed(bucket)}`);
      else if (["Management", "Data", "NetworkActivity", "AWS::S3::Object", "true", "false"].includes(value))
        setPath(target, at, value);
      else setPath(target, at, ctx.keyed(value));
      return;
    }
    case "account": {
      if (typeof value === "string" && ACCOUNT_RE.test(value)) setPath(target, at, value);
      else drop();
      return;
    }
    case "id": {
      if (typeof value === "string" && value !== "" && (spec.re === undefined || spec.re.test(value))) hashed(value);
      else drop();
      return;
    }
    case "arn": {
      if (typeof value !== "string" || value === "" || spec.re?.test(value) === false) {
        drop();
        return;
      }
      if (AWS_OWNED_ARN.test(value) && isToken(value)) setPath(target, at, value);
      else hashed(value);
      return;
    }
    case "cidr": {
      if (typeof value !== "string") {
        drop();
        return;
      }
      const cidr = parseCidr(value);
      if (cidr === null) {
        drop();
        return;
      }
      if (kind === "ec2.security_group" && cidr.bits === 1) {
        const half = cidr.v === 4 ? (cidr.n === 0n ? "0.0.0.0/1" : "128.0.0.0/1") : cidr.n === 0n ? "::/1" : "8000::/1";
        setPath(target, at, half);
      } else if (value === "0.0.0.0/0" || value === "::/0") setPath(target, at, value);
      else {
        const h = hashed(value);
        ctx.globs?.networks.add(h, cidr);
      }
      // The prefix length is a trusted int beside the hash: a rule can bound how much address space a hashed list
      // covers (V-014a) without ever reading the address.
      setPath(target, suffixLast(at, cidr.v === 4 ? "_v4prefixlen" : "_v6prefixlen"), cidr.bits);
      return;
    }
    case "reserved": {
      if (typeof value !== "string") {
        drop();
        return;
      }
      if (spec.re.test(value)) setPath(target, at, value);
      else named(value);
      return;
    }
    case "named": {
      if (typeof value === "string" && value !== "") named(value);
      else drop();
      return;
    }
    case "policy": {
      const out = normalisePolicyDocument(
        value,
        at,
        ctx.keyed,
        (seen) => sink.patterns.push(seen),
        policyUse(kind, at),
      );
      if (out === null) {
        drop();
        return;
      }
      setPath(target, at, out.policy);
      for (const u of out.untrusted) sink.untrusted[`${cls}.${u.at}`] = ctx.handles.string(u.value);
      for (const d of out.dropped) sink.dropped.push(`${cls}.${d}`);
      return;
    }
    case "digest": {
      const digest = typeof value === "string" ? sha256Hex(value) : canonicalHash(toJson(value));
      setPath(target, suffixLast(at, "_sha256"), digest);
      return;
    }
    case "shape": {
      if (typeof value === "string") setPath(target, suffixLast(at, "_shape"), nameShape(value));
      else drop();
      return;
    }
  }
}

function applyField(
  kind: EvidenceKind,
  spec: FieldSpec,
  raw: Record<string, unknown>,
  ctx: NormaliseContext,
  sink: Sink,
): void {
  for (const { at, value } of hits(raw, spec)) {
    switch (spec.cls) {
      case "material":
      case "volatile":
        applySpec(kind, spec.spec, spec.cls, at, value, ctx, sink);
        break;
      case "untrusted":
        if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
          sink.untrusted[`material.${at}`] = ctx.handles.string(auditDisplay(kind, String(value), at, ctx));
        } else sink.dropped.push(`material.${at}`);
        break;
      case "tags":
        tagEntries(value).forEach((t, i) => {
          sink.untrusted[`material.${at}[${i}].Key`] = ctx.handles.string(t.key);
          sink.untrusted[`material.${at}[${i}].Value`] = ctx.handles.string(t.value);
        });
        break;
      case "content": {
        if (kind === "k8s.configmap" && ctx.configmapValues !== undefined && ctx.configmapValues !== "scan-values")
          break;
        if (typeof value !== "string") break;
        if (ctx.scanContent === undefined) {
          sink.dropped.push(`material.${at}`);
          break;
        }
        let fp: Fingerprint | undefined;
        try {
          fp = ctx.scanContent(`material.${at}`, value);
        } catch (e) {
          throw new FieldPolicyError(`material.${at}: ${e instanceof Error ? e.name : "detector threw"}`);
        }
        if (fp !== undefined) sink.fingerprints[`material.${at}`] = fp;
        break;
      }
    }
  }
}

// ---- records ----

export function kindSpec(kind: EvidenceKind): KindSpec | undefined {
  return KIND_SPECS[kind];
}

export function normaliseEvidence(kind: EvidenceKind, raw: unknown, ctx: NormaliseContext): NormaliseResult {
  const spec = KIND_SPECS[kind];
  if (spec === undefined) return { ok: false, reason: "UnknownKind", detail: kind };
  if (!isObject(raw)) return { ok: false, reason: "Schema", detail: "item is not an object" };
  const stableIdRaw = spec.stableId(raw);
  const stableId = typeof stableIdRaw === "string" && stableIdRaw !== "" ? stableIdRaw : null;
  if (stableId === null) return { ok: false, reason: "StableId", detail: `${kind}: no stable id` };

  const sink: Sink = { material: {}, volatile: {}, untrusted: {}, fingerprints: {}, dropped: [], patterns: [] };
  try {
    for (const field of spec.fields) applyField(kind, field, raw, ctx, sink);
  } catch (e) {
    if (e instanceof FieldPolicyError) return { ok: false, reason: "FieldPolicy", detail: e.message };
    throw e;
  }

  if (
    kind === "iam.policy" &&
    raw.IamJoinAmbiguous !== true &&
    Array.isArray(raw.PolicyVersionList) &&
    typeof raw.DefaultVersionId === "string" &&
    typeof raw.Arn === "string" &&
    raw.Arn.startsWith(`arn:aws:iam::${ctx.account}:policy/Wardensec-`)
  ) {
    const defaults = raw.PolicyVersionList.filter(
      (v) => isObject(v) && (v.IsDefaultVersion === true || v.VersionId === raw.DefaultVersionId),
    );
    const current = defaults[0];
    if (
      defaults.length === 1 &&
      isObject(current) &&
      current.IsDefaultVersion === true &&
      current.VersionId === raw.DefaultVersionId
    ) {
      const hash = policyDocumentKey(current.Document, ctx.keyed);
      if (hash) sink.volatile.default_document_h = hash;
    }
  }
  keepUnreadMembers(kind, raw, sink.material);
  markLostPolicies(kind, sink.volatile, sink.dropped);
  markPolicyEntries(kind, sink.volatile);
  if (policyDocumentsComplete(kind, raw, sink.material, sink.dropped)) sink.volatile.PolicyDocumentsComplete = true;
  if (kind === "cloudtrail.trail") {
    const read = trailRead(raw, ctx.account, ctx.region, ctx.observed_at, ctx.keyed);
    if (read) sink.volatile.delivery = read;
  }
  const tagList = spec.tags === undefined ? [] : tagEntries(spec.tags(raw));
  if (kind === "ec2.instance") {
    const asg = tagList.find((t) => t.key === "aws:autoscaling:groupName")?.value;
    if (asg) sink.material.AutoScalingGroupName_h = ctx.keyed(asg);
    const mark = weakImdsMark(ctx.weakImdsTags, tagList);
    if (mark !== undefined) sink.material[WEAK_IMDS_MARK] = mark;
  }
  // Which cluster this item is about, off fields it already carries: outside material, so outside every hash.
  const attribution = clusterAttributionOf(kind, raw, tagList, ctx.clusters);
  const material = settle(sink.material) as Tree;
  const volatile = settle(sink.volatile) as Tree;
  const badPaths = [...invalidLeafPaths(material, "material"), ...invalidLeafPaths(volatile, "volatile")];
  if (badPaths.length > 0) return { ok: false, reason: "Schema", detail: `invalid field path: ${badPaths[0]}` };

  const arnRaw = spec.arn?.(raw);
  const arn = typeof arnRaw === "string" ? arnRaw : undefined;
  const keyUsageRaw = spec.keyUsage?.(raw);
  const assetInput = {
    kind,
    arn,
    tags: tagList,
    keyUsage: typeof keyUsageRaw === "string" ? keyUsageRaw : undefined,
  };
  const asset_class: AssetClass = (ctx.assets ?? new AssetClassifier()).classify(assetInput);

  // Two clusters in one account × region may hold the same namespace/name: the cluster is part of the identity.
  const identity = ctx.cluster === undefined ? stableId : `${ctx.cluster}:${stableId}`;
  const record: EvidenceRecord = {
    eid: eidFor(kind, ctx.account, ctx.region, identity),
    ahash: ahashFor(material, sink.fingerprints),
    vhash: vhashFor(volatile),
    kind,
    source: {
      api: ctx.source.api,
      account: ctx.account,
      region: ctx.region,
      ...(ctx.cluster === undefined ? {} : { cluster: ctx.cluster }),
      page: ctx.source.page,
      response_sha256: ctx.source.response_sha256,
      request: ctx.source.request ?? {},
    },
    resource: {
      type: spec.type,
      stable_id_h: ctx.keyed(identity),
      handle: ctx.handles.resource(auditDisplay(kind, arn ?? stableId, "resource", ctx)),
    },
    observed_at: ctx.observed_at,
    ...(attribution === undefined ? {} : { cluster_attribution: attribution }),
    material,
    volatile,
    untrusted: sink.untrusted,
    fingerprints: sink.fingerprints,
    asset_class,
    collector_run_id: ctx.run_id,
  };
  const parsed = EvidenceRecord.safeParse(record);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    return { ok: false, reason: "Schema", detail: `${first?.path.join(".") ?? ""}: ${first?.message ?? "invalid"}` };
  }
  if (ctx.globs !== undefined) {
    // The owner is the record's own stable id (keyed): what a bounded graph step names.
    const owner = parsed.data.resource.stable_id_h;
    for (const p of sink.patterns) ctx.globs.patterns.add(p.entry, p.raw, owner);
    // A kind with no ARN extractor may still carry its ARN (the collector-merged bucket's "Arn"): registered, never
    // used as the record's handle.
    const own = arn ?? (typeof raw.Arn === "string" ? raw.Arn : undefined);
    if (own !== undefined) ctx.globs.arns.add(own, ctx.keyed(own));
  }
  return { ok: true, record: parsed.data, dropped: sink.dropped };
}

// The resident collector reduces every object in memory (values scanned into fingerprints, names quarantined) and hands
// over a K8sItem whose material/volatile already carry trusted scalars only; this stage adds identity, hashes and
// handles.
export function normaliseK8sItem(raw: unknown, ctx: NormaliseContext): NormaliseResult {
  const parsed = K8sItem.safeParse(raw);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    return { ok: false, reason: "Schema", detail: `${first?.path.join(".") ?? ""}: ${first?.message ?? "invalid"}` };
  }
  const item = parsed.data;
  if (ctx.cluster === undefined) return { ok: false, reason: "Schema", detail: `${item.kind}: cluster scope required` };
  const material = settle(item.material) as Tree;
  const volatile = settle(item.volatile) as Tree;
  const badPaths = [...invalidLeafPaths(material, "material"), ...invalidLeafPaths(volatile, "volatile")];
  if (badPaths.length > 0) return { ok: false, reason: "Schema", detail: `invalid field path: ${badPaths[0]}` };
  const untrusted: Record<string, string> = {};
  for (const [path, value] of Object.entries(item.untrusted)) untrusted[path] = ctx.handles.string(value);
  const identity = `${ctx.cluster}:${item.stable_id}`;
  const record: EvidenceRecord = {
    eid: eidFor(item.kind, ctx.account, ctx.region, identity),
    ahash: ahashFor(material, item.fingerprints),
    vhash: vhashFor(volatile),
    kind: item.kind,
    source: {
      api: item.api,
      account: ctx.account,
      region: ctx.region,
      cluster: ctx.cluster,
      page: item.page,
      response_sha256: item.response_sha256,
      request: item.request,
    },
    resource: {
      type: item.resource_type,
      stable_id_h: ctx.keyed(identity),
      handle: ctx.handles.resource(item.stable_id),
    },
    observed_at: item.observed_at,
    material,
    volatile,
    untrusted,
    fingerprints: item.fingerprints,
    asset_class: item.asset_class,
    collector_run_id: ctx.run_id,
  };
  const out = EvidenceRecord.safeParse(record);
  if (!out.success) {
    const first = out.error.issues[0];
    return { ok: false, reason: "Schema", detail: `${first?.path.join(".") ?? ""}: ${first?.message ?? "invalid"}` };
  }
  return { ok: true, record: out.data, dropped: [] };
}

// A page (or a whole scope) of items; duplicates by eid keep the first occurrence (a paginated API may repeat).
export function normaliseBatch(kind: EvidenceKind, items: Iterable<unknown>, ctx: NormaliseContext): BatchResult {
  const records: EvidenceRecord[] = [];
  const rejected: Rejected[] = [];
  const seen = new Set<Eid>();
  let duplicates = 0;
  let dropped_fields = 0;
  for (const item of items) {
    const r = normaliseEvidence(kind, item, ctx);
    if (!r.ok) {
      rejected.push({ reason: r.reason, detail: r.detail });
      continue;
    }
    dropped_fields += r.dropped.length;
    if (seen.has(r.record.eid)) {
      duplicates++;
      continue;
    }
    seen.add(r.record.eid);
    records.push(r.record);
  }
  return { records, rejected, duplicates, dropped_fields };
}

// manifest.evidence_index.
export function evidenceIndexOf(records: Iterable<EvidenceRecord>): Record<Eid, EvidenceIndexEntry> {
  const out: Record<Eid, EvidenceIndexEntry> = {};
  for (const r of records) out[r.eid] = { ahash: r.ahash, vhash: r.vhash };
  return out;
}
