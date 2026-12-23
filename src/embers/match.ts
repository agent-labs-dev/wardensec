// Watching without naming. Some fields carry a short form the ARN cannot be rebuilt from: a secret by name or partial
// ARN (its ARN ends in a random six-character suffix), a role by name (its ARN may carry a path), a parameter read by a
// path above it.

import { createHash } from "node:crypto";
import type { ChangeRecord } from "../model/change.js";
import type { EmberKind, EmberRegistry } from "../model/config.js";
import { EMBER_FIELDS } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { emberHash, parseEmberSecret, reconcileEmbers, type SecretEmber, type WatchedEmber } from "./registry.js";
import type { KeySweepPlan, SweptKey } from "./sweep.js";

/** Where in the event a match was found: a closed vocabulary (the event record's, src/model/event.ts). */
export { EMBER_FIELDS };
export type EmberField = (typeof EMBER_FIELDS)[number];

export interface EmberHit {
  readonly kind: EmberKind;
  /** The registry hash of the ember: sha256(salt ‖ kind ‖ NUL ‖ canonical id). */
  readonly h: string;
  readonly field: EmberField;
  /** `caller`: the event was made with the ember (its key signed it). `target`: the event was made on it. */
  readonly via: "caller" | "target";
}

// Bounds on attacker-controlled input: the longest identifier the registry accepts, and how many values one event may
// make the matcher hash.
const MAX_VALUE = 2048;
const MAX_CANDIDATES = 256;

type AliasForm = "role_name" | "secret_partial" | "path_parent" | "path_ancestor";

/** One run's watched set, held as salted hashes only. */
export interface EmberMatchSet {
  readonly size: number;
  /** @internal canonical `kind:h` keys. */
  readonly canonical: ReadonlySet<string>;
  /** @internal alias hash → the ember it stands for. */
  readonly aliases: ReadonlyMap<string, readonly WatchedEmber[]>;
  /** @internal */
  readonly salt: string;
}

const keyOf = (kind: EmberKind, h: string): string => `${kind}:${h}`;

// An alias hash lives in its own domain (a leading tag no canonical identifier can start with), so it can never equal a
// registry hash.
function aliasHash(salt: string, form: AliasForm, value: string): string {
  return createHash("sha256")
    .update(Buffer.from(salt, "hex"))
    .update(`alias\0${form}\0`, "utf8")
    .update(value, "utf8")
    .digest("hex");
}

const SECRET_SUFFIX = /-[A-Za-z0-9]{6}$/;

// The short forms an ember may be named by, each a value the event side can rebuild from the fields AWS wrote.
function aliasesOf(kind: EmberKind, id: string): readonly [AliasForm, string][] {
  if (kind === "role") {
    // arn:<p>:iam::<account>:role/<path/>name → "<account>:<name>"
    const parts = id.split(":");
    const account = parts[4] ?? "";
    const name = id.slice(id.lastIndexOf("/") + 1);
    return [["role_name", `${account}:${name}`]];
  }
  if (kind === "secret") {
    // The partial ARN: the full ARN without its random suffix. A name rebuilds to the same string on the event side.
    return SECRET_SUFFIX.test(id) ? [["secret_partial", id.replace(SECRET_SUFFIX, "")]] : [];
  }
  if (kind === "parameter") {
    // arn:…:parameter/a/b/c is read by GetParametersByPath "/a/b" directly, and by "/a" or "/" recursively.
    const at = id.indexOf(":parameter/");
    if (at < 0) return [];
    const head = id.slice(0, at + ":parameter".length);
    const segments = id.slice(at + ":parameter/".length).split("/");
    const out: [AliasForm, string][] = [];
    for (let n = segments.length - 1; n >= 0; n -= 1) {
      const prefix = `${head}/${segments.slice(0, n).join("/")}`;
      out.push([n === segments.length - 1 ? "path_parent" : "path_ancestor", prefix]);
    }
    return out;
  }
  return [];
}

/**
 * The run's match set: the watched hashes (the signed set plus any Secret extra, `reconcileEmbers().watch`) and, from
 * the Secret's raw identifiers, the aliases of the watched embers.
 */
export function buildMatchSet(
  salt: string,
  watch: readonly WatchedEmber[],
  secret: readonly SecretEmber[] | null,
): EmberMatchSet {
  const canonical = new Set(watch.map((e) => keyOf(e.kind, e.h)));
  const aliases = new Map<string, WatchedEmber[]>();
  for (const e of secret ?? []) {
    const h = emberHash(salt, e.kind, e.id);
    if (!canonical.has(keyOf(e.kind, h))) continue;
    for (const [form, value] of aliasesOf(e.kind, e.id)) {
      const hash = aliasHash(salt, form, value);
      const existing = aliases.get(hash) ?? [];
      existing.push(Object.freeze({ kind: e.kind, h }));
      aliases.set(hash, existing);
    }
  }
  return Object.freeze({ size: canonical.size, canonical, aliases, salt });
}

const ALIAS_FORMS: readonly AliasForm[] = ["role_name", "secret_partial", "path_parent", "path_ancestor"];
const ALL_KINDS: readonly EmberKind[] = ["access_key", "role", "parameter", "secret", "kms_key"];

/**
 * Whether one identifier names a watched ember: an access key id, a principal or resource ARN, an id, or a short form
 * an alias stands for.
 */
export function isWatchedValue(set: EmberMatchSet, value: string): boolean {
  if (set.size === 0 || typeof value !== "string" || value.length === 0 || value.length > 2048) return false;
  for (const kind of ALL_KINDS) {
    if (set.canonical.has(keyOf(kind, emberHash(set.salt, kind, value)))) return true;
  }
  for (const form of ALIAS_FORMS) {
    if (set.aliases.has(aliasHash(set.salt, form, value))) return true;
  }
  return false;
}

/** One run's watch: what the run matches events against, and what it says about the Secret. */
export interface EmberWatch {
  /** A signed `assets.embers` exists. */
  readonly registered: boolean;
  /** The match set, null when nothing is registered. */
  readonly set: EmberMatchSet | null;
  /** The run watches at least one access-key ember, so it sweeps the account's keys (src/embers/sweep.ts). */
  readonly keys: boolean;
  /** EMBER_SET_MISMATCH (high) by counts: the Secret and the signed set differ, or the Secret could not be read. */
  readonly mismatch: { readonly extra: number; readonly missing: number } | null;
  /**
   * the watched access-key and role embers by the install's keyed hash of their identifier (the access key id, the role
   * ARN), the form the run's evidence carries them in (`AccessKeyId_h`, `Arn_h`).
   */
  readonly keyed: ReadonlyMap<string, WatchedEmber>;
  /** A watched role ember's account, from its own ARN, by registry hash; keys carry none. */
  readonly homes?: ReadonlyMap<string, string>;
}

/** The ember kinds whose wholesale state the run reads (V-045 EMBER_STATE needs iam.access_key and iam.role). */
export const STATE_KINDS: readonly EmberKind[] = ["access_key", "role"];

/**
 * The run's watch from the signed set and the Secret's raw text (null when it could not be read). The Secret is parsed
 * and reconciled here (src/embers/registry.ts), so the caller never holds an ember identifier: what comes back is
 * salted hashes and counts.
 */
export function emberWatch(
  signed: EmberRegistry | null,
  secretText: unknown,
  keyedOf?: (value: string) => string,
): EmberWatch {
  if (signed === null) {
    return Object.freeze({ registered: false, set: null, keys: false, mismatch: null, keyed: new Map() });
  }
  const secret = parseEmberSecret(secretText);
  const rec = reconcileEmbers(signed, secret);
  const set = buildMatchSet(signed.salt, rec.watch, secret);
  const mismatch =
    rec.mismatch === null ? null : Object.freeze({ extra: rec.mismatch.extra, missing: rec.mismatch.missing });
  const keyed = new Map<string, WatchedEmber>();
  if (keyedOf !== undefined) {
    for (const e of secret ?? []) {
      if (!STATE_KINDS.includes(e.kind)) continue;
      const h = emberHash(signed.salt, e.kind, e.id);
      if (set.canonical.has(keyOf(e.kind, h))) keyed.set(keyedOf(e.id), Object.freeze({ kind: e.kind, h }));
    }
  }
  const homes = new Map<string, string>();
  for (const e of secret ?? []) {
    const m = e.kind === "role" ? /^arn:aws[a-z-]*:iam::(\d{12}):role\//.exec(e.id) : null;
    const h = m === null ? null : emberHash(signed.salt, e.kind, e.id);
    if (m !== null && h !== null && set.canonical.has(keyOf(e.kind, h))) homes.set(h, m[1] as string);
  }
  return Object.freeze({
    registered: true,
    set,
    keys: rec.watch.some((e) => e.kind === "access_key"),
    mismatch,
    keyed,
    homes,
  });
}

// ---- the wholesale state ----

/** One ember's wholesale state as V-045 reads it (rules/types.ts EmberStateView). */
export interface EmberState {
  readonly kind: "access_key" | "role";
  readonly h: string;
  /** Absent only for an access key found nowhere that no earlier run held either. */
  readonly account?: string;
  readonly eid: EvidenceRecord["eid"];
  readonly found: boolean;
  readonly inactive?: boolean;
  readonly trust_changed?: boolean;
  readonly attached?: boolean;
  readonly last_used_moved?: boolean | "unknown";
}

/** A watched ember whose state this run could not judge: the account named when it is known. */
export interface EmberStateGap {
  readonly kind: "access_key" | "role";
  readonly h: string;
  readonly account?: string;
}

function at(o: unknown, path: readonly string[]): unknown {
  let v = o;
  for (const k of path) {
    if (typeof v !== "object" || v === null || Array.isArray(v) || !Object.hasOwn(v, k)) return undefined;
    v = (v as Record<string, unknown>)[k];
  }
  return v;
}

// A last-used field moved since the previous run: both runs read the answer (the `*Read` marker) and the dates differ.
// A record the previous run did not hold, or a read that did not answer, cannot say: "unknown", never false.
function lastUsedMoved(
  now: EvidenceRecord,
  before: EvidenceRecord | undefined,
  readFlag: string,
  date: readonly string[],
): boolean | "unknown" {
  if (before === undefined || at(now.material, [readFlag]) !== true || at(before.material, [readFlag]) !== true) {
    return "unknown";
  }
  return at(now.volatile, date) !== at(before.volatile, date);
}

const TRUST = /AssumeRolePolicyDocument/;
const ATTACH = /AttachedManagedPolicies|PermissionsBoundary|RolePolicyList/;

/**
 * The watched access-key and role embers' wholesale state, joined by keyed identifier against this run's iam.access_key
 * and iam.role evidence: found, made inactive, its trust changed or something attached since the previous run (the
 * diff's changed paths), and whether a last-used field moved (against the previous run's record).
 */
export function emberStates(
  watch: EmberWatch,
  evidence: readonly EvidenceRecord[],
  baseline: ReadonlyMap<EvidenceRecord["eid"], EvidenceRecord>,
  changes: ReadonlyMap<EvidenceRecord["eid"], ChangeRecord>,
  iam?: { readonly complete: ReadonlySet<string>; readonly read: ReadonlySet<string> },
): { readonly state: readonly EmberState[]; readonly gaps: readonly EmberStateGap[] } {
  const set = watch.set;
  if (set === null) return { state: [], gaps: [] };
  const out = new Map<string, EmberState>();
  const emberOf = (rec: EvidenceRecord): { kind: "access_key" | "role"; h: string } | null => {
    const kind = rec.kind === "iam.access_key" ? "access_key" : rec.kind === "iam.role" ? "role" : null;
    if (kind === null) return null;
    const id = at(rec.material, [kind === "access_key" ? "AccessKeyId_h" : "Arn_h"]);
    const ember = typeof id === "string" ? watch.keyed.get(id) : undefined;
    return ember === undefined || ember.kind !== kind ? null : { kind, h: ember.h };
  };
  for (const rec of evidence) {
    const ember = emberOf(rec);
    if (ember === null) continue;
    const kind = ember.kind;
    const before = baseline.get(rec.eid);
    const paths = changes.get(rec.eid)?.changed_paths.map((p) => p.path) ?? [];
    out.set(
      ember.h,
      kind === "access_key"
        ? {
            kind,
            h: ember.h,
            account: rec.source.account,
            eid: rec.eid,
            found: true,
            inactive: at(rec.material, ["Status"]) === "Inactive",
            last_used_moved: lastUsedMoved(rec, before, "AccessKeyLastUsedRead", ["AccessKeyLastUsed", "LastUsedDate"]),
          }
        : {
            kind,
            h: ember.h,
            account: rec.source.account,
            eid: rec.eid,
            found: true,
            trust_changed: paths.some((p) => TRUST.test(p)),
            attached: paths.some((p) => ATTACH.test(p)),
            last_used_moved: lastUsedMoved(rec, before, "RoleLastUsedRead", ["RoleLastUsed", "LastUsedDate"]),
          },
    );
  }
  // Where each unfound ember lived: the previous run's record of it, else a role's own ARN (emberWatch homes).
  const lastSeen = new Map<string, string>();
  for (const rec of baseline.values()) {
    const ember = emberOf(rec);
    if (ember !== null) lastSeen.set(ember.h, rec.source.account);
  }
  // The wholesale listing a missing ember cites: the account's credential report from this run.
  const report = new Map<string, EvidenceRecord["eid"]>();
  for (const rec of evidence) {
    if (rec.kind === "iam.credential_report" && !report.has(rec.source.account))
      report.set(rec.source.account, rec.eid);
  }
  const allComplete = iam !== undefined && iam.read.size > 0 && [...iam.read].every((a) => iam.complete.has(a));
  const gaps: EmberStateGap[] = [];
  const watched = [...set.canonical].filter((k) => STATE_KINDS.some((kind) => k.startsWith(`${kind}:`))).sort();
  for (const k of watched) {
    const kind = k.slice(0, k.indexOf(":")) as "access_key" | "role";
    const h = k.slice(k.indexOf(":") + 1);
    if (out.has(h)) continue;
    const account = lastSeen.get(h) ?? watch.homes?.get(h);
    const judged =
      account !== undefined
        ? iam?.complete.has(account) === true
          ? account
          : null
        : allComplete
          ? ([...(iam?.complete ?? [])].sort()[0] ?? null)
          : null;
    const eid = judged === null ? undefined : report.get(judged);
    if (judged === null || eid === undefined) {
      gaps.push({ kind, h, ...(account === undefined ? {} : { account }) });
      continue;
    }
    out.set(h, { kind, h, ...(account === undefined ? {} : { account }), eid, found: false });
  }
  return { state: [...out.values()].sort((a, b) => (a.h < b.h ? -1 : a.h > b.h ? 1 : 0)), gaps };
}

// ---- the event side ----

export function partitionOf(region: string): string {
  if (region.startsWith("cn-")) return "aws-cn";
  if (region.startsWith("us-gov-")) return "aws-us-gov";
  return "aws";
}

interface Where {
  readonly partition: string;
  readonly region: string;
  readonly account: string;
}

const REGION = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const ACCOUNT = /^[0-9]{12}$/;

function whereOf(e: Record<string, unknown>): Where | null {
  const region = e.awsRegion;
  const account = e.recipientAccountId;
  if (typeof region !== "string" || !REGION.test(region)) return null;
  if (typeof account !== "string" || !ACCOUNT.test(account)) return null;
  return { partition: partitionOf(region), region, account };
}

function str(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 && v.length <= MAX_VALUE ? v : null;
}

function strings(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const x of v.slice(0, MAX_CANDIDATES)) {
    const s = str(x);
    if (s !== null) out.push(s);
  }
  return out;
}

function own(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null || Array.isArray(o)) return undefined;
  return Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
}

// A parameter as the event names it: an ARN (a version or label selector after the name dropped), or a name rebuilt to
// the ARN in the event's own account and region.
function parameterArn(value: string, where: Where | null): string | null {
  if (value.startsWith("arn:")) {
    const at = value.indexOf(":parameter/");
    if (at < 0) return null;
    const colon = value.indexOf(":", at + ":parameter/".length);
    return colon < 0 ? value : value.slice(0, colon);
  }
  if (where === null) return null;
  const name = (value.includes(":") ? value.slice(0, value.indexOf(":")) : value).replace(/^\//, "");
  if (name === "") return null;
  return `arn:${where.partition}:ssm:${where.region}:${where.account}:parameter/${name}`;
}

function parameterPath(value: string, where: Where | null): string | null {
  if (where === null || !value.startsWith("/")) return null;
  const trimmed = value.replace(/\/+$/, "");
  return `arn:${where.partition}:ssm:${where.region}:${where.account}:parameter${trimmed === "" ? "/" : trimmed}`;
}

function secretForms(value: string, where: Where | null): { canonical: string | null; partial: string | null } {
  if (value.startsWith("arn:")) return { canonical: value, partial: value };
  if (where === null) return { canonical: null, partial: null };
  return {
    canonical: null,
    partial: `arn:${where.partition}:secretsmanager:${where.region}:${where.account}:secret:${value}`,
  };
}

function kmsArn(value: string, where: Where | null): string | null {
  if (value.startsWith("arn:")) return value.includes(":key/") ? value : null;
  if (where === null || !/^(?:mrk-)?[0-9a-f-]{32,36}$/.test(value)) return null;
  return `arn:${where.partition}:kms:${where.region}:${where.account}:key/${value}`;
}

const ARN_KINDS = new Map<string, EmberKind>([
  ["iam", "role"],
  ["ssm", "parameter"],
  ["secretsmanager", "secret"],
  ["kms", "kms_key"],
]);

/**
 * The embers an event touches, matched locally. Never throws on any input; the same ember through the same field and
 * direction is reported once.
 */
export function matchEvent(set: EmberMatchSet, event: unknown): readonly EmberHit[] {
  if (set.size === 0 || typeof event !== "object" || event === null || Array.isArray(event)) return [];
  const e = event as Record<string, unknown>;
  const where = whereOf(e);
  const source = typeof e.eventSource === "string" ? e.eventSource : "";
  const params = own(e, "requestParameters");
  const hits = new Map<string, EmberHit>();
  let budget = MAX_CANDIDATES;

  const hit = (w: WatchedEmber, field: EmberField, via: EmberHit["via"]): void => {
    const k = `${w.kind}:${w.h}:${field}:${via}`;
    if (!hits.has(k)) hits.set(k, Object.freeze({ kind: w.kind, h: w.h, field, via }));
  };
  const canonical = (kind: EmberKind, id: string | null, field: EmberField, via: EmberHit["via"]): void => {
    if (id === null || budget <= 0) return;
    budget -= 1;
    const h = emberHash(set.salt, kind, id);
    if (set.canonical.has(keyOf(kind, h))) hit({ kind, h }, field, via);
  };
  const alias = (form: AliasForm, value: string | null, field: EmberField, via: EmberHit["via"] = "target"): void => {
    if (value === null || budget <= 0) return;
    budget -= 1;
    for (const w of set.aliases.get(aliasHash(set.salt, form, value)) ?? []) hit(w, field, via);
  };

  const identity = own(e, "userIdentity");
  const caller = str(own(identity, "accessKeyId"));
  if (caller?.startsWith("AKIA")) canonical("access_key", caller, "caller_key", "caller");
  const issuer = own(own(identity, "sessionContext"), "sessionIssuer");
  if (own(identity, "type") === "AssumedRole") {
    const arn = str(own(issuer, "arn"));
    canonical("role", arn, "role_arn", "caller");
    const role =
      /^arn:aws(?:-[a-z]+)*:iam::(\d{12}):role\/(?:.*\/)?([\w+=,.@-]{1,64})$/.exec(arn ?? "") ??
      /^arn:aws(?:-[a-z]+)*:sts::(\d{12}):assumed-role\/([\w+=,.@-]{1,64})\/[^/]+$/.exec(
        str(own(identity, "arn")) ?? "",
      );
    if (role) alias("role_name", `${role[1]}:${role[2]}`, "role_arn", "caller");
  }

  const resource = (arn: string | null): void => {
    if (!arn?.startsWith("arn:")) return;
    const kind = ARN_KINDS.get(arn.split(":", 3)[2] ?? "");
    if (kind !== undefined) canonical(kind, arn, "resource_arn", "target");
  };

  // The typed target fields.
  const p = (k: string): string | null => str(own(params, k));
  const target = p("accessKeyId");
  if (target?.startsWith("AKIA")) canonical("access_key", target, "access_key_id", "target");
  canonical("role", p("roleArn"), "role_arn", "target");
  for (const f of ["secretId", "keyId", "name", "policyArn", "resourceArn", "SecretId", "KeyId"]) {
    if (
      (f === "secretId" && source === "secretsmanager.amazonaws.com") ||
      (f === "keyId" && source === "kms.amazonaws.com") ||
      (f === "name" && source === "ssm.amazonaws.com")
    )
      continue;
    resource(p(f));
  }
  if (source === "iam.amazonaws.com") {
    const roleName = p("roleName");
    if (roleName !== null && where !== null) {
      alias("role_name", `${where.account}:${roleName}`, "role_name");
      canonical("role", `arn:${where.partition}:iam::${where.account}:role/${roleName}`, "role_name", "target");
    }
  }
  if (source === "ssm.amazonaws.com") {
    const name = p("name");
    if (name !== null) canonical("parameter", parameterArn(name, where), "parameter_name", "target");
    for (const n of strings(own(params, "names"))) {
      canonical("parameter", parameterArn(n, where), "parameter_names", "target");
    }
    const path = p("path");
    if (path !== null) {
      const at = parameterPath(path, where);
      alias("path_parent", at, "parameter_path");
      if (own(params, "recursive") === true) alias("path_ancestor", at, "parameter_path");
    }
  }
  if (source === "secretsmanager.amazonaws.com") {
    const ids: [string, EmberField][] = [];
    const one = p("secretId");
    if (one !== null) ids.push([one, "secret_id"]);
    for (const s of strings(own(params, "secretIdList"))) ids.push([s, "secret_id_list"]);
    for (const [value, field] of ids) {
      const f = secretForms(value, where);
      canonical("secret", f.canonical, field, "target");
      alias("secret_partial", f.partial, field);
    }
  }
  if (source === "kms.amazonaws.com") canonical("kms_key", kmsArn(p("keyId") ?? "", where), "kms_key_id", "target");

  // Typed fields take priority over a long list of resource ARNs. Each relevant ARN costs one hash.
  const resources = own(e, "resources");
  if (Array.isArray(resources)) {
    for (const r of resources.slice(0, MAX_CANDIDATES)) {
      if (budget <= 0) break;
      resource(str(own(r, "ARN")));
    }
  }

  return Object.freeze([...hits.values()]);
}

export type EmberKeyCoverage =
  | { readonly h: string; readonly state: "observed"; readonly rows: number }
  | {
      readonly h: string;
      readonly state: "unobserved";
      /**
       * `over_cap`: the cap left it out this run. `not_listed`: no Active key of the listing hashes to it (EMBER_STATE
       * judges that).
       */
      readonly reason: "over_cap" | "not_listed" | "unread";
      readonly stop?: string;
    };

/** Per watched access-key ember, by hash only: whether this run's sweep observed it. */
export function emberKeyCoverage(
  set: EmberMatchSet,
  plan: KeySweepPlan,
  swept: readonly SweptKey[],
): readonly EmberKeyCoverage[] {
  const wanted = [...set.canonical]
    .filter((k) => k.startsWith("access_key:"))
    .map((k) => k.slice("access_key:".length));
  if (wanted.length === 0) return [];
  const byHash = new Map<string, string>();
  for (const id of plan.listed) byHash.set(emberHash(set.salt, "access_key", id), id);
  const planned = new Set(plan.order);
  const result = new Map(swept.map((s) => [s.id, s]));
  return Object.freeze(
    wanted.map((h): EmberKeyCoverage => {
      const id = byHash.get(h);
      if (id === undefined) return Object.freeze({ h, state: "unobserved", reason: "not_listed" });
      if (!planned.has(id)) return Object.freeze({ h, state: "unobserved", reason: "over_cap" });
      const s = result.get(id);
      if (s === undefined || !s.observed) {
        return Object.freeze({
          h,
          state: "unobserved",
          reason: "unread",
          ...(s?.stop !== undefined ? { stop: s.stop } : {}),
        });
      }
      return Object.freeze({ h, state: "observed", rows: s.rows });
    }),
  );
}

/**
 * Per watched access-key ember, when the run swept no keys in a place because it read no key listing for the account (a
 * `log` run does not dial IAM, or the IAM read failed): every one unobserved and unread, with the stop that says why.
 */
export function unsweptKeyCoverage(set: EmberMatchSet, stop: string): readonly EmberKeyCoverage[] {
  return Object.freeze(
    [...set.canonical]
      .filter((k) => k.startsWith("access_key:"))
      .map((k) =>
        Object.freeze({
          h: k.slice("access_key:".length),
          state: "unobserved" as const,
          reason: "unread" as const,
          stop,
        }),
      ),
  );
}
