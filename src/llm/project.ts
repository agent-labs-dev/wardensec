import { z } from "zod";
import type { FqCoverage } from "../intel/fq/coverage.js";
import type { FqRow, QueryResult } from "../intel/fq/eval.js";
import type { Query } from "../intel/fq/types.js";
import type { EvidenceStore } from "../intel/store.js";
import { WardenError } from "../model/errors.js";
import { type EventRecord, familyOf } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { ExitCode } from "../model/exit.js";
import { AttckId, type Finding, FindingState, RuleId } from "../model/finding.js";
import { CandidateGroup, EvidenceProjection } from "../model/group.js";
import {
  type AccountId,
  AcctHandle,
  Eid,
  FindingId,
  Handle,
  type JsonValue,
  MODEL_HANDLE_PREFIX,
  NonNegInt,
  ResHandle,
  RunId,
  Sev,
  Tid,
  TimeBucket,
  Token,
  UserHandle,
} from "../model/primitives.js";
import {
  type BucketName,
  EPHEMERAL_PORT_MIN,
  type HourBucket,
  LOG2_BUCKETS,
  type Bucket as Log2Bucket,
  type ModelEid,
  type ModelFindingId,
  type ModelHandle,
  type ModelTid,
  type ModelVisible,
  SealedPayload,
  type Tainted,
  WELL_KNOWN_PORTS,
} from "../quarantine/types.js";
import { admit, isVocabField, type TokMinter } from "../quarantine/vocab.js";
import { RULE_TITLES } from "../rules/titles.js";
import { firstDisallowedString, isEnumLikeToken } from "./allowlist.js";
import { CANARY_KIND, OUTPUT_CANARY_FACT } from "./canary.js";
import { type DetectorPackId, sweep } from "./redact.js";
import { estimateTokens, predictT2Output } from "./tiers.js";

// The only serialiser allowed to build a model payload. Everything that reaches a model is an enum, a number, a
// boolean, a time bucket, a handle or a static rule title; the `canary` evidence kind and any secret-shaped value are
// rejected here, never forwarded.

const EvRef = z.union([Eid, Tid]);

// A rule title: static, no markup; the projector checks it against the titles it was given.
const StaticTitle = z
  .string()
  .min(1)
  .max(120)
  .regex(/^[^<>@`\r\n]+$/);

export const FindingProjection = z.strictObject({
  fid: FindingId,
  rule: RuleId,
  title: StaticTitle,
  sev: Sev,
  band: z.tuple([Sev, Sev]),
  state: FindingState,
  subject: z.strictObject({ kind: Token, h: z.union([ResHandle, UserHandle]).nullable(), acct: AcctHandle }),
  resources: z.array(z.strictObject({ h: z.union([ResHandle, UserHandle]), type: Token })),
  facts: z.record(z.string().regex(/^[a-z][a-z0-9_]{0,63}$/), z.union([z.number(), z.boolean(), Token])),
  ev: z.array(EvRef),
  attck: z.array(AttckId),
  time_bucket: TimeBucket,
});
export type FindingProjection = z.infer<typeof FindingProjection>;

export const T2Payload = z.strictObject({
  run: z.strictObject({ run_id: RunId, [OUTPUT_CANARY_FACT]: Token }),
  delta: z.strictObject({
    new: z.array(FindingProjection),
    changed: z.array(FindingProjection),
    reopened: z.array(FindingProjection),
    resolved: z.array(FindingId),
  }),
  context: z.strictObject({
    groups: z.array(CandidateGroup),
    persisting_related: z.array(FindingProjection).max(20),
  }),
  evidence: z.array(EvidenceProjection),
});
export type T2Payload = z.infer<typeof T2Payload>;

export const T3Claim = z.strictObject({
  claim_id: z.string().regex(/^c-[0-9]{2,}$/),
  text: z.string().min(1).max(400),
  evidence: z.array(EvidenceProjection).max(31),
  // A finding claim's rule, the key into the payload's legend, and how much of what the finding cites is here.
  rule: RuleId.optional(),
  scope: z.strictObject({ cited: NonNegInt, shown: NonNegInt }).optional(),
});
// rules/legend.ts, for the fact keys the batch's claims carry: keyed by rule then fact key.
const FactKey = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);
export const T3Legend = z.record(
  RuleId,
  z.record(FactKey, z.strictObject({ means: StaticTitle, derived: z.boolean() })),
);
export const T3Payload = z.strictObject({ claims: z.array(T3Claim).min(1), legend: T3Legend.optional() });
export type T3Legend = z.infer<typeof T3Legend>;
export type T3Payload = z.infer<typeof T3Payload>;

export type ProjectionRejection =
  | "CANARY_IN_PROJECTION"
  | "SECRET_SHAPED_VALUE"
  | "UNTRUSTED_STRING"
  | "UNKNOWN_ACCOUNT"
  | "SCHEMA";

export class ProjectionRejected extends WardenError {
  constructor(
    readonly reason: ProjectionRejection,
    readonly detail: string,
  ) {
    super("PROJECTION_REJECTED", ExitCode.DEGRADED, `projection rejected: ${reason} (${detail})`);
  }
}

export interface ProjectionInput {
  run_id: RunId;
  output_canary: string;
  delta: { new: Finding[]; changed: Finding[]; reopened: Finding[]; resolved: FindingId[] };
  groups: CandidateGroup[];
  persisting_related: Finding[];
  // Already projected by the normaliser: allowlisted material fields, handles for anything named.
  evidence: (EvidenceProjection | EvidenceRecord)[];
  accounts: Readonly<Record<z.infer<typeof AccountId>, z.infer<typeof AcctHandle>>>;
  detector_packs?: readonly DetectorPackId[];
  // The static titles admitted beside handles and tokens; the rule registry's by default (rules/titles.ts).
  static_titles?: ReadonlySet<string>;
  // The findings the verifier is asked about one by one (T3 finding claims), worst first, with the records they cite
  // that the T2 payload does not already carry. T2 never sees these.
  verify?: { findings: Finding[]; evidence: (EvidenceProjection | EvidenceRecord)[] };
}

function timeBucket(iso: string): string {
  return iso.slice(0, 13);
}

// Some services version their CloudTrail event names with the API's date: Lambda's `DeleteFunction20150331` and
// `UpdateFunctionCode20150331v2`, CloudFront's `CreateInvalidation2020_05_31`.
const API_VERSIONED_NAME = /^([A-Z][A-Za-z]*[a-z])(?:20[0-9]{6}|20[0-9]{2}_[0-9]{2}_[0-9]{2})(?:v[0-9]{1,2})?$/;
export function withoutApiVersion(name: string): string {
  return name.replace(API_VERSIONED_NAME, "$1");
}

export function projectFinding(
  f: Finding,
  accounts: Readonly<Record<string, string>>,
  packs: readonly DetectorPackId[] = DEFAULT_DETECTOR_PACKS,
): FindingProjection {
  const acct = accounts[f.account];
  if (acct === undefined) throw new ProjectionRejected("UNKNOWN_ACCOUNT", f.finding_id);
  const first = f.resources[0];
  const facts: Record<string, number | boolean | string> = {};
  for (const [k, v] of Object.entries(f.facts)) {
    if (typeof v !== "string") {
      facts[k] = v;
      continue;
    }
    const kept = projectableValue(withoutApiVersion(v), packs);
    if (kept !== undefined) facts[k] = kept;
  }
  return FindingProjection.parse({
    fid: f.finding_id,
    rule: f.rule_id,
    title: f.title,
    sev: f.severity.assigned,
    band: [f.severity.floor, f.severity.ceiling],
    state: f.state,
    subject: { kind: first?.type ?? "none", h: first?.handle ?? null, acct },
    resources: f.resources.map((r) => ({ h: r.handle, type: r.type })),
    facts,
    ev: f.evidence.map((e) => e.ref),
    attck: f.attack.attck,
    time_bucket: timeBucket(f.first_seen),
  });
}

function isRecord(e: EvidenceProjection | EvidenceRecord): e is EvidenceRecord {
  return "eid" in e;
}

// normalise/kinds.ts lands identifiers as `<field>_h`, drift-only text as `<field>_sha256` and account ids plain
// (ACCT): the model needs none of them, and an account id or a 64-hex digest reads as a phone number or a key to the
// outbound sweep.
const IDENTITY_FIELD = /(_h|_sha256)$/;
const ACCOUNT_ID = /^[0-9]{12}$/;
// A keyed hash or a digest, bare or with a prefix ("wild:<h>"): any 32-hex run marks the value as one.
const HEX_RUN = /[0-9a-f]{32}/i;
const DIGIT_RUN = /[0-9]{12,}/;
// An address or a CIDR is in the Token charset and on the never-post list: a security-group rule's `0.0.0.0/0` reaches
// the model as the rule's `world_open` fact, never as the value. Dropped at the leaf, not refused, so one open rule
// does not cost the whole model layer.
const IP_SHAPED = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:\/[0-9]{1,2})?$|^(?=(?:.*:){2})[0-9a-f:]+(?:\/[0-9]{1,3})?$/i;
// What a record's tree may add to its projection: enough of a trust or bucket policy for the verifier to read its shape
// (effects, actions, principal kinds, condition keys and operators), never enough to name a thing.
export const MAX_TREE_ATTRS = 64;
export const MAX_TREE_LIST = 12;
export const MAX_FINGERPRINTS = 16;

const DEFAULT_DETECTOR_PACKS: readonly DetectorPackId[] = ["core", "crypto"];

// A leaf is admitted only when it is a handle or enum-like, and dropped otherwise rather than refusing the run:
// material is the normaliser's own vocabulary, and a stray value there should cost the attribute, not the digest.
function treeLeaf(v: unknown, packs: readonly DetectorPackId[]): number | boolean | null | string | undefined {
  if (typeof v === "number" || typeof v === "boolean" || v === null) return v;
  if (typeof v !== "string" || ACCOUNT_ID.test(v) || HEX_RUN.test(v) || DIGIT_RUN.test(v) || IP_SHAPED.test(v))
    return undefined;
  if (!MODEL_HANDLE_PREFIX.test(v) && !isEnumLikeToken(v)) return undefined;
  return flaggedOnlyByEntropy(v, packs) ? undefined : v;
}

// The entropy detector is the one that reads vocabulary as a key: an AWS-managed policy ARN
// (`arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly`) is CamelCase with a digit, over twenty characters and
// above four bits a character, and one such attachment refused the whole model layer for the day.
function flaggedOnlyByEntropy(v: string, packs: readonly DetectorPackId[]): boolean {
  const { hits, counts } = sweep(v, { packs });
  return hits > 0 && Object.keys(counts).every((d) => d === "high_entropy");
}

// The payload check at the leaf, for values the projector does not shape itself: an event's attributes and a finding's
// facts.
export function projectableValue(
  v: string,
  packs: readonly DetectorPackId[] = DEFAULT_DETECTOR_PACKS,
): string | undefined {
  if (ACCOUNT_ID.test(v) || HEX_RUN.test(v) || DIGIT_RUN.test(v) || IP_SHAPED.test(v)) return undefined;
  const { hits, counts } = sweep(v, { packs });
  if (hits > 0) return Object.keys(counts).every((d) => d === "high_entropy") ? undefined : v;
  return firstDisallowedString({ attrs: { value: v } }, RULE_TITLES) === null ? v : undefined;
}

// How deep a tree is followed, counting the field itself: a role's inline policy, the deepest shape the normaliser
// writes (list, document, statement list, statement, condition list, entry, value list), is eight.
export const MAX_TREE_DEPTH = 12;
// What a key may be to become a path segment: the normaliser's own vocabulary is plain identifiers. A key that is not
// one is dropped, never rewritten: rewritten (`a.b` → `a_b`) it could land on a real sibling's path and stand in for
// it.
const TREE_KEY = /^[A-Za-z0-9_-]{1,64}$/;
const DERIVED_SEGMENT = "account_is";
// Top-level attribute namespaces the projector fills from outside material: volatile fields and fingerprints.
const RESERVED_ROOTS: ReadonlySet<string> = new Set(["volatile", "fingerprint"]);

function treeKey(k: string): string | null {
  if (!TREE_KEY.test(k) || DIGIT_RUN.test(k) || k === DERIVED_SEGMENT) return null;
  return k;
}

// `a.b.0.c`: objects by key, lists by index, both as dotted segments (FieldPath), the raw `a.b[0].c` kept beside it for
// the untrusted lookup.
function flattenTree(
  path: string,
  raw: string,
  v: unknown,
  e: EvidenceRecord,
  attrs: Record<string, number | boolean | null | string>,
  packs: readonly DetectorPackId[],
  depth = 1,
): void {
  if (Object.keys(attrs).length >= MAX_TREE_ATTRS || `material.${raw}` in e.untrusted) return;
  if (Array.isArray(v)) {
    if (depth > MAX_TREE_DEPTH) return;
    for (const [i, x] of v.slice(0, MAX_TREE_LIST).entries())
      flattenTree(`${path}.${i}`, `${raw}[${i}]`, x, e, attrs, packs, depth + 1);
    return;
  }
  if (v !== null && typeof v === "object") {
    if (depth > MAX_TREE_DEPTH) return;
    for (const [k, x] of Object.entries(v)) {
      // A policy principal's account id never enters, and without it the verifier could not tell a role that trusts its
      // own account's root from one that trusts somebody else's: it guessed, and disputed a true finding.
      if (k === "account" && typeof x === "string" && ACCOUNT_ID.test(x)) {
        const at = `${path}.${DERIVED_SEGMENT}`;
        if (Object.keys(attrs).length < MAX_TREE_ATTRS && !(at in attrs)) {
          attrs[at] = x === e.source.account ? "same_account" : "other_account";
        }
        continue;
      }
      if (IDENTITY_FIELD.test(k)) continue;
      const seg = treeKey(k);
      if (seg === null) continue;
      flattenTree(`${path}.${seg}`, `${raw}.${k}`, x, e, attrs, packs, depth + 1);
    }
    return;
  }
  if (path in attrs) return;
  const leaf = treeLeaf(v, packs);
  if (leaf !== undefined) attrs[path] = leaf;
}

// The normaliser writes a path as `Tags[0].Key`; a projection attribute is a FieldPath, whose first segment carries no
// index, so every index becomes a dotted segment: `Tags.0.Key`, the same shape the tree walk emits.
function dotted(path: string): string {
  return path.replace(/^material\./, "").replace(/\[([0-9]+)\]/g, ".$1");
}

// A raw record may only enter as its projection: kind, time bucket and scalar material with identifiers and untrusted
// fields dropped (the latter are handles in `untrusted`, never values).
function projectRecord(
  e: EvidenceProjection | EvidenceRecord,
  packs: readonly DetectorPackId[] = DEFAULT_DETECTOR_PACKS,
): EvidenceProjection {
  if (!isRecord(e)) return EvidenceProjection.parse(e);
  if (e.kind === CANARY_KIND) throw new ProjectionRejected("CANARY_IN_PROJECTION", e.eid);
  const attrs = projectAttrs(e, packs);
  const parsed = EvidenceProjection.safeParse({
    ref: e.eid,
    kind: e.kind,
    attrs,
    time_bucket: timeBucket(e.observed_at),
  });
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new ProjectionRejected(
      "SCHEMA",
      `${e.eid}: ${issue?.path.join(".") ?? ""} ${issue?.message ?? ""}`.slice(0, 80),
    );
  }
  return parsed.data;
}

// The volatile half of a record, for the verifier.
export const MAX_VOLATILE_ATTRS = 8;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
const VOLATILE_KEY = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/;
const DAY_MS = 86_400_000;

function projectVolatile(
  e: EvidenceRecord,
  packs: readonly DetectorPackId[],
  attrs: Record<string, number | boolean | null | string>,
): void {
  const read = Date.parse(e.observed_at);
  let n = 0;
  // A volatile field may sit one object down (`RoleLastUsed.LastUsedDate`); nothing the normaliser writes is deeper.
  const walk = (prefix: string, tree: Readonly<Record<string, unknown>>, depth: number): void => {
    for (const k of Object.keys(tree).sort()) {
      if (n >= MAX_VOLATILE_ATTRS) return;
      const v = tree[k];
      const path = `${prefix}.${k}`;
      if (!VOLATILE_KEY.test(k) || path in e.untrusted || v === null || v === undefined) continue;
      if (typeof v === "object") {
        if (depth < 2 && !Array.isArray(v)) walk(path, v as Record<string, unknown>, depth + 1);
        continue;
      }
      if (typeof v === "string" && ISO_TIME.test(v)) {
        const at = Date.parse(v);
        if (Number.isNaN(at) || Number.isNaN(read)) continue;
        attrs[`${path}.days_before_read`] = Math.max(0, Math.floor((read - at) / DAY_MS));
        n += 1;
        continue;
      }
      const leaf = treeLeaf(v, packs);
      if (leaf === undefined || leaf === null) continue;
      attrs[path] = leaf;
      n += 1;
    }
  };
  walk("volatile", e.volatile, 1);
}

function projectAttrs(
  e: EvidenceRecord,
  packs: readonly DetectorPackId[],
): Record<string, number | boolean | null | string> {
  const attrs: Record<string, number | boolean | null | string> = {};
  projectVolatile(e, packs, attrs);
  for (const [k, v] of Object.entries(e.material)) {
    if (`material.${k}` in e.untrusted || IDENTITY_FIELD.test(k)) continue;
    // The same key rule at the top as below it, and the projector's own namespaces stay its own.
    const key = treeKey(k);
    if (key === null || RESERVED_ROOTS.has(key) || key in attrs) continue;
    if (typeof v === "number" || typeof v === "boolean" || v === null) attrs[key] = v;
    else if (typeof v === "object") flattenTree(key, k, v, e, attrs, packs);
    else {
      // The same vocabulary at every depth. A top-level value admitted on the Token charset alone and
      // refused by the payload check afterwards would make an instance type (`t3.medium` reads as a hostname to the
      // allowlist) the end of the model layer for the day.
      const leaf = treeLeaf(v, packs);
      if (leaf !== undefined) attrs[key] = leaf;
    }
  }
  for (const [path, handle] of Object.entries(e.untrusted)) attrs[dotted(path)] = handle;
  // What a credential detector matched, by field and detector only: the HMAC stays behind.
  for (const [path, fp] of Object.entries(e.fingerprints).slice(0, MAX_FINGERPRINTS))
    attrs[`fingerprint.${dotted(path)}`] = fp.detector;
  attrs.resource = e.resource.handle;
  return attrs;
}

// The records a finding claim cites, projected and swept the same way as the T2 evidence.
export function projectEvidence(
  records: readonly (EvidenceProjection | EvidenceRecord)[],
  packs?: readonly DetectorPackId[],
): EvidenceProjection[] {
  const out = records.map((r) => projectRecord(r, packs ?? DEFAULT_DETECTOR_PACKS));
  assertProjectable(out as JsonValue, RULE_TITLES, packs);
  return out;
}

// Where the payload check found a secret shape: the detectors and the JSON path of the first string (a value or a key)
// they flag, never the string.
const SAFE_SEGMENT = /^(?:[A-Za-z][A-Za-z0-9_]{0,47}|[0-9]{1,4})$/;
function firstSweepHit(value: JsonValue, packs: readonly DetectorPackId[], path: readonly string[]): string | null {
  const flagged = (s: string): string | null => {
    const r = sweep(s, { packs });
    return r.hits > 0 ? Object.keys(r.counts).join(",") : null;
  };
  const at = (segments: readonly string[]): string =>
    segments
      .flatMap((s) => s.split("."))
      .map((s) => (SAFE_SEGMENT.test(s) ? s : "?"))
      .join(".") || "$";
  if (typeof value === "string") {
    const detectors = flagged(value);
    return detectors === null ? null : `${detectors} at ${at(path)}`;
  }
  if (Array.isArray(value)) {
    for (const [i, child] of value.entries()) {
      const hit = firstSweepHit(child, packs, [...path, String(i)]);
      if (hit !== null) return hit;
    }
    return null;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, child] of Object.entries(value)) {
      const detectors = flagged(k);
      if (detectors !== null) return `${detectors} in a key at ${at(path)}`;
      const hit = firstSweepHit(child, packs, [...path, k]);
      if (hit !== null) return hit;
    }
  }
  return null;
}

// Every string in a payload is a handle, an id, an enum-like token, a time bucket or a known static title
// (llm/allowlist.ts, shared with the sink); and nothing in it is secret-shaped (the `canary` kind proves this path each
// run).
export function assertProjectable(
  payload: JsonValue,
  staticTitles: ReadonlySet<string>,
  packs?: readonly DetectorPackId[],
): void {
  const hit = firstSweepHit(payload, packs ?? DEFAULT_DETECTOR_PACKS, []);
  if (hit !== null) throw new ProjectionRejected("SECRET_SHAPED_VALUE", hit);
  const bad = firstDisallowedString(payload, staticTitles);
  if (bad !== null) throw new ProjectionRejected("UNTRUSTED_STRING", bad.path);
}

export function projectT2(input: ProjectionInput): T2Payload {
  const titles = input.static_titles ?? RULE_TITLES;
  const project = (f: Finding) => projectFinding(f, input.accounts, input.detector_packs ?? DEFAULT_DETECTOR_PACKS);
  const raw = {
    run: { run_id: input.run_id, [OUTPUT_CANARY_FACT]: input.output_canary },
    delta: {
      new: input.delta.new.map(project),
      changed: input.delta.changed.map(project),
      reopened: input.delta.reopened.map(project),
      resolved: input.delta.resolved,
    },
    context: { groups: input.groups, persisting_related: input.persisting_related.slice(0, 20).map(project) },
    evidence: input.evidence.map((e) => projectRecord(e, input.detector_packs ?? DEFAULT_DETECTOR_PACKS)),
  };
  const parsed = T2Payload.safeParse(raw);
  if (!parsed.success) throw new ProjectionRejected("SCHEMA", parsed.error.issues[0]?.path.join(".") ?? "");
  assertProjectable(parsed.data as JsonValue, titles, input.detector_packs);
  return parsed.data;
}

export function projectT3(
  claims: T3Payload["claims"],
  packs?: readonly DetectorPackId[],
  legend?: T3Legend,
): T3Payload {
  const parsed = T3Payload.safeParse({ claims, ...(legend === undefined ? {} : { legend }) });
  if (!parsed.success) throw new ProjectionRejected("SCHEMA", parsed.error.issues[0]?.path.join(".") ?? "");
  // Claim text is model-authored and-clean; the allowlist re-checks it as free text, the evidence as shape.
  assertProjectable(parsed.data as JsonValue, RULE_TITLES, packs);
  return parsed.data;
}

// What a shard would cost to answer: one ranking entry and one severity line per delta finding it carries, one
// correlation per group, and the fixed tail (llm/tiers.ts).
export function shardOutputTokens(shard: T2Payload): number {
  return predictT2Output(deltaFids(shard).size, shard.context.groups.length);
}

// Map-reduce by lineage component: beyond max_in tokens — or beyond what the tier's output ceiling can answer, `maxOut`
// — the groups split into shards, each carrying the findings and evidence they reference; ungrouped delta findings
// travel with the first shard.
export function shardT2(payload: T2Payload, maxIn: number, maxOut = Number.POSITIVE_INFINITY): T2Payload[] {
  if (estimateTokens(payload as JsonValue) <= maxIn && shardOutputTokens(payload) <= maxOut) return [payload];
  const evidenceByRef = new Map(payload.evidence.map((e) => [e.ref, e]));
  const findingsByFid = new Map<string, FindingProjection>();
  const bucketOf = new Map<string, "new" | "changed" | "reopened" | "persisting">();
  for (const b of ["new", "changed", "reopened"] as const) {
    for (const f of payload.delta[b]) {
      findingsByFid.set(f.fid, f);
      bucketOf.set(f.fid, b);
    }
  }
  for (const f of payload.context.persisting_related) {
    findingsByFid.set(f.fid, f);
    bucketOf.set(f.fid, "persisting");
  }
  const grouped = new Set(payload.context.groups.flatMap((g) => g.fids));
  const ungrouped = [...findingsByFid.keys()].filter((fid) => !grouped.has(fid));
  const shards: T2Payload[] = [];
  const empty = (): T2Payload => ({
    run: payload.run,
    delta: { new: [], changed: [], reopened: [], resolved: payload.delta.resolved },
    context: { groups: [], persisting_related: [] },
    evidence: [],
  });
  const add = (shard: T2Payload, fid: string) => {
    const f = findingsByFid.get(fid);
    const b = bucketOf.get(fid);
    if (f === undefined || b === undefined) return;
    const list = b === "persisting" ? shard.context.persisting_related : shard.delta[b];
    if (list.some((x) => x.fid === fid)) return;
    list.push(f);
    for (const ref of f.ev) {
      const e = evidenceByRef.get(ref);
      if (e !== undefined && !shard.evidence.some((x) => x.ref === ref)) shard.evidence.push(e);
    }
  };
  let current = empty();
  for (const fid of ungrouped) add(current, fid);
  for (const g of payload.context.groups) {
    const trial: T2Payload = structuredClone(current);
    trial.context.groups.push(g);
    for (const fid of g.fids) add(trial, fid);
    for (const tid of g.tids) {
      const e = evidenceByRef.get(tid);
      if (e !== undefined && !trial.evidence.some((x) => x.ref === tid)) trial.evidence.push(e);
    }
    const over = estimateTokens(trial as JsonValue) > maxIn || shardOutputTokens(trial) > maxOut;
    if (over && current.context.groups.length > 0) {
      shards.push(current);
      current = empty();
      current.context.groups.push(g);
      for (const fid of g.fids) add(current, fid);
      for (const tid of g.tids) {
        const e = evidenceByRef.get(tid);
        if (e !== undefined && !current.evidence.some((x) => x.ref === tid)) current.evidence.push(e);
      }
    } else {
      current = trial;
    }
  }
  shards.push(current);
  return shards;
}

type Bucket = "new" | "changed" | "reopened" | "persisting";

function indexOf(payload: T2Payload): {
  findings: Map<string, FindingProjection>;
  bucket: Map<string, Bucket>;
  evidence: Map<string, EvidenceProjection>;
} {
  const findings = new Map<string, FindingProjection>();
  const bucket = new Map<string, Bucket>();
  for (const b of ["new", "changed", "reopened"] as const) {
    for (const f of payload.delta[b]) {
      findings.set(f.fid, f);
      bucket.set(f.fid, b);
    }
  }
  for (const f of payload.context.persisting_related) {
    findings.set(f.fid, f);
    bucket.set(f.fid, "persisting");
  }
  return { findings, bucket, evidence: new Map(payload.evidence.map((e) => [e.ref, e])) };
}

// One half of a split shard: the groups named, the findings they and `extraFids` hold, and the records those cite.
function subShard(payload: T2Payload, groups: readonly CandidateGroup[], extraFids: readonly string[]): T2Payload {
  const ix = indexOf(payload);
  const out: T2Payload = {
    run: payload.run,
    delta: { new: [], changed: [], reopened: [], resolved: payload.delta.resolved },
    context: { groups: [...groups], persisting_related: [] },
    evidence: [],
  };
  const takeEvidence = (ref: string): void => {
    const e = ix.evidence.get(ref);
    if (e !== undefined && !out.evidence.some((x) => x.ref === ref)) out.evidence.push(e);
  };
  for (const fid of [...groups.flatMap((g) => g.fids), ...extraFids]) {
    const f = ix.findings.get(fid);
    const b = ix.bucket.get(fid);
    if (f === undefined || b === undefined) continue;
    const list = b === "persisting" ? out.context.persisting_related : out.delta[b];
    if (list.some((x) => x.fid === fid)) continue;
    list.push(f);
    for (const ref of f.ev) takeEvidence(ref);
  }
  for (const g of groups) for (const tid of g.tids) takeEvidence(tid);
  return out;
}

// A shard whose answer the model could not fit inside the output ceiling, cut in two for one smaller attempt.
export function splitT2(shard: T2Payload): [T2Payload, T2Payload] | null {
  const groups = shard.context.groups;
  const grouped = new Set(groups.flatMap((g) => g.fids));
  const ungrouped = [...deltaFids(shard)].filter((fid) => !grouped.has(fid));
  if (groups.length >= 2) {
    const cut = Math.ceil(groups.length / 2);
    return [subShard(shard, groups.slice(0, cut), ungrouped), subShard(shard, groups.slice(cut), [])];
  }
  if (ungrouped.length >= 2) {
    const cut = Math.ceil(ungrouped.length / 2);
    return [subShard(shard, groups, ungrouped.slice(0, cut)), subShard(shard, [], ungrouped.slice(cut))];
  }
  return null;
}

export function deltaFids(payload: T2Payload): Set<string> {
  return new Set([...payload.delta.new, ...payload.delta.changed, ...payload.delta.reopened].map((f) => f.fid));
}

// True when at least one group holds a NEW/CHANGED/REOPENED member (otherwise T0, no call).
export function hasActiveGroup(payload: T2Payload): boolean {
  const active = deltaFids(payload);
  return payload.context.groups.some((g) => g.fids.some((fid) => active.has(fid)));
}

export type { Handle };

// ---- Numbers and order (closes O22) ----
//
// The projector never emits a raw number an attacker chose, and no list order carries anything.

// n0, n1, n2_3, n4_7, ... n32768_65535, n_ge_65536.
export function log2Bucket(n: number): Log2Bucket {
  const at = (i: number): BucketName => LOG2_BUCKETS[Math.min(i, LOG2_BUCKETS.length - 1)] ?? "n_ge_65536";
  if (!(n >= 1)) return { b: at(0) };
  if (n >= 65536) return { b: at(LOG2_BUCKETS.length - 1) };
  return { b: at(32 - Math.clz32(Math.floor(n))) };
}

// A port's class: a well-known service by name, else `ephemeral` (32768 and up), else `other`.
export function portClass(n: number): string {
  if (!Number.isInteger(n) || n < 0 || n > 65535) return "other";
  return WELL_KNOWN_PORTS[n] ?? (n >= EPHEMERAL_PORT_MIN ? "ephemeral" : "other");
}

// A number under a key that names a port (`Port`, `FromPort`, `containerPort`) is a port; any other is a quantity.
const PORT_KEY = /port$/i;

// A number in model-visible form: `{port_class}` or a bucket `{b}`.
export function projectNumber(key: string, n: number, minter: TokMinter): ModelVisible {
  return PORT_KEY.test(key) ? { port_class: admit("port_class", portClass(n), minter) } : log2Bucket(n);
}

// Every list sorted by its elements' own sealed bytes, every object's keys in code order, all the way down.
export function canonicalOrder(v: ModelVisible): ModelVisible {
  if (v === null || typeof v !== "object") return v;
  // Both a list and an object enumerate as [key, ModelVisible] pairs: no cast, so no brand is asserted here.
  const entries = Object.entries(v);
  if (Array.isArray(v)) {
    const items = entries.map(([, x]) => {
      const c = canonicalOrder(x);
      return { c, key: JSON.stringify(c) };
    });
    items.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    return items.map((x) => x.c);
  }
  const out: Record<string, ModelVisible> = {};
  for (const [k, x] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) out[k] = canonicalOrder(x);
  return out;
}

const HOUR_BUCKET = /^\d{4}-\d{2}-\d{2}T\d{2}$/;
function isHourBucket(s: string): s is HourBucket {
  return HOUR_BUCKET.test(s);
}
function hourBucket(iso: string): HourBucket | null {
  const h = iso.slice(0, 13);
  return isHourBucket(h) ? h : null;
}
function isModelHandle(s: string): s is ModelHandle {
  return Handle.safeParse(s).success;
}
function isModelEid(s: string): s is ModelEid {
  return Eid.safeParse(s).success;
}

const FACT_DEPTH_MAX = 4;
const FACT_LIST_MAX = 32;

function factValue(key: string, v: unknown, table: ProjectionTable, depth: number): ModelVisible | undefined {
  if (v === null || typeof v === "boolean") return v;
  if (typeof v === "number") return Number.isFinite(v) ? projectNumber(key, v, table) : undefined;
  if (typeof v === "string") {
    if (table.has(v) && isModelHandle(v)) return v;
    if (isModelEid(v) || isModelTid(v) || isModelFindingId(v) || isHourBucket(v)) return v;
    if (key === "action") return admit("event_name", v, table);
    if (key === "family") return admit("event_family", v, table);
    return table.token(v);
  }
  if (depth >= FACT_DEPTH_MAX) return undefined;
  if (Array.isArray(v)) {
    return v.slice(0, FACT_LIST_MAX).flatMap((x) => {
      const m = factValue(key, x, table, depth + 1);
      return m === undefined ? [] : [m];
    });
  }
  if (typeof v === "object") {
    const out: Record<string, ModelVisible> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      const tk = treeKey(k);
      const m = tk === null ? undefined : factValue(tk, x, table, depth + 1);
      if (tk !== null && m !== undefined) out[tk] = m;
    }
    return out;
  }
  return undefined;
}

/** A code fact in model-visible form: a checked statement, a triage statement or a unit, keyed by its kind. */
export function projectFactModel(
  kind: string,
  fields: Readonly<Record<string, unknown>>,
  table: ProjectionTable,
): ModelVisible {
  const body = factValue("fact", fields, table, 0) ?? {};
  return canonicalOrder({ [treeKey(kind) ?? "fact"]: body });
}

// What the record projection needs of the run's handle table: whether a string is a handle it issued, and a `tok-n` for
// a word outside its field's vocabulary.
export interface ProjectionTable extends TokMinter {
  has(handle: string): boolean;
}

// The vocabulary field a material or volatile value belongs to: its kind and its spec path (`a.b[].c`).
function kindField(kind: string, path: readonly string[]): string {
  return `kind:${kind}:${path.join(".").replace(/\.\[\]/g, "[]")}`;
}

function visibleTree(
  kind: string,
  path: readonly string[],
  v: unknown,
  table: ProjectionTable,
  depth: number,
): ModelVisible | undefined {
  if (v === null || typeof v === "boolean") return v;
  if (typeof v === "number") return projectNumber(path[path.length - 1] ?? "", v, table);
  if (typeof v === "string") {
    // A handle the run issued stays a handle; a timestamp is its hour; any other word is its field's vocabulary word or
    // an opaque tok-n.
    if (table.has(v) && isModelHandle(v)) return v;
    if (ISO_TIME.test(v)) return hourBucket(v);
    const field = kindField(kind, path);
    return isVocabField(field) ? admit(field, v, table) : table.token(v);
  }
  if (depth > MAX_TREE_DEPTH) return undefined;
  if (Array.isArray(v)) {
    const out: ModelVisible[] = [];
    for (const x of v.slice(0, MAX_TREE_LIST)) {
      const y = visibleTree(kind, [...path, "[]"], x, table, depth + 1);
      if (y !== undefined) out.push(y);
    }
    return out;
  }
  if (typeof v === "object") {
    const out: Record<string, ModelVisible> = {};
    for (const [k, x] of Object.entries(v)) {
      const key = treeKey(k);
      if (key === null || IDENTITY_FIELD.test(k)) continue;
      const y = visibleTree(kind, [...path, key], x, table, depth + 1);
      if (y !== undefined) out[key] = y;
    }
    return out;
  }
  return undefined;
}

// An evidence record in model-visible form: its id, its kind and hour, its resource handle, the material and volatile
// trees with every string a vocabulary word or a handle, every number a bucket or a port class, and the untrusted
// fields as the sorted handles under their field's path.
export function projectRecordModel(e: EvidenceRecord, table: ProjectionTable): ModelVisible {
  const untrusted: Record<string, ModelVisible[]> = {};
  for (const [path, handle] of Object.entries(e.untrusted)) {
    if (!isModelHandle(handle)) continue;
    const key = dotted(path).replace(/\.[0-9]+(?=\.|$)/g, "");
    if (treeKey(key.replace(/\./g, "_")) === null) continue;
    const list = untrusted[key] ?? [];
    list.push(handle);
    untrusted[key] = list;
  }
  return canonicalOrder({
    ref: isModelEid(e.eid) ? e.eid : null,
    kind: admit("evidence_kind", e.kind, table),
    at: hourBucket(e.observed_at),
    resource: isModelHandle(e.resource.handle) ? e.resource.handle : null,
    material: visibleTree(e.kind, [], e.material, table, 1) ?? {},
    volatile: visibleTree(e.kind, [], e.volatile, table, 1) ?? {},
    untrusted,
  });
}

// The vocabulary field of a value in a record projection, for the case-scoped wall (redact/allowlist.ts CaseScope):
// `$.kind` is an evidence kind, a bucket's `b` and a `port_class` their own fields, a material or volatile value its
// kind's spec path.
export function recordFieldOf(kind: string): (path: string) => string | null {
  return (path) => {
    if (path === "$.kind") return "evidence_kind";
    if (/\.b$/.test(path)) return "log2_bucket";
    if (/\.port_class$/.test(path)) return "port_class";
    const m = /^\$\.(?:material|volatile)\.(.+)$/.exec(path);
    if (m === null || m[1] === undefined) return null;
    return kindField(kind, m[1].replace(/\[[0-9]+\]/g, ".[]").split("."));
  };
}

// The projector is the only module that seals (tools/no-taint-casts.test.ts holds the callers).
export function seal(payload: ModelVisible): SealedPayload {
  return SealedPayload.seal(canonicalOrder(payload));
}

// The T2/T3 door until they retire: their payloads carry fact numbers and registry tokens, so they are held by the
// run-time wall instead of by type.
export type HasTaint<T> = [JsonValue] extends [T]
  ? false
  : T extends Tainted
    ? true
    : T extends readonly (infer E)[]
      ? HasTaint<E>
      : T extends object
        ? HasTaint<T[keyof T]>
        : false;
export function sealProjection<T extends JsonValue>(
  payload: T & (true extends HasTaint<T> ? never : unknown),
): SealedPayload {
  return SealedPayload.sealProjection(payload);
}

// ---- FQ rows (step 4) ----
//
// An FQ result reaches a model only through these functions, so the vocabulary, the number buckets, the hour buckets
// and the canonical order apply to every byte of every row: an event or evidence row is its record's model form, a
// count or a total a bucket, a code word a vocabulary word or an opaque tok-n, a name a handle the run issued.

function isModelTid(s: string): s is ModelTid {
  return Tid.safeParse(s).success;
}
function isModelFindingId(s: string): s is ModelFindingId {
  return FindingId.safeParse(s).success;
}
// A handle the run's table issued, else null: a handle-shaped string the table never issued is no handle.
function issued(h: string, table: ProjectionTable): ModelHandle | null {
  return table.has(h) && isModelHandle(h) ? h : null;
}

// An event in model-visible form: its id and hour, its name and family as vocabulary words, its actor and resources as
// handles, its source and client classes, and whether it failed.
export function projectEventModel(e: EventRecord, table: ProjectionTable): ModelVisible {
  const family = familyOf(e.event_source, e.event_name);
  return canonicalOrder({
    ref: isModelTid(e.tid) ? e.tid : null,
    event_name: admit("event_name", e.event_name, table),
    event_family: family === undefined ? null : admit("event_family", family, table),
    at: hourBucket(e.time),
    actor: issued(e.principal.handle, table),
    resources: e.resources.flatMap((r) => {
      const h = issued(r.handle, table);
      return h === null ? [] : [h];
    }),
    ip_class: admit("ip_class", e.src.ip_class, table),
    ua_class: admit("ua_class", e.ua_class, table),
    region: table.token(e.region),
    failed: e.error_code !== undefined,
    ...(e.error_code === undefined ? {} : { aws_error_code: admit("aws_error_code", e.error_code, table) }),
    read_only: e.read_only,
  });
}

// An entity: its evidence records in model form, how often it acted (a bucket), the hour it last did, and the
// snapshot's age when the store knows it.
export function projectEntity(ref: string, store: EvidenceStore, table: ProjectionTable): ModelVisible {
  const records: EvidenceRecord[] = [];
  let key: string | undefined;
  if (ref.startsWith("e/")) {
    const r = store.evidence.get(ref);
    if (r !== undefined) records.push(r);
    key = r?.resource.stable_id_h;
  } else {
    key = store.handles.get(ref);
    for (const id of store.byResource.get(key ?? "") ?? []) {
      const r = store.evidence.get(id);
      if (r !== undefined) records.push(r);
    }
  }
  const acted = store.byPrincipal.get(key ?? "") ?? [];
  const last = acted.length === 0 ? undefined : store.events.get(acted[acted.length - 1] ?? "");
  return canonicalOrder({
    ref: isModelEid(ref) ? ref : issued(ref, table),
    records: records.map((r) => projectRecordModel(r, table)),
    events: log2Bucket(acted.length),
    last_seen: last === undefined ? null : hourBucket(last.time),
    snapshot_age: store.snapshot_age_hours === undefined ? null : log2Bucket(store.snapshot_age_hours),
  });
}

// What vouches for a result, without a collector's name: whether an empty answer means anything, the horizon hour, and
// per source whether it settled and drained.
export function projectCoverage(c: FqCoverage): ModelVisible {
  return canonicalOrder({
    absence_meaningful: c.absence_meaningful,
    horizon: hourBucket(c.horizon),
    sources: c.sources.map((s) => ({
      ok: s.status === "OK",
      drained: s.names_not_drained === 0,
      unobserved: log2Bucket(s.unobserved_scopes),
    })),
  });
}

function groupRow(by: string, key: string, n: number, table: ProjectionTable): ModelVisible {
  const count = log2Bucket(n);
  switch (by) {
    case "event_name":
      return { event_name: admit("event_name", key, table), n: count };
    case "actor":
      return { actor: issued(key, table) ?? table.token(key), n: count };
    case "hour":
      return { at: isHourBucket(key) ? key : null, n: count };
    case "ip_class":
      return { ip_class: admit("ip_class", key, table), n: count };
    default:
      return { region: table.token(key), n: count };
  }
}

function baselineRow(dimension: string, key: string, table: ProjectionTable): Record<string, ModelVisible> {
  if (dimension === "principal_event" || dimension === "denied") return { event_name: admit("event_name", key, table) };
  if (dimension === "principal_regions") return { region: table.token(key) };
  return { item: table.token(key) };
}

function projectRow(row: FqRow, query: Query, store: EvidenceStore, table: ProjectionTable): ModelVisible {
  switch (row.kind) {
    case "event": {
      const e = store.events.get(row.tid);
      return e === undefined ? null : projectEventModel(e, table);
    }
    case "evidence": {
      const r = store.evidence.get(row.eid);
      return r === undefined ? null : projectRecordModel(r, table);
    }
    case "group":
      return groupRow(query.op === "count" ? query.by : "", row.key, row.n, table);
    case "baseline":
      return {
        ...baselineRow(query.op === "baseline" ? query.dimension : "", row.key, table),
        n: log2Bucket(row.n),
        days: log2Bucket(row.days),
      };
    case "first_seen":
      return { first_seen: hourBucket(row.at) };
    case "finding":
      return { ref: isModelFindingId(row.finding_id) ? row.finding_id : null };
    case "history":
      return { resolved: row.what === "resolved", at: hourBucket(row.at) };
    case "receipt":
      return { ok: row.status === "OK", region: table.token(row.region) };
  }
}

// An FQ result in model-visible form: its rows, its total as a bucket, whether it was cut, and its coverage.
export function projectRows(
  result: QueryResult,
  query: Query,
  store: EvidenceStore,
  table: ProjectionTable,
): ModelVisible {
  return {
    rows: result.rows.map((r) => canonicalOrder(projectRow(r, query, store, table))),
    total: log2Bucket(result.total),
    truncated: result.truncated,
    coverage: projectCoverage(result.coverage),
  };
}

export function rowKinds(result: QueryResult, store: EvidenceStore): (string | null)[] {
  return result.rows.map((r) => (r.kind === "evidence" ? (store.evidence.get(r.eid)?.kind ?? null) : null));
}

// The vocabulary field of a value in projectRows' output, for the case-scoped wall: an evidence row's paths are its
// record's (recordFieldOf), a bucket's `b` and a `port_class` their own fields, any other value its last key.
export function rowsFieldOf(kinds: readonly (string | null)[]): (path: string) => string | null {
  return (path) => {
    const m = /^\$\.rows\[([0-9]+)\](.*)$/.exec(path);
    const kind = m === null ? null : (kinds[Number(m[1])] ?? null);
    if (m !== null && kind !== null) return recordFieldOf(kind)(`$${m[2] ?? ""}`);
    if (/\.b$/.test(path)) return "log2_bucket";
    if (/\.port_class$/.test(path)) return "port_class";
    return /\.([A-Za-z0-9_]+)(?:\[[0-9]+\])*$/.exec(path)?.[1] ?? null;
  };
}
