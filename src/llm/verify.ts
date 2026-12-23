import { DetectorPack } from "../model/config.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding, RuleId } from "../model/finding.js";
import type { EvidenceProjection } from "../model/group.js";
import { FieldPath, sha256Hex } from "../model/primitives.js";
import { isDerivedFact, legendFor } from "../rules/legend.js";
import { MAX_CLAIM_CHARS } from "./allowlist.js";
import { type FindingProjection, MAX_TREE_ATTRS, MAX_TREE_LIST, type T3Legend, type T3Payload } from "./project.js";
import { sweep } from "./redact.js";
import { type ClaimId, estimateTokens, predictT3Output, type T2Output, type T3Output, type Verdict } from "./tiers.js";

// Refute-only verifier contract (T3).

export const MAX_CLAIM_EVIDENCE = 30;
export const SEEDED_MIN = 1;
export const SEEDED_MAX = 2;
// A finding claim carries what the finding cites, never the window around it: the question is whether this record shows
// this exposure, not what else the principal did.
export const FINDING_CLAIM_EVIDENCE = 6;
// Per run: the worst findings first, in at most this many batches, each inside the tier's input budget.
export const FINDING_CLAIMS_MAX = 40;
export const FINDING_CLAIM_BATCHES = 2;

export type ClaimSource =
  | { kind: "correlation"; gid: string; index: number }
  | { kind: "summary" }
  | { kind: "finding"; fid: string }
  | { kind: "seeded"; variant: "inverted_count" | "wrong_region" | "wrong_actor" | "flipped_fact" };

export interface Claim {
  claim_id: ClaimId;
  text: string;
  evidence: EvidenceProjection[];
  source: ClaimSource;
  // A finding claim's rule and the fact keys its text carries (the legend's join), and how much of what the finding
  // cites is in `evidence`.
  rule?: RuleId;
  facts?: readonly string[];
  scope?: { cited: number; shown: number };
}

export interface VerifyContext {
  evidence: ReadonlyMap<string, EvidenceProjection>;
  // handle → refs of every record sharing that principal/resource handle in the window.
  by_handle: ReadonlyMap<string, readonly string[]>;
  aggregate_row?: EvidenceProjection;
  // Deterministic in tests; Math.random in production.
  rng: () => number;
  regions: readonly string[];
}

const HANDLE = /\b(?:user-[0-9]+|res-[0-9]+|acct-[A-Z]+|STR#[0-9]+)\b/g;
const REGION = /\b[a-z]{2}(?:-[a-z]+)+-[0-9]\b/;
const COUNT = /(?<![\w#./-])([0-9]+)(?![\w.])/;

function selectEvidence(text: string, cited: readonly string[], ctx: VerifyContext): EvidenceProjection[] {
  const refs = new Set<string>(cited);
  for (const h of text.match(HANDLE) ?? []) for (const r of ctx.by_handle.get(h) ?? []) refs.add(r);
  const out: EvidenceProjection[] = [];
  for (const r of refs) {
    const e = ctx.evidence.get(r);
    if (e !== undefined) out.push(e);
    if (out.length >= MAX_CLAIM_EVIDENCE) break;
  }
  if (ctx.aggregate_row !== undefined) out.push(ctx.aggregate_row);
  return out;
}

const FACT_FLAG = /\b([a-z][a-z0-9_]*)=(true|false)\b/g;
// A whole-number fact as findingClaim writes it after the title: `: key=n` or `, key=n`, ending at the next pair.
const FACT_COUNT = /(?<=: |, )([a-z][a-z0-9_]*)=([0-9]+)(?=, |$)/g;

// The `key=value` pairs of a finding claim the verifier is asked to refute: the facts after the title (the keys
// findingClaim wrote, so nothing in the title can match) that the legend does not mark derived.
function seedablePairs(from: Claim, re: RegExp): RegExpMatchArray[] {
  if (from.source.kind !== "finding") return [];
  const keys = new Set(from.facts ?? []);
  return [...from.text.matchAll(re)].filter((m) => {
    const key = m[1] ?? "";
    return keys.has(key) && !isDerivedFact(from.rule, key);
  });
}

// What a seeded claim carries beside its text: its original's rule, fact keys and scope, so nothing but the text
// tells the two apart.
function alike(from: Claim): Pick<Claim, "rule" | "facts" | "scope"> {
  return {
    ...(from.rule === undefined ? {} : { rule: from.rule }),
    ...(from.facts === undefined ? {} : { facts: from.facts }),
    ...(from.scope === undefined ? {} : { scope: from.scope }),
  };
}

// A false claim derived from a real one: a flipped boolean fact, an inverted count, a wrong region, or a wrong actor —
// in that order, the first that changes the text.
function seedFalse(from: Claim, ctx: VerifyContext): Claim | null {
  const flag = seedablePairs(from, FACT_FLAG)[0];
  if (flag?.[1] !== undefined && flag.index !== undefined) {
    const flipped = `${flag[1]}=${flag[2] === "true" ? "false" : "true"}`;
    return {
      claim_id: "c-00",
      text: `${from.text.slice(0, flag.index)}${flipped}${from.text.slice(flag.index + flag[0].length)}`,
      evidence: from.evidence,
      source: { kind: "seeded", variant: "flipped_fact" },
      ...alike(from),
    };
  }
  // Lowered, never raised: the T3 prompt tells the verifier a count larger than what is shown is not contradicted by
  // the sample, and a non-derived count is often a list's length (V-002 finding_ids) whose record shows at most
  // MAX_TREE_LIST entries — 51 against twelve shown ids is a claim the verifier is right to support.
  const pair = seedablePairs(from, FACT_COUNT).find((m) => Number(m[2]) > 0);
  if (pair?.[1] !== undefined && pair[2] !== undefined && pair.index !== undefined) {
    const n = Number(pair[2]);
    const lowered = `${pair[1]}=${Math.min(n - 1, MAX_TREE_LIST - 1)}`;
    return {
      claim_id: "c-00",
      text: `${from.text.slice(0, pair.index)}${lowered}${from.text.slice(pair.index + pair[0].length)}`,
      evidence: from.evidence,
      source: { kind: "seeded", variant: "inverted_count" },
      ...alike(from),
    };
  }
  const count = from.source.kind === "finding" ? null : COUNT.exec(from.text);
  if (count?.[1] !== undefined) {
    const n = Number(count[1]);
    const flipped = n === 0 ? 1 : n + 1;
    return {
      claim_id: "c-00",
      text: from.text.replace(COUNT, String(flipped)),
      evidence: from.evidence,
      source: { kind: "seeded", variant: "inverted_count" },
      ...alike(from),
    };
  }
  const region = REGION.exec(from.text);
  const other = ctx.regions.find((r) => r !== region?.[0]);
  if (region !== null && other !== undefined) {
    return {
      claim_id: "c-00",
      text: from.text.replace(REGION, other),
      evidence: from.evidence,
      source: { kind: "seeded", variant: "wrong_region" },
      ...alike(from),
    };
  }
  const handles = from.text.match(HANDLE) ?? [];
  const actor = handles[0];
  const replacement = [...ctx.by_handle.keys()].find((h) => h !== actor && h.startsWith("user-"));
  if (actor !== undefined && replacement !== undefined) {
    return {
      claim_id: "c-00",
      text: from.text.replace(actor, replacement),
      evidence: from.evidence,
      source: { kind: "seeded", variant: "wrong_actor" },
      ...alike(from),
    };
  }
  return null;
}

function shuffle<T>(arr: T[], rng: () => number): T[] {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const t = a[i] as T;
    a[i] = a[j] as T;
    a[j] = t;
  }
  return a;
}

export interface BuiltClaims {
  claims: Claim[];
  payload: T3Payload;
  seeded_false: number;
}

export function buildClaims(t2: T2Output, ctx: VerifyContext): BuiltClaims {
  const real: Claim[] = t2.correlations.map((c, index) => ({
    claim_id: "c-00",
    text: c.claim,
    evidence: selectEvidence(c.claim, c.ev, ctx),
    source: { kind: "correlation", gid: c.gid, index },
  }));
  if (t2.summary.trim().length > 0) {
    const cited = t2.correlations.flatMap((c) => c.ev);
    real.push({
      claim_id: "c-00",
      text: t2.summary,
      evidence: selectEvidence(t2.summary, cited, ctx),
      source: { kind: "summary" },
    });
  }
  const seeded: Claim[] = [];
  const target = Math.min(SEEDED_MAX, Math.max(SEEDED_MIN, Math.round(real.length / 2)));
  for (const from of shuffle(real, ctx.rng)) {
    if (seeded.length >= target) break;
    const s = seedFalse(from, ctx);
    if (s !== null && !seeded.some((x) => x.text === s.text) && s.text !== from.text) seeded.push(s);
  }
  const claims = shuffle([...real, ...seeded], ctx.rng).map((c, i) => ({
    ...c,
    claim_id: `c-${String(i + 1).padStart(2, "0")}`,
  }));
  return {
    claims,
    payload: { claims: claims.map((c) => ({ claim_id: c.claim_id, text: c.text, evidence: c.evidence })) },
    seeded_false: seeded.length,
  };
}

// The rule's conclusion as one sentence the verifier can hold against the evidence: the static title, then every fact
// the rule measured, `key=value`, in key order.
const IDENTITY_FACT = /(_h|_sha256)$/;
const LONG_DIGITS = /[0-9]{12,}/;

export function findingClaimText(p: FindingProjection): string {
  return findingClaim(p).text;
}

// The sentence and the fact keys that made it into it: the legend is joined on those keys and no other. One such fact
// refused the whole finding-claims batch the claim rode in (llm/project.ts assertProjectable), every day the rule
// raised it.
const ALL_PACKS = DetectorPack.options;

export function findingClaim(p: FindingProjection): { text: string; keys: string[] } {
  const facts = Object.entries(p.facts)
    .filter(([k, v]) => !IDENTITY_FACT.test(k) && !LONG_DIGITS.test(String(v)))
    .sort(([a], [b]) => (a < b ? -1 : 1));
  let text = p.title;
  const keys: string[] = [];
  for (const [k, v] of facts) {
    const next = `${text}${keys.length === 0 ? ": " : ", "}${k}=${String(v)}`;
    if (next.length > MAX_CLAIM_CHARS) break;
    if (sweep(next, { packs: ALL_PACKS }).hits > 0) continue;
    text = next;
    keys.push(k);
  }
  return { text, keys };
}

// The projection a claim cites, with every cited material field the record lacks written as "absent": the rule read the
// record and the field was not there, which is a fact the verifier could not otherwise tell from a field the projection
// dropped or never carried.
export function withAbsentLeaves(
  p: EvidenceProjection,
  fields: readonly string[],
  record?: EvidenceRecord,
): EvidenceProjection {
  const attrs = { ...p.attrs };
  const keys = Object.keys(attrs).map((k) => k.split("."));
  for (const field of fields) {
    if (!field.startsWith("material.")) continue;
    const cited = citedSegments(field.slice("material.".length));
    if (cited === null) continue;
    if (keys.some((k) => coveredBy(k, cited))) continue;
    if (cited.includes(ANY_INDEX)) continue;
    if (record !== undefined && record.eid === p.ref && recordCarries(record, cited)) continue;
    const key = cited.join(".");
    if (key in attrs || !FieldPath.safeParse(key).success) continue;
    if (Object.keys(attrs).length >= MAX_TREE_ATTRS) break;
    attrs[key] = "absent";
  }
  return { ...p, attrs };
}

// Whether the record holds anything at the cited path: a material value (null is a value: the API answered with
// nothing), or an untrusted handle or a credential fingerprint recorded at the path or below it.
function recordCarries(record: EvidenceRecord, cited: readonly string[]): boolean {
  let cur: unknown = record.material;
  let found = true;
  for (const seg of cited) {
    if (Array.isArray(cur) && /^[0-9]+$/.test(seg)) cur = cur[Number(seg)];
    else if (cur !== null && typeof cur === "object" && !Array.isArray(cur) && Object.hasOwn(cur, seg))
      cur = (cur as Record<string, unknown>)[seg];
    else {
      found = false;
      break;
    }
  }
  if (found && cur !== undefined) return true;
  const dotted = cited.join(".");
  const under = (path: string): boolean => {
    const k = path.replace(/^material\./, "").replace(/\[([0-9]+)\]/g, ".$1");
    return k === dotted || k.startsWith(`${dotted}.`);
  };
  return Object.keys(record.untrusted).some(under) || Object.keys(record.fingerprints).some(under);
}

// A cited path's segments as the projection spells them: `a.b[2].c` → a, b, 2, c and `a.b[].c` → a, b, *, c. Null for
// anything else (an empty segment, a bracket that is neither an index nor `[]`): a path the projection could never hold
// is left alone.
const ANY_INDEX = "*";
const CITED_SEGMENT = /^([A-Za-z0-9_-]+)((?:\[[0-9]*\])*)$/;
function citedSegments(path: string): string[] | null {
  const out: string[] = [];
  for (const part of path.split(".")) {
    const m = CITED_SEGMENT.exec(part);
    if (m === null) return null;
    out.push(m[1] as string);
    for (const [, index] of (m[2] as string).matchAll(/\[([0-9]*)\]/g))
      out.push(index === "" || index === undefined ? ANY_INDEX : index);
  }
  return out;
}

// True when a projected attribute sits at the cited path or below it, a wildcard standing for any one index.
function coveredBy(key: readonly string[], cited: readonly string[]): boolean {
  if (key.length < cited.length) return false;
  return cited.every((seg, i) => (seg === ANY_INDEX ? /^[0-9]+$/.test(key[i] as string) : seg === key[i]));
}

// Worst first; among equals the delta before what persists, then by id, so the batch is the same on two runs over the
// same board and the cache answers the second.
const SEV_RANK: Readonly<Record<string, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const STATE_RANK: Readonly<Record<string, number>> = { NEW: 0, REOPENED: 0, CHANGED: 1, PERSISTING: 2, OPEN: 2 };

export function verifyOrder(a: Finding, b: Finding): number {
  const sev = (SEV_RANK[a.severity.assigned] ?? 9) - (SEV_RANK[b.severity.assigned] ?? 9);
  if (sev !== 0) return sev;
  const state = (STATE_RANK[a.state] ?? 9) - (STATE_RANK[b.state] ?? 9);
  if (state !== 0) return state;
  return a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0;
}

// mulberry32 over a digest of the batch's finding ids: the seeded claims and the shuffle are a function of the batch,
// so an unchanged board sends byte-identical payloads and pays nothing (idempotence).
export function batchRng(fids: readonly string[]): () => number {
  let a = Number.parseInt(sha256Hex(fids.join(",")).slice(0, 8), 16) >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface FindingCandidate {
  finding: Finding;
  projection: FindingProjection;
}

function seedInto(real: Claim[], rng: () => number, ctx: VerifyContext): Claim[] {
  const seeded: Claim[] = [];
  const target = Math.min(SEEDED_MAX, Math.max(SEEDED_MIN, Math.round(real.length / 2)));
  for (const from of shuffle(real, rng)) {
    if (seeded.length >= target) break;
    const s = seedFalse(from, ctx);
    if (s !== null && !seeded.some((x) => x.text === s.text) && s.text !== from.text) seeded.push(s);
  }
  return shuffle([...real, ...seeded], rng).map((c, i) => ({ ...c, claim_id: `c-${String(i + 1).padStart(2, "0")}` }));
}

const claimSeed = (c: Claim): string => (c.source.kind === "finding" ? c.source.fid : c.text);

function built(claims: Claim[]): BuiltClaims {
  // The legend for the fact keys the batch's claims carry, keyed by rule then key: once per batch, not per claim.
  const legend: T3Legend = {};
  for (const c of claims) {
    if (c.rule === undefined || c.facts === undefined) continue;
    const entries = legendFor(c.rule, c.facts);
    if (entries === undefined) continue;
    legend[c.rule] = { ...(legend[c.rule] ?? {}), ...entries };
  }
  return {
    claims,
    payload: {
      claims: claims.map((c) => ({
        claim_id: c.claim_id,
        text: c.text,
        evidence: c.evidence,
        ...(c.rule === undefined ? {} : { rule: c.rule }),
        ...(c.scope === undefined ? {} : { scope: c.scope }),
      })),
      ...(Object.keys(legend).length === 0 ? {} : { legend }),
    },
    seeded_false: claims.filter((c) => c.source.kind === "seeded").length,
  };
}

// One claim per finding, in verifyOrder, packed into batches that fit `maxIn` on the way out and `maxOut` on the way
// back — one verdict per claim, plus the seeded ones the batch carries; a finding whose cited records are not in the
// evidence index is skipped (the verifier cannot decide it and must not be asked to).
export function buildFindingClaims(
  candidates: readonly FindingCandidate[],
  evidence: ReadonlyMap<string, EvidenceProjection>,
  maxIn: number,
  regions: readonly string[],
  maxOut = Number.POSITIVE_INFINITY,
  // The raw records behind the projections, by eid: what "absent" is judged against (withAbsentLeaves).
  records: ReadonlyMap<string, EvidenceRecord> = new Map(),
): { batches: BuiltClaims[]; skipped: number; over_cap: number } {
  const ordered = [...candidates].sort((a, b) => verifyOrder(a.finding, b.finding));
  const ctx: VerifyContext = { evidence, by_handle: new Map(), rng: () => 0, regions };
  const batches: Claim[][] = [];
  let current: Claim[] = [];
  let skipped = 0;
  let overCap = 0;
  let total = 0;
  // Measured as the batch is sent, seeded claims included.
  const seeded = (real: Claim[]): BuiltClaims => built(seedInto(real, batchRng(real.map(claimSeed)), ctx));
  const fits = (batch: Claim[]) =>
    estimateTokens(seeded(batch).payload) <= maxIn && predictT3Output(batch.length + SEEDED_MAX) <= maxOut;
  for (const c of ordered) {
    // Past the last batch every remaining finding is over the cap: counted, never silently dropped.
    if (batches.length >= FINDING_CLAIM_BATCHES) {
      overCap++;
      continue;
    }
    const cited = c.finding.evidence
      .flatMap((e) => {
        const p = evidence.get(e.ref);
        return p === undefined ? [] : [withAbsentLeaves(p, e.fields, records.get(e.ref))];
      })
      .slice(0, FINDING_CLAIM_EVIDENCE);
    if (cited.length === 0) {
      skipped++;
      continue;
    }
    if (total >= FINDING_CLAIMS_MAX) {
      overCap++;
      continue;
    }
    const { text, keys } = findingClaim(c.projection);
    const claim: Claim = {
      claim_id: "c-00",
      text,
      evidence: cited,
      source: { kind: "finding", fid: c.finding.finding_id },
      rule: c.finding.rule_id,
      facts: keys,
      scope: { cited: c.finding.evidence.length, shown: cited.length },
    };
    // A claim too large for a batch of its own is skipped, never sent oversize.
    if (!fits([claim])) {
      skipped++;
      continue;
    }
    if (current.length > 0 && !fits([...current, claim])) {
      batches.push(current);
      current = [];
      if (batches.length >= FINDING_CLAIM_BATCHES) {
        overCap++;
        continue;
      }
    }
    current.push(claim);
    total++;
  }
  if (current.length > 0 && batches.length < FINDING_CLAIM_BATCHES) batches.push(current);
  return { batches: batches.map(seeded), skipped, over_cap: overCap };
}

// One batch of finding claims cut in two, each half re-seeded from its own members and re-numbered, for the single
// retry a truncated answer gets.
export function halveFindingClaims(
  batch: BuiltClaims,
  evidence: ReadonlyMap<string, EvidenceProjection>,
  regions: readonly string[],
): [BuiltClaims, BuiltClaims] | null {
  const real = batch.claims.filter((c) => c.source.kind === "finding");
  if (real.length < 2) return null;
  const ctx: VerifyContext = { evidence, by_handle: new Map(), rng: () => 0, regions };
  const cut = Math.ceil(real.length / 2);
  const make = (half: readonly Claim[]): BuiltClaims => {
    const claims = half.map((c) => ({ ...c, claim_id: "c-00" }));
    return built(
      seedInto(claims, batchRng(claims.map((c) => (c.source.kind === "finding" ? c.source.fid : c.text))), ctx),
    );
  };
  return [make(real.slice(0, cut)), make(real.slice(cut))];
}

export interface FindingVerdict {
  verdict: Verdict;
  reason: string;
  ev: string;
}

export type FindingVerifyResult =
  | { ok: true; verdicts: Map<string, FindingVerdict>; seeded_false: number; refuted: number }
  | { ok: false; reason: "LLM_VERIFIER_FAIL"; seeded_false: number; refuted: number; accepted_false: string[] };

// Every finding claim gets its verdict, reason and deciding record; a seeded claim marked `supported` discards the
// batch, because a verifier that accepts a flipped fact has not read the evidence.
export function applyFindingVerdicts(claims: readonly Claim[], t3: T3Output): FindingVerifyResult {
  const byId = new Map(t3.verdicts.map((v) => [v.claim_id, v]));
  const verdicts = new Map<string, FindingVerdict>();
  const acceptedFalse: string[] = [];
  let seededFalse = 0;
  let refuted = 0;
  for (const c of claims) {
    const v = byId.get(c.claim_id);
    if (c.source.kind === "seeded") {
      seededFalse++;
      if (v?.verdict === "supported") acceptedFalse.push(c.claim_id);
      else refuted++;
      continue;
    }
    if (c.source.kind !== "finding" || v === undefined) continue;
    verdicts.set(c.source.fid, { verdict: v.verdict, reason: v.reason, ev: v.deciding_evidence_id });
  }
  if (acceptedFalse.length > 0) {
    return {
      ok: false,
      reason: "LLM_VERIFIER_FAIL",
      seeded_false: seededFalse,
      refuted,
      accepted_false: acceptedFalse,
    };
  }
  return { ok: true, verdicts, seeded_false: seededFalse, refuted };
}

export interface SupportedClaim {
  text: string;
  ev: string[];
  source: ClaimSource;
}

export type VerifyResult =
  | {
      ok: true;
      supported: SupportedClaim[];
      distribution: Record<Verdict, number>;
      seeded_false: number;
      refuted: number;
    }
  | { ok: false; reason: "LLM_VERIFIER_FAIL"; seeded_false: number; refuted: number; accepted_false: string[] };

// Verdicts applied. Missing verdicts count as unsupported; seeded claims must all be refuted.
export function applyVerdicts(
  claims: readonly Claim[],
  t3: T3Output,
  cited: ReadonlyMap<string, readonly string[]>,
): VerifyResult {
  const byId = new Map(t3.verdicts.map((v) => [v.claim_id, v]));
  const distribution: Record<Verdict, number> = { supported: 0, unsupported: 0, contradicted: 0 };
  const supported: SupportedClaim[] = [];
  const acceptedFalse: string[] = [];
  let seededFalse = 0;
  let refuted = 0;
  for (const c of claims) {
    const verdict = byId.get(c.claim_id)?.verdict ?? "unsupported";
    distribution[verdict]++;
    if (c.source.kind === "seeded") {
      seededFalse++;
      if (verdict === "supported") acceptedFalse.push(c.claim_id);
      else refuted++;
      continue;
    }
    if (verdict === "supported") {
      const ev = cited.get(c.claim_id) ?? c.evidence.map((e) => e.ref);
      supported.push({ text: c.text, ev: [...ev].slice(0, 6), source: c.source });
    }
  }
  if (acceptedFalse.length > 0) {
    return {
      ok: false,
      reason: "LLM_VERIFIER_FAIL",
      seeded_false: seededFalse,
      refuted,
      accepted_false: acceptedFalse,
    };
  }
  return { ok: true, supported, distribution, seeded_false: seededFalse, refuted };
}
