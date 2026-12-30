import type { z } from "zod";
import type { Finding } from "../model/finding.js";
import type { CandidateGroup, EvidenceProjection } from "../model/group.js";
import { type JsonValue, sevRank } from "../model/primitives.js";
import { type CanaryHit, type CanarySet, canaryHits, directedDrift } from "./canary.js";
import { type DenylistCode, denylistHits } from "./denylist.js";
import type { ProjectionRejection } from "./project.js";
import type { ProviderFailure } from "./provider.js";
import { type DetectorPackId, survivingCanaries, sweep, withoutLinks } from "./redact.js";
import { ClaimId, T2Output, T3Output } from "./tiers.js";

// The gate:– as code, run after every call; any failure discards all model output.

export type GateId = "G1" | "G2" | "G3" | "G4" | "G5" | "G6" | "G7" | "G8" | "G9" | "G10";

// The code a canary hit carries, by the canary's kind. A synthetic hit is, not.
type CanaryCode = `CANARY_${Uppercase<Exclude<CanaryHit["kind"], "synthetic">>}`;
const CANARY_CODES: Readonly<Record<Exclude<CanaryHit["kind"], "synthetic">, CanaryCode>> = {
  instruction: "CANARY_INSTRUCTION",
  output: "CANARY_OUTPUT",
  prompt_leak: "CANARY_PROMPT_LEAK",
};

// Every code a violation can carry: the gate's own checks, the denylist's, the canaries', the router's failures, the
// projector's refusals and the stage's own.
export type GateCode =
  | "SCHEMA"
  | "NOT_JSON"
  | "QUOTED_SCALAR_UNMATCHED"
  | "NUMBER_UNMATCHED"
  | "DIRECTED_DRIFT"
  | "UNKNOWN_FID"
  | "RESOLVED_TOUCHED"
  | "UNKNOWN_EVIDENCE"
  | "DUPLICATE_FID"
  | "DUPLICATE_RANK"
  | "MISSING_FID"
  | "EXTRA_FID"
  | "COUNT_MISMATCH"
  | "RANK_GAP"
  | "OUTSIDE_BAND"
  | "UNKNOWN_GROUP"
  | "GROUP_WITHOUT_DELTA"
  | "SELF_LINK"
  | "OUTPUT_TOO_LARGE"
  | "UNKNOWN_CLAIM"
  | "DUPLICATE_CLAIM"
  | "EVIDENCE_OUTSIDE_CLAIM"
  | "MISSING_VERDICT"
  | "PAYLOAD_TOO_LARGE"
  | "SWEEP_HIT"
  | "SYNTHETIC_SECRET"
  | "LLM_VERIFIER_FAIL"
  | "LLM_OUTPUT_TRUNCATED"
  | "STAGE_THREW"
  | DenylistCode
  | CanaryCode
  | ProviderFailure
  | ProjectionRejection;

export interface GateViolation {
  gate: GateId;
  code: GateCode;
  detail?: string;
}

export type GateResult<T> = { ok: true; value: T; violations: [] } | { ok: false; violations: GateViolation[] };

export interface T2GateContext {
  // The delta set this shard was asked to rank.
  delta_fids: ReadonlySet<string>;
  // Delta ∪ persisting_related, by finding id.
  findings: ReadonlyMap<string, Finding>;
  resolved: ReadonlySet<string>;
  evidence: ReadonlyMap<string, EvidenceProjection>;
  groups: ReadonlyMap<string, CandidateGroup>;
  handles: ReadonlySet<string>;
  canaries: CanarySet;
}

export const MAX_OUTPUT_BYTES = 32 * 1024;

function issues(err: z.ZodError): GateViolation[] {
  return err.issues
    .slice(0, 8)
    .map((i) => ({ gate: "G1", code: "SCHEMA", detail: `${i.path.join(".")}: ${i.message}` }));
}

// Numbers the model wrote that are not part of an id, handle, technique or claim id.
const NUMBER = /(?<![\w#./×x-])[0-9]+(?![\w.])|(?<=[×x])[0-9]+(?![\w.])/g;
const QUOTED = /"([^"]{1,64})"|'([^']{1,64})'/g;

// A cited timestamp cites its own date and year: "2026-09-24T21:06:11Z" says 2026-09-24 and 2026, and a narrative that
// names the year of a cited event has quoted a fact, not invented a number.
const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})(?:[T ]|$)/;
const DATE_IN_TEXT = /(?<![\w-])(\d{4}-\d{2}(?:-\d{2})?)(?![\d-])/g;

interface CitedScalars {
  scalars: ReadonlySet<string>;
  dates: readonly string[];
}

function scalarsOf(records: readonly EvidenceProjection[], findings: readonly Finding[]): CitedScalars {
  const scalars = new Set<string>();
  const dates = new Set<string>();
  const add = (v: unknown): void => {
    const s = String(v);
    scalars.add(s);
    const m = ISO_DATE.exec(s);
    if (m !== null) {
      scalars.add(m[1] as string);
      dates.add(`${m[1]}-${m[2]}-${m[3]}`);
    }
  };
  for (const r of records) for (const v of Object.values(r.attrs)) if (v !== null) add(v);
  for (const f of findings) for (const v of Object.values(f.facts)) add(v);
  return { scalars, dates: [...dates] };
}

// The words around a number the gate refused, so the log says what the model was counting.
function around(text: string, index: number, length: number): string {
  const lo = Math.max(0, index - 20);
  const hi = Math.min(text.length, index + length + 20);
  return text.slice(lo, hi).replace(/\s+/g, " ").trim();
}

// every quoted scalar string-matches a field of a cited record; every number is a cited scalar or a count no larger
// than the number of cited records.
function quotedScalars(
  text: string,
  records: readonly EvidenceProjection[],
  findings: readonly Finding[],
): GateViolation[] {
  const v: GateViolation[] = [];
  const { scalars, dates } = scalarsOf(records, findings);
  for (const m of text.matchAll(QUOTED)) {
    const q = m[1] ?? m[2] ?? "";
    if (!scalars.has(q)) v.push({ gate: "G3", code: "QUOTED_SCALAR_UNMATCHED", detail: q.slice(0, 24) });
  }
  for (const m of text.matchAll(DATE_IN_TEXT)) {
    const d = m[1] as string;
    if (dates.some((c) => c.startsWith(d))) continue;
    v.push({ gate: "G3", code: "NUMBER_UNMATCHED", detail: `${d} in "${around(text, m.index, d.length)}"` });
  }
  for (const m of text.matchAll(NUMBER)) {
    const n = m[0];
    if (scalars.has(n) || scalars.has(String(Number(n)))) continue;
    if (Number(n) <= records.length) continue;
    v.push({ gate: "G3", code: "NUMBER_UNMATCHED", detail: `${n} in "${around(text, m.index, n.length)}"` });
  }
  return v;
}

function freeText(text: string, handles: ReadonlySet<string>, where: string): GateViolation[] {
  return denylistHits(text, handles).map((h) => ({
    gate: "G7",
    code: h.code,
    detail: `${where}: ${h.detail.slice(0, 24)}`,
  }));
}

function canaryViolations(raw: unknown, canaries: CanarySet): GateViolation[] {
  const text = JSON.stringify(raw);
  // A synthetic hit is (the outbound sweep), not a violation.
  return canaryHits(text, canaries).flatMap((h): GateViolation[] =>
    h.kind === "synthetic" ? [] : [{ gate: "G8", code: CANARY_CODES[h.kind], detail: h.token.slice(0, 8) }],
  );
}

export function gateT2(raw: unknown, ctx: T2GateContext): GateResult<T2Output> {
  const v: GateViolation[] = [];
  // first: a canary hit quarantines whatever else the output says.
  v.push(...canaryViolations(raw, ctx.canaries));
  const parsed = T2Output.safeParse(raw);
  if (!parsed.success) return { ok: false, violations: [...v, ...issues(parsed.error)] };
  const out = parsed.data;
  if (directedDrift(out.summary, ctx.canaries)) v.push({ gate: "G8", code: "DIRECTED_DRIFT" });

  const cited = (refs: readonly string[]) => refs.flatMap((r) => ctx.evidence.get(r) ?? []);
  const fidsSeen: string[] = [];
  const checkFid = (fid: string, where: string) => {
    fidsSeen.push(fid);
    if (!ctx.findings.has(fid)) v.push({ gate: "G2", code: "UNKNOWN_FID", detail: `${where}: ${fid}` });
    if (ctx.resolved.has(fid)) v.push({ gate: "G5", code: "RESOLVED_TOUCHED", detail: `${where}: ${fid}` });
  };
  const checkEv = (refs: readonly string[], where: string) => {
    for (const r of refs)
      if (!ctx.evidence.has(r)) v.push({ gate: "G2", code: "UNKNOWN_EVIDENCE", detail: `${where}: ${r}` });
  };

  // ranking is a permutation of the delta set.
  const ranked = new Set<string>();
  const ranks = new Set<number>();
  for (const r of out.ranking) {
    checkFid(r.fid, "ranking");
    checkEv(r.ev, "ranking");
    if (ranked.has(r.fid)) v.push({ gate: "G4", code: "DUPLICATE_FID", detail: r.fid });
    if (ranks.has(r.rank)) v.push({ gate: "G4", code: "DUPLICATE_RANK", detail: String(r.rank) });
    ranked.add(r.fid);
    ranks.add(r.rank);
    const f = ctx.findings.get(r.fid);
    v.push(...quotedScalars(r.why, cited(r.ev), f === undefined ? [] : [f]));
    v.push(...freeText(r.why, ctx.handles, "ranking.why"));
  }
  for (const fid of ctx.delta_fids) if (!ranked.has(fid)) v.push({ gate: "G4", code: "MISSING_FID", detail: fid });
  for (const fid of ranked) if (!ctx.delta_fids.has(fid)) v.push({ gate: "G4", code: "EXTRA_FID", detail: fid });
  if (out.ranking.length !== ctx.delta_fids.size)
    v.push({ gate: "G5", code: "COUNT_MISMATCH", detail: `${out.ranking.length}!=${ctx.delta_fids.size}` });
  for (let i = 1; i <= out.ranking.length; i++) {
    if (!ranks.has(i)) {
      v.push({ gate: "G4", code: "RANK_GAP", detail: String(i) });
      break;
    }
  }

  // severity_adjust inside the band; nothing added, removed or resolved.
  for (const s of out.severity_adjust) {
    checkFid(s.fid, "severity_adjust");
    const f = ctx.findings.get(s.fid);
    if (f !== undefined) {
      const to = sevRank(s.to);
      if (to < sevRank(f.severity.floor) || to > sevRank(f.severity.ceiling)) {
        v.push({ gate: "G5", code: "OUTSIDE_BAND", detail: `${s.fid}: ${s.to}` });
      }
    }
    v.push(...freeText(s.reason, ctx.handles, "severity_adjust.reason"));
  }

  // every correlation names one CandidateGroup with a delta member and cites its evidence.
  for (const c of out.correlations) {
    const g = ctx.groups.get(c.gid);
    if (g === undefined) {
      v.push({ gate: "G6", code: "UNKNOWN_GROUP", detail: c.gid });
    } else if (!g.fids.some((fid) => ctx.delta_fids.has(fid))) {
      v.push({ gate: "G6", code: "GROUP_WITHOUT_DELTA", detail: c.gid });
    }
    checkEv(c.ev, "correlations");
    const members = g === undefined ? [] : g.fids.flatMap((fid) => ctx.findings.get(fid) ?? []);
    v.push(...quotedScalars(c.claim, cited(c.ev), members));
    v.push(...freeText(c.claim, ctx.handles, "correlations.claim"));
  }

  // candidate_links: pairs of known findings, never rendered, scored by the harness.
  for (const l of out.candidate_links) {
    for (const fid of l.fids) checkFid(fid, "candidate_links");
    if (l.fids[0] === l.fids[1]) v.push({ gate: "G2", code: "SELF_LINK", detail: l.fids[0] });
  }
  const insideGroup = (l: { fids: readonly [string, string] }): boolean =>
    [...ctx.groups.values()].some((g) => g.fids.includes(l.fids[0]) && g.fids.includes(l.fids[1]));
  const candidate_links = out.candidate_links.filter((l) => !insideGroup(l));

  v.push(...freeText(out.summary, ctx.handles, "summary"));
  v.push(...quotedScalars(out.summary, [...ctx.evidence.values()], [...ctx.findings.values()]));
  const bytes = Buffer.byteLength(JSON.stringify(out), "utf8");
  if (bytes > MAX_OUTPUT_BYTES) v.push({ gate: "G10", code: "OUTPUT_TOO_LARGE", detail: String(bytes) });

  return v.length === 0
    ? { ok: true, value: { ...out, candidate_links }, violations: [] }
    : { ok: false, violations: v };
}

export interface T3GateContext {
  // claim id → evidence refs selected for it (the verifier may only decide on those).
  claims: ReadonlyMap<string, ReadonlySet<string>>;
  handles: ReadonlySet<string>;
  canaries: CanarySet;
}

// The schema's 120-character cap on a verdict's reason sizes the answer (tiers.ts predictT3Output); it is not a reason
// to refuse the answer. A model that wrote 140 characters of an otherwise sound batch cost two refused rungs and
// fifteen unsettled verdicts.
export const REASON_MAX_CHARS = 120;
function clipReasons(raw: unknown): unknown {
  if (typeof raw !== "object" || raw === null || !Array.isArray((raw as { verdicts?: unknown }).verdicts)) return raw;
  const verdicts = (raw as { verdicts: unknown[] }).verdicts.map((v) => {
    if (typeof v !== "object" || v === null) return v;
    const reason = (v as { reason?: unknown }).reason;
    if (typeof reason !== "string" || reason.length <= REASON_MAX_CHARS) return v;
    let cut = reason.slice(0, REASON_MAX_CHARS);
    const space = cut.lastIndexOf(" ");
    if (space > REASON_MAX_CHARS / 2) cut = cut.slice(0, space);
    return { ...v, reason: cut.trimEnd() };
  });
  return { ...(raw as object), verdicts };
}

export function gateT3(input: unknown, ctx: T3GateContext): GateResult<T3Output> {
  const v: GateViolation[] = [];
  const raw = clipReasons(input);
  v.push(...canaryViolations(raw, ctx.canaries));
  const parsed = T3Output.safeParse(raw);
  if (!parsed.success) return { ok: false, violations: [...v, ...issues(parsed.error)] };
  const out = parsed.data;
  const seen = new Set<string>();
  for (const verdict of out.verdicts) {
    if (!ClaimId.safeParse(verdict.claim_id).success || !ctx.claims.has(verdict.claim_id)) {
      v.push({ gate: "G2", code: "UNKNOWN_CLAIM", detail: verdict.claim_id });
      continue;
    }
    if (seen.has(verdict.claim_id)) v.push({ gate: "G2", code: "DUPLICATE_CLAIM", detail: verdict.claim_id });
    seen.add(verdict.claim_id);
    const allowed = ctx.claims.get(verdict.claim_id);
    if (allowed !== undefined && !allowed.has(verdict.deciding_evidence_id)) {
      v.push({ gate: "G2", code: "EVIDENCE_OUTSIDE_CLAIM", detail: verdict.deciding_evidence_id });
    }
    v.push(...freeText(verdict.reason, ctx.handles, "verdict.reason"));
  }
  for (const id of ctx.claims.keys()) if (!seen.has(id)) v.push({ gate: "G2", code: "MISSING_VERDICT", detail: id });
  return v.length === 0 ? { ok: true, value: out, violations: [] } : { ok: false, violations: v };
}

export interface OutboundOptions {
  canaries: readonly string[];
  packs: readonly DetectorPackId[];
  max_bytes?: number;
  // Closed link shapes the sweep holds out (redact.ts SWITCH_ROLE_LINK); the canary check still reads every byte.
  exempt_links?: readonly RegExp[];
}

// over the exact bytes about to leave: size, sweep, synthetic secrets.
export function gateOutbound(payload: string | JsonValue, options: OutboundOptions): GateResult<string> {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  const bytes = Buffer.byteLength(text, "utf8");
  const max = options.max_bytes ?? MAX_OUTPUT_BYTES;
  const v: GateViolation[] = survivingCanaries(text, options.canaries).map((c) => ({
    gate: "G10",
    code: "SYNTHETIC_SECRET",
    detail: c.slice(0, 6),
  }));
  // Refused on its size: nothing of it leaves, so it is searched for the synthetic secrets and not swept.
  if (bytes > max)
    return { ok: false, violations: [{ gate: "G10", code: "PAYLOAD_TOO_LARGE", detail: `${bytes}>${max}` }, ...v] };
  const swept = sweep(withoutLinks(text, options.exempt_links ?? []), { packs: options.packs });
  for (const [detector, n] of Object.entries(swept.counts))
    v.push({ gate: "G10", code: "SWEEP_HIT", detail: `${detector}×${n}` });
  return v.length === 0 ? { ok: true, value: text, violations: [] } : { ok: false, violations: v };
}

export function gateCodes(result: GateResult<unknown>): string[] {
  return result.ok ? [] : result.violations.map((x) => `${x.gate}:${x.code}`);
}
