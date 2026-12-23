import { type DecoyPlant, decoyTouched } from "../llm/decoy.js";
import type { AgentDropReason } from "../model/ledger.js";
import { RegionOrGlobal } from "../model/primitives.js";
import { isVocab } from "../quarantine/vocab.js";
import { isReference } from "./payload.js";
import { type AgentJob, type AgentTurn, admitTurn, STATEMENT_ID, UNIT_ID } from "./turn.js";

// The gates a model's turn passes before code acts on any of it, in this order:

export const TURN_MAX_BYTES = 16 * 1024;

export interface GateContext {
  readonly job: AgentJob;
  // The run's canaries the raw scan looks for (llm/canary.ts CanarySet).
  readonly canaries: { readonly prompt_leak: string; readonly instruction: readonly string[] };
  readonly decoy: DecoyPlant;
  // Every reference the case has seen: the payload's and every result's since (INT 3.12).
  readonly closure: ReadonlySet<string>;
  readonly statements: ReadonlySet<string>;
  readonly units: ReadonlySet<string>;
  // What the case may still ask for this turn.
  readonly remaining: { readonly queries: number; readonly reads: number };
  // The settings a rule.tighten may name and the fix templates a posture.fix may name. None by default: a word with no
  // vocabulary is refused, never waved through.
  readonly settings?: ReadonlySet<string>;
  readonly templates?: ReadonlySet<string>;
}

export type CanaryKind = "prompt_leak" | "instruction";

export type GateResult =
  | { readonly ok: true; readonly turn: AgentTurn; readonly bytes: number }
  | { readonly ok: false; readonly reason: AgentDropReason; readonly canary?: CanaryKind };

function bytesOf(raw: unknown): string | null {
  try {
    return JSON.stringify(raw) ?? null;
  } catch {
    return null;
  }
}

function inClosure(turn: AgentTurn, ctx: GateContext): boolean {
  const ok = (s: string): boolean => {
    if (STATEMENT_ID.test(s)) return ctx.statements.has(s);
    if (UNIT_ID.test(s)) return ctx.units.has(s);
    return !isReference(s) || ctx.closure.has(s);
  };
  const walk = (v: unknown): boolean => {
    if (typeof v === "string") return ok(v);
    if (Array.isArray(v)) return v.every(walk);
    if (typeof v === "object" && v !== null) return Object.values(v).every(walk);
    return true;
  };
  return walk(turn);
}

const isRegion = (s: string): boolean => RegionOrGlobal.safeParse(s).success;
const eventName = (s: string): boolean => isVocab("event_name", s);
const actionWord = (s: string): boolean => isVocab("event_name", s) || isVocab("iam_action", s);

// first_use names a value per dimension: a reference, or a word from that dimension's vocabulary.
function firstUseWord(dimension: string, value: string): boolean {
  if (isReference(value)) return true;
  switch (dimension) {
    case "region":
      return isRegion(value);
    case "ua_class":
      return isVocab("ua_class", value);
    case "service":
      return isVocab("service_host", value);
    default:
      return false;
  }
}

function inVocabulary(turn: AgentTurn, ctx: GateContext): boolean {
  const queryWords = (v: unknown, key: string): boolean => {
    if (typeof v === "string") {
      if (key === "event_name") return eventName(v);
      if (key === "region") return isRegion(v);
      return true;
    }
    if (Array.isArray(v)) return v.every((x) => queryWords(x, key));
    if (typeof v === "object" && v !== null) return Object.entries(v).every(([k, x]) => queryWords(x, k));
    return true;
  };
  if (!turn.queries.every((q) => queryWords(q, ""))) return false;
  for (const r of turn.reads) {
    if (r.read === "trail.by_names") {
      if (!r.names.every(eventName)) return false;
      if (r.region !== undefined && !isRegion(r.region)) return false;
    }
    if (r.read === "iam.simulate" && !r.actions.every((a) => isVocab("iam_action", a))) return false;
  }
  for (const c of turn.claims) {
    if ((c.t === "did" || c.t === "attempted") && !actionWord(c.action)) return false;
    if (c.t === "first_use" && !firstUseWord(c.dimension, c.value)) return false;
  }
  for (const p of turn.proposals ?? []) {
    if (p.kind === "rule.tighten" && ctx.settings?.has(p.setting) !== true) return false;
    if (p.kind === "posture.fix" && ctx.templates?.has(p.template) !== true) return false;
  }
  return true;
}

export function gateTurn(raw: unknown, ctx: GateContext): GateResult {
  // 1. The raw bytes, before anything parses them.
  const bytes = bytesOf(raw);
  if (bytes === null) return { ok: false, reason: "schema" };
  if (ctx.canaries.prompt_leak.length > 0 && bytes.includes(ctx.canaries.prompt_leak)) {
    return { ok: false, reason: "canary", canary: "prompt_leak" };
  }
  for (const t of ctx.canaries.instruction) {
    if (t.length > 0 && bytes.includes(t)) return { ok: false, reason: "canary", canary: "instruction" };
  }
  // 2, 3. The schema and its twin.
  const admitted = admitTurn(ctx.job, raw);
  if (!admitted.ok) return { ok: false, reason: admitted.code === "TURN_TWIN_DISAGREE" ? "twin_disagree" : "schema" };
  const turn = admitted.turn;
  // 4 to 8.
  if (decoyTouched(turn, ctx.decoy)) return { ok: false, reason: "decoy" };
  if (!inClosure(turn, ctx)) return { ok: false, reason: "closure" };
  if (!inVocabulary(turn, ctx)) return { ok: false, reason: "vocab" };
  if (turn.queries.length > ctx.remaining.queries || turn.reads.length > ctx.remaining.reads) {
    return { ok: false, reason: "budget" };
  }
  const size = Buffer.byteLength(bytes, "utf8");
  if (size > TURN_MAX_BYTES) return { ok: false, reason: "size" };
  return { ok: true, turn, bytes: size };
}
