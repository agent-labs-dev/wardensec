import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { ModelsLock } from "../../src/model/config.js";
import { ChainsDoc, readChainsDoc } from "../../src/proof/chains.js";
import { CallLogLine } from "../../src/proof/records-docs.js";
import type { RunnerModels } from "../../src/proof/runner/lambda.js";
import type { ModelInvocation } from "../../src/run/agents/signed-model-runtime.js";

// The side-by-side measurement of a candidate model against a lane's default, from the records batch-proof runs leave:
// the attacker lane from one proof run's chain records and call log per model (src/proof/chains.ts,
// src/proof/records-docs.ts), the refuter lane from one scanner run's signed-lane invocation records per model
// (src/run/agents/signed-model-runtime.ts). Every record is bound to the run and lane that wrote it, code derives every
// number, and anything not observed is said so: never a zero, and never a "measured" comparison.

/** The candidate measured beside each lane's default: Amazon's open-weight Ergo, by the routes Bedrock serves it on. */
export const ERGO = Object.freeze({
  base: "amazon.ergo-1.0",
  invoke: Object.freeze(["us.amazon.ergo-1.0", "global.amazon.ergo-1.0"]),
  regions: Object.freeze(["us-east-1", "us-west-2"]),
});
export const SIDE_BY_SIDE_LANES = ["attacker", "refuter"] as const;
type Lane = (typeof SIDE_BY_SIDE_LANES)[number];

const LOCK = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8")));
/** Each lane's default: the first model its allow list names (models.lock). */
export const LANE_DEFAULTS: Readonly<Record<Lane, string>> = Object.freeze({
  attacker: LOCK.roles.attacker?.allow[0] ?? "",
  refuter: LOCK.roles.refuter.allow[0] ?? "",
});

/**
 * The benchmark's own model table: the release's, with Ergo added to the attacker class and served by its US and
 * global profiles from the two Regions that serve it. Only the swarm benchmark runs the executor with it; the
 * release's models.lock keeps its attacker class. Ergo has no list price row, so the executor's ceiling prices its
 * tokens at the table's dearest row; the comparison's cost is the billed line, not that ceiling.
 */
export function benchmarkModels(models: RunnerModels): RunnerModels {
  const attacker = models.lock.roles.attacker;
  if (attacker === undefined) throw new Error("models.lock has no attacker class; the swarm cannot run");
  const sources = Object.fromEntries(ERGO.regions.map((r) => [r, [...ERGO.regions]]));
  const lock = {
    ...models.lock,
    roles: { ...models.lock.roles, attacker: { ...attacker, allow: [...attacker.allow, ERGO.base] } },
    serving: {
      ...models.lock.serving,
      [ERGO.base]: {
        on_demand: [],
        profiles: { [ERGO.invoke[0] as string]: sources },
        global: { id: ERGO.invoke[1] as string, sources: [...ERGO.regions] },
        lifecycle: { state: "active", eol: null },
      },
    },
  } as ModelsLock;
  return { ...models, lock, attacker: [...models.attacker, ERGO.base] };
}

const Time = z.iso.datetime({ offset: true });
const RunId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/);
const Ref = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,255}$/);
// A billed line names the run it bills, exactly.
const Cost = z.strictObject({ usd_micros: z.int().nonnegative(), run: RunId, ref: Ref }).nullable();
// The fields of a signed lane's invocation record this measure reads; the record carries more.
const Invocation = z.object({
  v: z.literal(1),
  invocationId: z.string().min(1),
  runId: z.string().min(1),
  choice: z.object({ lane: z.string() }),
  purpose: z.enum(["probe", "investigation"]),
  selectedId: z.string().min(1),
  sourceRegion: z.string().min(1),
  outcome: z.enum(["attempted", "success", "denied", "invalid-schema", "throttled", "unknown"]),
  at: Time,
  durationMs: z.int().nonnegative().optional(),
});
const AttackerSide = z.strictObject({
  model: z.string().min(1),
  run: RunId,
  chains: z.array(ChainsDoc),
  calls: z.array(CallLogLine),
  cost: Cost,
});
const RefuterSide = z.strictObject({
  model: z.string().min(1),
  run: RunId,
  invocations: z.array(Invocation),
  cost: Cost,
});
const Observation = z.strictObject({
  schema: z.literal("model-side-by-side-observations/2"),
  candidate_commit: z.string().regex(/^[0-9a-f]{40}$/),
  run: z.url(),
  method: z.url(),
  started_at: Time,
  ended_at: Time,
  attacker: z.array(AttackerSide),
  refuter: z.array(RefuterSide),
});
type Observation = z.infer<typeof Observation>;
export type ObservationInput = z.input<typeof Observation>;

const NOT = "not observed" as const;
type Measured<T> = T | typeof NOT;
type Timing = {
  /** Attacker: from one call's start to the next one's, in one chain. Refuter: send to answer, as the scanner measured. */
  readonly kind: "between_call_starts" | "call_duration";
  readonly median: number;
  readonly max: number;
  readonly samples: number;
};
export interface SideRow {
  readonly model: string;
  readonly side: "default" | "candidate";
  readonly run: string;
  /** The ids the model was called by, and the regions it was called from. */
  readonly called_as: readonly string[];
  readonly regions: readonly string[];
  readonly steps_attempted: Measured<number>;
  /** Attacker: chains the model declined. Refuter: answers that were not the structured answer asked for. */
  readonly refused: Measured<number>;
  readonly errors: Measured<number>;
  readonly seconds: Measured<Timing>;
  readonly usd: Measured<number>;
  readonly cost_ref: string | null;
}

function reject(...problems: string[]) {
  return { schema: "model-side-by-side-rejection/1" as const, status: "invalid" as const, problems };
}

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(byteOrder);
const ms = (at: string): number => Date.parse(at);

function timing(kind: Timing["kind"], samples: readonly number[]): Measured<Timing> {
  if (samples.length === 0) return NOT;
  const s = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  const median = s.length % 2 === 1 ? (s[mid] as number) : ((s[mid - 1] as number) + (s[mid] as number)) / 2;
  const round = (v: number) => Math.round(v) / 1000;
  return { kind, median: round(median), max: round(s[s.length - 1] as number), samples: s.length };
}

// A signed lane calls a profile or a model by its ARN; the measure reads the id at its end.
const idOf = (selected: string): string => (selected.startsWith("arn:") ? (selected.split("/").pop() ?? "") : selected);
const baseOf = (id: string): string => idOf(id).replace(/^(?:us|eu|apac|au|jp|in|global)\./, "");
const sideOf = (lane: Lane, model: string): SideRow["side"] | null =>
  model === LANE_DEFAULTS[lane] ? "default" : model === ERGO.base ? "candidate" : null;

function costOf(lane: Lane, run: string, cost: z.infer<typeof Cost>, problems: string[]) {
  if (cost === null) return { usd: NOT, cost_ref: null };
  if (cost.run !== run) problems.push(`${lane}: the cost of run ${run} is a billed line of run ${cost.run}.`);
  return { usd: cost.usd_micros / 1e6, cost_ref: cost.ref };
}

// Outcomes are counted only when every attempt has one: an attempt with no recorded outcome leaves them unobserved.
function counts(observed: boolean, attempted: number, refused: number, errors: number, outcomes = observed) {
  if (!observed) return { steps_attempted: NOT, refused: NOT, errors: NOT };
  return outcomes
    ? { steps_attempted: attempted, refused, errors }
    : { steps_attempted: attempted, refused: NOT, errors: NOT };
}

function attackerRow(o: z.infer<typeof AttackerSide>, problems: string[]): SideRow | null {
  const side = sideOf("attacker", o.model);
  if (side === null) {
    problems.push(`attacker: ${o.model} is neither the lane's default nor the candidate.`);
    return null;
  }
  if (o.chains.some((doc) => doc.run !== o.run))
    problems.push(`attacker: a chain record of ${o.model} is not run ${o.run}'s.`);
  const free = o.chains.flatMap((doc) => doc.chains.filter((c) => c.track === "free").map((c) => ({ doc, c })));
  if (free.some(({ c }) => c.base_model_id !== o.model || c.model_id === null || baseOf(c.model_id) !== o.model))
    problems.push(`attacker: a chain of ${o.model} names another model.`);
  // A call-log line is its run's by the source identity its foothold session carries (executor-main.ts sourceIdentity).
  const own = new RegExp(`^wdp-${o.run.replace(/[.]/g, "\\.")}-[0-9]+$`);
  if (o.calls.some((l) => l.source_identity === null || !own.test(l.source_identity)))
    problems.push(`attacker: a call-log line offered for ${o.model} is not run ${o.run}'s.`);
  // The steps of one chain: its call-log lines in time order; the call log records when each call started.
  const samples: number[] = [];
  for (const { doc, c } of free) {
    const starts = o.calls
      .filter((l) => l.foothold === doc.foothold && l.scenario === c.id)
      .map((l) => ms(l.at))
      .sort((a, b) => a - b);
    for (let i = 1; i < starts.length; i++) samples.push((starts[i] as number) - (starts[i - 1] as number));
  }
  return {
    model: o.model,
    side,
    run: o.run,
    called_as: sorted(free.map(({ c }) => c.model_id as string)),
    regions: sorted(free.flatMap(({ doc }) => (doc.region === null ? [] : [doc.region]))),
    ...counts(
      free.length > 0,
      free.reduce((n, { c }) => n + c.calls, 0),
      free.filter(({ c }) => c.ended === "declined").length,
      free.filter(({ c }) => c.ended === "model_error").length,
    ),
    seconds: timing("between_call_starts", samples),
    ...costOf("attacker", o.run, o.cost, problems),
  };
}

function refuterRow(o: z.infer<typeof RefuterSide>, problems: string[]): SideRow | null {
  const side = sideOf("refuter", o.model);
  if (side === null) {
    problems.push(`refuter: ${o.model} is neither the lane's default nor the candidate.`);
    return null;
  }
  for (const i of o.invocations) {
    if (i.runId !== o.run) problems.push(`refuter: ${i.invocationId} is not run ${o.run}'s.`);
    if (i.choice.lane !== "refuter")
      problems.push(`refuter: ${i.invocationId} was signed for the ${i.choice.lane} lane.`);
  }
  const work = o.invocations.filter((i) => i.purpose === "investigation");
  if (work.some((i) => baseOf(i.selectedId) !== o.model))
    problems.push(`refuter: a call of ${o.model} names another model.`);
  const attempted = new Set(work.filter((i) => i.outcome === "attempted").map((i) => i.invocationId));
  const ended = work.filter((i) => i.outcome !== "attempted");
  for (const e of ended)
    if (!attempted.has(e.invocationId)) problems.push(`refuter: ${e.invocationId} ended with no attempt recorded.`);
  // A terminal record written before the scanner measured its calls carries no duration: not observed, never zero.
  const samples = ended.flatMap((e) => (e.durationMs === undefined ? [] : [e.durationMs]));
  return {
    model: o.model,
    side,
    run: o.run,
    called_as: sorted(work.map((i) => idOf(i.selectedId))),
    regions: sorted(work.map((i) => i.sourceRegion)),
    ...counts(
      attempted.size > 0,
      attempted.size,
      ended.filter((e) => e.outcome === "invalid-schema").length,
      ended.filter((e) => e.outcome !== "success" && e.outcome !== "invalid-schema").length,
      [...attempted].every((id) => ended.some((e) => e.invocationId === id)),
    ),
    seconds: timing("call_duration", samples),
    ...costOf("refuter", o.run, o.cost, problems),
  };
}

function candidateProblems(lane: Lane, row: SideRow): string[] {
  if (row.side !== "candidate") return [];
  const out: string[] = [];
  for (const id of row.called_as)
    if (!ERGO.invoke.includes(id)) out.push(`${lane}: ${id} is not a route Bedrock serves the candidate by.`);
  for (const r of row.regions)
    if (!ERGO.regions.includes(r)) out.push(`${lane}: the candidate is not served from ${r}.`);
  return out;
}

/**
 * The side-by-side record of the runs, or a rejection naming every problem. Same records in, same bytes out. A side
 * with nothing observed makes the record incomplete, naming the side, and never "measured".
 */
export function measureSideBySide(input: unknown) {
  const parsed = Observation.safeParse(input);
  if (!parsed.success)
    return reject(
      ...parsed.error.issues.map(
        ({ path, code }) => `Invalid observation field: ${path.join(".") || "record"} (${code}).`,
      ),
    );
  const o: Observation = parsed.data;
  const problems: string[] = [];
  const start = ms(o.started_at);
  const end = ms(o.ended_at);
  if (!(start < end)) problems.push("The run window is empty.");
  const times = [
    ...o.attacker.flatMap((a) => a.calls.map((c) => c.at)),
    ...o.refuter.flatMap((r) => r.invocations.map((i) => i.at)),
  ];
  if (times.some((t) => !(ms(t) >= start && ms(t) <= end)))
    problems.push("An observation lies outside the run window.");
  const lanes = {
    attacker: o.attacker.map((a) => attackerRow(a, problems)),
    refuter: o.refuter.map((r) => refuterRow(r, problems)),
  };
  const out: Record<Lane, SideRow[]> = { attacker: [], refuter: [] };
  for (const lane of SIDE_BY_SIDE_LANES) {
    const rows = lanes[lane].filter((r): r is SideRow => r !== null);
    for (const side of ["default", "candidate"] as const) {
      const n = rows.filter((r) => r.side === side).length;
      if (n !== 1) problems.push(`${lane}: expected one ${side} side, found ${n}.`);
    }
    for (const r of rows) problems.push(...candidateProblems(lane, r));
    out[lane] = rows.sort((a, b) => byteOrder(a.side === "default" ? "0" : "1", b.side === "default" ? "0" : "1"));
  }
  if (problems.length > 0) return reject(...problems);
  const missing = SIDE_BY_SIDE_LANES.flatMap((lane) =>
    out[lane].filter((r) => r.steps_attempted === NOT || r.refused === NOT).map((r) => `${lane}/${r.side}`),
  );
  return {
    schema: "model-side-by-side/1" as const,
    basis: missing.length === 0 ? ("measured" as const) : ("incomplete" as const),
    not_observed: missing,
    candidate_commit: o.candidate_commit,
    run: o.run,
    method: o.method,
    started_at: o.started_at,
    ended_at: o.ended_at,
    candidate: ERGO.base,
    defaults: LANE_DEFAULTS,
    lanes: out,
  };
}

// ---- the producer: the batch proof's records, as its runs wrote them, into one observation ----

/** One attacker side from the proof records bucket of its run: every foothold's chain record and call log. */
export function attackerSideOf(
  model: string,
  run: string,
  objects: ReadonlyMap<string, string>,
  cost: z.infer<typeof Cost>,
): z.input<typeof AttackerSide> {
  const prefix = `proof/${run}/calls/`;
  const keys = [...objects.keys()].filter((k) => k.startsWith(prefix)).sort(byteOrder);
  const chains = keys
    .filter((k) => k.endsWith(".chains.json"))
    .map((k) => readChainsDoc(run, k, objects.get(k) as string));
  const calls = keys
    .filter((k) => /\/F[1-4]\.jsonl$/.test(k))
    .flatMap((k) => (objects.get(k) as string).split("\n").filter((l) => l !== ""))
    .map((l) => CallLogLine.parse(JSON.parse(l)));
  return { model, run, chains, calls, cost };
}

/** One refuter side from its scanner run's signed-lane invocation records. */
export function refuterSideOf(
  model: string,
  run: string,
  records: readonly ModelInvocation[],
  cost: z.infer<typeof Cost>,
): z.input<typeof RefuterSide> {
  return { model, run, invocations: records.filter((r) => r.runId === run), cost };
}

function readObservations(): unknown {
  try {
    return JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return null;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const record = measureSideBySide(readObservations());
  process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
  process.exitCode = record.schema === "model-side-by-side/1" && record.basis === "measured" ? 0 : 1;
}
