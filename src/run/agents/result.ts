import { z } from "zod";
import { CUSTOM_SLICE_USD, VULN_SLICE_USD } from "../../agent/ceilings.js";
import { HUNT_WINDOW_MS, NO_PREVIOUS_STEP, type PreviousStep } from "../../agent/jobs/schedule.js";
import type { AgentMemory } from "../../model/agent-memory.js";
import { AgentsAddendum, AgentsResult } from "../../model/agents-result.js";
import { DEFAULT_AGENT_CEILINGS } from "../../model/config.js";
import type { AgentsBlock, IntelBlock } from "../../model/ledger.js";
import { CANARY_HITS_MAX } from "../../model/ledger.js";
import { stateKeys } from "../../model/manifest.js";
import { RunId, sha256Hex, Token } from "../../model/primitives.js";
import type { KeyedHasher } from "../../normalise/handles.js";
import type { SelfSignal } from "../../rules/types.js";
import { canonicalJson } from "../../state/chain.js";
import type { StateStore } from "../../state/index.js";
import { type LedgerWindow, ulidTimeMs } from "../../state/ledger.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../gate.js";
import { scanReadPass } from "../scan-read.js";

// The agents step's own record, and how the next run chains it (src/model/agents-result.ts).

export type PriorAgents =
  | { readonly kind: "none" }
  | { readonly kind: "ok"; readonly result: AgentsResult }
  | { readonly kind: "unread"; readonly run_id: RunId };

const MAC_DOMAIN = "wardensec-agents-result\u0000";

type Body = Omit<AgentsResult, "mac">;

export function macOf(body: Body, keyed: KeyedHasher): string {
  return keyed(`${MAC_DOMAIN}${sha256Hex(canonicalJson(body))}`);
}

export function sealResult(body: Body, keyed: KeyedHasher): AgentsResult {
  return AgentsResult.parse({ ...body, mac: macOf(body, keyed) });
}

export const StartedMarker = z.strictObject({ run_id: RunId, started_ms: z.number().int().min(0) });

/** Records, once, that this run's agents step is about to call a model. Throws when it cannot be written. */
export async function markStarted(store: StateStore, runId: RunId, nowMs: number): Promise<void> {
  const marker = StartedMarker.parse({ run_id: runId, started_ms: nowMs });
  await store.putJsonOnce(StartedMarker, stateKeys.agentStarted(store.scope, runId), marker);
}

/** Writes the step's record once. A key that already holds other bytes throws (STATE_OVERWRITE_REFUSED). */
export async function writeAgentsResult(store: StateStore, result: AgentsResult): Promise<void> {
  await store.putJsonOnce(AgentsResult, stateKeys.agentRun(store.scope, result.run_id), result);
}

export async function writeAgentsAddendum(store: StateStore, addendum: AgentsAddendum): Promise<void> {
  await store.putJsonOnce(AgentsAddendum, stateKeys.agentAddendum(store.scope, addendum.run_id), addendum);
}

/** The previous run's agents record, read and checked; never throws. */
export async function readPriorAgents(
  store: StateStore,
  priorRunId: RunId | null,
  keyed: KeyedHasher,
): Promise<PriorAgents> {
  if (priorRunId === null) return { kind: "none" };
  try {
    const read = await readResult(store, priorRunId, keyed);
    if (read === "unread") return { kind: "unread", run_id: priorRunId };
    if (read !== null) return { kind: "ok", result: read };
    // No record: none only when the run never started its model.
    const started = await scanReadPass("agents_reads", () =>
      store.getBytes(stateKeys.agentStarted(store.scope, priorRunId)),
    );
    return started === null ? { kind: "none" } : { kind: "unread", run_id: priorRunId };
  } catch {
    return { kind: "unread", run_id: priorRunId };
  }
}

// One run's record, verified by its keyed hash: null when it has none, "unread" when it does not parse or verify.
async function readResult(
  store: Pick<StateStore, "getBytes" | "scope">,
  runId: RunId,
  keyed: KeyedHasher,
): Promise<AgentsResult | null | "unread"> {
  const bytes = await scanReadPass("agents_reads", () => store.getBytes(stateKeys.agentRun(store.scope, runId)));
  if (bytes === null) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(Buffer.from(bytes).toString("utf8"));
  } catch {
    return "unread";
  }
  const parsed = AgentsResult.safeParse(raw);
  if (!parsed.success || parsed.data.run_id !== runId) return "unread";
  const { mac, ...body } = parsed.data;
  return macOf(body, keyed) === mac ? parsed.data : "unread";
}

export interface PreviousStepRead {
  // "unread" when a record that mattered did not read or verify, or the window did not reach back far enough.
  readonly kind: "read" | "none" | "unread";
  readonly prev: PreviousStep;
}

// How far back an earlier step can matter: two days (HUNT's longest reach), plus the longest a run can take to reach
// its agents step.
const PREVIOUS_STEP_LOOKBACK_MS = 2 * HUNT_WINDOW_MS.day + RUN_ACTIVE_DEADLINE_MS;
// A record dated later than this past the reader's clock is unread: it could otherwise hold the day's jobs back.
const PREVIOUS_STEP_SKEW_MS = 5 * 60_000;

/**
 * What earlier steps finished, from the records of the runs in the ledger window, newest first, read until each field
 * is found: a run with no record, or a record with no schedule, finished nothing. A record that does not read or verify
 * or is dated ahead of the clock stops the read, and whatever was not yet found stays empty, so its job is due. Never
 * throws.
 */
export async function readPreviousStep(
  store: Pick<StateStore, "getBytes" | "scope">,
  window: LedgerWindow,
  own: RunId,
  keyed: KeyedHasher,
  nowMs: number,
): Promise<PreviousStepRead> {
  // A window cut short still holds the newest links; it is enough when it reaches back past the lookback.
  const since = nowMs - PREVIOUS_STEP_LOOKBACK_MS;
  if (!window.complete && !window.records.some((r) => r.ingested_at < since)) {
    return { kind: "unread", prev: NO_PREVIOUS_STEP };
  }
  const runs = [
    ...new Set(
      window.records.map((r) => r.record.run_id as RunId).filter((id) => id !== own && ulidTimeMs(id) >= since),
    ),
  ].sort((a, b) => (a < b ? 1 : a > b ? -1 : 0));
  let closed: readonly string[] | null = null;
  let harden: number | null = null;
  let hunt: number | null = null;
  let dayHunt: number | null = null;
  const prev = (): PreviousStep => ({
    harden_at_ms: harden,
    hunt_at_ms: hunt,
    day_hunt_at_ms: dayHunt,
    closed: closed ?? [],
  });
  for (const id of runs) {
    if (closed !== null && harden !== null && hunt !== null && dayHunt !== null) break;
    const read = await readResult(store, id, keyed).catch(() => "unread" as const);
    const mark = read === "unread" ? undefined : read?.schedule;
    const at = mark === undefined ? Number.NaN : Date.parse(mark.at);
    if (read === "unread" || at > nowMs + PREVIOUS_STEP_SKEW_MS) return { kind: "unread", prev: prev() };
    if (mark === undefined || !Number.isFinite(at)) continue;
    closed ??= mark.closed;
    if (mark.harden) harden ??= at;
    if (mark.hunt !== null) hunt ??= at;
    if (mark.hunt === "day") dayHunt ??= at;
  }
  return { kind: closed === null ? "none" : "read", prev: prev() };
}

/** This run's intel block with the previous run's agents added: their spend, gigabytes and canary hits. */
export function chainIntel(intel: IntelBlock, prior: PriorAgents): IntelBlock {
  if (prior.kind === "none") return intel;
  const add =
    prior.kind === "ok"
      ? {
          usd: prior.result.spend.usd,
          gb: prior.result.spend.gb,
          custom: prior.result.spend.custom_usd ?? 0,
          vuln: prior.result.spend.vuln_usd ?? 0,
          hits: prior.result.canary_hits,
        }
      : {
          usd: DEFAULT_AGENT_CEILINGS.attack.run_usd,
          gb: DEFAULT_AGENT_CEILINGS.attack.day_gb_scanned,
          // An unread record may have spent the whole customer slice: the reading that leaves the least.
          custom: CUSTOM_SLICE_USD,
          vuln: VULN_SLICE_USD,
          hits: [{ subject: "agents", kind: "unclassified" as const }],
        };
  const custom = (intel.custom_usd ?? 0) + add.custom;
  const vuln = (intel.vuln_usd ?? 0) + add.vuln;
  return {
    ...intel,
    usd: intel.usd + add.usd,
    gb: (intel.gb ?? 0) + add.gb,
    ...(custom > 0 ? { custom_usd: custom } : {}),
    ...(vuln > 0 ? { vuln_usd: vuln } : {}),
    canary: { hits: [...intel.canary.hits, ...add.hits].slice(0, CANARY_HITS_MAX) },
  };
}

/** The agents block the next record carries, naming the run it records. */
export function chainedBlock(prior: PriorAgents): AgentsBlock | undefined {
  return prior.kind === "ok" ? { ...prior.result.block, of_run: prior.result.run_id } : undefined;
}

/** The previous run's agents memory, as this run's (its run id and day), for the persist step's write. */
export function chainedMemory(prior: PriorAgents, runId: RunId, day: string): AgentMemory | undefined {
  if (prior.kind !== "ok" || prior.result.memory === null) return undefined;
  return { ...prior.result.memory, run_id: runId, day };
}

/** The previous run's agents self codes, raised in this run's late meta on the hub account. */
export function priorSignals(prior: PriorAgents, hubAccount: string): SelfSignal[] {
  if (prior.kind === "unread") {
    return [{ code: "AGENT_CANARY_HIT", account: hubAccount, subject: "agents_result_unread" } as SelfSignal];
  }
  if (prior.kind !== "ok") return [];
  const trip = prior.result.trip;
  // LLM_TRIPPED names the run whose agents tripped it, so each trip is its own self finding.
  const open = prior.result.memory?.route_proof?.arn ?? null;
  const subjectOf = (code: string): string => {
    if (code === "LLM_TRIPPED" && trip?.kind === "tripped") return `trip:${trip.tripped_by}`;
    if (code === "AGENT_ROUTE_OPEN" && open !== null && Token.safeParse(`route:${open}`).success)
      return `route:${open}`;
    return "agents";
  };
  return [...new Set(prior.result.self_codes)].map(
    (code) => ({ code, account: hubAccount, subject: subjectOf(code) }) as SelfSignal,
  );
}
