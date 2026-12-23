import { retryEvidence } from "./kernel/evidence-read.js";
// Run facts for the kernel input (WIRING-AUDIT, gap open item).

import { createHash } from "node:crypto";
import { type BaselineRule, baselineRule, MAX_RUN_FACTS, type RunFact, type RunFacts } from "./kernel/caps.js";

/** The run ledger as a reader sees it: stream names oldest first, and each stream's first event. */
export interface RunLedgerPort {
  readonly logGroup?: string;
  /** One page of stream names under `prefix`, in ascending name order; `next` is null at the end. */
  streams(
    prefix: string,
    token: string | null,
  ): Promise<{ readonly names: readonly string[]; readonly next: string | null }>;
  /** The first event a stream holds: its message and when AWS ingested it; null when it holds none. */
  first(stream: string): Promise<{ readonly message: string; readonly ingested_at: number } | null>;
}

export const GENESIS_CHAIN_HASH = "0".repeat(64);
export const RUN_FACTS_PAGES = 4;
export const RUN_FACTS_PAGE_SIZE = 50;
/** A run may land up to a day after its name's time (ledger.ts LEDGER_WINDOW_SLACK_MS). */
export const RUN_FACTS_SLACK_MS = 24 * 3600 * 1000;
/** How long a fold waits for the facts before it folds without them. */
export const RUN_FACTS_DEADLINE_MS = 5_000;
/** A ledger record is about 2 KB; anything far larger is not one. */
const MAX_RECORD_CHARS = 256 * 1024;

const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const STATES = new Set(["COMPLETE", "PARTIAL", "DEGRADED", "FAILED", "FAILED_POST"]);

/** The ULID's time, epoch milliseconds. */
export function ulidMs(id: string): number {
  let t = 0;
  for (const c of id.slice(0, 10)) t = t * 32 + ULID_ALPHABET.indexOf(c);
  return t;
}

/**
 * Full-run streams only: a ULID's first character is 0 until the year 10889 at the earliest, so `wardensec/0` (the
 * instance id, then 0) names every full run and none of the `log/` or other streams beside them.
 */
export function runStreamPrefix(instanceId: string): string {
  return `${instanceId}/0`;
}

/** What the walk keeps of one ledger record. */
export interface ChainedRun {
  readonly run_id: string;
  readonly state: string;
  readonly report_hash: string;
  readonly prev_chain_hash: string;
  readonly chain_hash: string;
  readonly critical: boolean;
  readonly ingested_at: number;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** The fields the walk needs from one record's line, or null when the line is not a ledger record it can read. */
export function chainedRunOf(message: string, ingestedAt: number): ChainedRun | null {
  if (message.length > MAX_RECORD_CHARS || !isCount(ingestedAt)) return null;
  let v: unknown;
  try {
    v = JSON.parse(message);
  } catch {
    return null;
  }
  if (!isObj(v) || !isObj(v.counts)) return null;
  const { run_id, state, report_hash, prev_chain_hash, chain_hash } = v;
  if (typeof run_id !== "string" || !ULID.test(run_id)) return null;
  if (typeof state !== "string" || !STATES.has(state)) return null;
  for (const h of [report_hash, prev_chain_hash, chain_hash]) if (typeof h !== "string" || !HEX64.test(h)) return null;
  const open = v.counts.open_critical;
  const bySev = v.counts.by_severity;
  if (!isCount(open) || !isObj(bySev)) return null;
  const critical = bySev.critical;
  if (critical !== undefined && !isCount(critical)) return null;
  return {
    run_id,
    state,
    report_hash: report_hash as string,
    prev_chain_hash: prev_chain_hash as string,
    chain_hash: chain_hash as string,
    critical: open > 0 || (critical ?? 0) > 0,
    ingested_at: ingestedAt,
  };
}

/** `sha256(prev || report_hash || run_id)` (state/chain.ts linkChain). */
export function chainHashOf(prev: string, reportHash: string, runId: string): string {
  return createHash("sha256").update(`${prev}${reportHash}${runId}`).digest("hex");
}

/** The chain proven forward from genesis over the records read: stops at a gap, a fork or a record that lies. */
export function provenChain(records: readonly ChainedRun[]): ChainedRun[] {
  const out: ChainedRun[] = [];
  let at = GENESIS_CHAIN_HASH;
  const ids = new Set<string>();
  for (;;) {
    const next = records.filter((r) => r.prev_chain_hash === at);
    if (next.length !== 1) return out;
    const r = next[0] as ChainedRun;
    if (chainHashOf(r.prev_chain_hash, r.report_hash, r.run_id) !== r.chain_hash || ids.has(r.run_id)) return out;
    const prev = out[out.length - 1];
    if (prev !== undefined && r.ingested_at < prev.ingested_at) return out;
    ids.add(r.run_id);
    out.push(r);
    at = r.chain_hash;
  }
}

/** The kernel's facts from a proven chain: the first complete run, and the runs that landed before its window closed. */
export function runFactsOf(chain: readonly ChainedRun[], rule: BaselineRule = baselineRule()): RunFacts {
  const first = chain.find((r) => r.state === "COMPLETE")?.ingested_at ?? null;
  const until = first === null ? Number.POSITIVE_INFINITY : first + rule.window_s * 1000;
  const runs: RunFact[] = chain
    .filter((r) => r.ingested_at < until)
    .slice(0, MAX_RUN_FACTS)
    .map((r) => Object.freeze({ run_id: r.run_id, at_ms: r.ingested_at, critical: r.critical }));
  return Object.freeze({ first_complete_ms: first, runs: Object.freeze(runs) });
}

/** Reads the run facts through `port`. */
export async function readRunFacts(
  port: RunLedgerPort,
  instanceId: string,
  complete = false,
  timeLeft = () => true,
): Promise<RunFacts> {
  const prefix = runStreamPrefix(instanceId);
  const rule = baselineRule();
  const read: ChainedRun[] = [];
  let token: string | null = null;
  let stopAt = Number.POSITIVE_INFINITY;
  const incomplete = (key: string): never => {
    throw new Error(key);
  };
  const seen = new Set<string>();
  for (let page = 0; page < RUN_FACTS_PAGES; page += 1) {
    const after = token;
    const out: Awaited<ReturnType<RunLedgerPort["streams"]>> = complete
      ? await retryEvidence(async () => {
          if (!timeLeft()) incomplete(prefix);
          const listed = await port.streams(prefix, after);
          if (listed.names.length > RUN_FACTS_PAGE_SIZE) incomplete(prefix);
          return listed;
        })
      : await port.streams(prefix, after);
    let past = false;
    for (const name of out.names) {
      if (!name.startsWith(`${instanceId}/`)) {
        if (complete) incomplete(prefix);
        continue;
      }
      const id = name.slice(instanceId.length + 1);
      if (!ULID.test(id)) {
        if (complete) incomplete(prefix);
        continue;
      }
      if (ulidMs(id) > stopAt) {
        past = true;
        break;
      }
      const ev = complete
        ? await retryEvidence(async () => {
            if (!timeLeft()) incomplete(name);
            const first = await port.first(name);
            if (first === null || chainedRunOf(first.message, first.ingested_at)?.run_id !== id) incomplete(name);
            return first;
          })
        : await port.first(name);
      const r = ev === null ? null : chainedRunOf(ev.message, ev.ingested_at);
      if (r === null || r.run_id !== id) continue;
      read.push(r);
      if (r.state === "COMPLETE" && stopAt === Number.POSITIVE_INFINITY) {
        const first = provenChain(read).find((x) => x.state === "COMPLETE");
        if (first !== undefined) stopAt = first.ingested_at + rule.window_s * 1000 + RUN_FACTS_SLACK_MS;
      }
    }
    if (past || out.next === null) break;
    if (complete && (page + 1 === RUN_FACTS_PAGES || seen.has(out.next))) incomplete(prefix);
    seen.add(out.next);
    token = out.next;
  }
  const chain = provenChain(read);
  if (complete && chain.length !== read.length) incomplete(prefix);
  const result = runFactsOf(chain, rule);
  const until =
    result.first_complete_ms === null ? Number.POSITIVE_INFINITY : result.first_complete_ms + rule.window_s * 1000;
  if (complete && chain.filter((row) => row.ingested_at < until).length > MAX_RUN_FACTS) incomplete(prefix);
  return result;
}

/** The facts, or null when they could not be read in time: a fold never waits on them or fails for them. */
export async function readRunFactsOrNone(
  port: RunLedgerPort,
  instanceId: string,
  deadlineMs: number = RUN_FACTS_DEADLINE_MS,
): Promise<RunFacts | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let expired = false;
  const late = new Promise<null>((resolve) => {
    timer = setTimeout(() => {
      expired = true;
      resolve(null);
    }, deadlineMs);
  });
  try {
    return await Promise.race([readRunFacts(port, instanceId, true, () => !expired), late]);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
