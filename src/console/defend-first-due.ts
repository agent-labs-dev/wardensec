import { defendConfig } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { SILENT_TICK_AGE_S } from "../defend/integrity.js";
import { statePrefix } from "../model/manifest.js";
import { DEFEND_DEPLOY_WINDOW_MS } from "../selfcheck/defend-deploying.js";
import type { StateStore } from "../state/s3.js";
import { HEARTBEAT_MAX_BYTES, HEARTBEAT_REL } from "../verifier/heartbeat.js";
import { PROBE_PREFIX, probeKey } from "../verifier/tick.js";

// Defend has reported once, since it came on, its verifier wrote its heartbeat or an hourly probe (the first sweep of
// each hour writes one), or a run read a live tick. Until then it is being set up, for the run's deployment window:
// Now, Install and the Defend page judge it by this one rule.

export interface DefendFirstDueReads {
  /** When the verifier first reported at or after `sinceMs`; null when it has not. */
  reportedAt(sinceMs: number): Promise<number | null>;
  /** A signed body by its hash, for the first signature's own time. */
  body?(sha256: string): Promise<string | null>;
}

export interface DefendReport {
  readonly on: number | null;
  readonly due: number | null;
  readonly reported_at: number | null;
}

export const NO_REPORT: DefendReport = Object.freeze({ on: null, due: null, reported_at: null });

// A dead-man reading from before the first report can stand this long past the window: alarms are read hourly.
const REPORT_LOOKBACK_MS = 2 * 3_600_000;
const HOUR_MS = 3_600_000;

/** The verifier's reports in the state bucket: its heartbeat, or an hourly probe written since the given moment. */
export function stateReports(
  state: Pick<StateStore, "getBytes" | "listKeys" | "headLastModified" | "scope">,
  body?: (sha256: string) => Promise<string | null>,
): DefendFirstDueReads {
  const root = `${statePrefix(state.scope)}/`;
  return {
    reportedAt: async (since) => {
      const keys = (
        await state.listKeys(`${root}${PROBE_PREFIX}`, {
          maxPages: 1,
          keepPartial: true,
          startAfter: `${root}${probeKey(since - HOUR_MS)}`,
        })
      ).keys.sort();
      let probe: number | null = null;
      for (const k of keys.slice(0, 3)) {
        const at = await state.headLastModified(k);
        if (at !== null && at >= since) {
          probe = at;
          break;
        }
      }
      const beat =
        (await state.getBytes(`${root}${HEARTBEAT_REL}`, HEARTBEAT_MAX_BYTES)) === null
          ? null
          : await state.headLastModified(`${root}${HEARTBEAT_REL}`);
      const all = [probe, beat !== null && beat >= since ? beat : null].filter((x): x is number => x !== null);
      return all.length === 0 ? null : Math.min(...all);
    },
    ...(body === undefined ? {} : { body }),
  };
}

/** Defend's report now; nothing once the window and its lookback have passed. */
export async function defendReport(state: FoldState, r: DefendFirstDueReads, now: number): Promise<DefendReport> {
  const cfg = defendConfig(state);
  if (cfg === null) return NO_REPORT;
  const on = cfg.since_ms ?? (await genesisSignedMs(state, r));
  if (on === null) return NO_REPORT;
  const due = on + DEFEND_DEPLOY_WINDOW_MS;
  if (now >= due + REPORT_LOOKBACK_MS) return { on, due: null, reported_at: null };
  const at = await r.reportedAt(on);
  return { on, due: at === null && now < due ? due : null, reported_at: at };
}

/** When Defend's first self-check is due, while it is not yet; null once it is, with Defend off, or when not told. */
export async function defendFirstDue(state: FoldState, r: DefendFirstDueReads, now: number): Promise<number | null> {
  return (await defendReport(state, r, now)).due;
}

/** A run's reading of the verifier's last healthy tick: its start less the tick's age, while the tick was live. */
export function runTickMs(
  run:
    | { readonly started: string; readonly integrity: { readonly defend?: { readonly tick_age_s: number } | null } }
    | undefined,
): number | null {
  const age = run?.integrity.defend?.tick_age_s;
  if (run === undefined || age === undefined || age >= SILENT_TICK_AGE_S) return null;
  const started = Date.parse(run.started);
  return Number.isFinite(started) ? started - age * 1000 : null;
}

export function withRunTick(r: DefendReport, tick: number | null): DefendReport {
  if (tick === null || r.on === null || tick < r.on) return r;
  return { on: r.on, due: null, reported_at: r.reported_at === null ? tick : Math.min(r.reported_at, tick) };
}

async function genesisSignedMs(state: FoldState, r: DefendFirstDueReads): Promise<number | null> {
  const sha = state.install?.genesis_body_sha256;
  const body = sha === undefined || r.body === undefined ? null : await r.body(sha);
  if (body === null) return null;
  const created = (JSON.parse(body) as { created?: unknown }).created;
  const at = typeof created === "string" ? Date.parse(created) : Number.NaN;
  return Number.isFinite(at) ? at : null;
}
