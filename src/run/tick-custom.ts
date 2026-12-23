import type { FoldState } from "../authority/kernel/fold.js";
import { PolicyFile } from "../model/config.js";
import type { EventRecord } from "../model/event.js";
import { RECON_NAMES } from "../model/lane-forward.js";
import type { AccountId, Region } from "../model/primitives.js";
import { effectiveCustomRules } from "../rules/custom/effective.js";
import { FIELDS_SHA256 } from "../rules/custom/fields.js";
import { customLaneFindings } from "../rules/custom/lane-findings.js";
import { Wdc1Rule } from "../rules/custom/types.js";
import type { StateStore } from "../state/s3.js";
import { LANE_HITS_OBJECTS_MAX, type LaneHitsStore, readLaneCustomHits } from "./lane-custom-hits.js";
import { scanReadPass } from "./scan-read.js";
import { accountWatched, regionWatched, scopeOf } from "./scope-policy.js";
import { CUSTOM_WAKE_PERIOD_MS } from "./tick.js";
import type { TickScope } from "./tick-work.js";

const LOOKBACK_MS = 2 * CUSTOM_WAKE_PERIOD_MS;
const MAX_READ_SCOPES = 8;

export interface CustomWakePorts {
  readonly store: LaneHitsStore;
  readonly authority: () => Promise<FoldState | null>;
  /** The last verified full board's watch start. Before then the console has no board to extend. */
  readonly watchingSince: () => Promise<string | null>;
  readonly recon: (account: AccountId, region: Region) => Promise<boolean | null>;
}

export interface CustomWake {
  readonly ids: readonly string[];
  readonly incomplete: boolean;
}

/** The console's current boards, with the change check also present in its published history. */
export async function publishedCustomIds(state: StateStore): Promise<ReadonlySet<string>> {
  const log = state.withProfile("log");
  const [full, hourly, history] = await Promise.all([
    scanReadPass("tick_runtime", () => state.getDashboardCurrent()),
    scanReadPass("tick_runtime", () => log.getDashboardCurrent()),
    scanReadPass("tick_runtime", () => log.getDashboardHistory()),
  ]);
  if (full === null || full.input.run.state === "FAILED") throw new Error("full console board unavailable");
  const completed = history?.runs.at(-1)?.run_id === hourly?.input.run.run_id;
  const rows = [
    ...full.input.findings,
    ...(completed && hourly?.input.run.state !== "FAILED" ? (hourly?.input.findings ?? []) : []),
  ];
  return new Set(rows.filter((f) => f.rule_id.startsWith("CR-") && f.state !== "RESOLVED").map((f) => f.fid));
}

export interface CustomWakeInput {
  readonly events: readonly EventRecord[];
  readonly scope: TickScope;
  readonly hubAccount: AccountId;
  readonly now: number;
  readonly signal: AbortSignal;
}

/** Only asks for a normal run. The run re-folds and owns all publication. */
export async function customWake(ports: CustomWakePorts, i: CustomWakeInput): Promise<CustomWake> {
  const quiet = { ids: [], incomplete: false } as const;
  const unread = { ids: [], incomplete: true } as const;
  if (i.events.length === 0) return quiet;
  const lane = await readLaneCustomHits(ports.store, i.now - LOOKBACK_MS, i.now, {
    objects: LANE_HITS_OBJECTS_MAX,
    bytes: 8 * 1024 * 1024,
    hits: 10_000,
    signal: i.signal,
  });
  if (lane.unread) return unread;
  if (lane.hits.length === 0) return quiet;
  const state = await ports.authority();
  if (i.signal.aborted || state === null || state.degraded !== null) return unread;
  if (state.status !== "folded" || state.install === null) return quiet;
  const rules = effectiveCustomRules(state);
  const entries = rules.entries.filter((e) => {
    const parsed = Wdc1Rule.safeParse(e.body);
    return (
      parsed.success &&
      parsed.data.match.over === "event" &&
      parsed.data.fields_sha256 === FIELDS_SHA256 &&
      rules.status[parsed.data.id] === "live"
    );
  });
  if (entries.length === 0) return quiet;
  const watching = Date.parse((await ports.watchingSince()) ?? "");
  if (!Number.isFinite(watching) || i.signal.aborted) return unread;
  const signed = scopeOf(
    PolicyFile.parse({
      scope: { accounts: state.policy["scope.accounts"], regions: state.policy["scope.regions"] },
    }),
  );
  const wanted = new Set(lane.hits.map((h) => `t/${h.event_id}`));
  const events = i.events.filter((e) => wanted.has(e.tid));
  const candidates = customLaneFindings({
    lane,
    entries,
    events,
    previous: new Set(),
    now: new Date(i.now).toISOString(),
    hub_account: i.hubAccount,
  });
  // The builder has already discarded ambiguous citations. Use only the exact cited record.
  const byTid = new Map(events.map((e) => [e.tid as string, e]));
  const consent = new Map<string, boolean | null>();
  const ids: string[] = [];
  let incomplete = candidates.uncited > 0 || candidates.signals.length > 0;
  for (const f of candidates.findings) {
    if (i.signal.aborted) return unread;
    const e = byTid.get(f.evidence[0]?.ref ?? "");
    if (e === undefined || e.region === "global" || Date.parse(e.time) < watching || Date.parse(e.time) > i.now)
      continue;
    if (
      !i.scope.regions_by_account[e.account]?.includes(e.region) ||
      !accountWatched(signed, e.account, i.hubAccount) ||
      !regionWatched(signed, e.region)
    )
      continue;
    if (e.read_only) {
      if (!RECON_NAMES.includes(e.event_name)) continue;
      const key = `${e.account}/${e.region}`;
      if (!consent.has(key) && consent.size < MAX_READ_SCOPES) {
        consent.set(key, await ports.recon(e.account, e.region));
      }
      const selected = consent.get(key);
      if (selected !== true) {
        if (selected !== false) incomplete = true;
        continue;
      }
    }
    ids.push(f.finding_id);
  }
  return i.signal.aborted ? unread : { ids, incomplete };
}
