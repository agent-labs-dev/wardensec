import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { IsoDateTime } from "../model/primitives.js";
import { scanReadPass } from "./scan-read.js";

// What a tick's re-match saw that the full run it re-matched did not hold. A hit the run does not confirm is counted,
// never filed.

export const TICK_VULN_HITS_PREFIX = "tick-vulns/";
/** The most hits one object carries; past it the rest are counted in `cut` (the run matches them itself anyway). */
export const TICK_VULN_HITS_MAX = 5_000;
export const TICK_VULN_HITS_MAX_BYTES = 1024 * 1024;
/** The most objects one run reads: one per cycle that saw something new, four an hour across two days. */
export const TICK_VULN_HITS_OBJECTS_MAX = 400;

const CYCLE_ID = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;
const KEYED = /^[0-9a-f]{32}$/;

export const TickVulnHits = z.strictObject({
  v: z.literal(1),
  cycle: z.string().regex(CYCLE_ID),
  at: IsoDateTime,
  /** The full run whose inventory the tick re-matched. */
  run_id: z.string().min(1).max(64),
  hits: z.array(z.string().regex(KEYED)).max(TICK_VULN_HITS_MAX),
  cut: z.number().int().nonnegative(),
});
export type TickVulnHits = z.infer<typeof TickVulnHits>;

export function tickVulnHitsKey(cycle: string): string {
  if (!CYCLE_ID.test(cycle)) throw new Error("not a cycle id");
  return `${TICK_VULN_HITS_PREFIX}${cycle.slice(0, 4)}/${cycle.slice(4, 6)}/${cycle.slice(6, 8)}/${cycle.slice(9, 11)}/${cycle}.json`;
}

/** The keyed identity of one match: the same on the tick and in the run, under one keyring. */
export function hitKey(keyed: (v: string) => string, resource: string, advisory: string): string {
  return keyed(`vuln-hit\u0000${resource}\u0000${advisory}`);
}

export function parseTickVulnHits(text: string): TickVulnHits | null {
  try {
    const r = TickVulnHits.safeParse(parseUnknown(text));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

export interface TickVulnHitsStore {
  readonly prefix: string;
  listKeys(dir: string, opts: { maxPages: number }): Promise<{ keys: readonly string[]; complete: boolean }>;
  getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null>;
}

export interface TickVulnHitsRead {
  objects: number;
  /** Each keyed hit with the earliest cycle time that saw it. */
  first_seen: Map<string, string>;
  /** A listing or an object that could not be read: nothing is dated from the ticks, and the run says so. */
  unread: boolean;
}

function hourDirs(fromMs: number, toMs: number): string[] {
  const out: string[] = [];
  const start = Math.floor(fromMs / 3_600_000) * 3_600_000;
  for (let t = start; t <= toMs; t += 3_600_000) {
    const d = new Date(t).toISOString();
    out.push(`${TICK_VULN_HITS_PREFIX}${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`);
  }
  return out;
}

/** The objects written in [fromMs, toMs]: one written before the window's start is the earlier run's to have filed. */
export async function readTickVulnHits(
  store: TickVulnHitsStore,
  fromMs: number,
  toMs: number,
): Promise<TickVulnHitsRead> {
  const unread: TickVulnHitsRead = { objects: 0, first_seen: new Map(), unread: true };
  const first_seen = new Map<string, string>();
  if (!(fromMs <= toMs)) return { objects: 0, first_seen, unread: false };
  let incomplete = false;
  let objects = 0;
  try {
    for (const dir of hourDirs(fromMs, toMs)) {
      const listed = await scanReadPass("vulns_state", () => store.listKeys(`${store.prefix}/${dir}`, { maxPages: 5 }));
      incomplete ||= !listed.complete;
      for (const key of [...listed.keys].sort()) {
        if (!key.endsWith(".json")) continue;
        const bytes = await scanReadPass("vulns_state", () => store.getBytes(key, TICK_VULN_HITS_MAX_BYTES));
        if (bytes === null) return unread;
        const rec = parseTickVulnHits(Buffer.from(bytes).toString("utf8"));
        // The object names its own cycle: one under another cycle's key is not read as hits.
        if (rec === null || !key.endsWith(`/${rec.cycle}.json`)) return unread;
        const at = Date.parse(rec.at);
        if (at < fromMs || at > toMs) continue;
        objects += 1;
        if (objects > TICK_VULN_HITS_OBJECTS_MAX) return unread;
        for (const h of rec.hits) {
          const was = first_seen.get(h);
          if (was === undefined || rec.at < was) first_seen.set(h, rec.at);
        }
      }
    }
  } catch {
    return unread;
  }
  return { objects, first_seen, unread: incomplete };
}
