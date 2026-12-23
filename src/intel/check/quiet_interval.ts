import type { EventRecord } from "../../model/event.js";
import type { KeyedHash } from "../../model/primitives.js";
import type { CheckResult, CodeClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, rejected, undecidable } from "./common.js";
import { eventsByKey, subjectKey } from "./seen_active.js";

// `quiet_interval` (.1), code only: the replacement for "still active: no", a word the brief
// never prints. Confirmed only when all hold:
//   1. the source read read and write management calls by the key in every enabled region of every account up to the
//      horizon: a trail stream that reads read events, or, for a long-term key, a uniform AccessKeyId= sweep that
//      observed this key there (StoreCoverage.activity);
//   2. every lineage descendant (a key or session the subject minted, to depth 3) passes the same test: the store
//      records no session expiry, so every descendant is taken as still valid;
//   3. the interval is at least 60 minutes long and ends at the horizon.
// A held call by the key or a descendant inside the interval contradicts the claim. Anything else is undecidable, and
// `quietGap` says which regions and descendants the brief must name as not checked. Data calls are never visible.

export const QUIET_MIN_MS = 60 * 60_000;
export const LINEAGE_DEPTH = 3;
const MINT_NAMES: ReadonlySet<string> = new Set([
  "CreateAccessKey",
  "AssumeRole",
  "GetFederationToken",
  "GetSessionToken",
]);

export interface LineageKey {
  readonly key: KeyedHash;
  readonly session: boolean;
  readonly depth: number;
}

/** The subject key and every key or session it minted, to depth 3, from the held mint events. */
export function lineageOf(root: KeyedHash, session: boolean, store: EvidenceStore): LineageKey[] {
  const out: LineageKey[] = [{ key: root, session, depth: 0 }];
  const seen = new Set<KeyedHash>([root]);
  for (let i = 0; i < out.length; i++) {
    const parent = out[i] as LineageKey;
    if (parent.depth >= LINEAGE_DEPTH) continue;
    for (const e of eventsByKey(parent.key, store)) {
      const child = e.response_ref?.access_key_h;
      if (e.error_code !== undefined || child === undefined || !MINT_NAMES.has(e.event_name) || seen.has(child))
        continue;
      seen.add(child);
      out.push({ key: child, session: e.event_name !== "CreateAccessKey", depth: parent.depth + 1 });
    }
  }
  return out;
}

export interface QuietGap {
  /** Account-regions where some lineage key's calls were not read from `from` to the horizon. */
  readonly regions: readonly { readonly account: string; readonly region: string }[];
  /** Lineage descendants (depth ≥ 1) left unread somewhere. */
  readonly descendants_unread: number;
  readonly subject_unread: boolean;
}

/** Where the source did not read the lineage's calls from `fromMs` to the horizon; empty regions when it did. */
export function quietGap(lineage: readonly LineageKey[], fromMs: number, store: EvidenceStore): QuietGap {
  const cells = store.coverage.activity ?? [];
  const regions: { account: string; region: string }[] = [];
  const unread = new Set<number>();
  const enabled = Object.entries(store.coverage.regions_by_account).flatMap(([account, rs]) =>
    rs.map((region) => ({ account, region })),
  );
  for (const at of enabled) {
    const cell = cells.find((c) => c.account === at.account && c.region === at.region);
    let gap = false;
    lineage.forEach((k, i) => {
      const read =
        cell !== undefined &&
        Date.parse(cell.read_from) <= fromMs &&
        (cell.read_events || (!k.session && cell.swept_keys_h.includes(k.key)));
      if (!read) {
        gap = true;
        unread.add(i);
      }
    });
    if (gap) regions.push(at);
  }
  return {
    regions,
    descendants_unread: [...unread].filter((i) => i > 0).length,
    subject_unread: unread.has(0),
  };
}

export function checkQuietInterval(c: CodeClaimOf<"quiet_interval">, store: EvidenceStore): CheckResult {
  const s = subjectKey(c.subject, store);
  if (!s.ok) return s.result;
  const from = Date.parse(c.from);
  const to = Date.parse(c.to);
  if (to !== Date.parse(store.horizon) || to - from < QUIET_MIN_MS) return undecidable("OUTSIDE_WINDOW");
  const lineage = lineageOf(s.v.key, s.v.session, store);
  const inside = (e: EventRecord): boolean => {
    const t = Date.parse(e.time);
    return t >= from && t <= to;
  };
  for (const k of lineage) {
    const call = eventsByKey(k.key, store).find(inside);
    if (call !== undefined) return rejected("MISMATCH", [cite(call, ["principal.access_key_h", "time"])]);
  }
  if (Object.keys(store.coverage.regions_by_account).length === 0) return undecidable("NOT_COVERED");
  if (quietGap(lineage, from, store).regions.length > 0) return undecidable("NOT_COVERED");
  return confirmed([cite(s.v.event, ["principal.access_key_h"])]);
}
