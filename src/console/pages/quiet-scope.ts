import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import type { AccountReads } from "../../model/account-reads.js";
import type { RunId } from "../../model/primitives.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ulidTime } from "../../state/manifest.js";
import { type LiveSnapshot, sentenceHtml } from "../model/cases.js";
import { conciseScanRead, scanReadCounts, scanReadOf } from "../model/scan-read.js";
import { clockWords, spanWords, WATCH_LATE_MS } from "../now.js";
import { NOW_SCOPE_WORDS } from "../words/proactive.js";
import { joined } from "../words/unread.js";

const RUN_ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const ms = (iso: string | null): number | null => {
  if (iso === null) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
};
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const atWords = (iso: string | null): string => {
  const t = ms(iso);
  return t === null ? "unknown" : clockWords(t);
};
const agoHtml = (iso: string | null, now: number): string => {
  const t = ms(iso);
  if (t === null) return "<b>never</b>";
  return `<b data-ago="${escHtml(new Date(t).toISOString())}">${escHtml(spanWords(now - t))} ago</b>`;
};

/** Quiet Home: the sourced scan facts as three labelled cells, never one compressed paragraph. */
export function quietScopeCells(
  s: LiveSnapshot,
  now: number,
  fullScanAt: string | null = null,
  board: DashboardInput | null = null,
  newestCheck: string | null = null,
  accountReads?: AccountReads | null,
): string {
  const sc = s.now.scope;
  const readAt = s.now.last_full_read_at;
  const full = fullScanAt === null ? null : ms(fullScanAt);
  const scanned = board !== null && full !== null && board.run.finished === fullScanAt;
  const fullCell =
    full === null
      ? `Last read ${atWords(readAt)} (${agoHtml(readAt, now)})`
      : scanned
        ? `Full scan of ${atWords(board.run.started)} (ended ${agoHtml(fullScanAt, now)})`
        : `Full scan ended ${atWords(fullScanAt)} (${agoHtml(fullScanAt, now)})`;
  const later = full !== null && readAt !== null && (ms(readAt) ?? 0) > full;
  const checkCell =
    full === null || ms(readAt) === null
      ? NOW_SCOPE_WORDS.check_unknown
      : later
        ? `${atWords(readAt)} (${agoHtml(readAt, now)})`
        : "No change check since the full scan";
  const sameRead = scanned && s.version.split(".")[0] === board.run.run_id;
  const readCounts = scanned ? scanReadOf(board, accountReads) : null;
  const scopeCell =
    readCounts !== null
      ? `${readCounts.gaps.length > 3 ? conciseScanRead(readCounts) : scanReadCounts(readCounts)}.`
      : `across ${plural(sc.accounts, "account", "accounts")}, ${plural(sc.regions, "region", "regions")} and ${plural(sc.clusters, "cluster", "clusters")}.`;
  const writer = s.version.split(".")[0] ?? "";
  const writerAt = RUN_ULID.test(writer) ? ulidTime(writer as RunId).toISOString() : null;
  const newer =
    writerAt !== null && newestCheck !== null && (ms(newestCheck) ?? 0) - (ms(writerAt) ?? 0) >= 60_000
      ? newestCheck
      : null;
  const who =
    !scanned || writerAt === null
      ? "Warden cannot see"
      : escHtml(NOW_SCOPE_WORDS.check_unseen(atWords(writerAt), newer === null ? null : atWords(newer)));
  const blind =
    sc.not_visible.length === 0 || sameRead
      ? ""
      : ` ${who}: ${sc.not_visible.map((x) => sentenceHtml(joined(x)).replace(/\.$/, "")).join("; ")}.`;
  const cell = (label: string, value: string) =>
    `<div class="watch-scope-cell"><span class="cap">${escHtml(label)}</span><span>${value}</span></div>`;
  return `<div class="watch-scope-cells" data-tour="watch">${cell("Full scan", fullCell)}${cell("Last change check", checkCell)}${cell("Scope and missing reads", `${escHtml(scopeCell)}${blind}`)}</div>`;
}

const FULL_READ_STALE_MS = Number(POLICY_DEFAULTS["scan.interval_seconds"]) * 1000 + WATCH_LATE_MS;

const fullReadStale = (iso: string | null | undefined, wallMs: number): boolean => {
  const t = ms(iso ?? null);
  return t !== null && wallMs - t > FULL_READ_STALE_MS;
};

/** Fallback watch state when full WatchFacts are absent: a watching claim past the full-scan overdue window is not watching. */
export function effectiveWatchState(s: LiveSnapshot | null, wallMs: number): string | undefined {
  if (s === null || s.now === undefined || s.now === null) return undefined;
  if (s.now.state !== "watching") return s.now.state;
  return fullReadStale(s.at, wallMs) || fullReadStale(s.now.last_full_read_at, wallMs) ? "not_watching" : s.now.state;
}

/** The header health link: a stale live record never reads OK beside Not watching. */
export function quietHealthHtml(
  state: string | undefined,
  health: string | null,
  href: string,
  ok: string,
  unknown: string,
  separator: string,
): string {
  if (health === null) return "";
  const shown = state === "not_watching" && health === ok ? unknown : health;
  return `${separator}<a class="head-health" href="${href}">Health ${escHtml(shown)}</a>`;
}
