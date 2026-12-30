import type { InstallStackObservation } from "../../gate/journal.js";
import type { DaemonSetHealth } from "../../model/daemonset-health.js";
import type { AlertDelivery } from "../../notify/alert-delivery.js";
import { type CheckStatus, type HealthCheckId, healthFailureCode, type Unanswered } from "../../obs/health.js";
import { alarmNameOf } from "../../obs/plane.js";
import type { HealthVerdict } from "../../obs/telemetry.js";
import { ago, CHECK_WORDS, SCAN_KIND_WORDS } from "../../obs/words.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/escape.js";
import { isSelfCode, SELF_CODE_LIST, type SelfCode } from "../../rules/selfcodes/index.js";
import { VerdictReadError } from "../../state/verdict-read.js";
import { displayCause } from "../display-reads.js";
import { confirmedPager, type TopicRead } from "../model/alert-delivery.js";
import { type AlarmRead, daemonSetFacts, settlingAlarms, stackHealthFacts } from "../model/own-health.js";
import type { ConsoleHealthRead } from "../types.js";
import { ALERTS_WORDS } from "../words/alerts.js";
import {
  ALARM_SOURCE_WORDS,
  CLUSTER_REASON_WORDS,
  OBSERVED_ACTS,
  OBSERVED_WORDS,
  TILE_DEST,
  VERDICT_WORDS,
} from "../words/install.js";
import { STATUS_WORDS } from "../words/status.js";
import { isoDateTimeWords as whenIso } from "../words/when.js";
import { isOwnLimitCode, type NeedKind, type NeedRow } from "./health-links.js";

type Full = Extract<HealthVerdict, { scope: "full" }>;
type Check = Full["checks"][number];

export interface HealthTile {
  readonly id: string;
  readonly label: string;
  readonly href: string;
  readonly dest: string;
  readonly checks: readonly HealthCheckId[];
  readonly defendOnly?: true;
  readonly selfCodes?: ReadonlySet<SelfCode>;
  readonly witnessOnly?: true;
}

const RELEASE_CODES: ReadonlySet<SelfCode> = new Set(["RELEASE_NOT_ADOPTED", "IMAGE_UNVERIFIED"]);

export const HEALTH_TILES: readonly HealthTile[] = Object.freeze([
  {
    id: "full_run",
    label: "Full run",
    href: "/runs",
    dest: TILE_DEST.runs,
    checks: ["cadence.full", "run.state", "run.died"],
  },
  { id: "hourly_run", label: SCAN_KIND_WORDS.change, href: "/runs", dest: TILE_DEST.runs, checks: ["cadence.log"] },
  {
    id: "reads",
    label: "Reads",
    href: "/coverage",
    dest: TILE_DEST.coverage,
    checks: ["coverage.reads", "coverage.places", "coverage.families", "freshness.trail"],
  },
  {
    id: "chains",
    label: TILE_DEST.chains_label,
    href: "/ledger",
    dest: TILE_DEST.ledger,
    checks: ["chain.run", "chain.authority"],
  },
  { id: "license", label: "License", href: "/settings#licence", dest: TILE_DEST.license, checks: ["license"] },
  {
    id: "delivery",
    label: "Delivery",
    href: "#needs",
    dest: TILE_DEST.needs,
    checks: ["delivery.notify", "export.lag", "alarms.pager"],
  },
  {
    id: "authority",
    label: "Approvals and settings",
    href: "/keepers",
    dest: TILE_DEST.keepers,
    checks: ["chain.authority", "assurance.drift"],
  },
  {
    id: "intelligence",
    label: "Intelligence",
    href: "/settings#agents",
    dest: TILE_DEST.agents,
    checks: ["model.canary", "model.spend"],
  },
  {
    id: "release",
    label: "Release integrity",
    href: "/release",
    dest: TILE_DEST.release,
    checks: ["self.critical"],
    selfCodes: RELEASE_CODES,
  },
  {
    id: "self",
    label: "Self checks",
    href: "#needs",
    dest: TILE_DEST.needs,
    checks: ["self.critical"],
    selfCodes: new Set(SELF_CODE_LIST.filter((c) => !RELEASE_CODES.has(c))),
  },
  {
    id: "witness",
    label: "Watchdog",
    href: "#needs",
    dest: TILE_DEST.needs,
    checks: ["witness.fresh", "witness.checks"],
    witnessOnly: true,
  },
  {
    id: "defend",
    label: "Defend",
    href: "#needs",
    dest: TILE_DEST.needs,
    checks: ["chain.defend", "defend.sweep"],
    defendOnly: true,
  },
]);

export type TileKind = CheckStatus | "not_due" | "limited" | "running";

export const RANK: Readonly<Record<TileKind, number>> = {
  fail: 0,
  unknown: 1,
  attention: 2,
  limited: 3,
  running: 4,
  not_due: 4,
  pass: 5,
};

export const TILE_CLASS: Readonly<Record<TileKind, string>> = {
  fail: "fail",
  unknown: "unknown",
  attention: "look",
  limited: "look",
  running: "due",
  not_due: "due",
  pass: "ok",
};

export const TILE_WORDS: Readonly<Record<TileKind, string>> = {
  fail: STATUS_WORDS.failing,
  unknown: STATUS_WORDS.unknown,
  attention: STATUS_WORDS.look,
  limited: STATUS_WORDS.no_list,
  running: STATUS_WORDS.running,
  not_due: STATUS_WORDS.not_due,
  pass: STATUS_WORDS.ok,
};

export interface TileReads {
  readonly made: number;
  readonly tried: number;
  readonly finished?: string;
  readonly word?: string;
  readonly gaps?: number;
  readonly gapNames?: readonly string[];
}

export function tileStatus(
  tile: Pick<HealthTile, "selfCodes">,
  v: Pick<ConsoleHealthRead, "self_codes">,
  worst: CheckStatus,
): CheckStatus {
  const own = tile.selfCodes;
  if (own === undefined || worst === "pass" || worst === "unknown") return worst;
  if (v.self_codes === undefined) return "unknown";
  const open = v.self_codes.filter((c) => isSelfCode(c.code) && own.has(c.code) && !isOwnLimitCode(c.code, c.band));
  if (open.some((c) => c.code === "LANE_STALLED" || healthFailureCode(c.code, c.band))) return "fail";
  return open.some((c) => c.band === "high") ? "attention" : "pass";
}

/** Route the Chains tile to Integrity when only the run record chain is worse than the signed-record chain. */
export function resolvedTile(
  tile: HealthTile,
  v: ConsoleHealthRead,
  why: ReadonlyMap<HealthCheckId, Unanswered>,
): HealthTile {
  if (tile.id !== "chains") return tile;
  const run = v.full.checks.find((c) => c.id === "chain.run");
  const auth = v.full.checks.find((c) => c.id === "chain.authority");
  const rk = run === undefined ? null : tileKind(run, why);
  const ak = auth === undefined ? null : tileKind(auth, why);
  if (rk !== null && rk !== "pass" && (ak === null || RANK[rk] < RANK[ak])) {
    return { ...tile, href: "/install/reference/health#integrity", dest: TILE_DEST.integrity };
  }
  return tile;
}

export const unansweredBy = (v: Pick<ConsoleHealthRead, "unanswered">): ReadonlyMap<HealthCheckId, Unanswered> =>
  new Map((v.unanswered ?? []).map((u) => [u.id, u]));

export function tileKind(c: Check, why: ReadonlyMap<HealthCheckId, Unanswered>): CheckStatus | "not_due" | null {
  if (c.status !== "unknown") return c.status;
  const u = why.get(c.id);
  return u === undefined ? "unknown" : u.kind === "not_due" ? "not_due" : null;
}

export function deliveryJudged(kind: TileKind, delivery: AlertDelivery | null): TileKind {
  if (delivery === null || confirmedPager(delivery)) return kind;
  return RANK[kind] > RANK.attention ? "attention" : kind;
}

export function tileMeaning(tile: Pick<HealthTile, "id">): string {
  return tile.id === "chains" ? `<span class="tile-note">${escHtml(VERDICT_WORDS.chains_measure)}</span>` : "";
}

export function readMeterHtml(made: unknown, wanted: unknown): string {
  if (
    typeof made !== "number" ||
    typeof wanted !== "number" ||
    !Number.isSafeInteger(made) ||
    !Number.isSafeInteger(wanted) ||
    wanted <= 0 ||
    made < 0 ||
    made > wanted
  ) {
    return "";
  }
  return `<meter class="read-meter" min="0" max="${wanted}" value="${made}" aria-hidden="true"></meter>`;
}

export function verdictReadMeterHtml(v: ConsoleHealthRead, scan?: TileReads | null): string {
  if (v.full.checks.some((c) => c.id === "coverage.reads" && c.status === "unknown")) return "";
  if (scan != null) return readMeterHtml(scan.made, scan.tried);
  if (v.reads === null) return "";
  return readMeterHtml(v.reads.ok, v.reads.wanted);
}

export function tileLink(
  t: Pick<HealthTile, "href" | "label" | "dest">,
  kind: TileKind | "nodata",
  inner: string,
): string {
  const notes = [...inner.matchAll(/<span class="tile-note"[^>]*>([\s\S]*?)<\/span>/g)].map((m) =>
    (m[1] ?? "").replace(/<[^>]+>/g, "").trim(),
  );
  const word = kind === "nodata" ? "no data" : TILE_WORDS[kind];
  const label = [`${escHtml(t.label)}: ${word}, ${escHtml(t.dest)}`, ...notes.filter((x) => x !== "")].join(". ");
  const cls = kind === "nodata" ? "nodata" : TILE_CLASS[kind];
  const data = kind === "nodata" ? "" : ` data-state="${cls}"`;
  return `<a class="tile tile-${cls}" href="${escHtml(t.href)}"${data} aria-label="${label}">${inner}</a>`;
}

const NEED_TILE: Readonly<Record<NeedKind, TileKind>> = {
  fail: "fail",
  look: "attention",
  unknown: "unknown",
  not_due: "not_due",
};

export function observedKind(t: HealthTile, observed: readonly NeedRow[]): TileKind | null {
  const own = observed.filter(
    (r) =>
      t.checks.includes(r.check) &&
      (t.selfCodes === undefined || (r.code === null ? t.id === "self" : t.selfCodes.has(r.code))),
  );
  if (own.length === 0) return null;
  return own.map((r) => NEED_TILE[r.kind]).reduce((a, b) => (RANK[b] < RANK[a] ? b : a));
}

export const worse = (a: TileKind, b: TileKind | null): TileKind => (b !== null && RANK[b] < RANK[a] ? b : a);

export function partsNote(tile: HealthTile, v: ConsoleHealthRead, why: ReadonlyMap<HealthCheckId, Unanswered>): string {
  const parts = v.full.checks
    .filter((c) => tile.checks.includes(c.id))
    .flatMap((c) => {
      const k = tileKind(c, why);
      return k === null || k === "unknown" || k === "pass" ? [] : [{ what: CHECK_WORDS[c.id].what, k }];
    });
  return parts
    .sort((a, b) => RANK[a.k] - RANK[b.k])
    .map((x) => `<span class="tile-note" data-part>${escHtml(TILE_DEST.part(x.what, TILE_WORDS[x.k]))}</span>`)
    .join("");
}

export function tileSources(
  read: unknown,
  v: ConsoleHealthRead | null,
  license: CheckStatus | null,
  scan: TileReads | null,
  now: number | undefined,
): string {
  if (now === undefined) return "";
  const aged = (at: string | undefined, format: (age: string) => string): string[] => {
    const ms = at === undefined ? Number.NaN : Date.parse(at);
    return !Number.isFinite(ms) || ms > now
      ? []
      : [`<span class="meta-fact">${escHtml(format(ago(Math.floor((now - ms) / 1000))))}</span>`];
  };
  const evalHtml = (): string[] => {
    if (v === null) return [];
    const ms = Date.parse(v.full.as_of);
    if (!Number.isFinite(ms) || ms > now) return [];
    const label = VERDICT_WORDS.tile_source(VERDICT_WORDS.verdict_source, ago(Math.floor((now - ms) / 1000)));
    return [`<span class="meta-fact"><time datetime="${escHtml(v.full.as_of)}">${escHtml(label)}</time></span>`];
  };
  const scanUsed = v !== null || read !== "none";
  const parts = [
    ...evalHtml(),
    ...(v === null && read instanceof VerdictReadError ? aged(read.finished, VERDICT_WORDS.scan_finished_source) : []),
    ...(scanUsed ? aged(scan?.finished, (age) => `${VERDICT_WORDS.scan_source.toLowerCase()} from ${age}`) : []),
    ...(license === null
      ? []
      : [`<span class="meta-fact">${escHtml(`${VERDICT_WORDS.license_source.toLowerCase()} now`)}</span>`]),
  ];
  return parts.length === 0 ? "" : `<p class="muted" data-tile-sources>${TILE_DEST.sources(parts)}</p>`;
}

export function tileSource(source: string, at: string | undefined, now: number | undefined): string {
  if (at === undefined || now === undefined) return "";
  const ms = Date.parse(at);
  if (!Number.isFinite(ms) || ms > now) return "";
  return `<span class="tile-note"><time datetime="${escHtml(at)}">${escHtml(VERDICT_WORDS.tile_source(source, ago(Math.floor((now - ms) / 1000))))}</time></span>`;
}

/** Pick the worst failing check overall so filtering own limits never blames a lesser check. */
export function primaryCheckRow(
  rows: readonly NeedRow[],
  allRows: readonly NeedRow[],
  slotCheck: HealthCheckId | undefined,
  failing: boolean,
  skipNotDue = false,
): NeedRow | undefined {
  const match = (list: readonly NeedRow[]) =>
    list.find((r) => r.check === slotCheck && (!skipNotDue || r.kind !== "not_due"));
  const slotFail = allRows.find((r) => r.check === slotCheck && r.kind === "fail");
  if (slotFail !== undefined) return slotFail;
  if (failing) {
    const anyFail = allRows.find((r) => r.kind === "fail");
    if (anyFail !== undefined) return anyFail;
  }
  return match(rows) ?? rows[0];
}

export interface ClusterGroups {
  readonly groups: readonly { readonly reason: string; readonly names: readonly string[] }[];
  readonly at: string;
}

const listWords = (names: readonly string[]): string =>
  names.length === 1 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;

export function groupClusterEndpoints(board: DashboardInput | null): ClusterGroups | undefined {
  if (board === null) return undefined;
  const byReason = new Map<string, string[]>();
  for (const cluster of board.coverage.cluster_rows ?? []) {
    const reason = cluster.inside_reason;
    const checked = cluster.observation === "resident" || cluster.inside_attempted_at !== undefined;
    if (!checked || cluster.inside_read_at !== undefined || reason === undefined || !(reason in CLUSTER_REASON_WORDS))
      continue;
    byReason.set(reason, [...(byReason.get(reason) ?? []), cluster.name]);
  }
  const groups = [...byReason].map(([reason, names]) => ({ reason, names }));
  return groups.length === 0 ? undefined : { groups, at: board.run.finished };
}

export function clusterEndpointRows(endpoints: ClusterGroups | null | undefined): NeedRow[] {
  return (endpoints?.groups ?? []).map((g) => ({
    check: "coverage.reads",
    kind: "look",
    text: CLUSTER_REASON_WORDS[g.reason]?.(listWords(g.names), g.names.length) ?? "",
    act: { text: "See clusters", href: "/settings#watching" },
    since: endpoints?.at ?? null,
    due: null,
    code: null,
  }));
}

export function afterNeeds(rows: string): readonly [string, string] {
  // Install puts warnings and a fold of its own between the two halves. The support fold is one piece: they stand
  // before it, where a warning is seen and no fold hides in a fold.
  if (rows.startsWith("<details ")) return ["", rows];
  const start = rows.indexOf('<section class="card" id="needs">');
  const end = start < 0 ? -1 : rows.indexOf("</section>", start);
  if (end < 0) return ["", rows];
  const cut = end + "</section>".length;
  return [rows.slice(0, cut), rows.slice(cut)];
}

/** Current reads also answer before a full scan has produced a verdict. */
export function installNeedRows(
  alarms: AlarmRead | null,
  topics: TopicRead | null,
  verdict: ConsoleHealthRead | null,
  daemonSets?: DaemonSetHealth | null,
  firstScan = false,
  stacks?: InstallStackObservation | null,
  now = Date.parse(alarms?.at ?? ""),
): NeedRow[] {
  const ACT: Partial<Record<HealthCheckId, NeedRow["act"]>> = {
    "alarms.pager": OBSERVED_ACTS.alarms,
    "delivery.notify": OBSERVED_ACTS.topics,
  };
  const row = (
    check: HealthCheckId,
    kind: NeedKind,
    text: string,
    act: NeedRow["act"] = ACT[check] ?? null,
  ): NeedRow => ({
    check,
    kind,
    text,
    act,
    since: null,
    due: null,
    code: null,
  });
  const rows: NeedRow[] = [];
  if (alarms !== null) {
    if (alarms.alarms === null)
      rows.push(
        row("alarms.pager", "fail", ALARM_SOURCE_WORDS.read_failed(whenIso(alarms.at), displayCause("installAlarms"))),
      );
    else {
      const starting = settlingAlarms(verdict, firstScan, now);
      const full = alarms.alarms.find((a) => a.name === alarmNameOf("deadman_full"));
      const at = whenIso(alarms.at);
      if (full === undefined) rows.push(row("alarms.pager", "look", OBSERVED_WORDS.full_alarm_missing(at)));
      else if (!full.pages) rows.push(row("alarms.pager", "look", OBSERVED_WORDS.full_alarm_silent(at)));
      const firing = alarms.alarms.filter((a) => a.state === "ALARM" && !starting(a));
      if (firing.length > 0)
        rows.push(
          row(
            "alarms.pager",
            "fail",
            `CloudWatch saw these in alarm at ${whenIso(alarms.at)}. ${firing.map((a) => `${a.name} in ALARM${a.since ? ` since ${whenIso(a.since)}` : ""}`).join(", ")}. ${ALERTS_WORDS.delivery_separate}`,
          ),
        );
    }
  }
  if (topics !== null) {
    const unread = [topics.pager === null ? "Pager" : "", topics.notice === null ? "Notice" : ""].filter(Boolean);
    if (unread.length > 0)
      rows.push(
        row(
          "delivery.notify",
          "unknown",
          `SNS could not read ${unread.join(" or ")} subscriptions at ${whenIso(topics.at)}. ${OBSERVED_WORDS.topic_retry}`,
        ),
      );
    if (topics.pager?.confirmed === 0)
      rows.push({
        ...row("delivery.notify", "look", OBSERVED_WORDS.pager_nobody(whenIso(topics.at))),
        pagerNotice: true,
      });
  }
  if (daemonSets === null) {
    rows.push(
      row(
        "self.critical",
        firstScan ? "not_due" : "unknown",
        firstScan ? OBSERVED_WORDS.daemonsets_first : OBSERVED_WORDS.daemonsets_unread,
        firstScan ? null : OBSERVED_ACTS.daemonsets,
      ),
    );
  } else if (daemonSets !== undefined) {
    const facts = daemonSetFacts(daemonSets, whenIso(daemonSets.at));
    rows.push(
      ...facts.map((fact, i) =>
        row(
          "self.critical",
          i === 0 && daemonSets.faults.length > 0 ? "look" : "unknown",
          fact,
          OBSERVED_ACTS.daemonsets,
        ),
      ),
    );
  }
  if (stacks === null) {
    rows.push(row("self.critical", "unknown", OBSERVED_WORDS.stacks_unread, OBSERVED_ACTS.stacks));
  } else if (stacks !== undefined) {
    const at = whenIso(new Date(stacks.at_ms).toISOString());
    rows.push(
      ...stackHealthFacts(stacks, at).map(({ kind, text }) => row("self.critical", kind, text, OBSERVED_ACTS.stacks)),
    );
  }
  return rows;
}
