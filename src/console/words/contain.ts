import { nearestRank } from "../../defend/contain-slow.js";
import { stepOutcomeWords } from "../../defend/plan-words.js";
import { ContainTimelineRecord } from "../../lane/latency.js";
import { errorInfo } from "../../obs/errors.js";
import type { Case, Estate, Sentence } from "../model/cases.js";
import type { ConsoleDeps } from "../types.js";
import { failureCopy } from "./failure-copy.js";
import { CASE_STATUS_WORDS } from "./status.js";

/** The timeline records as the console's reader found them: strings, parsed here, strictly. */
export interface ContainRead {
  readonly warning?: string;
  readonly now_ms: number;
  readonly records: readonly string[] | null;
}

export const CONTAIN_WINDOW_MS = 30 * 86_400_000;
export const CONTAIN_RECORDS_MAX = 5_000;

/** The promise: Warden's own detect-to-plan, and sign-to-now-tranche, at the 95th percentile. */
export const DETECT_TO_PLAN_PROMISE_S = 90;
export const SIGN_TO_NOW_PROMISE_S = 90;

export type Timeline = ContainTimelineRecord;

/** What a page knows of the contain records: no reader, one that failed (never "no plan ran"), or the records. */
export type ContainState =
  | { readonly kind: "none" }
  | { readonly kind: "unread"; readonly warning?: string }
  | {
      readonly kind: "ok";
      readonly warning?: string;
      readonly now_ms: number;
      readonly records: readonly Timeline[];
      readonly refused: number;
    };

export async function readContain(ctx: {
  readonly deps: Pick<ConsoleDeps, "containTimelines" | "log">;
}): Promise<ContainState> {
  const read = ctx.deps.containTimelines;
  if (read === undefined) return { kind: "none" };
  try {
    const raw = await read();
    const parsed = parseTimelines(raw);
    return parsed === null || raw === null
      ? { kind: "unread", ...(raw?.warning && { warning: raw.warning }) }
      : { kind: "ok", now_ms: raw.now_ms, ...(raw.warning && { warning: raw.warning }), ...parsed };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "contain_timelines", error: errorInfo(e) });
    return { kind: "unread" };
  }
}

/** The records a read holds that parse exactly, newest first by when the plan was signed or planned; and the count not drawn. */
export function parseTimelines(read: ContainRead | null): { records: Timeline[]; refused: number } | null {
  if (read === null || !Number.isSafeInteger(read.now_ms) || !Array.isArray(read.records)) return null;
  const records: Timeline[] = [];
  let refused = 0;
  for (const text of read.records.slice(0, CONTAIN_RECORDS_MAX)) {
    let parsed: ReturnType<typeof ContainTimelineRecord.safeParse> | null = null;
    try {
      parsed = typeof text === "string" ? ContainTimelineRecord.safeParse(JSON.parse(text)) : null;
    } catch {
      parsed = null;
    }
    if (parsed?.success === true) records.push(parsed.data);
    else refused += 1;
  }
  const at = (r: Timeline): number => r.marks.t8 ?? r.marks.t7 ?? r.marks.t6 ?? r.marks.t4 ?? r.marks.t0 ?? 0;
  records.sort((a, b) => at(b) - at(a));
  return { records, refused };
}

/** "41 s", "6 min 12 s", "3 min", "1 h 5 min": whole seconds, the larger unit first, a zero part left out. */
export function durationWords(seconds: number): string {
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return `${total} s`;
  if (total < 3600) {
    const m = Math.floor(total / 60);
    const s = total % 60;
    return s === 0 ? `${m} min` : `${m} min ${s} s`;
  }
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  return m === 0 ? `${h} h` : `${h} h ${m} min`;
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

export const STRIP_LINKS = Object.freeze({
  delivery: "timeline",
  plan: "activity",
  notice: "response",
  signed: "response",
  steps: "response",
  confirmed: "activity",
} as const);
export type StripLink = (typeof STRIP_LINKS)[keyof typeof STRIP_LINKS];

export interface StripClause {
  readonly text: string;
  /** The id of the part of the page that holds the records behind this clause; null for a clause that has none. */
  readonly link: StripLink | null;
}

export interface Strip {
  readonly headline: string;
  readonly clauses: readonly StripClause[];
  readonly drill: boolean;
}

const DETECTED_WORDS = Object.freeze({
  lane: "by the live-event reader",
  tick: "by the scheduled scan",
  sweep: "by the full scheduled check",
  agent: "by an agent",
} as const);

export const STRIP_WORDS = Object.freeze({
  unread: failureCopy`The contain record could not be read just now, so the time to contain is not shown. Nothing here says it took long or short. The action timeline is incomplete. Check the case in Defend.`,
  after_first_call: "after the first call Warden saw",
  no_first_call: "The first call Warden saw was not recorded, so no time is given.",
  drill: "Test runs do not count in the figures.",
  waits: "The rest wait for a held step: a confirmation, a hold or the step cap.",
  not_recorded: (what: string) => `The time ${what} was not recorded.`,
} as const);

const secs = (v: number | null): string | null => (v === null ? null : durationWords(v));
const between = (a: number | null, b: number | null): number | null =>
  a === null || b === null ? null : Math.max(0, (b - a) / 1000);

/** The strip under a case's state bar: one headline, then a clause for each stretch of the plan's time, linked to its records. */
export function stripOf(r: Timeline): Strip {
  const f = r.figures_s;
  const c = r.contained;
  const first = secs(f.first_effect);
  const total = secs(f.time_to_contain);
  let headline: string;
  if (c.state === "contained") {
    headline =
      total === null
        ? `Contained. ${STRIP_WORDS.no_first_call}`
        : `Contained ${total} ${STRIP_WORDS.after_first_call}.`;
  } else if (c.state === "partly") {
    const rest = c.actors - c.actors_contained;
    headline = `Partly contained: ${c.actors_contained} of ${c.actors} actors. ${
      first === null ? "No first effect is recorded yet." : `First effect ${first} ${STRIP_WORDS.after_first_call}.`
    } ${rest > 0 ? STRIP_WORDS.waits : ""}`.trim();
  } else {
    headline = `Not contained. ${c.failed === null ? "A step did not end in success." : stepOutcomeWords({ outcome: c.failed })}`;
  }

  const clauses: StripClause[] = [];
  const add = (text: string | null, link: StripLink | null): void => {
    if (text !== null) clauses.push({ text, link });
  };
  if (r.detected_by === "lane") {
    const delivery = secs(f.aws_delivery);
    const plan = secs(f.detect_to_plan);
    add(
      delivery === null
        ? STRIP_WORDS.not_recorded("AWS took to deliver the call that triggered detection")
        : `AWS took ${delivery} to deliver the call that triggered detection`,
      STRIP_LINKS.delivery,
    );
    add(
      plan === null ? STRIP_WORDS.not_recorded("Warden took to make a plan") : `Warden had a plan ${plan} later`,
      STRIP_LINKS.plan,
    );
  } else {
    const lag = secs(f.detection_lag);
    add(
      lag === null
        ? STRIP_WORDS.not_recorded("from the first call to the case")
        : `It was found ${DETECTED_WORDS[r.detected_by]}, ${lag} ${STRIP_WORDS.after_first_call}`,
      STRIP_LINKS.plan,
    );
  }
  const noticeIn = secs(between(r.marks.t4, r.marks.t5));
  const toSign = secs(f.plan_to_sign);
  if (noticeIn !== null || toSign !== null) {
    add(
      [
        noticeIn === null ? null : `the notice went out in ${noticeIn}`,
        toSign === null ? null : `you signed ${toSign} later`,
      ]
        .filter((x): x is string => x !== null)
        .join(" and "),
      noticeIn === null ? STRIP_LINKS.signed : STRIP_LINKS.notice,
    );
  }
  const wait = r.throttle.reduce((n, t) => n + (t.wait_ms ?? 0), 0) / 1000;
  const inEffect = secs(f.sign_to_now_tranche);
  if (inEffect !== null) {
    const which = c.state === "contained" ? `all ${plural(c.steps, "step")} were` : "the steps marked now were";
    add(
      `${which} in effect ${inEffect} after that${wait >= 0.5 ? ` (AWS throttling added ${durationWords(wait)})` : ""}`,
      STRIP_LINKS.steps,
    );
  }
  const lag = secs(f.confirmation_lag);
  add(lag === null ? null : `the trail confirmed every write ${lag} after that`, STRIP_LINKS.confirmed);
  return { headline, clauses, drill: r.drill };
}

export { nearestRank };

export const ROLLING_FIGURES = ["detect_to_plan", "sign_to_now_tranche", "time_to_contain"] as const;
export type RollingFigure = (typeof ROLLING_FIGURES)[number];

export interface FigureRoll {
  readonly n: number;
  readonly p50: number | null;
  readonly p95: number | null;
}

export interface Rolling {
  readonly figures: Readonly<Record<RollingFigure, FigureRoll>>;
  /** Plans contained in full, of the real plans that ended in one of the three states. */
  readonly full: { readonly contained: number; readonly of: number };
  readonly drills: number;
}

/** The rolling window's p50 and p95 and counts, from the real plans only. Drills are counted apart. */
export function rolling(records: readonly Timeline[], now_ms: number, window_ms = CONTAIN_WINDOW_MS): Rolling {
  const at = (r: Timeline): number | null => r.marks.t8 ?? r.marks.t7 ?? r.marks.t6 ?? r.marks.t4 ?? r.marks.t0;
  const inWindow = records.filter((r) => {
    const t = at(r);
    return t !== null && t <= now_ms && now_ms - t < window_ms;
  });
  const real = inWindow.filter((r) => !r.drill);
  const roll = (name: RollingFigure): FigureRoll => {
    const vs = real.map((r) => r.figures_s[name]).filter((v): v is number => v !== null);
    return { n: vs.length, p50: nearestRank(vs, 0.5), p95: nearestRank(vs, 0.95) };
  };
  return {
    figures: {
      detect_to_plan: roll("detect_to_plan"),
      sign_to_now_tranche: roll("sign_to_now_tranche"),
      time_to_contain: roll("time_to_contain"),
    },
    full: { contained: real.filter((r) => r.contained.state === "contained").length, of: real.length },
    drills: inWindow.length - real.length,
  };
}

export const ROLLING_WORDS = Object.freeze({
  title: "Time to contain, last 30 days",
  detect_to_plan: "Warden detect to plan",
  sign_to_now_tranche: "Sign to first steps in effect",
  time_to_contain: "Time to contain",
  p50: "Median",
  p95: "95th percentile",
  cases: (n: number) => plural(n, "plan"),
  // A reader is wired and read its records: none in the window is a fact about the window. The records are response
  // plans' alone, so the sentence says so: a single action that took effect is counted elsewhere, never denied here.
  none: "No response plan recorded in the last 30 days. This card counts response plans only.",
  lead: (median: string, n: number) => `Time to contain: ${median} median, over ${plural(n, "plan")}.`,
  full: (contained: number, of: number) => `${contained} of ${plural(of, "plan")} contained in full.`,
  drills: (n: number) => `${plural(n, "test run")} not counted.`,
  unread: failureCopy`The contain records could not be read just now. Nothing here claims no plan ran. The action timeline is incomplete. Check the case in Defend.`,
  // No reader is wired: said plainly, never as "none recorded".
  not_wired: "The contain records are not available on this install yet.",
  not_recorded: "not recorded",
  refused: (n: number) => `${plural(n, "record")} did not parse and ${n === 1 ? "is" : "are"} not counted.`,
  // The promise rides on the row it is made for, with whether the 30 days kept it.
  row_promise: (s: number, p95: number | null) =>
    `Promise: 95th percentile at most ${s} s${p95 === null ? "; not measured yet" : p95 > s ? "; over" : "; met"}.`,
  includes_sign: "Time to contain includes the time a person takes to review the plan and sign it.",
  // A figure past its promise is said in words beside the promise, never only by a colour.
  over: (figure: string, p95: string) => `${figure} is over the promise: ${p95} at the 95th percentile.`,
} as const);

export const HOUR_MS = 3_600_000;

export interface HourFigures {
  readonly detect_to_plan: FigureRoll;
  readonly plan_builder: FigureRoll;
  readonly verifier_wake: FigureRoll;
}

/**
 * The last hour's figures for Health's lane block. Plan-builder latency is the case seeded to the plan ready (T4 − T3).
 */
export function lastHour(records: readonly Timeline[], now_ms: number): HourFigures {
  const recent = records.filter((r) => {
    const t = r.marks.t4 ?? r.marks.t7 ?? r.marks.t8;
    return !r.drill && t !== null && t <= now_ms && now_ms - t < HOUR_MS;
  });
  const roll = (vs: readonly (number | null)[]): FigureRoll => {
    const xs = vs.filter((v): v is number => v !== null);
    return { n: xs.length, p50: nearestRank(xs, 0.5), p95: nearestRank(xs, 0.95) };
  };
  return {
    detect_to_plan: roll(recent.map((r) => r.figures_s.detect_to_plan)),
    plan_builder: roll(recent.map((r) => between(r.marks.t3, r.marks.t4))),
    verifier_wake: roll(recent.map((r) => between(r.marks.t6, r.marks.t7))),
  };
}

/** An hour in which nothing reached a plan: a measured nothing, not missing data. */
export const LANE_NONE_WORDS = Object.freeze({
  latency: "No case reached a plan request in the last hour, so there is no time from call to plan to show.",
  contain: "No response plan was built in the last hour, so there is no time to contain to show.",
});

export const HEALTH_CONTAIN_WORDS = Object.freeze({
  title: "Time to contain, last hour",
  detect_to_plan: "Warden detect to plan",
  plan_builder: "Plan builder, case to plan",
  verifier_wake: "Verifier, signature to first step",
  unread: failureCopy`The contain records could not be read just now, so the last hour's figures are not shown. The action timeline is incomplete. Check the case in Defend.`,
  promise: (s: number, over: boolean) => ` against ${s} s${over ? ": over the promise" : ""}`,
} as const);

type OriginKind = "principal" | "session" | "access_key" | "source_ip" | "asn" | "user_agent" | "workload";

const BREAK_IN: Readonly<Record<OriginKind, string>> = {
  access_key: "A leaked key is breaking in.",
  principal: "A stolen identity is breaking in.",
  session: "A stolen session is breaking in.",
  workload: "A taken-over server is breaking in.",
  source_ip: "Someone is breaking into your AWS accounts.",
  asn: "Someone is breaking into your AWS accounts.",
  user_agent: "Someone is breaking into your AWS accounts.",
};

/** "‹a›", "‹a› and ‹b›", "‹a›, ‹b› and 2 more": estate names kept as their own parts. */
function namesList(names: readonly Estate[], more: number): Sentence {
  const parts: (string | Estate)[] = [];
  names.forEach((n, i) => {
    if (i > 0) parts.push(i === names.length - 1 && more === 0 ? " and " : ", ");
    parts.push(n);
  });
  if (more > 0) parts.push(` and ${more} more`);
  return parts as Sentence;
}

const KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{12,124}$/;

/** The last four characters of a case's origin key, when it is one and its id has an access key id's form. */
export function originKeyEnd(
  actors: readonly { readonly kind: string; readonly role_in_case: string; readonly value: Estate }[],
): string | null {
  const o = actors.find((a) => a.role_in_case === "origin");
  return o?.kind === "access_key" && KEY_ID.test(o.value.estate) ? o.value.estate.slice(-4) : null;
}

/** Now under attack: the banner, its one action, the meter, and the page below it. */
export const NOW_ATTACK_WORDS = Object.freeze({
  details: "Details",
  no_case_response: "No case-wide response available.",
  reach_summary: (confirmed: number, complete: boolean) =>
    `Confirmed reach: ${confirmed}${complete ? "" : " · incomplete"}. Details`,
  quiet: (age: string) => `Quiet for ${age} · coverage complete. Contain or sign to close.`,
  eyebrow: CASE_STATUS_WORDS.active_attack,
  // When the attack began, as its mail dates it; a record that does not carry it counts the case's opening.
  since: (at: string) => `since ${at}, for`,
  opened_suspected: (at: string) => `(the case was opened ${at} as suspected)`,
  open_for: "case open for",
  opened: "Case opened",
  // At most eight words, from what started the case; the case's own sentence sits under it.
  // A leaked key is named by its last four characters when its id is an access key id, as Needs you names it.
  headline: (origin: OriginKind | null, keyEnd: string | null = null) =>
    origin === "access_key" && keyEnd !== null
      ? `A leaked key ending ${keyEnd} is breaking in.`
      : origin === null
        ? BREAK_IN.source_ip
        : BREAK_IN[origin],
  drafting: "It appears here, ready to review, as soon as it is built.",
  drafting_why:
    "Fixed code picks one step for each thing the attacker created; no model chooses steps. Nothing runs until an approver signs.",
  ready_why: "Each step can be undone; Warden redrafts the plan if the attack changes.",
  // What is at risk is named, never only counted: "Tracking 7: the key and 6 it made · 0 of 7 contained · can reach ‹…›".
  numbers: (tracked: string, held: number, total: number, reach: Sentence): Sentence => [
    `Tracking ${total}: ${tracked} · ${held} of ${total} contained · `,
    ...reach,
  ],
  /** The first things in reach by name, the rest counted; or that nothing sensitive is, and whether that is settled. */
  reach: (names: readonly Estate[], all: number, complete: boolean): Sentence =>
    names.length === 0
      ? [complete ? "nothing sensitive in reach" : "nothing sensitive in reach so far"]
      : ["can reach ", ...namesList(names, all - names.length)],
  more: "Why?",
  need_drafting: "Plan being drafted",
  coach: "Next: review the plan, then sign once with your passkey. Nothing runs until you do.",
  over: "When the attack is over",
  better_head: "Make Warden better",
  better: (open: number) =>
    open === 0
      ? "Every AWS feature Warden can use is on."
      : `${plural(open, "AWS feature")} ${open === 1 ? "is" : "are"} off or partly on; turning ${open === 1 ? "it" : "them"} on lets Warden see more.`,
  better_link: "See what to turn on",
  // Data events off: a read cannot be seen either way, so the line never says none was seen.
  reach_unseen: "Can read; Warden did not check object reads.",
});

/** The same title wherever the console names a case. */
export function caseHeadline(
  c: Pick<Case, "headline" | "status" | "actors"> & Partial<Pick<Case, "evidence">>,
): Sentence {
  if (c.status !== "active_attack") {
    if (
      !c.headline.some(
        (word) => typeof word === "string" && word.includes("CloudTrail logging stopped or trail deleted"),
      )
    )
      return c.headline;
    const trailCalls =
      c.evidence?.filter((e) => e.source === "cloudtrail" && ["StopLogging", "DeleteTrail"].includes(e.name)) ?? [];
    if (
      trailCalls.length > 0 &&
      trailCalls.every((e) => e.fields.some((f) => f.field === "outcome" && f.value.estate === "refused"))
    )
      return ["CloudTrail logging change attempted and refused"];
    return trailCalls.some((e) => e.fields.some((f) => f.field === "outcome" && f.value.estate === "succeeded"))
      ? c.headline
      : ["CloudTrail logging change could not be verified"];
  }
  const origin = c.actors.find((a) => a.role_in_case === "origin");
  return origin === undefined ? c.headline : [NOW_ATTACK_WORDS.headline(origin.kind, originKeyEnd(c.actors))];
}
