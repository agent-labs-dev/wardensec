// The words of the Health verdict (.2): one headline per verdict, one fixed sentence per check and status, and the one
// runbook each check names.

import { HEALTH_CHECK_IDS } from "./labels.js";
import type { HealthVerdict, RunTelemetry } from "./telemetry.js";

type StepLabel = RunTelemetry["steps"][number]["step"];

export type HealthCheckId = (typeof HEALTH_CHECK_IDS)[number];
export type CheckStatus = "pass" | "attention" | "fail" | "unknown";

interface CheckWords {
  // What the check watches, as a noun phrase for the unknown sentence.
  what: string;
  pass: string;
  attention: string;
  fail: string;
  runbook: string;
}

const w = (what: string, pass: string, attention: string, fail: string, runbook: string): CheckWords => ({
  what,
  pass,
  attention,
  fail,
  runbook,
});

// Checks with no attention (or no fail) condition still get a sentence for it: the status is never produced, but every
// status has words.
export const CHECK_WORDS: Readonly<Record<HealthCheckId, CheckWords>> = Object.freeze({
  "cadence.full": w(
    "whether full runs finish on time",
    "Full runs are finishing on time.",
    "The full run is late, or started late twice this week.",
    "No full run has finished since it was due.",
    "R-missed-run",
  ),
  "cadence.log": w(
    "whether change checks finish on time",
    "Change checks are finishing on time.",
    "The change check is late.",
    "No change check has made its reads and written its results in 90 minutes.",
    "R-missed-run",
  ),
  "cadence.orders": w(
    "whether standing-order runs finish on time",
    "Standing-order runs are finishing on time.",
    "The standing-order run is late.",
    "No standing-order run has finished in 15 minutes.",
    "R-missed-run",
  ),
  "run.state": w(
    "how the newest full run ended",
    "The newest full run completed.",
    "The newest full run did not read or finish everything.",
    "The newest full run failed or died.",
    "R-missed-run",
  ),
  "run.died": w(
    "whether runs died",
    "No run died in the last day.",
    "One run died in the last day.",
    "Two or more runs died in the last day.",
    "R-missed-run",
  ),
  "coverage.reads": w(
    "how much of the environment the newest full run read",
    "The newest full run read what it wanted to read.",
    "The newest full run missed some reads.",
    "The newest full run missed too many reads, or most of one place.",
    "R-14",
  ),
  "coverage.places": w(
    "whether every known place is in scope",
    "Every known place is in scope.",
    "Some known places are not in scope.",
    "A place outside the scope appeared since the previous run.",
    "R-15",
  ),
  "coverage.families": w(
    "whether every event family was observed",
    "Every event family was observed.",
    "An event family went unobserved in the newest full run.",
    "An event family went unobserved in three full runs in a row.",
    "R-14",
  ),
  "freshness.trail": w(
    "how fresh the trail is",
    "The trail is fresh.",
    "The trail is more than 20 minutes behind.",
    "The trail is more than an hour behind.",
    "R-03",
  ),
  "steps.budget": w(
    "whether steps fit their time budgets",
    "Every step fits its time budget.",
    "A step ran past its time budget or keeps running close to it; the scan's results are complete.",
    "A step ran out of its time budget and was stopped before it wrote all its results.",
    "R-01",
  ),
  memory: w(
    "memory use",
    "Memory use is within its limits.",
    "Memory use keeps running close to its limit.",
    "Memory use reached its limit.",
    "R-01",
  ),
  "chain.run": w(
    "whether the run record chain verifies",
    "The run record chain verifies.",
    "The run record chain needs a look.",
    "The run record chain does not verify.",
    "R-run-forged",
  ),
  "chain.authority": w(
    "the signed records chain",
    "The signed records chain is in order.",
    "A signed record was refused or is waiting out its lock.",
    "The signed records chain has a critical problem.",
    "R-01",
  ),
  "chain.defend": w(
    "the Defend ledger",
    "The Defend ledger verifies.",
    "The Defend ledger needs a look.",
    "The Defend ledger is broken or was tampered with.",
    "R-01",
  ),
  "defend.sweep": w(
    "whether the Defend verifier is sweeping",
    "The Defend verifier is sweeping.",
    "Defend is paused.",
    "The Defend verifier has been silent for 10 minutes.",
    "R-01",
  ),
  "witness.fresh": w(
    "whether the Watchdog is speaking",
    "The Watchdog watched account recently.",
    "The Watchdog needs a look.",
    "The Watchdog has not spoken in 20 minutes, cannot be verified, or is absent.",
    "R-01",
  ),
  "witness.checks": w(
    "the Watchdog's integrity checks",
    "Every Watchdog integrity check passed.",
    "A Watchdog integrity check went unread twice.",
    "A Watchdog integrity check failed.",
    "R-01",
  ),
  "self.critical": w(
    "Warden's checks on its own install",
    "Warden's checks on its own install found nothing serious.",
    "A check Warden makes on its own install found a serious problem.",
    "A check Warden makes on its own install found a critical problem.",
    "R-01",
  ),
  "assurance.drift": w(
    "whether this environment is still set up as signed",
    "This environment is set up as signed.",
    "This environment needs a look against what was signed.",
    "How this environment is set up departed from what was signed.",
    "R-01",
  ),
  "model.canary": w(
    "the planner's canaries",
    "The planner's canaries are quiet.",
    "A planner canary came back, or the planner tripped.",
    "The planner needs a look.",
    "R-01",
  ),
  "model.spend": w(
    "planner spend",
    "Planner spend is within its cap.",
    "Planner spend is near its daily cap, or reported cost disagrees with list cost.",
    "Planner spend needs a look.",
    "R-01",
  ),
  license: w(
    "the license",
    "The license is valid.",
    "The license needs renewing or replacing. Watching continues.",
    "The license needs renewing or replacing. Watching continues.",
    "R-01",
  ),
  "delivery.notify": w(
    "whether notifications are delivered",
    "Notifications are being delivered.",
    "The newest notification failed on every channel.",
    "Notifications are not being delivered.",
    "R-03",
  ),
  "export.lag": w(
    "whether exports keep up",
    "Exports are keeping up.",
    "An export has a backlog older than two run intervals.",
    "An export has stopped.",
    "R-03",
  ),
  "alarms.pager": w(
    "the paging alarms",
    "No paging alarm is firing.",
    "A paging alarm had had too little data for over a day when Warden last read it.",
    "A paging alarm was firing when Warden last read it; Now names it, with when it was read.",
    "R-03",
  ),
  "obs.telemetry": w(
    "whether run telemetry was written",
    "Run telemetry was written.",
    "The newest run record has no telemetry.",
    "The newest full run the Watchdog saw has no telemetry.",
    "R-01",
  ),
  "obs.rollup": w(
    "the daily and monthly rollups",
    "The rollups are complete and sealed.",
    "A rollup is missing or unsealed.",
    "The rollups need a look.",
    "R-01",
  ),
  "obs.scrape": w(
    "whether the metrics endpoint is scraped",
    "The metrics endpoint is being scraped.",
    "A scraper has not scraped for two hours, or scraped early.",
    "The metrics endpoint is not being scraped.",
    "R-01",
  ),
  "obs.filters": w(
    "whether the log filters and alarms match the release",
    "The log filters and alarms match the release.",
    "The log filters and alarms need a look.",
    "A log filter or alarm is missing or differs from the release.",
    "R-03",
  ),
  "obs.projection": w(
    "the metrics projection",
    "The metrics projection is fresh.",
    "The metrics projection is more than 30 minutes old.",
    "The metrics projection is stale.",
    "R-01",
  ),
  "log.override": w(
    "the log level",
    "Logging is at its signed level.",
    "The log level needs a look.",
    "A log level override is in force.",
    "R-01",
  ),
});

export function checkSentence(id: HealthCheckId, status: CheckStatus): string {
  const words = CHECK_WORDS[id];
  return status === "unknown" ? `Warden cannot tell ${words.what}.` : words[status];
}

// defend.sweep at attention past the tick's limit: a deployment whose window passed; a pause keeps the tick inside it.
const DEFEND_UNDEPLOYED = "Defend's verifier had made no healthy sweep when Warden last read it.";

/** A check row's sentence: its status's words, and for defend.sweep at attention which of its two facts it is. */
export function checkRowSentence(c: {
  readonly id: HealthCheckId;
  readonly status: CheckStatus;
  readonly value: number | null;
  readonly target: number | null;
}): string {
  const undeployed =
    c.id === "defend.sweep" && c.status === "attention" && c.value !== null && c.target !== null && c.value > c.target;
  return undeployed ? DEFEND_UNDEPLOYED : checkSentence(c.id, c.status);
}

export function checkRunbook(id: HealthCheckId): string {
  return CHECK_WORDS[id].runbook;
}

// Each run step as a reader names it.
const STEP_WORDS: Readonly<Record<StepLabel, string>> = Object.freeze({
  boot: "start-up",
  selfcheck: "self-check",
  scope: "scope",
  collect_aws: "AWS read",
  collect_k8s: "Kubernetes read",
  vulns: "vulnerability match",
  normalise: "tidy-up",
  diff: "change comparison",
  graph: "access graph",
  rules: "rules",
  investigate: "investigation",
  late_meta: "late signals",
  learn: "baseline",
  cases: "cases",
  render: "digest",
  persist_post: "save and post",
  agents: "agents",
  exit: "exit",
  model: "model",
});

const seconds = (ms: number): string => {
  const s = Math.round(ms / 100) / 10;
  return `${Number.isInteger(s) ? s.toFixed(0) : s.toFixed(1)} s`;
};
// An overrun that rounds to nothing still reads as one.
const past = (ms: number): string => (ms < 50 ? "under 0.1 s" : seconds(ms));
const reads = (n: number): string => `${n} ${n === 1 ? "read" : "reads"}`;

const STEP_NOTE = /^STEP_([A-Z0-9_]+)_(OVERRAN|BREACHED)$/;

type PastWall = { readonly step: StepLabel; readonly duration_ms: number; readonly wall_ms: number };
const stepNames = (steps: readonly PastWall[]): string => {
  const names = steps.map((s) => STEP_WORDS[s.step]);
  return names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
};

/** Steps that returned past their budget: "its rules step ran longer than its budget (15.8 s of 15 s)". */
export function stepsPastWall(steps: readonly PastWall[]): string {
  const each = steps.map((s) => `${seconds(s.duration_ms)} of ${seconds(s.wall_ms)}`);
  return steps.length === 1
    ? `its ${stepNames(steps)} step ran longer than its budget (${each[0]})`
    : `its ${stepNames(steps)} steps ran longer than their budgets (${each.join("; ")})`;
}

/** A step that failed: "it failed at its AWS read step". */
export const stepFailed = (step: StepLabel): string => `it failed at its ${STEP_WORDS[step]} step`;

/** Steps the run stopped waiting for: "the run stopped waiting for its rules step at 20 s, past its 15 s budget". */
export function stepsStopped(steps: readonly PastWall[]): string {
  const one = steps[0];
  return steps.length === 1 && one !== undefined
    ? `the run stopped waiting for its ${stepNames(steps)} step at ${seconds(one.duration_ms)}, past its ${seconds(one.wall_ms)} budget`
    : `the run stopped waiting for its ${stepNames(steps)} steps past their budgets`;
}

/** A step note (run/lifecycle.ts) in words: the step, and whether it returned late (OVERRAN) or never (BREACHED). */
export function stepNote(note: string): { readonly name: string; readonly late: boolean } | null {
  const m = STEP_NOTE.exec(note);
  if (m?.[1] === undefined) return null;
  const key = m[1].toLowerCase();
  const name = Object.hasOwn(STEP_WORDS, key) ? STEP_WORDS[key as StepLabel] : key.replace(/_/g, " ");
  return { name, late: m[2] === "OVERRAN" };
}

export function onlyLateSteps(notes: readonly string[]): boolean {
  return notes.length > 0 && notes.every((n) => stepNote(n)?.late === true);
}

/** The steps.budget sentence for one overrun step: its name, how long it ran, its budget and what it left out. */
export function stepBudgetSentence(o: {
  step: StepLabel;
  duration_ms: number;
  wall_ms: number;
  cut: boolean;
  missing?: number;
}): string {
  const name = STEP_WORDS[o.step];
  const ran = `The ${name} step ran out of its ${seconds(o.wall_ms)} budget at ${seconds(o.duration_ms)}`;
  if (o.cut && o.missing !== undefined)
    return `${ran} and stopped with ${reads(o.missing)} not made; the scan's results are missing them.`;
  return o.cut
    ? `${ran} and was stopped.`
    : `The ${name} step took ${seconds(o.duration_ms)}, ${past(o.duration_ms - o.wall_ms)} past its ${seconds(o.wall_ms)} budget; its results are complete.`;
}

// What the console and CLI say beside the full verdict (3.6.1, rule 6).
export const OUTSIDE_CONSOLE = "Outside the console, Warden reports only whether it is watching, never what it saw.";

// The reason an unknown verdict gives (3.6.1, rule 1).
export const UNKNOWN_REASON = "No full run's telemetry can be read, and no verified Watchdog statement exists.";

// One vocabulary (W01): the two kinds of scan, by the names every page gives them.
export { SCAN_KIND_WORDS } from "../model/scanner-words.js";

export const HEADLINES = Object.freeze({
  // One vocabulary (W01): the daily read of everything is the "full scan", the hourly read of what changed is the
  // "change check". Neither is ever just "a run".
  // No count of reads: the Reads tile and every page count the newest full scan's reads one way (the read model).
  healthy: "Watching. Full scan {full_ago}.{log_part}{witness_part}",
  attention: "Watching, with {n} {things} to look at. First: {check_sentence}",
  // While an attack is in progress the account is not calm: Health says what it read, never "Watching".
  healthy_attack: "Full scan {full_ago}.{log_part}{witness_part}",
  attention_attack: "{n} {things} to look at. First: {check_sentence}",
  // A failing check says what failed, never that the watch stopped: whether Warden is watching is the console's own
  // verdict from its reads (Now), and a check that fails, a paging alarm among them, is one thing to fix.
  failing: "A check Warden runs on itself is failing. {check_sentence}{since_part}",
  unknown: "Warden cannot tell whether it is watching. {reason}",
} as const);

export function ago(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 90) return "just now";
  const m = Math.round(s / 60);
  if (m < 90) return `${m} minutes ago`;
  const h = Math.round(s / 3600);
  if (h < 48) return `${h} hours ago`;
  return `${Math.round(s / 86_400)} days ago`;
}

const sentenceFor = (v: HealthVerdict, wanted: CheckStatus[]): string => {
  const id = v.slots.check;
  if (id === undefined) return "";
  const c = v.checks.find((x) => x.id === id);
  if (c !== undefined && wanted.includes(c.status)) return checkRowSentence(c);
  return checkSentence(id, wanted[0] as CheckStatus);
};

// The headline of a verdict, filled from its typed slots only. Its ages are as of the verdict; `elapsedS`, the seconds
// since then, ages them to the reader's now, so a headline read later never says "2 minutes ago" for an older check.
// `agoOf` says each age (default: ago); a page that keeps the ages current passes its own.
export function headlineText(
  v: HealthVerdict,
  elapsedS = 0,
  agoOf: (seconds: number) => string = ago,
  underAttack = false,
): string {
  const s = v.slots;
  const later = Number.isFinite(elapsedS) && elapsedS > 0 ? elapsedS : 0;
  const age = (n: number): string => agoOf(n + later);
  switch (v.headline) {
    case "healthy":
      return (underAttack ? HEADLINES.healthy_attack : HEADLINES.healthy)
        .replace("{full_ago}", s.full_ago_s === undefined ? "at an unknown time" : age(s.full_ago_s))
        .replace("{log_part}", s.log_ago_s === undefined ? "" : ` Change check ${age(s.log_ago_s)}.`)
        .replace(
          "{witness_part}",
          s.witness_ago_s === undefined ? "" : ` The Watchdog agreed ${age(s.witness_ago_s)}.`,
        );
    case "attention": {
      const n = s.n ?? 1;
      return (underAttack ? HEADLINES.attention_attack : HEADLINES.attention)
        .replace("{n}", String(n))
        .replace("{things}", n === 1 ? "thing" : "things")
        .replace("{check_sentence}", sentenceFor(v, ["attention", "unknown"]));
    }
    case "failing":
      return HEADLINES.failing
        .replace("{check_sentence}", sentenceFor(v, ["fail"]))
        .replace("{since_part}", s.since === undefined ? "" : ` Since ${s.since}.`);
    case "unknown":
      return HEADLINES.unknown.replace("{reason}", UNKNOWN_REASON);
  }
}

export { HEALTH_CHECK_IDS };
