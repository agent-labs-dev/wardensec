import { DISPLAY_SWAPS, displayWords } from "../../defend/display-words.js";
import {
  ADMIN_WORDS,
  CONSUMER_WORDS,
  IMPACT_WORDS,
  NOT_SELF_UNDONE,
  STOPS_IDENTITY,
  TARGET_NOUNS,
} from "../../defend/impact-words.js";
import {
  actionWords,
  describeTarget,
  HELD_HEADING,
  HELD_PREVIEW,
  KEEPER_TASK_TEMPLATES,
  PLAN_CAVEAT_WORDS,
  PLAN_REFUSAL_WORDS,
  quarantineName,
} from "../../defend/plan-words.js";
import { CAVEAT_WORDS, cutoffPolicyWords, REFUSAL_WORDS } from "../../defend/words.js";
import type { DefendTarget } from "../../verifier/parse.js";
import type { PlanBody, Step } from "../../verifier/plan/records.js";
import type { PlanState, PlanStepStatus } from "../model/cases.js";
import { SESSION_CUTOFF_WORDS } from "../words/session-cutoff.js";

// the fixed words for a plan's and a step's state. A leaf: the page renders them and the client script carries the same
// table (client-plan.ts), so a status the poller writes reads exactly as the server would have drawn it.

export const STEP_STATUS_WORDS: Readonly<Record<PlanStepStatus, string>> = Object.freeze({
  pending: "Waiting",
  running: "Running",
  done: "Done",
  failed: "Failed",
  undone: "Undone",
  stopped: "Stopped",
});

/** How long every step of a group lasts. */
export const eachUndoes = (box: string): string => `Each undoes itself after ${box}.`;

export const PLAN_STATE_WORDS: Readonly<Record<PlanState, string>> = Object.freeze({
  drafted: "Waiting for a signature",
  signed: "Signed: starting",
  running: "Running",
  done: "Done",
  partly_failed: "Done, with failed steps",
  stopped: "Stopped",
  expired: "Expired unsigned",
  superseded: "Replaced by a newer draft",
});

// planWords() (src/defend/plan-words.ts) renders the words a keeper signs: they are in the plan's hashed preview and in
// the recorded golden vectors, so they never change here. This is only the reading layer drawn beside them. It names
// each actor by a handle resolved from the plan body itself ("the leaked key", "key ending 0002", "user ‹ci-deploy›"),
// never by its ActorId, and it uses the plainer words of src/defend/display-words.ts for the few signed phrases that
// read badly. The signer ports planBlocks() field for field (src/signer/page.ts PLAN_BLOCKS_JS) and a test holds the
// two equal, except that the signer draws a console-chosen name beside the whole 12-digit id, not the shortened one.

export { DISPLAY_SWAPS, displayWords };

/** An account as the reading layer names it: `alias (4444…6666)` when the install knows its alias, else its id. */
export function accountWords(id: string, alias?: string): string {
  return alias === undefined || alias === "" ? id : `${alias} (${id.slice(0, 4)}…${id.slice(-4)})`;
}

export type AliasOf = (account: string) => string | undefined;
const NO_ALIAS: AliasOf = () => undefined;

const lastSegment = (arnOrPath: string): string => arnOrPath.slice(arnOrPath.lastIndexOf("/") + 1);
const arnAccount = (arn: string): string => arn.split(":")[4] ?? "";
export const targetAccount = (t: DefendTarget): string =>
  t.cloud === "aws" ? String(t.account) : arnAccount(String(t.cluster_arn));

export function targetDisplay(t: DefendTarget, aliasOf: AliasOf = NO_ALIAS, sharedAccount?: string): string {
  const id = targetAccount(t);
  const account = id === sharedAccount ? "" : ` in ${accountWords(id, aliasOf(id))}`;
  return describeTarget(t, account);
}

const isKey = (t: DefendTarget): boolean => t.cloud === "aws" && t.type === "iam.access_key";
// The order a handle is chosen in when one actor has several steps (an origin key is fenced as a user and turned off
// as a key): the key first, then the identity, then what runs as it.
const HANDLE_ORDER = ["iam.access_key", "iam.user", "iam.role", "ec2.instance"];
const handleRank = (t: DefendTarget): number => {
  const i = t.cloud === "aws" ? HANDLE_ORDER.indexOf(String(t.type)) : -1;
  return i < 0 ? HANDLE_ORDER.length : i;
};

/**
 * An ActorId as a person reads it, resolved from the plan's own steps: the step that contains that actor names it.
 * The case's first key (a key step nothing in the case created) is "the leaked key"; never the id itself.
 */
export function actorHandle(steps: readonly Step[], id: string): string {
  const mine = steps.filter((s) => s.actor_ids.includes(id as Step["actor_ids"][number]));
  const best = [...mine].sort((a, b) => handleRank(a.target) - handleRank(b.target))[0];
  if (best === undefined) return "an actor outside this plan";
  if (isKey(best.target) && best.facts.created === undefined && best.entry === "lineage") return "the leaked key";
  return describeTarget(best.target, null);
}

/** The steps that turn the leaked key off: a key step of the case that nothing in the case created. */
export function leakedKeySteps(steps: readonly Step[]): readonly Step[] {
  return steps.filter((s) => isKey(s.target) && s.facts.created === undefined && s.entry === "lineage");
}

export function originHandle(steps: readonly Step[]): string {
  return leakedKeySteps(steps).length === 0 ? "the attacker" : "the leaked key";
}

/** "In use by pods. After release they need a restart": the first thing the plan records about the target's use. */
export interface UseLine {
  readonly text: string;
  readonly tone: "plain" | "amber" | "muted";
}

type UseSource = "created" | "consumers" | "outside_use" | "role_used_last_hour" | "workload_sessions_fail" | null;

function useOf(body: Pick<PlanBody, "steps" | "created">, s: Step): readonly [UseLine, UseSource] {
  const f = s.facts;
  const amber = (text: string, from: UseSource) => [{ text, tone: "amber" }, from] as const;
  if (f.created !== undefined) {
    const mins = Math.floor((utcMs(body.created) - utcMs(f.created.at)) / 60_000);
    const text = `Made ${mins < 1 ? "under a minute" : `${mins} min`} ago by ${actorHandle(body.steps, f.created.by)}`;
    return [{ text, tone: "plain" }, "created"];
  }
  if (f.consumers !== undefined) {
    const kinds = [...new Set(f.consumers.kinds.map((k) => CONSUMER_WORDS[k]))];
    return amber(`In use by ${listed(kinds)}. After release they need a restart`, "consumers");
  }
  if (f.outside_use !== undefined) {
    const { addresses, last_at } = f.outside_use;
    return amber(
      `Used from ${many(addresses, "address", "addresses")} outside your network in the last 30 days, last at ${last_at.slice(0, 10)} ${hm(last_at)}`,
      "outside_use",
    );
  }
  if (s.caveats.includes("role_used_last_hour")) return amber("Used in the last hour", "role_used_last_hour");
  if (s.caveats.includes("workload_sessions_fail")) return amber("Workloads use this target", "workload_sessions_fail");
  return [{ text: "Recent use not read", tone: "muted" }, null];
}

function createdWords(steps: readonly Step[], created: NonNullable<Step["facts"]["created"]>): string {
  return `Created ${created.at.replace("T", " ").replace("Z", " UTC")} by ${actorHandle(steps, created.by)}.`;
}

/** Expand only the generated creation note. The signed plan and its canonical comparison remain unchanged. */
export function previewLines(plan: Pick<PlanBody, "steps"> & { preview: readonly string[] }): string[] {
  return plan.preview.map((line) => {
    const match = /^\((\d+)\) Created (?:under a minute|\d+ min) ago by (a\/[\w-]+)\.$/.exec(line);
    const created = match && plan.steps.find((step) => step.n === Number(match[1]))?.facts.created;
    return created && created.by === match?.[2]
      ? `(${match[1]}) ${createdWords(plan.steps, created)}`
      : testRunPreviewLine(line);
  });
}

const utcMs = (iso: string): number => Date.parse(iso);
const hm = (iso: string): string => `${iso.slice(11, 16)} UTC`;
const many = (n: number, one: string, more: string): string => `${n} ${n === 1 ? one : more}`;
const listed = (xs: readonly string[]): string =>
  xs.length < 2 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
function boxWords(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0 && m > 0) return `${h} h ${m} min`;
  return h > 0 ? `${h} h` : `${m} min`;
}

export interface StepBlock {
  readonly n: number;
  readonly verb: string;
  readonly secure: boolean;
  readonly target: string;
  readonly held: boolean;
  readonly critical: boolean;
  readonly does: string;
  /** What the customer loses while the step is in place. */
  readonly impact: string;
  readonly use: UseLine;
  /** False for a step whose end puts nothing back. */
  readonly self_undo: boolean;
  /** Look-alikes, consumers, caveats, the dry run: muted lines under the target. Nothing the use line says already. */
  readonly notes: readonly string[];
  readonly box: string;
  readonly undo: string;
}

/** What breaks if this plan is signed, in the order a person asks: what runs, what stops, who is left, how it ends. */
export interface PlanDecision {
  readonly when: string;
  /** At most four steps: critical ones first, then those with a sign of use, then the plan's order. */
  readonly stops: readonly {
    readonly n: number;
    readonly target: string;
    readonly impact: string;
    readonly use: UseLine;
  }[];
  readonly more: number;
  readonly admin: { readonly state: "found" | "not_confirmed" | "checked"; readonly text: string };
  /** Empty when no step undoes itself. */
  readonly ends: string;
  readonly not_self_undone: readonly number[];
  /** The same in one paragraph, beside the button on the case. */
  readonly one_line: string;
}

export interface PlanBlocks {
  readonly decision: PlanDecision;
  readonly counts: string;
  readonly steps: readonly StepBlock[];
  /** "After you sign, anything new the leaked key or what it created makes is contained as it appears (…)." */
  readonly follow: string | null;
  /** The same clause once the plan is signed. */
  readonly follow_signed: string | null;
  /** "It follows 3 keys, 3 users and 2 roles that created others." */
  readonly follow_from: string | null;
  readonly tasks: readonly string[];
}

type CaveatId = Step["caveats"][number];
function caveatDisplay(c: CaveatId, t: DefendTarget, aliasOf: AliasOf): string {
  if (c === "last_admin_path") {
    const id = targetAccount(t);
    return `This plan affects every verified administrator in account ${accountWords(id, aliasOf(id))}.`;
  }
  return displayWords(
    (CAVEAT_WORDS as Readonly<Record<string, string>>)[c] ??
      (PLAN_CAVEAT_WORDS as Readonly<Record<string, string>>)[c] ??
      "",
  );
}

/** One step as a block: what it does to what, then the muted lines a keeper checks before signing. */
export function stepBlock(body: Pick<PlanBody, "steps" | "created">, s: Step, aliasOf: AliasOf = NO_ALIAS): StepBlock {
  const w = actionWords(s.act);
  const notes: string[] = [];
  const policy = cutoffPolicyWords(s.binding.forward);
  if (policy !== null) notes.push(policy);
  const f = s.facts;
  const [use, from] = useOf(body, s);
  if (f.look_alike_of !== undefined) {
    const id = arnAccount(f.look_alike_of);
    notes.push(
      `Its name looks like ${quarantineName(lastSegment(f.look_alike_of))} in ${accountWords(id, aliasOf(id))}: compare the full name before you sign.`,
    );
  }
  if (s.entry === "linked") notes.push(displayWords("Linked by behaviour, not by lineage: confirm."));
  if (s.act === "aws.iam.role.fence" && f.consumers !== undefined && from !== "consumers") {
    notes.push(SESSION_CUTOFF_WORDS.workload);
  }
  for (const c of s.caveats) if (c !== from) notes.push(caveatDisplay(c, s.target, aliasOf));
  if (s.effective === "partial") notes.push("This step takes effect only in part.");
  if (s.dry_run.outcome === "already") notes.push("The dry run found it already in place.");
  if (s.dry_run.code !== undefined) {
    notes.push(
      displayWords(
        `The dry run says it would fail: ${(REFUSAL_WORDS as Readonly<Record<string, string>>)[s.dry_run.code] ?? (PLAN_REFUSAL_WORDS as Readonly<Record<string, string>>)[s.dry_run.code] ?? s.dry_run.code}`,
      ),
    );
  }
  return {
    n: s.n,
    verb: displayWords(w.name),
    secure: s.stage === "secure",
    target: targetDisplay(s.target, aliasOf),
    held: s.tranche === "held",
    critical: s.class === "critical",
    does: displayWords(w.does),
    impact: IMPACT_WORDS[s.act],
    use,
    self_undo: !NOT_SELF_UNDONE.includes(s.act),
    notes,
    box: boxWords(s.time_box_s),
    undo: displayWords(w.undo),
  };
}

function followFrom(src: NonNullable<PlanBody["follow"]>["sources"]): string | null {
  const users = src.principal_arns.filter((a) => a.includes(":user/")).length;
  const roles = src.principal_arns.length - users;
  const parts = [
    [src.access_key_ids.length, "key", "keys"],
    [users, "user", "users"],
    [roles, "role", "roles"],
    [src.issuer_role_arns.length, "role that created others", "roles that created others"],
  ] as const;
  const said = parts.filter(([n]) => n > 0).map(([n, one, more]) => many(n, one, more));
  if (said.length === 0) return null;
  return `It follows ${listed(said)}.`;
}

function endsWords(steps: readonly Step[]): string {
  const own = steps.filter((s) => !NOT_SELF_UNDONE.includes(s.act)).map((s) => s.time_box_s);
  if (own.length === 0) return "";
  const [first, last] = [Math.min(...own), Math.max(...own)].map(boxWords);
  const what =
    own.length === steps.length
      ? steps.length === 1
        ? "It"
        : "Each step"
      : own.length === 1
        ? "The other step"
        : "Every other step";
  return first === last
    ? `${what} undoes itself after ${first}.`
    : `${what} undoes itself: the first after ${first}, the last after ${last}.`;
}

const stepsWords = (ns: readonly number[]): string => `${ns.length === 1 ? "step" : "steps"} ${listed(ns.map(String))}`;
/** The line that names the steps whose end puts nothing back. */
export const notUndoneWords = (ns: readonly number[]): string => `Not undone automatically: ${stepsWords(ns)}.`;

function adminOf(steps: readonly Step[], named: (steps: readonly Step[]) => string): PlanDecision["admin"] {
  const last = steps.filter((s) => s.caveats.includes("last_admin_path"));
  if (last.length > 0) return { state: "found", text: ADMIN_WORDS.found.replace("{accounts}", () => named(last)) };
  const stopped = steps.filter((s) => STOPS_IDENTITY.includes(s.act));
  if (stopped.length > 0)
    return { state: "not_confirmed", text: ADMIN_WORDS.not_confirmed.replace("{accounts}", () => named(stopped)) };
  const keys = steps.some((s) => s.act === "aws.iam.access_key.deactivate") ? ` ${ADMIN_WORDS.keys}` : "";
  return { state: "checked", text: `${ADMIN_WORDS.checked}${keys}` };
}

const MOST_STOPS = 4;

/** The decision card, from the plan's own body alone. The passkey page ports it (decisionOf). */
function decisionOf(body: PlanBody, blocks: readonly StepBlock[], aliasOf: AliasOf): PlanDecision {
  const steps = body.steps;
  const named = (of: readonly Step[]) =>
    listed([...new Set(of.map((s) => targetAccount(s.target)))].map((id) => accountWords(id, aliasOf(id))));
  const now = steps.filter((s) => s.tranche === "now");
  const held = steps.length - now.length;
  const waits = `${held === 1 ? "waits" : "wait"} for one more check.`;
  const when =
    now.length === 0
      ? `Nothing runs at once. ${many(held, "step", "steps")} ${waits}`
      : `${many(now.length, "step runs", "steps run")} at once in ${named(now)}.${held === 0 ? "" : ` ${held} more ${waits}`}`;
  const accounts = new Set(steps.map((s) => targetAccount(s.target)));
  const shared = accounts.size === 1 ? [...accounts][0] : undefined;
  const byN = new Map(blocks.map((b) => [b.n, b]));
  const rank = (b: StepBlock) => (b.critical ? 0 : b.use.tone === "muted" ? 2 : 1);
  const stops = steps
    .flatMap((s) => {
      const b = byN.get(s.n);
      return b === undefined ? [] : [{ b, target: targetDisplay(s.target, aliasOf, shared) }];
    })
    .sort((x, y) => rank(x.b) - rank(y.b) || x.b.n - y.b.n)
    .slice(0, MOST_STOPS)
    .map(({ b, target }) => ({ n: b.n, target, impact: b.impact, use: b.use }));
  const admin = adminOf(steps, named);
  const not_self_undone = steps.filter((s) => NOT_SELF_UNDONE.includes(s.act)).map((s) => s.n);
  const nouns = new Map<string, { n: number; more: string }>();
  for (const s of steps) {
    const [one, more] = TARGET_NOUNS[s.act];
    nouns.set(one, { n: (nouns.get(one)?.n ?? 0) + 1, more });
  }
  const used = stops.find((x) => x.use.tone === "amber");
  const longest = boxWords(Math.max(...steps.map((s) => s.time_box_s)));
  const one_line = [
    `Acts on ${listed([...nouns].map(([one, { n, more }]) => many(n, one, more)))} in ${named(steps)}.`,
    ...(admin.state === "found" ? [admin.text] : []),
    ...(used === undefined
      ? []
      : [`${used.target}: ${used.use.text.charAt(0).toLowerCase()}${used.use.text.slice(1)}.`]),
    not_self_undone.length > 0 ? notUndoneWords(not_self_undone) : `Everything undoes itself within ${longest}.`,
  ]
    .map((x) => `${x.charAt(0).toUpperCase()}${x.slice(1)}`)
    .join(" ");
  return { when, stops, more: steps.length - stops.length, admin, ends: endsWords(steps), not_self_undone, one_line };
}

/** The plan as blocks: the counts line, every step in order (now, then held), the follow clause and the tasks. */
export function planBlocks(body: PlanBody, aliasOf: AliasOf = NO_ALIAS): PlanBlocks {
  const now = body.steps.filter((s) => s.tranche === "now");
  const held = body.steps.filter((s) => s.tranche === "held");
  // What the one signature does, plainly: every step it starts, now, each with its own undo. The signer draws the same.
  const total = body.steps.length;
  const waiting = `${held.length} ${held.length === 1 ? "waits" : "wait"} for one more check`;
  const counts =
    held.length === 0
      ? total === 1
        ? "Signing runs this plan's one step now; it can be undone."
        : `Signing runs all ${total} steps of this plan now, each one undoable.`
      : `Signing runs ${now.length} of this plan's ${total} steps now, each one undoable; ${waiting}.`;
  const f = body.follow;
  const src = f?.sources;
  const followed =
    f === null
      ? null
      : `nything new ${originHandle(body.steps)} or what it created makes is contained as it appears (up to ${many(f.max_targets, "thing", "things")}, until ${hm(f.until)}).`;
  const steps = [...now, ...held].map((s) => stepBlock(body, s, aliasOf));
  return {
    decision: decisionOf(body, steps, aliasOf),
    counts,
    steps,
    follow: followed === null ? null : `After you sign, a${followed}`,
    follow_signed: followed === null ? null : `A${followed}`,
    follow_from: src === undefined ? null : followFrom(src),
    tasks: body.keeper_tasks.map((t) =>
      displayWords(KEEPER_TASK_TEMPLATES[t.code](t.target === undefined ? null : targetDisplay(t.target, aliasOf))),
    ),
  };
}

export function testRunPreviewLine(line: string): string {
  if (line === HELD_PREVIEW) return HELD_HEADING;
  return line === "Drill: nothing will be changed." ? displayWords(line) : line;
}
