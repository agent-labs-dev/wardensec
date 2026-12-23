import { DISPLAY_SWAPS, displayWords } from "../../defend/display-words.js";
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

export function originHandle(steps: readonly Step[]): string {
  const origin = steps.find((s) => isKey(s.target) && s.facts.created === undefined && s.entry === "lineage");
  return origin === undefined ? "the attacker" : "the leaked key";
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
  /** Who created it, look-alikes, consumers, caveats, the dry run: muted lines under the target. */
  readonly notes: readonly string[];
  readonly box: string;
  readonly undo: string;
}

export interface PlanBlocks {
  readonly counts: string;
  readonly steps: readonly StepBlock[];
  /** "After you sign, anything new the leaked key or what it created makes is contained as it appears (…)." */
  readonly follow: string | null;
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
  if (f.created !== undefined) {
    const mins = Math.floor((utcMs(body.created) - utcMs(f.created.at)) / 60_000);
    notes.push(
      `Created ${mins < 1 ? "under a minute" : `${mins} min`} ago by ${actorHandle(body.steps, f.created.by)}.`,
    );
  }
  if (f.look_alike_of !== undefined) {
    const id = arnAccount(f.look_alike_of);
    notes.push(
      `Its name looks like ${quarantineName(lastSegment(f.look_alike_of))} in ${accountWords(id, aliasOf(id))}: compare the full name before you sign.`,
    );
  }
  if (s.entry === "linked") notes.push(displayWords("Linked by behaviour, not by lineage: confirm."));
  if (s.act === "aws.iam.role.fence" && f.consumers !== undefined) {
    notes.push(SESSION_CUTOFF_WORDS.workload);
  }
  if (s.act === "aws.iam.role.perimeter" && f.outside_use !== undefined) {
    notes.push(
      `This role was used from ${many(f.outside_use.addresses, "address", "addresses")} outside your network in the last 30 days, most recently at ${f.outside_use.last_at}; whoever calls from there loses AWS access while the perimeter lasts.`,
    );
  }
  for (const c of s.caveats) notes.push(caveatDisplay(c, s.target, aliasOf));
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
  const list = said.length === 1 ? said[0] : `${said.slice(0, -1).join(", ")} and ${said[said.length - 1]}`;
  return `It follows ${list}.`;
}

/** The plan as blocks: the counts line, every step in order (now, then held), the follow clause and the tasks. */
export function planBlocks(body: PlanBody, aliasOf: AliasOf = NO_ALIAS): PlanBlocks {
  const now = body.steps.filter((s) => s.tranche === "now");
  const held = body.steps.filter((s) => s.tranche === "held");
  // What the one signature does, plainly: every step it starts, now, each with its own undo. The signer draws the same.
  const total = body.steps.length;
  const waiting = `${held.length} ${held.length === 1 ? "waits" : "wait"} for a second approver`;
  const counts =
    held.length === 0
      ? total === 1
        ? "Signing runs this plan's one step now; it can be undone."
        : `Signing runs all ${total} steps of this plan now, each one undoable.`
      : `Signing runs ${now.length} of this plan's ${total} steps now, each one undoable; ${waiting}.`;
  const f = body.follow;
  const src = f?.sources;
  return {
    counts,
    steps: [...now, ...held].map((s) => stepBlock(body, s, aliasOf)),
    follow:
      f === null
        ? null
        : `After you sign, anything new ${originHandle(body.steps)} or what it created makes is contained as it appears (up to ${many(f.max_targets, "thing", "things")}, until ${hm(f.until)}).`,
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
