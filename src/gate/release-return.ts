import { timing } from "../authority/kernel/classes.js";
import type { AdoptionView, DecisionView, FoldState } from "../authority/kernel/fold.js";
import { inEffectOrder } from "./adoption-order.js";
import type { GateIssue } from "./api.js";
import { bindingAdoption, type FloorFacts, judgeRollback } from "./apply/rollback.js";
import { compareReleaseVersions } from "./release-version.js";

// The return to an older release, judged once for the console, the install service and the offline signer.
//
// The older install service takes over as soon as its own stack is updated. From then on only its rules count: it stops
// at a console stack that is not settled, it cannot read a ledger that holds a setting judged by a newer release, and it
// takes the adoption signed last for the one in force. So all three are judged before the hand-over, and the newer
// install service asks again after the wait has ended.

/** How the stack the console runs in stands for a return. Only an ECS install has one. */
export type ConsoleStack = "usable" | "updating" | "rolled_back" | "failed" | "unread";

/** Only a state the older install service calls settled (install/ecs-ready.ts stackPhase) is usable. */
export function consoleStackOf(status: string | null | undefined): ConsoleStack {
  if (status == null) return "unread";
  if (/^(CREATE|UPDATE)_COMPLETE$/.test(status)) return "usable";
  if (/^UPDATE_ROLLBACK_(IN_PROGRESS|COMPLETE|COMPLETE_CLEANUP_IN_PROGRESS)$/.test(status)) return "rolled_back";
  if (/ROLLBACK|_FAILED$/.test(status)) return "failed";
  return /^(CREATE|UPDATE)_(COMPLETE_CLEANUP_)?IN_PROGRESS$/.test(status) ? "updating" : "unread";
}

/** Every adoption that took effect, in the order the fold applied them: the last one is in force. */
export const effectiveAdoptions = (state: FoldState): AdoptionView[] => inEffectOrder(state.install_records.adoptions);

/** The release that ran before the adoption at `index`: the nearest earlier one that named another release. */
export function replacedBy(history: readonly AdoptionView[], index: number): AdoptionView | null {
  const release = history[index]?.release_sha256;
  return (
    history
      .slice(0, index)
      .filter((a) => a.release_sha256 !== release)
      .at(-1) ?? null
  );
}

/**
 * Whether the ledger holds a setting the release at `to` could not read. A setting is judged by the settings files of
 * two releases: the one it names, and the one in force at its position. A Console adoption records no hash for that
 * file, so an older install service cannot find a newer release's, and one such record makes it treat the whole ledger
 * as unread. Every record counts, superseded and refused ones included: a later adoption does not clear it. A release
 * that is not known blocks.
 */
export function settingsUnreadableAt(state: FoldState, to: number, seqOf: (sha: string) => number): boolean {
  return state.install_records.settings.some(({ named, in_force }) =>
    [named, in_force].some((sha) => sha === null || seqOf(sha) > to),
  );
}

/** A release as a signed record names it. */
export interface NamedRelease {
  readonly version: string;
  readonly release_sha256: string;
}

/**
 * Whether a move is forward when the release files do not say: only a release that was never adopted `before`, with a
 * newer version than every one that was. An adoption can take effect and never be delivered, so a newer version than the
 * last one says nothing. Any other move may be a return, so its caller waits until the files are read.
 */
export function forwardUnread(before: readonly AdoptionView[], from: NamedRelease, to: NamedRelease): boolean {
  return [from, ...before].every(
    (a) => a.release_sha256 !== to.release_sha256 && (compareReleaseVersions(to.version, a.version) ?? 0) > 0,
  );
}

/** Whether adopting `to` goes back, for a reader that holds the ledger and no release bucket. */
export function returnsByLedger(state: FoldState, to: NamedRelease): boolean {
  const adopted = state.trust.adopted;
  if (adopted === null || adopted.release_sha256 === to.release_sha256) return false;
  const order = compareReleaseVersions(to.version, adopted.version);
  return order === null || order === 0
    ? effectiveAdoptions(state).some((a) => a.release_sha256 === to.release_sha256)
    : order < 0;
}

/** `settingsUnreadableAt` for the same reader: a release whose version does not say counts as newer. */
export function settingsUnreadableByLedger(state: FoldState, to: NamedRelease): boolean {
  const versions = new Map(effectiveAdoptions(state).map((a) => [a.release_sha256, a.version]));
  return settingsUnreadableAt(state, 0, (sha) =>
    sha === to.release_sha256
      ? 0
      : (compareReleaseVersions(versions.get(sha) ?? "", to.version) ?? Number.POSITIVE_INFINITY),
  );
}

const HELD = "The return to the older release is held, so nothing of it was sent.";
const FORWARD = "Adopt the newer release again in Install › Version.";

/** Why the console stack holds an effective return, or null. The status is the one CloudFormation gives now. */
export function stackHold(status: string | null): GateIssue | null {
  const at = status === null ? "wardensec-ecs could not be read" : `wardensec-ecs is ${status}`;
  switch (consoleStackOf(status)) {
    case "usable":
      return null;
    case "updating":
      return {
        code: "GATE_STACK_IN_PROGRESS",
        detail: `${HELD} ${at}. The return goes on when that update completes.`,
      };
    case "rolled_back":
      return { code: "GATE_STACK_STUCK", detail: `${HELD} ${at}, and the older release stops there. ${FORWARD}` };
    case "failed":
      return {
        code: "GATE_STACK_STUCK",
        detail: `${HELD} ${at}. Continue its rollback in CloudFormation first. Then: ${FORWARD}`,
      };
    case "unread":
      return { code: "GATE_PARAM_NOT_READ", detail: `${HELD} ${at}. It is read again on the next run.` };
  }
}

export const settingsHold: GateIssue = {
  code: "ROLLBACK_SCHEMA",
  detail: `${HELD} A setting was signed on the newer release, and the older one cannot read it. ${FORWARD}`,
};

export const releaseHold: GateIssue = {
  code: "GATE_ADOPT_HEALTH_UNPROVEN",
  detail: `${HELD} Could not confirm the release history: a release it names was not read. It is read again on the next run.`,
};

const orderHold: GateIssue = {
  code: "GATE_NEEDS_ADOPTION",
  detail: `${HELD} The older release reads adoptions in the order they were signed, and here that order ends at another one. ${FORWARD} Then approve the return again.`,
};

const planHold: GateIssue = {
  code: "GATE_NEEDS_ADOPTION",
  detail: `${HELD} The older release takes its deployment plan from the approval that was signed last, and this plan was approved in another one. ${FORWARD} Then approve the return again.`,
};

/**
 * Why another adoption is not settled yet. `locked` and `pending` can still be cancelled. `settling` cannot: its wait is
 * over and the fold applies it within minutes. `vetoed` can come back while another approver may countermand the veto.
 */
export type AdoptionWait = "locked" | "pending" | "settling" | "vetoed";

export const WAIT_WORDS: Readonly<Record<AdoptionWait, string>> = Object.freeze({
  locked:
    "Another adoption is approved and in its wait, and the older release could read it differently. Its author can cancel it before that wait ends. The install service then judges the return again on its own.",
  pending:
    "Another adoption still waits for an approver, and the older release could read it differently. Its author can cancel it. The return goes on once it is cancelled or lapses.",
  settling:
    "Another adoption has ended its wait, so it can no longer be cancelled. It settles within a few minutes. The install service then judges the return again on its own.",
  vetoed:
    "An approver cancelled another adoption, and for 24 hours after that a different approver can bring it back. The return goes on by itself once that time is over.",
});

/** Whether a cancel comes too late: the wait is over, to the minute the console prints. An unsent notice keeps it open. */
const cancelClosed = (d: DecisionView, now_ms: number): boolean =>
  d.notice_held !== true &&
  d.notice_sent !== false &&
  d.effective_at !== undefined &&
  now_ms >= Math.floor(d.effective_at / 60_000) * 60_000;

/**
 * Whether an approval signed now could still count for an adoption that the fold shows as lapsed. The fold ends a pending
 * record on the late reading of the time, and S3 sets the time of the approval, so it is over only on the early one.
 */
const lapseOpen = (d: DecisionView, early_ms: number): boolean =>
  d.status === "lapsed" && d.active_ms === null && early_ms < d.lm + timing("pending_lapse_s") * 1000;

/**
 * Whether an adoption can still take effect, and what stands in its way: the one an approver can act on comes first.
 * The older release takes the adoption signed last for the one in force, and the newer one the adoption applied last.
 * An adoption that takes effect after the hand-over can part the two, or change the stacks that the return's plan was
 * signed for. So the hand-over waits until none is left, wherever it was signed and whatever release it names.
 *
 * `early_ms` is the earliest the true time can be: a clock that runs ahead must not end a wait that an approver can
 * still use.
 */
export function adoptionWait(state: FoldState, early_ms: number): AdoptionWait | null {
  const found = new Set<AdoptionWait>();
  for (const d of state.decisions) {
    if (d.kind !== "release.adopt") continue;
    if (d.status === "pending" || lapseOpen(d, early_ms)) found.add("pending");
    else if (d.status === "locked") found.add(cancelClosed(d, early_ms) ? "settling" : "locked");
    else if (d.status === "vetoed" && d.restorable_until_ms !== undefined && early_ms < d.restorable_until_ms)
      found.add("vetoed");
  }
  return (["locked", "pending", "settling", "vetoed"] as const).find((wait) => found.has(wait)) ?? null;
}

/** The adoptions in the order they were signed, as v0.1.0 lists them. */
function asSigned(state: FoldState): AdoptionView[] {
  // Genesis has no decision, and comes first.
  const places = new Map(state.decisions.map((d, i) => [d.body_sha256, i]));
  const place = (a: AdoptionView) => places.get(a.body_sha256 ?? "") ?? -1;
  return [...state.install_records.adoptions].sort((a, b) => place(a) - place(b));
}

/** The effective adoption that was signed last, of any release or of one. */
export const signedLast = (state: FoldState, release_sha256?: string): AdoptionView | undefined =>
  inEffectOrder(asSigned(state))
    .filter((a) => release_sha256 === undefined || a.release_sha256 === release_sha256)
    .at(-1);

/**
 * Why the older release would not carry on from the adoption in force, or null. The fold applies adoptions as they take
 * effect, and the install service and the applier of v0.1.0 bind the last one in the order they were signed. When the
 * two name different releases, that release refuses every plan. It also takes its deployment plan from the last signed
 * adoption of the release in force, with or without a plan, so that one must be `plan`, the approval whose plan the
 * install service carries out. A return that this release refuses itself, by a floor or a schema, is not held here: its
 * own refusal is recorded.
 */
export function signingOrderHold<F extends FloorFacts>(
  state: FoldState,
  inForce: AdoptionView,
  plan: string | null,
  facts: (release_sha256: string) => F | null,
  early_ms: number,
): GateIssue | null {
  const signed = asSigned(state);
  const [here, there] = [state.install_records.adoptions, signed].map((order) =>
    bindingAdoption(order, (sha) => facts(sha) !== null, facts),
  );
  if (!here?.ok || !there?.ok) return releaseHold;
  if (here.binding?.adoption.body_sha256 !== inForce.body_sha256) return null;
  const wait = adoptionWait(state, early_ms);
  if (wait !== null) return { code: "GATE_NEEDS_ADOPTION", detail: `${HELD} ${WAIT_WORDS[wait]}` };
  if (there.binding?.adoption.release_sha256 !== inForce.release_sha256) return orderHold;
  return signedLast(state, inForce.release_sha256)?.body_sha256 === (plan ?? inForce.body_sha256) ? null : planHold;
}

/** The install service's package in a release, which its stack names by hash. */
const GATE_ZIP = "wardensec-gate.zip";

/** What a return is judged by: the floors and schemas of a verified release, and its files' hashes. */
export interface ReturnFacts extends FloorFacts {
  readonly files: ReadonlyMap<string, string>;
}

/**
 * The releases that a move to `history[at]` leaves: the one in force before it, and the ones whose install service runs
 * here now. An adoption can take effect and never be delivered, so the two can differ. While no adopted release is
 * known to carry the code that runs, any one adopted before may be the one installed.
 */
export function leftBehind<F extends ReturnFacts>(
  history: readonly AdoptionView[],
  at: number,
  facts: (release_sha256: string) => F | null,
  installed: string | null,
): AdoptionView[] {
  const running = history.filter(
    (a) => installed !== null && facts(a.release_sha256)?.files.get(GATE_ZIP) === installed,
  );
  const inForce = replacedBy(history, at);
  return [...(inForce === null ? [] : [inForce]), ...(running.length > 0 ? running : history.slice(0, at))];
}

/**
 * Why the release at `to` may not follow one that it does not follow in the ledger, or null. The walk over the adoptions
 * judges each against the one in force before it, so a release that is installed and was adopted earlier than that is
 * judged here, by the same floor and schemas. `approvals` are the ones that adopted `to`.
 */
function skippedHold<F extends FloorFacts>(
  to: F,
  left: readonly AdoptionView[],
  inForce: AdoptionView,
  facts: (release_sha256: string) => F | null,
  approvals: readonly AdoptionView[],
): GateIssue | null {
  const below_floor = approvals.some((a) => a.below_floor);
  for (const { release_sha256 } of left) {
    const binding = release_sha256 === inForce.release_sha256 ? null : facts(release_sha256);
    if (binding === null) continue;
    const [issue] = judgeRollback({ target: to, binding, index_minimum: 0, below_floor }).issues;
    if (issue !== undefined) return { code: issue.code, detail: `${HELD} ${issue.detail}. ${FORWARD}` };
  }
  return null;
}

/** What a return is judged from besides the ledger. */
export interface ReturnReads<F extends ReturnFacts = ReturnFacts> {
  /** A signed release's facts; null while its files cannot be read. */
  facts(release_sha256: string): Promise<F | null>;
  /** The status of the stack the console runs in: null when it could not be read, undefined when there is none. */
  console(): Promise<string | null | undefined>;
  /** The hash of the code that the install service's own stack names now; null when it was not read. */
  installed(): Promise<string | null>;
  /** The earliest the true time can be. */
  early(): number;
}

/**
 * Why an effective return to an older release may not take over the install service yet, or null, also for a move that
 * is no return. The install service asks it before it sends its own update, and the applier asks it again of the
 * ledger it reads itself, at every authorization of that update. `plan` is the approval whose plan is carried out.
 */
export async function returnHold<F extends ReturnFacts>(
  state: FoldState,
  plan: string | null,
  reads: ReturnReads<F>,
): Promise<GateIssue | null> {
  const history = effectiveAdoptions(state);
  const at = history.map((a) => a.release_sha256).lastIndexOf(state.trust.adopted?.release_sha256 ?? "");
  const newest = history[at];
  const earlier = replacedBy(history, at);
  if (!newest?.body_sha256 || earlier === null) return null;
  const read = new Map<string, F | null>();
  for (const { release_sha256 } of history)
    if (!read.has(release_sha256)) read.set(release_sha256, await reads.facts(release_sha256));
  const facts = (sha: string) => read.get(sha) ?? null;
  const unread = () => (forwardUnread(history.slice(0, at), earlier, newest) ? null : releaseHold);
  const to = facts(newest.release_sha256);
  if (to === null) return unread();
  const seqOf = (sha: string) => facts(sha)?.seq ?? Number.POSITIVE_INFINITY;
  const newer = (a: AdoptionView) => seqOf(a.release_sha256) > to.seq;
  // A release newer than every one adopted before goes forward, whichever of them is installed.
  if (!history.slice(0, at).some(newer)) return null;
  const left = leftBehind(history, at, facts, await reads.installed()).filter(newer);
  if (left.length === 0) return null;
  if (left.every((a) => facts(a.release_sha256) === null)) return unread();
  if (settingsUnreadableAt(state, to.seq, seqOf)) return settingsHold;
  const order = signingOrderHold(state, newest, plan, facts, reads.early());
  if (order !== null) return order;
  const skipped = skippedHold(to, left, earlier, facts, history.slice(history.lastIndexOf(earlier) + 1, at + 1));
  if (skipped !== null) return skipped;
  const console = await reads.console();
  return console === undefined ? null : stackHold(console);
}
