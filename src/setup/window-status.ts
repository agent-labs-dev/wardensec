import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import type { StackRecord } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  definiteIamRefusal,
  LEASE_TTL_SECONDS,
  markerRef,
  nonFuseAttachments,
  type StackRef,
  WindowDiagnostic,
  WindowJournalHold,
  type WindowPort,
  windowDeployRoleName,
} from "../install/deploy-window.js";
import {
  callerWindowPort,
  conclusiveStackStatus,
  type ListedChangeSet,
  stackChangeSets,
} from "../install/deploy-window-caller.js";
import { removalRegion, UNINSTALL_STACKS } from "../install/removal-target.js";
import {
  isReceiptClear,
  RECEIPT_CLEAR_ACTOR,
  receiptClearDeadline,
  type SerialHead,
  SWEEP_PAGE_RECEIPT,
  type WindowJournalBefore,
  WindowJournalConflict,
  type windowJournal,
} from "../install/window-journal.js";
import {
  callerWindowJournal,
  readSerialWindowEstate,
  serialAdmissionVersion,
} from "../install/window-journal-caller.js";
import { shortCommand } from "../release/command.js";
import { setupHistoryReader } from "./a02.js";
import { TERMINAL_STACK_STATUS } from "./window-terminal.js";

export interface WindowStatusReport {
  readonly lines: readonly string[];
  readonly journalPending: boolean;
  readonly journalUntil?: number;
  readonly staleMarkers: readonly string[];
  readonly verifiedEmpty: boolean;
  /** The deploy-window record: read, absent, or not read. Only "read" can say nothing is pending. */
  readonly record: "read" | "missing" | "unread";
  readonly frozen: boolean;
  /** The role's tags as read, or null when the read failed. */
  readonly tags: Readonly<Record<string, string>> | null;
  /** Both policy lists of the role: read empty, read holding something, or not read. */
  readonly policies: "empty" | "held" | "unread";
  /** The record's revision as read, or null when it was not read. */
  readonly revision: string | null;
  readonly roleGeneration?: "2";
}

type Journal = ReturnType<typeof windowJournal> & {
  serialEstate?: () => ReturnType<typeof readSerialWindowEstate>;
  deletedStackHistory?: NonNullable<WindowPort["stackHistory"]>;
};

export async function serialWindowForDiagnostic(raw: WindowPort, journal: Journal) {
  if (!journal.serialEstate) return null;
  const estate = await journal.serialEstate();
  if (!estate) return null;
  const head = await estate.journal.read();
  if (raw.roleGeneration !== "2" || !head)
    throw new WindowDiagnostic("The serial deploy role or its journal could not be read.");
  await estate.verify(head);
  return { estate, port: raw, head };
}

/** What `setup window-status` reads (a serial window's role identity among them); its stale-tag clear adds two writes. */
export const WINDOW_STATUS_ACTIONS = [
  ["s3", "GetObject"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "ListChangeSets"],
  ["iam", "GetRole"],
  ["iam", "ListRoleTags"],
  ["iam", "ListAttachedRolePolicies"],
  ["iam", "ListRolePolicies"],
] as const;

/**
 * What `setup recover --window` may call: the window's record, the role's reads (a protocol-3 recovery also reads the
 * attached fuse's document), its detaches and untags, and the attach of a fuse the window died before attaching.
 */
export const RECOVER_WINDOW_ACTIONS = [
  ["s3", "GetObject"],
  ["s3", "PutObject"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
  ["iam", "GetRole"],
  ["iam", "GetPolicy"],
  ["iam", "GetPolicyVersion"],
  ["iam", "ListRoleTags"],
  ["iam", "ListAttachedRolePolicies"],
  ["iam", "ListRolePolicies"],
  ["iam", "AttachRolePolicy"],
  ["iam", "DetachRolePolicy"],
  ["iam", "UntagRole"],
] as const;

/**
 * The deploy role and deploy-window record setup's window commands (window-status, recover --window and
 * --clear-stale-window) read, on either hosting: Wardensec-DeployV2 with its verified protocol-3 journal when
 * wardensec-base admits the fresh serial role, otherwise the legacy Wardensec-Deploy. A base that names the fresh role
 * without verifying it throws (serialAdmissionVersion): it is never read as the legacy role.
 */
export async function windowCommandDoor(d: {
  readonly aws: AwsCaller;
  readonly account: string;
  readonly partition: string;
  readonly region: string;
  readonly base: StackRecord;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  /** The caller's own settle announcement, when it has no setup session to print it. */
  readonly settling?: (until: number) => void;
}): Promise<{ readonly raw: WindowPort; readonly journal: Journal }> {
  const install = d.base.parameters.InstallId ?? "";
  const scope = { account: d.account, partition: d.partition, region: d.region, install };
  const serial = serialAdmissionVersion(d.base, scope) !== null;
  const raw = callerWindowPort({
    aws: d.aws,
    account: d.account,
    partition: d.partition,
    ...(serial ? { roleGeneration: "2" as const } : {}),
    ...(d.now ? { now: d.now } : {}),
    ...(d.sleep ? { sleep: d.sleep } : {}),
    ...(d.settling ? { settling: d.settling } : {}),
  });
  const journal = callerWindowJournal(d.aws, d.account, install, d.region);
  if (!serial) return { raw, journal };
  // Read once through the serial journal's own reader; its journal and verify read the record and role live.
  const estate = await readSerialWindowEstate(d.aws, scope);
  return {
    raw: { ...raw, stackHistory: setupHistoryReader(d.aws, install) },
    journal: {
      ...journal,
      serialEstate: () => Promise.resolve(estate),
      deletedStackHistory: setupHistoryReader(d.aws, install, true),
    },
  };
}

const LEASE = /^wardensec:window:(gate|retire|admin):[0-9a-f]{16}$/;
const cause = (error: unknown): string =>
  error instanceof Error && /^[A-Za-z0-9 ._-]{1,80}$/.test(error.message) ? error.message : "unreadable";
const awsCause = (error: unknown): string => (error instanceof AwsCallError ? error.code : "unreadable");

/**
 * The deploy window's own evidence, read back without changing anything: the deploy-window record's reservation,
 * every hold and operation tag on the role with its stack read live, and the role's policies. A read that fails is
 * named as failed; only two complete empty lists say the role is empty.
 */
export async function readWindowStatus(input: WindowPort, journal: Journal): Promise<WindowStatusReport> {
  let raw = input;
  const lines: string[] = [];
  const staleMarkers: string[] = [];
  let journalPending = false;
  let frozen = false;
  let record: WindowStatusReport["record"] = "unread";
  let revision: string | null = null;
  let serial: SerialHead | undefined;
  try {
    const snapshot = await journal.read();
    if (snapshot === null) {
      record = "missing";
      lines.push("The deploy-window record: missing (nothing was read); it is not read as empty.");
    } else {
      record = "read";
      revision = snapshot.state.revision;
      const { pending, lastWrite } = snapshot.state;
      journalPending = pending !== null;
      frozen = snapshot.state.frozen !== null;
      lines.push(
        pending
          ? `The deploy-window record: an IAM write by ${pending.actor} (${pending.action} ${pending.target}) reserved at ${new Date(pending.at).toISOString()} is unresolved; last written ${new Date(lastWrite).toISOString()}, revision ${revision}.`
          : `The deploy-window record: nothing pending (no unresolved IAM write); last written ${new Date(lastWrite).toISOString()}, revision ${revision}.`,
      );
      if (frozen) lines.push("The deploy-window record: frozen by a removal in progress; no window may open.");
    }
  } catch (error) {
    if (error instanceof WindowJournalHold && journal.serialEstate) {
      try {
        const configured = await serialWindowForDiagnostic(raw, journal);
        if (configured) {
          raw = configured.port;
          serial = configured.head;
          revision = serial.state.revision;
          record = "read";
          frozen = serial.state.frozen !== null;
          journalPending =
            serial.state.pending !== null ||
            serial.state.baseUpdate !== undefined ||
            !["admitted", "released", "frozen"].includes(serial.state.phase);
          lines.push(
            `The serial deploy-window record: ${serial.state.baseUpdate ? "base update in progress" : serial.state.phase}.`,
          );
        }
      } catch (failure) {
        lines.push(`The serial deploy-window record could not be verified (${cause(failure)}).`);
      }
    }
    if (!serial)
      lines.push(`The deploy-window record: could not be read (${cause(error)}); its state is unknown, not empty.`);
  }

  let tags: Readonly<Record<string, string>> | null = null;
  try {
    tags = await raw.roleTags();
  } catch (error) {
    lines.push(`Deploy role tags: could not be read (${cause(error)}); the window's holders are unknown, not none.`);
  }
  if (tags !== null) {
    const now = raw.now();
    for (const [key, value] of Object.entries(tags).filter(([key]) => LEASE.test(key))) {
      const expiry = Number(value.split(":")[0]);
      const when =
        Number.isSafeInteger(expiry) && /^\d+$/.test(value.split(":")[0] ?? "")
          ? expiry * 1000 <= now
            ? `expired at ${new Date(expiry * 1000).toISOString()}`
            : `live until ${new Date(expiry * 1000).toISOString()}`
          : "expiry unreadable";
      lines.push(`Window hold ${key}: ${when}.`);
    }
    for (const [key, value] of Object.entries(tags).filter(([key]) => key.startsWith("wardensec:window:stack:"))) {
      const ref = markerRef(key, value);
      if (!ref || !ref.token) {
        lines.push(`Operation tag ${key}: does not identify a stack operation; retained.`);
        continue;
      }
      try {
        const status = await raw.stackStatus(ref);
        if (!status) {
          lines.push(`Operation tag ${key} (${ref.region} ${ref.stack}): its stack reads absent; retained.`);
          continue;
        }
        const token = await raw.stackOperation(ref);
        if (TERMINAL_STACK_STATUS.test(status) && token === ref.token) {
          staleMarkers.push(key);
          lines.push(
            `Operation tag ${key} (${ref.region} ${ref.stack}): stale - its operation ended ${status} under its own token, verified live.`,
          );
        } else if (token !== ref.token) {
          lines.push(
            `Operation tag ${key} (${ref.region} ${ref.stack}): its stack's newest operation is not its token; retained.`,
          );
        } else {
          lines.push(`Operation tag ${key} (${ref.region} ${ref.stack}): its operation is ${status}; still held.`);
        }
      } catch (error) {
        lines.push(`Operation tag ${key} (${ref.region} ${ref.stack}): could not be read (${cause(error)}); retained.`);
      }
    }
    const sweep = tags[SWEEP_PAGE_RECEIPT];
    if (sweep !== undefined)
      lines.push(
        revision !== null && sweep === revision
          ? `Deploy-window tag ${SWEEP_PAGE_RECEIPT}: the scheduled check paged for the record's current revision above.`
          : `Deploy-window tag ${SWEEP_PAGE_RECEIPT}: left from an earlier revision; the scheduled check clears it once the role reads empty.`,
      );
  }

  let verifiedEmpty = false;
  let policies: WindowStatusReport["policies"] = "unread";
  try {
    const [attached, inline] = await Promise.all([raw.attachedPolicies(), raw.inlinePolicies()]);
    if (raw.roleGeneration === "2" && tags === null) throw new WindowDiagnostic("The deploy role tags are unreadable.");
    const grants = await nonFuseAttachments(raw, attached, tags ?? undefined);
    verifiedEmpty = grants.length === 0 && inline.length === 0;
    policies = verifiedEmpty ? "empty" : "held";
    const emptyPolicies =
      raw.roleGeneration === "2"
        ? "Deploy role policies: complete reads found no deployment grants or inline policies."
        : "Deploy role policies: complete attached and inline lists both read empty.";
    lines.push(
      verifiedEmpty
        ? emptyPolicies
        : `Deploy role policies: ${attached.length} attached (${attached.join(", ") || "none"}), ${inline.length} inline (${inline.join(", ") || "none"}).`,
    );
  } catch (error) {
    lines.push(`Deploy role policies: could not be read (${cause(error)}); not read as empty.`);
  }
  return {
    lines,
    journalPending,
    staleMarkers,
    verifiedEmpty,
    record,
    frozen,
    tags,
    policies,
    revision,
    ...(raw.roleGeneration === "2" ? { roleGeneration: "2" } : {}),
    ...(journalPending && serial?.state.lease ? { journalUntil: serial.state.lease.until } : {}),
  };
}

/** The tags CloudFormation puts on role Wardensec-Deploy from wardensec-base's stack tags (setup's base step). */
export const DEPLOY_ROLE_OWNER_TAGS = { product: "wardensec", install: "wardensec:install" } as const;

/** Every stack name Warden makes, each in the Region it lives in. */
export function wardenStacks(home: string): readonly StackRef[] {
  const names = [...new Set<string>([...UNINSTALL_STACKS, ...Object.values(STACK_NAMES)])].sort();
  return names.map((stack) => ({ region: removalRegion(stack, home), stack }));
}

export interface WindowScope {
  /** This installation's id, read from wardensec-base. */
  readonly install: string;
  /** The installation's home Region. */
  readonly region: string;
  /** How the installation runs; a legacy ECS window resumes through setup go, a serial one through recover --window. */
  readonly hosting?: "eks" | "ecs";
}

export type WindowVerdict =
  | { readonly kind: "clear" }
  | { readonly kind: "stale"; readonly value: string }
  | { readonly kind: "held"; readonly next: string }
  | { readonly kind: "unread"; readonly next: string }
  | { readonly kind: "unknown"; readonly next: string };

export interface WindowJudgement {
  readonly lines: readonly string[];
  readonly verdict: WindowVerdict;
  readonly tags: Readonly<Record<string, string>> | null;
  readonly revision?: string | null;
}

const WINDOW_TAG = /^wardensec:window:/;
const HELD_CHANGE_SET = new Set<string>([
  "CREATE_PENDING",
  "CREATE_IN_PROGRESS",
  "DELETE_PENDING",
  "DELETE_IN_PROGRESS",
]);
const IDLE_CHANGE_SET = new Set<string>(["CREATE_COMPLETE", "DELETE_COMPLETE", "DELETE_FAILED", "FAILED"]);
const IDLE_EXECUTION = new Set<string>(["UNAVAILABLE", "AVAILABLE", "EXECUTE_COMPLETE", "EXECUTE_FAILED", "OBSOLETE"]);
const statusCommand = () => shortCommand("setup", "window-status");
const again = () => `Run ${statusCommand()} again.`;
/**
 * The command that resolves an earlier deploy window. A serial (Wardensec-DeployV2) window is recovered by
 * recover --window on both hostings: ECS setup go answers it with GATE_DEPLOY_WINDOW_BUSY and names recover --window,
 * so naming go there would only loop. A legacy ECS window resumes through setup go (review 656 ruling 8).
 */
export const recoverNext = (scope: WindowScope, serial = false): string =>
  `Run ${scope.hosting === "ecs" && !serial ? shortCommand("setup", "go") : shortCommand("setup", "recover", ["--window"])}.`;

/** A change set that holds the window, one that does not, or a state this build does not know. */
function changeSetState(set: ListedChangeSet): "held" | "idle" | "unread" {
  if (HELD_CHANGE_SET.has(set.status) || set.execution === "EXECUTE_IN_PROGRESS") return "held";
  return IDLE_CHANGE_SET.has(set.status) && IDLE_EXECUTION.has(set.execution) ? "idle" : "unread";
}

/** The window's tags the stale tag does not stand for: holds, operation tags and records. Closed proofs are not. */
function otherWindowTags(tags: Readonly<Record<string, string>>): string[] {
  return Object.keys(tags)
    .filter((key) => WINDOW_TAG.test(key) && key !== SWEEP_PAGE_RECEIPT && !key.startsWith("wardensec:window:proof:"))
    .sort();
}

/**
 * Whether the deploy window is clear, holds only a stale deploy-window tag, is held, or could not be read. Held
 * needs a fact: a pending write, a removal in progress, a role that is not this installation's, a hold, an
 * operation tag, a policy, a running stack operation or an active change set. Any read that failed makes the
 * answer "not read", never "nothing pending". Each refusal names one next act.
 */
export async function judgeWindow(
  raw: WindowPort,
  journal: Journal,
  scope: WindowScope,
  aws: AwsCaller,
): Promise<WindowJudgement> {
  const status = await readWindowStatus(raw, journal);
  const lines = [...status.lines];
  const role = windowDeployRoleName(status);
  const held: { line: string; next: string }[] = [];
  const unread: string[] = [];
  if (status.record !== "read") unread.push("the deploy-window record");
  const now = raw.now();
  const expiry = (value: string) =>
    /^\d+(?::|$)/.test(value) ? Number(value.split(":")[0]) * 1000 : Number.POSITIVE_INFINITY;
  const until =
    status.tags === null
      ? (status.journalUntil ?? Number.POSITIVE_INFINITY)
      : Math.max(
          status.journalUntil ?? 0,
          ...Object.entries(status.tags)
            .filter(([key]) => LEASE.test(key))
            .map(([, value]) => expiry(value)),
        );
  const recovery = recoverNext(scope, status.roleGeneration === "2");
  const nextWindow =
    until > now
      ? `Let the active run finish. If it stopped, wait ${Number.isFinite(until) ? `until ${new Date(until).toISOString()}` : "for the hold to expire"}. ${recovery}`
      : recovery;
  if (status.journalPending)
    held.push({
      line:
        status.roleGeneration === "2"
          ? "the serial deploy-window record is held"
          : "an IAM write in the deploy-window record is unresolved",
      next: nextWindow,
    });
  if (status.frozen)
    held.push({ line: "a removal of this installation is in progress", next: `Run ${shortCommand("uninstall")}.` });
  const tags = status.tags;
  if (tags === null) unread.push("the deploy role's tags");
  else {
    const owner = tags[DEPLOY_ROLE_OWNER_TAGS.install];
    if (tags.product !== DEPLOY_ROLE_OWNER_TAGS.product || owner !== scope.install)
      held.push({
        line:
          owner === undefined
            ? `role ${role} carries no ${DEPLOY_ROLE_OWNER_TAGS.install} tag, so it is not proven to be this installation's role`
            : `role ${role} carries ${DEPLOY_ROLE_OWNER_TAGS.install}=${owner}, not this installation's ${scope.install}`,
        next: `Sign in to the account and Region of installation ${scope.install}, then run ${statusCommand()}.`,
      });
    if (until > now) held.push({ line: "a deploy window is open now", next: nextWindow });
    const leftover = otherWindowTags(tags).filter((key) => !LEASE.test(key) || expiry(tags[key] ?? "") <= now);
    if (leftover.length > 0)
      held.push({
        line: `an earlier deploy window left ${leftover.length === 1 ? "this tag" : "these tags"} on the role: ${leftover.join(", ")}`,
        next: recoverNext(scope, status.roleGeneration === "2"),
      });
  }
  if (status.policies === "unread") unread.push("the deploy role's policy lists");
  else if (status.policies === "held")
    held.push({
      line: "the deploy role holds a policy, so an operation may be using it",
      next: `Wait for the operation to end, then run ${statusCommand()}.`,
    });
  for (const ref of wardenStacks(scope.region)) {
    let stackStatus: string | null;
    try {
      stackStatus = await conclusiveStackStatus(aws, ref);
    } catch (error) {
      unread.push(`stack ${ref.stack} in ${ref.region} (${cause(error)})`);
      continue;
    }
    if (stackStatus === null) continue;
    if (stackStatus.endsWith("_IN_PROGRESS"))
      held.push({
        line: `stack ${ref.stack} in ${ref.region} is ${stackStatus}`,
        next: `Wait for ${ref.stack} to finish, then run ${statusCommand()}.`,
      });
    else if (!TERMINAL_STACK_STATUS.test(stackStatus))
      unread.push(`stack ${ref.stack} in ${ref.region} (status ${stackStatus})`);
    let sets: readonly ListedChangeSet[];
    try {
      sets = await stackChangeSets(aws, ref);
    } catch (error) {
      unread.push(`the change sets of ${ref.stack} in ${ref.region} (${cause(error)})`);
      continue;
    }
    for (const set of sets) {
      const state = changeSetState(set);
      if (state === "unread")
        unread.push(`change set ${set.name} of ${ref.stack} in ${ref.region} (${set.status} ${set.execution})`);
      if (state !== "held") continue;
      held.push({
        line: `stack ${ref.stack} in ${ref.region} has change set ${set.name} ${set.execution === "EXECUTE_IN_PROGRESS" ? "executing" : set.status}`,
        next: `Wait for ${ref.stack} to finish, then run ${statusCommand()}.`,
      });
    }
  }
  for (const { line } of held) lines.push(`Held: ${line}.`);
  if (unread.length > 0)
    lines.push(`Not read: ${unread.join("; ")}. A read that failed is not taken as nothing pending.`);
  const first = held[0];
  const revision = status.revision;
  if (first !== undefined) {
    lines.push("Nothing was changed.", `Next: ${first.next}`);
    return { lines, verdict: { kind: "held", next: first.next }, tags, revision };
  }
  if (unread.length > 0 || tags === null) {
    const next = `Check that your session may read what is listed above, then run ${statusCommand()} again.`;
    lines.push("Nothing was changed.", `Next: ${next}`);
    return { lines, verdict: { kind: "unread", next }, tags, revision };
  }
  const stale = tags[SWEEP_PAGE_RECEIPT];
  lines.push(
    status.roleGeneration === "2"
      ? "Nothing pending: no unresolved write, no deploy window, no deployment grant and no running stack operation."
      : "Nothing pending: no unresolved write, no deploy window, no policy on the deploy role and no running stack operation.",
  );
  if (stale === undefined) return { lines, verdict: { kind: "clear" }, tags, revision };
  return { lines, verdict: { kind: "stale", value: stale }, tags, revision };
}

export type ClearOutcome = WindowJudgement & { readonly cleared: boolean };

/** The removal's reservation could still be sent: settling waits until this time. */
export class ReceiptClearLive extends WindowDiagnostic {
  constructor(readonly until: number) {
    super(
      `An earlier removal of the stale deploy-window tag may still be sent until ${new Date(until).toISOString()}. Run the recovery again after that time.`,
    );
  }
}

/**
 * Settles the stale-tag removal's own reservation once its send time has passed. The role is read again: the tag gone
 * records the removal done; the tag present, with nothing else on the role, releases it as not sent. Both need this
 * installation's ownership tags, and the release is a conditional write of the record as it was read.
 */
export async function settleReceiptClear(
  raw: WindowPort,
  journal: Journal,
  snapshot: NonNullable<Awaited<ReturnType<Journal["read"]>>>,
): Promise<string> {
  const pending = snapshot.state.pending;
  if (!pending || !isReceiptClear(pending)) throw new WindowDiagnostic("The reservation is not the stale-tag removal.");
  const deadline = receiptClearDeadline(pending);
  const expired = (now: number) => {
    if (now < deadline) throw new ReceiptClearLive(deadline);
  };
  expired(raw.now());
  let settled = "";
  await journal.settleReceiptClear(snapshot, expired, async () => {
    const [tags, attached, inline] = await Promise.all([raw.roleTags(), raw.attachedPolicies(), raw.inlinePolicies()]);
    if (tags.product !== DEPLOY_ROLE_OWNER_TAGS.product || tags[DEPLOY_ROLE_OWNER_TAGS.install] !== journal.install)
      throw new WindowDiagnostic(
        `Role ${windowDeployRoleName(raw)} is not proven to be this installation's role. The reservation was kept.`,
      );
    const value = tags[SWEEP_PAGE_RECEIPT];
    if (
      otherWindowTags(tags).length > 0 ||
      (await nonFuseAttachments(raw, attached, tags)).length > 0 ||
      inline.length > 0
    )
      throw new WindowDiagnostic(
        value === undefined
          ? "The role holds something else of a deploy window. The reservation was kept."
          : "The role still carries the tag and holds something else of a deploy window. The reservation was kept.",
      );
    if (value === undefined) {
      settled = "The role read after its send time reads the tag removed: the removal is recorded done.";
      return;
    }
    settled =
      "The role read after its send time still reads the tag and nothing else: the removal is released as not sent.";
  });
  return `An earlier stale-tag removal reserved at ${new Date(pending.at).toISOString()} was left unresolved. ${settled}`;
}

/** Something the decision rested on moved before the removal was sent; nothing was sent. */
class WindowMoved extends Error {}
/** A read inside the reservation failed before the removal was sent; nothing was sent. */
class CheckUnread extends Error {}

/**
 * Removes the stale deploy-window tag from role Wardensec-Deploy when judgeWindow finds nothing pending. The removal
 * runs inside the deploy-window record's own reservation: immediately after reserving and again at send time, the
 * record's revision, both ownership tags, the window's tags, the tag's value and both policy lists are read again and
 * must be as decided. The tag is then read back; a removal that was sent but not read back is reported as unknown.
 */
export async function clearStaleWindow(
  raw: WindowPort,
  journal: Journal,
  scope: WindowScope,
  aws: AwsCaller,
): Promise<ClearOutcome> {
  const settled: string[] = [];
  let earlier: Awaited<ReturnType<Journal["read"]>> = null;
  try {
    earlier = await journal.read();
  } catch {
    // judgeWindow reads the record again and names a failed read.
  }
  if (earlier && isReceiptClear(earlier.state.pending)) {
    try {
      settled.push(await settleReceiptClear(raw, journal, earlier));
    } catch (error) {
      const next =
        error instanceof ReceiptClearLive
          ? `Wait until ${new Date(error.until).toISOString()}, then run ${shortCommand("setup", "recover", ["--clear-stale-window"])}.`
          : again();
      const why =
        error instanceof WindowDiagnostic
          ? error.message
          : `The earlier removal's reservation could not be settled (${cause(error)}).`;
      const lines = [`Held: ${why}`, "Nothing was changed.", `Next: ${next}`];
      return { lines, verdict: { kind: "held", next }, tags: null, cleared: false };
    }
  }
  const judged = await judgeWindow(raw, journal, scope, aws);
  const lines = [...settled, ...judged.lines];
  const { verdict } = judged;
  if (verdict.kind === "clear") {
    lines.push("There is no stale deploy-window tag to clear.");
    return { ...judged, lines, cleared: false };
  }
  if (verdict.kind !== "stale" || typeof judged.revision !== "string") return { ...judged, lines, cleared: false };
  const decided = { value: verdict.value, revision: judged.revision };
  // Past this time the removal is not sent: the sweep and recovery may then touch the receipt and the reservation.
  const sendBy = raw.now() + LEASE_TTL_SECONDS * 1000;
  let gone = false;
  let latest: Readonly<Record<string, string>> | null = null;
  const check = async (before: WindowJournalBefore) => {
    if (before.revision !== decided.revision) throw new WindowMoved("the deploy-window record changed");
    let tags: Readonly<Record<string, string>>;
    let lists: [readonly string[], readonly string[]];
    try {
      tags = await raw.roleTags();
      lists = await Promise.all([raw.attachedPolicies(), raw.inlinePolicies()]);
    } catch (error) {
      throw new CheckUnread(cause(error));
    }
    latest = tags;
    if (tags.product !== DEPLOY_ROLE_OWNER_TAGS.product || tags[DEPLOY_ROLE_OWNER_TAGS.install] !== scope.install)
      throw new WindowMoved("the deploy role's ownership tags changed");
    if (otherWindowTags(tags).length > 0) throw new WindowMoved("a deploy window opened on the role");
    const value = tags[SWEEP_PAGE_RECEIPT];
    if (value !== undefined && value !== decided.value)
      throw new WindowMoved("the stale deploy-window tag was written again with a new value");
    const [attached, inline] = lists;
    if ((await nonFuseAttachments(raw, attached, tags)).length > 0 || inline.length > 0)
      throw new WindowMoved("a policy was attached to the deploy role");
    if (raw.now() >= sendBy) throw new WindowMoved("the time allowed for the removal ran out");
    gone = value === undefined;
  };
  let sending = false;
  let sent = false;
  try {
    await journal.write(
      {
        actor: RECEIPT_CLEAR_ACTOR,
        action: "untag",
        target: SWEEP_PAGE_RECEIPT,
        at: raw.now(),
        senderProtocol: 2,
      },
      async () => {
        if (gone) return;
        if (raw.now() >= sendBy) throw new WindowMoved("the time allowed for the removal ran out");
        sending = true;
        await raw.untagRole([SWEEP_PAGE_RECEIPT]);
        sent = true;
      },
      check,
      raw.now,
    );
  } catch (error) {
    const refused = sending && !sent && definiteIamRefusal(error);
    const presend =
      !sending ||
      error instanceof WindowMoved ||
      error instanceof CheckUnread ||
      error instanceof WindowJournalConflict ||
      error instanceof WindowJournalHold;
    if (sent || (!presend && !refused)) {
      const next = `Run ${statusCommand()}.`;
      lines.push(
        sent
          ? "The tag removal was sent and AWS accepted it, but the deploy-window record could not be updated; whether anything else is pending is unknown."
          : `The tag removal was sent but AWS did not confirm it (${awsCause(error)}); whether the tag was removed is unknown.`,
        `Next: ${next}`,
      );
      return { lines, verdict: { kind: "unknown", next }, tags: latest, cleared: false };
    }
    const moved =
      error instanceof WindowMoved || error instanceof WindowJournalConflict || error instanceof WindowJournalHold;
    lines.push(
      error instanceof WindowMoved
        ? `Held: ${error.message} after it was read. The tag was kept.`
        : moved
          ? "Held: the deploy window changed while it was read. The tag was kept."
          : error instanceof CheckUnread
            ? `Not read: the deploy role, read again before the change (${error.message}). The tag was kept.`
            : refused
              ? `Not removed: AWS refused the tag removal (${awsCause(error)}). The tag was kept.`
              : `Not read: the deploy-window record could not hold the change (${awsCause(error)}). The tag was kept.`,
    );
    let reserved: boolean | null;
    try {
      reserved = ((await journal.read())?.state.pending ?? null) !== null;
    } catch {
      reserved = null;
    }
    if (reserved === null) lines.push("The deploy-window record could not be read again after the refusal.");
    if (reserved === true)
      lines.push("The deploy-window record still holds this removal as unresolved; nothing was sent.");
    const next = reserved === true ? recoverNext(scope) : again();
    lines.push(`Next: ${next}`);
    const kind = moved || reserved === true ? "held" : "unread";
    return { lines, verdict: { kind, next }, tags: latest, cleared: false };
  }
  let readBack: Readonly<Record<string, string>>;
  try {
    readBack = await raw.roleTags();
  } catch {
    const next = `Run ${statusCommand()}.`;
    lines.push(
      gone
        ? "The stale deploy-window tag was already gone before the removal, but the role could not be read back."
        : "The tag removal was sent but could not be read back; whether the tag was removed is unknown.",
      `Next: ${next}`,
    );
    return { lines, verdict: { kind: "unknown", next }, tags: latest, cleared: false };
  }
  const left = readBack[SWEEP_PAGE_RECEIPT];
  if (left !== undefined) {
    const next = again();
    lines.push(
      left === decided.value
        ? "Not read as removed: the stale deploy-window tag still reads present."
        : "Held: the deploy-window tag was written again with a new value after the removal; the scheduled check may have paged.",
      `Next: ${next}`,
    );
    return {
      lines,
      verdict: { kind: left === decided.value ? "unread" : "held", next },
      tags: readBack,
      cleared: false,
    };
  }
  lines.push(
    gone
      ? `The stale deploy-window tag ${SWEEP_PAGE_RECEIPT} was already removed by the scheduled check; a fresh read shows it gone.`
      : `Removed the stale deploy-window tag ${SWEEP_PAGE_RECEIPT}; a fresh read shows it gone.`,
  );
  return { lines, verdict: { kind: "clear" }, tags: readBack, cleared: true };
}
