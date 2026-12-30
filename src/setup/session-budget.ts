import { HELD_CAP_MS } from "../install/deploy-window.js";
import { networkRoundTripMs } from "../install/network-profile.js";
import { CLOSE_MARGIN_MS } from "../install/window-close.js";
import { WINDOW_CLOSE_GAP_MS } from "../install/window-close-wire.js";
import { ACT, ECS_CLOSE } from "./act-record.js";
import { HELD_PLAN } from "./plan.js";

// How long the caller's sign-in really lasts, and whether the next atomic operation fits inside it.
// Pure: every clock and every credential fact is handed in.

/** Where the approved run's credentials come from, which decides how long one issuance lives and how it renews. */
export type SourceMode =
  | "refreshable_sso"
  | "refreshable_role"
  | "chained_role_1h_cap"
  | "iam_user_mfa"
  | "static_no_refresh";

export const SOURCE_MODES: readonly SourceMode[] = [
  "refreshable_sso",
  "refreshable_role",
  "chained_role_1h_cap",
  "iam_user_mfa",
  "static_no_refresh",
];

/** AWS ends a role session assumed with another session's credentials (role chaining) after one hour. */
export const ROLE_CHAIN_CAP_MS = 60 * 60_000;
/** The installer trust's MFA age limit as shipped (InstallerMfaWindow), inside the 60-minute MFA session it rides. */
export const INSTALLER_MFA_WINDOW_SECONDS = 3000;
export const MFA_SESSION_MS = 60 * 60_000;

// Batch proof change-set proposals were visible within 17 seconds in the
// sampled stacks. The estimate includes opening the window and a margin.
export const SETUP_PROPOSAL_ESTIMATE_MS = 60_000;
// Gate update and readback only. Proposal and settlement are budgeted separately.
export const ECS_CLOSE_WORK_MS = 60_000;
// The proof's six detaches took 3 seconds. Allow 8 seconds for the IAM
// read-back retries and 30 seconds for ordinary request and journal overhead.
export const WINDOW_CLOSE_IO_MS = (3 + 8 + 30) * 1000;
// The second inventory must still have live authority after the server-dated gap.
export const WINDOW_CLOSE_BUDGET_MS = WINDOW_CLOSE_IO_MS + WINDOW_CLOSE_GAP_MS + CLOSE_MARGIN_MS;

/**
 * The round trips one window's opening and proposal, and one window's complete close, take in sequence. The slow
 * network journey fails when the code takes more than these.
 */
export const OPEN_ROUND_TRIPS = 300;
export const CLOSE_ROUND_TRIPS = 330;

/**
 * What a proposal and a close need on this network, never less than on a near one. AWS's and the protocol's own
 * limits (the lease, the hold cap, a signature's life) do not stretch with distance, so none of them comes from here.
 */
export const proposalBudgetMs = (rttMs = networkRoundTripMs()): number =>
  rttMs === null
    ? SETUP_PROPOSAL_ESTIMATE_MS
    : Math.max(SETUP_PROPOSAL_ESTIMATE_MS, Math.ceil(OPEN_ROUND_TRIPS * rttMs * 1.5) + 30_000);
export const closeBudgetMs = (rttMs = networkRoundTripMs()): number =>
  rttMs === null
    ? WINDOW_CLOSE_BUDGET_MS
    : Math.max(
        WINDOW_CLOSE_BUDGET_MS,
        Math.ceil(CLOSE_ROUND_TRIPS * rttMs * 1.5) + WINDOW_CLOSE_GAP_MS + CLOSE_MARGIN_MS,
      );

/**
 * What an approval is sized for: a near network. The installer's MFA window and the hashed estimate are part of what a
 * person approves, so the distance one run happens to measure must never change them.
 */
export const APPROVED_ROUND_TRIP = null;

export interface SourceFacts {
  readonly arn: string;
  /** null for a credential with no expiry (a long-lived key) or one whose expiry never reached setup. */
  readonly expiresAtMs: number | null;
  readonly nowMs: number;
}

/** The source mode, from what setup can see of the caller: its principal and its credential's life. */
export function classifySource(f: SourceFacts): SourceMode {
  if (/^arn:aws[a-z-]*:iam::[0-9]{12}:user\//.test(f.arn)) return "iam_user_mfa";
  if (!/^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\//.test(f.arn) || f.expiresAtMs === null)
    return "static_no_refresh";
  if (/:assumed-role\/AWSReservedSSO_/.test(f.arn)) return "refreshable_sso";
  // A role session with an hour or less left is treated as capped at an hour: AWS gives a chained role no more.
  return f.expiresAtMs - f.nowMs <= ROLE_CHAIN_CAP_MS ? "chained_role_1h_cap" : "refreshable_role";
}

/** Whether a fresh issuance can be had at a checkpoint without a new plan: every mode but static keys. */
export const renewable = (mode: SourceMode): boolean => mode !== "static_no_refresh";

export interface Lifetime {
  /** When the session stops being usable for the next call, or null when nothing ends it. */
  readonly endMs: number | null;
  /** What sets that end: the credential itself, the installer trust's MFA age limit or AWS's role-chaining cap. */
  readonly cap: "credential" | "mfa_age" | "chain" | "none";
  /** How long one fresh issuance of this source lives, or null when it does not end. */
  readonly issuanceMs: number | null;
}

/**
 * The effective end of the current session: an IAM user's MFA session is honoured by the installer trust only while
 * the code is younger than the trust window (50 minutes as shipped) though STS issues it for 60; a chained role lives
 * at most an hour whatever the profile asks.
 */
export function effectiveLifetime(
  mode: SourceMode,
  f: SourceFacts & { readonly mfaStartedMs?: number | null; readonly mfaWindowSeconds?: number },
): Lifetime {
  if (mode === "iam_user_mfa") {
    const window = (f.mfaWindowSeconds ?? INSTALLER_MFA_WINDOW_SECONDS) * 1000;
    const trustEnd = f.mfaStartedMs == null ? null : f.mfaStartedMs + window;
    const issuanceMs = Math.min(window, MFA_SESSION_MS);
    if (trustEnd !== null && (f.expiresAtMs === null || trustEnd < f.expiresAtMs))
      return { endMs: trustEnd, cap: "mfa_age", issuanceMs };
    return { endMs: f.expiresAtMs, cap: f.expiresAtMs === null ? "none" : "credential", issuanceMs };
  }
  if (mode === "chained_role_1h_cap") return { endMs: f.expiresAtMs, cap: "chain", issuanceMs: ROLE_CHAIN_CAP_MS };
  const life = f.expiresAtMs === null ? null : Math.max(0, f.expiresAtMs - f.nowMs);
  return { endMs: f.expiresAtMs, cap: f.expiresAtMs === null ? "none" : "credential", issuanceMs: life };
}

/** One atomic operation's time: its own work, and the deploy-window closes (each with its settle) it must finish. */
export interface StepBudget {
  readonly workMs: number;
  readonly closeMs: number;
}

export interface StepMargin {
  readonly fits: boolean;
  readonly neededMs: number;
  /** null when the session has no end. */
  readonly leftMs: number | null;
}

/**
 * THE check before every atomic operation: the operation starts only when its work and every close it owes finish
 * strictly before the effective end of the session. A null end (no expiry) always fits.
 */
export function remainingMarginForStep(step: StepBudget, effectiveExpiryMs: number | null, nowMs: number): StepMargin {
  const neededMs = step.workMs + step.closeMs;
  if (effectiveExpiryMs === null) return { fits: true, neededMs, leftMs: null };
  const leftMs = effectiveExpiryMs - nowMs;
  return { fits: leftMs > neededMs, neededMs, leftMs };
}

/**
 * How much time a session taken early must bring, or null to go on with this one. It is worth taking once this one is
 * past half of what this process received, or short of the next step, and only from a role source that outlives it:
 * that costs no prompt. A session just received is never past its own half, so taking one cannot repeat.
 */
export function earlyRenewalMs(o: {
  readonly neededMs: number;
  /** What the session had left when this process received it, and has left now. */
  readonly receivedMs: number;
  readonly leftMs: number;
  /** The role source's own time left; null for an MFA code, which is never asked for early, or an unknown source. */
  readonly sourceLeftMs: number | null;
}): number | null {
  if (o.sourceLeftMs === null || !Number.isFinite(o.receivedMs)) return null;
  const wanted = Math.max(o.neededMs, o.receivedMs / 2);
  return o.leftMs < wanted && o.sourceLeftMs > Math.max(o.leftMs, wanted) ? wanted : null;
}

/**
 * Only the approved shared window can carry both operations through one close. If proposal
 * creation overruns, execution must pass its own work and close check again before dispatch.
 */
export function actStepBudget(
  act: { readonly id: string; readonly deploy_window?: unknown },
  typicalMs: number,
  alreadyHeld = false,
  rttMs = networkRoundTripMs(),
): StepBudget {
  const close = closeBudgetMs(rttMs);
  const proposal = proposalBudgetMs(rttMs);
  if (act.id === "A02")
    return act.deploy_window === HELD_PLAN ? { workMs: typicalMs, closeMs: close } : { workMs: 0, closeMs: 0 };
  if (act.id === ACT.gateLearnsHub && act.deploy_window !== HELD_PLAN)
    return { workMs: 2 * proposal + typicalMs, closeMs: 2 * close };
  if (!act.deploy_window && act.id !== ECS_CLOSE) return { workMs: typicalMs, closeMs: alreadyHeld ? close : 0 };
  const workMs = proposal + typicalMs;
  const shared = act.deploy_window === HELD_PLAN && workMs + close <= HELD_CAP_MS;
  return { workMs, closeMs: (shared ? 1 : 2) * close };
}

/**
 * Why no sign-in of this kind can carry a step, and what can, or null when a fresh one does. Distance stretches at most
 * the two proposals and two closes a step makes. Where the step would fit without that, the network is named.
 */
export function stepOutlastsSignIn(
  neededMs: number,
  issuanceMs: number,
  rttMs = networkRoundTripMs(),
): { readonly cause: string; readonly remedy: string } | null {
  if (neededMs < issuanceMs) return null;
  const cause = `The next step needs about ${Math.ceil(neededMs / 60_000)} min, and one sign-in of this kind lasts ${minutes(issuanceMs)} min.`;
  if (rttMs === null || !stretchedPast(neededMs, issuanceMs, rttMs))
    return { cause, remedy: "Plan again with a sign-in that lasts longer, such as IAM Identity Center." };
  return {
    cause: `${cause} ${slowLink(rttMs)}`,
    // The installer's own session never lasts past an hour, whatever source it comes from.
    remedy:
      neededMs < ROLE_CHAIN_CAP_MS
        ? "Resume this plan from a machine nearer the Region, or plan again with a sign-in that lasts longer, such as IAM Identity Center."
        : "Resume this plan from a machine nearer the Region.",
  };
}

const stretchedPast = (neededMs: number, issuanceMs: number, rttMs: number): boolean =>
  neededMs -
    2 * (proposalBudgetMs(rttMs) - SETUP_PROPOSAL_ESTIMATE_MS + closeBudgetMs(rttMs) - WINDOW_CLOSE_BUDGET_MS) <
  issuanceMs;
const slowLink = (rttMs: number): string =>
  `The network is too slow for it: each request to this Region takes about ${(rttMs / 1000).toFixed(1)} s from here.`;

export interface PromptBudget {
  /** Fresh issuances the run needs after the approval, at safe checkpoints. */
  readonly renewals: number;
  /** MFA codes after the approval (IAM users), counting a fresh code at the start when one is needed. */
  readonly codes: number;
  /** The first checkpoint no single issuance can carry, in ms, or null when every one fits. */
  readonly tooLongMs: number | null;
}

/** How many renewals the plan's checkpoints take, from the session as it stands and the life of each fresh issuance. */
export function promptBudget(o: {
  readonly mode: SourceMode;
  readonly checkpoints: readonly number[];
  readonly leftMs: number | null;
  readonly issuanceMs: number | null;
  readonly freshAtStart?: boolean;
}): PromptBudget {
  const renewal = o.issuanceMs ?? Infinity;
  let left = o.freshAtStart ? renewal : (o.leftMs ?? Infinity);
  let renewals = 0;
  let tooLongMs: number | null = null;
  for (const checkpoint of o.checkpoints) {
    if (left <= checkpoint) {
      if (renewal <= checkpoint) {
        tooLongMs = checkpoint;
        break;
      }
      renewals++;
      left = renewal;
    }
    left -= checkpoint;
  }
  const codes = o.mode === "iam_user_mfa" ? renewals + (o.freshAtStart ? 1 : 0) : 0;
  return { renewals, codes, tooLongMs };
}

const MODE_WORDS: Readonly<Record<SourceMode, string>> = {
  refreshable_sso:
    "an IAM Identity Center sign-in. Setup requests a new session from your profile at safe checkpoints and stops with a command to continue if renewal fails",
  refreshable_role:
    "a role profile. Setup requests a new session at safe checkpoints and stops with a command to continue if renewal fails",
  chained_role_1h_cap:
    "a role session with an hour or less left. Setup asks your profile for a new session at safe checkpoints and stops with the command to continue if it cannot get one",
  iam_user_mfa:
    "an IAM user with an MFA code; the installer accepts a code for 50 minutes of the 60-minute session AWS issues",
  static_no_refresh: "temporary keys that cannot be renewed",
};

/** The plan's count of MFA codes after the approval, the same number the run asks for. */
export function mfaCodesLine(codes: number, freshAtStart: boolean): string {
  if (codes === 0) return "This plan needs no further MFA code.";
  const count = `${codes} MFA ${codes === 1 ? "code" : "codes"}`;
  if (!freshAtStart)
    return `This plan needs ${count} after the approval, each asked in this terminal at a safe checkpoint.`;
  return codes === 1
    ? `This plan needs ${count} after the approval, asked in this terminal when the run starts.`
    : `This plan needs ${count} after the approval, asked in this terminal: one when the run starts, then one at each of ${codes - 1} safe checkpoints.`;
}

const at = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;
const minutes = (ms: number) => Math.max(0, Math.floor(ms / 60_000));

/**
 * The lines the plan prints before the approval: the source mode, when the session really ends and why, how much of
 * an MFA code's window preflight already spent, and a checkpoint no single sign-in can carry. The count of renewals and codes is the plan's signed-in work line (go-summary.ts).
 */
export function sessionDisclosure(o: {
  readonly mode: SourceMode;
  readonly life: Lifetime;
  readonly nowMs: number;
  readonly checkpoints: readonly number[];
  readonly mfaStartedMs?: number | null;
  readonly mfaWindowSeconds?: number;
  readonly freshAtStart?: boolean;
}): string[] {
  const window = (o.mfaWindowSeconds ?? INSTALLER_MFA_WINDOW_SECONDS) * 1000;
  const budget = promptBudget({
    mode: o.mode,
    checkpoints: o.checkpoints,
    leftMs: o.life.endMs === null ? null : o.life.endMs - o.nowMs,
    issuanceMs: o.life.issuanceMs,
    ...(o.freshAtStart === undefined ? {} : { freshAtStart: o.freshAtStart }),
  });
  const lines = [`Sign-in: ${MODE_WORDS[o.mode].replace("50 minutes", `${minutes(window)} minutes`)}.`];
  if (o.life.endMs !== null && !o.freshAtStart) {
    const why = o.life.cap === "mfa_age" ? ", the installer's MFA age limit" : "";
    lines.push(`This sign-in is usable until ${at(o.life.endMs)}${why}: ${minutes(o.life.endMs - o.nowMs)} min left.`);
  }
  if (o.mode === "iam_user_mfa" && o.mfaStartedMs != null && !o.freshAtStart)
    lines.push(
      `Your MFA code was entered ${minutes(o.nowMs - o.mfaStartedMs)} min ago: ${minutes(o.mfaStartedMs + window - o.nowMs)} of its ${minutes(window)} min remain.`,
    );
  if (budget.tooLongMs !== null) {
    const rttMs = networkRoundTripMs();
    const slow = rttMs !== null && stretchedPast(budget.tooLongMs, o.life.issuanceMs ?? Infinity, rttMs);
    lines.push(
      `One checkpoint needs about ${Math.ceil(budget.tooLongMs / 60_000)} min, longer than one sign-in of this kind lasts. ${
        slow
          ? `${slowLink(rttMs)} Use a longer-lived source or a machine nearer the Region before approving.`
          : "Sign in with a longer-lived source before approving."
      }`,
    );
  }
  return lines;
}

/** The session facts the planning screen states, and whether the run must start on a fresh MFA code. */
export function planSession(o: {
  readonly arn: string;
  readonly auth?: string | undefined;
  readonly expiresAt: Date | null;
  /** The launcher's WARDEN_MFA_STARTED, epoch seconds, or empty. */
  readonly mfaStarted: string;
  readonly windowSeconds: number;
  readonly estimateMinutes: number;
  readonly checkpoints: readonly number[];
  readonly nowMs: number;
  readonly planning: boolean;
  /** The approval itself asks for the first code (an IAM user's access key, no session yet). */
  readonly approvalMfa: boolean;
}) {
  const started = /^[1-9][0-9]{9}$/.test(o.mfaStarted) ? Number(o.mfaStarted) * 1000 : null;
  const expiresAtMs = o.expiresAt?.getTime() ?? null;
  const mfaStartedMs = o.auth === "launcher-mfa" ? started : null;
  const trustDeadline = started === null ? Infinity : started + o.windowSeconds * 1000;
  const renewMfa =
    o.planning &&
    o.auth === "launcher-mfa" &&
    Math.min(expiresAtMs ?? Infinity, trustDeadline) - o.nowMs < o.estimateMinutes * 60_000;
  const mode = classifySource({ arn: o.arn, expiresAtMs, nowMs: o.nowMs });
  const freshAtStart = o.approvalMfa || renewMfa;
  const facts = { arn: o.arn, expiresAtMs, nowMs: o.nowMs, mfaStartedMs, mfaWindowSeconds: o.windowSeconds };
  const life = effectiveLifetime(mode, facts);
  const lines = o.planning ? sessionDisclosure({ mode, life, ...facts, checkpoints: o.checkpoints, freshAtStart }) : [];
  return { renewMfa, mode, freshAtStart, lines };
}

/** An MFA code's age against the installer trust's limit, in whole minutes. */
export function mfaAgeLine(startedMs: number, windowSeconds: number, nowMs: number): string {
  const age = minutes(nowMs - startedMs);
  const window = minutes(windowSeconds * 1000);
  return age >= window
    ? `Your MFA code is ${age} minutes old; the installer accepts an MFA sign-in under ${window} minutes old.`
    : `Your MFA code is ${age} minutes old: ${window - age} of the installer's ${window} minutes remain.`;
}
