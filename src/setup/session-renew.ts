import { formatStop } from "../cli/stop-format.js";
import { GO_RESUME_EXIT } from "./go-plan.js";
import { raiseSetupRefusal } from "./refusal.js";
import { MAX_INSTALLER_WINDOW_SECONDS, ssoLoginCommand } from "./session.js";
import { classifySource, effectiveLifetime, renewable, type SourceMode, stepOutlastsSignIn } from "./session-budget.js";

// Design S3: a fresh sign-in is taken ONLY at a safe checkpoint, through ONE port that setup, upgrade, uninstall
// (its --wait included), alerts confirm, footprint and defend on share. The order is fixed: (a) the last operation's
// outcome is known; (b) every deploy-window lease this run holds is closed by the close protocol; (c) a fresh
// issuance comes from the approved issuer; (d) the exact approved plan is rebound and account, partition, principal
// and ledger are read again. A source that cannot renew ends in the exact same-plan resume command: never a second
// approval. No credential and no MFA code passes through here; the issuer keeps them.

/**
 * The approved setup run's exit when its source must be renewed at this checkpoint: its windows are closed and its
 * last operation reconciled. The launcher renews in the same terminal (a fresh MFA code for an IAM user, a fresh
 * export of a refreshable profile), checks the caller is unchanged and continues the same approved plan.
 */
export const GO_RENEW_EXIT = 71;

/** What a renewal must find unchanged. */
export interface BoundRun {
  readonly account: string;
  readonly partition: string;
  /** The approved caller: the user or Identity Center session ARN, or the role without its session name. */
  readonly principal: string;
  readonly planSha: string;
  /** The ledger head the run was bound to, when it reads one; absent, the ledger is not part of this run's binding. */
  readonly ledgerHead?: string | null;
}

/** What the fresh issuance reads about itself, through its own credentials. */
export interface Issuance extends BoundRun {
  /** The effective end of the fresh session (session-budget.ts effectiveLifetime), or null when nothing ends it. */
  readonly expiresAtMs: number | null;
}

export type IssueResult =
  | { readonly kind: "issued"; readonly issuance: Issuance }
  /** The issuer is the launcher: this process exits with `exit`, and the launcher renews and continues the plan. */
  | { readonly kind: "handoff"; readonly exit: number }
  /** Nothing can issue here (temporary keys, no terminal for a code). */
  | { readonly kind: "unavailable" }
  | { readonly kind: "failed"; readonly why: string };

export interface SessionRenewPort {
  readonly mode: SourceMode;
  /** How long one fresh issuance lasts, where it is known before one is asked for. */
  readonly issuanceMs?: number;
  /** (a) "settled" when every operation this run started has a known outcome; anything else holds the renewal. */
  reconcile(): Promise<"settled" | "unknown">;
  /** (b) Closes every deploy-window lease this run holds by the existing close protocol; answers how many stay open. */
  closeLeases(): Promise<number>;
  /** (c) A fresh issuance from the approved issuer. */
  issue(neededMs: number): Promise<IssueResult>;
}

export type RenewOutcome =
  | { readonly state: "renewed"; readonly expiresAtMs: number | null }
  | { readonly state: "handoff"; readonly exit: number }
  | {
      readonly state: "stopped";
      readonly code: "GO_SESSION_ENDED" | "GO_SESSION_RENEW_REFUSED";
      readonly lines: readonly string[];
      readonly exit: number;
    };

// The launcher uses the same expression and exception when reloading the host profile. A new role
// session can have a generated name. An Identity Center session name identifies the person.
export const ROLE_SESSION_ARN =
  "^(arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role/[A-Za-z0-9_+=,.@-]+)/[A-Za-z0-9_+=,.@-]+$";
export const IDENTITY_CENTER_ROLE = ":assumed-role/AWSReservedSSO_";
const roleSession = new RegExp(ROLE_SESSION_ARN);

export function principalOf(arn: string): string {
  return arn.includes(IDENTITY_CENTER_ROLE) ? arn : (roleSession.exec(arn)?.[1] ?? arn);
}

/** (d) Each fact of the binding the fresh issuance must repeat, in the order they are compared; null when all agree. */
export function rebindMismatch(bound: BoundRun, fresh: BoundRun): string | null {
  if (fresh.account !== bound.account)
    return `The renewed sign-in is for AWS account ${fresh.account}, not the approved account ${bound.account}.`;
  if (fresh.partition !== bound.partition)
    return `The renewed sign-in is in partition ${fresh.partition}, not the approved ${bound.partition}.`;
  if (principalOf(fresh.principal) !== principalOf(bound.principal))
    return `The renewed sign-in is ${principalOf(fresh.principal)}, not the approved caller ${principalOf(bound.principal)}.`;
  if (fresh.planSha !== bound.planSha)
    return `The plan to continue is ${fresh.planSha.slice(0, 8)}, not the approved plan ${bound.planSha.slice(0, 8)}.`;
  if (bound.ledgerHead !== undefined && fresh.ledgerHead !== bound.ledgerHead)
    return "The install's ledger changed since the approval.";
  return null;
}

/** The container sees the caller, but the source profile and its cache live on the host. */
export function freshAwsSession(mode: SourceMode, expiry: number | null, profile: string | null = null): string {
  switch (mode) {
    case "refreshable_sso": {
      const login =
        profile === "warden-session"
          ? "run `aws sso login` with the profile you used to launch Warden"
          : `run \`${ssoLoginCommand(profile)}\``;
      return `Run \`aws sso logout\` to clear cached sessions for all Identity Center profiles on this machine, then ${login}.`;
    }
    case "chained_role_1h_cap":
    case "refreshable_role": {
      const refreshAt =
        expiry === null ? "the session has less than 15 minutes left" : new Date(expiry - 15 * 60_000).toISOString();
      return `If the AWS CLI assumes the role for your profile, retry after ${refreshAt}, when its cache can refresh. If your credentials came from another tool, issue a new session there and make it available to Warden.`;
    }
    case "iam_user_mfa":
      return "Enter a fresh MFA code when you resume.";
    case "static_no_refresh":
      return "Issue fresh temporary credentials at their source and make them available to Warden before resuming.";
  }
}

export const OWN_SESSION_MFA_HINT =
  "If your AWS policy requires MFA, sign in with an MFA-backed AWS session or an authorized IAM Identity Center role, then rerun this command with that session.";

/** The one checkpoint renewal. `resume` is the exact same-plan command every stop prints; no stop asks for approval. */
export async function renewAtCheckpoint(
  port: SessionRenewPort,
  bound: BoundRun,
  o: { readonly neededMs: number; readonly now: () => number; readonly resume: string; readonly columns?: number },
): Promise<RenewOutcome> {
  const stop = (code: "GO_SESSION_ENDED" | "GO_SESSION_RENEW_REFUSED", cause: string, detail: string): RenewOutcome => {
    const s = formatStop({ code, cause, detail: [detail], next: o.resume }, o.columns);
    return { state: "stopped", code, lines: s.lines, exit: s.exit };
  };
  const refused = (cause: string, detail = "Resume this approved plan with the command below.") =>
    stop(raiseSetupRefusal("GO_SESSION_RENEW_REFUSED", "APPROVED"), cause, detail);
  const reconciled = await port.reconcile().catch(() => "unknown" as const);
  if (reconciled !== "settled")
    return refused("The last operation's outcome is not known yet, so the sign-in was not renewed.");
  const open = await port.closeLeases().catch(() => -1);
  if (open !== 0)
    return refused(
      open < 0
        ? "The deploy window could not be verified closed, so the sign-in was not renewed."
        : "A deploy window is still open, so the sign-in was not renewed.",
    );
  if (!renewable(port.mode))
    return stop(
      raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED"),
      "The approved AWS session cannot be renewed here: its keys are temporary and have no source to renew from.",
      freshAwsSession(port.mode, null),
    );
  // A fresh sign-in that cannot carry the step would only stop at it again, and an MFA code would be asked for each time.
  const short = port.issuanceMs === undefined ? null : stepOutlastsSignIn(o.neededMs, port.issuanceMs);
  if (short !== null) return stop(raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED"), short.cause, short.remedy);
  const issued = await port.issue(o.neededMs).catch((e: unknown) => ({
    kind: "failed" as const,
    why: e instanceof Error ? e.message : "The issuer did not answer.",
  }));
  if (issued.kind === "handoff") return { state: "handoff", exit: issued.exit };
  if (issued.kind === "unavailable")
    return stop(
      raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED"),
      "The approved AWS session has ended and no fresh sign-in can be taken here.",
      freshAwsSession(port.mode, null),
    );
  if (issued.kind === "failed")
    return refused(`The fresh sign-in was not issued: ${issued.why}`, freshAwsSession(port.mode, null));
  const mismatch = rebindMismatch(bound, issued.issuance);
  if (mismatch !== null) return refused(mismatch);
  const fresh = issued.issuance.expiresAtMs;
  if (fresh !== null && fresh - o.now() <= o.neededMs)
    return stop(
      raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED"),
      `The fresh sign-in lasts ${Math.max(0, Math.floor((fresh - o.now()) / 60_000))} min; the next checkpoint needs about ${Math.ceil(o.neededMs / 60_000)} min.`,
      `${freshAwsSession(port.mode, fresh)} If a newly issued session is still too short, sign in with a longer-lived source.`,
    );
  return { state: "renewed", expiresAtMs: fresh };
}

/**
 * every launcher verb that reaches AWS through a Warden role whose trust requires MFA of an IAM user. Each
 * takes the one session acquisition (the launcher's wd_session, then wd_mfa_session) by running on a tree that
 * acquires it: installer, sealed-installer, uninstall or mfa. launcher/session-verbs.test.ts walks the launcher.
 */
export const MFA_GATED_VERBS = [
  "setup",
  "upgrade",
  "rollback",
  "refresh",
  "uninstall",
  "uninstall --stopped",
  "alerts confirm",
  "footprint",
  "defend on",
  "defend confirm",
  "defend readback",
  "edge stop",
  "edge start",
] as const;

/** The trees on which the launcher acquires the MFA session for an IAM user before the command runs. */
export const MFA_TREES = ["installer", "sealed-installer", "uninstall", "mfa"] as const;

/**
 * The approved setup run's renewal port. The container cannot take a sign-in itself (AWS profiles, MFA devices and
 * STS stay on the host). Once the last operation is settled and all windows are closed, GO_RENEW_EXIT asks
 * the launcher to reload the approved profile or prompt an IAM user for the next MFA code. It checks the
 * caller before continuing the same plan. `covered` is the cheaper turnover: the
 * source still covers the checkpoint, so the run exits GO_RESUME_EXIT and the launcher assumes the installer again.
 */
export function setupCheckpoint(o: {
  /** True when a launcher stage runs this plan and can renew it in its terminal. */
  readonly launched: boolean;
  /** The end of an IAM user's MFA window (the stage's deadline), or null for a role source. */
  readonly mfaDeadline: number | null;
  /** How long the installer accepts one MFA code (the approved trust window). */
  readonly mfaWindowSeconds?: number;
  /** The installer session rides a source session that ends at `sourceExpiry` (a role source), else null. */
  readonly sourceExpiry: number | null;
  /** When the session this process holds ends. */
  readonly expires: number | null;
  readonly closure?:
    | {
        pending(): Promise<string | null>;
        unresolved?(): Promise<readonly unknown[]>;
      }
    | undefined;
  readonly bound: BoundRun;
  readonly resume: string;
  readonly columns: number;
  readonly now: () => number;
  readonly stop: (lines: readonly string[]) => void;
}) {
  const mode =
    o.mfaDeadline !== null
      ? "iam_user_mfa"
      : classifySource({ arn: o.bound.principal, expiresAtMs: o.sourceExpiry ?? o.expires, nowMs: o.now() });
  const port: SessionRenewPort = {
    mode,
    ...(o.mfaDeadline === null || o.mfaWindowSeconds === undefined ? {} : { issuanceMs: o.mfaWindowSeconds * 1000 }),
    reconcile: async () => ((await o.closure?.unresolved?.())?.length ? "unknown" : "settled"),
    closeLeases: async () => ((await o.closure?.pending()) == null ? 0 : 1),
    issue: async () => ({ kind: "handoff", exit: GO_RENEW_EXIT }),
  };
  const covered = (neededMs: number) =>
    o.sourceExpiry !== null && o.sourceExpiry - o.now() > neededMs && neededMs < MAX_INSTALLER_WINDOW_SECONDS * 1000;
  return {
    covered,
    /** "unavailable" leaves the stop to the run's own session-end words: nothing here can issue. */
    async renew(neededMs: number): Promise<"renewed" | "unavailable" | number> {
      if (covered(neededMs)) return GO_RESUME_EXIT;
      if (!o.launched || !renewable(mode)) return "unavailable";
      const end = await renewAtCheckpoint(port, o.bound, {
        neededMs,
        now: o.now,
        resume: o.resume,
        columns: o.columns,
      });
      if (end.state === "renewed") return "renewed";
      if (end.state === "handoff") return end.exit;
      o.stop(end.lines);
      return end.exit;
    },
  };
}

/** The uninstall wait's session: the effective end of the session its next authorized call would use, and renewal. */
export interface WaitSession {
  end(): number | null;
  /** Whether a fresh issuance can be taken inside this process; when not, a wait past the end is handed back early. */
  readonly canRenew: boolean;
  renew(neededMs: number): Promise<RenewOutcome>;
}

/**
 * Design S4: `uninstall --wait` keeps no credential alive for the wait itself; before each authorized poll, and before
 * the removal that follows the lock, the session's effective end (the 50-minute MFA age limit included) is checked and
 * renewed through the one port. This process cannot issue (the host holds the profile and the MFA device), so its port
 * renews nothing: the wait hands the effective time back and one later run finishes the removal.
 */
export function removalWaitSession(d: {
  readonly account: string;
  readonly partition: string;
  readonly caller: string;
  readonly sessionEnds?: Date | null;
  readonly mfa?: { readonly startedMs: number; readonly windowSeconds: number };
  readonly now: () => number;
  readonly port?: SessionRenewPort;
}): WaitSession {
  const o = {
    ...d,
    bound: { account: d.account, partition: d.partition, principal: d.caller, planSha: "" },
    sessionEnds: d.sessionEnds?.getTime() ?? null,
  };
  const mode = o.port?.mode ?? classifySource({ arn: o.bound.principal, expiresAtMs: o.sessionEnds, nowMs: o.now() });
  const port: SessionRenewPort = o.port ?? {
    mode,
    reconcile: async () => "settled",
    closeLeases: async () => 0,
    issue: async () => ({ kind: "unavailable" }),
  };
  let expiresAtMs = o.sessionEnds;
  let mfaStartedMs = o.mfa?.startedMs ?? null;
  return {
    canRenew: o.port !== undefined && renewable(mode),
    end: () =>
      effectiveLifetime(mode, {
        arn: o.bound.principal,
        expiresAtMs,
        nowMs: o.now(),
        mfaStartedMs,
        ...(o.mfa === undefined ? {} : { mfaWindowSeconds: o.mfa.windowSeconds }),
      }).endMs,
    async renew(neededMs) {
      const end = await renewAtCheckpoint(port, o.bound, { neededMs, now: o.now, resume: "warden uninstall" });
      if (end.state === "renewed") {
        expiresAtMs = end.expiresAtMs;
        if (mfaStartedMs !== null) mfaStartedMs = o.now();
      }
      return end;
    },
  };
}
