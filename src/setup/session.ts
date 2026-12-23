import { AwsError } from "../awslite/http.js";
import { isAccessDenied } from "../install/aws.js";
import { AwsCallError } from "../install/aws-call.js";
import { EXPIRED_SESSION_CODES } from "../model/errors.js";
import { quoteCommandArgument } from "../release/command.js";

// The expiry path.

export type ExpiryVerdict = "expired" | "denied" | "network" | "other";

export function classifyExpiry(e: unknown): ExpiryVerdict {
  const name = typeof e === "object" && e !== null ? (e as { name?: unknown }).name : undefined;
  const code = e instanceof AwsCallError || e instanceof AwsError ? e.code : typeof name === "string" ? name : "";
  if (EXPIRED_SESSION_CODES.has(code)) return "expired";
  if (isAccessDenied(e)) return "denied";
  if (e instanceof AwsCallError && e.code === "Timeout") return "network";
  if (code === "TimeoutError" || code === "AbortError" || code.startsWith("ECONN") || code === "ENOTFOUND") {
    return "network";
  }
  return "other";
}

// "3 h 41 min" / "6 min" / "41 s" / "0 s". Minutes are the unit an operator thinks in; seconds only below a minute.
export function formatDuration(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  if (total < 60) return `${total} s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export type HeadroomVerdict = "unknown" | "ample" | "tight" | "expired";

export interface Headroom {
  // null when the chain resolved a credential with no expiry at all — a long-lived access key.
  remainingMs: number | null;
  typicalMs: number;
  verdict: HeadroomVerdict;
  sentence: string;
}

// Compared before the operator approves, never after. It warns; it does not refuse. SESSION says the credential is a
// session whose expiry did not reach setup, which is never a long-lived key.
export function headroom(expiresAt: Date | null, typicalMs: number, now: number, session = false): Headroom {
  if (expiresAt === null && session) {
    return {
      remainingMs: null,
      typicalMs,
      verdict: "unknown",
      sentence:
        "Your credential is a session, but its expiry did not reach setup, so how long it has left is unknown. " +
        "If it runs out part way through, the stack still finishes, but you will not see it happen.",
    };
  }
  if (expiresAt === null) {
    return {
      remainingMs: null,
      typicalMs,
      verdict: "unknown",
      sentence:
        "Your credential has no expiry — it is a long-lived key, not a session. Nothing here will stop working " +
        "part way through, and nothing here will stop working if it is stolen either.",
    };
  }
  const remainingMs = expiresAt.getTime() - now;
  if (remainingMs <= 0) {
    return { remainingMs, typicalMs, verdict: "expired", sentence: "Your AWS session has already expired." };
  }
  if (remainingMs < typicalMs) {
    return {
      remainingMs,
      typicalMs,
      verdict: "tight",
      sentence:
        `This step usually takes about ${formatDuration(typicalMs)}. Your session expires in ` +
        `${formatDuration(remainingMs)}. Refresh first — if it expires part way through, the stack still finishes, ` +
        "but you will not see it happen.",
    };
  }
  return {
    remainingMs,
    typicalMs,
    verdict: "ample",
    sentence: `About ${formatDuration(typicalMs)}; your session has ${formatDuration(remainingMs)} left.`,
  };
}

// `aws sso login` for a profile something has already said is an SSO profile — the SDK's own "SSO session has expired"
// error, and nothing else.
export function ssoLoginCommand(profile: string | null): string {
  return `aws sso login${profile === null ? "" : ` --profile ${quoteCommandArgument(profile)}`}`;
}

// How to get a new session where nothing has said which kind of profile this is. Warden cannot get one itself: an
// MFA prompt and an SSO browser both live on the host, outside the container, and it will not ask for a code or open a
// browser.
export function refreshCommand(profile: string | null): string {
  if (profile === "warden-session") return "renew the AWS session on the machine and profile you used to launch Warden";
  const named = profile === null ? "your default AWS profile" : `AWS profile ${profile}`;
  return `renew the credentials for ${named}: \`${ssoLoginCommand(profile)}\` if it is an SSO profile, or your usual MFA or access-key step if it is not`;
}

// Moment (1): the session ran out between acts, so the next call fails before anything was submitted. The one thing
// this must get right is "nothing is half-done", which is only sayable because the act that finished was verified by
// reading the estate.
export function expiredBetweenActs(opts: {
  expiredAt: Date | null;
  profile: string | null;
  finished: readonly string[];
  next: string | null;
}): string {
  const when = opts.expiredAt === null ? "" : ` at ${opts.expiredAt.toISOString().slice(11, 16)} UTC`;
  const done =
    opts.finished.length === 0
      ? "Nothing had started yet."
      : `Nothing is half-done: ${opts.finished.join(", ")} finished and ${
          opts.finished.length === 1 ? "is" : "are"
        } verified against the environment${opts.next === null ? "" : `; ${opts.next} has not started`}.`;
  const resume = opts.next === null ? "" : ` — it resumes at ${opts.next}.`;
  return [
    `Your AWS session expired${when}.`,
    done,
    `To continue, ${refreshCommand(opts.profile)}. Then run the same command again${resume}`,
  ].join(" ");
}

// Keep the trust window within the installer's existing one-hour AWS issuer ceiling.
export const MAX_INSTALLER_WINDOW_SECONDS = 3600;
const APPROVAL_MARGIN_SECONDS = 15 * 60;

export function setupSessionWindow(estimateMinutes: number): number {
  return Math.ceil(estimateMinutes * 60) + APPROVAL_MARGIN_SECONDS;
}

/**
 * The fresh installer MFA window: the estimate-based window, raised so one issuance can carry the plan's
 * largest single checkpoint whole (renewals happen only between checkpoints), never past the one-hour
 * issuer ceiling. A checkpoint longer than the ceiling stays uncovered and is named by the plan instead.
 */
export function freshInstallerWindowSeconds(estimateMinutes: number, checkpointsMs: readonly number[]): number {
  const largest = checkpointsMs.length === 0 ? 0 : Math.ceil(Math.max(...checkpointsMs) / 1000);
  // The step must fit strictly inside one issuance, with the approval margin left for its handoff:
  // a window exactly the step's length still cannot carry it.
  const needed = largest === 0 ? 0 : largest + APPROVAL_MARGIN_SECONDS;
  return Math.min(Math.max(setupSessionWindow(estimateMinutes), needed), MAX_INSTALLER_WINDOW_SECONDS);
}

export function coversApprovedSession(
  expiresAt: Date | null,
  deadlineMs: number,
  now: number,
  windowSeconds: number,
): boolean {
  return (
    windowSeconds <= MAX_INSTALLER_WINDOW_SECONDS &&
    deadlineMs > now &&
    deadlineMs <= now + windowSeconds * 1000 &&
    expiresAt !== null &&
    expiresAt.getTime() >= deadlineMs
  );
}
