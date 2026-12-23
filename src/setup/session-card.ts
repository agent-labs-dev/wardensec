import { wrapLines } from "../cli/terminal.js";
import { SETUP_AUDIT_WORDS } from "../cli/words.js";
import { launcherTokenNoExport, type SetupSession } from "./credentials.js";
import { printable } from "./dispatch-surface.js";
import { TRUST_ROOT_ENV } from "./launcher-trust.js";
import { formatDuration } from "./session.js";

// No expiry means a long-lived key unless it is a session: assumed-role and federated callers always are, and
// so is a token the launcher marks as one the AWS CLI exports no expiry for.
export function isSession(arn: string, env: Readonly<Record<string, string | undefined>>): boolean {
  return launcherTokenNoExport(env) || /^arn:aws[a-z-]*:sts::[0-9]{12}:(assumed-role|federated-user)\//.test(arn);
}

// The one wording of the session's expiry, for the session card and every act card.
export function expiryWords(
  g: { readonly arn: string; readonly session: SetupSession },
  env: Readonly<Record<string, string | undefined>>,
  now: number,
): string {
  const today = new Date(now).toISOString().slice(0, 10);
  const at = (d: Date): string => {
    const iso = d.toISOString();
    return `${iso.startsWith(today) ? "" : `${iso.slice(0, 10)} `}${iso.slice(11, 16)} UTC`;
  };
  const { expiresAt, recordedExpiry: rec } = g.session;
  if (expiresAt !== null)
    return `${at(expiresAt)} — ${expiresAt.getTime() <= now ? "already past" : `in ${formatDuration(expiresAt.getTime() - now)}`}`;
  if (rec !== null && rec.getTime() > now)
    return `${at(rec)} — in ${formatDuration(rec.getTime() - now)}, recorded in the profile`;
  if (rec !== null) return `${at(rec)}, recorded in the profile`;
  if (launcherTokenNoExport(env))
    return "unknown — the AWS CLI exports none for this session token, and the profile records none Warden can read";
  return isSession(g.arn, env)
    ? "unknown — this is a session, but its expiry did not reach setup"
    : "never — this is a long-lived key, not a session";
}

export function recordedExpiryWarning(session: SetupSession, now: number): string | null {
  const { expiresAt, recordedExpiry } = session;
  if (expiresAt !== null || recordedExpiry === null || recordedExpiry.getTime() > now) return null;
  return "! Session may be expired. Refresh your AWS sign-in, then retry.";
}

// AWS tells a caller nothing of its own session's MFA. A user's or root's session is a session token.
export function mfaLines(
  arn: string,
  session: SetupSession,
  env: Readonly<Record<string, string | undefined>>,
): string[] {
  if (/^arn:aws[a-z-]*:iam::[0-9]{12}:(user\/|root$)/.test(arn)) {
    if (session.auth === "launcher-mfa")
      return ["the launcher supplied a local MFA hint for this credential. AWS enforces MFA on the request."];
    if (session.auth === "iam-access-key") return ["none: this IAM access key carries no MFA context."];
    return session.expiresAt !== null || isSession(arn, env)
      ? [
          "only if a device code was given when this session token was minted, which AWS does not show. A role whose trust requires MFA refuses this session if none was.",
        ]
      : env[TRUST_ROOT_ENV] !== undefined
        ? ["none: a long-lived key carries no MFA."]
        : [
            "none if this is a long-lived key; a session token whose expiry did not reach setup carries MFA only if a device code was given when it was minted, which AWS does not show.",
          ];
  }
  if (/^arn:aws[a-z-]*:sts::[0-9]{12}:federated-user\//.test(arn))
    return ["none: sts get-federation-token, which made this federated user's session, takes no MFA code."];
  return [
    "unknown — AWS does not tell a caller whether its own session carried MFA, and Warden will not claim otherwise. What it can read is whether the role you assumed requires MFA in its trust policy: a fact about the role, labeled as one, and checked during setup.",
  ];
}

/**
 * What setup does with the person's session, as the walk prints it: the one source the install skill's "What Warden will
 * never do" and the website's setup facts are held to.
 */
export const SETUP_SESSION_WORDS = Object.freeze({
  store:
    "The launcher stores the session files where only you can read them and removes them when the command ends. Warden keeps your credentials out of logs, stack parameters and secrets.",
  installer:
    "After the base foundation seals the release store, the launcher can assume Wardensec-Installer. It uses part of the caller ARN as the source identity for that session.",
  mfa: "The launcher can use MFA to get a temporary session for an IAM user. Approved setup can use your session to assume a scoped deployment role.",
  cleanup:
    "During setup, Warden deletes the unused change sets and empty stacks it created for previews, refused steps or steps you declined, and calls one deleted only once CloudFormation stops listing it.",
});

interface CardOptions {
  session: SetupSession;
  arn: string;
  account: string;
  columns: number;
  now: number;
  env: Readonly<Record<string, string | undefined>>;
  callerVerified?: boolean;
}

function cardExpiry(opts: CardOptions): string {
  const { session, now } = opts;
  const stale =
    opts.callerVerified &&
    session.expiresAt === null &&
    session.recordedExpiry !== null &&
    session.recordedExpiry.getTime() <= now;
  return stale
    ? "unknown. AWS verified this session; the profile expiry note is stale"
    : expiryWords(opts, opts.env, now);
}

/** Keep the caller and next command intact for copying, even in a narrow terminal. */
export function whoamiSession(opts: CardOptions): string[] {
  const { session, arn, account, env } = opts;
  const profile = session.profile === null ? "default chain" : `profile "${printable(session.profile, 64)}"`;
  const role = arn.includes(":assumed-role/");
  const mfa = role
    ? "unknown — AWS does not tell a caller. Setup checks role trust."
    : mfaLines(arn, session, env).join(" ");
  return [
    printable(arn, 2048),
    `Account ${printable(account, 12)} · ${session.region} · ${profile}`,
    `expires     ${cardExpiry(opts)}`,
    `MFA         ${mfa}`,
  ];
}

export function sessionCard(opts: CardOptions): string {
  const { session, now } = opts;
  const expires = cardExpiry(opts);
  const [mfa, ...mfaMore] = mfaLines(opts.arn, session, opts.env);
  const warning = opts.callerVerified ? null : recordedExpiryWarning(session, now);
  const lines = [
    "warden setup — this uses YOUR AWS session. Warden never stores it.",
    ...(warning === null ? [] : [warning]),
    "",
    `  acting as   ${printable(opts.arn)}`,
    `  account     ${printable(opts.account, 12)}        region  ${session.region}`,
    `  resolved    ${session.profile === null ? "the default credential chain" : `profile "${printable(session.profile, 64)}"`}  ${opts.env[TRUST_ROOT_ENV] === undefined ? "from the AWS SDK" : "on the host"}`,
    `  expires     ${expires}`,
    `  MFA         ${mfa}`,
    ...mfaMore.map((l) => `              ${l}`),
    "",
    SETUP_AUDIT_WORDS,
    "Setup creates the install service and applier roles before the hub.",
    "",
    SETUP_SESSION_WORDS.store,
    SETUP_SESSION_WORDS.installer,
    SETUP_SESSION_WORDS.mfa,
    "",
    SETUP_SESSION_WORDS.cleanup,
    "",
  ];
  return wrapLines(lines, opts.columns).join("\n");
}
