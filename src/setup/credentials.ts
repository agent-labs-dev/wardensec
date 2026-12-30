import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import type { CredentialSnapshot, SdkLoader } from "../install/aws-call.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { shortCommand } from "../release/command.js";
import { ALWAYS_ENABLED_REGIONS, homeRegionStanding } from "./account-regions.js";
import { setupAws } from "./aws.js";
import { TRUST_ROOT_ENV } from "./launcher-trust.js";
import { ssoLoginCommand } from "./session.js";

// The credential chain.

// Loaded at run time from the setup tree's own node_modules, never imported statically — the same discipline
// src/install holds to.
export const CREDENTIALS_PKG = "@aws-sdk/credential-provider-node";

// The expiry of the session file the launcher mounted, which no credentials file can carry: the AWS CLI's own, the
// profile's note of it as `profile-file:<time>`, or `unknown` for a token with neither. Only a well-formed time counts.
export const SOURCE_PROFILE_ENV = "WARDEN_SOURCE_PROFILE";
export const SESSION_EXPIRES_ENV = "WARDEN_SESSION_EXPIRES";
export const BOOTSTRAP_MFA_ENV = "WARDEN_BOOTSTRAP_MFA";
export const MFA_STARTED_ENV = "WARDEN_MFA_STARTED";
export const MFA_DEVICE_PROBLEM_ENV = "WARDEN_MFA_DEVICE_PROBLEM";
export const APPROVED_SETUP_EXPIRY_ENV = "WARDEN_APPROVED_SETUP_EXPIRY";
export const APPROVED_SETUP_SESSION = "/session/approved-setup";
export type SessionAuth = "iam-access-key" | "launcher-mfa" | "unknown";

/** A separate, invocation-local snapshot of the approved setup session in the launcher's single-profile format. */
export function approvedSetupCredentials(text: string): CredentialSnapshot | null {
  const parsed =
    /^\[warden-session\]\naws_access_key_id = ([A-Z0-9]{16,128})\naws_secret_access_key = ([A-Za-z0-9/+=]{16,128})\naws_session_token = ([A-Za-z0-9/+=]{16,8192})\n$/.exec(
      text,
    );
  const [, accessKeyId, secretAccessKey, sessionToken] = parsed ?? [];
  return accessKeyId && secretAccessKey && sessionToken ? { accessKeyId, secretAccessKey, sessionToken } : null;
}

function credentialAuth(env: ResolveDeps["env"], credential: ResolvedCredential): SessionAuth {
  if (typeof credential.accessKeyId !== "string" || credential.accessKeyId === "") return "unknown";
  const launched = launcherExpiry(env);
  if (
    credential.sessionToken === undefined &&
    (env[SESSION_EXPIRES_ENV] ?? "") === "" &&
    credential.expiration === undefined
  )
    return "iam-access-key";
  // Match the launcher's local hint to the SDK-selected key ID. A process caller can supply this
  // value. AWS authorizes requests using the credential, independently of this hint.
  const proof = env[BOOTSTRAP_MFA_ENV];
  if (
    !/^[1-9][0-9]*:[0-9a-f]{64}$/.test(env[TRUST_ROOT_ENV] ?? "") ||
    env.AWS_PROFILE !== "warden-session" ||
    env.AWS_SHARED_CREDENTIALS_FILE !== "/session/credentials" ||
    env.AWS_CONFIG_FILE !== "/session/config" ||
    launched?.from !== "session" ||
    typeof credential.sessionToken !== "string" ||
    credential.sessionToken === "" ||
    proof === undefined
  )
    return "unknown";
  return proof === createHash("sha256").update(credential.accessKeyId).digest("hex") ? "launcher-mfa" : "unknown";
}
const PROFILE_FILE = "profile-file:";
const EXPIRY_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/;

export function launcherTokenNoExport(env: Readonly<Record<string, string | undefined>>): boolean {
  return (env[SESSION_EXPIRES_ENV] ?? "") !== "" && launcherExpiry(env)?.from !== "session";
}

export type ExpirySource = "session" | "profile-file";

export function launcherExpiry(
  env: Readonly<Record<string, string | undefined>>,
): { at: Date; from: ExpirySource } | null {
  const raw = env[SESSION_EXPIRES_ENV] ?? "";
  const noted = raw.startsWith(PROFILE_FILE);
  const time = noted ? raw.slice(PROFILE_FILE.length) : raw;
  if (!EXPIRY_RE.test(time)) return null;
  const at = new Date(time);
  return Number.isNaN(at.getTime()) ? null : { at, from: noted ? "profile-file" : "session" };
}

// How long a non-interactive process waits for the chain before it decides the chain is waiting for a human.
export const NO_TTY_RESOLVE_TIMEOUT_MS = 10_000;

export interface SetupSession {
  // null when the chain resolved a credential with no expiry: a long-lived access key rather than a session.
  expiresAt: Date | null;
  // A time the profile records for a token the AWS CLI exports no expiry for: shown, never acted on.
  recordedExpiry: Date | null;
  // The profile selected from the environment, or null.
  profile: string | null;
  region: string;
  auth?: SessionAuth;
}

/** Gate and Kubernetes calls follow the scoped actor for just the nested installer run. */
export function setupCredentialScope(launcher: () => Promise<CredentialSnapshot>) {
  const installer = new AsyncLocalStorage<CredentialSnapshot>();
  return {
    credentials: async () => installer.getStore() ?? launcher(),
    withInstaller: (snapshot: CredentialSnapshot, run: () => Promise<number>) => installer.run(snapshot, run),
  };
}

const snapshots = new WeakMap<SetupSession, CredentialSnapshot>();

export function credentialsFor(session: SetupSession): CredentialSnapshot | undefined {
  return snapshots.get(session);
}

/** A role issued in this invocation, kept off the journal and the process environment. */
export function installerSession(source: SetupSession, expiresAt: Date, snapshot: CredentialSnapshot): SetupSession {
  const session = { region: source.region, profile: source.profile, recordedExpiry: null, expiresAt };
  snapshots.set(session, Object.freeze(snapshot));
  return session;
}

export type CredentialFailureReason =
  | "no-region"
  | "region-unlisted"
  | "region-not-enabled"
  | "no-session"
  | "sso-expired"
  | "needs-terminal"
  | "chain-unavailable"
  | "unresolved";

export interface CredentialFailure {
  reason: CredentialFailureReason;
  message: string;
}

export type CredentialOutcome = { ok: true; session: SetupSession } | { ok: false; failure: CredentialFailure };

export interface ResolveDeps {
  env: Readonly<Record<string, string | undefined>>;
  loader?: SdkLoader;
  // process.stdin.isTTY in production. An MFA prompt needs one.
  isTTY: boolean;
  region?: string;
  timeoutMs?: number;
}

const REGION_RE = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;

export function regionFrom(env: Readonly<Record<string, string | undefined>>, override?: string): string | null {
  const raw = override ?? (env.AWS_REGION || env.AWS_DEFAULT_REGION || "");
  return REGION_RE.test(raw) ? raw : null;
}

function nameOf(e: unknown): string {
  const n = typeof e === "object" && e !== null ? (e as { name?: unknown }).name : undefined;
  return typeof n === "string" ? n : "";
}

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : "";
}

// An SSO cache entry that has gone stale.
function looksLikeStaleSso(e: unknown): boolean {
  const name = nameOf(e);
  if (name === "SSOTokenProviderFailure" || name === "TokenProviderError") return true;
  const text = `${name} ${messageOf(e)}`.toLowerCase();
  return text.includes("sso") && (text.includes("expired") || text.includes("login") || text.includes("refresh"));
}

class ResolveTimeout extends Error {
  constructor() {
    super("the credential chain did not finish");
    this.name = "ResolveTimeout";
  }
}

class ChainUnavailable extends Error {
  constructor(detail: string) {
    super(detail);
    this.name = "ChainUnavailable";
  }
}

type ResolvedCredential = CredentialSnapshot & { expiration?: Date | string | undefined };

// Resolve once. Keep signing material separate from the printable session metadata.
async function resolveOnce(loader: SdkLoader, env: ResolveDeps["env"]) {
  let mod: Record<string, unknown>;
  try {
    mod = (await loader(CREDENTIALS_PKG)) as Record<string, unknown>;
  } catch {
    throw new ChainUnavailable(`${CREDENTIALS_PKG} did not load`);
  }
  // Two names for one chain.
  const factory = typeof mod.fromNodeProviderChain === "function" ? mod.fromNodeProviderChain : mod.defaultProvider;
  if (typeof factory !== "function") {
    throw new ChainUnavailable(`${CREDENTIALS_PKG} exports neither defaultProvider nor fromNodeProviderChain`);
  }
  const profile = env.AWS_PROFILE || env.AWS_DEFAULT_PROFILE;
  const provider = (factory as (init: Record<string, unknown>) => () => Promise<ResolvedCredential>)(
    profile ? { profile } : {},
  );
  const credential = await provider();
  const { expiration } = credential;
  const at = expiration instanceof Date ? expiration : typeof expiration === "string" ? new Date(expiration) : null;
  const { accessKeyId, secretAccessKey, sessionToken } = credential;
  const snapshot = Object.freeze({
    accessKeyId,
    secretAccessKey,
    ...(sessionToken === undefined ? {} : { sessionToken }),
  });
  return {
    expiry: at !== null && !Number.isNaN(at.getTime()) ? at : null,
    snapshot,
    auth:
      typeof secretAccessKey === "string" && secretAccessKey !== ""
        ? credentialAuth(env, { ...snapshot, expiration })
        : "unknown",
  };
}

/**
 * Why the account cannot use the chosen Region, or null. Said before any call is sent to that Region, where a name
 * that does not exist and a Region that is not enabled both fail like a bad session. An unread answer refuses nothing.
 */
async function homeRegionFailure(
  region: string,
  credentials: CredentialSnapshot,
  loader: SdkLoader | undefined,
): Promise<CredentialFailure | null> {
  if (ALWAYS_ENABLED_REGIONS.includes(region)) return null;
  const aws = setupAws({ region: GLOBAL_REGION, credentials, ...(loader === undefined ? {} : { loader }) });
  switch (await homeRegionStanding(aws, region)) {
    case "unlisted":
      return {
        reason: "region-unlisted",
        message: [
          `AWS lists no Region named ${region}. Check the spelling, then repeat the command with the right --region or`,
          "AWS_REGION. If the name is in your saved answers, correct it there first. Replace <region> with your own Region,",
          "for example eu-west-1:",
          `  ${shortCommand("setup", "answers", ["--set", "region=<region>"])}`,
          "Nothing was changed.",
        ].join("\n"),
      };
    case "not-enabled":
      return {
        reason: "region-not-enabled",
        message: [
          `${region} is an AWS Region, but this account has not enabled it. Enable it, wait until AWS shows it as`,
          "enabled, then repeat the command:",
          `  aws account enable-region --region-name ${region}`,
          "Nothing was changed.",
        ].join("\n"),
      };
    default:
      return null;
  }
}

export async function resolveSetupCredentials(deps: ResolveDeps): Promise<CredentialOutcome> {
  const region = regionFrom(deps.env, deps.region);
  const profile = deps.env.AWS_PROFILE || deps.env.AWS_DEFAULT_PROFILE || null;
  if (region === null) {
    return {
      ok: false,
      failure: {
        reason: "no-region",
        message: [
          "Warden does not know which region to work in, and it will not guess: a stack in the wrong region is a",
          "stack somebody has to find later.",
          "",
          deps.env[TRUST_ROOT_ENV] !== undefined
            ? "Set the Region on your machine (for example, export AWS_REGION=us-east-1), then repeat the command."
            : "Set AWS_REGION in the environment running setup or pass the setup command’s --region option.",
        ].join("\n"),
      },
    };
  }

  const loader = deps.loader ?? ((pkg: string) => import(pkg));
  const timeoutMs = deps.timeoutMs ?? NO_TTY_RESOLVE_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    // With a terminal the chain may take as long as the human does; without one, a prompt is a hang.
    const own = deps.isTTY
      ? await resolveOnce(loader, deps.env)
      : await Promise.race([
          resolveOnce(loader, deps.env),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new ResolveTimeout()), timeoutMs);
          }),
        ]);
    const launched = launcherExpiry(deps.env);
    const mountedExpiry = launched?.from === "session" ? launched.at : null;
    const expiresAt =
      own.expiry !== null && mountedExpiry !== null && mountedExpiry < own.expiry
        ? mountedExpiry
        : (own.expiry ?? mountedExpiry);
    const recordedExpiry = own.expiry === null && launched?.from === "profile-file" ? launched.at : null;
    const session = {
      expiresAt,
      recordedExpiry,
      profile: deps.env[SOURCE_PROFILE_ENV] || (deps.env[TRUST_ROOT_ENV] === undefined ? profile : null),
      region,
      ...(own.auth === "unknown" ? {} : { auth: own.auth }),
    };
    const failure = await homeRegionFailure(region, own.snapshot, deps.loader);
    if (failure !== null) return { ok: false, failure };
    snapshots.set(session, own.snapshot);
    return { ok: true, session };
  } catch (e) {
    const launcher = deps.env[TRUST_ROOT_ENV] !== undefined;
    return {
      ok: false,
      failure: classifyCredentialFailure(e, {
        profile: deps.env[SOURCE_PROFILE_ENV] || (launcher ? null : profile),
        isTTY: deps.isTTY,
        timeoutMs,
        launcher,
      }),
    };
  } finally {
    clearTimeout(timer);
  }
}

export function classifyCredentialFailure(
  e: unknown,
  // launcher: the launcher ran this container and mounted the one session it exported on the caller's machine.
  ctx: { profile: string | null; isTTY: boolean; timeoutMs: number; launcher?: boolean },
): CredentialFailure {
  const named = ctx.profile === null ? "the default profile" : `profile \`${ctx.profile}\``;
  if (e instanceof ResolveTimeout) {
    if (ctx.launcher)
      return {
        reason: "needs-terminal",
        message:
          "The AWS session timed out. Refresh your profile in a terminal on this machine, then repeat the Warden command.",
      };
    return {
      reason: "needs-terminal",
      message: [
        `Resolving ${named} did not finish in ${Math.round(ctx.timeoutMs / 1000)} seconds and this container has no`,
        "terminal. The usual cause is an `mfa_serial` profile waiting for a code that nothing can type.",
        "",
        "Re-run with `-it`, or export AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN from a session",
        "you already refreshed on the host.",
      ].join("\n"),
    };
  }
  if (e instanceof ChainUnavailable) {
    return {
      reason: "chain-unavailable",
      message: [
        `Setup mode could not load ${CREDENTIALS_PKG}: ${messageOf(e)}.`,
        "",
        "It is the AWS SDK's own credential chain, and Warden has no second way to find a session — it will not read",
        "your credential files itself. This is an image problem, not a problem with your AWS setup: the setup tree at",
        "/opt/wardensec resolves its own node_modules and this package should be in them.",
      ].join("\n"),
    };
  }
  if (looksLikeStaleSso(e)) {
    if (ctx.launcher === true) {
      return {
        reason: "sso-expired",
        message: "Sign in again with the AWS profile you used to launch Warden, then rerun the same command.",
      };
    }
    return {
      reason: "sso-expired",
      message: [
        `The SSO token for ${named} is stale. Warden cannot refresh it: that needs a browser, on your machine, and`,
        "it will not open one or ask you for a code.",
        "",
        `Run this on the host, then run the same command again:  ${ssoLoginCommand(ctx.profile)}`,
      ].join("\n"),
    };
  }
  if (nameOf(e) === "CredentialsProviderError" && ctx.launcher === true) {
    // Under the launcher AWS_PROFILE names its one-profile session file, not the profile the caller exported.
    return {
      reason: "no-session",
      message: [
        "The launcher's session export gave this container no usable credentials.",
        "",
        "The launcher exports one session on your machine and hands the container only that file, so the container",
        "never sees ~/.aws, and mounting it is not the fix. Run this on your machine, with the AWS_PROFILE you ran",
        "wardensec with, to see what the AWS CLI says:",
        "  aws configure export-credentials --format env",
        "put that right (often `aws sso login` first), then run the same warden command again.",
      ].join("\n"),
    };
  }
  if (nameOf(e) === "CredentialsProviderError") {
    return {
      reason: "no-session",
      message: [
        `The AWS SDK's default chain found no credentials for ${named}.`,
        "",
        "Warden reads no credential file of its own — it asks the SDK, exactly as `aws` does. Check that ~/.aws is",
        'mounted (`-v "$HOME/.aws:/home/nonroot/.aws:ro"`) and that AWS_PROFILE is passed through (`-e AWS_PROFILE`).',
      ].join("\n"),
    };
  }
  return {
    reason: "unresolved",
    message: [
      `Resolving ${named} failed: ${nameOf(e) || "an error"}${messageOf(e) === "" ? "" : ` — ${messageOf(e)}`}.`,
      "",
      "Nothing has been read and nothing has been changed.",
    ].join("\n"),
  };
}
