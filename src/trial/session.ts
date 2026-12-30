import type { Credentials } from "../awslite/sigv4.js";
import { type Broker, type Identity, type MfaPort, partitionOf } from "./broker.js";
import type { Manifest, Partition } from "./contract.js";

// Where the session comes from, and the scope it is bound to before any inventory read. The host AWS CLI resolves
// the person's own source once, through the fixed argument vector below and no shell, run by the host side (no
// child process starts from this code); its stdout reaches the broker as strict version 1 process JSON on a pipe;
// its stderr is never shown, logged or kept.

export type SessionCode =
  | "SOURCE_PROFILE_INVALID"
  | "SOURCE_FAILED"
  | "SOURCE_TIMEOUT"
  | "SOURCE_TOO_LARGE"
  | "SOURCE_MALFORMED"
  | "SOURCE_DUPLICATE_FIELD"
  | "SOURCE_UNKNOWN_FIELD"
  | "SOURCE_EXPIRED"
  | "SOURCE_ACCOUNT_MISMATCH"
  | "REGION_MISSING"
  | "REGION_INVALID"
  | "EXPECTED_SCOPE_INCOMPLETE"
  | "EXPECTED_PARTITION_MISMATCH"
  | "SCOPE_UNPINNED"
  | "SCOPE_DECLINED";

const WORDS: Readonly<Record<SessionCode, string>> = {
  SOURCE_PROFILE_INVALID: "The selected AWS profile name is not one the AWS CLI can be given safely.",
  SOURCE_FAILED: "The AWS CLI could not export credentials for the selected source. Its error output is withheld.",
  SOURCE_TIMEOUT: "The AWS CLI did not export credentials in time.",
  SOURCE_TOO_LARGE: "The AWS CLI answer was larger than a credential answer can be.",
  SOURCE_MALFORMED: "The AWS CLI answer was not version 1 credential process output.",
  SOURCE_DUPLICATE_FIELD: "The AWS CLI answer named a field twice.",
  SOURCE_UNKNOWN_FIELD: "The AWS CLI answer carried a field credential process output does not have.",
  SOURCE_EXPIRED: "The exported credentials have already expired.",
  SOURCE_ACCOUNT_MISMATCH: "The exported credentials name another account than the one AWS identified.",
  REGION_MISSING: "No AWS Region is selected: pass --region or set AWS_REGION.",
  REGION_INVALID: "The selected AWS Region is not one this release reads.",
  EXPECTED_SCOPE_INCOMPLETE: "An expected account and an expected partition are given together, or not at all.",
  EXPECTED_PARTITION_MISMATCH: "The selected Region is outside the expected partition.",
  SCOPE_UNPINNED: "A run without a terminal needs an expected account and partition before it reads anything from AWS.",
  SCOPE_DECLINED: "The scope was not confirmed, so nothing was read.",
};

export class SessionError extends Error {
  override readonly name = "SessionError";
  constructor(readonly code: SessionCode) {
    super(`${code}: ${WORDS[code]}`);
  }
}

export const SOURCE_BYTES = 64 * 1024;
const PROFILE = /^[A-Za-z0-9_+=,.@][A-Za-z0-9_+=,.@-]{0,127}$/;
const REGION = /^[a-z]{2}(?:-[a-z0-9]+)+-\d{1,2}$/;
// Match known provider failures only to select fixed advice. No provider
// text is returned, including for an unrecognized failure.
export function exportRemedy(profile: string | null, stderr: Buffer, error: unknown): string {
  if (error instanceof Error && "code" in error && error.code === "ENOENT")
    return "Install AWS CLI v2 with configure export-credentials on PATH.";
  const selected = profile && PROFILE.test(profile) ? profile : null;
  const flag = selected ? ` --profile ${selected}` : "";
  const check = `aws sts get-caller-identity${flag}`;
  if (error instanceof SessionError && error.code === "SOURCE_TIMEOUT")
    return `The AWS CLI did not answer within 2 minutes. Run ${check} in a terminal to check the profile.`;
  // A custom process can write arbitrary diagnostics after the CLI's prefix.
  const message = stderr.toString("utf8").split(/(?<=custom-process:)/i, 1)[0] ?? "";
  if (/\bmfa\b|mfa_serial|multi.factor authentication|eof when reading a line/i.test(message))
    return `This AWS profile needs MFA. In a terminal, run ${check} and complete MFA. Retry with the cached role session or select a temporary session profile.`;
  if (/custom-process|credential_process/i.test(message))
    return `The credential_process helper for this AWS profile failed. Run ${check} in a terminal to see its message.`;
  if (/invalid choice|unknown (?:command|options)|invalid subcommand/i.test(message))
    return "Update AWS CLI v2 to a version with configure export-credentials.";
  if (/config profile \(.*\) could not be found/i.test(message))
    return `${selected ? `AWS profile ${selected}` : "The selected AWS profile"} is missing from your AWS config. Run aws configure list-profiles.`;
  if (/AccessDenied|not authorized to perform.*sts:/i.test(message))
    return "AWS denied the sign-in. Check the selected profile and its permission to assume the role.";
  if (
    /SSO session (?:associated|has expired)|SSO Token|token has expired and refresh failed|aws sso login/i.test(message)
  )
    return `Renew the AWS IAM Identity Center session with aws sso login${flag}, then try again.`;
  if (/\baws login\b/i.test(message)) return `Your AWS login session expired. Run aws login${flag}, then try again.`;
  if (/InvalidClientTokenId|ExpiredToken|SignatureDoesNotMatch|UnrecognizedClientException/i.test(message))
    return "AWS rejected the credentials. Renew the selected profile and try again.";
  if (/certificate verify failed|proxy connection|failed to connect to proxy|ssl validation failed/i.test(message))
    return "Check your HTTPS proxy and trusted certificate authorities for the AWS CLI, then try again.";
  if (/could not connect to the endpoint|connect timeout|read timeout|endpoint connection error/i.test(message))
    return `The AWS CLI could not reach AWS. Check your network, DNS and proxy settings, then run ${check}.`;
  if (error instanceof SessionError && error.code === "SOURCE_EXPIRED")
    return "The AWS session expired. Renew the selected profile and try again.";
  if (error instanceof SessionError && error.code.startsWith("SOURCE_"))
    return `The AWS CLI returned invalid credential data. Check the profile's credential_process output and run ${check} in a terminal.`;
  if (/unable to locate credentials|no credentials|could not be found|credentials unavailable/i.test(message))
    return "No AWS credentials were found. Sign in and select a configured AWS profile with --profile=<name>.";
  return `Check your AWS CLI sign-in. Warden hides the AWS CLI's own error. Run ${check} in a terminal to see it.`;
}
const STATIC = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"];

export type Environment = Readonly<Record<string, string | undefined>>;

export interface SourceSelection {
  readonly profile: string | null;
  readonly from: "flag" | "AWS_PROFILE" | "AWS_DEFAULT_PROFILE" | "default chain";
}

export function selectSource(env: Environment, flag: string | undefined): SourceSelection {
  const [profile, from] =
    flag !== undefined
      ? [flag, "flag" as const]
      : env.AWS_PROFILE
        ? [env.AWS_PROFILE, "AWS_PROFILE" as const]
        : env.AWS_DEFAULT_PROFILE
          ? [env.AWS_DEFAULT_PROFILE, "AWS_DEFAULT_PROFILE" as const]
          : [null, "default chain" as const];
  if (profile !== null && !PROFILE.test(profile)) throw new SessionError("SOURCE_PROFILE_INVALID");
  return { profile, from };
}

// The profile is checked again wherever it reaches an argument vector, so a selection not made by selectSource
// cannot carry another word.
function profileArgs(selection: SourceSelection): readonly string[] {
  if (selection.profile === null) return [];
  if (!PROFILE.test(selection.profile)) throw new SessionError("SOURCE_PROFILE_INVALID");
  return ["--profile", selection.profile];
}

// Fixed words only: never --debug, never a shell, the profile only as its own argument after --profile.
export function exportArgv(selection: SourceSelection): readonly string[] {
  return ["configure", "export-credentials", "--format", "process", ...profileArgs(selection)];
}

// The child's environment. A selected profile is passed on the command line, so a competing static key in the
// environment is left out; everything a profile's own provider may need stays.
export function exportEnvironment(env: Environment, selection: SourceSelection): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(env)) if (value !== undefined) out[name] = value;
  if (selection.profile !== null) {
    for (const name of [...STATIC, "AWS_PROFILE", "AWS_DEFAULT_PROFILE"]) delete out[name];
  }
  delete out.AWS_CLI_AUTO_PROMPT;
  out.AWS_PAGER = "";
  return out;
}

export interface RegionSelection {
  readonly region: string;
  readonly from: "flag" | "AWS_REGION" | "AWS_DEFAULT_REGION" | "profile";
}

export function selectRegion(
  flag: string | undefined,
  env: Environment,
  profileRegion: string | null,
): RegionSelection {
  const [region, from] =
    flag !== undefined
      ? [flag, "flag" as const]
      : env.AWS_REGION
        ? [env.AWS_REGION, "AWS_REGION" as const]
        : env.AWS_DEFAULT_REGION
          ? [env.AWS_DEFAULT_REGION, "AWS_DEFAULT_REGION" as const]
          : [profileRegion, "profile" as const];
  if (region === null || region === "") throw new SessionError("REGION_MISSING");
  if (!REGION.test(region)) throw new SessionError("REGION_INVALID");
  return { region, from };
}

export interface ExpectedScope {
  readonly account: string;
  readonly partition: Partition;
}

export function expectedScope(account: string | undefined, partition: string | undefined): ExpectedScope | null {
  if (account === undefined && partition === undefined) return null;
  if (
    account === undefined ||
    partition === undefined ||
    !/^\d{12}$/.test(account) ||
    !["aws", "aws-cn", "aws-us-gov"].includes(partition)
  )
    throw new SessionError("EXPECTED_SCOPE_INCOMPLETE");
  return { account, partition: partition as Partition };
}

// A run nobody can answer at a terminal binds only a scope the person stated. This is decided before the CLI runs
// and before any send.
export function checkScopeInputs(interactive: boolean, expected: ExpectedScope | null): void {
  if (!interactive && expected === null) throw new SessionError("SCOPE_UNPINNED");
}

type Flat = Map<string, string | number>;

// A strict reader for one flat JSON object of strings and numbers. JSON.parse keeps the last of two equal keys, so
// it cannot be used to refuse them.
function readFlatObject(text: string): Flat {
  let at = 0;
  const fail = (code: SessionCode = "SOURCE_MALFORMED"): never => {
    throw new SessionError(code);
  };
  const space = () => {
    while (at < text.length && " \t\n\r".includes(text.charAt(at))) at++;
  };
  const stringToken = (): string => {
    if (text[at] !== '"') fail();
    const start = at++;
    while (at < text.length && text[at] !== '"') {
      const char = text.charCodeAt(at);
      if (char < 0x20) fail();
      at += text[at] === "\\" ? 2 : 1;
    }
    if (text[at] !== '"') fail();
    at++;
    try {
      return JSON.parse(text.slice(start, at)) as string;
    } catch {
      return fail();
    }
  };
  const value = (): string | number => {
    if (text[at] === '"') return stringToken();
    const number = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(at));
    if (!number) return fail();
    at += number[0].length;
    return Number(number[0]);
  };
  const out: Flat = new Map();
  space();
  if (text[at++] !== "{") fail();
  space();
  if (text[at] === "}") at++;
  else {
    for (;;) {
      space();
      const key = stringToken();
      space();
      if (text[at++] !== ":") fail();
      space();
      const item = value();
      if (out.has(key)) fail("SOURCE_DUPLICATE_FIELD");
      out.set(key, item);
      space();
      const separator = text[at++];
      if (separator === "}") break;
      if (separator !== ",") fail();
    }
  }
  space();
  if (at !== text.length) fail();
  return out;
}

export interface SourceCredentials {
  readonly credentials: Credentials;
  readonly family: "long-term" | "temporary";
  readonly accountId: string | null;
}

const FIELDS = new Set(["Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration", "AccountId"]);

export function parseProcessCredentials(bytes: Buffer, now: Date): SourceCredentials {
  if (bytes.length > SOURCE_BYTES) throw new SessionError("SOURCE_TOO_LARGE");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new SessionError("SOURCE_MALFORMED");
  }
  const fields = readFlatObject(text);
  for (const key of fields.keys()) if (!FIELDS.has(key)) throw new SessionError("SOURCE_UNKNOWN_FIELD");
  const string = (name: string, pattern: RegExp, required: boolean): string | undefined => {
    const item = fields.get(name);
    if (item === undefined && !required) return undefined;
    if (typeof item !== "string" || !pattern.test(item)) throw new SessionError("SOURCE_MALFORMED");
    return item;
  };
  if (fields.get("Version") !== 1) throw new SessionError("SOURCE_MALFORMED");
  const accessKeyId = string("AccessKeyId", /^[A-Z0-9]{16,128}$/, true) ?? "";
  const secretAccessKey = string("SecretAccessKey", /^[\x21-\x7e]{16,256}$/, true) ?? "";
  const sessionToken = string("SessionToken", /^[\x21-\x7e]{16,32768}$/, false);
  const expirationText = string(
    "Expiration",
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/,
    false,
  );
  const accountId = string("AccountId", /^\d{12}$/, false) ?? null;
  // A pre-issued temporary session (environment or credentials file) may carry no expiry; when one is given it is
  // checked. A long-term key carries none.
  if (accessKeyId.startsWith("ASIA") !== (sessionToken !== undefined)) throw new SessionError("SOURCE_MALFORMED");
  if (sessionToken === undefined && expirationText !== undefined) throw new SessionError("SOURCE_MALFORMED");
  let expiration: Date | undefined;
  if (expirationText !== undefined) {
    expiration = new Date(expirationText);
    if (Number.isNaN(expiration.getTime())) throw new SessionError("SOURCE_MALFORMED");
    if (expiration.getTime() <= now.getTime()) throw new SessionError("SOURCE_EXPIRED");
  }
  return {
    credentials: { accessKeyId, secretAccessKey, sessionToken, expiration },
    family: sessionToken === undefined ? "long-term" : "temporary",
    accountId,
  };
}

export interface RunResult {
  readonly code: number | null;
  readonly stdout: Buffer;
  readonly overflow: boolean;
  readonly timedOut: boolean;
}

export type Runner = (
  file: string,
  argv: readonly string[],
  env: Readonly<Record<string, string>>,
  limits: { readonly stdoutBytes: number; readonly timeoutMs: number },
) => Promise<RunResult>;

// The broker's stdin, where the host writes the CLI's stdout: bounded before a byte past the limit is kept.
export async function readSourceStream(stream: AsyncIterable<Buffer | string>, limit = SOURCE_BYTES): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream) {
    const bytes = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    size += bytes.length;
    if (size > limit) throw new SessionError("SOURCE_TOO_LARGE");
    chunks.push(bytes);
  }
  return Buffer.concat(chunks, size);
}

export interface SourcePorts {
  readonly cli: string;
  readonly run: Runner;
  readonly env: Environment;
  readonly timeoutMs: number;
}

export async function exportCredentials(ports: SourcePorts, selection: SourceSelection, now: Date) {
  const result = await ports.run(ports.cli, exportArgv(selection), exportEnvironment(ports.env, selection), {
    stdoutBytes: SOURCE_BYTES,
    timeoutMs: ports.timeoutMs,
  });
  if (result.overflow) throw new SessionError("SOURCE_TOO_LARGE");
  if (result.timedOut) throw new SessionError("SOURCE_TIMEOUT");
  if (result.code !== 0) throw new SessionError("SOURCE_FAILED");
  return parseProcessCredentials(result.stdout, now);
}

// One fixed read of the profile's own settings: `aws configure get <key>`. An unset key or any failure is null.
export async function profileSetting(
  ports: SourcePorts,
  selection: SourceSelection,
  key: "region" | "mfa_serial",
): Promise<string | null> {
  const argv = ["configure", "get", key, ...profileArgs(selection)];
  const result = await ports.run(ports.cli, argv, exportEnvironment(ports.env, selection), {
    stdoutBytes: 1024,
    timeoutMs: ports.timeoutMs,
  });
  if (result.code !== 0 || result.overflow || result.timedOut) return null;
  const value = result.stdout.toString("utf8").trim();
  const pattern = key === "region" ? REGION : /^[\w+=/:,.@-]{9,256}$/;
  return pattern.test(value) ? value : null;
}

export interface ScopeDisplay {
  readonly source: SourceSelection;
  readonly region: RegionSelection;
  readonly identity: Identity;
  readonly expires: string | null;
  readonly manifestSha256: string;
  readonly operations: readonly string[];
  readonly attempts: number;
}

export interface SessionInput {
  readonly source: SourcePorts;
  readonly flags: {
    readonly profile?: string;
    readonly region?: string;
    readonly expectAccount?: string;
    readonly expectPartition?: string;
  };
  readonly interactive: boolean;
  readonly manifest: Manifest;
  readonly manifestSha256: string;
  readonly command: "try" | "post-quantum";
  readonly now: () => Date;
  broker(region: string): Broker;
  // The signal fires when the session stops waiting (the confirmation time ran out, or the answer came): a terminal
  // prompt removes its input listener then.
  acknowledge(display: ScopeDisplay, signal: AbortSignal): Promise<boolean>;
  readonly code?: ((signal: AbortSignal) => Promise<string | null>) | undefined;
  // Resolves after ms or when the signal fires; the session cancels it once the person has answered.
  readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>;
}

// The MFA retry is offered only where it can run: a long-term key, a command the manifest's MFA read admits, a
// person at the terminal to give a code, and a source whose own profile names the device. When a static key in the
// environment (the names exportEnvironment leaves out) won the default chain, no profile names its device, so none
// is read.
function offersMfa(input: SessionInput, selection: SourceSelection, family: SourceCredentials["family"]): boolean {
  return (
    family === "long-term" &&
    input.code !== undefined &&
    input.manifest.operations.some(({ id, commands }) => id === "sts.mfa" && commands.includes(input.command)) &&
    !(selection.profile === null && STATIC.some((name) => input.source.env[name]))
  );
}

// Source, then scope, then the broker's identity, then the person's confirmation or their stated scope; inventory
// opens only at the end. Each refusal names what to change and reads nothing further.
export async function openSession(input: SessionInput) {
  const expected = expectedScope(input.flags.expectAccount, input.flags.expectPartition);
  checkScopeInputs(input.interactive, expected);
  const selection = selectSource(input.source.env, input.flags.profile);
  const needsProfileRegion =
    input.flags.region === undefined && !input.source.env.AWS_REGION && !input.source.env.AWS_DEFAULT_REGION;
  const region = selectRegion(
    input.flags.region,
    input.source.env,
    needsProfileRegion ? await profileSetting(input.source, selection, "region") : null,
  );
  if (expected && partitionOf(region.region) !== expected.partition)
    throw new SessionError("EXPECTED_PARTITION_MISMATCH");
  const source = await exportCredentials(input.source, selection, input.now());
  const serial = offersMfa(input, selection, source.family)
    ? await profileSetting(input.source, selection, "mfa_serial")
    : null;
  const code = input.code;
  const mfa: MfaPort | null = serial && code ? { serial, code } : null;
  const broker = input.broker(region.region);
  broker.load(source.credentials, mfa);
  // Any failure from here on leaves no credential behind: the broker is closed before the error goes up.
  try {
    let identity: Identity;
    if (expected) identity = await broker.bind(expected.account, null);
    else {
      const discovered = await broker.discover();
      const display: ScopeDisplay = {
        source: selection,
        region,
        identity: discovered,
        expires: source.credentials.expiration?.toISOString() ?? null,
        manifestSha256: input.manifestSha256,
        operations: input.manifest.operations
          .filter(({ commands, phase }) => phase === "inventory" && commands.includes(input.command))
          .map(({ id }) => id),
        attempts: input.manifest.limits.attemptStarts,
      };
      const answered = new AbortController();
      const onClose = () => answered.abort();
      broker.signal.addEventListener("abort", onClose, { once: true });
      if (broker.signal.aborted) answered.abort();
      let confirmed: boolean;
      try {
        confirmed = await Promise.race([
          input.acknowledge(display, answered.signal).catch(() => false),
          input.sleep(input.manifest.limits.scopeAckMs, answered.signal).then(() => false),
        ]);
      } finally {
        broker.signal.removeEventListener("abort", onClose);
        answered.abort();
      }
      if (!confirmed) throw new SessionError("SCOPE_DECLINED");
      identity = await broker.bind(discovered.account, discovered);
    }
    if (source.accountId !== null && source.accountId !== identity.account)
      throw new SessionError("SOURCE_ACCOUNT_MISMATCH");
    broker.acknowledge();
    return { broker, identity, selection, region };
  } catch (error) {
    broker.close();
    throw error;
  }
}
