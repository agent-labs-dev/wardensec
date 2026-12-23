import { ExitCode } from "./exit.js";

export interface ConfigIssue {
  path: string;
  message: string;
}

// Every spelling AWS uses for "the session you signed this with is over". InvalidClientTokenId is deliberately not
// here: setup's classifyExpiry separates an expired session from a key that never existed or was deleted.
export const EXPIRED_SESSION_CODES: ReadonlySet<string> = new Set([
  "ExpiredToken",
  "ExpiredTokenException",
  "RequestExpired",
  "TokenRefreshRequired",
]);

// Every AWS error code meaning this session has expired or holds no usable credentials (never an IAM policy denial).
export const UNUSABLE_SESSION_CODES: ReadonlySet<string> = new Set([
  ...EXPIRED_SESSION_CODES,
  "InvalidToken",
  "InvalidAccessKeyId",
  "InvalidClientTokenId",
  "UnrecognizedClientException",
  "CredentialsProviderError",
  "TokenProviderError",
]);

// Every code a WardenError carries. Closed, so a failure line can name its code in clear: a code is chosen here,
// never by the estate.
export const WARDEN_ERROR_CODES = [
  "USAGE",
  "SECRET_MISSING",
  "CONFIG_INVALID",
  "CONFIG_MISSING",
  "ADMISSION_MANAGERS_UNSET",
  "PARTITION_UNSUPPORTED",
  "NAMESPACE_MISMATCH",
  "FIELD_POLICY",
  "HUB_IDENTITY_FAILED",
  "HUB_IDENTITY_UNPARSEABLE",
  "ASSUME_ROLE_INCOMPLETE",
  "NOT_FOUND",
  "NOT_SUPPRESSIBLE",
  "PROJECTION_REJECTED",
  "REDACTION_FAILURE",
  // The state layer's codes (src/state/errors.ts StateErrorCode).
  "STATE_LOCK_UNVERIFIED",
  "STATE_OBJECT_INVALID",
  "STATE_KEY_FOREIGN",
  "STATE_WRITE_FAILED",
  "LEDGER_MISMATCH",
  "LEDGER_WRITE_FAILED",
  "STATE_PRECONDITION_FAILED",
  "STATE_OVERWRITE_REFUSED",
  "AGGREGATES_KEY_MISMATCH",
  // The authority and license CLI's codes (src/cli/authority.ts, src/cli/license.ts).
  "FILE_UNREADABLE",
  "FILE_UNWRITABLE",
  "AUTHORITY_UNREAD",
  "EXPORT_INVALID",
  "SIGN_OFFLINE_REFUSED",
  "SUBMIT_REFUSED",
  "RECORD_INVALID",
  "AWS_CREDENTIALS_MISSING",
] as const;
export type WardenErrorCode = (typeof WARDEN_ERROR_CODES)[number];

export class WardenError extends Error {
  readonly exitCode: ExitCode;
  readonly code: WardenErrorCode;
  constructor(code: WardenErrorCode, exitCode: ExitCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
    this.exitCode = exitCode;
  }
}

// The closed code of a WardenError, or null for any other throw: what a failure line may name in clear.
export function wardenCode(e: unknown): WardenErrorCode | null {
  return e instanceof WardenError ? e.code : null;
}

export class UsageError extends WardenError {
  constructor(message: string) {
    super("USAGE", ExitCode.USAGE, message);
  }
}

// A secret file, credential or fingerprint key is absent: exit 64 before any network call (stage 0).
export class SecretMissingError extends WardenError {
  readonly file: string;
  constructor(file: string, message = `required secret file missing: ${file}`) {
    super("SECRET_MISSING", ExitCode.USAGE, message);
    this.file = file;
  }
}

export type ConfigInvalidCode =
  | "CONFIG_INVALID"
  | "CONFIG_MISSING"
  | "ADMISSION_MANAGERS_UNSET"
  | "PARTITION_UNSUPPORTED"
  | "NAMESPACE_MISMATCH";

// Invalid configuration: exit 65 before any network call.
export class ConfigInvalidError extends WardenError {
  readonly issues: readonly ConfigIssue[];
  readonly source: string;
  constructor(code: ConfigInvalidCode, source: string, issues: readonly ConfigIssue[]) {
    const detail = issues.map((i) => `${i.path || "<root>"}: ${i.message}`).join("; ");
    super(code, ExitCode.CONFIG_INVALID, `${code} in ${source}: ${detail}`);
    this.issues = issues;
    this.source = source;
  }
}
