import type { JsonValue } from "../../model/primitives.js";
import { sweep } from "../../redact/redact.js";

// Before an answer reaches the model, the log or the evidence: the named fields are dropped at any depth, in any case,
// and credentials are replaced by field name and by the sweep's credential shapes. Second layer; each one counted.

export const REDACTED_FIELDS: readonly string[] = Object.freeze([
  "Environment",
  "Variables",
  "UserData",
  "env",
  "data",
]);
const DROP = new Set(REDACTED_FIELDS.map((f) => f.toLowerCase()));

const CREDENTIAL_FIELDS = new Set(
  [
    "AccessKeyId",
    "SecretAccessKey",
    "SessionToken",
    "Token",
    "WebIdentityToken",
    "IdToken",
    "AccessToken",
    "RefreshToken",
    "ClientSecret",
    "Password",
    "PasswordData",
    "PrivateKey",
    "SecretString",
    "SecretBinary",
    "Plaintext",
    "CiphertextBlob",
  ].map((f) => f.toLowerCase()),
);

const NOT_CREDENTIALS = ["email", "ipv4", "ipv6", "phone"] as const;

export const CREDENTIAL_MARK = "[REDACTED:credential]";

export interface Redacted {
  readonly value: JsonValue;
  readonly fields: number;
  readonly credentials: number;
}

function walk(
  v: JsonValue,
  dropFields: boolean,
  n: { fields: number; credentials: number },
  field?: string,
): JsonValue {
  if (typeof v === "string") {
    const r = sweep(v, { keep: [...NOT_CREDENTIALS], field });
    n.credentials += r.hits;
    return r.text;
  }
  if (Array.isArray(v)) return v.map((x) => walk(x, dropFields, n, field));
  if (v === null || typeof v !== "object") return v;
  const out: { [key: string]: JsonValue } = {};
  for (const [k, x] of Object.entries(v)) {
    const lower = k.toLowerCase();
    if (dropFields && DROP.has(lower)) {
      n.fields++;
      continue;
    }
    if (CREDENTIAL_FIELDS.has(lower) && x !== null) {
      n.credentials++;
      out[k] = CREDENTIAL_MARK;
      continue;
    }
    out[k] = walk(x, dropFields, n, k);
  }
  return out;
}

export function redactResponse(value: JsonValue): Redacted {
  const n = { fields: 0, credentials: 0 };
  return { value: walk(value, true, n), ...n };
}

/** A call's parameters, before the log keeps them: credentials only (a call may legitimately set a tag named data). */
export function redactParams(value: JsonValue): Redacted {
  const n = { fields: 0, credentials: 0 };
  return { value: walk(value, false, n), ...n };
}
