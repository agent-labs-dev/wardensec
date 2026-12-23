import { EventFamily } from "../model/event.js";
import { EvidenceKind } from "../model/evidence.js";
import type { JsonValue } from "../model/primitives.js";
import { Eid, FieldPath, FindingId, Gid, Handle, KeyedHash, Sha256Hex, Tid, TimeBucket } from "../model/primitives.js";
import { isVocab } from "../quarantine/vocab.js";
import { denylistHits } from "./denylist.js";

// What a string may be inside a model payload (handles, ids, time buckets, enum-like tokens and static rule titles;
// nothing else). Shared by the projector (the only serialiser) and the sink (the wall in front of the router), so the
// two never disagree on what leaves.

export type StringRole = "key" | "value" | "claim";

const TOKEN_SHAPE = /^[A-Za-z0-9_.:/*+=-]{1,128}$/;
const ARN = /^arn:/i;
// AWS-managed policy ARNs (`::aws:`) are a fixed vocabulary the normaliser keeps literal (kinds.ts `arn`).
const AWS_OWNED_ARN = /^arn:[a-z-]+:[a-z0-9-]+:[a-z0-9-]*:aws:[A-Za-z0-9/_.:+=,-]+$/;
const DIGIT_RUN = /[0-9]{12,}/;
// A dotted hostname with an alphabetic top label: a customer domain, never a token a rule keys on.
const HOSTNAME = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i;
// AWS service principals (eventSource) are a fixed vocabulary, not a name.
const AWS_SERVICE_HOST = /\.amazonaws\.com$/;
const SCHEME = /:\/\//;
// Dotted tokens of the schema itself: evidence kinds ("iam.user") and event families ("ev:key").
const SCHEMA_TOKENS: ReadonlySet<string> = new Set([
  ...EvidenceKind.options,
  ...EventFamily.options.map((f) => `ev:${f}`),
]);
export const MAX_CLAIM_CHARS = 400;

function isHandleOrId(s: string): boolean {
  return (
    Handle.safeParse(s).success ||
    Eid.safeParse(s).success ||
    Tid.safeParse(s).success ||
    FindingId.safeParse(s).success ||
    Gid.safeParse(s).success
  );
}

// Enum-like: the Token charset, and none of the name-bearing shapes a token must never be.
export function isEnumLikeToken(s: string): boolean {
  if (!TOKEN_SHAPE.test(s) || SCHEME.test(s)) return false;
  if (SCHEMA_TOKENS.has(s) || AWS_OWNED_ARN.test(s)) return true;
  if (ARN.test(s)) return false;
  if (KeyedHash.safeParse(s).success || Sha256Hex.safeParse(s).success) return true;
  if (DIGIT_RUN.test(s)) return false;
  return !HOSTNAME.test(s) || AWS_SERVICE_HOST.test(s);
}

// Object keys: fact keys and attribute paths ("MetadataOptions.HttpTokens", "Tags[0].Key"), never a digit run.
const KEY_PATH = /^[A-Za-z0-9_-]+(\[[0-9]+\])*(\.[A-Za-z0-9_-]+(\[[0-9]+\])*)*$/;

export function modelSafeString(s: string, role: StringRole, titles: ReadonlySet<string>): boolean {
  if (role === "key") return (KEY_PATH.test(s) || FieldPath.safeParse(s).success) && !DIGIT_RUN.test(s);
  if (isHandleOrId(s) || TimeBucket.safeParse(s).success || titles.has(s)) return true;
  if (role === "claim") return s.length <= MAX_CLAIM_CHARS && denylistHits(s).length === 0;
  return isEnumLikeToken(s);
}

// T3 claim text lives at claims[i].text; every other string is a key or a value.
function roleAt(path: string): StringRole {
  return /^\$\.claims\[[0-9]+\]\.text$/.test(path) ? "claim" : "value";
}

export interface DisallowedString {
  path: string;
  role: StringRole;
}

// A case-scoped payload (H3): every value is a vocabulary member for its field, a handle or id in the case's closure,
// an hour bucket or a static title.
export interface CaseScope {
  // The handles and ids of this case's closure (tok-n handles included).
  closure: ReadonlySet<string>;
  // The vocabulary field a value's path belongs to; by default the last object key on the path.
  fieldOf?: (path: string) => string | null;
}

const LAST_KEY = /\.([A-Za-z0-9_:-]+)(?:\[[0-9]+\])*$/;

function lastKey(path: string): string | null {
  return LAST_KEY.exec(path)?.[1] ?? null;
}

export function caseScopedValue(s: string, path: string, titles: ReadonlySet<string>, scope: CaseScope): boolean {
  if (scope.closure.has(s) || TimeBucket.safeParse(s).success || titles.has(s)) return true;
  const field = (scope.fieldOf ?? lastKey)(path);
  return field !== null && isVocab(field, s);
}

// The first string outside the allowlist, keys included (an attacker-named key is still a string); null when the whole
// document is admissible.
export function firstDisallowedString(
  payload: JsonValue,
  titles: ReadonlySet<string>,
  scope?: CaseScope,
): DisallowedString | null {
  const walk = (v: JsonValue, path: string): DisallowedString | null => {
    if (typeof v === "string") {
      if (scope !== undefined) return caseScopedValue(v, path, titles, scope) ? null : { path, role: "value" };
      const role = roleAt(path);
      return modelSafeString(v, role, titles) ? null : { path, role };
    }
    if (Array.isArray(v)) {
      for (const [i, x] of v.entries()) {
        const hit = walk(x, `${path}[${i}]`);
        if (hit !== null) return hit;
      }
      return null;
    }
    if (v !== null && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) {
        if (!modelSafeString(k, "key", titles)) return { path: `${path}.${k}`, role: "key" };
        const hit = walk(x, `${path}.${k}`);
        if (hit !== null) return hit;
      }
    }
    return null;
  };
  return walk(payload, "$");
}
