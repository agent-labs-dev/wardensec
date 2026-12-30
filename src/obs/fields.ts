// Closed log fields. The type fence (LogFields, LineFields) refuses the shapes at compile time.

import type { ErrorInfo } from "./errors.js";
import { isLogEvent, type LogEvent } from "./events.js";
import type { Untrusted } from "./untrusted.js";

// ---- Ids that pass their own pattern ----

declare const LOG_ID: unique symbol;

// Each pattern is the id's own grammar. The region pattern is the shape of a region name; owns the closed region domain
// for labels.
export const ID_PATTERNS = Object.freeze({
  run_id: /^[0-9A-HJKMNP-TV-Z]{26}$/,
  finding_id: /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/,
  rule_id: /^V-[0-9]{3}[a-z]?$/,
  // A customer rule's id: the keeper's own numbering, assigned by the console, never typed text.
  custom_rule_id: /^CR-[0-9]{3}$/,
  account_id: /^[0-9]{12}$/,
  region: /^[a-z]{2}(-[a-z]+)+-[0-9]$/,
  trace_id: /^(?!0{32}$)[0-9a-f]{32}$/,
  span_id: /^(?!0{16}$)[0-9a-f]{16}$/,
  keyed_hash: /^[0-9a-f]{32}$/,
  iso_time: /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$/,
  // A console route template from the component's own route table (the label domain `route`, src/obs/labels.ts), never
  // a request path: a path can carry an id with a name in it.
  route: /^\/[A-Za-z0-9_:./-]{0,127}$/,
  // The first 8 hex of a key's SHA-256: which key a pod holds, compared across replicas, so never hashed again.
  key_id: /^[0-9a-f]{8}$/,
  // The first 12 hex of a genesis commitment's SHA-256: which commitment, never the commitment.
  commitment_print: /^[0-9a-f]{12}$/,
  // A body field's path, its `[]` dropped: a name, never a value.
  field_path: /^[A-Za-z0-9_]{1,64}(\.[A-Za-z0-9_]{1,64}){0,7}$/,
  // A schema issue as `path:code`: our schema's own keys, `_` for any other segment, and the validator's code word.
  schema_issue: /^[A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]{1,64}){0,11}:[a-z_]{1,32}$/,
  // A host the product's own AWS client addressed: a service endpoint name taken from the request, never from a peer.
  aws_host: /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){1,6}$/,
  // An AWS action as our own readers name it (`ec2:DescribeInstances`). A Kubernetes path never passes: it can carry a
  // customer's own API group.
  aws_api: /^(?!k8s:)[a-z][a-z0-9-]{1,31}:[A-Z][A-Za-z0-9]{2,63}$/,
  // One of the product's own code words (`COLLECT_PARTIAL`, `APPLIER_BUSY`): upper case and underscores, so no name,
  // host, ARN or sentence passes.
  warden_code: /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){1,11}$/,
  aws_error_code: /^[A-Za-z][A-Za-z0-9.]{0,63}$/,
  evidence_ref: /^[A-Za-z0-9/_:.=+?-]{1,256}$/,
  aws_request_id: /^[A-Za-z0-9+/=_-]{1,128}$/,
  // A peer's IPv4 address as the kernel gave it (a pod calling the egress proxy), never text the peer chose.
  ipv4: /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/,
});

export type IdKind = keyof typeof ID_PATTERNS;

// A string that passed the pattern of its kind. Made only by logId() and isoTime().
export type LogId<K extends IdKind = IdKind> = string & { readonly [LOG_ID]: K };

// The value as an id of its kind, or null when it does not pass the pattern. Logging never throws, so a bad id is
// written as null rather than refused with an exception.
export function logId<K extends IdKind>(kind: K, value: string): LogId<K> | null {
  return typeof value === "string" && ID_PATTERNS[kind].test(value) ? (value as LogId<K>) : null;
}

// A value typed `string` that a closed list owns (an evidence kind, a collector id), as that member, or "other" when it
// is not one. Only the list's own text is ever written; anything else is written as the word "other".
export function closedMember<const T extends string>(list: readonly T[], value: unknown): T | "other" {
  return typeof value === "string" && (list as readonly string[]).includes(value) ? (value as T) : "other";
}

// A UTC timestamp as an id, or null for an invalid date.
export function isoTime(at: Date | number): LogId<"iso_time"> | null {
  const ms = typeof at === "number" ? at : at.getTime();
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms);
  return Number.isFinite(d.getTime()) ? (d.toISOString() as LogId<"iso_time">) : null;
}

// ---- The type fence ----

// Keys no caller may write.
export const FORBIDDEN_KEYS = Object.freeze([
  "err",
  "level",
  "time",
  "msg",
  "service",
  "version",
  "component",
  "pid",
  "hostname",
  "refused_fields",
  "refused_event_len",
] as const);
export type ForbiddenKey = (typeof FORBIDDEN_KEYS)[number];

// What a refused field's type becomes, so the compiler names the reason.
export interface Refused<Why extends string> {
  readonly "log field refused": Why;
}

// Extra value shapes the pods admit and the bundles do not: an estate string as Untrusted, an error as ErrorInfo. The
// bundles hold no fingerprint key, so `LineFields` never admits them.
export type PodValue = Untrusted | ErrorInfo;

type IsAny<T> = 0 extends 1 & T ? true : false;

// True when a string type is open (string itself, or a template with a `${string}` hole); false for a finite
// literal or a union of literals.
type IsOpenString<S extends string> = Record<never, never> extends Record<S, 1> ? true : false;

// True when a string type carries a brand other than LogId's (a quarantine `Tainted`, a request id): a brand is gone at
// run time, so the runtime fence could not tell the value from a closed member and would write it in clear.
type IsBrandedString<S extends string> = [Exclude<keyof S, keyof string>] extends [never] ? false : true;

// `any` maps to never rather than to a Refused: the field's type is the value's own type intersected with this, and any
// intersected with anything but never is any again, which would admit it.
export type CheckValue<V, X = never> =
  IsAny<V> extends true ? never : unknown extends V ? Refused<"unknown"> : CheckMember<V, X>;

// Distributes over a union, so one raw member refuses the whole value.
type CheckMember<V, X> = V extends X
  ? V
  : V extends LogId
    ? V
    : string extends V
      ? Refused<"raw string: log an id, a closed member or a count">
      : V extends number | boolean | null | undefined
        ? V
        : V extends string
          ? IsOpenString<V> extends true
            ? Refused<"raw string: log an id, a closed member or a count">
            : IsBrandedString<V> extends true
              ? Refused<"branded string: log an estate string as untrusted(s)">
              : V
          : V extends bigint
            ? Refused<"bigint">
            : V extends symbol
              ? Refused<"symbol">
              : V extends (...args: never[]) => unknown
                ? Refused<"function">
                : V extends Error
                  ? Refused<"Error: log a closed error code">
                  : V extends Date
                    ? Refused<"Date: use isoTime()">
                    : V extends Untrusted | ErrorInfo
                      ? Refused<"pod only: the bundles hold no fingerprint key and log codes and hashes">
                      : V extends readonly unknown[]
                        ? { readonly [I in keyof V]: CheckValue<V[I], X> }
                        : V extends object
                          ? HasOpenKeys<V> extends true
                            ? Refused<"open keys: a record's keys are estate text; log rows or closed keys">
                            : [keyof V] extends [never]
                              ? Refused<"an object with no named fields hides what it holds">
                              : CheckFields<V, X>
                          : Refused<"shape">;

// True when an object type has a string, number or template index signature, so any key at all may be written.
type HasOpenKeys<V> = string extends keyof V
  ? true
  : number extends keyof V
    ? true
    : true extends IsOpenKey<keyof V>
      ? true
      : false;
// Distributes over the keys: true for any one key that is an open template.
type IsOpenKey<K> = K extends string ? IsOpenString<K> : false;

export type CheckFields<F, X = never> = {
  readonly [K in keyof F]: K extends ForbiddenKey ? Refused<"reserved key"> : CheckValue<F[K], X>;
};

// The fields a pod logs through obsLog. Use as `fields: LogFields<F>` with `F` inferred.
export type LogFields<F extends object> = F & CheckFields<F, PodValue>;

// The fields an independent bundle logs through obsLine: codes, counts, ids and hashes only.
export type LineFields<F extends object> = F & CheckFields<F>;

// ---- The runtime fence ----

export const STRING_MAX = 128;
export const ARRAY_MAX = 64;
// Keys kept per record. The rest are dropped and counted in `refused_fields`, so a record keyed by estate text cannot
// flood a line even when a cast got it past the type fence.
export const KEYS_MAX = 64;
export const FIELD_DEPTH_MAX = 4;

// Every admitted string (an id, a closed member, a timestamp) fits this.
const SAFE_STRING = new RegExp(`^[A-Za-z0-9._:/+-]{1,${STRING_MAX}}$`);
const SAFE_KEY = /^[a-z][a-z0-9_]{0,63}$/;
const FORBIDDEN: ReadonlySet<string> = new Set(FORBIDDEN_KEYS);

interface Tally {
  dropped: number;
}

// A hook that writes one admitted class instance (an Untrusted) as its safe form, or returns undefined to leave the
// value to the fence. The pods pass one (src/obs/log.ts); the bundles pass none, so they refuse those values.
export type Admit = (value: object) => unknown;

interface Fence extends Tally {
  admit: Admit | undefined;
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function isError(value: object): boolean {
  return value instanceof Error || Reflect.apply(Object.prototype.toString, value, []) === "[object Error]";
}

function cleanValue(value: unknown, depth: number, tally: Fence): unknown {
  switch (typeof value) {
    case "undefined":
      return undefined;
    case "boolean":
      return value;
    case "number":
      return Number.isFinite(value) ? value : null;
    case "string":
      return SAFE_STRING.test(value) ? value : { refused: "string", len: value.length };
    case "bigint":
    case "symbol":
    case "function":
      return { refused: typeof value };
    default:
      break;
  }
  if (value === null) return null;
  const obj = value as object;
  if (depth >= FIELD_DEPTH_MAX) return { refused: "depth" };
  const admitted = tally.admit?.(obj);
  if (admitted !== undefined) return admitted;
  if (isError(obj)) return { refused: "error" };
  if (Array.isArray(obj)) {
    const kept = obj.slice(0, ARRAY_MAX).map((v) => cleanValue(v, depth + 1, tally) ?? null);
    if (obj.length > ARRAY_MAX) kept.push({ dropped: obj.length - ARRAY_MAX });
    return kept;
  }
  if (!isPlainObject(obj)) return { refused: "object" };
  return cleanRecord(obj, depth + 1, tally);
}

function cleanRecord(record: object, depth: number, tally: Fence): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  let kept = 0;
  for (const [key, value] of Object.entries(record)) {
    if (FORBIDDEN.has(key) || !SAFE_KEY.test(key) || kept >= KEYS_MAX) {
      tally.dropped += 1;
      continue;
    }
    kept += 1;
    const clean = cleanValue(value, depth, tally);
    if (clean !== undefined) out[key] = clean;
  }
  return out;
}

// The fields as they may be written.
export function sanitiseFields(fields: unknown, admit?: Admit): Record<string, unknown> {
  if (fields === null || typeof fields !== "object" || Array.isArray(fields) || !isPlainObject(fields)) return {};
  const tally: Fence = { dropped: 0, admit };
  const out = cleanRecord(fields, 0, tally);
  if (tally.dropped > 0) out.refused_fields = tally.dropped;
  return out;
}

// One record ready to write: an event from the catalogue and fenced fields. An event outside the catalogue (only a cast
// can make one) becomes `log.event.refused`, keeping its length and none of its text.
export function closeRecord(
  event: unknown,
  fields: unknown,
  admit?: Admit,
): { event: LogEvent; fields: Record<string, unknown> } {
  const clean = sanitiseFields(fields, admit);
  if (isLogEvent(event)) return { event, fields: clean };
  clean.refused_event_len = typeof event === "string" ? event.length : 0;
  return { event: "log.event.refused", fields: clean };
}
