import { type ZodType, z } from "zod";
import { AwsCallError, type AwsCaller, type AwsCallOptions, type AwsService, missingStackMessage } from "./aws-call.js";
import type { ReadOnlyAws, ResponderAction, ResponderService } from "./checks/types.js";

// The responder's reads, as one page load sees them.

const ACCESS_DENIED_CODES: ReadonlySet<string> = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "AuthorizationError",
  "AuthorizationErrorException",
  "UnauthorizedOperation",
  "UnauthorizedException",
]);

export function awsErrorCode(e: unknown): string | null {
  return e instanceof AwsCallError ? e.code : null;
}

export function isAccessDenied(e: unknown): e is AwsCallError {
  return e instanceof AwsCallError && ACCESS_DENIED_CODES.has(e.code);
}

/**
 * Whose refusal an access-denied error is. "explicit": a deny in a named policy layer, which no grant overrides.
 * "service": no resource-based policy allows it, which is how a service such as Organizations answers any member
 * account whatever the caller's roles hold. "grant": nothing says otherwise, so the session's role lacks the action.
 */
export type RefusalKind = "explicit" | "service" | "grant";

export function refusalKind(e: AwsCallError): RefusalKind {
  if (e.deniedBy !== null) return "explicit";
  return e.noAllowIn === "resource-based policy" ? "service" : "grant";
}

// A missing resource as the named service spells it (IAM's query protocol and the v3 SDK spell some codes two ways).
export function isNotFound(e: unknown, ...codes: readonly string[]): e is AwsCallError {
  return e instanceof AwsCallError && codes.includes(e.code);
}

// The SDK adapter has already checked the stack identity when it supplies the normalized detail.
// An adapter that preserves CloudFormation's response must name the same stack.
export function isStackAbsent(e: unknown, stack: string): boolean {
  return (
    isNotFound(e, "ValidationError") &&
    e.service === "cloudformation" &&
    e.httpStatus === 400 &&
    (e.action === "DescribeStacks" || e.action === "DescribeStackEvents" || e.action === "DescribeStackResources") &&
    (e.detail === "Stack does not exist" || missingStackMessage(e.detail, stack))
  );
}

export function isIamEntityAbsent(e: unknown): boolean {
  return isNotFound(e, "NoSuchEntity", "NoSuchEntityException") && e.httpStatus === 404;
}

export function isTimeout(e: unknown): e is AwsCallError {
  return e instanceof AwsCallError && e.code === "Timeout";
}

// JSON with sorted keys, so two equal inputs share one cache entry whatever order their keys were written in.
export function stableKey(value: unknown): string {
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (Array.isArray(value)) return `[${value.map(stableKey).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableKey(v)}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function memoizedAws(
  inner: ReadOnlyAws,
  verify?: (service: ResponderService, action: string, input: Readonly<Record<string, unknown>>, raw: unknown) => void,
): ReadOnlyAws {
  const answers = new Map<string, Promise<unknown>>();
  return {
    async call<S extends ResponderService, T>(
      service: S,
      action: ResponderAction<S>,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      opts?: AwsCallOptions,
    ): Promise<T> {
      const key = `${service}:${action}@${opts?.region ?? ""}#${stableKey(input)}`;
      let answer = answers.get(key);
      if (answer === undefined) {
        answer = inner.call(service, action, input, z.unknown(), opts);
        answers.set(key, answer);
      }
      const raw = await answer;
      verify?.(service, action, input, raw);
      const parsed = output.safeParse(raw);
      if (!parsed.success) {
        const paths = [...new Set(parsed.error.issues.map((i) => i.path.map(String).join(".") || "<root>"))];
        throw new AwsCallError(
          service,
          action,
          "InvalidResponse",
          null,
          `unexpected shape at ${paths.slice(0, 3).join(", ")}`,
        );
      }
      return parsed.data;
    },
  };
}

// ---- IAM and resource policy documents ----

export interface PolicyStatement {
  sid: string | null;
  effect: "Allow" | "Deny";
  actions: string[];
  notActions: string[];
  principal: unknown;
  notPrincipal?: unknown;
  // Operator -> key (lower-cased) -> values.
  condition: Record<string, Record<string, string[]>>;
}

const list = (v: unknown): string[] =>
  typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

function conditionList(value: unknown): string[] {
  const values: unknown[] = Array.isArray(value) ? value : [value];
  const scalars = values.flatMap((entry) =>
    typeof entry === "string" || typeof entry === "boolean" || typeof entry === "number" ? [String(entry)] : [],
  );
  return scalars.length === values.length ? scalars : [];
}

// A policy document as IAM (URL-encoded) or EC2 and Organizations (plain JSON) return it; null when it is not one.
export function parsePolicyDocument(text: string, encoding: "url" | "plain"): PolicyStatement[] | null {
  let json: unknown;
  try {
    json = JSON.parse(encoding === "url" ? decodeURIComponent(text) : text);
  } catch {
    return null;
  }
  if (typeof json !== "object" || json === null) return null;
  const raw = (json as { Statement?: unknown }).Statement;
  const statements = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
  const out: PolicyStatement[] = [];
  for (const s of statements) {
    if (typeof s !== "object" || s === null) return null;
    const st = s as Record<string, unknown>;
    if (st.Effect !== "Allow" && st.Effect !== "Deny") return null;
    const condition: Record<string, Record<string, string[]>> = {};
    if (typeof st.Condition === "object" && st.Condition !== null) {
      for (const [op, block] of Object.entries(st.Condition as Record<string, unknown>)) {
        if (typeof block !== "object" || block === null) continue;
        const keys: Record<string, string[]> = {};
        for (const [k, v] of Object.entries(block as Record<string, unknown>)) keys[k.toLowerCase()] = conditionList(v);
        condition[op] = keys;
      }
    }
    out.push({
      sid: typeof st.Sid === "string" ? st.Sid : null,
      effect: st.Effect,
      actions: list(st.Action),
      notActions: list(st.NotAction),
      principal: st.Principal,
      ...(Object.hasOwn(st, "NotPrincipal") ? { notPrincipal: st.NotPrincipal } : {}),
      condition,
    });
  }
  return out;
}

// Whether a statement's Action list covers an action, with IAM's case-insensitive wildcards.
export function coversAction(statement: PolicyStatement, action: string): boolean {
  return statement.actions.some((pattern) => {
    const re = new RegExp(
      `^${pattern
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*")
        .replace(/\?/g, ".")}$`,
      "i",
    );
    return re.test(action);
  });
}

// The values a condition key is compared with under the named operators (a ForAnyValue:/ForAllValues: qualifier is
// ignored; IfExists variants are not the same operator and must be named to count).
export function conditionValues(statement: PolicyStatement, operators: readonly string[], key: string): string[] {
  const out: string[] = [];
  for (const [op, keys] of Object.entries(statement.condition)) {
    if (!operators.includes(op.replace(/^For(?:AnyValue|AllValues):/, ""))) continue;
    out.push(...(keys[key.toLowerCase()] ?? []));
  }
  return out;
}

// Whether any condition in the statement tests a key that starts with one of the prefixes (lower-cased).
export function testsKeyPrefix(statement: PolicyStatement, prefixes: readonly string[]): boolean {
  return Object.values(statement.condition).some((keys) =>
    Object.keys(keys).some((k) => prefixes.some((p) => k.startsWith(p))),
  );
}

// The same caller, in another region.
export function inRegion(inner: AwsCaller, region: string): AwsCaller {
  return {
    call: <T>(
      service: AwsService,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      opts?: AwsCallOptions,
    ): Promise<T> => inner.call(service, action, input, output, { ...opts, region: opts?.region ?? region }),
  };
}
