import { AwsError, TransportError } from "../awslite/http.js";
import { restJsonClient, restPath } from "../awslite/restjson.js";
import { doc, opt, struct } from "../awslite/shape.js";
import { clientOptions } from "../awslite/svc/service.js";
import {
  CHECK_IDS,
  CHECK_REFUSED,
  CHECK_STATUSES,
  CHECKS_ALIAS,
  CHECKS_FUNCTION,
  type CheckAnswer,
  type CheckId,
  type CheckItem,
  type EmailRecipient,
  HUB_TOPICS,
  MAX_TOPIC_RECIPIENTS,
  REASONS,
  RECIPIENT_HINT,
  RECIPIENT_STATES,
} from "../checks/catalogue.js";
import { awsCredentials } from "../cli/authority.js";
import type { ObsLog } from "../obs/log.js";
import { resolveHomeRegion } from "../run/lifecycle.js";

// (open item): the console's caller of `wardensec-checks:live`.

const MAX_ITEMS = 200;
const SUBJECT = /^[A-Za-z0-9_.:/@+=,-]{1,256}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const ITEM_STATUSES: readonly string[] = CHECK_STATUSES.filter((s) => s !== "limited");

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const oneOf = <T extends string>(list: readonly T[], v: unknown): v is T =>
  typeof v === "string" && (list as readonly string[]).includes(v);
const keysWithin = (o: Record<string, unknown>, allowed: readonly string[]): boolean =>
  Object.keys(o).every((k) => allowed.includes(k));

function itemOf(v: unknown): CheckItem | null {
  if (!isObj(v) || !keysWithin(v, ["subject", "detail", "status", "reason"])) return null;
  const { subject, detail, status, reason } = v;
  if (typeof subject !== "string" || !SUBJECT.test(subject)) return null;
  if (detail !== undefined && (typeof detail !== "string" || !SUBJECT.test(detail))) return null;
  if (!oneOf(ITEM_STATUSES, status) || !oneOf(REASONS, reason)) return null;
  return detail === undefined
    ? { subject, status: status as CheckItem["status"], reason }
    : { subject, detail, status: status as CheckItem["status"], reason };
}

function emailRecipientsOf(value: unknown): CheckAnswer["email_recipients"] | null {
  if (value === undefined) return undefined;
  if (!isObj(value) || !keysWithin(value, HUB_TOPICS)) return null;
  const routes: Partial<Record<(typeof HUB_TOPICS)[number], EmailRecipient[]>> = {};
  for (const topic of HUB_TOPICS) {
    const rows = value[topic];
    if (rows === undefined) continue;
    if (!Array.isArray(rows) || rows.length > MAX_TOPIC_RECIPIENTS) return null;
    const parsed: EmailRecipient[] = [];
    for (const row of rows) {
      if (!isObj(row) || !keysWithin(row, ["hint", "state"])) return null;
      if (typeof row.hint !== "string" || !RECIPIENT_HINT.test(row.hint) || !oneOf(RECIPIENT_STATES, row.state))
        return null;
      parsed.push({ hint: row.hint, state: row.state });
    }
    routes[topic] = parsed;
  }
  return routes;
}

/** A check's answer as the closed shape allows it, or null when it is anything else. */
export function parseCheckAnswer(v: unknown, expected: CheckId): CheckAnswer | null {
  if (
    !isObj(v) ||
    !keysWithin(v, ["check", "status", "source", "at", "seen_at", "items", "probes", "email_recipients"])
  )
    return null;
  if (v.check !== expected || !oneOf(CHECK_STATUSES, v.status)) return null;
  // A null on the wire may arrive as an absent field; both mean "nothing was read".
  const source = v.source ?? null;
  const at = v.at ?? null;
  if (source !== null && !oneOf(["aws", "scanner", "gate"] as const, source)) return null;
  if (at !== null && (typeof at !== "string" || !ISO.test(at))) return null;
  if (v.seen_at !== undefined && (typeof v.seen_at !== "string" || !ISO.test(v.seen_at))) return null;
  if (!Array.isArray(v.items) || v.items.length > MAX_ITEMS) return null;
  const items: CheckItem[] = [];
  for (const raw of v.items) {
    const it = itemOf(raw);
    if (it === null) return null;
    items.push(it);
  }
  const recipients = emailRecipientsOf(v.email_recipients);
  if (
    recipients === null ||
    (recipients !== undefined && (expected !== "email_confirmed" || source !== "aws" || at === null))
  )
    return null;
  let probes: CheckAnswer["probes"];
  if (v.probes !== undefined) {
    const p = v.probes;
    if (!isObj(p) || !keysWithin(p, ["used", "limit_reached"])) return null;
    if (!Number.isSafeInteger(p.used) || (p.used as number) < 0 || typeof p.limit_reached !== "boolean") return null;
    probes = { used: p.used as number, limit_reached: p.limit_reached };
  }
  return {
    check: expected,
    status: v.status,
    source: source as CheckAnswer["source"],
    at: at as string | null,
    ...(v.seen_at === undefined ? {} : { seen_at: v.seen_at as string }),
    items,
    ...(recipients === undefined ? {} : { email_recipients: recipients }),
    ...(probes === undefined ? {} : { probes }),
  };
}

/** How the console asks for a check through the checks function's live alias. */
export type ChecksCall = (check: CheckId) => Promise<CheckAnswer | null>;

class CheckFunctionError extends Error {}

export type CheckFailure =
  | "unconfigured"
  | "denied"
  | "throttled"
  | "unavailable"
  | "invalid_response"
  | "function_error";

export function checkFailure(error: unknown): CheckFailure {
  if (error instanceof CheckFunctionError) return "function_error";
  if (error instanceof AwsError) {
    if (error.kind === "denied") return "denied";
    if (error.kind === "throttled") return "throttled";
    if (error.kind === "malformed") return "invalid_response";
  }
  if (error instanceof TransportError && error.failure === "too_large") return "invalid_response";
  return "unavailable";
}

const CHECKS_DEADLINE_MS = 30_000;
// The answer's fields as the wire carries them; parseCheckAnswer then holds each to its closed shape.
const ANSWER = struct({
  check: opt(doc()),
  refused: opt(doc()),
  status: opt(doc()),
  source: opt(doc()),
  at: opt(doc()),
  seen_at: opt(doc()),
  items: opt(doc()),
  probes: opt(doc()),
  email_recipients: opt(doc()),
});

type CheckInvocation = (body: { check: CheckId; recipient_states?: true }) => Promise<unknown>;

/** An older function refuses the opt-in before it claims the check or reads AWS. */
export async function invokeCheck(check: CheckId, invoke: CheckInvocation): Promise<CheckAnswer | null> {
  const read = async (body: Parameters<CheckInvocation>[0]): Promise<unknown> => {
    const value = await invoke(body);
    // The REST decoder materializes absent fields as null. Restore the wire's optional fields.
    return isObj(value) ? Object.fromEntries(Object.entries(value).filter(([, field]) => field !== null)) : value;
  };
  if (check !== "email_confirmed") return parseCheckAnswer(await read({ check }), check);
  const value = await read({ check, recipient_states: true });
  if (isObj(value) && Object.keys(value).length === 1 && value.refused === CHECK_REFUSED)
    return parseCheckAnswer(await read({ check }), check);
  return parseCheckAnswer(value, check);
}

/** The checks function through Lambda's Invoke, signed with the console pod's own credentials as they are now. */
export function checksCaller(env: NodeJS.ProcessEnv, log: ObsLog): ChecksCall {
  return async (check) => {
    if (!oneOf(CHECK_IDS, check)) return null;
    const region = resolveHomeRegion(env);
    const creds = await awsCredentials(env, log);
    const client = restJsonClient(
      clientOptions("lambda", { region, credentials: () => creds, deadlineMs: CHECKS_DEADLINE_MS }),
    );
    const path = restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: CHECKS_FUNCTION });
    return invokeCheck(check, async (body) => {
      const r = await client.call(
        "Invoke",
        { method: "POST", path, query: [["Qualifier", CHECKS_ALIAS]], body },
        ANSWER,
      );
      if (r.headers["x-amz-function-error"] !== undefined) throw new CheckFunctionError();
      return r.value;
    });
  };
}
