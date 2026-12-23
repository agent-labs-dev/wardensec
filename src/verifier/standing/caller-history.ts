import { parseStrict } from "../../authority/kernel/strictjson.js";
import { CREATION_HISTORY_REGION } from "../../defend/creation-history-contract.js";
import { BASELINE_DAYS, DAY_MS } from "../../rules/clauses/creation-history.js";
import { type CreatorBaselines, creatorOf, type Seen } from "../../rules/clauses/creator.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { VerifierAws } from "../ports.js";
import { decisionDigest } from "./accept.js";
import { derive } from "./derive.js";
import type { Delivered } from "./firing.js";
import type { CallKind, Template, UnusualSignal } from "./templates.js";

// ---- the caller rule ----------------------------------------------------------------------------------------------

export type CallerSignal = `first_${CallKind}_30d` | UnusualSignal;

/** The creator baselines, and the history of each call kind a caller template names. */
export interface CallerBaselines extends CreatorBaselines {
  /** Whether the principal made a call of this kind in the 30 days before `before_ms`. */
  calls(principal: string, kind: CallKind, before_ms: number): Seen;
}

export type CallerVerdict =
  | { readonly unusual: true; readonly signals: readonly CallerSignal[] }
  | { readonly unusual: false; readonly why: "has_history" | "history_unknown" | "too_few_signals" };

/**
 * Whether an existing caller looks unusual by its template's own rule (`trigger.unusual`): its history of the
 * template's call kind is new, and at least `min` of the listed signals are too. Every answer that cannot be read
 * counts as nothing; when that leaves too few, the caller's history is unknown.
 */
export function judgeCaller(t: Template, raw: unknown, baselines: CallerBaselines | null, atMs: number): CallerVerdict {
  const rule = t.trigger.unusual;
  const c = creatorOf(raw);
  if (rule === null || c.principal === null || baselines === null) return { unusual: false, why: "history_unknown" };
  const p = c.principal;
  const ask = (seen: () => Seen): Seen => {
    try {
      return seen();
    } catch {
      return null;
    }
  };
  const history = ask(() => baselines.calls(p, rule.history, atMs));
  if (history === "seen") return { unusual: false, why: "has_history" };
  if (history !== "new") return { unusual: false, why: "history_unknown" };
  const found: CallerSignal[] = [];
  let unknown = false;
  for (const s of rule.signals) {
    const n = c.network;
    const a: Seen =
      s === "new_network"
        ? n === null
          ? null
          : ask(() => baselines.network(p, n, atMs))
        : s === "first_creation_30d"
          ? ask(() => baselines.creations(p, atMs))
          : c.human && c.mfa === null
            ? null
            : c.human && c.mfa === false
              ? "new"
              : "seen";
    if (a === "new") found.push(s);
    else if (a === null) unknown = true;
  }
  if (found.length >= rule.min) return { unusual: true, signals: [`first_${rule.history}_30d`, ...found] };
  return { unusual: false, why: unknown ? "history_unknown" : "too_few_signals" };
}

/**
 * How far past the trigger LookupEvents must have settled before an absence counts: the creator-history
 * reader's lag, restated. LookupEvents availability is not ordered, so an event just before the trigger may
 * not be visible yet. A prior call or network the rows do show is proved either way; "new" is answered only
 * once every page's own date is this far past the trigger. Until then the history is unknown, and holds.
 */
const HISTORY_LAG_MS = 1_800_000;

/** One bounded, fully paged IAM history read in the trigger account. Missing or ambiguous pages never imply "new". */
export type CallerHistoryRead = (t: Template, trigger: Delivered) => Promise<CallerBaselines | null>;

export async function readCallerHistory(
  client: ReturnType<VerifierAws["historyTrailAs"]>,
  t: Template,
  trigger: Delivered,
  now: () => number,
  wait: (ms: number) => Promise<void>,
): Promise<CallerBaselines | null> {
  const rule = t.trigger.unusual;
  const account = own(trigger.raw, "recipientAccountId");
  const at = Date.parse(String(own(trigger.raw, "eventTime")));
  const caller = creatorOf(trigger.raw);
  const start = at - BASELINE_DAYS * DAY_MS;
  if (
    !rule ||
    !caller.principal ||
    !Number.isSafeInteger(at) ||
    at > now() ||
    own(trigger.raw, "awsRegion") !== CREATION_HISTORY_REGION
  )
    return null;
  // A verified user name keeps unrelated account traffic out of a user lookup. Role sessions
  // have different names, so only a complete service history can answer for their issuer.
  const user = derive("caller.user", trigger.raw);
  const username = user.ok && user.target.kind === "user" ? user.target.arn.split("/").at(-1) : null;
  const seen = new Set<string>();
  const tokens = new Set<string>();
  let token: string | null = null;
  let found = false;
  let prior = false;
  let settled = true;
  let network: Seen = "new";
  try {
    // IAM has one event region. Include reads when deciding whether this IAM network is new.
    for (let page = 0; page < 20; page++) {
      if (page) await wait(500);
      const result = await client.lookupEvents(
        {
          attribute: username
            ? { key: "Username", value: username }
            : { key: "EventSource", value: "iam.amazonaws.com" },
          startTime: new Date(start),
          endTime: new Date(at),
          maxResults: 50,
        },
        token,
        true,
      );
      const date = result.date?.getTime();
      if (!date || date < at || Math.abs(date - now()) > 60_000 || result.gaps) return null;
      if (date < at + HISTORY_LAG_MS) settled = false;
      for (const e of result.items) {
        const parsed = parseStrict(e.cloudTrailEvent);
        if (!parsed.ok) return null;
        const raw = parsed.value;
        const time = e.eventTime.getTime();
        if (
          time < start ||
          time > at ||
          time !== Date.parse(String(own(raw, "eventTime"))) ||
          own(raw, "recipientAccountId") !== account ||
          own(raw, "awsRegion") !== CREATION_HISTORY_REGION ||
          (!username && e.eventSource !== "iam.amazonaws.com") ||
          own(raw, "eventSource") !== e.eventSource ||
          own(raw, "eventName") !== e.eventName ||
          own(raw, "eventID") !== e.eventId ||
          seen.has(e.eventId)
        )
          return null;
        seen.add(e.eventId);
        if (e.eventId === own(trigger.raw, "eventID")) {
          if (decisionDigest(raw) !== trigger.sha256) return null;
          found = true;
          continue;
        }
        const who = creatorOf(raw);
        if (!who.principal && own(own(raw, "userIdentity"), "type") !== "AWSService") return null;
        if (who.principal !== caller.principal) continue;
        if (t.trigger.events.some((x) => x.source === e.eventSource && x.name === e.eventName)) prior = true;
        if (who.network === null && network !== "seen") network = null;
        if (who.network === caller.network) network = "seen";
      }
      token = result.next;
      if (token === null) {
        if (!found) return null;
        return {
          calls: (p, k, before) =>
            p === caller.principal && k === rule.history && before === at
              ? prior
                ? "seen"
                : settled
                  ? "new"
                  : null
              : null,
          network: (p, n, before) =>
            p === caller.principal && n === caller.network && before === at
              ? network === "seen" || settled
                ? network
                : null
              : null,
          creations: () => null,
          nightActivity: () => null,
        };
      }
      if (!token || tokens.has(token)) return null;
      tokens.add(token);
    }
  } catch {
    return null;
  }
  return null;
}
