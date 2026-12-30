// The Defend act facts: each act of the undo ledger folded into one fact. A pure reader of entries the verifier's
// strict reader passed; every word is a closed value, an id or an ISO time from the ledger. Drills are labelled and
// never count as containment; a night watch firing's act is `standing`, with its order and its night. The scanner
// builds these in production from the ledger its Defend checks already read (src/run/defend-checks.ts);
// src/analytics/defend-acts.ts hands the same fold to the analytics hook. It lives here, beside the ledger, because analytics may not
// be imported by anything that detects, decides or delivers.

import { ACT_ALERT_WORDS } from "../defend/words.js";
import type { LedgerState } from "./ledger.js";

type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };
type Obj = { readonly [key: string]: Json };

export interface ActFactsInput {
  /** The undo ledger's entries, strictly read, oldest first, and their fold. */
  readonly entries: readonly Obj[];
  readonly state: LedgerState;
}

/** One act's fact: the shape of analytics' DefendActFact (src/analytics/facts.ts). */
export interface ActFact {
  readonly act12: string;
  readonly action: string;
  readonly class: string;
  readonly source: "manual" | "standing" | "drill";
  readonly finding_id?: string;
  readonly order12?: string;
  readonly night?: string;
  readonly t: {
    readonly detected?: string;
    readonly event?: string;
    readonly planned?: string;
    readonly accepted?: string;
    readonly applied?: string;
    readonly read_back?: string;
    readonly confirmed?: string;
    readonly renewed: string[];
    readonly revert_intent?: string;
    readonly reverted?: string;
    readonly expired?: string;
  };
  readonly end:
    | "reverted_early"
    | "expired"
    | "renewed_live"
    | "held"
    | "revert_failed"
    | "undone_externally"
    | "live"
    | "refused";
  readonly refusal?: string;
}

export interface ActFacts {
  readonly since_seq: number;
  readonly until_seq: number;
  readonly acts: ActFact[];
}

const s = (v: Json | undefined): string | undefined => (typeof v === "string" ? v : undefined);
const UNKNOWN = "unknown";

interface Draft {
  act12: string;
  action: string;
  class: string;
  source: ActFact["source"];
  finding_id?: string;
  order12?: string;
  night?: string;
  t: { -readonly [K in keyof ActFact["t"]]: ActFact["t"][K] };
  expires_at?: string;
  end?: ActFact["end"];
  refusal?: string;
  last_seq: number;
}

function sessionMode(e: Obj): string | undefined {
  const call = e.call;
  if (typeof call !== "object" || call === null || Array.isArray(call)) return undefined;
  const session = (call as Obj).session;
  return typeof session === "object" && session !== null && !Array.isArray(session)
    ? s((session as Obj).mode)
    : undefined;
}

/**
 * The acts with an entry at or after `since_seq`, folded over the whole ledger; `until_seq` is the first seq not yet
 * folded (the next facts' `since_seq`), so an empty ledger is 0 to 0 and windows never overlap or leave a gap.
 */
export function defendActFacts(i: ActFactsInput, since_seq: number): ActFacts {
  const acts = new Map<string, Draft>();
  for (const e of i.entries) {
    const h = s(e.act_hash);
    if (h === undefined) continue;
    const act12 = h.slice(0, 12);
    const at = String(e.at);
    let a = acts.get(h);
    if (a === undefined) {
      a = { act12, action: UNKNOWN, class: UNKNOWN, source: "manual", t: { renewed: [] }, last_seq: -1 };
      acts.set(h, a);
    }
    a.last_seq = Number(e.seq);
    if (e.drill === true) a.source = "drill";
    else if (a.source !== "drill" && (s(e.order) !== undefined || e.kind === "standing_fired")) a.source = "standing";
    const order = s(e.order);
    if (order !== undefined) a.order12 = order.slice(0, 12);
    switch (e.kind) {
      case "plan":
        a.t.planned ??= at;
        break;
      case "standing_fired": {
        const ev = e.event as Obj | undefined;
        const t = s(ev?.event_time);
        if (t !== undefined) a.t.event ??= t;
        // A night watch firing's act starts here, on the body its signed order derived.
        const f = e.firing as Obj | undefined;
        if (f !== undefined && f !== null) {
          a.t.accepted ??= at;
          const items = ((f.plan as Obj).items as readonly Obj[]) ?? [];
          a.action = s(items[0]?.action) ?? UNKNOWN;
          a.class = s(f.class) ?? UNKNOWN;
          const night = s(f.night);
          if (night !== undefined) a.night = night;
          const exp = s(e.expires_at);
          if (exp !== undefined) a.expires_at = exp;
        }
        break;
      }
      case "accepted": {
        a.t.accepted ??= at;
        const body = (e.request as Obj).body as Obj;
        const items = ((body.plan as Obj).items as readonly Obj[]) ?? [];
        a.action = s(items[0]?.action) ?? UNKNOWN;
        a.class = s(body.class) ?? UNKNOWN;
        const ev = body.evidence as Obj | undefined;
        const fid = s(ev?.finding_id);
        if (fid !== undefined) a.finding_id = fid;
        const exp = s(e.expires_at);
        if (exp !== undefined) a.expires_at = exp;
        break;
      }
      case "refused":
        a.end = "refused";
        a.refusal = s(e.refusal) ?? UNKNOWN;
        break;
      case "applied":
        if (sessionMode(e) === "act" && (e.call as Obj | undefined)?.outcome !== "unknown") a.t.applied ??= at;
        break;
      case "read_back_ok":
        a.t.read_back ??= at;
        break;
      case "confirmed":
        a.t.confirmed ??= at;
        break;
      case "renewed": {
        a.t.renewed.push(at);
        const exp = s(e.expires_at);
        if (exp !== undefined) a.expires_at = exp;
        break;
      }
      case "revert_intent":
        a.t.revert_intent ??= at;
        break;
      case "reverted":
        a.t.reverted = at;
        break;
      case "revert_failed":
        a.end = "revert_failed";
        break;
      case "revert_held":
      case "held_contested":
        // An alert's outcome says what a person should look at: the act goes on, and a later entry ends it.
        if (!Object.hasOwn(ACT_ALERT_WORDS, String((e.call as Obj | undefined)?.outcome))) a.end = "held";
        break;
      case "undone_externally":
        a.end = "undone_externally";
        break;
      default:
        break;
    }
  }
  const live = new Set([...i.state.active.values()].map((x) => x.act12));
  const tip = i.state.tip === null ? 0 : i.state.tip.seq + 1;
  const out: ActFact[] = [];
  for (const a of acts.values()) {
    if (a.last_seq < since_seq) continue;
    let end = a.end;
    if (end === undefined) {
      if (live.has(a.act12)) end = a.t.renewed.length > 0 ? "renewed_live" : "live";
      else if (a.t.reverted !== undefined) {
        const expired = a.expires_at !== undefined && Date.parse(a.t.reverted) >= Date.parse(a.expires_at);
        end = expired ? "expired" : "reverted_early";
        if (expired) a.t.expired = a.t.reverted;
      } else end = "expired";
    }
    out.push({
      act12: a.act12,
      action: a.action,
      class: a.class,
      source: a.source,
      ...(a.finding_id === undefined ? {} : { finding_id: a.finding_id }),
      ...(a.order12 === undefined ? {} : { order12: a.order12 }),
      ...(a.night === undefined ? {} : { night: a.night }),
      t: a.t,
      end,
      ...(a.refusal === undefined ? {} : { refusal: a.refusal }),
    });
  }
  return { since_seq, until_seq: Math.max(tip, since_seq), acts: out };
}
