// The sessions Defend's act role made under an act a person signed, read from the undo ledger alone (the verifier's
// write-ahead record of each call), never from the role's name. Only an act with a signed beginning in the same ledger
// names a session: a keeper's request the verifier accepted, a response plan whose signatures the verifier accepted
// (each of its tranches), or a firing of a signed standing order. A plan's follow item counts only once a firing of the
// plan's signed follow clause derived it. A drill makes no call and a refused act has no beginning, and an act this
// run's own recompute of the verdict disproved names nothing. rules/shared/defend-acts.ts holds a call against these.

import type { Json } from "../authority/kernel/strictjson.js";
import { STEP_OPS } from "../verifier/actions/table.js";
import { actBodyOf } from "../verifier/ledger.js";
import { FOLLOW_ITEM_BASE } from "../verifier/parse.js";
import { SESSION_SECONDS } from "../verifier/tags.js";

type Obj = { readonly [key: string]: Json };

/** How the act was signed: a keeper's request, a response plan, or a standing order's firing. */
export type SignedSource = "manual" | "plan" | "standing";

/** One act-role session of a signed act, as the ledger recorded it. */
export interface SignedActSession {
  readonly act12: string;
  readonly mode: "act" | "revert";
  readonly source: SignedSource;
  readonly role_arn: string;
  readonly access_key_id: string;
  readonly account: string;
  /** The AWS operations the recorded calls name, as `service:Name` (verifier/actions/table.ts). */
  readonly apis: readonly string[];
  /** The resources the recorded calls name, as the verifier called them. */
  readonly resources: readonly string[];
  /** The session's life: from its first recorded call less the clock margin, to the expiry STS gave it. */
  readonly from_ms: number;
  readonly to_ms: number;
}

/** The difference between the verifier's clock and CloudTrail's that a recorded time may carry. */
export const CLOCK_MARGIN_MS = 60_000;

const INTENTS: ReadonlySet<string> = new Set(["intent", "revert_intent"]);
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: Json | undefined): string | null => (typeof v === "string" && v.length > 0 ? v : null);

/** The ledger item numbers a `follow_fired` record derived: FOLLOW_ITEM_BASE + first_k + i (follow/step.ts). */
function followItemsOf(e: Obj): number[] {
  const f = isObj(e.follow) ? e.follow : null;
  if (f === null || !Array.isArray(f.items) || typeof f.first_k !== "number") return [];
  const first = f.first_k;
  return f.items.flatMap((item, i) => (isObj(item) ? [FOLLOW_ITEM_BASE + first + i] : []));
}

interface Draft {
  act12: string;
  mode: "act" | "revert";
  source: SignedSource;
  role_arn: string;
  access_key_id: string;
  account: string;
  apis: Set<string>;
  resources: Set<string>;
  first_ms: number;
  expires_ms: number;
}

/**
 * Every act-role session the ledger recorded for a signed act, one per key, oldest first. `entries` are the ledger's,
 * strictly read and chained (selfcheck/defend-reads.ts readDefendLedger), oldest first. `disproven`: the act12 of each
 * act whose accepted verdict or firing this run's recompute split from the record (defend/recompute.ts).
 */
export function signedActSessions(
  entries: readonly Obj[],
  o: { readonly disproven?: ReadonlySet<string> } = {},
): SignedActSession[] {
  const disproven = o.disproven ?? new Set<string>();
  const signed = new Map<string, SignedSource>();
  // Per plan hash, the follow items a firing of its signed clause derived so far.
  const followed = new Map<string, Set<number>>();
  const drafts = new Map<string, Draft>();
  const spoiled = new Set<string>();
  for (const e of entries) {
    const hash = str(e.act_hash);
    if (hash === null || disproven.has(hash.slice(0, 12))) continue;
    if (e.kind === "plan_accepted") {
      // The verifier writes it once per tranche, only after the plan's signatures were judged; a drill plan, or one
      // whose record does not say it is not a drill, makes no call of its own.
      if (e.drill === false) signed.set(hash, "plan");
      continue;
    }
    if (e.kind === "follow_fired") {
      const items = followed.get(hash) ?? new Set<number>();
      for (const n of followItemsOf(e)) items.add(n);
      followed.set(hash, items);
      continue;
    }
    const body = actBodyOf(e);
    if (body !== null) {
      // A drill's body is judged and recorded but makes no call; nothing it names is Defend's own work.
      if (body.drill === true) continue;
      signed.set(hash, e.kind === "standing_fired" ? "standing" : "manual");
      continue;
    }
    if (!INTENTS.has(String(e.kind))) continue;
    const source = signed.get(hash);
    const call = isObj(e.call) ? e.call : null;
    const session = call !== null && isObj(call.session) ? call.session : null;
    if (source === undefined || call === null || session === null) continue;
    // A follow item's target is derived, not named in what was signed: it is the plan's own only once the clause fired.
    const item = typeof call.item === "number" ? call.item : 0;
    if (item > FOLLOW_ITEM_BASE && !(followed.get(hash)?.has(item) ?? false)) continue;
    const key = str(session.access_key_id);
    const role = str(session.role_arn);
    const account = str(call.account);
    const op = str(call.op);
    const resource = str(call.resource_arn);
    const at = Date.parse(str(e.at) ?? "");
    const expires = Date.parse(str(session.expires) ?? "");
    const mode = e.kind === "revert_intent" ? "revert" : "act";
    if (key === null || role === null || account === null || op === null || !Object.hasOwn(STEP_OPS, op)) continue;
    if (spoiled.has(key)) continue;
    if (!Number.isFinite(at) || !Number.isFinite(expires)) continue;
    const apis = STEP_OPS[op as keyof typeof STEP_OPS].api;
    const had = drafts.get(key);
    // One key is one session of one act and one mode; a key the ledger names twice otherwise proves nothing.
    if (had !== undefined && (had.act12 !== hash.slice(0, 12) || had.mode !== mode || had.account !== account)) {
      drafts.delete(key);
      spoiled.add(key);
      continue;
    }
    const d = had ?? {
      act12: hash.slice(0, 12),
      mode,
      source,
      role_arn: role,
      access_key_id: key,
      account,
      apis: new Set<string>(),
      resources: new Set<string>(),
      first_ms: at,
      expires_ms: expires,
    };
    for (const a of apis) d.apis.add(a);
    if (resource !== null) d.resources.add(resource);
    d.first_ms = Math.min(d.first_ms, at);
    drafts.set(key, d);
  }
  return [...drafts.values()]
    .map((d) => ({
      act12: d.act12,
      mode: d.mode,
      source: d.source,
      role_arn: d.role_arn,
      access_key_id: d.access_key_id,
      account: d.account,
      apis: [...d.apis].sort(),
      resources: [...d.resources].sort(),
      // A session lives at most SESSION_SECONDS from its minting, which came just before its first recorded call.
      from_ms: Math.max(d.first_ms - CLOCK_MARGIN_MS, d.expires_ms - SESSION_SECONDS * 1000 - CLOCK_MARGIN_MS),
      to_ms: d.expires_ms + CLOCK_MARGIN_MS,
    }))
    .sort((a, b) => a.from_ms - b.from_ms || (a.access_key_id < b.access_key_id ? -1 : 1));
}
