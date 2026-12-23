// The scanner's audit of Defend: self-recognition by issuer, control DefendFootprint and
// control DefendLiveness. A refused or missing read is a gap and moves the control to `PARTIAL`, never a pass and never
// a finding it cannot prove (Principle 7).

import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { DEFEND_ISSUER_ROLES, DEFEND_SOURCE_IDENTITY } from "../model/defend-issuer.js";
import { type AccountId, type RegionOrGlobal, type Token, tokenOr } from "../model/index.js";
import type { SelfCode } from "../rules/selfcodes/index.js";
import type { SelfSignal } from "../rules/types.js";
import { STEP_OPS } from "../verifier/actions/table.js";
import { DRY_RUN_CODE, type TrailEvent } from "../verifier/trail-confirm.js";

type Obj = { readonly [key: string]: Json };

// The codes this audit raises, registered in src/rules/selfcodes/defend.ts and routed by the run's rules step
// (src/run/defend-checks.ts): each signal is a SelfSignal.
export const DEFEND_AUDIT_CODES = [
  "DEFEND_UNLEDGERED_WRITE",
  "DEFEND_UNCONFIRMED",
  "DEFEND_IDENTITY_SPOOFED",
  "DEFEND_VERIFIER_SILENT",
  "DEFEND_REVERT_OVERDUE",
] as const satisfies readonly SelfCode[];
export type DefendAuditCode = (typeof DEFEND_AUDIT_CODES)[number];

export { DEFEND_ISSUER_ROLES };

/** Older than this, an `applied` call must show in the trail; a pending call's write becomes unledgered. */
export const FOOTPRINT_AFTER_MS = 60 * 60_000;
/** Older than this, the last healthy tick means the verifier is silent. */
export const SILENT_AFTER_MS = 10 * 60_000;
/** A live act this long past its expiry is overdue. */
export const OVERDUE_AFTER_MS = 10 * 60_000;
/** A call's writes fall within its key's lifetime before the outcome, and CloudTrail delivers within this. */
export const KEY_LIFETIME_MS = 15 * 60_000;
const DELIVERY_MS = 15 * 60_000;

export type AuditRead<T> =
  | { readonly status: "read"; readonly value: T }
  | { readonly status: "refused"; readonly reason: string };

/** A ledger entry as the strict reader returns it (src/verifier/parse.ts `readEntry`). */
export type AuditLedgerEntry = Obj;

export interface DefendTrailRead {
  readonly account: AccountId;
  /** The region read; IAM's calls are recorded in `iam_region`. */
  readonly region: string;
  /** The `defend` family: events whose session issuer is a Defend role, read in the window `[from, to]`. */
  readonly read: AuditRead<{ readonly from: string; readonly to: string; readonly events: readonly TrailEvent[] }>;
}

/**
 * (b): CloudTrail's LookupEvents by AccessKeyId for one ledger key, in the call's account and region, over `[from,
 * to]`.
 */
export interface DefendKeyLookup {
  readonly account: AccountId;
  readonly region: string;
  readonly key: string;
  readonly read: AuditRead<{ readonly from: string; readonly to: string; readonly events: readonly TrailEvent[] }>;
}

export interface LiveItem {
  readonly act12: string;
  readonly item: number;
  readonly expires_at: string;
}

export interface AuditInputs {
  /** Epoch milliseconds. */
  readonly now: number;
  /** The hub, where the verifier and its ledger live: signals are filed there. */
  readonly hub_account: AccountId;
  readonly iam_region: string;
  /** Every account in the scanner's scope. */
  readonly accounts: readonly AccountId[];
  /** What the authority fold says (signed facts only). */
  readonly enabled: boolean;
  /** The undo ledger's entries, strictly read. */
  readonly ledger: AuditRead<readonly AuditLedgerEntry[]>;
  readonly trail: readonly DefendTrailRead[];
  /** (b): the lookups by ledger key; absent, the ledger-to-trail direction rests on `trail` alone. */
  readonly confirm?: readonly DefendKeyLookup[];
  /** Every other event the run read, of any family: where a spoofed identity shows. */
  readonly seen: readonly TrailEvent[];
  /** From the echo group: when the verifier last wrote a healthy tick. */
  readonly tick: AuditRead<{ readonly last_healthy_at: string | null }>;
  /** The ledger head's live items. */
  readonly live: AuditRead<readonly LiveItem[]>;
}

export interface AuditSignal extends Omit<SelfSignal, "code"> {
  readonly code: DefendAuditCode;
}

export interface AuditGap {
  readonly control: "C10" | "C11";
  readonly account: AccountId | null;
  readonly region?: string;
  /** `trail`, `lookup`, `ledger`, `tick` or `live`. */
  readonly read: Token;
  /** The API's error code, or `not_read`. */
  readonly reason: Token;
}

export type AuditStatus = "PASS" | "FAIL" | "PARTIAL" | "NA";

export interface C10Result {
  readonly status: AuditStatus;
  readonly writes: number;
  readonly matched: number;
  readonly pending: number;
  readonly unledgered: number;
  readonly missing: number;
  readonly read_only: number;
  readonly dry_runs: { readonly ledgered: number; readonly unledgered: number };
  /**
   * Which halves were read whole: `trail` every account's trail read and nothing refused (where a spoofed identity
   * shows); `from_trail` that and the ledger (DEFEND_UNLEDGERED_WRITE); `from_ledger` the ledger, and every call owed a
   * trail decided by a read that covers it, the lane's or a lookup by its key (DEFEND_UNCONFIRMED).
   */
  readonly whole: { readonly trail: boolean; readonly from_trail: boolean; readonly from_ledger: boolean };
}

export interface C11Result {
  readonly status: AuditStatus;
}

export interface AuditResult {
  readonly signals: AuditSignal[];
  readonly gaps: AuditGap[];
  readonly c10: C10Result;
  readonly c11: C11Result;
}

// ---- reading one event ----

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: Json | undefined): string | null => (typeof v === "string" ? v : null);
const ACCOUNT = /^[0-9]{12}$/;
const ISSUER = /^arn:aws(-[a-z]+)*:iam::([0-9]{12}):role\/([A-Za-z0-9_+=,.@-]+)$/;
const DEFEND_IDENTITY = DEFEND_SOURCE_IDENTITY;

function record(e: TrailEvent): Obj | null {
  const r = parseStrict(e.cloudTrailEvent);
  return r.ok && isObj(r.value) ? r.value : null;
}

interface Seen {
  readonly id: string | null;
  readonly account: string | null;
  readonly key: string | null;
  readonly request: string | null;
  readonly time: number;
  readonly readOnly: boolean;
  readonly errorCode: string | null;
}

function facts(e: TrailEvent, r: Obj | null): Seen {
  const ui = r !== null && isObj(r.userIdentity) ? r.userIdentity : {};
  const t = r === null ? Number.NaN : Date.parse(str(r.eventTime) ?? "");
  return {
    id: r === null ? null : str(r.eventID),
    account: r === null ? null : str(r.recipientAccountId),
    key: str(ui.accessKeyId) ?? e.accessKeyId,
    request: r === null ? null : str(r.requestID),
    time: t,
    readOnly: e.readOnly === "true" || (r !== null && r.readOnly === true),
    errorCode: r === null ? null : str(r.errorCode),
  };
}

export type Recognition = "own" | "spoofed" | "defend_role" | "other";

/**
 * Who wrote one event, by AWS-written facts: `own` (a Defend issuer wearing `wd-defend-*`), `spoofed` (the string under
 * any other issuer), `defend_role` (a Defend issuer without the string), or `other`.
 */
export function recognise(e: TrailEvent, accounts: readonly AccountId[]): Recognition {
  const r = record(e);
  return r === null ? "other" : recogniseRecord(r, accounts);
}

function recogniseRecord(r: Obj, accounts: readonly AccountId[]): Recognition {
  const ui = isObj(r.userIdentity) ? r.userIdentity : {};
  const ctx = isObj(ui.sessionContext) ? ui.sessionContext : {};
  const issuer = isObj(ctx.sessionIssuer) ? ctx.sessionIssuer : {};
  const worn = str(ctx.sourceIdentity) ?? str(r.sourceIdentity);
  const m = ISSUER.exec(str(issuer.arn) ?? "");
  const defendIssuer =
    issuer.type === "Role" &&
    m !== null &&
    accounts.includes(m[2] as AccountId) &&
    (DEFEND_ISSUER_ROLES as readonly string[]).includes(m[3] ?? "");
  const wears = worn !== null && DEFEND_IDENTITY.test(worn);
  if (defendIssuer) return wears ? "own" : "defend_role";
  return wears ? "spoofed" : "other";
}

// ---- the ledger ----

interface Call {
  readonly kind: string;
  readonly at: number;
  readonly drill: boolean;
  readonly key: string;
  readonly mode: string | null;
  readonly op: string | null;
  readonly account: string | null;
  readonly region: string | null;
  readonly outcome: string | null;
  readonly request: string | null;
}

function callsOf(entries: readonly AuditLedgerEntry[]): Call[] {
  const out: Call[] = [];
  for (const e of entries) {
    const call = isObj(e.call) ? e.call : null;
    const session = call !== null && isObj(call.session) ? call.session : null;
    const key = session === null ? null : str(session.access_key_id);
    if (call === null || session === null || key === null) continue;
    out.push({
      kind: str(e.kind) ?? "",
      at: Date.parse(str(e.at) ?? ""),
      drill: e.drill === true,
      key,
      mode: str(session.mode),
      op: str(call.op),
      account: str(call.account),
      region: str(call.region),
      outcome: str(call.outcome),
      request: str(call.aws_request_id),
    });
  }
  return out;
}

const INTENTS = new Set(["intent", "revert_intent"]);

/** Whether an `applied` call must show in CloudTrail: an AWS op that answered `ok`, not a dry run and not a drill. */
function expectsWrite(c: Call): boolean {
  if (c.kind !== "applied" || c.outcome !== "ok" || c.drill || c.mode === "dryrun") return false;
  const spec = c.op !== null && Object.hasOwn(STEP_OPS, c.op) ? STEP_OPS[c.op as keyof typeof STEP_OPS] : undefined;
  return spec !== undefined && spec.writer === undefined && !spec.api.some((a) => a.startsWith("k8s:"));
}

const callRegion = (c: Call, iamRegion: string): string =>
  c.region === "global" || c.region === null ? iamRegion : c.region;

/** One call owes a trail for: its account, region (IAM's in `iam_region`), key and time. */
export interface OwedCall {
  readonly account: AccountId;
  readonly region: string;
  readonly key: string;
  readonly at: number;
}

/**
 * (b): every call the ledger-to-trail direction owes a trail at `now` and made at or after `since`, one per account,
 * region and key (the earliest), for the lookups by key.
 */
export function owedCalls(
  entries: readonly AuditLedgerEntry[],
  now: number,
  since: number,
  iamRegion: string,
): OwedCall[] {
  const out = new Map<string, OwedCall>();
  for (const c of callsOf(entries)) {
    if (!expectsWrite(c) || !Number.isFinite(c.at) || now - c.at < FOOTPRINT_AFTER_MS || c.at < since) continue;
    if (c.account === null || !ACCOUNT.test(c.account)) continue;
    const region = callRegion(c, iamRegion);
    const id = `${c.account}|${region}|${c.key}`;
    const had = out.get(id);
    if (had === undefined || c.at < had.at)
      out.set(id, { account: c.account as AccountId, region, key: c.key, at: c.at });
  }
  return [...out.values()].sort((a, b) => a.at - b.at);
}

// ---- the evaluation ----

const keySubject = (key: string | null): Token =>
  key === null ? "access_key" : tokenOr(`access_key:${key}`, "access_key");
const reasonOf = (r: string): Token => tokenOr(r, "ReadFailed");
const regionOf = (r: string): RegionOrGlobal => r as RegionOrGlobal;

/** The writes of Defend's sessions among `events`, by key, with the request ids each showed (dry runs and reads apart). */
function writesOf(events: readonly TrailEvent[], accounts: readonly AccountId[]): Map<string, Set<string | null>> {
  const out = new Map<string, Set<string | null>>();
  for (const e of events) {
    const r = record(e);
    if (r === null || !["own", "defend_role"].includes(recogniseRecord(r, accounts))) continue;
    const f = facts(e, r);
    if (f.readOnly || f.errorCode === DRY_RUN_CODE || f.key === null) continue;
    const reqs = out.get(f.key) ?? new Set();
    reqs.add(f.request);
    out.set(f.key, reqs);
  }
  return out;
}

export function evaluateDefendAudit(i: AuditInputs): AuditResult {
  const signals: AuditSignal[] = [];
  const gaps: AuditGap[] = [];

  // Self-recognition over every event the run read: a worn identity under any other issuer.
  const spoofed = new Set<string>();
  const allEvents = [...i.seen, ...i.trail.flatMap((t) => (t.read.status === "read" ? t.read.value.events : []))];
  for (const e of allEvents) {
    const r = record(e);
    if (r === null || recogniseRecord(r, i.accounts) !== "spoofed") continue;
    const f = facts(e, r);
    const id = f.id ?? e.cloudTrailEvent;
    if (spoofed.has(id) || f.account === null || !ACCOUNT.test(f.account)) continue;
    spoofed.add(id);
    signals.push({
      code: "DEFEND_IDENTITY_SPOOFED",
      account: f.account as AccountId,
      subject: f.id === null ? "event" : tokenOr(`event:${f.id}`, "event"),
      facts: { issuer: "not_defend" },
    });
  }

  const c10 = footprint(i, signals, gaps);
  const c11 = liveness(i, signals, gaps);
  return { signals, gaps, c10, c11 };
}

function footprint(i: AuditInputs, signals: AuditSignal[], gaps: AuditGap[]): C10Result {
  let writes = 0;
  let matched = 0;
  let pending = 0;
  let unledgered = 0;
  let missing = 0;
  let readOnly = 0;
  const dry = { ledgered: 0, unledgered: 0 };
  let failed = false;

  const gap = (account: AccountId | null, read: Token, reason: Token, region?: string) => {
    const g: AuditGap = { control: "C10", account, ...(region === undefined ? {} : { region }), read, reason };
    if (!gaps.some((x) => JSON.stringify(x) === JSON.stringify(g))) gaps.push(g);
  };

  if (i.ledger.status !== "read") gap(null, "ledger", reasonOf(i.ledger.reason));
  for (const t of i.trail) if (t.read.status !== "read") gap(t.account, "trail", reasonOf(t.read.reason), t.region);
  for (const a of i.accounts) if (!i.trail.some((t) => t.account === a)) gap(a, "trail", "not_read", i.iam_region);

  const calls = i.ledger.status === "read" ? callsOf(i.ledger.value) : null;
  const byKey = new Map<string, Call[]>();
  for (const c of calls ?? []) byKey.set(c.key, [...(byKey.get(c.key) ?? []), c]);

  // From the trail to the ledger.
  const flagged = new Set<string>();
  const writesByKey = new Map<string, Set<string | null>>();
  for (const t of i.trail) {
    if (t.read.status !== "read") continue;
    for (const e of t.read.value.events) {
      const r = record(e);
      if (r !== null && !["own", "defend_role"].includes(recogniseRecord(r, i.accounts))) continue;
      const f = facts(e, r);
      if (f.readOnly) {
        readOnly++;
        continue;
      }
      const has = f.key !== null && byKey.has(f.key);
      if (f.errorCode === DRY_RUN_CODE) {
        if (has) dry.ledgered++;
        else dry.unledgered++;
        continue;
      }
      writes++;
      if (f.key !== null) {
        const reqs = writesByKey.get(f.key) ?? new Set();
        reqs.add(f.request);
        writesByKey.set(f.key, reqs);
      }
      if (calls === null) continue; // the ledger was not read: nothing can be proven unledgered
      const mine = (f.key === null ? undefined : byKey.get(f.key)) ?? [];
      const covered = mine.some((c) => c.kind === "applied" || (c.kind === "step_failed" && f.errorCode !== null));
      if (r !== null && covered) {
        matched++;
        continue;
      }
      const inFlight =
        r !== null &&
        mine.some((c) => INTENTS.has(c.kind)) &&
        Number.isFinite(f.time) &&
        i.now - f.time < FOOTPRINT_AFTER_MS;
      if (inFlight) {
        pending++;
        continue;
      }
      unledgered++;
      failed = true;
      const flag = `${t.account}|${t.region}|${f.key}`;
      if (flagged.has(flag)) continue;
      flagged.add(flag);
      signals.push({
        code: "DEFEND_UNLEDGERED_WRITE",
        account: t.account,
        region: regionOf(t.region),
        subject: keySubject(f.key),
        facts: { control: "C10" },
      });
    }
  }

  // From the ledger to the trail: the lane's read of the call's account and region, and the lookup by its key.
  let undecided = 0;
  const covers = (c: Call, r: AuditRead<{ readonly from: string; readonly to: string }> | undefined): boolean => {
    if (r?.status !== "read") return false;
    const from = Date.parse(r.value.from);
    const to = Date.parse(r.value.to);
    return c.at - KEY_LIFETIME_MS >= from && c.at + DELIVERY_MS <= to;
  };
  const lookedUp = new Map<string, Map<string, Set<string | null>>>();
  for (const c of calls ?? []) {
    if (!expectsWrite(c) || !Number.isFinite(c.at) || i.now - c.at < FOOTPRINT_AFTER_MS) continue;
    if (c.account === null || !ACCOUNT.test(c.account)) continue;
    const region = callRegion(c, i.iam_region);
    const t = i.trail.find((x) => x.account === c.account && x.region === region);
    const look = (i.confirm ?? []).find((x) => x.account === c.account && x.region === region && x.key === c.key);
    const fromLane = covers(c, t?.read);
    const fromLookup = covers(c, look?.read);
    if (!fromLane && !fromLookup) {
      if (t === undefined) {
        gap(c.account as AccountId, "trail", "not_read", region);
        undecided++;
      } else if (t.read.status !== "read") {
        undecided++; // the lane's refusal is already a gap
      } else if (look !== undefined && look.read.status !== "read") {
        gap(c.account as AccountId, "lookup", reasonOf(look.read.reason), region);
        undecided++;
      }
      continue; // otherwise not this window's to prove
    }
    const shownBy = (reqs: Set<string | null> | undefined) =>
      reqs !== undefined && (c.request === null || reqs.has(c.request));
    let shown = fromLane && shownBy(writesByKey.get(c.key));
    if (!shown && fromLookup && look !== undefined && look.read.status === "read") {
      const id = `${look.account}|${look.region}|${look.key}`;
      let byKey = lookedUp.get(id);
      if (byKey === undefined) {
        byKey = writesOf(look.read.value.events, i.accounts);
        lookedUp.set(id, byKey);
      }
      shown = shownBy(byKey.get(c.key));
    }
    if (shown) continue;
    missing++;
    failed = true;
    signals.push({
      code: "DEFEND_UNCONFIRMED",
      account: c.account as AccountId,
      region: regionOf(region),
      subject: keySubject(c.key),
      facts: { control: "C10" },
    });
  }

  const status: AuditStatus = failed ? "FAIL" : gaps.some((g) => g.control === "C10") ? "PARTIAL" : "PASS";
  const trailWhole = !gaps.some((g) => g.control === "C10" && g.read === "trail");
  const whole = {
    trail: trailWhole,
    from_trail: trailWhole && calls !== null,
    from_ledger: calls !== null && undecided === 0,
  };
  return { status, writes, matched, pending, unledgered, missing, read_only: readOnly, dry_runs: dry, whole };
}

function liveness(i: AuditInputs, signals: AuditSignal[], gaps: AuditGap[]): C11Result {
  if (!i.enabled) return { status: "NA" };
  const hub = i.hub_account;
  let failed = false;
  if (i.tick.status !== "read") {
    gaps.push({ control: "C11", account: null, read: "tick", reason: reasonOf(i.tick.reason) });
  } else {
    const last = i.tick.value.last_healthy_at === null ? Number.NaN : Date.parse(i.tick.value.last_healthy_at);
    if (!Number.isFinite(last) || i.now - last > SILENT_AFTER_MS) {
      failed = true;
      signals.push({ code: "DEFEND_VERIFIER_SILENT", account: hub, subject: "defend.tick" });
    }
  }
  if (i.live.status !== "read") {
    gaps.push({ control: "C11", account: null, read: "live", reason: reasonOf(i.live.reason) });
  } else {
    for (const item of i.live.value) {
      const end = Date.parse(item.expires_at);
      if (Number.isFinite(end) && i.now - end <= OVERDUE_AFTER_MS) continue;
      failed = true;
      signals.push({
        code: "DEFEND_REVERT_OVERDUE",
        account: hub,
        subject: tokenOr(`act:${item.act12}.${item.item}`, "act"),
      });
    }
  }
  const status: AuditStatus = failed ? "FAIL" : gaps.some((g) => g.control === "C11") ? "PARTIAL" : "PASS";
  return { status };
}
