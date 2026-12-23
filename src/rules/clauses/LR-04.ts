// LR-04's order clause (REWITNESS row `LR-04::Mint fan-out`): one lineage made three or more users, roles, access keys
// or login profiles inside 10 minutes.

import { own } from "./event-fields.js";

export const LR04_RULE_ID = "LR-04";
export const LR04_FANOUT_TITLE = "Mint fan-out";

export const LR04_SPAN_MS = 10 * 60_000;
export const LR04_THRESHOLD = 3;
/** How far back a lineage's links are carried (the lane window's span). */
export const LR04_LOOKBACK_MS = 60 * 60_000;
/** Records one judgement replays at most; past it the clause says nothing (proof or silence). */
export const LR04_MAX_RECORDS = 20_000;

const MAX_LINEAGE_DEPTH = 64;

const MINTS: ReadonlySet<string> = new Set(["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"]);
const ASSUMES: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML"]);
const IAM = "iam.amazonaws.com";
const STS = "sts.amazonaws.com";

// The lane's own grammars (src/lane/event.ts, src/lane/rules/lr-shared.ts, src/lane/window.ts), restated.
const EVENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EVENT_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
const EVENT_SOURCE = /^[a-z0-9][a-z0-9.-]{0,120}\.amazonaws\.com$/;
const ACCOUNT = /^\d{12}$/;
const ERROR_CODE = /^[A-Za-z0-9_.:-]{1,128}$/;
const IDENTITY_TYPE = /^[A-Za-z]{1,64}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const ARN = /^arn:aws(-[a-z]+)*:(iam|sts)::\d{12}:[\x21-\x7e]{1,2000}$/;
const PRINCIPAL_ID = /^[A-Z0-9]{12,128}(:[A-Za-z0-9_+=,.@-]{1,128})?$/;
const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
const IAM_NAME = /^[A-Za-z0-9_+=,.@-]{1,128}$/;
const KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{16}$/;
const IAM_ARN = /^arn:aws(?:-[a-z]+)*:iam::(\d{12}):(user|role)\/(?:[\x21-\x7e]*\/)?([A-Za-z0-9_+=,.@-]{1,128})$/;
const ROOT_ARN = /^arn:aws(?:-[a-z]+)*:iam::(\d{12}):root$/;
const FED_ARN = /^arn:aws(?:-[a-z]+)*:sts::(\d{12}):federated-user\/([A-Za-z0-9_+=,.@-]{1,128})$/;
const KEY = /^[\x21-\x7e]{1,800}$/;

/** One record the caller vouches for: the delivering account (AWS-set) and the CloudTrail record as AWS wrote it. */
export interface FanoutRecord {
  readonly account: string;
  readonly detail: unknown;
}

export type FanoutWhy = "not_a_mint" | "below_threshold" | "trigger_absent" | "too_many";

export interface FanoutVerdict {
  readonly holds: boolean;
  /** Null when it holds. */
  readonly why: FanoutWhy | null;
  /** The lineage's mints inside the 10 minutes up to the trigger, the trigger's included. */
  readonly count: number;
  /** Their event ids, oldest first: the records whose responses name night watch's offspring. */
  readonly mints: readonly string[];
}

/** Whether the clause ever reads a record of this source and name (the intake keeps only these bodies). */
export function fanoutReads(eventSource: string, eventName: string): boolean {
  return (eventSource === IAM && MINTS.has(eventName)) || (eventSource === STS && ASSUMES.has(eventName));
}

type Obj = { readonly [k: string]: unknown };

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function shaped(v: unknown, re: RegExp): string | null {
  return typeof v === "string" && re.test(v) ? v : null;
}

/** An optional field: absent, null or off its shape reads as null (the lane omits it). */
const opt = (o: unknown, k: string, re: RegExp): string | null => shaped(own(o, k), re);

/** A request or response block as the lane quarantines it: an object, else nothing. */
const block = (d: Obj, k: string): Obj | null => {
  const v = own(d, k);
  return isObj(v) ? v : null;
};

function path(o: Obj | null, re: RegExp, ...keys: string[]): string | null {
  let v: unknown = o;
  for (const k of keys) v = own(v, k);
  return shaped(v, re);
}

interface Identity {
  readonly type: string;
  readonly accountId: string | null;
  readonly arn: string | null;
  readonly principalId: string | null;
  readonly accessKeyId: string | null;
  readonly issuerArn: string | null;
}

/** The caller as the lane reads it, or null when the lane would refuse the record. */
function identityOf(u: unknown): Identity | null {
  if (!isObj(u)) return null;
  const type = shaped(own(u, "type"), IDENTITY_TYPE);
  if (type === null) return null;
  let issuerArn: string | null = null;
  const iss = own(own(u, "sessionContext"), "sessionIssuer");
  if (isObj(iss)) {
    const pid = own(iss, "principalId");
    const arn = own(iss, "arn");
    const acct = own(iss, "accountId");
    const ok =
      shaped(own(iss, "type"), IDENTITY_TYPE) !== null &&
      (pid === undefined || shaped(pid, PRINCIPAL_ID) !== null) &&
      (arn === undefined || shaped(arn, ARN) !== null) &&
      (acct === undefined || shaped(acct, ACCOUNT) !== null);
    if (ok) issuerArn = shaped(arn, ARN);
  }
  return {
    type,
    accountId: opt(u, "accountId", ACCOUNT),
    arn: opt(u, "arn", ARN),
    principalId: opt(u, "principalId", PRINCIPAL_ID),
    accessKeyId: opt(u, "accessKeyId", ACCESS_KEY_ID),
    issuerArn,
  };
}

interface Row {
  readonly account: string;
  readonly id: string;
  readonly name: string;
  readonly source: string;
  readonly ok: boolean;
  readonly at: number;
  readonly who: Identity;
  readonly rp: Obj | null;
  readonly re: Obj | null;
}

/** One record as the lane would admit it, or null when the lane would refuse it or it has no AWS-written time. */
function rowOf(r: FanoutRecord): Row | null {
  const d = r.detail;
  if (!isObj(d) || shaped(r.account, ACCOUNT) === null) return null;
  const recipient = own(d, "recipientAccountId");
  if (recipient !== undefined && recipient !== r.account) return null;
  const id = shaped(own(d, "eventID"), EVENT_ID);
  const name = shaped(own(d, "eventName"), EVENT_NAME);
  const source = shaped(own(d, "eventSource"), EVENT_SOURCE);
  const err = own(d, "errorCode");
  if (id === null || name === null || source === null) return null;
  if (err !== undefined && err !== null && shaped(err, ERROR_CODE) === null) return null;
  const who = identityOf(own(d, "userIdentity"));
  if (who === null) return null;
  const time = opt(d, "eventTime", TIME);
  const at = time === null ? Number.NaN : Date.parse(time);
  if (!Number.isFinite(at)) return null;
  return {
    account: r.account,
    id,
    name,
    source,
    ok: err === undefined || err === null,
    at,
    who,
    rp: block(d, "requestParameters"),
    re: block(d, "responseElements"),
  };
}

function keyOfArn(arn: string): string | null {
  const m = IAM_ARN.exec(arn);
  if (m !== null) return `${m[2]}:${m[1]}:${m[3]}`;
  const r = ROOT_ARN.exec(arn);
  if (r !== null) return `root:${r[1]}`;
  const f = FED_ARN.exec(arn);
  if (f !== null) return `fed:${f[1]}:${f[2]}`;
  return null;
}

function principalOf(e: Row): string | null {
  const u = e.who;
  if (u.type === "Root") return `root:${u.accountId ?? e.account}`;
  if (u.issuerArn !== null) {
    const k = keyOfArn(u.issuerArn);
    if (k !== null) return k;
  }
  if (u.arn !== null) {
    const k = keyOfArn(u.arn);
    if (k !== null) return k;
  }
  if (u.principalId !== null) return `pid:${e.account}:${u.principalId}`;
  return null;
}

function childOf(e: Row): string | null {
  switch (e.name) {
    case "CreateUser":
    case "CreateLoginProfile": {
      const n = path(e.rp, IAM_NAME, "userName");
      return n === null ? principalOf(e) : `user:${e.account}:${n}`;
    }
    case "CreateRole": {
      const n = path(e.rp, IAM_NAME, "roleName");
      return n === null ? null : `role:${e.account}:${n}`;
    }
    case "CreateAccessKey": {
      const k = path(e.re, KEY_ID, "accessKey", "accessKeyId");
      return k === null ? null : `key:${k}`;
    }
    default: {
      const k = path(e.re, KEY_ID, "credentials", "accessKeyId");
      return k === null ? null : `key:${k}`;
    }
  }
}

/** The creator links, as the lane window keeps them. */
class Lineage {
  private readonly links = new Map<string, string>();

  rootOf(key: string): string {
    let cur = key;
    const visited = new Set<string>([cur]);
    for (let i = 0; i < MAX_LINEAGE_DEPTH; i++) {
      const up = this.links.get(cur);
      if (up === undefined || visited.has(up)) return cur;
      visited.add(up);
      cur = up;
    }
    return cur;
  }

  linked(key: string): boolean {
    return this.links.has(key);
  }

  link(child: string, parent: string): void {
    if (!KEY.test(child) || !KEY.test(parent) || child === parent || this.links.has(child)) return;
    let cur = parent;
    for (let i = 0; i < MAX_LINEAGE_DEPTH; i++) {
      const up = this.links.get(cur);
      if (up === undefined) break;
      if (up === child) return;
      cur = up;
    }
    this.links.set(child, parent);
  }
}

function lineageOf(e: Row, w: Lineage): string | null {
  const k = e.who.accessKeyId;
  if (k !== null && w.linked(`key:${k}`)) return w.rootOf(`key:${k}`);
  const p = principalOf(e);
  return p === null ? null : w.rootOf(p);
}

const order = (a: Row, b: Row): number => (a.at !== b.at ? a.at - b.at : a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/**
 * LR-04 at `trigger` (by account and event id) over `records`: every record replayed in event-time order (then event
 * id), from 60 minutes before the trigger up to and including it. Records a lane would refuse are skipped; a repeated
 * account:id counts once (the first).
 */
export function mintFanout(
  trigger: { readonly account: string; readonly event_id: string },
  records: readonly FanoutRecord[],
): FanoutVerdict {
  const no = (why: FanoutWhy, count = 0, mints: readonly string[] = []): FanoutVerdict => ({
    holds: false,
    why,
    count,
    mints,
  });
  if (records.length > LR04_MAX_RECORDS) return no("too_many");
  const rows = new Map<string, Row>();
  for (const r of records) {
    const row = rowOf(r);
    if (row === null) continue;
    const ref = `${row.account}:${row.id}`;
    if (!rows.has(ref)) rows.set(ref, row);
  }
  const t = rows.get(`${trigger.account}:${trigger.event_id}`);
  if (t === undefined) return no("trigger_absent");
  if (!(t.ok && t.source === IAM && MINTS.has(t.name))) return no("not_a_mint");

  const replay = [...rows.values()].filter((r) => r.at >= t.at - LR04_LOOKBACK_MS && order(r, t) <= 0).sort(order);
  const w = new Lineage();
  const series = new Map<string, { id: string; at: number }[]>();
  let root: string | null = null;
  for (const e of replay) {
    if (!e.ok) continue;
    const mint = e.source === IAM && MINTS.has(e.name);
    const assume = e.source === STS && ASSUMES.has(e.name);
    if (!mint && !assume) continue;
    const r = lineageOf(e, w);
    if (r === null) continue;
    const child = childOf(e);
    if (child !== null) w.link(child, r);
    if (!mint) continue;
    const bucket = `mint:${r}`;
    if (!KEY.test(bucket)) continue;
    const s = series.get(bucket) ?? [];
    s.push({ id: e.id, at: e.at });
    series.set(bucket, s);
    if (e === t) root = bucket;
  }
  if (root === null) return no("not_a_mint");
  const counted = (series.get(root) ?? []).filter((m) => m.at >= t.at - LR04_SPAN_MS && m.at <= t.at);
  const mints = counted.map((m) => m.id);
  if (counted.length < LR04_THRESHOLD) return no("below_threshold", counted.length, mints);
  return { holds: true, why: null, count: counted.length, mints };
}
