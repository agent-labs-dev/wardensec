import type { AgentJob } from "./turn.js";

// The twin of the turn schema, written by hand with no schema library, so a backdoored library cannot widen what a turn
// may carry: the fuzz differential (turn.fuzz.test.ts) fails the build when the two disagree, and at run time admitTurn
// drops any turn they disagree on.

export type TurnCheck = { readonly ok: true } | { readonly ok: false; readonly at: string };

class Miss {
  constructor(readonly at: string) {}
}

function miss(at: string): never {
  throw new Miss(at);
}

type Check = (v: unknown, at: string) => void;

const hasOwn = (o: object, k: string): boolean => Object.hasOwn(o, k);

function isRecord(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

// A strict object: every required key present and valid, every optional key absent, undefined or valid, nothing else.
function obj(required: Record<string, Check>, optional: Record<string, Check> = {}): Check {
  return (v, at) => {
    if (!isRecord(v)) miss(at);
    for (const k of Object.keys(v)) if (!hasOwn(required, k) && !hasOwn(optional, k)) miss(at);
    for (const [k, check] of Object.entries(required)) {
      if (!hasOwn(v, k)) miss(`${at}.${k}`);
      check(v[k], `${at}.${k}`);
    }
    for (const [k, check] of Object.entries(optional)) {
      if (hasOwn(v, k) && v[k] !== undefined) check(v[k], `${at}.${k}`);
    }
  };
}

// A union of strict objects told apart by one literal key.
function tagged(
  tag: string,
  members: Record<string, Record<string, Check>>,
  optional: Record<string, Record<string, Check>> = {},
): Check {
  const checks: Record<string, Check> = Object.create(null);
  for (const [name, fields] of Object.entries(members)) {
    checks[name] = obj({ [tag]: (v, at) => v === name || miss(at), ...fields }, optional[name] ?? {});
  }
  return (v, at) => {
    if (!isRecord(v) || !hasOwn(v, tag)) miss(at);
    const kind = v[tag];
    if (typeof kind !== "string" || !Object.hasOwn(checks, kind)) miss(`${at}.${tag}`);
    (checks[kind] as Check)(v, at);
  };
}

function arr(item: Check, min: number, max: number): Check {
  return (v, at) => {
    if (!Array.isArray(v) || v.length < min || v.length > max) miss(at);
    for (let i = 0; i < v.length; i += 1) item(v[i], `${at}[${i}]`);
  };
}

function str(...patterns: RegExp[]): Check {
  return (v, at) => {
    if (typeof v !== "string" || !patterns.some((p) => p.test(v))) miss(at);
  };
}

function text(min: number, max: number): Check {
  return (v, at) => {
    if (typeof v !== "string" || v.length < min || v.length > max) miss(at);
  };
}

function oneOf(values: readonly (string | number)[]): Check {
  return (v, at) => {
    if ((typeof v !== "string" && typeof v !== "number") || !values.includes(v)) miss(at);
  };
}

function int(min: number, max: number): Check {
  return (v, at) => {
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) miss(at);
  };
}

const finite: Check = (v, at) => {
  if (typeof v !== "number" || !Number.isFinite(v)) miss(at);
};

const bool: Check = (v, at) => {
  if (typeof v !== "boolean") miss(at);
};

const either =
  (...checks: Check[]): Check =>
  (v, at) => {
    for (const c of checks) {
      try {
        c(v, at);
        return;
      } catch (e) {
        if (!(e instanceof Miss)) throw e;
      }
    }
    miss(at);
  };

// The forms, written out again (model/primitives.ts, model/finding.ts, intel/fq/types.ts).
const B58 = "[1-9A-HJ-NP-Za-km-z]";
const HANDLES = [
  /^res-[0-9]+$/,
  /^user-[0-9]+$/,
  /^STR#[0-9]+$/,
  /^acct-[A-Z]+$/,
  /^tok-[0-9]+$/,
  /^cred-[0-9]+$/,
  /^sess-[0-9]+$/,
  /^net-[0-9]+$/,
];
const EID = new RegExp(`^e/${B58}{12}$`);
const TID = /^t\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const FINDING = new RegExp(`^f/${B58}{10}$`);
const RULE = /^V-[0-9]{3}[a-z]?$/;
const HOUR = /^\d{4}-\d{2}-\d{2}T\d{2}$/;
const WORD = /^[A-Za-z0-9._-]{1,128}$/;
const IAM_ACTION = /^[a-z0-9-]{1,64}:[A-Za-z0-9]{1,128}$/;
const STATEMENT = /^s[0-9]{1,6}$/;
const UNIT = /^u[0-9]{1,6}$/;
const SAFE = Number.MAX_SAFE_INTEGER;

// The closed lists, written out again (model/event.ts, model/finding.ts, intel/fq/types.ts).
export const TWIN_EVENT_FAMILIES = [
  "tamper",
  "identity",
  "key",
  "trust",
  "snapshot",
  "eks",
  "cognito",
  "write_sample",
  "sign",
  "alert_cut",
  "alarm_path",
  "exposure",
  "ember_probe",
  "deploy",
  "session_mint",
  "host_exec",
  "defend",
  "compute",
  "bucket_impact",
  "object_data",
  "secret_recon",
  "key_control",
  "frontend",
  "hsm_control",
  "iam_recon",
  "trail_start",
] as const;
export const TWIN_IP_CLASSES = ["org_egress", "aws_service", "tor_exit", "known_bad", "aws_cloud", "unknown"] as const;
export const TWIN_FINDING_STATES = [
  "NEW",
  "CHANGED",
  "RESOLVED",
  "REOPENED",
  "PERSISTING",
  "UNOBSERVED",
  "SUPPRESSED",
  "LEARNING",
  "BASELINE",
  "OPEN",
  "SHADOW",
] as const;
export const TWIN_BASELINE_DIMENSIONS = [
  "principal_event",
  "principal_regions",
  "principal_secret_pairs",
  "principal_net",
  "denied",
  "first_seen",
  "instance_types",
  "ecr_puller",
  "bedrock_principals",
] as const;

const handle = str(...HANDLES);
const ref = str(...HANDLES, EID, TID);
const tid = str(TID);
const word = str(WORD);
const action = str(IAM_ACTION);
const hour = str(HOUR);
const statement = str(STATEMENT);
const family = oneOf(TWIN_EVENT_FAMILIES);
const count = int(-SAFE, SAFE);
const LIST = 64;

// FQ.
const fqWindow = obj({}, { from: hour, to: hour });
const eventsFields = {
  where: obj(
    {},
    {
      actor: ref,
      credential: ref,
      resource: ref,
      network: ref,
      family,
      event_name: arr(word, 0, LIST),
      failed: bool,
      read_only: bool,
      ip_class: arr(oneOf(TWIN_IP_CLASSES), 0, LIST),
    },
  ),
  limit: count,
};
const eventsQ = obj({ op: (v, at) => v === "events" || miss(at), ...eventsFields }, { window: fqWindow });
const hops = int(1, 6);
const query = tagged(
  "op",
  {
    events: eventsFields,
    count: { of: eventsQ, by: oneOf(["event_name", "actor", "region", "hour", "ip_class"]) },
    entity: { ref },
    lineage: { from: ref, kind: oneOf(["credential", "session"]), depth: int(1, 3) },
    reach: { from: ref, to: either(ref, oneOf(["jewels"])), max_hops: hops },
    reached_by: { to: ref, max_hops: hops },
    baseline: { actor: ref, dimension: oneOf(TWIN_BASELINE_DIMENSIONS) },
    findings: {
      where: obj({}, { subject: ref, rule: str(RULE), state: arr(oneOf(TWIN_FINDING_STATES), 0, LIST) }),
    },
    history: { finding: str(FINDING), days: count },
    coverage: { scope: obj({}, { account: handle, region: word }) },
  },
  { events: { window: fqWindow }, coverage: { family, event_name: word } },
);

// Follow-up reads (A1.4).
const readWindow = obj({ from: hour, to: hour });
const read = tagged(
  "read",
  {
    "trail.by_credential": { credential: ref, window: readWindow },
    "trail.by_principal": { principal: ref, window: readWindow },
    "trail.by_names": { names: arr(word, 1, 8), window: readWindow },
    "eksaudit.by_identity": { cluster: ref, identity: ref, window: readWindow },
    "flow.by_eni": { network: ref, window: readWindow },
    "flow.by_addr": { network: ref, window: readWindow },
    "iam.entity": { subject: ref },
    "iam.simulate": { principal: ref, actions: arr(action, 1, 40), resources: arr(ref, 0, 10) },
  },
  { "trail.by_names": { region: word } },
);

// Claims (INT 3.11 minus the code-only four; A1.8).
const minutes = int(1, 1440);
const pair = { a: tid, b: tid };
const refPair = { a: ref, b: ref };
const claim = tagged(
  "t",
  {
    did: { actor: ref, action: word, at: hour },
    attempted: { actor: ref, action: word, at: hour },
    minted: { parent: ref, child: ref },
    session_of: { assume: tid, use: tid },
    same_actor: { ...pair, via: oneOf(["credential", "session"]) },
    same_source: pair,
    precedes: { ...pair, within_minutes: minutes },
    first_use: {
      principal: ref,
      dimension: oneOf(["network", "service", "region", "hour_of_week", "ua_class", "tier"]),
      value: either(ref, word),
    },
    from_outside: { tid },
    not_deployer: { tid },
    escalates: { principal: ref, via: tid },
    followed_by_tamper: { anchor: tid, within_minutes: minutes },
    denied_then_allowed: { principal: ref, family },
    revoked_then_used: { principal: ref },
    reaches: { from: ref, jewel: ref },
    touches_jewel: { tid },
    exposed: { resource: ref, how: oneOf(["internet", "external_principal"]) },
    ember_touched: { tid },
    corroborated_by: { finding: str(FINDING), source: oneOf(["guardduty", "access_analyzer", "inspector"]) },
    workload_child: { creator: ref, workload: ref },
    fanout: { origin: ref, window: readWindow },
    replicates: { root: ref },
    agent_pace: { actor: ref },
    machine_pace: { actor: ref },
    broad_enumeration: { actor: ref },
    lockstep: { set: arr(ref, 3, 16) },
    same_tooling: refPair,
    overlapping_sessions: refPair,
    same_origin_asn: refPair,
  },
  { did: { target: ref } },
);

// Narrative, verdicts, proposals (A1.6, A1.9, A1.10).
const sentence = obj({ text: text(1, 220), cites: arr(statement, 1, 4) });
const verdict = obj({
  unit: str(UNIT),
  call: oneOf(["matches_history", "needs_look", "part_of_case", "escalate"]),
  because: arr(statement, 0, 8),
});
const because = arr(statement, 1, 8);
const DRAFT_FIELD = /^[A-Za-z0-9_.]+(\[\])?(\.[A-Za-z0-9_]+(\[\])?)*$/;
const DRAFT_KIND = /^[a-z0-9]+(\.[a-z0-9_]+)+$/;
const DRAFT_CALL = /^[a-z0-9.-]{1,64}\.amazonaws\.com\|[A-Za-z0-9]{1,128}$/;
const DRAFT_RELATION = /^[a-z][a-z0-9_]{0,63}$/;
const draftField: Check = (v, at) => {
  if (typeof v !== "string" || v.length > 160 || !DRAFT_FIELD.test(v)) miss(at);
};
const draftConds = arr(
  obj({
    field: draftField,
    op: oneOf(["eq", "ne", "in", "exists", "lt", "le", "gt", "ge", "cidr_in", "account_in", "is", "has_tag"]),
  }),
  1,
  16,
);
const why = { why: arr(sentence, 0, 3) };
const proposal = tagged(
  "kind",
  {
    suppression: { rule: str(RULE), subject: ref, expires_days: int(1, 30), because },
    "rule.tighten": { rule: str(RULE), setting: word, value: finite, because },
    "rule.instance": { rule: str(RULE), subject: ref, because },
    "posture.fix": { template: word, findings: arr(str(FINDING), 1, 16), because },
    // typed structure only (src/model/rule-draft.ts), never a literal, severity, title, sentence or id.
    "rule.draft": { over: oneOf(["asset", "event"]), combine: oneOf(["all", "any"]), conds: draftConds, because },
  },
  {
    suppression: why,
    "rule.tighten": why,
    "rule.instance": why,
    "posture.fix": why,
    "rule.draft": {
      asset_kind: (v, at) => {
        if (typeof v !== "string" || v.length > 64 || !DRAFT_KIND.test(v)) miss(at);
      },
      calls: arr(str(DRAFT_CALL), 1, 16),
      join: obj({ via: str(DRAFT_RELATION), mode: oneOf(["any", "none"]), conds: draftConds }),
    },
  },
);

const base = {
  queries: arr(query, 0, 6),
  reads: arr(read, 0, 4),
  claims: arr(claim, 0, 8),
  done: bool,
};
const verdicts = arr(verdict, 0, 8);
const proposals = arr(proposal, 0, 4);
const narrative = arr(sentence, 0, 10);

const TURNS: Readonly<Record<AgentJob, Check>> = Object.freeze({
  triage: obj(base, { verdicts, proposals }),
  investigate: obj(base, { narrative }),
  hunt: obj(base),
  harden: obj(base, { proposals }),
  chat: obj(base, { narrative }),
});

/** The twin's verdict on one value as the job's turn. */
export function checkTurn(job: AgentJob, value: unknown): TurnCheck {
  const check = Object.hasOwn(TURNS, job) ? TURNS[job] : undefined;
  if (check === undefined) return { ok: false, at: "job" };
  try {
    check(value, "turn");
    return { ok: true };
  } catch (e) {
    if (e instanceof Miss) return { ok: false, at: e.at };
    // A value too deep for the stack is not a turn.
    if (e instanceof RangeError) return { ok: false, at: "turn" };
    throw e;
  }
}
