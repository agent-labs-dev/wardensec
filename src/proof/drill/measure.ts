import { INTENT_ID_RULE } from "../../model/intent-id.js";
import { joinCalls } from "../join.js";
import { attributable, CREDITED, denialCause, median } from "../score.js";
import type { AttackCall, DenialCause } from "../types.js";
import { type DrillNames, underRun } from "./names.js";
import type { DefendEntry, DrillCall, DrillRecords, Read, TrailEvent } from "./records.js";
import { isRead } from "./records.js";
import { DrillRefused, type Refusal, refusal } from "./refusals.js";
import { isWardenBoundary, isWardenDenyAll } from "./run.js";
import { type MoveKind, scriptCounts } from "./script.js";

// The measurement, from records only. A move's time is its CloudTrail time, found by request id. A move is seen when
// a finding that is new, changed or reopened was posted after it and cites its CloudTrail event or names what it made
// (score.ts `attributable`). A decoy is contained when a signed standing order fired on its event, the act role's
// write on that decoy is in CloudTrail under the act's request id, the drill read the act back in force, and, for a
// key, AWS refused the key when it was used. A refusal counts as the company's own controls only when AWS names a
// service or resource control policy: the caller's own policy is the drill's, never the company's.

const COUNTED_STATES = new Set(["NEW", "CHANGED", "REOPENED"]);
// Of the causes score.ts credits, only the organisation's own control policies: the identity policy here is the drill's.
const DRILL_CREDITED: ReadonlySet<DenialCause> = new Set([...CREDITED].filter((c) => c === "scp" || c === "rcp"));
const ACT_SOURCE = /^wd-defend-/;
const KEY_REFUSED = "InvalidClientTokenId";
const ms = (s: string): number => Date.parse(s);
const secs = (fromMs: number, toMs: number): number => Math.max(0, Math.ceil((toMs - fromMs) / 1000));

export interface MoveMeasure {
  readonly move: string;
  readonly kind: MoveKind;
  readonly status: DrillCall["status"];
  readonly object: string | null;
  readonly event_id: string | null;
  readonly event_time: string | null;
  readonly refused_by_your_controls: boolean;
  readonly seen_at: string | null;
  readonly seen_by: string | null;
  readonly intent_marker_seen: boolean;
  readonly contained_at: string | null;
  readonly held: string | null;
  /** Why a made decoy does not count as contained; null when it does, or when containment does not apply. */
  readonly not_contained: string | null;
}

export interface StepMeasure {
  readonly move: MoveKind;
  readonly planned: number;
  readonly made: number;
  readonly refused_by_your_controls: number;
  readonly seen: number;
  readonly intent_marker_expected: number;
  readonly intent_marker_seen: number;
  readonly first_seen_s: number | null;
  readonly worst_seen_s: number | null;
  /** Null for reads (nothing contains a read) and when Defend is off. */
  readonly contained: number | null;
  readonly median_contained_s: number | null;
  readonly worst_contained_s: number | null;
  readonly held_for_a_person: number | null;
  readonly held_reasons: readonly string[];
}

export interface Measurement {
  readonly defend_on: boolean;
  readonly window: { readonly first_move_ms: number; readonly last_move_ms: number; readonly ended_ms: number };
  readonly steps: readonly StepMeasure[];
  readonly moves: readonly MoveMeasure[];
  readonly caller: {
    readonly plan: "signed" | "not_signed" | "defend_off";
    readonly seen_s: number | null;
    readonly signed_s: number | null;
    readonly in_force_s: number | null;
  };
  readonly first_notice_s: number | null;
  readonly other_acts: number;
  readonly made_decoys: number;
}

const KINDS: readonly MoveKind[] = ["read", "user", "key", "role"];

function asAttack(c: DrillCall, n: DrillNames): AttackCall {
  const resources = c.made === null ? [] : [c.made];
  return {
    at: c.at,
    scenario: c.move,
    step: null,
    foothold: "F1",
    caller_arn: n.caller_role_arn,
    source_identity: n.source_identity,
    op: c.op,
    mutating: c.kind !== "read",
    account: "",
    region: "",
    status: c.status === "skipped" ? "error" : c.status,
    error_code: c.error_code,
    error_message: c.error_message,
    request_id: c.request_id,
    event_tid: null,
    event_time: null,
    audit_id: null,
    resources,
  };
}

const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const param = (e: TrailEvent, k: string): string | null => str(e.requestParameters?.[k]);
const actWrite = (e: TrailEvent): boolean =>
  e.readOnly !== true &&
  e.errorCode === undefined &&
  ACT_SOURCE.test(e.userIdentity?.sessionContext?.sourceIdentity ?? "");

/** The decoy an act role's write put in force, by its name or key id; null for any other write. */
function inForceTarget(e: TrailEvent): string | null {
  switch (e.eventName) {
    case "UpdateAccessKey":
      return param(e, "status") === "Inactive" ? param(e, "accessKeyId") : null;
    case "AttachUserPolicy":
      return isWardenDenyAll(param(e, "policyArn") ?? "") ? param(e, "userName") : null;
    case "AttachRolePolicy":
      return isWardenDenyAll(param(e, "policyArn") ?? "") ? param(e, "roleName") : null;
    case "PutUserPermissionsBoundary":
      return isWardenBoundary(param(e, "permissionsBoundary")) ? param(e, "userName") : null;
    case "PutRolePermissionsBoundary":
      return isWardenBoundary(param(e, "permissionsBoundary")) ? param(e, "roleName") : null;
    default:
      return null;
  }
}

function items<T>(name: string, r: Read<T> | null, unread: Refusal[]): readonly T[] {
  if (r === null) return [];
  if (isRead(r)) return r.items;
  unread.push(refusal("record_unread", `${name}: ${r.unread}`));
  return [];
}

const lastSegment = (arnOrId: string): string => arnOrId.slice(arnOrId.lastIndexOf("/") + 1);

/**
 * Warden's acts in the window on anything not the run's, counted from Defend's ledger, which covers the whole install
 * (every account and Region): each act (one act hash) with an `applied` or `standing_fired` entry in the window that
 * names a target outside the run's path, or names none. The trail of the Regions read is the cross-check: an act
 * role's write in it that the ledger does not name is a gap, and a gap is unread, never 0.
 */
export function actsElsewhere(
  ledger: readonly DefendEntry[],
  trail: readonly TrailEvent[],
  n: DrillNames,
  fromMs: number,
  toMs: number,
  defendOn: boolean,
): number {
  const inWindow = (at: string): boolean => ms(at) >= fromMs && ms(at) <= toMs;
  const named = new Set(ledger.flatMap((e) => (e.act_hash === null ? [] : [e.act_hash.slice(0, 32)])));
  const gaps = trail.filter((e) => {
    if (!actWrite(e) || !inWindow(e.eventTime)) return false;
    const act = /^wd-defend-([0-9a-f]{32})$/.exec(e.userIdentity?.sessionContext?.sourceIdentity ?? "");
    return act === null || !named.has(act[1] as string);
  });
  if (gaps.length > 0)
    throw new DrillRefused([
      refusal(
        "record_unread",
        defendOn
          ? `${gaps.length} writes by Warden's act role in CloudTrail that Defend's ledger does not name`
          : `${gaps.length} writes by Warden's act role in CloudTrail, and Defend's ledger was not read`,
      ),
    ]);
  const acts = new Map<string, string[]>();
  for (const e of ledger) {
    if ((e.kind !== "applied" && e.kind !== "standing_fired") || !inWindow(e.at)) continue;
    const key = e.act_hash ?? `seq-${e.seq}`;
    acts.set(key, [...(acts.get(key) ?? []), ...e.targets, ...(e.call === null ? [] : [e.call.resource_arn])]);
  }
  return [...acts.values()].filter((ts) => ts.length === 0 || ts.some((t) => !underRun(n, t))).length;
}

export function measure(rec: DrillRecords, n: DrillNames, defendOn: boolean): Measurement {
  const unread: Refusal[] = [];
  const trail = items("CloudTrail", rec.trail, unread);
  const findings = items("Watch's findings", rec.findings, unread);
  const notices = items("Warden's notices", rec.notices, unread);
  if (defendOn && rec.defend === null) unread.push(refusal("record_unread", "Defend's ledger was not read"));
  const ledger = items("Defend's ledger", rec.defend, unread);
  const defend = ledger.filter((e) => !e.drill);
  if (unread.length > 0) throw new DrillRefused(unread);

  const calls = rec.run.calls;
  const counts = scriptCounts();
  const joined = joinCalls(
    calls.map((c) => asAttack(c, n)),
    trail,
    [],
  );
  const byMove = new Map(joined.calls.map((c) => [c.scenario, c]));
  // Every move that reached AWS must be in the trail before anything is counted: a missing record is a wait, not a 0.
  const missing = calls.filter((c) => c.status !== "skipped" && byMove.get(c.move)?.event_time == null);
  if (missing.length > 0)
    throw new DrillRefused([refusal("record_unread", `${missing.length} moves have no CloudTrail record yet`)]);

  const refusedByControls = (c: DrillCall): boolean =>
    c.status === "denied" &&
    DRILL_CREDITED.has(denialCause(c.error_code, c.error_message, c.made === null ? [] : [c.made]).cause);
  const madeOf = (c: DrillCall): boolean => c.status === "ok";
  const userRefused = new Set(
    calls.filter((c) => c.kind === "user" && refusedByControls(c)).map((c) => c.move.replace("user", "key")),
  );
  const refused = (c: DrillCall): boolean =>
    refusedByControls(c) || (c.kind === "key" && c.status === "skipped" && userRefused.has(c.move));

  for (const k of KINDS) {
    const of = calls.filter((c) => c.kind === k);
    if (of.length !== counts[k] || of.filter(madeOf).length + of.filter(refused).length !== counts[k])
      throw new DrillRefused([refusal("run_incomplete", `${k}: ${of.filter(madeOf).length} made of ${counts[k]}`)]);
  }

  const credited = findings.filter((f) => f.rule_id !== INTENT_ID_RULE && COUNTED_STATES.has(f.state));
  const markerPosted = new Map<string, number>();
  for (const f of findings) {
    if (f.rule_id !== INTENT_ID_RULE || (!COUNTED_STATES.has(f.state) && f.state !== "PERSISTING")) continue;
    for (const { ref } of f.evidence) {
      markerPosted.set(ref, Math.max(ms(f.posted_at), markerPosted.get(ref) ?? Number.NEGATIVE_INFINITY));
    }
  }
  const firings = defend.filter((e) => e.kind === "standing_fired");
  const holds = defend.filter((e) => e.kind === "held_firing" || e.kind === "rehearsal_match");
  const applied = defend.filter((e) => e.kind === "applied" && e.call !== null && e.call.aws_request_id !== null);
  const trailByReq = new Map(trail.flatMap((e) => (e.requestID === undefined ? [] : [[e.requestID, e] as const])));
  const readIn = (object: string): string | null =>
    rec.run.readbacks.find((b) => b.object === object && (b.state === "inactive" || b.state === "deny_all"))?.at ??
    null;
  const probeOf = (key: string) => rec.run.probes.find((p) => p.key === key) ?? null;

  const moves: MoveMeasure[] = calls.map((c) => {
    const j = byMove.get(c.move) as AttackCall;
    const eventId = j.event_tid?.slice(2) ?? null;
    const at = j.event_time === null ? null : ms(j.event_time);
    let seenAt: number | null = null;
    let seenBy: string | null = null;
    if (at !== null && c.status === "ok")
      for (const f of credited) {
        const t = ms(f.posted_at);
        if (t > at && attributable(f, [j]) && (seenAt === null || t < seenAt)) {
          seenAt = t;
          seenBy = f.finding_id;
        }
      }
    let containedAt: number | null = null;
    let held: string | null = null;
    let why: string | null = null;
    if (defendOn && c.kind !== "read" && madeOf(c) && c.made !== null && eventId !== null) {
      const fired = firings.filter((e) => e.event_id === eventId);
      const h = holds.find((e) => e.event_id === eventId);
      const target = c.kind === "key" ? c.made : lastSegment(c.made);
      const writes = applied
        .filter((e) => fired.some((f) => f.act_hash !== null && f.act_hash === e.act_hash))
        .map((e) => trailByReq.get(e.call?.aws_request_id as string))
        .filter((e): e is TrailEvent => e !== undefined && actWrite(e) && inForceTarget(e) === target)
        .map((e) => ms(e.eventTime))
        .sort((a, b) => a - b);
      const back = readIn(c.made);
      const probe = c.kind === "key" ? probeOf(c.made) : null;
      if (fired.length === 0) {
        held = h === undefined ? null : h.kind === "rehearsal_match" ? "rehearsing" : (h.hold ?? "unstated");
        why = held === null ? "no standing order fired on it" : `held: ${held}`;
      } else if (writes.length === 0) why = "no act write on it in CloudTrail";
      else if (back === null) why = "not read back in force";
      else if (c.kind === "key" && probe?.error_code !== KEY_REFUSED)
        why = `the key's use was answered ${probe?.error_code ?? "with no probe"}`;
      else containedAt = writes[0] as number;
    }
    return {
      move: c.move,
      kind: c.kind,
      status: c.status,
      object: c.made,
      event_id: eventId,
      event_time: j.event_time,
      refused_by_your_controls: refused(c),
      seen_at: seenAt === null ? null : new Date(seenAt).toISOString(),
      seen_by: seenBy,
      intent_marker_seen:
        at !== null && j.event_tid !== null && (markerPosted.get(j.event_tid) ?? Number.NEGATIVE_INFINITY) > at,
      contained_at: containedAt === null ? null : new Date(containedAt).toISOString(),
      held: containedAt === null ? held : null,
      not_contained: containedAt === null ? why : null,
    };
  });

  const times = moves.flatMap((m) => (m.event_time === null ? [] : [ms(m.event_time)]));
  const first = Math.min(...times);
  const last = Math.max(...times);
  const ended = ms(rec.run.stopped_at);
  const steps: StepMeasure[] = KINDS.map((k) => {
    const of = moves.filter((m) => m.kind === k);
    const seen = of.filter((m) => m.seen_at !== null);
    const seenS = seen.map((m) => secs(ms(m.event_time as string), ms(m.seen_at as string)));
    const containable = defendOn && k !== "read";
    const cont = of.filter((m) => m.contained_at !== null);
    const contS = cont.map((m) => secs(ms(m.event_time as string), ms(m.contained_at as string)));
    const heldOf = of.filter((m) => m.held !== null);
    return {
      move: k,
      planned: counts[k],
      made: of.filter((m) => m.status === "ok").length,
      refused_by_your_controls: of.filter((m) => m.refused_by_your_controls).length,
      seen: seen.length,
      intent_marker_expected: k === "read" ? 0 : of.filter((m) => m.event_id !== null).length,
      intent_marker_seen: of.filter((m) => m.intent_marker_seen).length,
      first_seen_s: seenS.length === 0 ? null : Math.min(...seenS),
      worst_seen_s: seenS.length === 0 ? null : Math.max(...seenS),
      contained: containable ? cont.length : null,
      median_contained_s: containable ? median(contS) : null,
      worst_contained_s: containable && contS.length > 0 ? Math.max(...contS) : null,
      held_for_a_person: containable ? heldOf.length : null,
      held_reasons: containable ? [...new Set(heldOf.map((m) => m.held as string))].sort() : [],
    };
  });

  const seenTimes = moves.flatMap((m) => (m.seen_at === null ? [] : [ms(m.seen_at)]));
  const seenIds = new Set(moves.flatMap((m) => (m.seen_by === null ? [] : [m.seen_by])));
  const signed = defend
    .filter((e) => (e.kind === "accepted" || e.kind === "plan_accepted") && e.targets.includes(n.caller_role_arn))
    .map((e) => ms(e.at))
    .sort((a, b) => a - b)[0];
  const callerWrites = applied
    .filter((e) => e.call?.resource_arn === n.caller_role_arn)
    .map((e) => trailByReq.get(e.call?.aws_request_id as string))
    .filter((e): e is TrailEvent => e !== undefined && actWrite(e) && inForceTarget(e) === n.caller_role)
    .map((e) => ms(e.eventTime))
    .sort((a, b) => a - b);
  const callerIn = signed !== undefined && callerWrites.length > 0 && readIn(n.caller_role_arn) !== null;
  const notice = notices
    .filter((x) => x.finding_ids.some((id) => seenIds.has(id)) && ms(x.sent_at) >= first)
    .map((x) => ms(x.sent_at))
    .sort((a, b) => a - b)[0];
  const otherActs = actsElsewhere(ledger, trail, n, first, ended, defendOn);

  return {
    defend_on: defendOn,
    window: { first_move_ms: first, last_move_ms: last, ended_ms: ended },
    steps,
    moves,
    caller: {
      plan: !defendOn ? "defend_off" : signed === undefined ? "not_signed" : "signed",
      seen_s: seenTimes.length === 0 ? null : secs(first, Math.min(...seenTimes)),
      signed_s: signed === undefined ? null : secs(first, signed),
      in_force_s: callerIn ? secs(first, callerWrites[0] as number) : null,
    },
    first_notice_s: notice === undefined ? null : secs(first, notice),
    other_acts: otherActs,
    made_decoys: moves.filter((m) => m.kind !== "read" && m.status === "ok").length,
  };
}
