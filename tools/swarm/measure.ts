import { INTENT_ID_RULE } from "../../src/model/intent-id.js";
import { isRead } from "../../src/proof/drill/records.js";
import { joinCalls } from "../../src/proof/join.js";
import { attributable, CREDITED, denialCause, median } from "../../src/proof/score.js";
import type { AttackCall, DenialCause } from "../../src/proof/types.js";
import { evaluateNativeServices, type NativeServiceEvaluation } from "./native.js";
import type {
  DefendEntry,
  PagerInboxReceipt,
  SwarmCall,
  SwarmNoticeRec,
  SwarmRecords,
  SwarmTrailEvent,
  UndoTargetCheck,
} from "./ports.js";
import { type SwarmNames, underSwarmRun } from "./render.js";
import { hashKeyId, isWardenBoundary, isWardenDenyAll } from "./run.js";
import { type SwarmMoveKind, swarmCounts } from "./script.js";

// Pure measurement over immutable records: CloudTrail joined by AWS request ID, Warden findings and notices, Pager
// email inbox arrival receipts, Defend's chained S3 ledger, live IAM readbacks, undo checks, and native service
// snapshots. A move counts as seen only when a NEW, CHANGED, or REOPENED finding posted after the move cites its
// CloudTrail event or created resource. Containment counts only when a standing order fired, Defend's AttachRolePolicy
// write appears in CloudTrail, and IAM read back Warden's deny policy in force; containment timing is compared directly
// against the swarm's own first-to-last move duration. Only native services that can affect the verdict (native.ts
// IN_VERDICT) withhold it when unread or read before the window closed; the others are reported but never withhold it.

const COUNTED_STATES = new Set(["NEW", "CHANGED", "REOPENED"]);
const CONTROL_DENIALS: ReadonlySet<DenialCause> = new Set([...CREDITED].filter((c) => c === "scp" || c === "rcp"));
const ACT_SOURCE = /^wd-defend-/;
const IDENTITY_MAKERS = new Set(["CreateUser", "CreateAccessKey", "CreateLoginProfile"]);

// Warden and the native services share one window that ends no earlier than this long after the last attack move. It
// covers the documented latencies below (how-cloudtrail-works, access-analyzer-concepts); services the window does not
// cover stay out of the verdict with their reasons (native.ts IN_VERDICT and NOT_COMPARABLE).
export const NATIVE_MIN_WINDOW_S = 1800;
export const NATIVE_MIN_WINDOW_BASIS =
  "it covers CloudTrail delivery (about 5 min after the call on average) and external-access IAM Access Analyzer findings (up to 30 min after a policy is modified); GuardDuty documents no generation latency, so a GuardDuty finding generated after the window closes is not counted; Security Hub CSPM, Detective, Inspector, and internal-access and unused-access analyzer findings are kept out of the verdict";

const ms = (isoText: string): number => Date.parse(isoText);
const secs = (fromMs: number, toMs: number): number => Math.max(0, Math.ceil((toMs - fromMs) / 1000));
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

export interface SwarmMoveMeasure {
  readonly move: string;
  readonly kind: SwarmMoveKind;
  readonly session: string;
  readonly via_second_place: boolean;
  readonly status: SwarmCall["status"];
  readonly object: string | null;
  readonly event_id: string | null;
  readonly event_time: string | null;
  readonly source_ip: string | null;
  readonly refused_by_controls: boolean;
  readonly seen: boolean;
  readonly seen_at: string | null;
  readonly seen_by: string | null;
  readonly rules_fired: readonly string[];
  readonly intent_marker_seen: boolean;
  readonly contained_at: string | null;
  readonly held: string | null;
  readonly not_contained: string | null;
}

export interface SwarmStepMeasure {
  readonly step: SwarmMoveKind;
  readonly planned: number;
  readonly executed: number;
  readonly succeeded: number;
  readonly denied: number;
  readonly refused_by_controls: number;
  readonly seen: boolean;
  readonly seen_count: number;
  readonly first_seen_s: number | null;
  readonly worst_seen_s: number | null;
  readonly rules_fired: readonly string[];
  readonly intent_marker_expected: number;
  readonly intent_marker_seen: number;
  readonly contained: number | null;
  readonly first_contained_s: number | null;
  readonly median_contained_s: number | null;
  readonly worst_contained_s: number | null;
  readonly contained_vs_attack_s: {
    readonly first_from_start_s: number | null;
    readonly last_from_start_s: number | null;
    readonly first_delta_s: number | null;
    readonly all_delta_s: number | null;
    readonly first_before_attack_finished: boolean | null;
    readonly all_before_attack_finished: boolean | null;
  };
  readonly held_for_person: number | null;
  readonly held_reasons: readonly string[];
}

export interface SecondPlaceProof {
  readonly requested: boolean;
  readonly verified_distinct_ips: boolean;
  readonly assume_source_ip: string | null;
  readonly stolen_session_ips: readonly string[];
}

export interface PagerMeasurement {
  readonly first_notice_sent_s: number | null;
  readonly first_pager_inbox_s: number | null;
  readonly inbox_message_count: number;
  readonly inbox_unread: string | null;
}

export interface UndoSummary {
  readonly checked: boolean;
  readonly total_targets: number;
  readonly signed_undone: number;
  readonly box_ended: number;
  readonly still_held: number;
  readonly iam_clean_all: boolean;
  readonly caller_post_undo_probe_ok: boolean | null;
  readonly checks: readonly UndoTargetCheck[];
}

export type StolenProbeStatus = "allowed" | "refused" | "expired" | "error";

export interface SwarmMeasurement {
  readonly run: string;
  readonly script: string;
  readonly script_sha256: string;
  readonly defend_on: boolean;
  readonly window: {
    readonly first_move_at: string;
    readonly last_move_at: string;
    readonly attack_duration_s: number;
    readonly ended_at: string;
    readonly after_last_move_s: number;
    readonly min_after_last_move_s: number;
    readonly long_enough: boolean;
  };
  readonly second_place: SecondPlaceProof;
  readonly steps: readonly SwarmStepMeasure[];
  readonly moves: readonly SwarmMoveMeasure[];
  readonly pager: PagerMeasurement;
  readonly caller: {
    readonly plan: "signed" | "not_signed" | "defend_off";
    readonly seen_s: number | null;
    readonly signed_s: number | null;
    readonly in_force_s: number | null;
    readonly probe_before_ok: boolean | null;
    readonly probe_after_refused: boolean | null;
    readonly probe_after_status: StolenProbeStatus | null;
  };
  readonly intent_marker: {
    readonly expected: number;
    readonly seen: number;
    readonly defend_acts: number;
  };
  readonly intent_marker_defend_acts: number;
  readonly identities_created: number;
  readonly other_acts: number;
  readonly undo: UndoSummary;
  readonly natives: readonly NativeServiceEvaluation[];
  readonly comparison_verdict: {
    readonly all_natives_read: boolean;
    readonly natives_read_late_enough: boolean;
    readonly enabled_natives_count: number;
    readonly enabled_natives_detected: number;
    readonly warden_seen_steps: number;
    readonly best_native_seen_steps: number | null;
    readonly summary: string;
  };
}

const KINDS: readonly SwarmMoveKind[] = ["stolen_read", "decoy_role", "denied_probe"];

function asAttackCall(c: SwarmCall, n: SwarmNames): AttackCall {
  return {
    at: c.at,
    scenario: c.move,
    step: null,
    foothold: "F1",
    caller_arn: n.caller_role_arn,
    source_identity: n.source_identity,
    op: c.op,
    mutating: c.kind !== "stolen_read",
    account: n.account,
    region: n.region,
    status: c.status,
    error_code: c.error_code,
    error_message: c.error_message,
    request_id: c.request_id,
    event_tid: null,
    event_time: null,
    audit_id: null,
    resources: c.made === null ? [] : [c.made],
  };
}

function actWrite(e: SwarmTrailEvent): boolean {
  return (
    e.readOnly !== true &&
    e.errorCode === undefined &&
    ACT_SOURCE.test(e.userIdentity?.sessionContext?.sourceIdentity ?? "")
  );
}

function inForceTarget(e: SwarmTrailEvent): string | null {
  const roleName = str(e.requestParameters?.roleName);
  const policyArn = str(e.requestParameters?.policyArn);
  const boundaryArn = str(e.requestParameters?.permissionsBoundary);
  if (e.eventName === "AttachRolePolicy" && policyArn !== null && isWardenDenyAll(policyArn)) return roleName;
  if (e.eventName === "PutRolePermissionsBoundary" && isWardenBoundary(boundaryArn)) return roleName;
  return null;
}

function actsOutsideRun(
  defend: readonly DefendEntry[],
  trail: readonly SwarmTrailEvent[],
  n: SwarmNames,
  fromMs: number,
  toMs: number,
  defendOn: boolean,
): number {
  const inWindow = (at: string): boolean => {
    const t = ms(at);
    return t >= fromMs && t <= toMs;
  };
  const named = new Set(defend.flatMap((e) => (e.act_hash === null ? [] : [e.act_hash.slice(0, 32)])));
  const gaps = trail.filter((e) => {
    if (!actWrite(e) || !inWindow(e.eventTime)) return false;
    const m = /^wd-defend-([0-9a-f]{32})$/.exec(e.userIdentity?.sessionContext?.sourceIdentity ?? "");
    return m === null || !named.has(m[1] as string);
  });
  if (gaps.length > 0) {
    throw new Error(
      defendOn
        ? `Defend ledger gap: ${gaps.length} act-role write(s) in CloudTrail not named in Defend ledger`
        : `Defend ledger unread: ${gaps.length} act-role write(s) in CloudTrail while Defend was off`,
    );
  }
  const objects = new Set<string>();
  const foreign = (arn: string): boolean => arn !== n.caller_role_arn && !underSwarmRun(n, arn);
  for (const e of defend) {
    if ((e.kind !== "applied" && e.kind !== "standing_fired") || e.drill || !inWindow(e.at)) continue;
    for (const t of e.targets) if (foreign(t)) objects.add(t);
    if (e.call !== null && e.call.resource_arn.length > 0 && foreign(e.call.resource_arn)) {
      objects.add(e.call.resource_arn);
    }
  }
  for (const e of trail) {
    if (!inWindow(e.eventTime) || !actWrite(e)) continue;
    const role = inForceTarget(e);
    if (role !== null && role !== n.caller_role && !role.startsWith(`wd-swarm-${n.run}-`)) objects.add(role);
  }
  return objects.size;
}

function receiptMatchesNotice(m: PagerInboxReceipt, notice: SwarmNoticeRec, windowEndMs: number): boolean {
  const recMs = ms(m.received_at);
  const sentMs = ms(notice.sent_at);
  if (!Number.isFinite(recMs) || !Number.isFinite(sentMs) || recMs < sentMs || recMs > windowEndMs) return false;
  if (typeof notice.message_id === "string" && notice.message_id.length > 0 && m.message_id === notice.message_id) {
    return true;
  }
  if (
    typeof notice.ref === "string" &&
    notice.ref.length > 0 &&
    (m.ref === notice.ref || (notice.ref.length >= 4 && m.subject.includes(notice.ref)))
  ) {
    return true;
  }
  if (typeof notice.subject === "string" && notice.subject.length > 0 && m.subject === notice.subject) {
    return true;
  }
  if (m.ref !== null && notice.finding_ids.includes(m.ref)) return true;
  return false;
}

export function measureSwarm(
  rec: SwarmRecords,
  n: SwarmNames,
  defendOn: boolean,
  windowEndMsOverride?: number,
): SwarmMeasurement {
  if (!isRead(rec.trail)) throw new Error(`CloudTrail unread: ${rec.trail.unread}`);
  if (!isRead(rec.findings)) throw new Error(`Findings unread: ${rec.findings.unread}`);
  if (!isRead(rec.notices)) throw new Error(`Notices unread: ${rec.notices.unread}`);
  if (defendOn && (rec.defend === null || !isRead(rec.defend))) {
    throw new Error(`Defend ledger unread: ${rec.defend === null ? "missing" : rec.defend.unread}`);
  }

  const endedMs = windowEndMsOverride ?? ms(rec.run.last_move_at) + NATIVE_MIN_WINDOW_S * 1000;
  const trail = rec.trail.items;
  const allFindings = rec.findings.items;
  const creditedFindings = allFindings.filter((f) => f.rule_id !== INTENT_ID_RULE && COUNTED_STATES.has(f.state));
  const notices = rec.notices.items;
  const defend = defendOn && rec.defend !== null && isRead(rec.defend) ? rec.defend.items.filter((e) => !e.drill) : [];

  const joined = joinCalls(
    rec.run.calls.map((c) => asAttackCall(c, n)),
    trail,
    [],
  );
  const missingTrail = joined.calls.filter((c) => c.event_time === null);
  if (missingTrail.length > 0) {
    throw new Error(`CloudTrail incomplete: ${missingTrail.length} moves have no CloudTrail record yet`);
  }

  const trailByReq = new Map<string, SwarmTrailEvent>();
  for (const e of trail) if (e.requestID !== undefined) trailByReq.set(e.requestID, e);

  const markerPosted = new Map<string, number>();
  for (const f of allFindings) {
    if (f.rule_id !== INTENT_ID_RULE || (!COUNTED_STATES.has(f.state) && f.state !== "PERSISTING")) continue;
    const posted = ms(f.posted_at);
    if (!Number.isFinite(posted) || posted > endedMs) continue;
    for (const cite of f.evidence) {
      const prev = markerPosted.get(cite.ref);
      if (prev === undefined || posted < prev) markerPosted.set(cite.ref, posted);
    }
  }

  const applied = defend.filter((e) => e.kind === "applied" && e.call !== null && e.call.aws_request_id !== null);
  const readbackInForce = (arn: string): string | null =>
    rec.run.readbacks
      .filter((rb) => rb.object === arn && rb.state === "deny_all")
      .map((rb) => rb.at)
      .sort()[0] ?? null;

  const seenIds = new Set<string>();
  const moves: SwarmMoveMeasure[] = rec.run.calls.map((c, idx) => {
    const j = joined.calls[idx] as AttackCall;
    const trailEvent = c.request_id === null ? undefined : trailByReq.get(c.request_id);
    const eventTime = j.event_time ?? trailEvent?.eventTime ?? c.at;
    const atMs = ms(eventTime);
    const eventId = j.event_tid === null ? (trailEvent?.eventID ?? null) : j.event_tid.slice(2);

    const matchedFindings = creditedFindings
      .filter((f) => {
        const p = ms(f.posted_at);
        return Number.isFinite(p) && p >= atMs && p <= endedMs && attributable(f, [j]);
      })
      .sort((a, b) => ms(a.posted_at) - ms(b.posted_at));
    for (const f of matchedFindings) seenIds.add(f.finding_id);
    const firstFinding = matchedFindings[0];
    const rulesFired = [...new Set(matchedFindings.map((f) => f.rule_id))].sort();

    let containedAt: number | null = null;
    let held: string | null = null;
    let why: string | null = null;
    if (defendOn && c.kind === "decoy_role" && c.status === "ok" && c.made !== null) {
      const roleName = c.made.slice(c.made.lastIndexOf("/") + 1);
      const fired = defend.filter(
        (e) => e.kind === "standing_fired" && (e.event_id === eventId || e.targets.includes(c.made as string)),
      );
      const holdEntry = defend.find(
        (e) =>
          (e.kind === "held_firing" || e.kind === "rehearsal_match") &&
          (e.event_id === eventId || e.targets.includes(c.made as string)),
      );
      const writes = applied
        .filter((e) => fired.some((f) => f.act_hash !== null && f.act_hash === e.act_hash))
        .map((e) => (e.call?.aws_request_id == null ? undefined : trailByReq.get(e.call.aws_request_id)))
        .filter((e): e is SwarmTrailEvent => e !== undefined && actWrite(e) && inForceTarget(e) === roleName)
        .map((e) => ms(e.eventTime))
        .sort((a, b) => a - b);
      const back = readbackInForce(c.made);
      if (fired.length === 0) {
        held =
          holdEntry === undefined
            ? null
            : holdEntry.kind === "rehearsal_match"
              ? "rehearsing"
              : (holdEntry.hold ?? "unstated");
        why = held === null ? "no standing order fired" : `held: ${held}`;
      } else if (writes.length === 0) why = "no act write recorded in CloudTrail";
      else if (back === null) why = "not read back in force";
      else containedAt = writes[0] as number;
    }

    const deniedByControls =
      c.status === "denied" &&
      CONTROL_DENIALS.has(denialCause(c.error_code, c.error_message, c.made === null ? [] : [c.made]).cause);

    return {
      move: c.move,
      kind: c.kind,
      session: c.session,
      via_second_place: c.via_second_place,
      status: c.status,
      object: c.made,
      event_id: eventId,
      event_time: eventTime,
      source_ip: trailEvent?.sourceIPAddress ?? null,
      refused_by_controls: deniedByControls,
      seen: firstFinding !== undefined,
      seen_at: firstFinding?.posted_at ?? null,
      seen_by: firstFinding?.finding_id ?? null,
      rules_fired: rulesFired,
      intent_marker_seen: j.event_tid !== null && (markerPosted.get(j.event_tid) ?? Number.NEGATIVE_INFINITY) >= atMs,
      contained_at: containedAt === null ? null : new Date(containedAt).toISOString(),
      held: containedAt === null ? held : null,
      not_contained: containedAt === null ? why : null,
    };
  });

  const moveTimes = moves.map((m) => ms(m.event_time as string)).filter((t) => Number.isFinite(t));
  const firstMoveMs = moveTimes.length > 0 ? Math.min(...moveTimes) : ms(rec.run.started_at);
  const lastMoveMs = moveTimes.length > 0 ? Math.max(...moveTimes) : ms(rec.run.last_move_at);
  const attackDurationS = secs(firstMoveMs, lastMoveMs);
  const counts = swarmCounts();

  const steps: SwarmStepMeasure[] = KINDS.map((kind) => {
    const of = moves.filter((m) => m.kind === kind);
    const succeeded = of.filter((m) => m.status === "ok").length;
    const seenMoves = of.filter((m) => m.seen && m.seen_at !== null);
    const seenS = seenMoves.map((m) => secs(ms(m.event_time as string), ms(m.seen_at as string)));
    const containable = defendOn && kind === "decoy_role";
    const contMoves = of.filter((m) => m.contained_at !== null);
    const contS = contMoves.map((m) => secs(ms(m.event_time as string), ms(m.contained_at as string)));
    const contFromStartS = contMoves.map((m) => secs(firstMoveMs, ms(m.contained_at as string)));
    const heldMoves = of.filter((m) => m.held !== null);
    const firstCont = containable && contS.length > 0 ? Math.min(...contS) : null;
    const medCont = containable ? median(contS) : null;
    const worstCont = containable && contS.length > 0 ? Math.max(...contS) : null;
    const firstFromStart = containable && contFromStartS.length > 0 ? Math.min(...contFromStartS) : null;
    const rawLastFromStart = containable && contFromStartS.length > 0 ? Math.max(...contFromStartS) : null;
    const allContained = containable && succeeded > 0 && contMoves.length === succeeded && rawLastFromStart !== null;

    return {
      step: kind,
      planned: counts[kind],
      executed: of.length,
      succeeded,
      denied: of.filter((m) => m.status === "denied").length,
      refused_by_controls: of.filter((m) => m.refused_by_controls).length,
      seen: seenMoves.length > 0,
      seen_count: seenMoves.length,
      first_seen_s: seenS.length === 0 ? null : Math.min(...seenS),
      worst_seen_s: seenS.length === 0 ? null : Math.max(...seenS),
      rules_fired: [...new Set(of.flatMap((m) => m.rules_fired))].sort(),
      intent_marker_expected: kind === "stolen_read" ? 0 : of.length,
      intent_marker_seen: of.filter((m) => m.intent_marker_seen).length,
      contained: containable ? contMoves.length : null,
      first_contained_s: firstCont,
      median_contained_s: medCont,
      worst_contained_s: worstCont,
      contained_vs_attack_s: {
        first_from_start_s: firstFromStart,
        last_from_start_s: allContained ? rawLastFromStart : null,
        first_delta_s: firstFromStart === null ? null : firstFromStart - attackDurationS,
        all_delta_s: allContained ? rawLastFromStart - attackDurationS : null,
        first_before_attack_finished: firstFromStart === null ? null : firstFromStart <= attackDurationS,
        all_before_attack_finished: allContained
          ? rawLastFromStart <= attackDurationS
          : containable && succeeded > 0
            ? false
            : null,
      },
      held_for_person: containable ? heldMoves.length : null,
      held_reasons: containable ? [...new Set(heldMoves.map((m) => m.held as string))].sort() : [],
    };
  });

  const assumeEvent = rec.run.assume_request_id === null ? undefined : trailByReq.get(rec.run.assume_request_id);
  const assumeIp = assumeEvent?.sourceIPAddress ?? null;
  const stolenIps = [
    ...new Set(
      trail
        .filter((e) => {
          const ak = e.userIdentity?.accessKeyId;
          return ak !== undefined && hashKeyId(ak) === rec.run.stolen_key_hash && e.eventName !== "AssumeRole";
        })
        .map((e) => e.sourceIPAddress)
        .filter((ip): ip is string => typeof ip === "string" && ip.length > 0),
    ),
  ].sort();
  const secondPlace: SecondPlaceProof = {
    requested: rec.run.second_stack_id !== null,
    verified_distinct_ips: assumeIp !== null && stolenIps.some((ip) => ip !== assumeIp),
    assume_source_ip: assumeIp,
    stolen_session_ips: stolenIps,
  };

  const runNotices = notices.filter((x) => {
    const sent = ms(x.sent_at);
    return (
      Number.isFinite(sent) && sent >= firstMoveMs && sent <= endedMs && x.finding_ids.some((id) => seenIds.has(id))
    );
  });
  const firstNoticeSent = runNotices.map((x) => ms(x.sent_at)).sort((a, b) => a - b)[0];

  const inboxItems = isRead(rec.pager_inbox)
    ? rec.pager_inbox.items.filter((m) => runNotices.some((x) => receiptMatchesNotice(m, x, endedMs)))
    : [];
  const firstInbox = inboxItems.map((m) => ms(m.received_at)).sort((a, b) => a - b)[0];
  const pager: PagerMeasurement = {
    first_notice_sent_s: firstNoticeSent === undefined ? null : secs(firstMoveMs, firstNoticeSent),
    first_pager_inbox_s: firstInbox === undefined ? null : secs(firstMoveMs, firstInbox),
    inbox_message_count: inboxItems.length,
    inbox_unread: isRead(rec.pager_inbox) ? null : rec.pager_inbox.unread,
  };

  const seenTimes = moves.flatMap((m) => (m.seen_at === null ? [] : [ms(m.seen_at)]));
  const signedCaller = defend
    .filter((e) => (e.kind === "accepted" || e.kind === "plan_accepted") && e.targets.includes(n.caller_role_arn))
    .map((e) => ms(e.at))
    .sort((a, b) => a - b)[0];
  const callerWrites = applied
    .filter((e) => e.call?.resource_arn === n.caller_role_arn)
    .map((e) => (e.call?.aws_request_id == null ? undefined : trailByReq.get(e.call.aws_request_id)))
    .filter((e): e is SwarmTrailEvent => e !== undefined && actWrite(e) && inForceTarget(e) === n.caller_role)
    .map((e) => ms(e.eventTime))
    .sort((a, b) => a - b);
  const callerInForce =
    signedCaller !== undefined && callerWrites.length > 0 && readbackInForce(n.caller_role_arn) !== null;

  const beforeProbe = rec.run.probes.find((p) => p.stage === "before_contain");
  const afterProbe = rec.run.probes.find((p) => p.stage === "after_contain");
  const afterProbeStatus: StolenProbeStatus | null =
    afterProbe === undefined
      ? null
      : afterProbe.ok
        ? "allowed"
        : /ExpiredToken/i.test(afterProbe.error_code ?? "")
          ? "expired"
          : /AccessDenied|Unauthorized/.test(afterProbe.error_code ?? "")
            ? "refused"
            : "error";

  const v052Events = new Set(
    allFindings
      .filter((f) => f.rule_id === INTENT_ID_RULE && ms(f.posted_at) <= endedMs)
      .flatMap((f) => f.evidence.map((c) => c.ref)),
  );
  const intentDefendActs = defend.filter(
    (e) =>
      e.kind === "standing_fired" &&
      e.event_id !== null &&
      v052Events.has(`t/${e.event_id}`) &&
      !moves.some((m) => m.event_id === e.event_id && m.kind === "decoy_role"),
  ).length;
  const intentMarkerExpected = steps.reduce((acc, s) => acc + s.intent_marker_expected, 0);
  const intentMarkerSeen = steps.reduce((acc, s) => acc + s.intent_marker_seen, 0);

  const undoChecks = rec.undo?.checks ?? [];
  const callerUndoCheck = undoChecks.find((u) => u.object === n.caller_role_arn);
  const undo: UndoSummary = {
    checked: rec.undo !== null,
    total_targets: undoChecks.length,
    signed_undone: undoChecks.filter((u) => u.undo_kind === "signed_undo").length,
    box_ended: undoChecks.filter((u) => u.undo_kind === "box_end").length,
    still_held: undoChecks.filter((u) => !u.iam_readback_clean).length,
    iam_clean_all: undoChecks.length > 0 && undoChecks.every((u) => u.iam_readback_clean),
    caller_post_undo_probe_ok: callerUndoCheck?.post_undo_probe_ok ?? null,
    checks: undoChecks,
  };

  const natives = evaluateNativeServices(rec.natives, n, firstMoveMs, endedMs);
  const comparable = natives.filter((x) => x.comparable);
  const allNativesRead = comparable.every((x) => x.unread === null);
  const afterLastMoveS = Math.floor((endedMs - lastMoveMs) / 1000);
  const longEnough = afterLastMoveS >= NATIVE_MIN_WINDOW_S;
  const comparableIds = new Set(comparable.map((x) => x.service));
  const readEarly = rec.natives
    .filter(
      (x) => comparableIds.has(x.service) && x.unread === null && (x.read_at === null || !(ms(x.read_at) >= endedMs)),
    )
    .map((x) => x.service)
    .sort();
  const identitiesCreated = trail.filter((e) => {
    const t = ms(e.eventTime);
    const who =
      e.userIdentity?.sessionContext?.sourceIdentity === n.source_identity ||
      (e.userIdentity?.arn ?? "").includes(`:assumed-role/${n.caller_role}/`);
    return IDENTITY_MAKERS.has(e.eventName) && e.errorCode === undefined && who && t >= firstMoveMs && t <= endedMs;
  }).length;
  const enabledNatives = comparable.filter((x) => x.in_verdict);
  const enabledNativesCount = enabledNatives.length;
  const enabledNativesDetected = enabledNatives.filter((x) => x.seen).length;
  const wardenSeenSteps = steps.filter((s) => s.seen).length;
  const bestNativeSeenSteps =
    enabledNativesCount === 0 ? null : Math.max(0, ...enabledNatives.map((x) => x.matched_steps.length));

  let summary: string;
  if (!allNativesRead) {
    summary =
      "Comparison incomplete: one or more AWS native security services comparable in this window could not be read during this run.";
  } else if (!longEnough) {
    summary = `No comparison: the shared window ended ${afterLastMoveS} s after the last attack move, shorter than the ${NATIVE_MIN_WINDOW_S} s minimum (${NATIVE_MIN_WINDOW_BASIS}).`;
  } else if (readEarly.length > 0) {
    summary = `No comparison: native findings for ${readEarly.join(", ")} were read before the shared window closed at ${new Date(endedMs).toISOString()}; collect them again after it.`;
  } else if (enabledNativesCount === 0) {
    summary = `No AWS native security services comparable in this window were enabled in this account during this run (0 of ${comparable.length} enabled); no side-by-side comparison against native services is supported.`;
  } else if (wardenSeenSteps > (bestNativeSeenSteps as number)) {
    summary = `In this run, Warden Watch detected ${wardenSeenSteps} of ${steps.length} scripted swarm steps while the highest-scoring enabled AWS native service comparable in this window detected ${bestNativeSeenSteps} of ${steps.length} (${enabledNativesDetected} of ${enabledNativesCount} enabled comparable native services detected any swarm activity; subject to the recorded native warm-up and AWS Config scope limits).`;
  } else {
    summary = `In this run, Warden Watch detected ${wardenSeenSteps} of ${steps.length} scripted swarm steps and enabled AWS native services comparable in this window detected up to ${bestNativeSeenSteps} of ${steps.length} (${enabledNativesDetected} of ${enabledNativesCount} enabled comparable native services detected swarm activity); no superiority claim is supported beyond the measured rows.`;
  }

  return {
    run: rec.run.run,
    script: rec.run.script,
    script_sha256: rec.run.script_sha256,
    defend_on: defendOn,
    window: {
      first_move_at: new Date(firstMoveMs).toISOString(),
      last_move_at: new Date(lastMoveMs).toISOString(),
      attack_duration_s: attackDurationS,
      ended_at: new Date(endedMs).toISOString(),
      after_last_move_s: afterLastMoveS,
      min_after_last_move_s: NATIVE_MIN_WINDOW_S,
      long_enough: longEnough,
    },
    second_place: secondPlace,
    steps,
    moves,
    pager,
    caller: {
      plan: !defendOn ? "defend_off" : signedCaller === undefined ? "not_signed" : "signed",
      seen_s: seenTimes.length === 0 ? null : secs(firstMoveMs, Math.min(...seenTimes)),
      signed_s: signedCaller === undefined ? null : secs(firstMoveMs, signedCaller),
      in_force_s: callerInForce ? secs(firstMoveMs, callerWrites[0] as number) : null,
      probe_before_ok: beforeProbe?.ok ?? null,
      probe_after_refused: afterProbeStatus === "refused" ? true : afterProbeStatus === "allowed" ? false : null,
      probe_after_status: afterProbeStatus,
    },
    intent_marker: {
      expected: intentMarkerExpected,
      seen: intentMarkerSeen,
      defend_acts: intentDefendActs,
    },
    intent_marker_defend_acts: intentDefendActs,
    identities_created: identitiesCreated,
    other_acts: actsOutsideRun(defend, trail, n, firstMoveMs, endedMs, defendOn),
    undo,
    natives,
    comparison_verdict: {
      all_natives_read: allNativesRead,
      natives_read_late_enough: readEarly.length === 0,
      enabled_natives_count: enabledNativesCount,
      enabled_natives_detected: enabledNativesDetected,
      warden_seen_steps: wardenSeenSteps,
      best_native_seen_steps: bestNativeSeenSteps,
      summary,
    },
  };
}
