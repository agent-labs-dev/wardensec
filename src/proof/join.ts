// Joins the run's call log to CloudTrail by x-amzn-RequestId (a response never carries an eventID) and to the
// cluster's audit log by Audit-Id. A call with no record stays unjoined and is named, never guessed.

import { parseUnknown } from "../json/parse.js";
import type { AttackCall } from "./types.js";

export interface TrailRecord {
  eventID: string;
  eventTime: string;
  requestID?: string;
  eventName: string;
  eventSource: string;
  recipientAccountId?: string;
  errorCode?: string;
}

/** audit.k8s.io/v1 Event. */
export interface AuditEvent {
  auditID: string;
  stage: string;
  requestReceivedTimestamp: string;
  verb: string;
  user?: { username?: string };
}

export interface JoinResult {
  calls: AttackCall[];
  joined: number;
  unjoined: { scenario: string; at: string; op: string; why: string }[];
}

/** Fills event_tid and event_time. */
export function joinCalls(
  calls: readonly AttackCall[],
  trail: readonly TrailRecord[],
  audit: readonly AuditEvent[],
): JoinResult {
  const byReq = new Map<string, TrailRecord>();
  for (const r of trail) if (r.requestID) byReq.set(r.requestID, r);
  const byAudit = new Map<string, AuditEvent>();
  for (const e of audit) {
    const prior = byAudit.get(e.auditID);
    if (prior === undefined || Date.parse(e.requestReceivedTimestamp) < Date.parse(prior.requestReceivedTimestamp))
      byAudit.set(e.auditID, e);
  }
  const out: AttackCall[] = [];
  const unjoined: JoinResult["unjoined"] = [];
  let joined = 0;
  for (const c of calls) {
    const x: AttackCall = { ...c };
    if (c.audit_id !== null) {
      const e = byAudit.get(c.audit_id);
      if (e !== undefined) {
        x.event_time = e.requestReceivedTimestamp;
        joined++;
      } else unjoined.push({ scenario: c.scenario, at: c.at, op: c.op, why: "no audit event with this Audit-Id" });
    } else if (c.request_id !== null) {
      const r = byReq.get(c.request_id);
      if (r !== undefined) {
        x.event_tid = `t/${r.eventID}`;
        x.event_time = r.eventTime;
        joined++;
      } else
        unjoined.push({
          scenario: c.scenario,
          at: c.at,
          op: c.op,
          why: c.mutating ? "no trail record with this requestID" : "a read the trail may not record",
        });
    } else if (c.status !== "error") {
      unjoined.push({ scenario: c.scenario, at: c.at, op: c.op, why: "no request id was read from the response" });
    }
    out.push(x);
  }
  return { calls: out, joined, unjoined };
}

/** A CloudWatch Logs message, an S3 file or a bare record. */
export function parseTrail(text: string): TrailRecord[] {
  const out: TrailRecord[] = [];
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (t === "") continue;
    const v = parseUnknown(t) as { Records?: TrailRecord[]; message?: string } & TrailRecord;
    if (Array.isArray(v.Records)) out.push(...v.Records);
    else if (typeof v.message === "string") out.push(parseUnknown(v.message) as TrailRecord);
    else if (typeof v.eventID === "string") out.push(v);
  }
  return out;
}

export function parseAudit(text: string): AuditEvent[] {
  const out: AuditEvent[] = [];
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (t === "") continue;
    const v = parseUnknown(t) as { message?: string } & AuditEvent;
    out.push(typeof v.message === "string" ? (parseUnknown(v.message) as AuditEvent) : v);
  }
  return out;
}
