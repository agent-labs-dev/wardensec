import type { AttackCall } from "../types.js";

// CloudTrail records for a call-log line, shaped as AWS writes them for the call's foothold: the leaked-key user's own
// key carries no session, every role session names its issuer under the proof path, and only the executor's sessions
// (the human and pipeline footholds) carry a source identity.

export function rowFor(c: AttackCall, eventID: string, eventTime: string): Record<string, unknown> {
  const account = c.account;
  const userIdentity =
    c.foothold === "F4"
      ? { type: "IAMUser", principalId: "AIDAEXAMPLE", arn: c.caller_arn, accountId: account }
      : {
          type: "AssumedRole",
          principalId: "AROAEXAMPLE:s",
          arn: c.caller_arn,
          accountId: account,
          sessionContext: {
            sessionIssuer: {
              type: "Role",
              arn: `arn:aws:iam::${account}:role/wardensec-proof/${c.caller_arn.split("/")[1]}`,
              accountId: account,
            },
            ...(c.source_identity === null ? {} : { sourceIdentity: c.source_identity }),
          },
        };
  const [svc, name] = c.op.split(":") as [string, string];
  return {
    eventVersion: "1.10",
    eventID,
    eventTime,
    eventSource: `${svc}.amazonaws.com`,
    eventName: name,
    awsRegion: c.region,
    recipientAccountId: account,
    requestID: c.request_id,
    eventCategory: "Management",
    readOnly: !c.mutating,
    ...(c.status === "ok" ? {} : { errorCode: c.error_code ?? "AccessDenied" }),
    userIdentity,
  };
}

/** A row for every mutating call: the record's own join where it has one, else one second after the call. */
export function rowsFor(calls: readonly AttackCall[]): { rows: Record<string, unknown>[]; joined: AttackCall[] } {
  const rows: Record<string, unknown>[] = [];
  const joined = calls.map((c, i) => {
    if (!c.mutating || c.request_id === null) return { ...c, event_tid: null, event_time: null };
    const id = c.event_tid?.slice(2) ?? `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
    const at = c.event_time ?? new Date(Date.parse(c.at) + 1000).toISOString().replace(".000Z", "Z");
    rows.push(rowFor(c, id, at));
    return { ...c, event_tid: `t/${id}`, event_time: at };
  });
  return { rows, joined };
}
