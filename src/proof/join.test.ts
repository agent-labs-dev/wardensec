import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { joinCalls, parseAudit, parseTrail } from "./join.js";
import type { AttackCall, ProofRecord } from "./types.js";

const REC = JSON.parse(readFileSync(new URL("./__fixtures__/record.json", import.meta.url), "utf8")) as ProofRecord;

describe("join", () => {
  it("finds eventIDs by request id; a call with none is named, not guessed", () => {
    const calls = structuredClone(REC.attacks["S-07"] ?? []).map((c) => ({ ...c, event_tid: null, event_time: null }));
    const trail = parseTrail(
      `${JSON.stringify({ Records: [{ eventID: "22222222-2222-4222-8222-222222222222", eventTime: "2026-10-30T12:00:02Z", requestID: calls[0]?.request_id, eventName: "CreateUser", eventSource: "iam.amazonaws.com" }] })}\n`,
    );
    const r = joinCalls(calls, trail, []);
    expect(r.calls[0]?.event_tid).toBe("t/22222222-2222-4222-8222-222222222222");
    expect(r.calls[0]?.event_time).toBe("2026-10-30T12:00:02Z");
    expect(r.joined).toBe(1);
    expect(r.unjoined.map((u) => u.why)).toEqual([
      "no trail record with this requestID",
      "a read the trail may not record",
    ]);
  });

  it("reads a CloudWatch Logs line, an S3 file and a bare record alike", () => {
    const rec = { eventID: "e1", eventTime: "2026-10-30T12:00:00Z", requestID: "q", eventName: "X", eventSource: "s" };
    const text = [
      JSON.stringify({ message: JSON.stringify(rec) }),
      JSON.stringify({ Records: [rec] }),
      JSON.stringify(rec),
      "",
    ].join("\n");
    expect(parseTrail(text)).toHaveLength(3);
  });

  it("joins a cluster call by its Audit-Id, at the earliest stage's time", () => {
    const base = (REC.attacks["S-07"] ?? [])[0] as AttackCall;
    const call: AttackCall = {
      ...base,
      op: "k8s:list:secrets",
      request_id: null,
      audit_id: "a1",
      event_time: null,
      event_tid: null,
    };
    const audit = parseAudit(
      [
        JSON.stringify({
          auditID: "a1",
          stage: "ResponseComplete",
          requestReceivedTimestamp: "2026-10-30T12:00:05Z",
          verb: "list",
        }),
        JSON.stringify({
          message: JSON.stringify({
            auditID: "a1",
            stage: "RequestReceived",
            requestReceivedTimestamp: "2026-10-30T12:00:04Z",
            verb: "list",
          }),
        }),
      ].join("\n"),
    );
    const r = joinCalls([call], [], audit);
    expect(r.calls[0]?.event_time).toBe("2026-10-30T12:00:04Z");
    expect(r.unjoined).toEqual([]);
  });
});
