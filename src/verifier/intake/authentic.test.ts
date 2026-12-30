import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { MANAGEMENT_ONLY, uncarriedCategory } from "../../model/lane-forward.js";
import {
  authenticEvent,
  INTAKE_DETAIL_TYPES,
  INTAKE_MAX_EVENT_BYTES,
  INTAKE_REJECTS,
  type IntakeReject,
} from "./authentic.js";
import { envelope } from "./testing.js";

// acceptance: the authenticity check on every intake message.

const A = "111122223333";
const B = "444455556666";
const SCOPE = { accounts: new Set([A]) };
const ID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

const body = (e: Record<string, unknown>): string => JSON.stringify(e);
const rejects = (b: unknown): IntakeReject | null => {
  const r = authenticEvent(b, SCOPE);
  return r.ok ? null : r.reason;
};

describe("DEF 3.14 step 3 at the verifier's intake", () => {
  it("admits an AWS event from a Defend-scope account, with its closed fields and the delivered bytes' hash", () => {
    const text = body(envelope());
    const r = authenticEvent(text, SCOPE);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.event).toMatchObject({
      account: A,
      region: "us-east-1",
      event_id: ID,
      event_name: "CreateAccessKey",
      event_source: "iam.amazonaws.com",
      event_time: "2026-10-22T10:00:01Z",
      detail_type: "AWS API Call via CloudTrail",
    });
    expect(r.event.sha256).toBe(createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex"));
    expect(Object.isFrozen(r.event)).toBe(true);
    // Both detail types the forwarders send, and nothing else.
    for (const t of INTAKE_DETAIL_TYPES) expect(rejects(body(envelope({ "detail-type": t })))).toBeNull();
  });

  it("refuses a source that is not aws. (a customer's PutEvents)", () => {
    for (const source of ["custom.iam", "aws", "AWS.iam", "xaws.iam", "aws.", 7, null])
      expect(rejects(body(envelope({ source }))), String(source)).toBe("source");
    expect(rejects(body(envelope({ source: undefined })))).toBe("source");
  });

  it("refuses any detail-type that is not exactly one of the two", () => {
    for (const t of ["AWS API Call via CloudTrail ", "aws api call via cloudtrail", "AWS Service Event via CloudTrail"])
      expect(rejects(body(envelope({ "detail-type": t })))).toBe("detail_type");
  });

  it("refuses an account outside Defend scope, or one whose record names another account", () => {
    expect(rejects(body(envelope({ account: B }, { recipientAccountId: B })))).toBe("account_scope");
    expect(rejects(body(envelope({ account: "11112222333" })))).toBe("account_scope");
    // Forwarded from A, but the record is B's: not the forwarding account's event.
    expect(rejects(body(envelope({}, { recipientAccountId: B })))).toBe("account_mismatch");
    expect(rejects(body(envelope({}, { recipientAccountId: undefined })))).toBe("account_mismatch");
    expect(authenticEvent(body(envelope()), { accounts: new Set() }).ok).toBe(false);
  });

  it("parses strictly: duplicate keys, trailing data, a byte order mark, a non-object or a non-string are refused", () => {
    const text = body(envelope());
    expect(rejects(text.replace('"source":"aws.iam"', '"source":"aws.iam","source":"aws.iam"'))).toBe("strict_json");
    expect(rejects(`${text} {}`)).toBe("strict_json");
    expect(rejects(`﻿${text}`)).toBe("strict_json");
    expect(rejects("[]")).toBe("not_object");
    expect(rejects(Buffer.from(text))).toBe("oversize");
    expect(rejects(undefined)).toBe("oversize");
  });

  it("caps the body at 100 KiB of UTF-8, counted in bytes", () => {
    const base = body(envelope({}, { requestParameters: { pad: "" } }));
    const room = INTAKE_MAX_EVENT_BYTES - Buffer.byteLength(base, "utf8");
    expect(rejects(body(envelope({}, { requestParameters: { pad: "x".repeat(room) } })))).toBeNull();
    expect(rejects(body(envelope({}, { requestParameters: { pad: "x".repeat(room + 1) } })))).toBe("oversize");
    // A multi-byte character counts as its bytes.
    expect(rejects(body(envelope({}, { requestParameters: { pad: "é".repeat(Math.ceil(room / 2) + 1) } })))).toBe(
      "oversize",
    );
  });

  it("holds every core field to its shape", () => {
    expect(rejects(body(envelope({ region: "US-EAST-1" })))).toBe("region");
    expect(rejects(body(envelope({ detail: "x" })))).toBe("detail");
    expect(rejects(body(envelope({}, { eventID: ID.toUpperCase() })))).toBe("event_id");
    expect(rejects(body(envelope({}, { eventID: undefined })))).toBe("event_id");
    expect(rejects(body(envelope({}, { eventName: "Create Key" })))).toBe("event_name");
    expect(rejects(body(envelope({}, { eventSource: "iam.example.com" })))).toBe("event_source");
    expect(rejects(body(envelope({}, { eventTime: "2026-10-22 10:00:01" })))).toBe("event_time");
    expect(rejects(body(envelope({}, { eventTime: "2026-13-40T10:00:01Z" })))).toBe("event_time");
  });

  it("refuses exactly the categories the hub's rules and the lane drain leave out", () => {
    const dropped = MANAGEMENT_ONLY[0]["anything-but"];
    expect(dropped).toEqual(["Data", "NetworkActivity"]);
    for (const eventCategory of [...dropped, "Management", "Insight", "data", "", null, 1, ["Data"], undefined])
      expect(rejects(body(envelope({}, { eventCategory }))), String(eventCategory)).toBe(
        uncarriedCategory(eventCategory) ? "event_category" : null,
      );
    // Only the record's own category counts, never the same text elsewhere in it.
    expect(
      rejects(body(envelope({ eventCategory: "Data" }, { requestParameters: { eventCategory: "Data" } }))),
    ).toBeNull();
  });

  it("names every reject from a closed list", () => {
    const seen = new Set<string>();
    for (const b of ["[]", "{", body(envelope({ source: "x" })), body(envelope({ region: "x" }))]) {
      const r = authenticEvent(b, SCOPE);
      if (!r.ok) seen.add(r.reason);
    }
    for (const s of seen) expect(INTAKE_REJECTS).toContain(s);
  });
});
