import { describe, expect, it } from "vitest";
import { assumeRoleEvent } from "./__fixtures__/assume-role-event.js";
import { parseTrailEvent, scrubTrailEvent, stringParam, TrailEvent } from "./trail-event.js";

describe("TrailEvent boundary", () => {
  it("parses a recorded event and keeps unknown keys", () => {
    const e = parseTrailEvent(JSON.stringify(assumeRoleEvent()));
    expect(e).not.toBeNull();
    expect(e?.userIdentity?.sessionContext?.sessionIssuer?.arn).toContain(":role/Wardensec-Hub-ReadOnly");
    expect(e).toHaveProperty("managementEvent", true);
    expect(TrailEvent.safeParse({ eventID: "x" }).success).toBe(false);
  });

  it("returns null for malformed JSON or a record missing its identity fields", () => {
    expect(parseTrailEvent("{not json")).toBeNull();
    expect(parseTrailEvent(JSON.stringify({ eventName: "AssumeRole" }))).toBeNull();
    expect(parseTrailEvent(undefined)).toBeNull();
  });

  it("scrubs credential-bearing response fields and keeps the access key id join", () => {
    const { event, scrubbed } = scrubTrailEvent(assumeRoleEvent());
    const creds = (event.responseElements as Record<string, Record<string, unknown>>).credentials;
    expect(creds).toEqual({ accessKeyId: "ASIAEXAMPLE000000002", expiration: "Sep 7, 2026, 7:01:11 AM" });
    expect(scrubbed).toEqual(["$.responseElements.credentials.sessionToken"]);
    expect(JSON.stringify(event)).not.toContain("IQoJb3JpZ2luX2Vj");
  });

  it("reads string parameters from the request, then the response", () => {
    const e = assumeRoleEvent();
    expect(stringParam(e, "roleSessionName")).toMatch(/^wardensec-/);
    expect(stringParam(e, "durationSeconds")).toBeUndefined();
    expect(stringParam({ ...e, requestParameters: null }, "sourceIdentity")).toMatch(/^wardensec-run-/);
  });
});
