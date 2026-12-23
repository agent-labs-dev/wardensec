import { describe, expect, it } from "vitest";
import { event, role, user } from "../../rules/clauses/__fixtures__/trail.js";
import { deriveNamed } from "./template-binders.js";

// The named binders (T3, T4): the user or role a successful IAM call was made on, by its request. In the
// verifier a name never names a target alone (selectFresh).

const ACCT = "111122223333";
const aliceIdentity = () => ({ ...user("alice"), principalId: "AIDAEXAMPLE000000ALICE" });

describe("the named binders", () => {
  const iam = (eventName: string, requestParameters: unknown, over: Record<string, unknown> = {}) =>
    event({ userIdentity: aliceIdentity(), eventName, readOnly: false, requestParameters, ...over });

  it("name the user or role a successful call was made on, by its request, never as a target", () => {
    expect(deriveNamed("event.named_user", iam("AttachUserPolicy", { userName: "eve", policyArn: "x" }))).toEqual({
      ok: true,
      named: { kind: "user", account: ACCT, name: "eve" },
    });
    expect(deriveNamed("event.named_role", iam("PutRolePolicy", { roleName: "backdoor" }))).toEqual({
      ok: true,
      named: { kind: "role", account: ACCT, name: "backdoor" },
    });
    // A login profile call with no user name acts on the caller.
    expect(deriveNamed("event.named_user", iam("UpdateLoginProfile", { passwordResetRequired: true }))).toEqual({
      ok: true,
      named: { kind: "user", account: ACCT, name: "alice" },
    });
  });

  it("refuse another call, a failed one, a malformed name, or a caller-less profile call", () => {
    expect(deriveNamed("event.named_user", iam("CreateUser", { userName: "eve" }))).toEqual({
      ok: false,
      why: "wrong_event",
    });
    expect(deriveNamed("event.named_role", iam("AttachUserPolicy", { userName: "eve" }))).toEqual({
      ok: false,
      why: "wrong_event",
    });
    expect(
      deriveNamed("event.named_user", iam("EnableMFADevice", { userName: "eve" }, { errorCode: "AccessDenied" })),
    ).toEqual({ ok: false, why: "event_failed" });
    expect(deriveNamed("event.named_user", iam("EnableMFADevice", { userName: "eve/../x" }))).toEqual({
      ok: false,
      why: "malformed",
    });
    expect(deriveNamed("event.named_user", iam("EnableMFADevice", {}))).toEqual({ ok: false, why: "malformed" });
    const byRole = event({ userIdentity: role("r"), eventName: "UpdateLoginProfile", requestParameters: {} });
    expect(deriveNamed("event.named_user", byRole)).toEqual({ ok: false, why: "not_iam_user" });
    expect(
      deriveNamed("event.named_user", { ...iam("EnableMFADevice", { userName: "e" }), recipientAccountId: 1 }),
    ).toEqual({ ok: false, why: "malformed" });
    expect(deriveNamed("event.named_user", null)).toEqual({ ok: false, why: "malformed" });
  });
});
