import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import {
  DENY_ALL_BOUNDARY_DOCUMENT,
  DENY_ALL_DOCUMENT,
  type HeldPolicy,
  heldDocumentMatches,
  heldPolicyOf,
} from "./held-docs.js";
import { perimeterDocument, perimeterPolicyArn } from "./perimeter.js";

// The fixed policies a live act holds with, and the check re-assertion makes of each one's live default version:
// exactly the template's document, or a mismatch.

type Obj = { [k: string]: Json };
const ACCT = "444455556666";
const DENY = `arn:aws:iam::${ACCT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const BOUNDARY = `arn:aws:iam::${ACCT}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
const PERIMETER = perimeterPolicyArn("aws", ACCT);
const call = (op: string, params: Obj, account = ACCT): Obj => ({ op, account, params });
const EGRESS = ["198.51.100.7/32", "203.0.113.9/32"];

describe("heldPolicyOf", () => {
  it("names the fixed policy each forward op puts on its principal", () => {
    const want: [Obj, HeldPolicy, string][] = [
      [call("attach_role_policy", { PolicyArn: DENY }), "deny_all", DENY],
      [call("attach_user_policy", { PolicyArn: DENY }), "deny_all", DENY],
      [call("put_role_permissions_boundary", { PermissionsBoundary: BOUNDARY }), "deny_all_boundary", BOUNDARY],
      [call("put_user_permissions_boundary", { PermissionsBoundary: BOUNDARY }), "deny_all_boundary", BOUNDARY],
      [call("attach_perimeter", { PolicyArn: PERIMETER }), "perimeter", PERIMETER],
    ];
    for (const [c, policy, arn] of want) expect(heldPolicyOf(c), String(c.op)).toEqual({ policy, arn });
  });

  it("names none for any other op, another policy, another account or a mismatched pair", () => {
    for (const c of [
      call("tag_role", { Key: "wardensec-held", Value: "x" }),
      call("detach_role_policy", { PolicyArn: DENY }),
      call("attach_role_policy", { PolicyArn: `arn:aws:iam::${ACCT}:policy/team-admin` }),
      call("attach_role_policy", { PolicyArn: DENY.replace(ACCT, "111122223333") }),
      call("attach_role_policy", { PolicyArn: DENY.toLowerCase() }),
      call("attach_role_policy", { PolicyArn: PERIMETER }),
      call("attach_perimeter", { PolicyArn: DENY }),
      call("put_role_permissions_boundary", { PermissionsBoundary: DENY }),
      call("attach_role_policy", {}),
      { op: "attach_role_policy", account: ACCT },
    ]) {
      expect(heldPolicyOf(c), JSON.stringify(c)).toBeNull();
    }
  });
});

describe("heldDocumentMatches", () => {
  it("matches the template's document, however IAM spaces or orders it", () => {
    expect(heldDocumentMatches("deny_all", JSON.stringify(DENY_ALL_DOCUMENT), [])).toBe(true);
    expect(heldDocumentMatches("deny_all_boundary", JSON.stringify(DENY_ALL_BOUNDARY_DOCUMENT), [])).toBe(true);
    const reordered = `{ "Statement": [ { "Resource": "*", "Action": "*", "Effect": "Deny", "Sid": "WardensecDefendContained" } ],\n "Version": "2012-10-17" }`;
    expect(heldDocumentMatches("deny_all", reordered, [])).toBe(true);
    expect(heldDocumentMatches("perimeter", JSON.stringify(perimeterDocument(EGRESS)), EGRESS)).toBe(true);
  });

  it("calls every other document a mismatch: a weaker one, an equivalent rewrite, the other policy, or none", () => {
    const st = (DENY_ALL_DOCUMENT.Statement as Obj[])[0] as Obj;
    const docs: Json[] = [
      { ...DENY_ALL_DOCUMENT, Statement: [{ ...st, Effect: "Allow" }] },
      { ...DENY_ALL_DOCUMENT, Statement: [{ ...st, Action: "s3:*" }] },
      { ...DENY_ALL_DOCUMENT, Statement: [{ ...st, Action: ["*"] }] },
      { ...DENY_ALL_DOCUMENT, Statement: [st, { Effect: "Allow", Action: "*", Resource: "*" }] },
      { ...DENY_ALL_DOCUMENT, Statement: [{ ...st, Condition: { Bool: { "aws:ViaAWSService": "false" } } }] },
      DENY_ALL_BOUNDARY_DOCUMENT,
      {},
    ];
    for (const d of docs) expect(heldDocumentMatches("deny_all", JSON.stringify(d), []), JSON.stringify(d)).toBe(false);
    expect(heldDocumentMatches("deny_all_boundary", JSON.stringify(DENY_ALL_DOCUMENT), [])).toBe(false);
    for (const text of ["", "not json", '{"Version":"2012-10-17","Version":"2012-10-17"}'])
      expect(heldDocumentMatches("deny_all", text, []), text).toBe(false);
  });

  it("calls a perimeter for another egress set, or of another shape, a mismatch", () => {
    // An address added to the perimeter's egress set lets a stolen credential work from there.
    const widened = JSON.stringify(perimeterDocument([...EGRESS, "192.0.2.66/32"]));
    expect(heldDocumentMatches("perimeter", widened, EGRESS)).toBe(false);
    expect(heldDocumentMatches("perimeter", JSON.stringify(DENY_ALL_DOCUMENT), EGRESS)).toBe(false);
  });
});
