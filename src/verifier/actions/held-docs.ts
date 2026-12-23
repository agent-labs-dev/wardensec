// The fixed policies a live act holds with, as the member-defend template renders them, and the check re-assertion
// makes of each one's live default version.
//
// DenyAll and DenyAllBoundary are one deny-everything statement each; the perimeter's document depends on the estate's
// egress set (perimeter.ts). The policies are customer-managed, so whoever may write IAM in an account held by
// re-assertion can publish a new default version of one. Re-assertion reads each fixed policy a live act's forward
// steps attached or set and compares it, as parsed JSON, with the template's document: any difference is a mismatch,
// an equivalent rewrite included.

import { canon } from "../../authority/kernel/canon.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { PERIMETER_POLICY_NAME, perimeterCheck } from "./perimeter.js";

type Obj = { readonly [key: string]: Json };

export const DENY_ALL_NAME = "Wardensec-Defend-DenyAll";
export const DENY_ALL_BOUNDARY_NAME = "Wardensec-Defend-DenyAllBoundary";

/** The template's DenyAll (wardensec-member-defend.yaml; tools/defend-spoke-template.test.ts holds them equal). */
export const DENY_ALL_DOCUMENT: Obj = Object.freeze({
  Version: "2012-10-17",
  Statement: [{ Sid: "WardensecDefendContained", Effect: "Deny", Action: "*", Resource: "*" }],
});
/** The template's DenyAllBoundary. */
export const DENY_ALL_BOUNDARY_DOCUMENT: Obj = Object.freeze({
  Version: "2012-10-17",
  Statement: [{ Sid: "WardensecDefendBoundaryContained", Effect: "Deny", Action: "*", Resource: "*" }],
});

export type HeldPolicy = "deny_all" | "deny_all_boundary" | "perimeter";

/** The op that puts each fixed policy on a principal: the param naming it, the policy, and its name. */
const PUTS: Readonly<Record<string, readonly [string, HeldPolicy, string]>> = Object.freeze({
  attach_role_policy: ["PolicyArn", "deny_all", DENY_ALL_NAME],
  attach_user_policy: ["PolicyArn", "deny_all", DENY_ALL_NAME],
  put_role_permissions_boundary: ["PermissionsBoundary", "deny_all_boundary", DENY_ALL_BOUNDARY_NAME],
  put_user_permissions_boundary: ["PermissionsBoundary", "deny_all_boundary", DENY_ALL_BOUNDARY_NAME],
  attach_perimeter: ["PolicyArn", "perimeter", PERIMETER_POLICY_NAME],
});

/**
 * The fixed policy a forward call puts on its principal, by its exact ARN in the call's own account; null for any
 * other op, or a call naming anything but that op's fixed policy.
 */
export function heldPolicyOf(call: Obj): { readonly policy: HeldPolicy; readonly arn: string } | null {
  const put = Object.hasOwn(PUTS, String(call.op)) ? PUTS[String(call.op)] : undefined;
  const params = call.params as Obj | null | undefined;
  const arn = put === undefined || typeof params !== "object" || params === null ? undefined : params[put[0]];
  if (put === undefined || typeof arn !== "string") return null;
  const partition = arn.split(":")[1] ?? "";
  const own = `arn:${partition}:iam::${String(call.account)}:policy/wardensec/${put[2]}`;
  return /^aws(-[a-z]+)*$/.test(partition) && arn === own ? { policy: put[1], arn } : null;
}

/**
 * Whether a fixed policy's live default version is the template's document: DenyAll and DenyAllBoundary exactly (key
 * order and spacing aside), the perimeter for the inventory's egress set (perimeter.ts `perimeterCheck`).
 */
export function heldDocumentMatches(policy: HeldPolicy, live: string, egress: readonly string[]): boolean {
  if (policy === "perimeter") return perimeterCheck(live, egress) === null;
  const r = parseStrict(live);
  if (!r.ok) return false;
  return canon(r.value) === canon(policy === "deny_all" ? DENY_ALL_DOCUMENT : DENY_ALL_BOUNDARY_DOCUMENT);
}
