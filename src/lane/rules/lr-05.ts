// A policy version can be staged without changing the permissions an attachment grants.
import { sha256Hex } from "../../model/primitives.js";
import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { adminVerdict, type PolicyHolder, trustVerdict } from "./lr-policy.js";
import { hit, IAM_NAME, type LaneHit, type LaneRuleContext, succeeded, timeOf } from "./lr-shared.js";

const POLICY_ARN = /^arn:aws(?:-[a-z]+)*:iam::(?:aws|\d{12}):policy\/[\x21-\x7e]{1,1000}$/;
const AWS_ADMIN =
  /^arn:aws(?:-[a-z]+)*:iam::aws:policy\/(?:AdministratorAccess|IAMFullAccess|PowerUserAccess|AdministratorAccess-Amplify|AdministratorAccess-AWSElasticBeanstalk)$/;
const ATTACH: ReadonlySet<string> = new Set(["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"]);
const INLINE: ReadonlyMap<string, { readonly kind: "user" | "role" | "group"; readonly field: string }> = new Map([
  ["PutUserPolicy", { kind: "user", field: "userName" }],
  ["PutRolePolicy", { kind: "role", field: "roleName" }],
  ["PutGroupPolicy", { kind: "group", field: "groupName" }],
]);

const VERSION_ID = /^v[1-9][0-9]{0,4}$/;

// Bound even the longest policy ARN to the window's key size. The default can change independently of the document.
const selection = (arn: string): string => `default:${sha256Hex(arn)}`;
const version = (arn: string, id: string): string => `version:${sha256Hex(arn)}:${id}`;

export function lr05(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  if (!succeeded(e) || e.eventSource !== "iam.amazonaws.com") return [];
  const rp = e.requestParameters;
  const name = e.eventName;
  if (ATTACH.has(name)) {
    const arn = rp?.shaped(POLICY_ARN, "policyArn") ?? null;
    if (arn === null) return [hit("LR-05", "high", e, "unread_document")];
    if (AWS_ADMIN.test(arn)) return [hit("LR-05", "high", e, "admin_managed_attached")];
    const selected = w.selected(selection(arn));
    if (selected === undefined) return [];
    const active = VERSION_ID.test(selected) ? w.selected(version(arn, selected)) : selected;
    if (active === "not_admin") return [];
    return [hit("LR-05", "high", e, active === "admin" ? "admin_customer_attached" : "unread_document")];
  }
  const inline = INLINE.get(name);
  if (inline !== undefined) {
    const on = rp?.shaped(IAM_NAME, inline.field) ?? null;
    const holder: PolicyHolder | undefined =
      on === null ? undefined : { kind: inline.kind, account: e.account, name: on };
    const v = adminVerdict(rp?.structure("policyDocument"), holder);
    if (v === "admin") return [hit("LR-05", "high", e, "admin_inline")];
    return v === "unread" ? [hit("LR-05", "high", e, "unread_document")] : [];
  }
  if (name === "CreatePolicy" || name === "CreatePolicyVersion") {
    const arn =
      name === "CreatePolicy"
        ? (e.responseElements?.shaped(POLICY_ARN, "policy", "arn") ?? null)
        : (rp?.shaped(POLICY_ARN, "policyArn") ?? null);
    const v = adminVerdict(rp?.structure("policyDocument"), arn === null ? undefined : { kind: "policy", arn });
    const versionId =
      name === "CreatePolicy" ? "v1" : (e.responseElements?.shaped(VERSION_ID, "policyVersion", "versionId") ?? null);
    const isDefault =
      name === "CreatePolicy" ||
      rp?.bool("setAsDefault") === true ||
      rp?.shaped(/^true$/, "setAsDefault") === "true" ||
      e.responseElements?.bool("policyVersion", "isDefaultVersion") === true;
    if (arn !== null) {
      const at = timeOf(e, ctx);
      if (versionId !== null) w.select(version(arn, versionId), v, at);
      // If the response omits the version ID, the request still tells us which document became the default.
      // Keep its verdict on this selection only. It cannot establish the contents of any named version.
      if (isDefault) w.select(selection(arn), versionId ?? v, at);
    }
    if (name === "CreatePolicyVersion" && isDefault && v !== "not_admin") {
      return [hit("LR-05", "high", e, v === "admin" ? "admin_version" : "unread_document")];
    }
    return [];
  }
  if (name === "SetDefaultPolicyVersion") {
    const arn = rp?.shaped(POLICY_ARN, "policyArn") ?? null;
    const versionId = rp?.shaped(VERSION_ID, "versionId") ?? null;
    if (arn === null) return [hit("LR-05", "high", e, "unread_document")];
    w.select(selection(arn), versionId ?? "unread", timeOf(e, ctx));
    const verdict = versionId === null ? undefined : w.selected(version(arn, versionId));
    if (verdict === "not_admin") return [];
    return [hit("LR-05", "high", e, verdict === "admin" ? "admin_version" : "unread_document")];
  }
  if (name === "CreateRole" || name === "UpdateAssumeRolePolicy") {
    const field = name === "CreateRole" ? "assumeRolePolicyDocument" : "policyDocument";
    const v = trustVerdict(rp?.structure(field), ctx.estateAccounts);
    if (v === "outside") return [hit("LR-05", "high", e, "trust_outside")];
    return v === "unread" ? [hit("LR-05", "high", e, "unread_document")] : [];
  }
  return [];
}
