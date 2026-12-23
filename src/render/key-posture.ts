import type { Facts } from "../model/finding.js";
import { ADMIN_KEY_MFA_TITLE } from "../rules/iam/key-posture-terms.js";
import type { CheckCopy } from "./templates.js";

// Key posture copy turns the V-010 evaluator's structured posture facts into plain-language lines for the digest and
// finding detail view. Every gap code names the exact missing or contradictory policy or credential read so a reader
// sees why a conclusion is unknown instead of mistaking an incomplete read for an allow or restriction.

const GAPS: Readonly<Record<string, string>> = {
  key_inventory: "the active key inventory could not be reconciled with the credential report",
  credential_report: "the current credential report did not establish key and MFA status",
  report_freshness: "the credential report generation time was missing, out of sequence or older than four hours",
  credential_identity: "the returned username and IAM ARN disagree or the credential owner is ambiguous",
  credential_generation:
    "the report, immutable IAM user and active key dates could not be matched to the same credential inventory",
  identity_receipt: "IAM collection or its credential-report reconciliation did not complete",
  group_inventory: "group membership or one or more group policy inventories were incomplete",
  policy_documents: "an identity policy or its default version was unread or unsupported",
  boundary_document: "the permissions boundary attachment or its default document was incomplete",
  org_membership: "organization membership was not established",
  scp_inventory: "SCP status, documents or attachments were not established",
  scp_ancestry: "the account's applicable OU ancestry was not read",
  request_context: "a policy condition or resource scope could not be evaluated",
  admin_scope: "the documents did not establish unrestricted IAM scope",
};

const LAYERS: Readonly<Record<string, string>> = {
  identity: "identity policies",
  boundary: "the permissions boundary",
  scp: "SCPs",
};

function reason(f: Readonly<Facts>, gap: string, layer: string, explicit: string): string {
  const g = f[gap];
  if (typeof g === "string" && Object.hasOwn(GAPS, g)) return ` (${GAPS[g]})`;
  const l = f[layer];
  return typeof l === "string" && Object.hasOwn(LAYERS, l)
    ? ` (${f[explicit] === true ? "explicit deny in " : ""}${LAYERS[l]})`
    : "";
}

export function keyPostureWords(f: Readonly<Facts>): string[] {
  if (f.key_posture !== "allowed" && f.key_posture !== "restricted" && f.key_posture !== "unknown") return [];
  const summary =
    f.key_posture === "allowed"
      ? "At the direct IAM endpoint, collected policies allow the tested MFA actions with a long-term key and IAM-wide scope with MFA."
      : f.key_posture === "restricted"
        ? `The assessed combination is restricted${reason(f, "posture_gap", "posture_layer", "posture_explicit_deny")}.`
        : `The key and MFA policy conclusion is unknown${reason(f, "posture_gap", "posture_layer", "posture_explicit_deny")}.`;
  const counts = [
    [f.observed_active_keys, "active"],
    [f.observed_inactive_keys, "inactive"],
  ].flatMap(([count, status]) =>
    typeof count === "number" && count > 0 ? [`${count} ${status} ${count === 1 ? "key" : "keys"} observed`] : [],
  );
  const mfa =
    f.mfa_enrolled === true
      ? "the credential report shows MFA enrolled"
      : f.mfa_enrolled === false
        ? "the credential report shows no MFA enrolled"
        : "MFA enrolment is unknown";
  const out = [
    summary,
    `${counts.length ? counts.join(", ") : "Active key status is unknown"}, ${mfa}.`,
    "MFA policy checks target this user's exact IAM ARN and the root-path virtual MFA ARN named exactly after this user.",
  ];
  if (f.grant_observed !== undefined) {
    out.push(
      f.grant_observed === true
        ? "An administrative identity policy grant was observed."
        : "Whether this user has an administrative grant could not be established.",
    );
    if (!f.observed_active_keys)
      out.push("The available inventory could not establish whether the user has an active key.");
    let answered = false;
    for (const slot of [1, 2]) {
      const state = f[`access_key_${slot}_last_used_state`];
      if (state === "used" || state === "never") {
        answered = true;
        out.push(`Credential report slot ${slot}: ${state === "used" ? "use recorded" : "no use recorded"}.`);
      }
    }
    for (const [field, answer] of [
      ["keys_with_recorded_use", "use recorded"],
      ["keys_without_recorded_use", "no use recorded"],
    ] as const) {
      const count = f[field];
      if (typeof count === "number" && count > 0) {
        answered = true;
        out.push(`GetAccessKeyLastUsed: ${answer} for ${count} ${count === 1 ? "key" : "keys"}.`);
      }
    }
    if (!answered) out.push("Key usage could not be read.");
  }
  if (f.posture_boundary_unread === true) out.push("The permissions boundary could not be fully assessed.");
  if (f.posture_versions_unread === true) out.push("IAM policy versions could not be fully read.");
  if (f.posture_identity_unread === true) out.push("The IAM identity inventory or its reconciliation was incomplete.");
  if (f.posture_scp_unread === true) out.push("The applicable SCPs could not be fully assessed.");
  for (const [field, label] of [
    ["absent", "Long-term key with the MFA key absent"],
    ["false", "MFA explicitly false in the policy-only comparison"],
    ["true", "MFA explicitly true in the policy comparison"],
    ["admin_read", "Administrative IAM read with MFA"],
    ["iam_wide", "IAM-wide scope with MFA"],
  ] as const) {
    const status = f[`mfa_${field}`];
    if (status === "allowed" || status === "restricted" || status === "unknown")
      out.push(
        `${label} is ${status}${reason(f, `mfa_${field}_gap`, `mfa_${field}_layer`, `mfa_${field}_explicit_deny`)}.`,
      );
  }
  return out;
}

export const keyPostureCopy = (prOnly: (text: string) => string): Readonly<Record<string, CheckCopy>> => ({
  [`V-010::${ADMIN_KEY_MFA_TITLE}`]: {
    label: "administrative IAM access keys and multi-factor policy posture",
    what: "Warden compared self-managed multi-factor enrolment and IAM administration across observed identity, group, boundary and organization policies for the assessed IAM user.",
    why: "A long-term access key sends no multi-factor key, so a policy requiring multi-factor for administration can still leave enrolment open to that key.",
    fix: "Prefer federated or short-lived administrative access, retire unused long-term keys, and tighten self-managed enrolment, permissions boundaries and organization policies.",
    agent: prOnly(
      "Review the recorded IAM policies, boundary, SCP scope and key inventory. Propose least-privilege changes and a migration to short-lived administrative access. Keep the review read-only.",
    ),
  },
});
