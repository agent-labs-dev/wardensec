import type { Basis } from "../model/provenance.js";

// How sure Warden is of a finding, and the counts that keep another service's alerts apart from Warden's own: one
// label and one reason per kind, on rows, finding pages and every headline that counts critical and high.

export const BASIS_WORDS: Readonly<Record<Basis, { readonly label: string; readonly why: string }>> = Object.freeze({
  confirmed: { label: "Confirmed", why: "Warden read the evidence itself." },
  provider: {
    label: "Provider claim",
    why: "Another service's alert, graded by that service's score. Warden has not confirmed it.",
  },
  inferred: {
    label: "Inferred",
    why: "An input this finding needs was not read on the newest scan, so it is not re-checked. The scan evidence is incomplete. Check Coverage.",
  },
});

export const PROVENANCE_WORDS = Object.freeze({
  how_sure: "How sure",
  /** After a headline's critical and high: the provider alerts, counted apart; nothing when there are none. */
  provider_alerts: (n: number, critical: number, provider: string) =>
    n === 0
      ? ""
      : `Apart from these: ${n.toLocaleString("en-US")} ${provider} ${n === 1 ? "alert" : "alerts"} to triage${
          critical === 0 ? "" : `, ${critical.toLocaleString("en-US")} graded critical by ${provider}`
        }.`,
  found_by_warden: "found by Warden",
  /** Why this severity, for a grade copied from the provider's score. */
  provider_grade: (grade: string, provider: string, score: string, bands: string, activity: string | null) =>
    `${grade} because ${provider} scored it ${score}. Warden maps ${bands}. This is the provider's grade, not Warden's: ${
      activity === null
        ? "Warden did not lower it for age"
        : `Warden did not lower it for age; the activity last seen ${activity}`
    }.`,
  provider_bands: (bands: readonly { readonly from: number; readonly to: number | null; readonly grade: string }[]) =>
    bands
      .map((b) => `${b.to === null ? `${b.from} and above` : `${b.from} to below ${b.to}`} to ${b.grade}`)
      .join(" and "),
  grouped: (n: number, type: string) => `${n.toLocaleString("en-US")} ${n === 1 ? "alert" : "alerts"} of type ${type}`,
  /** Why this severity, for a grade a context input lowered (each rule's `lowered_by` fact). */
  lowered: "Lowered for context:",
  lowered_by: {
    non_production_tag: "the identity has limited permissions and its environment tag marks it as non-production.",
    no_interface_users: "no network interface, instance or database in the regional inventory uses this group.",
    no_regional_storage_references:
      "no regional volume or database references this key, though other uses remain unknown.",
    deploy_service_trust:
      "only a deployment service may assume this role, the shape of a deployment tool's default execution role.",
    dormant_by_design: "the identity is listed as kept idle by design in Settings.",
    declared_egress:
      "every source range its allowlist admits lies inside the outbound ranges you declared in Known good.",
  } as Readonly<Record<string, string>>,
});
