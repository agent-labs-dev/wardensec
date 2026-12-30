import { type CAVEAT_WORDS, MANAGED_TARGET_WORDS } from "../../defend/words.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// The words of the managed standing orders in the console (Settings › Defend › Standing orders, the template page and
// its review). Each sentence says what an order does and nothing about what it might stop. No sentence here, or on a
// page that shows these, says that Warden stops anyone: a person reads the trigger, the action, what is never touched,
// the limits, the time box, the end and how to cancel, and signs exactly that.
//
// A template's own sentence (src/standing/templates/*.json) is its trigger in one sentence; it is shown as it is.
// The words below are the console's: the form's labels, the choices, the lines each field of the signed order has, and
// how the page says a cancel works.

import type { TemplateBinder } from "../../verifier/standing/template-binders.js";

/** The binders a template names, as the target a person reads. */
export const BINDER_WORDS: Readonly<Record<TemplateBinder, string>> = Object.freeze({
  "event.created_key": "The new access key that call made, if nothing has used it yet.",
  "event.created_user": "The new user that call made, if nothing has used it yet.",
  "event.created_role": "The new role that call made, if nothing has used it yet.",
  "event.created_login_profile":
    "The user a console password was set on, only if the same caller made that user within the last 15 minutes.",
  "event.named_user":
    "The user the call was made on, only if the same caller made that user within the last 15 minutes.",
  "event.named_role":
    "The role the call was made on, only if the same caller made that role within the last 15 minutes.",
  "caller.access_key": "The access key the caller used, only if this order lists that caller.",
  "caller.user": "The user that made the call, only if this order lists that caller.",
  "caller.role": "The role that made the call, only if this order lists that caller.",
});

export const ORDERS_TEMPLATES_WORDS = Object.freeze({
  title: "Managed standing orders",
  lede: MANAGED_TARGET_WORDS,
  none: "No templates are available for new orders in this release.",
  choose: "Review and sign",
  unreadable: readFailures.order("incomplete"),
  rehearses: (hours: number) => `Rehearses for ${hours} hours.`,
  can_act_at_once: "Can act at once, without a rehearsal.",
  needs_critical: "Needs the larger approval of a critical action.",
  back: "Back to standing orders",
  page_link: "Choose a template",
  no_such: "New orders cannot use this template in this release. Choose one of the listed managed templates instead.",
  no_such_title: "No such template",
  review_unavailable: failureCopy`The console could not draft this order, so there is nothing to review or sign from here.`,
});

export const sharedOrderLimit = (perHour: number): string =>
  `By default, all standing orders share ${perHour} activations an hour. Matches past the shared limit are held for a person. Approvers can change the shared limit in Defend settings.`;

export const ORDERS_PAGE_WORDS = Object.freeze({
  templates: "Managed templates",
});

export const TEMPLATE_CAVEATS: Partial<Record<keyof typeof CAVEAT_WORDS, string>> = {
  workload_sessions_fail: "If workloads use the target, their calls can fail while the action lasts.",
  asg_replacement_launched: "If an Auto Scaling group replaces the instance, it launches another one.",
  node_may_be_reclaimed: "If a node manager reclaims an isolated instance, it can replace it.",
  pods_will_be_rescheduled: "If the node goes NotReady, its pods can be rescheduled elsewhere.",
  kubernetes_access_persists: "If the principal already has cluster access, this action leaves it in place.",
  configmap_auth_enabled:
    "If the cluster admits users through the aws-auth map, this action leaves that access in place.",
  derived_sessions_persist: "If sessions already exist for the principal, this action leaves them open.",
  iac_reconciler_may_revert: "If a controller manages the target, it can undo the action.",
  counter_unsupported: "If the passkey has no signature counter, Warden cannot detect a copy from that counter.",
  cluster_audit_off: "If cluster audit logging is off, it cannot confirm the change.",
  role_used_last_hour: "If the principal was used recently, the action can affect active work.",
  quota_near: "If the principal is near its attached-policy limit, the plan can use a boundary.",
  enforcement_unproven: "If the cluster does not enforce network policies, isolation can fail.",
};

export const ORDER_REVIEW_WORDS = Object.freeze({
  heading: (title: string, version: number) => `${title}, version ${version}`,
  from_release: (release: string) =>
    `From release ${release}. The order names this exact template, and Defend acts only on a copy of it with the same digest.`,
  trigger: "When it acts",
  action: "What it does, and its undo",
  action_line: (name: string, does: string) => `${name}: ${does}`,
  undo_line: (undo: string) => `Undo: ${undo}`,
  caveats: "What it can do to legitimate work",
  unstopped: "What it does not stop",
  caveats_unbound:
    "These effects depend on the target and its configuration. This review has no target-specific impact evidence.",
  box: (hours: string) =>
    `Each action ends by itself after ${hours}. Before then, an approver can undo it with a signed undo.`,
  never: "What it never targets",
  never_lines: Object.freeze({
    crown:
      "Accounts marked as holding crown jewels, accounts with protected resources and the organization's management account. Matches wait for a person when the inventory or organization status is unconfirmed.",
    crown_management:
      "This is your organization's management account. Matches here and in accounts with crown jewels wait for a person.",
    crown_member:
      "This is a member account. Matches in the management account or accounts with crown jewels wait for a person.",
    crown_standalone: "This account is standalone. Matches in accounts with crown jewels wait for a person.",
    protected:
      "Every identity Defend protects (Settings › Defend › Limits), and every identity on this order's own protected list.",
    only_listed: "Anything this template does not name above.",
    own_calls: "Calls that Warden's own roles make.",
    reserved:
      "Warden's own roles, and the roles AWS reserves for itself and for Identity Center sign-ins: Defend can never act on them, so a match there waits for a person.",
    fresh: (minutes: number) =>
      `A key, user or role the caller did not create in the last ${minutes} minutes, or one that has already been used.`,
    unlisted: "A caller this order does not list: a match waits for a person and nothing is changed.",
  }),
  never_callers: "Callers that never set it off",
  never_paths: "Paths it never acts on",
  never_protected: "Also protected for this order",
  none_listed: "None.",
  caps: "Limits",
  caps_line: (perHour: number, perActivation: number, live: number) =>
    `At most ${perHour} activations an hour, ${perActivation} targets in one activation, and ${live} actions in force at once. A match past a limit waits for a person; nothing is dropped.`,
  ceilings: (perHour: number, perActivation: number, live: number, hours: string) =>
    `The template allows at most ${perHour} an hour, ${perActivation} targets, ${live} in force at once and ${hours} for an action.`,
  rehearsal: "Rehearsal",
  rehearsal_none: "None. Defend can act as soon as the order takes effect.",
  rehearsal_on: (until: string) =>
    `It records what it would have done, and does nothing, until ${until}. After an approver signs the report, Defend can act within the signed limits.`,
  rehearsal_from_signing: "The rehearsal runs from the moment you sign, during the order's own waiting period.",
  back: "What it would have done lately",
  back_none:
    "A live rehearsal will show it: the rehearsal report lists each event and each target, and changes nothing.",
  back_no_rehearsal: "Not measured. This order has no rehearsal.",
  back_days: (days: number) => `Over the ${days} days of records Warden holds, this order would have acted on:`,
  back_nothing: "nothing.",
  back_would_act: "would have acted",
  back_would_wait: "would have waited for a person",
  ends: "Ends",
  ends_line: (when: string) => `It ends at ${when}. It is never renewed on its own: a new order needs a new signature.`,
  scope: "Where it acts",
  scope_line: (accounts: string, regions: string) =>
    `Accounts ${accounts}, in ${regions}. Defend's own scope narrows this again.`,
  origin: "Callers it may stop",
  origin_never: "None. A caller that sets it off is never acted on, so a match waits for a person.",
  origin_listed: "Only the identities listed here:",
  cancel: "Cancel",
  cancel_lines: Object.freeze([
    "Cancel stops the order from starting anything new within a minute.",
    "What it already did stays until each action's time is up, or until an approver signs an undo.",
    "With two or more approvers, a cancel lapses after 60 minutes unless a second approver signs it too.",
    "With one approver, a cancel becomes final after its own 60-minute wait.",
    "Another approver can bring the order back within 24 hours of a cancel.",
    "Pausing Defend stops every order within a minute, and turning Defend off ends them all.",
  ]),
  signed: "Exactly what you sign",
  signed_lede:
    "These are the fields of the record your passkey signs, in the order the signed record holds them. The signing page shows the same fields again.",
  ledger_for: (hex: string) => `Signing this record: ${hex}`,
});

/** The label of each field of the signed order, by its name in the body. */
export const SIGNED_FIELD_WORDS: Readonly<Record<string, string>> = Object.freeze({
  subtype: "Kind of order",
  template: "Template (id, version, digest, release)",
  scope: "Accounts and regions",
  exclude: "Callers and paths it never acts on",
  protect: "Also protected for this order",
  origin: "Callers it may stop",
  caps: "Limits (an hour, an activation, in force at once)",
  class: "Class",
  box_s: "Each action lasts (seconds)",
  undo: "Undo",
  not_before: "Earliest start",
  rehearse_until: "Rehearses until",
  expires: "Ends",
});

/** The words of the values a signed field can only take from a closed list. */
export const SIGNED_VALUE_WORDS = Object.freeze({
  subtype: Object.freeze({ managed: "Managed template" }),
  origin: Object.freeze({ never: "Never" }),
  class: Object.freeze({ standard: "Standard", critical: "Critical" }),
  undo: Object.freeze({ box_end: "When its time is up, or by a signed undo" }),
});

export const ORDER_FORM_WORDS = Object.freeze({
  submit: "Review the order",
  why: "Why you are signing it, in a sentence",
  lede: "Choose the limits for this order. Review the exact record on the next page.",
  viewer: "Only an approver can sign an order. You can read exactly what it would do below.",
  rehearse_legend: "Before it acts",
  rehearse_first_label: "Rehearse first (recommended)",
  rehearse_first:
    "For 24 hours it only records what it would have done, and does nothing. After an approver signs the report, Defend can act within the signed limits.",
  rehearse_now_label: "Act at once",
  rehearse_now:
    "No rehearsal. Defend acts on the first match as soon as the order takes effect, within the limits below.",
  rehearse_fixed:
    "It records what it would have done, and does nothing, for at least 24 hours. After an approver signs the report, Defend can act within the signed limits.",
  regions: "Regions (one per line)",
  per_hour: (max: number) => `Most activations an hour (1 to ${max})`,
  per_activation: (max: number) => `Most targets in one activation (1 to ${max})`,
  live: (max: number) => `Most actions in force at once (1 to ${max})`,
  box_hours: (max: number) => `Each action lasts (hours, 1 to ${max})`,
  days: "Days until the order ends (2 to 30)",
  exclude: "Callers that never set it off (one principal ARN per line)",
  exclude_paths: "Paths it never acts on (one IAM path per line, such as /deploy/)",
  protect: "Identities it never acts on (one unique id per line)",
  may_contain:
    "Callers it may stop (an ARN and its unique id per line). Leave empty and it never stops a caller: a match waits for a person.",
  origin_note:
    "Only listed callers can be stopped. Warden checks both the ARN and unique ID. If a workload uses the caller or the latest inventory is incomplete, the match waits for a person.",
});

/** Why the console would not draft a managed order, in words (console/authority/managed-order-form.ts). */
export const MANAGED_FORM_WORDS = Object.freeze({
  bad_template:
    "The submitted order does not match a template and its limits in this release. Choose a listed template in Defend.",
  over_ceiling: "A limit is above what the template allows. Lower it to the ceiling shown beside it.",
  no_release: "This console does not know which release it runs, so it cannot name the template's release.",
});

export const ORDER_ACTIVITY_WORDS = Object.freeze({
  never_started: (n: number) => `${n} ${n === 1 ? "action" : "actions"} never started.`,
  applying: (n: number) => `${n} ${n === 1 ? "action awaits" : "actions await"} verification.`,
  failed: (n: number) => failureCopy`${n} ${n === 1 ? "action" : "actions"} failed before the effect was verified.`,
  acted: (n: number) => (n === 1 ? "Acted once." : `Acted ${n} times.`),
  held: (n: number) => (n === 1 ? "1 match waited for a person." : `${n} matches waited for a person.`),
  would: (n: number) => (n === 1 ? "1 match recorded in rehearsal." : `${n} matches recorded in rehearsal.`),
  none: "Nothing yet.",
  partial: "Older entries were not counted.",
  unread: failureCopy`Its activity could not be read. The action history is incomplete. Check Defend and Ledger.`,
  open: "Open its activity",
});

export const MANAGED_ORDER_WORDS = Object.freeze({
  cancel: "Cancel",
  watches: "Acts on matches at any hour, inside its limits.",
  limits: (perHour: number, perActivation: number, live: number) =>
    `Up to ${perHour} an hour, ${perActivation} targets each, ${live} in force at once.`,
  live_title: "Live orders",
  cancel_lede:
    "Cancel stops new activations within a minute. What the order already did stays until each action's time is up or an approver signs an undo. With two or more approvers a cancel lapses after 60 minutes unless a second approver signs it; with one approver it becomes final after its own 60-minute wait. Another approver can bring the order back within 24 hours.",
});

/**
 * A template's sentence as a screen shows it. The sentence is the template's own, under its digest, and is written for
 * the release's other readers too; the screens' plain words replace the one coined word it may carry ("fence", which a
 * screen says as "cut off"). Nothing else is changed, and a test holds every bundled sentence plain after this.
 */
export function templateSentence(sentence: string): string {
  return sentence.replace(/\bfence\b/g, "cut off");
}
