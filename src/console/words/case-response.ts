import { failureCopy } from "./failure-copy.js";
// the words the case page's response section and the defend orders page say, and the case page's own sentences.

export const CASE_RESPONSE_WORDS = Object.freeze({
  manual_action: "Contain manually",
  manual_steps:
    "Use the affected identities and workloads below. Revoke compromised credentials, end their sessions and isolate affected workloads using your incident procedure.",
  preparing_seen: (at: string) => `Preparing as of ${at}.`,
  preparing_link: "Check for the plan",

  tranche_held: "waits for one more check",
  expired_unsigned: (when: string) =>
    `This version expired unsigned at ${when}; nothing in it runs. The next version is built from the case as it is now.`,
  seal_lead: "One passkey signature over the whole plan. Your passkey page shows the same words and these six:",
  follow_line: (armed: boolean, contained: number, max: number) =>
    `${armed ? "On" : "Off"}: anything new this case's lineage makes is contained as it appears. ${contained} so far, up to ${max}.`,
  created_resources: "Resources created in this case",
  created_role: "Role from this creation record",
  created_user: "User from this creation record",
  creation_support: "Creation record for support",
  plan_resource: "Prepare one action for this resource",
  creation_case_unread: failureCopy`The current case evidence is incomplete. Refresh the case to prepare a plan.`,
  linked_head: "Linked by behavior, not included in the response",
  linked_none_yet: "An approver can add one once the response is prepared.",
  linked_always_held: "An approver can add one to the response; its steps always wait for one more check.",
  linked_ask:
    "Joined to this case only by how they behaved. Select the ones to contain too: the plan is built again with their steps, which always wait for one more check, and the words you sign name them.",
});

export const CASE_PLAN_REFUSED_WORDS: Readonly<Record<string, string>> = {
  creation_missing: "no verified CloudTrail creation record for this resource matched the case",
  creation_foreign: "the creation record came from outside the resource's account or Region",
  creation_unread: failureCopy`the verifier could not read the CloudTrail creation evidence. The event index is incomplete. Check the creation event in CloudTrail`,
  creation_changed: "the live identity no longer matches the resource in the creation record",
  not_allowed: "the action, target or time limit does not fit this resource",
  no_case: "the case version it named is not one the verifier holds; ask again from the case page",
  case_closed: "the case is no longer open",
  no_steps: "nothing in the case could be checked live and planned",
  over_caps: "the plan would pass the signed limits",
  unread: failureCopy`the verifier could not confirm the case record. Retry from the case page`,
};

/** Why no plan isolates a pod, and what is left to a person. The case's plan page and one action's say the same. */
export const POD_REFUSED_WORDS: Readonly<Record<string, string>> = Object.freeze({
  host_network: "The pod uses the host network, so no network policy can isolate it. Isolate its node instead.",
  policy_allows_pod:
    "Another network policy allows the pod's traffic, so Warden's quarantine policy would not isolate it. Isolate the pod yourself: change that policy, or isolate its node.",
  policies_unread: failureCopy`The list of the namespace's other network policies was refused, incomplete or in a form Warden does not know, so a quarantine may not hold. Check that Warden's Defend role can list network policies, and isolate the pod yourself.`,
  policy_undecided:
    "Another network policy selects pods by the value of Warden's quarantine label. That value does not exist until an isolation is signed, so the policy may still allow the pod's traffic. Isolate the pod yourself, or change that policy and ask again.",
  isolate_pod_yourself:
    "Warden could not confirm that a network policy would isolate the pod. If the pod is still running, isolate it yourself.",
});

export const DEFEND_ORDERS_WORDS = Object.freeze({
  backtest_note: (days: number) =>
    `A courtesy: what the scanner's findings of the last ${days} days would have done. The verifier re-proves every firing from AWS's own record.`,
  what_you_sign: "The order above, in the exact words the verifier reads.",
  uncarried: "These calls never reach this order: AWS's own agents make them constantly, so the forwarder drops them.",
});

/** The case page's own sentences: the clock, the counts, the lineage, reach and the records. */
export const CASE_PAGE_WORDS = Object.freeze({
  still_active: "Still active",
  key_deleted: "Deleted",
  crumb_label: "Case",
  severity_finding: "As severe as its most severe finding:",
  created_row: (parts: readonly string[]) => `Tracked beside the starting points: ${parts.join(" · ")}.`,
  // Said beside every count of a case's actors: a role or user is tracked only once it acts.
  not_counted: "A role or user they created that has made no call is on the timeline, not in this count.",
  // What a case's "of N" counts, in parts that add up to N.
  contained_of: (origins: number, originKey: boolean, made: number, tied = 0, others = 0) => {
    const one = origins === 1;
    const lead = one ? `the ${originKey ? "key" : "starting point"}` : `the ${origins} starting points`;
    const parts = [
      made === 0 ? "" : `${made} ${one ? "it" : "they"} made`,
      tied === 0 ? "" : `${tied} more AWS's records tie to ${one ? "it" : "them"}`,
      others === 0 ? "" : others === 1 ? "1 more a single action holds" : `${others} more that single actions hold`,
    ].filter((x) => x !== "");
    const last = parts.pop();
    return last === undefined ? lead : `${[lead, ...parts].join(", ")} and ${last}`;
  },
  controls: (n: number) => `${n} ${n === 1 ? "thing" : "things"} linked to the case`,
  caught_by_follow: (n: number) => `${n} caught by the follow clause after you signed`,
  // The banner: the signed plan's progress, then the contained moment.
  steps_confirmed: (n: number, of: number) => `${n} of ${of} confirmed by CloudTrail`,
  contained_after: (d: string) => `Contained ${d} after your signature.`,
  succeeded_since: (n: number) => `${n} of the attacker's calls have succeeded since.`,
  left_for_you: (n: number) =>
    n === 0 ? "Contained, nothing left for you" : `Contained, ${n} ${n === 1 ? "thing" : "things"} left for you`,
  // The response row's count: the attacker's things beside the plan's steps. What each extra step is sits behind Why?.
  count_row: (things: number, steps: number) => `${things} to contain · ${steps} ${steps === 1 ? "step" : "steps"}`,
  count_why: (extras: readonly string[], follow: number, newer: number): string =>
    [
      extras.length === 0
        ? ""
        : `${extras.length} ${extras.length === 1 ? "step is" : "steps are"} extra: ${extras.join("; ")}.`,
      follow === 0 ? "" : `${follow} more caught by the follow clause after you signed.`,
      newer === 0 ? "" : `${newer} appeared after the plan was drafted.`,
    ]
      .filter((x) => x !== "")
      .join(" "),
  extra_user_fence: (origin: boolean) =>
    origin ? "attach Warden's deny policy to the leaked user" : "attach Warden's deny policy to the user",
  extra_role_fence: (origin: boolean) =>
    origin ? "attach Warden's deny policy to the leaked role" : "attach Warden's deny policy to the role",
  extra_step: (n: number) => `a second step on the same thing (step ${n})`,
  // The case clock: four steps from the first call to contained, from the case's own records.
  clock_label: "Case clock",
  clock_first: "First call",
  clock_case: "Case opened",
  clock_signed: "You signed",
  clock_contained: "Contained",
  clock_after_sign: (d: string) => `${d} after the signature`,
  clock_blocked: (n: number) => `${n} attacker ${n === 1 ? "call" : "calls"} blocked since you signed.`,
  clock_source_records: "From the contain record Defend wrote for this plan.",
  clock_source_case: "From the case's timeline and the plan's own record.",
  // The lineage.
  lineage_note:
    "The leaked key at the top; each row is what the row above created. Contained ones have a dashed border and a check.",
  lineage_waves: "Each row is a wave: what the row above created.",
  wave_origin_key: "Leaked key",
  wave_origin: "Starting point",
  wave_1: "Created by it",
  wave_2: "Created by those",
  linked_band: "Linked by behavior, not in the response",
  created_by: "created by",
  list_label: "How it spread, wave by wave",
  // Reach and exposure.
  reach_details_partial: "Details (some access could not be checked)",
  can_read_unseen: "Can read; no read seen yet",
  can_read_unchecked: "Can read; Warden did not check object reads",
  can_use_unseen: "Can use; no use seen yet",
  reads_unchecked: "Warden did not check whether these actors read S3 objects.",
  bar_reads_unchecked: "could not tell whether files were read",
  nothing_exposed: "Nothing created or read in this case was found that needs rotating outside AWS.",
  // The records.
  spelled_out:
    "Text from the observed environment sits inside ‹ ›, with any hidden or look-alike character spelled out, so it can never pass for Warden's own words.",
  // How this was worked out.
  worked_heading: "How this was worked out",
  worked_facts: (n: number) => `${n} ${n === 1 ? "fact" : "facts"}, each tied to an AWS record.`,
  worked_refuted_none: "A second model from a different maker tried to disprove the explanation and found nothing.",
  worked_dropped: (n: number) =>
    n === 0 ? "No claim had to be dropped." : `${n} unproven ${n === 1 ? "claim was" : "claims were"} dropped.`,
  worked_technical: "Technical details",
  agent_turns: "Agent turns",
  models: "Models",
  second_opinion: "Second opinion",
  second_opinion_what:
    "A model from a different maker reads each claim the agent makes and tries to prove it wrong; code then checks every claim against the records it cites.",
  second_opinion_none:
    "No second opinion is set up, so no second model checked these sentences; code checked each against the records it cites.",
  second_opinion_unused:
    "A second opinion is set up but was not used for this case, so no second model checked these sentences; code checked each against the records it cites.",
  second_opinion_unknown:
    "No second opinion worked on this case, so no second model checked these sentences; code checked each against the records it cites.",
  claims_dropped: "Claims dropped",
  claims_dropped_why: "the agent's statements that code or the Second opinion could not confirm are never shown",
  by_code_title: "Fixed code; no model chooses this",
});
