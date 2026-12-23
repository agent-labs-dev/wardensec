import { LANES } from "../../authority/kernel/policykeys/model-target.js";
import type { GATE_DRIFT_PARAMS } from "../../gate/derived/index.js";
import { type ModelLaneParam, modelLaneParam, SIGNED_MODEL_FIELDS } from "../../model/scanner-route.js";
import { failureCopy } from "./failure-copy.js";

// Words Settings alone uses for two day-one truths: the banner when the install service set a setting back, and the
// Agents state beside the shared no-model words (src/model/agents-result.ts).

/** Each setting the install service keeps, in words; a name outside the list is named by its stack and parameter. */
export const DRIFT_PARAM_WORDS: Readonly<Record<(typeof GATE_DRIFT_PARAMS)[number], string>> = Object.freeze({
  "hubGlobal.ReconHubRegion": "the hub’s global management-read forwarder",
  "hub.ProxiedRegions": "the regions Warden's outbound proxy may reach",
  "hub.WorkloadEgressHosts": "the outside hosts Warden's workloads may reach",
  "hub.WebhookHosts": "the webhook hosts alerts may be sent to",
  "hub.FlowLogsSensor": "the network sensor",
  "hub.AlertTopicSubscriptions": "the e-mail addresses alerts go to",
  "hub.NoticeTopicSubscriptions": "the e-mail addresses notices go to",
  "hub.AgentModelArns": "the retired shared model grant",
  "hub.AgentRoutedModelArns": "the retired shared profile grant",
  ...(Object.fromEntries(
    LANES.flatMap((lane) =>
      SIGNED_MODEL_FIELDS.map((field) => [
        `hub.${modelLaneParam(lane, field)}`,
        "the signed investigation model route",
      ]),
    ),
  ) as Record<`hub.${ModelLaneParam}`, string>),
  "hub.AdvisoriesFetch": "how often Warden fetches advisories",
  "hub.SbomExport": "the software list export",
  "hub.SbomAdminAccount": "the account that starts the Inspector software list export",
  "org.MemberAccountFilter": "which member accounts are watched",
  "org.MemberAccounts": "the member accounts watched",
  "org.SbomExportAccount": "the account that starts the organisation's Inspector software list export",
  "gate.GenesisHash": "the install service's copy of the first signature",
  "hub.DefendEnabled": "whether the state bucket admits the Defend verifier",
  "hub.A17Readback": "the setup readback that turns Defend on",
});

export const DRIFT_WORDS = Object.freeze({
  one: "A setting of this install was changed outside Warden, and the install service set it back to what approvers signed:",
  many: "Settings of this install were changed outside Warden, and the install service set them back to what approvers signed:",
  held_one: "A setting of this install was changed outside Warden, and the install service has not set it back yet:",
  held_many: "Settings of this install were changed outside Warden, and the install service has not set them back yet:",
  held_until:
    "A change that moves nothing on its stack stands until the next update of that stack sets it back; any other is tried again on the next run.",
  when: "Set back on",
  found: "Found on",
  who: "CloudTrail records who made the change.",
  /** Before a setting outside the word list, named by its stack and parameter. */
  other: "the install setting",
});

/** How a model is granted, and the state while no run has said whether one is. */
export const GRANT_WORDS = Object.freeze({
  how: "To grant one, an approver signs Models the agents may use, below; the install service then grants those models on the hub, and the agents start at the next run.",
  how_link: "Models the agents may use",
  unknown_head: "Agents are allowed",
  unknown_line:
    "The policy allows the agents. No run has said yet whether the hub grants them a model; until one does, code alone decides every case.",
  unread_line:
    "The policy allows the agents. The console could not read the latest run's record, so it cannot say whether they ran. The agent record request failed. Review the latest run in Agents.",
  /** The head for each agents state a run can report other than on; the run's own sentence follows it. */
  state_heads: {
    rules_only: "Agents are off: rules only",
    tripped: "Agents are stopped",
    budget_reached: "Agents are paused for today",
    refuter_unavailable: failureCopy`Agents are on, unchecked`,
  },
});
