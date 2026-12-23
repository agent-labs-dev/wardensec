import { LANES } from "../../authority/kernel/policykeys/model-target.js";
import { modelLaneParam, SIGNED_MODEL_FIELDS } from "../../model/scanner-route.js";
import type { Deriver } from "../effective.js";
import { MEMBER_TARGETS } from "./accounts.js";
import { ADVISORIES_FETCH, SBOM_EXPORT } from "./advisories.js";
import { AGENT_MODELS } from "./agents.js";
import { CLUSTER_ACCESS } from "./clusters.js";
import { EGRESS, PROXIED_REGIONS } from "./egress.js";
import { FLOWLOGS } from "./flowlogs.js";
import { GENESIS_HASH } from "./genesis.js";
import { SUBSCRIPTIONS } from "./subscriptions.js";

// The derivers the install gate runs, one file per family: the regions and egress, the flow-log stack and the topic
// subscriptions, the StackSet targets and the access entries, the agents' two model lists, the gate stack's GenesisHash.
// Defend's member targets (defend-targets.ts) are not a stack parameter: effective.ts computes them beside these.
export const DERIVERS: readonly Deriver[] = Object.freeze([
  PROXIED_REGIONS,
  EGRESS,
  FLOWLOGS,
  SUBSCRIPTIONS,
  AGENT_MODELS,
  ADVISORIES_FETCH,
  SBOM_EXPORT,
  MEMBER_TARGETS,
  CLUSTER_ACCESS,
  // the gate stack's GenesisHash, once a genesis exists.
  GENESIS_HASH,
]);

/**
 * Every `<stack>.<Parameter>` a deriver sets, in the hub template's own names: the closed label set a reconcile's
 * drift is counted and logged under. A drift naming anything else is logged as `other`.
 */
export const GATE_DRIFT_PARAMS = Object.freeze([
  "hub.ProxiedRegions",
  "hubGlobal.ReconHubRegion",
  "hub.WorkloadEgressHosts",
  "hub.WebhookHosts",
  "hub.FlowLogsSensor",
  "hub.AlertTopicSubscriptions",
  "hub.NoticeTopicSubscriptions",
  "hub.AgentModelArns",
  "hub.AgentRoutedModelArns",
  ...LANES.flatMap((lane) => SIGNED_MODEL_FIELDS.map((field) => `hub.${modelLaneParam(lane, field)}` as const)),
  "hub.AdvisoriesFetch",
  "hub.SbomExport",
  "hub.SbomAdminAccount",
  "org.MemberAccountFilter",
  "org.MemberAccounts",
  "org.SbomExportAccount",
  "gate.GenesisHash",
  // Effective.ts derives it beside the derivers, from the one Defend reading.
  "hub.DefendEnabled",
  // effective.ts keeps the A17 readback the readback op recorded.
  "hub.A17Readback",
] as const);

/** The genesis seals' labels (install-params.ts GENESIS_SEALS): a GATE_SEAL_DRIFT is logged under its own. */
export const GATE_SEAL_PARAMS = Object.freeze([
  "hub.GenesisCommitment",
  "hub.AuthorityGeneration",
  "edge.FirstOperatorEmail",
  "base.BootstrapPrincipalArn",
] as const);
