import type { CoverageProjection, FeatureSplit, PaceSummary } from "../src/console/__fixtures__/demo-reconcile.js";
import { INSTALLED_MODEL_CHOICE } from "../src/model/scanner-words.js";
import type { dataReaderTimes, recordingEvents } from "./demo-step-times.js";

// The recording's own facts, written beside the export as _demo/recording.json: how it was made, the fixture's
// schedule for each stage of the attack, what each capability it shows is on an installed scanner, and the
// reconciliation records tying every page of the export to one consistent fixture projection. The website states these
// from this file, never from its own words. Every number is the fixture's schedule on a fixed clock, so it is one
// deterministic replay, not a measurement of an install.

export const RECORDING_METHOD =
  "One deterministic replay of the recorded attack fixture on a fixed clock. Each time is the fixture's own schedule, not a measurement of an install.";

export interface ReconciledSuppression {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly severity: string;
  readonly state: string;
  readonly ledger_seq: number;
  readonly ledger_sha256: string;
  readonly signed_at: string;
  readonly expires: string;
  readonly owner: string;
  readonly reason: string;
}

export interface ReconciledPostureGrouping {
  readonly total_open: number;
  readonly grouped_open: number;
  readonly ungrouped_open: number;
  readonly stories: readonly {
    readonly story_id: string;
    readonly rank: number;
    readonly finding_ids: readonly string[];
  }[];
  readonly ungrouped_finding_ids: readonly string[];
}

export interface ReconciledDataReads extends ReturnType<typeof dataReaderTimes> {
  readonly bucket: string;
  readonly count: number;
  readonly outcome: "succeeded" | "did_not_occur";
  readonly severity_because_pre_read: string;
  readonly severity_because_post_read: string;
}

export interface ReconciledAgentCeilings {
  readonly day_usd: number;
  readonly attack_reserve_usd: number;
  readonly attack_ceiling_day_usd: number;
  readonly chat_day_usd: number;
  readonly hard_ceiling: string;
  readonly source: "data/site/agents.json";
}

export interface ReconciledCaseAndPlan {
  readonly case_id: string;
  readonly case_severity: string;
  readonly plan_state: string;
  readonly plan_sha256: string;
  readonly plan_id: string;
  readonly plan_class: string;
  readonly plan_steps: readonly { readonly n: number; readonly act: string; readonly class: string }[];
  readonly distinction: string;
}

export interface ReconciledEvidenceJoin {
  readonly case_id: string;
  readonly case_evidence_ids: readonly string[];
  readonly linked_findings: readonly {
    readonly finding_id: string;
    readonly rule_id: string;
    readonly title: string;
    readonly evidence_refs: readonly string[];
    readonly case_evidence_ids: readonly string[];
  }[];
}

export interface ReconciledHardenProposal {
  readonly proposal_id: string;
  readonly kind: string;
  readonly signable: boolean;
  readonly rule_id: string;
  readonly finding_ids: readonly string[];
  readonly evidence_refs: readonly string[];
  readonly resources: readonly string[];
}

export interface ReconciledHardenSplit {
  readonly total: number;
  readonly signable_count: number;
  readonly manual_count: number;
  readonly signable_ids: readonly string[];
  readonly manual_ids: readonly string[];
  readonly risks_link_text: string;
}

export interface ReconciledSignedPlan {
  readonly plan_id: string;
  readonly warrant_key: string;
  readonly created_utc: string | null;
  readonly expires_at_utc: string | null;
  readonly steps: readonly {
    readonly n: number;
    readonly act: string;
    readonly class: string;
    readonly target_ref: string;
    readonly target_kind: string;
    readonly time_box_s: number | null;
  }[];
}

export interface ReconciledFindingEvidence {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly evidence_refs: readonly string[];
  readonly stored_evidence_ids: readonly string[];
}

export interface ReconciledChatByTime {
  readonly kind: "data";
  readonly pre_read_s: number | null;
  readonly pre_read_utc: string | null;
  readonly pre_read_body_id: string;
  readonly post_read_s: number | null;
  readonly post_read_utc: string | null;
  readonly post_read_body_id: string;
  readonly distinct_bodies: boolean;
}

export interface ReconciledFindingHistory {
  readonly finding_id: string;
  readonly current_state: string;
  readonly first_seen: string;
  readonly history: readonly { readonly run_id: string; readonly started: string; readonly state: string }[];
}

export interface ReconciledEvidenceTimes {
  readonly evidence: readonly {
    readonly id: string;
    readonly at_s: number;
    readonly utc: string;
    readonly source: string;
    readonly name: string;
  }[];
  readonly max_claim_before_evidence_s: number | null;
}

export interface ReconciledCostRollup {
  readonly source: "recorded_inventory";
  readonly basis: string;
  readonly fixed_usd_month: number;
  readonly model_month_estimate_usd: number;
  readonly total_usd_month: number;
  readonly installed_ai_checks: string;
  readonly lines: readonly {
    readonly id: string;
    readonly item: string;
    readonly place: string;
    readonly usd_month: number | null;
    readonly basis: string;
  }[];
  readonly install_reference: {
    readonly basis: string;
    readonly eks_watch_usd: number;
    readonly eks_defend_usd: number;
    readonly ecs_watch_usd: number;
    readonly ecs_defend_usd: number;
  };
}

export interface ReconciledCaseLedger {
  readonly case_id: string;
  readonly plan_id: string | null;
  readonly plan_sha256: string | null;
  readonly ledger_counted: boolean;
  readonly authority_seqs: readonly number[];
  readonly defend_head_seq_signed: number | null;
  readonly signed_track_name: string;
}

export interface ReconciledApproverAndPractice {
  readonly genesis_utc: string | null;
  readonly posture_signed_on: string;
  readonly keepers: readonly {
    readonly name: string;
    readonly confirmed_utc: string | null;
    readonly key_class: string;
  }[];
  readonly practice_runs: readonly { readonly case_id: string; readonly at_utc: string | null }[];
  readonly all_practice_after_confirmation: boolean | null;
}

export interface ReconciledInventory {
  readonly accounts: readonly { readonly id: string; readonly alias: string }[];
  readonly regions: readonly string[];
  readonly clusters: readonly { readonly account: string; readonly region: string; readonly name: string }[];
  readonly resource_count: number;
}

export interface ReconciledAsOfRecord {
  readonly label: string;
  readonly as_of_utc: string;
  readonly record_id: string;
  readonly record_kind: string;
}

export interface RecordingReconciliation {
  readonly suppressions: readonly ReconciledSuppression[];
  readonly posture_grouping: ReconciledPostureGrouping;
  readonly data_reads: ReconciledDataReads;
  readonly agent_ceilings: ReconciledAgentCeilings;
  readonly coverage: CoverageProjection;
  readonly case_and_plan: ReconciledCaseAndPlan;
  readonly evidence_join: ReconciledEvidenceJoin;
  readonly harden_proposals: readonly ReconciledHardenProposal[];
  readonly harden_split: ReconciledHardenSplit;
  readonly signed_plans: readonly ReconciledSignedPlan[];
  readonly finding_evidence_sample: readonly ReconciledFindingEvidence[];
  readonly chat_by_evidence_time: ReconciledChatByTime;
  readonly finding_history_sample: readonly ReconciledFindingHistory[];
  readonly evidence_times: ReconciledEvidenceTimes;
  readonly cost_rollup: ReconciledCostRollup;
  readonly case_ledger_shared: ReconciledCaseLedger;
  readonly approver_and_practice: ReconciledApproverAndPractice;
  readonly inventory: ReconciledInventory;
  readonly feature_counts: FeatureSplit;
  readonly as_of_records: readonly ReconciledAsOfRecord[];
  readonly pace: PaceSummary & { readonly at_entry: PaceSummary };
}

export interface RecordingInputs {
  /** The recording's zero: the fixture clock's start. */
  readonly now: Date;
  readonly stepS: number;
  readonly maxS: number;
  readonly events: ReturnType<typeof recordingEvents>;
  readonly reconciliation?: RecordingReconciliation;
}

export interface RecordingStage {
  readonly id: "first_call" | "lane_handoff" | "case_open" | "plan_ready";
  readonly at_s: number | null;
  readonly utc: string | null;
  readonly says: string;
}

export interface Capability {
  readonly id: "model_answers" | "model_roles";
  readonly shown_on: readonly string[];
  readonly installed: "not_available" | "signed_choice";
  readonly says: string;
}

/** The capabilities the recording shows that an installed scanner of this release does not have, and where. */
export const DEMO_CAPABILITIES: readonly Capability[] = [
  {
    id: "model_answers",
    shown_on: ["/chat"],
    installed: "not_available",
    says: "Installed chat answers record questions without a model.",
  },
  { id: "model_roles", shown_on: ["/agents", "/cases"], installed: "signed_choice", says: INSTALLED_MODEL_CHOICE },
];

export function recordingFacts(i: RecordingInputs) {
  const seconds = (from: string | null, to: string | null): number | null =>
    from === null || to === null ? null : (Date.parse(to) - Date.parse(from)) / 1000;
  const e = i.events;
  const stage = (id: RecordingStage["id"], utc: string | null, says: string): RecordingStage => ({
    id,
    at_s: seconds(i.now.toISOString(), utc),
    utc: utc === null ? null : new Date(utc).toISOString(),
    says: utc === null ? "This step did not occur." : says,
  });
  const stages = [
    stage("first_call", e.firstCall, "The leaked key's first call, as AWS logged it."),
    stage("lane_handoff", e.laneHandoff, "The event lane hands that call on for triage."),
    stage("case_open", e.caseOpen, "The case opens."),
    stage("plan_ready", e.planReady, "The response plan is ready to sign."),
  ];
  return {
    method: RECORDING_METHOD,
    samples: 1,
    deterministic: true,
    scenario: "attack",
    clock_start_utc: i.now.toISOString(),
    frame_step_s: i.stepS,
    max_s: i.maxS,
    stages,
    intervals_s: {
      first_call_to_lane_handoff: seconds(e.firstCall, e.laneHandoff),
      first_call_to_case_open: seconds(e.firstCall, e.caseOpen),
      first_call_to_plan_ready: seconds(e.firstCall, e.planReady),
      signature_to_first_step: seconds(e.signed, e.firstStep),
      between_steps: seconds(e.firstStep, e.secondStep),
    },
    unobserved_events: Object.entries(e).flatMap(([name, time]) => (time === null ? [name] : [])),
    // The replay signs at moments it chooses; how long a person takes to sign is not in the recording.
    signature_wait: "not_measured",
    capabilities: DEMO_CAPABILITIES,
    ...(i.reconciliation === undefined ? {} : { reconciliation: i.reconciliation }),
  };
}
