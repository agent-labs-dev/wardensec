import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  DEMO_ACCOUNTS,
  DEMO_CLUSTERS,
  DEMO_POSTURE_FACTS,
  DEMO_SETUP_PARAMS,
  demoContainRead,
  demoDefendRecord,
} from "../src/console/__fixtures__/demo-install.js";
import {
  demoCostBasis,
  demoCoverageProjection,
  demoFeatureSplit,
  demoPaceOfEvidence,
} from "../src/console/__fixtures__/demo-reconcile.js";
import type { SignedLocalSuppression } from "../src/console/__fixtures__/local-authority.js";
import type { DemoScenario } from "../src/console/__fixtures__/scenarios.js";
import type { Harness } from "../src/console/__fixtures__/signing.js";
import { resolveTargetRef } from "../src/console/demo/signer.js";
import type { LiveSnapshot, Sentence } from "../src/console/model/cases.js";
import { homeCosts } from "../src/console/pages/insights.js";
import { TOP_STORIES } from "../src/console/pages/posture.js";
import { risksLinkWords, SIGNABLE_KINDS } from "../src/console/words/harden.js";
import { parseInventory } from "../src/footprint/record.js";
import type { Eid, RunId } from "../src/model/primitives.js";
import type { DashboardInput } from "../src/render/dashboard-types.js";
import { OPEN_STATES } from "../src/run/digest.js";
import type { Ledger } from "../src/testing/authority-ledger.js";
import type {
  ReconciledAsOfRecord,
  ReconciledFindingEvidence,
  ReconciledFindingHistory,
  ReconciledSignedPlan,
  RecordingReconciliation,
} from "./demo-recording.js";
import { authorityTimes, chatFrameAt, dataReadEvent, dataReaderTimes } from "./demo-step-times.js";
import { whereItLivesFile } from "./release/where-it-lives.js";

export interface BuildReconciliationInput {
  readonly root: string;
  readonly now: Date;
  readonly board: DashboardInput;
  readonly suppressions: readonly SignedLocalSuppression[];
  readonly ledger: Ledger;
  readonly harness: Harness;
  readonly scenario: DemoScenario;
  readonly mainKeys: readonly number[];
  readonly preReadS: number;
  readonly postReadS: number;
  readonly preReadSnap: LiveSnapshot;
  readonly postReadSnap: LiveSnapshot;
  readonly earlySignedSnap: LiveSnapshot | null;
  readonly earlySignedTrackName: string;
  readonly chatMain: {
    readonly keys: readonly number[];
    readonly frames: readonly Record<string, Record<string, string>>[];
  };
  readonly warrants: Readonly<Record<string, string>>;
  readonly warrantJsonByKey: ReadonlyMap<string, string>;
  readonly ledgerCounted: boolean;
  readonly snapshotAt: (t: number) => Promise<LiveSnapshot>;
}

const sentenceText = (s: Sentence): string => s.map((part) => (typeof part === "string" ? part : part.estate)).join("");

export function caseLinks(
  f: { fid: string; evidence: readonly string[] },
  records: LiveSnapshot["cases"][number]["evidence"],
): string[] {
  const ids = records
    .filter(
      (r) =>
        r.source === "finding" &&
        r.fields.some((field) => field.field === "finding" && field.value.estate === f.fid) &&
        r.fields.some((field) => field.field === "record" && f.evidence.includes(field.value.estate)),
    )
    .map((r) => r.id);
  if (!ids.length) throw new Error(`Finding ${f.fid} has no mapped case evidence`);
  return ids;
}

export async function buildRecordingReconciliation(i: BuildReconciliationInput): Promise<RecordingReconciliation> {
  const { board, now, preReadSnap, postReadSnap, earlySignedSnap } = i;
  const atUtc = (s: number) => new Date(now.getTime() + s * 1000).toISOString();
  const byFid = new Map(board.findings.map((f) => [f.fid, f] as const));
  const suppByFid = new Map(i.suppressions.map((s) => [s.finding_id, s] as const));

  // Joined suppressed findings and their signed ledger records.
  const suppressions = board.findings
    .filter((f) => f.state === "SUPPRESSED")
    .map((f) => {
      const s = suppByFid.get(f.fid);
      if (s === undefined) throw new Error(`suppressed finding ${f.fid} has no signed ledger suppression`);
      return {
        finding_id: f.fid,
        rule_id: f.rule_id,
        severity: f.severity,
        state: f.state,
        ledger_seq: s.seq,
        ledger_sha256: s.sha256,
        signed_at: s.signed_at,
        expires: s.expires,
        owner: s.owner,
        reason: f.suppression?.note ?? s.reason,
      };
    });

  // Grouped vs ungrouped open findings on Risks / Findings.
  const topStories = [...postReadSnap.posture]
    .sort((a, b) => a.rank - b.rank || a.story_id.localeCompare(b.story_id))
    .slice(0, TOP_STORIES);
  const groupedSet = new Set(topStories.flatMap((s) => s.finding_ids));
  const openRows = board.findings.filter((f) => OPEN_STATES.has(f.state));
  const ungroupedIds = openRows.filter((f) => !groupedSet.has(f.fid)).map((f) => f.fid);
  const postureGrouping = {
    total_open: openRows.length,
    grouped_open: openRows.length - ungroupedIds.length,
    ungrouped_open: ungroupedIds.length,
    stories: topStories.map((s) => ({ story_id: s.story_id, rank: s.rank, finding_ids: [...s.finding_ids] })),
    ungrouped_finding_ids: ungroupedIds,
  };

  // Case reads with event/receipt times alongside early-sign hold time.
  const preCase = preReadSnap.cases[0];
  const postCase = postReadSnap.cases[0];
  if (preCase === undefined || postCase === undefined) {
    throw new Error("expected an active attack case for reconciliation");
  }
  const readEv = dataReadEvent(postCase);
  const dataReads = {
    bucket: "prod-customer-exports",
    count: readEv === undefined ? 0 : 38,
    outcome: readEv === undefined ? ("did_not_occur" as const) : ("succeeded" as const),
    ...dataReaderTimes(postCase, earlySignedSnap),
    severity_because_pre_read: sentenceText(preCase.severity.because),
    severity_because_post_read: sentenceText(postCase.severity.because),
  };

  // Agent ceilings reconciled with data/site/agents.json.
  const siteAgents = JSON.parse(readFileSync(join(i.root, "data/site/agents.json"), "utf8")) as {
    offline: {
      costs: {
        agents: { day_usd: number; attack_reserve_usd: number; chat_day_usd: number; hard_ceiling: string };
      };
    };
  };
  const agentCosts = siteAgents.offline.costs.agents;
  const agentCeilings = {
    day_usd: agentCosts.day_usd,
    attack_reserve_usd: agentCosts.attack_reserve_usd,
    attack_ceiling_day_usd: agentCosts.day_usd + agentCosts.attack_reserve_usd,
    chat_day_usd: agentCosts.chat_day_usd,
    hard_ceiling: agentCosts.hard_ceiling,
    source: "data/site/agents.json" as const,
  };

  // One coverage and suppression projection across every page.
  const coverage = demoCoverageProjection(board, postReadSnap.features, suppressions.length);

  // Case severity beside plan class.
  const containPlan = postReadSnap.plans.find((p) => p.plan_id === postCase.response.contain_plan_id);
  if (containPlan === undefined) throw new Error("expected containment plan on the post-read attack frame");
  const planClass = containPlan.plan.class;
  const caseAndPlan = {
    case_id: postCase.case_id,
    case_severity: postCase.severity.word,
    plan_id: containPlan.plan_id,
    plan_state: containPlan.execution.state,
    plan_sha256: containPlan.plan_sha256,
    plan_class: planClass,
    plan_steps: containPlan.plan.steps.map((s) => ({ n: s.n, act: s.act, class: s.class })),
    distinction:
      "Case severity rates the active incident; plan class rates the blast radius and authority tier of each signed response step.",
  };

  // Rule and finding IDs joined to case evidence IDs.
  const caseEvIds = postCase.evidence.map((e) => e.id);
  const linkedFindings = postCase.findings.map((id) => {
    const f = byFid.get(id);
    if (!f) throw new Error(`Case finding ${id} is missing from the board`);
    return {
      finding_id: id,
      rule_id: f.rule_id,
      title: f.title,
      evidence_refs: [...f.evidence],
      case_evidence_ids: caseLinks(f, postCase.evidence),
    };
  });
  const evidenceJoin = {
    case_id: postCase.case_id,
    case_evidence_ids: caseEvIds,
    linked_findings: linkedFindings,
  };

  // Harden proposals joined to board findings/evidence + signable vs manual split.
  const hardenRows = postReadSnap.harden ?? [];
  const hardenProposals = hardenRows.map((h) => {
    const rows = h.findings.map((fid) => byFid.get(fid)).filter((x): x is NonNullable<typeof x> => x !== undefined);
    return {
      proposal_id: h.id,
      kind: h.kind,
      signable: SIGNABLE_KINDS.has(h.kind),
      rule_id: h.rule ?? rows[0]?.rule_id ?? "",
      finding_ids: [...h.findings],
      evidence_refs: [...new Set(rows.flatMap((r) => r.evidence))],
      resources: [...new Set(rows.flatMap((r) => r.resources.map((res) => res.name ?? res.handle)))],
    };
  });
  const signableIds = hardenProposals.filter((h) => h.signable).map((h) => h.proposal_id);
  const manualIds = hardenProposals.filter((h) => !h.signable).map((h) => h.proposal_id);
  const hardenSplit = {
    total: hardenProposals.length,
    signable_count: signableIds.length,
    manual_count: manualIds.length,
    signable_ids: signableIds,
    manual_ids: manualIds,
    risks_link_text: risksLinkWords(hardenRows.map((h) => h.kind)),
  };

  // Signed plan targets and absolute UTC timestamps resolved from exported warrants.
  const signedPlans: ReconciledSignedPlan[] = [];
  for (const [planId, warrantKey] of Object.entries(i.warrants)) {
    const raw = i.warrantJsonByKey.get(warrantKey);
    if (raw === undefined) throw new Error(`Plan ${planId} has no exported warrant.`);
    const parsed = JSON.parse(raw) as { exact?: string } | null;
    if (typeof parsed?.exact !== "string") throw new Error(`Plan ${planId} has no exact warrant record.`);
    const exact = JSON.parse(parsed.exact) as {
      plan_id?: string;
      created?: string;
      expires_at?: string;
      steps?: { n: number; act: string; class: string; target?: unknown; time_box_s?: number }[];
    };
    if (exact.plan_id !== planId || !Array.isArray(exact.steps)) {
      throw new Error(`The exact warrant does not describe plan ${planId}.`);
    }
    signedPlans.push({
      plan_id: planId,
      warrant_key: warrantKey,
      created_utc: exact.created ?? null,
      expires_at_utc: exact.expires_at ?? null,
      steps: exact.steps.map((st) => {
        const resolved = resolveTargetRef(st.target);
        return {
          n: st.n,
          act: st.act,
          class: st.class,
          target_ref: resolved.ref,
          target_kind: resolved.kind,
          time_box_s: st.time_box_s ?? null,
        };
      }),
    });
  }

  // Finding evidence cards backed by stored evidence records.
  const sampleFids = [
    ...new Set([
      ...topStories.flatMap((s) => s.finding_ids.slice(0, 1)),
      ...hardenProposals.flatMap((h) => h.finding_ids.slice(0, 1)),
      ...suppressions.slice(0, 2).map((s) => s.finding_id),
    ]),
  ];
  const latestRunId = board.run.run_id as RunId;
  const findingEvidenceSample: ReconciledFindingEvidence[] = [];
  for (const fid of sampleFids) {
    const row = byFid.get(fid);
    if (row === undefined) continue;
    const refs = [...row.evidence];
    const stored: string[] = [];
    for (const ref of refs) {
      const rec = await i.harness.state.getEvidence(latestRunId, ref as Eid);
      if (rec !== null) stored.push(rec.eid);
    }
    findingEvidenceSample.push({
      finding_id: fid,
      rule_id: row.rule_id,
      evidence_refs: refs,
      stored_evidence_ids: stored,
    });
  }

  // Chat responses keyed by evidence time (pre-read vs post-read).
  const preFrame = chatFrameAt(i.chatMain, i.preReadS);
  const postFrame = readEv === undefined ? null : chatFrameAt(i.chatMain, i.postReadS);
  const chatByEvidenceTime = {
    kind: "data" as const,
    pre_read_s: preFrame?.at ?? null,
    pre_read_utc: preFrame === null ? null : atUtc(preFrame.at),
    pre_read_body_id: preFrame?.body ?? "",
    post_read_s: postFrame?.at ?? null,
    post_read_utc: postFrame === null ? null : atUtc(postFrame.at),
    post_read_body_id: postFrame?.body ?? "",
    distinct_bodies: preFrame !== null && postFrame !== null && preFrame.body !== postFrame.body,
  };

  // Finding state history sample across states, read directly from stored run boards.
  const wantedStates = ["NEW", "REOPENED", "SUPPRESSED", "PERSISTING", "RESOLVED"] as const;
  const runBoards: { run_id: string; started: string; byFid: Map<string, string> }[] = [];
  for (const r of board.history.runs) {
    const b = await i.harness.state.getDashboardRunInput(r.run_id as RunId);
    if (b === null) continue;
    runBoards.push({
      run_id: r.run_id,
      started: r.started,
      byFid: new Map(b.findings.map((f) => [f.fid, f.state] as const)),
    });
  }
  const findingHistorySample: ReconciledFindingHistory[] = [];
  for (const st of wantedStates) {
    const row = board.findings.find((f) => f.state === st);
    if (row === undefined) continue;
    const hist = runBoards
      .map((rb) => {
        const s = rb.byFid.get(row.fid);
        return s === undefined ? null : { run_id: rb.run_id, started: rb.started, state: s };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
    findingHistorySample.push({
      finding_id: row.fid,
      current_state: row.state,
      first_seen: row.first_seen,
      history: hist,
    });
  }

  // Per-frame evidence timestamps and check that no narrative or timeline claim precedes its evidence.
  const evTimeById = new Map(
    postCase.evidence.map((e) => [e.id, Math.round((Date.parse(e.at) - now.getTime()) / 1000)] as const),
  );
  let maxClaimBeforeS: number | null = null;
  for (const t of i.mainKeys) {
    const snap = await i.snapshotAt(t);
    const c = snap.cases[0];
    if (c === undefined) continue;
    for (const line of c.timeline) {
      for (const id of line.cites) {
        const evS = evTimeById.get(id);
        if (evS !== undefined) maxClaimBeforeS = Math.max(maxClaimBeforeS ?? 0, evS - t);
      }
    }
    for (const para of c.narrative) {
      for (const id of para.cites) {
        const evS = evTimeById.get(id);
        if (evS !== undefined) maxClaimBeforeS = Math.max(maxClaimBeforeS ?? 0, evS - t);
      }
    }
  }
  const evidenceTimes = {
    evidence: postCase.evidence.map((e) => ({
      id: e.id,
      at_s: Math.round((Date.parse(e.at) - now.getTime()) / 1000),
      utc: e.at,
      source: e.source,
      name: e.name,
    })),
    max_claim_before_evidence_s: maxClaimBeforeS,
  };

  // Cost rollup from the same inventory and homeCosts call that /install, /settings and chat draw from.
  const siteCosts = JSON.parse(readFileSync(join(i.root, "data/site/costs.json"), "utf8")) as {
    installed_ai_checks: string;
  };
  const whereFile = whereItLivesFile(undefined, i.root);
  const inv = parseInventory(await i.harness.deps.footprint?.());
  if (inv === null) throw new Error("Recording requires the console inventory.");
  const { footprint } = postReadSnap;
  const hc = homeCosts({ inventory: inv.totals, footprint });
  if (hc.fixed === null || hc.month === null || hc.total === null) {
    throw new Error("Recording requires a complete monthly estimate.");
  }
  const costRollup = {
    source: "recorded_inventory" as const,
    basis: demoCostBasis(inv),
    fixed_usd_month: hc.fixed.usd,
    model_month_estimate_usd: hc.month.usd,
    total_usd_month: hc.total,
    installed_ai_checks: siteCosts.installed_ai_checks,
    lines: footprint.lines.map((l) => ({
      id: l.id,
      item: l.item,
      place: l.place,
      usd_month: l.usd_month,
      basis: l.basis,
    })),
    install_reference: {
      basis: whereFile.cost.example.basis,
      eks_watch_usd: whereFile.cost.example.eks.watch,
      eks_defend_usd: whereFile.cost.example.eks.with_defend,
      ecs_watch_usd: whereFile.cost.example.ecs.watch,
      ecs_defend_usd: whereFile.cost.example.ecs.with_defend,
    },
  };

  // Shared case and Ledger record IDs.
  const hubRecords = i.ledger.hub.map((r, idx) => {
    const m = /(\d+)\.json$/.exec(r.key);
    const seq = m === null ? idx + 1 : Number(m[1]);
    let kind = "";
    try {
      if (r.bytes !== null) {
        const env = JSON.parse(Buffer.from(r.bytes).toString("utf8")) as { body_c14n?: string; kind?: string };
        kind =
          typeof env.body_c14n === "string"
            ? String((JSON.parse(env.body_c14n) as { kind?: unknown }).kind ?? "")
            : String(env.kind ?? "");
      }
    } catch {
      kind = "";
    }
    return { seq, lm: r.lm, kind };
  });
  const signedDefend = earlySignedSnap === null ? null : demoDefendRecord(earlySignedSnap, now.getTime(), null);
  const headHash = signedDefend?.entries.at(-1)?.(signedDefend.head.seq).act_hash;
  const signedPlan = earlySignedSnap?.plans.find((p) => p.plan_sha256 === headHash && p.execution.signed_at !== null);
  if (headHash !== undefined && signedPlan === undefined) throw new Error("Defend head has no matching signed plan.");
  const caseLedgerShared = {
    case_id: signedPlan?.case_id ?? postCase.case_id,
    plan_id: signedPlan?.plan_id ?? null,
    plan_sha256: signedPlan?.plan_sha256 ?? null,
    ledger_counted: i.ledgerCounted,
    authority_seqs: hubRecords.map((r) => r.seq),
    defend_head_seq_signed: signedPlan === undefined ? null : (signedDefend?.head.seq ?? null),
    signed_track_name: i.earlySignedTrackName,
  };

  // Approver confirmation history and practice runs from one timeline projection.
  const containHistory = demoContainRead(now.getTime(), postReadSnap);
  const { genesis, confirmation, genesisUtc, confirmedUtc, practice, practiceAfterConfirmation } = authorityTimes(
    hubRecords,
    containHistory.records
      .map((raw) => JSON.parse(raw) as { case_id: string; drill?: boolean; marks?: { t0?: string | number } })
      .filter((r) => r.drill === true),
  );
  const approverAndPractice = {
    genesis_utc: genesisUtc,
    posture_signed_on: DEMO_POSTURE_FACTS.signed_on ?? "",
    keepers: [
      { name: "Alice", confirmed_utc: genesisUtc, key_class: "device_bound" },
      { name: "Bob", confirmed_utc: confirmedUtc, key_class: "device_bound" },
    ],
    practice_runs: practice,
    all_practice_after_confirmation: practiceAfterConfirmation,
  };

  // Single account, region, cluster and resource inventory across all frames.
  const regionsParam = DEMO_SETUP_PARAMS.find((p) => p.name === "ProxiedRegions")?.shown ?? "";
  const regions = regionsParam.split(",").filter((x) => x.length > 0);
  const inventory = {
    accounts: DEMO_ACCOUNTS.map((a) => ({ id: a.id, alias: a.alias })),
    regions,
    clusters: DEMO_CLUSTERS.map((c) => ({ account: c.account, region: c.region, name: c.name })),
    resource_count: inv.rows.length,
  };

  // Feature count split (on, partial, off, unknown).
  const featureCounts = demoFeatureSplit(postReadSnap.features, board);

  // Each as-of date tied to its concrete record ID.
  const asOfRecords: ReconciledAsOfRecord[] = [
    { label: "recording_clock_start", as_of_utc: now.toISOString(), record_id: "demo/clock", record_kind: "scenario" },
    { label: "latest_full_scan", as_of_utc: board.run.finished, record_id: board.run.run_id, record_kind: "run" },
    ...(genesis === undefined || genesisUtc === null
      ? []
      : [
          {
            label: "install_genesis",
            as_of_utc: genesisUtc,
            record_id: `K-${genesis.seq}`,
            record_kind: "authority_record",
          },
        ]),
    ...(confirmation === undefined || confirmedUtc === null
      ? []
      : [
          {
            label: "second_approver_confirmed",
            as_of_utc: confirmedUtc,
            record_id: `K-${confirmation.seq}`,
            record_kind: "authority_record",
          },
        ]),
    ...practice.slice(-1).flatMap((r) =>
      r.at_utc === null
        ? []
        : [
            {
              label: "latest_practice_run",
              as_of_utc: r.at_utc,
              record_id: r.case_id,
              record_kind: "contain_record",
            },
          ],
    ),
    { label: "attack_case_opened", as_of_utc: postCase.opened_at, record_id: postCase.case_id, record_kind: "case" },
    ...(readEv === undefined
      ? []
      : [{ label: "customer_data_read", as_of_utc: readEv.at, record_id: readEv.id, record_kind: "evidence" }]),
    {
      label: "contain_plan_created",
      as_of_utc: containPlan.plan.created,
      record_id: containPlan.plan_id,
      record_kind: "plan",
    },
    { label: "install_inventory", as_of_utc: inv.at, record_id: inv.install_id, record_kind: "inventory" },
  ];

  // Pace summary computed from the same creation-evidence function the case screen uses.
  const pace = {
    ...demoPaceOfEvidence(postCase.evidence, now.getTime()),
    at_entry: demoPaceOfEvidence(preCase.evidence, now.getTime()),
  };

  return {
    suppressions,
    posture_grouping: postureGrouping,
    data_reads: dataReads,
    agent_ceilings: agentCeilings,
    coverage,
    case_and_plan: caseAndPlan,
    evidence_join: evidenceJoin,
    harden_proposals: hardenProposals,
    harden_split: hardenSplit,
    signed_plans: signedPlans,
    finding_evidence_sample: findingEvidenceSample,
    chat_by_evidence_time: chatByEvidenceTime,
    finding_history_sample: findingHistorySample,
    evidence_times: evidenceTimes,
    cost_rollup: costRollup,
    case_ledger_shared: caseLedgerShared,
    approver_and_practice: approverAndPractice,
    inventory,
    feature_counts: featureCounts,
    as_of_records: asOfRecords,
    pace,
  };
}
