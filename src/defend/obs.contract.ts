import type { ObsContract } from "../obs/contract.js";
import {
  ACT_ENDS,
  DEFEND_ACTION_IDS,
  DEFEND_ENTRY_KINDS,
  DEFEND_FINDINGS,
  REFUSAL_CODES,
  SOURCES,
} from "../verifier/actions/table.js";
import { CONFIRM_OUTCOMES } from "../verifier/confirm.js";
import { VERDICTS } from "../verifier/parse.js";
import { TICK_CHECKS } from "../verifier/tick.js";
import { DEFEND_AUDIT_CODES } from "./audit.js";
import { DEFEND_TILE_STATES } from "./tile-states.js";

// Defend: every signal this subsystem adds (observability design).
export const CONTRACT = {
  subsystem: "defend",
  metrics: [],
  // the closed enums the undo ledger and the Defend analytics count by (src/verifier/actions/table.ts).
  enums: {
    DefendEntryKind: DEFEND_ENTRY_KINDS,
    DefendActionId: DEFEND_ACTION_IDS,
    RefusalCode: REFUSAL_CODES,
    ActEnd: ACT_ENDS,
    Source: SOURCES,
    // the `tick` line's `verdicts` keys and its named failed checks (src/verifier/tick.ts).
    VerdictKind: VERDICTS,
    TickCheck: TICK_CHECKS,
    // the `confirm` line's outcomes (src/verifier/confirm.ts), counted by the template's two confirm filters.
    ConfirmOutcome: CONFIRM_OUTCOMES,
    // the findings CloudTrail confirmation and the revert engine raise (src/verifier/trail-confirm.ts, revert.ts).
    DefendFinding: DEFEND_FINDINGS,
    // the codes the scanner's audit of Defend raises: and self-recognition (src/defend/audit.ts).
    DefendAuditCode: DEFEND_AUDIT_CODES,
  },
  steps: [],
  records: [],
  // the Defend codes the launch scanner raises (src/rules/selfcodes/defend.ts).
  self_codes: [
    {
      code: "DEFEND_PATH_CHANGED",
      band: "critical",
      runbook: "R-defend-path",
      owner_channel: "pager",
      oracleSafe: false,
    },
    ...(
      [
        "DEFEND_RESIDUE",
        "DEFEND_DRIFT",
        "DEFEND_GUARD_ABSENT",
        "PROTECTION_SQUATTED",
        "DEFEND_BREAKGLASS_UNSIGNED",
      ] as const
    ).map((code) => ({
      code,
      band: "critical" as const,
      runbook: "R-defend-selfcheck" as const,
      owner_channel: "pager" as const,
      oracleSafe: false,
    })),
    ...(
      [
        "DEFEND_UNLEDGERED_WRITE",
        "DEFEND_IDENTITY_SPOOFED",
        "DEFEND_VERIFIER_SILENT",
        "DEFEND_REVERT_OVERDUE",
        "DEFEND_WITNESS_CAPPED",
      ] as const
    ).map((code) => ({
      code,
      band: "critical" as const,
      runbook: "R-defend-audit" as const,
      owner_channel: "pager" as const,
      oracleSafe: false,
    })),
    // Defend signed on while its stacks are still being created (src/selfcheck/defend-deploying.ts).
    {
      code: "DEFEND_DEPLOYING",
      band: "high",
      runbook: "R-defend-selfcheck",
      owner_channel: "notice",
      oracleSafe: false,
    },
    // Defend on with no confirmed subscription on its confirmation topic (src/run/defend-checks.ts).
    {
      code: "DEFEND_CONFIRM_UNSUBSCRIBED",
      band: "high",
      runbook: "R-defend-selfcheck",
      owner_channel: "notice",
      oracleSafe: false,
    },
    { code: "DEFEND_UNCONFIRMED", band: "high", runbook: "R-defend-audit", owner_channel: "page", oracleSafe: false },
    // the scanner's recompute of the verifier's verdicts (src/defend/recompute.ts).
    {
      code: "DEFEND_VERDICT_SPLIT",
      band: "critical",
      runbook: "R-defend-audit",
      owner_channel: "pager",
      oracleSafe: false,
    },
    // the codes the verifier raises about its own acts, registered in the defend area.
    ...(
      [
        "DEFEND_DEVIATION",
        "DEFEND_REVERT_STUCK",
        "DEFEND_HOLD_UNDONE",
        "DEFEND_FENCE_MISMATCH",
        "DEFEND_POLICY_TAMPERED",
        "DEFEND_LEDGER_BROKEN",
        "DEFEND_ANCHOR_ROLLBACK",
      ] as const
    ).map((code) => ({
      code,
      band: "critical" as const,
      runbook: "R-defend-verifier" as const,
      owner_channel: "pager" as const,
      oracleSafe: false,
    })),
    ...(
      [
        "DEFEND_REVERT_HELD",
        "DEFEND_PAUSED",
        "DEFEND_CONFIRM_FAILED",
        "DEFEND_ORDER_HELD",
        "NIGHT_WATCH_FIRED",
      ] as const
    ).map((code) => ({
      code,
      band: "high" as const,
      runbook: "R-defend-verifier" as const,
      owner_channel: "page" as const,
      oracleSafe: false,
    })),
    { code: "PLAN_ATTACKER_CHURN", band: "high", runbook: "R-defend-audit", owner_channel: "page", oracleSafe: false },
    // remainder of (src/rules/selfcodes/defend.ts).
    ...(
      [
        "DEFEND_VERIFIER_DRIFT",
        "DEFEND_LEDGER_TAMPERED",
        "DEFEND_UNDONE",
        "DEFEND_PROPOSAL_FALSE",
        "DEFEND_FIRING_CONTRADICTED",
        "DEFEND_K8S_GUARD_DRIFT",
      ] as const
    ).map((code) => ({
      code,
      band: "critical" as const,
      runbook: "R-defend-verifier" as const,
      owner_channel: "pager" as const,
      oracleSafe: false,
    })),
    ...(
      [
        "DEFEND_CAP_HIT",
        "DEFEND_TARGET_GONE_EARLY",
        "DEFEND_TRAIL_THROTTLED",
        "DEFEND_TRAIL_BACKLOG",
        "DEFEND_UNLICENSED",
      ] as const
    ).map((code) => ({
      code,
      band: "high" as const,
      runbook: "R-defend-verifier" as const,
      owner_channel: "page" as const,
      oracleSafe: false,
    })),
    // Defend held to its time-to-contain promise (src/defend/contain-slow.ts).
    {
      code: "CONTAIN_PIPELINE_SLOW",
      band: "medium",
      runbook: "R-defend-contain",
      owner_channel: "notice",
      oracleSafe: false,
    },
    { code: "CONTAIN_SLOW", band: "high", runbook: "R-defend-contain", owner_channel: "page", oracleSafe: false },
  ],
  witness_codes: [],
  // the Defend Health tile, its fixed-word states as `/defend` draws them (src/defend/tile-states.ts).
  health: [{ tile: "defend", states: DEFEND_TILE_STATES, checks: ["chain.defend", "defend.sweep"] }],
  // the verifier's one line per wake (src/verifier/main.ts).
  log_events: [
    "defend.sweep.finished",
    "defend.env.refused",
    // the verifier intake's one line per run (src/verifier/intake/index.ts).
    "defend.intake.finished",
    "defend.intake.suppressed",
    // step 9 (src/verifier/main.ts logNight) and the creator digest fold (src/verifier/main.ts intakeRun).
    "defend.standing.drained",
    "defend.intake.creators",
    "defend.night.page",
    "defend.night.alarm",
    // the act mail a sweep could not publish, or could not word (src/verifier/steps.ts).
    "defend.mail.failed",
    "defend.mail.unworded",
    // the fold and tamper steps (src/verifier/steps.ts).
    "defend.fold.unhealthy",
    "defend.tamper.found",
    // re-assertion and CloudTrail confirmation (src/verifier/steps-hold.ts).
    "defend.plan.answered",
    // one line per signed plan refused, and per held tranche that ended without running or raised an alarm.
    "defend.plan.judged",
    "defend.plan.held",
    "defend.follow.swept",
    "defend.follow.contradicted",
    "defend.hold.undone",
    "defend.confirm.finding",
    "defend.fence.outside",
    // the scanner's Defend proof (src/run/defend-checks.ts).
    "selfcheck.defend",
    "selfcheck.defend.unread",
    "selfcheck.defend.failed",
    // a plan request the console would not draft, by its closed code (src/console/routes/defend.ts).
    "console.defend.plan_refused",
    // a console write the state bucket refused (src/console/state-writes.ts): its error in closed facts, no key.
    "console.write.failed",
  ],
  console_routes: [
    "/plans/:id",
    "/f/:id/defend/plan",
    "/defend/p/:plan",
    "/defend/p/:plan/sign",
    "/defend/test-run",
    "/defend/test-run/decide",
    "/defend/decide",
    // the status, the act page, the shared review and its terminal paste.
    "/defend",
    "/defend/a/:act",
    "/defend/r/:act",
    "/defend/r/:act/paste",
    // the confirmation warrant and the signer's return.
    "/defend/a/:act/confirm",
    "/defend/confirm/decide",
    // Undo now, Renew and Undo all, each a plan request for a live act.
    "/defend/a/:act/undo",
    "/defend/a/:act/renew",
    "/defend/undo-all",
    // a drill of a reviewed plan.
    "/defend/p/:plan/drill",
    // standing orders and a held firing.
    "/defend/orders",
    // a managed template's limits and its review before signing.
    "/defend/orders/template/:id",
    // a night watch order's rehearsal report.
    "/defend/orders/rehearsal/:order",
    "/defend/held/:seq",
    // the case plan ask, the verifier's response plan read back, its signature, and a signed Defend cancel.
    "/defend/plan-request",
    "/defend/listener-policy",
    "/defend/listener-policy/request",
    "/defend/plans/:id",
    "/defend/plans/:id/sign",
    // the one more check of a signed plan, where one person approves.
    "/defend/plans/:id/confirm",
    // Undo plan and Renew plan, each a plan request for a signed plan's live steps.
    "/defend/plans/:id/undo",
    "/defend/plans/:id/renew",
    "/defend/cancel/decide",
  ],
} as const satisfies ObsContract;
