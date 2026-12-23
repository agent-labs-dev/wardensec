import { RunLedgerRecord, RunObjectsList } from "../model/ledger.js";
import type { ObsContract } from "../obs/contract.js";
import { LEDGER_OBJECT_STATES, LEDGER_WALK_OUTCOMES } from "../state/verify.js";
import { DELIVERY_ATTEMPT_REASONS, DELIVERY_CHANNEL_KINDS, DELIVERY_OUTCOMES, MESSAGE_KINDS } from "./courier/run.js";

// Resilience (the Witness, notifications, the cluster reader): every signal this subsystem adds. A change that adds a
// metric, enum, step, sealed record, self code, Witness code, Health tile, log event or console route adds its line
// here in the same change; tools/obs-contract.test.ts holds each line to the code. Add your own line and rebase; never
// merge by hand.
export const CONTRACT = {
  subsystem: "resilience",
  metrics: [],
  enums: {
    // The one-word answer of `warden verify --ledger`, and what each listed object was found to be. A spool object
    // gone after its retention is `expired`, never a hole (src/state/verify.ts).
    LedgerWalkOutcome: LEDGER_WALK_OUTCOMES,
    LedgerObjectState: LEDGER_OBJECT_STATES,
    // A delivery statement's closed words (src/witness/courier/run.ts DeliveryStatement).
    DeliveryChannelKind: DELIVERY_CHANNEL_KINDS,
    DeliveryOutcome: DELIVERY_OUTCOMES,
    DeliveryReason: DELIVERY_ATTEMPT_REASONS,
    MessageKind: MESSAGE_KINDS,
  },
  steps: [],
  records: [
    // The run's objects list. Its SHA-256 is rc.objects_sha256 in the run's ledger record, so the ledger seals it. This
    // file is a declaration for tools/obs-contract.test.ts, never part of a Witness bundle, so it may hold run-time
    // schemas (tools/import-boundaries.test.ts leaves obs.contract.ts out of the package fence's roots).
    { key_pattern: "runs/<run_id>.objects.json", schema: RunObjectsList, sealed_by: "ledger" },
    // The run ledger record, schema 2, sealed by its own record chain rc. It is a ledger line: the stream
    // wardensec/<run_id> in the ledger group, named here under ledger/.
    { key_pattern: "ledger/<run_id>", schema: RunLedgerRecord, sealed_by: "ledger" },
  ],
  self_codes: [
    // A write-once run object held other bytes; the run left them and degraded (src/state/persist.ts).
    {
      code: "STATE_OVERWRITE_REFUSED",
      band: "critical",
      runbook: "R-run-forged",
      owner_channel: "pager",
      oracleSafe: false,
    },
    // The previous run's objects differ from its sealed objects list (src/state/persist.ts checkRunObjects).
    {
      code: "RUN_OBJECT_REWRITTEN",
      band: "critical",
      runbook: "R-run-forged",
      owner_channel: "pager",
      oracleSafe: false,
    },
    // The run ledger read refused a stream or found it rewritten (src/state/ledger.ts heads.issues), raised by the
    // baseline step (src/run/steps/scope.ts ledgerIssueSignals).
    {
      code: "LEDGER_REWRITE",
      band: "critical",
      runbook: "R-run-forged",
      owner_channel: "pager",
      oracleSafe: false,
    },
    {
      code: "LEDGER_STREAM_FLOODED",
      band: "critical",
      runbook: "R-run-forged",
      owner_channel: "pager",
      oracleSafe: false,
    },
    {
      code: "RUN_RECORD_INVALID",
      band: "critical",
      runbook: "R-run-forged",
      owner_channel: "pager",
      oracleSafe: false,
    },
    // The push step's delivery codes, raised by the scope step from the delivery book the previous round wrote
    // (src/notify/delivery.ts deliverySignals). A receiver an attacker controls can trigger either.
    {
      code: "REPORT_UNDELIVERED",
      band: "high",
      runbook: "R-obs-notify",
      owner_channel: "page",
      oracleSafe: false,
    },
    {
      code: "REPORT_WITHHELD",
      band: "high",
      runbook: "R-obs-notify",
      owner_channel: "page",
      oracleSafe: false,
    },
  ],
  witness_codes: [],
  health: [],
  // The next run's check of the run before it, and a check it could not make; the push step's mail round, counted by
  // outcome (src/run/push.ts mailRun).
  log_events: [
    "state.objects.checked",
    "state.objects.unreadable",
    "died.listing.unreadable",
    "died.jobs.unreadable",
    "died.record.unwritten",
    "died.sweep.unavailable",
    "push.mail",
    // The Slack incoming-webhook deliveries of a run, as a tally of closed words.
    "push.slack",
    // The run's signed webhooks to json channels, as a tally of closed words.
    "push.webhook",
    // The delivery round's book after it: retries left, given up and withheld, as counts.
    "push.delivery",
    "push.delivery.record",
    "console.check.record",
  ],
  console_routes: [],
} as const satisfies ObsContract;
