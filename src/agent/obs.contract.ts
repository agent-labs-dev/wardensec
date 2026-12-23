import { AgentsAddendum, AgentsResult } from "../model/agents-result.js";
import { AGENTS_STEP_WALL_MS } from "../model/config.js";
import { AGENT_DROP_REASONS, AGENT_STOPS, FOLLOWUP_READ_KINDS } from "../model/ledger.js";
import type { ObsContract } from "../obs/contract.js";
import { AGENT_JOBS } from "./turn.js";

// Agents: every signal this subsystem adds (observability design section 4).
export const CONTRACT = {
  subsystem: "agents",
  metrics: [],
  // the closed words the agents block counts by (src/model/ledger.ts, src/agent/turn.ts).
  enums: {
    AgentJob: AGENT_JOBS,
    AgentStop: AGENT_STOPS,
    AgentDropReason: AGENT_DROP_REASONS,
    FollowupReadKind: FOLLOWUP_READ_KINDS,
  },
  // the agents step, after the run is recorded and posted, on the retired model step's wall (the same
  // constant run/budgets.ts STEP_WALL_MS holds; the agent fence keeps src/run out of here).
  steps: [{ name: "agents", wall_ms: AGENTS_STEP_WALL_MS, budgets: [] }],
  // the step's own record and the evidence its follow-up reads added, each written once; the next run's ledger record
  // chains the record's spend, canary hits and block (src/run/agents/result.ts).
  records: [
    { key_pattern: "agent/runs/<yyyy-mm>/<run_id>.json", schema: AgentsResult, sealed_by: "ledger" },
    { key_pattern: "agent/addendum/<yyyy-mm>/<run_id>.json", schema: AgentsAddendum, sealed_by: "ledger" },
  ],
  self_codes: [],
  health: [],
  // the step's counts, a skip by the single flight, a day ledger, memory or model grant it could not read, a model
  // session it could not have, a record that did not write, a step that threw (never fatal), and a previous record that
  // did not read or verify.
  log_events: [
    "agents.finished",
    "agents.skipped",
    "agents.tripped",
    "agents.ledger.unread",
    "agents.grant.unread",
    "agents.no_access",
    "agents.write_failed",
    "agents.failed",
    "agents.prior.unread",
    "agents.route_proof",
    "agents.call_denied",
  ],
  console_routes: [],
} as const satisfies ObsContract;
