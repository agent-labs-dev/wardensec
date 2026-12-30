import { TRUST_FUNCTIONS } from "../install/contract.js";
import { NOTARY_REFUSALS } from "../notary/admit.js";
import type { ContractMetric, ObsContract } from "../obs/contract.js";

// the notary's two embedded counts, in its own log group, which more than one principal can write: dashboards
// and the one presence alarm (`wardensec-authority-notary-refusals`) only.
function notaryMetric(
  otel: string,
  help: string,
  metric_name: string,
  readers: ContractMetric["readers"],
): ContractMetric {
  return {
    otel,
    kind: "counter",
    unit: "{call}",
    labels: [],
    family: "detail",
    oracleSafe: false,
    help,
    source: {
      kind: "emf",
      group: "/aws/lambda/wardensec-authority-notary",
      guarded: false,
      namespace: "Wardensec/Notary",
      metric_name,
    },
    readers,
    producer: "src/notary/handler.ts",
  };
}

// Authority and license: every signal this subsystem adds (observability design).
export const CONTRACT = {
  subsystem: "authority",
  metrics: [
    notaryMetric("wardensec.notary.refused", "Records the ledger writer refused to write.", "NotaryRefused", [
      "dashboard",
      "alarm_presence",
    ]),
    notaryMetric("wardensec.notary.written", "Records the ledger writer wrote to the ledger.", "NotaryWritten", [
      "dashboard",
    ]),
    // sign outcomes, counted by the console from the notary's typed answer (the signer is a function and has no
    // listener).
    {
      otel: "wardensec.sign.outcomes",
      kind: "counter",
      unit: "{call}",
      labels: ["kind_class", "sign_outcome"],
      family: "detail",
      oracleSafe: false,
      help: "Sign outcomes counted by the console.",
      source: { kind: "listener", component: "console" },
      readers: ["dashboard", "alarm_presence"],
      producer: "src/console/authority/decide.ts",
    },
  ],
  enums: {
    // the one closed list of words the notary refuses a record with (src/notary/admit.ts).
    NotaryRefusal: NOTARY_REFUSALS,
  },
  // the signer is a pinned function behind the edge, declared by its function key with its timeout as its wall.
  steps: [{ name: "signer", wall_ms: TRUST_FUNCTIONS.signer.timeout_s * 1000, budgets: [] }],
  records: [],
  self_codes: [
    // trusted time says when the readings spread more than 120 seconds; the run raises the code.
    { code: "CLOCK_SKEW", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    // the authority fold's codes (src/rules/selfcodes/authority.ts).
    { code: "AUTHORITY_UNREAD", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "AUTHORITY_FLOOD", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "AUTHORITY_UNFETCHABLE", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    {
      code: "AUTHORITY_GENESIS_MISMATCH",
      band: "critical",
      runbook: "R-01",
      owner_channel: "pager",
      oracleSafe: false,
    },
    { code: "AUTHORITY_TAMPERED", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "AUTHORITY_STRAY", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "AUTHORITY_AWAITING_GENESIS", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "KEEPER_KEY_CLASS_CHANGED", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "KEEPER_KEY_CLONED", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "CLOCK_SKEW_DECISIVE", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    {
      code: "AUTHORITY_RECOVERY_PENDING",
      band: "critical",
      runbook: "R-01",
      owner_channel: "pager",
      oracleSafe: false,
    },
    { code: "AUTHORITY_RECOVERY_VETOED", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    {
      code: "AUTHORITY_RECOVERY_REFUSED",
      band: "critical",
      runbook: "R-01",
      owner_channel: "pager",
      oracleSafe: false,
    },
    { code: "AUTHORITY_RECOVERED", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "RELEASE_NOT_ADOPTED", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "KEEPER_KEY_DISTRUST_PENDING", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "WITNESS_DISAGREES", band: "critical", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "WITNESS_SILENT", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "AUTHORITY_PENDING_LOCKED", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "AUTHORITY_SOLO_PENDING", band: "info", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "AUTHORITY_BELOW_QUORUM", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "AUTHORITY_GENESIS", band: "info", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "AUTHORITY_NEW_GENERATION", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "AUTHORITY_AWAY", band: "info", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "KEEPER_SIGNING_BURST", band: "high", runbook: "R-01", owner_channel: "pager", oracleSafe: false },
    { code: "KEEPER_KEY_FROZEN", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "AUTHORITY_REFUSED", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // the policy move.
    { code: "AUTHORITY_POLICY_REFUSED", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "RULE_PRECISION_LOW", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // ceilings, "Newly quieted", and the last known good's quiets while the fold is degraded.
    { code: "DECISION_BLAST_EXCEEDED", band: "high", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "PASS_GREW", band: "low", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "UNVERIFIED_QUIET", band: "info", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // the license findings. Expired and unlicensed are report lines and banners, never findings.
    { code: "LICENSE_INVALID", band: "high", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "LICENSE_EXPIRING", band: "low", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
    { code: "LICENSE_KEYS_HORIZON", band: "low", runbook: "R-01", owner_channel: "notice", oracleSafe: false },
  ],
  witness_codes: [],
  health: [],
  // the notary's two lines, through obsLine, holding the position, kind, class and refusal word, and on a refusal the
  // fold's closed cause and each failed read's (or the record write's, with its position) name and code, and on a landing
  // whether the run history went unread, never a key or message; and the console's warn line when the first signature is not drafted (refusal word, kernel word, field path, never a value) or its tag check was
  // skipped; and the console's one warn line when a decide never reached the ledger writer, holding the host, the error class, the transport's failure word, the egress
  // proxy's status and the elapsed ms, and for an error that is not a transport error its class from a fixed list, a keyed
  // digest of the message of a class whose text is fixed, the name of its cause from a closed list, the AWS error's kind, status, code and request id, and a Warden error's code; never a
  // credential, header, record or message.
  log_events: [
    "authority.record.landed",
    "authority.record.refused",
    "authority.door.stored",
    "genesis.draft.refused",
    "genesis.draft.unchecked",
    "authority.decide.unreached",
  ],
  // drafting an authority record and taking its signed reply to the notary. the license page the rail's pill links to.
  console_routes: [
    "/authority/:kind/draft",
    "/authority/:kind/decide",
    // the invited approver's enrolment: drafted from their panel, the signed reply back from the signer.
    "/authority/keeper.accept/draft",
    "/authority/keeper.accept/decide",
    // multi-select renewal of expiring exceptions into an ordered per-record signing queue.
    "/authority/exceptions/renew-selected",
    "/license",
    "/needs",
    "/pending",
    "/ledger",
    "/ledger/:seq",
    "/ledger/value/:key",
    // Settings;: the predecessor's settings page answers 301 to it.
    "/settings",
    // one setting's own page, its Change form standing open; it writes nothing and logs only the console's request line.
    "/settings/change/:key",
    // the accounts picker's post, drafted by the policy draft route above: the request line, and no record until signed.
    "/settings/accounts/draft",
    // a keeper's Bedrock check from Settings › Agents (one invocation of the checks function's live alias).
    "/settings/agents/check",
    // a keeper's e-mail confirmation check from Settings › Alerts (the same function, the same alias).
    "/settings/alerts/check",
    // a keeper's access-entry check from Settings › Watching (one invocation of the same alias).
    "/settings/watching/check",
    // a keeper's read-only Check from Install › AWS checks (the same live alias, one id from the closed list).
    "/install/check/:check",
    "/install/pieces",
    "/install/reference/:section",
    "/decisions/config",
    // the Keepers page.
    "/keepers",
    // the genesis, recover and Release pages.
    "/genesis",
    "/onboarding",
    "/recover",
    "/release",
    // the founder's browser genesis draft.
    "/genesis/draft",
    // onboarding's five screens post to Review before the draft.
    "/genesis/review",
    // the assurance panel, drawn from what the keepers signed.
    "/assurance",
    // the rule wizard, whose last step drafts a rules.custom policy change.
    "/rules/new",
    "/rules/:id/edit",
    // the Rules page and the rule page;: Rules > Updates, whose Adopt posts to the policy draft route.
    "/rules",
    "/rules/:id",
    "/rules/updates",
  ],
} as const satisfies ObsContract;
