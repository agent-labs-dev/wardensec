import type { DeclaredSelfCodeSpec } from "./index.js";

// The Defend area: the runtime defender's acts, reverts and verdicts. The Defend design adds its codes here.
export const DEFEND_CODES = {
  // in one account, whoever may change the verifier's or the signer's function holds Defend's write path.
  DEFEND_PATH_CHANGED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The identities that can change Defend's verifier or signer are not the ones A17 recorded",
    runbook: "R-defend-path",
    channel: "pager",
  },
  // Defend 3.19 "Proof every run", 3.10, 3.15: what the self-check proves of Defend's own resources.
  DEFEND_RESIDUE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Defend is off, yet a Defend role, policy, access entry, marker or containment tag exists",
    runbook: "R-defend-selfcheck",
    channel: "pager",
  },
  DEFEND_DRIFT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A Defend resource differs from the release, or a Defend role trusts more than the verifier",
    runbook: "R-defend-selfcheck",
    channel: "pager",
  },
  DEFEND_GUARD_ABSENT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "An account in organization hold mode is missing Defend's guard policies on its path to the root",
    runbook: "R-defend-selfcheck",
    channel: "pager",
  },
  PROTECTION_SQUATTED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Something named or tagged like Warden sits outside the signed protected set",
    runbook: "R-defend-selfcheck",
    channel: "pager",
  },
  DEFEND_BREAKGLASS_UNSIGNED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "An access entry claims a Warden Kubernetes name and is neither Defend nor a signed break-glass",
    runbook: "R-defend-selfcheck",
    channel: "pager",
  },
  // Defend 3.14, 3.16, 3.17: the scanner's audit, controls DefendFootprint and DefendLiveness.
  DEFEND_UNLEDGERED_WRITE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A Defend role wrote to the environment under a credential no ledger entry holds",
    runbook: "R-defend-audit",
    channel: "pager",
  },
  DEFEND_UNCONFIRMED: {
    band: ["high", "high"],
    degrades: true,
    title: "A Defend call the ledger says succeeded does not show in the trail",
    runbook: "R-defend-audit",
    channel: "page",
  },
  DEFEND_IDENTITY_SPOOFED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A session wore Defend's source identity under a role that is not Defend's",
    runbook: "R-defend-audit",
    channel: "pager",
  },
  DEFEND_VERIFIER_SILENT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Defend is on and the verifier has written no healthy tick for more than ten minutes",
    runbook: "R-defend-audit",
    channel: "pager",
  },
  DEFEND_REVERT_OVERDUE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A live Defend act is more than ten minutes past its expiry and has not been put back",
    runbook: "R-defend-audit",
    channel: "pager",
  },
  // (item 7): the scanner judged an accepted request again with the verifier's own checks and the keeper set at the
  // entry's authority anchor, and the verdict differs (src/defend/recompute.ts).
  DEFEND_VERDICT_SPLIT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The scanner's recompute of a Defend verdict disagrees with the verdict the verifier recorded",
    runbook: "R-defend-audit",
    channel: "pager",
  },
  // Defend is signed on and its stacks are still being created (src/selfcheck/defend-deploying.ts); the checks
  // that read them wait for them, and say so, instead of calling a half-built Defend drifted or silent.
  DEFEND_DEPLOYING: {
    band: ["high", "high"],
    degrades: true,
    title:
      "Defend is being deployed: its roles or its verifier are still being created, so its own checks wait for them",
    runbook: "R-defend-selfcheck",
    channel: "notice",
  },
  // Defend is on and its confirmation topic holds no confirmed subscription, so the four words of a second reading
  // reach no approver (src/run/defend-checks.ts confirmCheck).
  DEFEND_CONFIRM_UNSUBSCRIBED: {
    band: ["high", "high"],
    degrades: true,
    title: "Defend's confirmation email has no confirmed subscription, so the four words reach no approver",
    runbook: "R-defend-selfcheck",
    channel: "notice",
  },
  GATE_SNS_SUBSCRIPTION_DECLINED: {
    band: ["medium", "medium"],
    degrades: true,
    ledger_only: true,
    title: "Amazon SNS declined a Defend subscription request",
    runbook: "R-defend-selfcheck",
    channel: "page",
  },

  // the codes the verifier itself raises, on its pager and echo, registered here so the scanner, the console and the
  // pages name them by one table.
  DEFEND_DEVIATION: {
    band: ["critical", "critical"],
    degrades: true,
    title: "CloudTrail shows a Defend call writing what its plan did not, so the act was put back at once",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_REVERT_STUCK: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A Defend act could not be put back and needs a person",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_HOLD_UNDONE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Someone outside the never-fought identities undid a live Defend containment",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_FENCE_MISMATCH: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A Defend session cutoff policy read back differs from the one rendered, so Defend paused",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_POLICY_TAMPERED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A policy Defend holds an act with is not the template's, so the act may not hold",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_LEDGER_BROKEN: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A ledger Defend depends on does not hold, so the verifier takes no new Defend act",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_ANCHOR_ROLLBACK: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The ledger the verifier reads is older than the one it last acted on",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_REVERT_HELD: {
    band: ["high", "high"],
    degrades: true,
    title: "A Defend revert is held because someone else changed the target since Defend acted",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_PAUSED: {
    band: ["high", "high"],
    degrades: true,
    title: "Defend is paused and takes no new act until an approver resumes it",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_CONFIRM_FAILED: {
    band: ["high", "high"],
    degrades: true,
    title: "A Defend act was voided after three confirmations with the wrong words",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_ORDER_HELD: {
    band: ["high", "high"],
    degrades: true,
    title: "A standing order held a target for an approver",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  // Night watch acted or held a firing; each firing pages once, on every channel, in code words and counts
  // (src/notify/night-watch.ts).
  NIGHT_WATCH_FIRED: {
    band: ["high", "high"],
    degrades: true,
    title: "A standing order matched",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  // the verifier's kept assume and mint bodies passed their cap, so LR-04's fan-out cannot be proved and night watch's
  // second trigger holds. Raised by the verifier itself (intake and witness), never by the scanner.
  DEFEND_WITNESS_CAPPED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Night watch reached its evidence limit before it could verify a fan-out",
    runbook: "R-defend-audit",
    channel: "pager",
  },
  // (item 2): a signed step ran over a change a case actor made after the attack began, or one nobody can attribute yet
  // (a planted deploy-role grant, Auto Scaling membership, a squatted offspring name, an identity recreated under its
  // name).
  PLAN_ATTACKER_CHURN: {
    band: ["high", "high"],
    degrades: true,
    title: "A signed Defend step ran over a change the attacker made after the attack began",
    runbook: "R-defend-audit",
    channel: "page",
  },
  // Defend held to its time-to-contain promise (src/defend/contain-slow.ts).
  CONTAIN_PIPELINE_SLOW: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Warden's own time from a detection to a plan is over its promise",
    runbook: "R-defend-contain",
    channel: "notice",
  },
  CONTAIN_SLOW: {
    band: ["high", "high"],
    degrades: true,
    title: "A signed plan's first steps are not in effect after five minutes",
    runbook: "R-defend-contain",
    channel: "page",
  },
  // remainder, registered by (table).
  DEFEND_VERIFIER_DRIFT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The verifier's or the signer's code is not the adopted release's",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_LEDGER_TAMPERED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A Defend record was deleted or overwritten, so Defend paused",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_UNDONE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Someone outside Warden undid a live Defend act, and the act ended",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_PROPOSAL_FALSE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The scanner proposed a firing that CloudTrail's own record does not bear out",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_FIRING_CONTRADICTED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "CloudTrail's record of a standing order's trigger contradicts the copy it fired on",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_K8S_GUARD_DRIFT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Defend's Kubernetes guard is missing or changed, or its access was widened",
    runbook: "R-defend-verifier",
    channel: "pager",
  },
  DEFEND_CAP_HIT: {
    band: ["high", "high"],
    degrades: true,
    title: "A Defend cap held a target or refused an act",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_TARGET_GONE_EARLY: {
    band: ["high", "high"],
    degrades: true,
    title: "A target Defend held was deleted before its act ended",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_TRAIL_THROTTLED: {
    band: ["high", "high"],
    degrades: true,
    title: "CloudTrail lookups for Defend are throttled, so confirmations wait",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_TRAIL_BACKLOG: {
    band: ["high", "high"],
    degrades: true,
    title: "Defend's trail queue fell behind and dropped events past their age",
    runbook: "R-defend-verifier",
    channel: "page",
  },
  DEFEND_UNLICENSED: {
    band: ["high", "high"],
    degrades: true,
    title: "Defend is on, but the licence no longer covers it",
    runbook: "R-defend-verifier",
    channel: "page",
  },
} as const satisfies Record<string, DeclaredSelfCodeSpec>;
