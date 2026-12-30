import { z } from "zod";
import { BoardWeekday, DetectorPack, MinSeverity, STATE_BUCKET_PATTERN, Weekday } from "../model/config.js";
import { CONSOLE_SECRETS } from "../model/decision.js";
import { type AttckId, Finding, RuleId, TemplateId } from "../model/finding.js";
import { LedgerCounts, PolicyDelta } from "../model/ledger.js";
import { Coverage, RulepackVersion, RunState } from "../model/manifest.js";
import {
  AccountId,
  AcctHandle,
  addIssue,
  Eid,
  FindingId,
  Gid,
  GitSha,
  Handle,
  ImageDigest,
  InstanceId,
  IsoDate,
  IsoDateTime,
  NonNegInt,
  Pack,
  PosInt,
  Region,
  RunId,
  Sev,
  Sha256Hex,
  StrHandle,
  SuppressionId,
  Tid,
  Token,
} from "../model/primitives.js";
import { denylistHits } from "../redact/denylist.js";
import { VulnCellView } from "../vulns/view.js";
import { SlackMessage } from "./blocks.js";

// The renderer's input: verified structured data only.

// The console's address as a digest may carry it: scheme and host, nothing else. The paths are this build's
// (render/layouts.ts), so an install cannot name one.
const CONSOLE_ORIGIN = /^https:\/\/(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})+$/;

// `board` = the daily or quiet content with the weekly board appended (board_weekday).
export const LayoutKind = z.enum(["daily", "quiet", "baseline", "coverage", "failed", "board"]);
export type LayoutKind = z.infer<typeof LayoutKind>;

// Static rule-authored fragments of a what-line: no markup, no mention, no id-shaped digit run.
export const StaticText = z
  .string()
  .min(1)
  .max(160)
  .regex(/^[A-Za-z0-9 ,.;:()/%=+×→'-]+$/, "static text carries no markup, mention or backtick")
  .refine((s) => !/[0-9]{12,}/.test(s), "static text carries no account-shaped digit run");
export type StaticText = z.infer<typeof StaticText>;

export const WhatSegment = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("text"), text: StaticText }),
  z.strictObject({ kind: z.literal("handle"), handle: Handle }),
  z.strictObject({ kind: z.literal("n"), n: z.number().finite() }),
  z.strictObject({ kind: z.literal("ref"), ref: z.union([Eid, Tid]) }),
]);
export type WhatSegment = z.infer<typeof WhatSegment>;

// The verifier's verdict on one finding (finding claims): its own words,-clean and short, and the record that decided
// it. An annotation the reader sees beside the finding; it never moves a severity and never keeps a finding out of the
// digest.
export const ModelVerdict = z.strictObject({
  verdict: z.enum(["supported", "unsupported", "contradicted"]),
  reason: z
    .string()
    .max(120)
    .refine((s) => denylistHits(s).length === 0, "verdict reason fails the free-text denylist"),
  ev: z.union([Eid, Tid]),
});
export type ModelVerdict = z.infer<typeof ModelVerdict>;

export const DigestItem = z
  .strictObject({
    finding: Finding,
    what: z.array(WhatSegment).min(1),
    // Tag-derived owner, rendered `‹key=value›` through the side table.
    owner_handle: StrHandle.optional(),
    // OPEN reminder: days open.
    reminder_days: PosInt.optional(),
    // REOPENED: days since the RESOLVED that this reappearance follows.
    resolved_days_ago: NonNegInt.optional(),
    // T2 rank, present only when the gate accepted the model output.
    rank: PosInt.optional(),
    // Yesterday's NEW set, posted once more (Acceptance).
    reposted: z.boolean().optional(),
    verdict: ModelVerdict.optional(),
  })
  .check((ctx) => {
    const i = ctx.value;
    if (i.reposted === true && i.finding.state !== "NEW") {
      addIssue(ctx, ["reposted"], "a re-posted item is carried as NEW");
    }
    if (i.reminder_days !== undefined && i.finding.state !== "OPEN") {
      addIssue(ctx, ["reminder_days"], "reminder_days belongs to an OPEN reminder");
    }
    if (i.finding.state === "OPEN" && i.reminder_days === undefined) {
      addIssue(ctx, ["reminder_days"], "an OPEN reminder carries reminder_days");
    }
  });
export type DigestItem = z.infer<typeof DigestItem>;

const OwnerHandle = z.string().regex(/^[A-Za-z0-9._@-]{1,64}$/);

export const ExpiringSuppression = z.strictObject({
  id: SuppressionId,
  rule_id: RuleId,
  owner: OwnerHandle,
  days_left: NonNegInt,
});
export type ExpiringSuppression = z.infer<typeof ExpiringSuppression>;

export const PolicyLineInput = z.strictObject({
  config_changed: z.boolean(),
  allowlists: z.array(
    z.strictObject({
      key: Token,
      added: NonNegInt,
      removed: NonNegInt,
      details: z.array(z.strictObject({ handle: Handle, expires: IsoDate.optional() })),
    }),
  ),
  suppressions: PolicyDelta,
});
export type PolicyLineInput = z.infer<typeof PolicyLineInput>;

export const Hypothesis = z.enum([
  "credential_theft_chain",
  "persistence_setup",
  "logging_evasion",
  "exfil_staging",
  "recon",
  "privilege_escalation",
  "signing_abuse",
  "benign_deploy_pattern",
  "unknown",
]);
export type Hypothesis = z.infer<typeof Hypothesis>;

// Model text that survived and a T3 `supported` verdict; re-checked here so the renderer never trusts its caller's
// gate.
export const ClaimText = z
  .string()
  .min(1)
  .max(400)
  .refine((s) => denylistHits(s).length === 0, "claim text fails the free-text denylist");

export const VerifiedClaim = z.strictObject({
  text: ClaimText,
  ev: z
    .array(z.union([Eid, Tid]))
    .min(1)
    .max(6),
});
export type VerifiedClaim = z.infer<typeof VerifiedClaim>;

export const VerifiedGroupInput = z.strictObject({
  gid: Gid,
  hypothesis: Hypothesis,
  claims: z.array(VerifiedClaim).min(1),
});
export type VerifiedGroupInput = z.infer<typeof VerifiedGroupInput>;

// T2's severity_adjust and first_action are advisory only (row 2: the model never touches severity): they never reach
// Finding.severity or the item partition and render as one `advisory:` line, enums and ids only.
export const AdvisoryInput = z.strictObject({
  severity_adjust: z.array(z.strictObject({ fid: FindingId, to: Sev })),
  first_action: TemplateId.optional(),
});
export type AdvisoryInput = z.infer<typeof AdvisoryInput>;

// Only verifier-supported claims arrive here; the counts let the header say how many survived.
export const AnalysisInput = z
  .strictObject({
    verified: z.strictObject({ supported: NonNegInt, total: NonNegInt }),
    groups: z.array(VerifiedGroupInput),
    summary: VerifiedClaim.optional(),
    advisory: AdvisoryInput.optional(),
  })
  .check((ctx) => {
    const a = ctx.value;
    const claims = a.groups.reduce((n, g) => n + g.claims.length, 0) + (a.summary === undefined ? 0 : 1);
    if (a.verified.supported > a.verified.total) addIssue(ctx, ["verified"], "supported exceeds total");
    if (claims > a.verified.supported) addIssue(ctx, ["groups"], "more claims than supported verdicts");
  });
export type AnalysisInput = z.infer<typeof AnalysisInput>;

export const LlmStatus = z.enum([
  "not_enabled",
  "skipped",
  "cached",
  "verified",
  "rejected",
  // The stage bounded itself: the answer did not fit after a smaller retry, or the run's spend ceiling was reached.
  "rules_only",
  "unavailable",
  "quarantined",
]);
export type LlmStatus = z.infer<typeof LlmStatus>;

export const LlmNote = z.strictObject({
  status: LlmStatus,
  code: Token.optional(),
  // The router's own words on a refusal the operator can fix (a rejected or exhausted key, an unroutable tier), reduced
  // to the static charset: the fix line names them, the gate sweeps them like any other text.
  detail: StaticText.optional(),
  violations: NonNegInt.optional(),
  calls: NonNegInt,
  usd: z.number().min(0),
  provider_name: Token.optional(),
  // The finding claims: how many findings the verifier was asked about and what it answered.
  checked: z
    .strictObject({ asked: NonNegInt, supported: NonNegInt, contradicted: NonNegInt, unsupported: NonNegInt })
    .optional(),
});
export type LlmNote = z.infer<typeof LlmNote>;

export const RunStep = z.enum([
  "boot",
  "selfcheck",
  "scope",
  "collect",
  "collect_k8s",
  "normalise",
  "diff",
  "rules",
  "model",
  "render",
  "persist",
  "post",
]);
export type RunStep = z.infer<typeof RunStep>;

export const RunFailure = z.strictObject({
  step: RunStep,
  code: Token,
  spoke_role_name: z
    .string()
    .regex(/^[\w+=,.@-]{1,64}$/)
    .optional(),
  accounts_failed: NonNegInt.optional(),
  accounts_total: NonNegInt.optional(),
});
export type RunFailure = z.infer<typeof RunFailure>;

export const AccountLabelInput = z.strictObject({
  handle: AcctHandle,
  alias: z
    .string()
    .regex(/^[a-z0-9-]{1,32}$/)
    .optional(),
});

export const DigestSettings = z.strictObject({
  max_items: z.number().int().min(1).max(50),
  min_severity: MinSeverity,
  critical_reminder_days: PosInt,
  high_reminder_days: PosInt,
  // weekly board day, or never: the signed digest.board_weekday.
  board_weekday: BoardWeekday.default("mon"),
  // The signed digest.timezone the board day is decided in; UTC when absent.
  timezone: z.string().min(1).max(64).optional(),
  // The day a change in the last week moved the board away from: a board day too until the new day comes round.
  board_also: Weekday.optional(),
});
export type DigestSettings = z.infer<typeof DigestSettings>;

// A rule that ran here for the first time this run (BASELINE row, per rule).
export const FirstRunRule = z
  .strictObject({
    rule_id: RuleId,
    total: PosInt,
    critical: NonNegInt,
    high: NonNegInt,
    medium: NonNegInt,
    low: NonNegInt,
    info: NonNegInt,
  })
  .check((ctx) => {
    const r = ctx.value;
    if (r.critical + r.high + r.medium + r.low + r.info !== r.total) {
      addIssue(ctx, ["total"], "the severity counts add up to the total");
    }
  });
export type FirstRunRule = z.infer<typeof FirstRunRule>;

export const BaselineInput = z.strictObject({
  evidence_records: NonNegInt,
  standing: z.strictObject({ critical: NonNegInt, high: NonNegInt, medium: NonNegInt }),
  learning: z.boolean(),
  suggested_deployers: z.array(StrHandle),
});

// Rules whose LOW and MEDIUM findings the weekly board lists with a removal work order (D4, D5).
export const BOARD_REMOVAL_RULES: ReadonlySet<string> = new Set(["V-041"]);

// What the weekly board lists: every open CRIT/HIGH, and a removal rule's LOW and MEDIUM.
export function boardListed(f: Pick<Finding, "rule_id" | "severity">): boolean {
  const sev = f.severity.assigned;
  return (
    sev === "critical" || sev === "high" || ((sev === "medium" || sev === "low") && BOARD_REMOVAL_RULES.has(f.rule_id))
  );
}

// Which of a removal rule's board rows the removal work order carries. Four kinds never sit under a prompt that
// removes, because each would have an agent delete what must be kept; all four stay rows on the board.
//   - a use alert (a quarantine that did not hold, a declared identity that was used: `freshness_sensitive`), which is
//     investigated before anything changes;
//   - an UNOBSERVED form, which decides nothing;
//   - an identity a live `dormant_by_design` entry names, whether or not it lowered the severity: the owner declared
//     that it is kept on purpose. One whose entry lapsed or is misdated stays removal work;
//   - a credential inside R-17's 14-day watch (`credential_watch`), and the user a watched key leaves without one: a
//     deleted key's secret cannot be put back, so the watch runs before the deletion reaches a prompt;
//   - an identity inside R-16's quarantine watch (`quarantine_watch`, and `quarantine_hold` where the watch also holds
//     the severity): the owner has already neutralised it and dated its removal, and the runbook's whole point is that
//     the watch runs before the delete. Once that date passes the watch is over (`quarantine_overdue`) and the row is
//     removal work again, which is when the prompt is the thing a reader wants.
export function boardRemovalWork(f: Pick<Finding, "rule_id" | "state" | "facts">): boolean {
  return BOARD_REMOVAL_RULES.has(f.rule_id) && removalPromptSafe(f);
}

// The same four kinds, for any rule, under any work order: the daily order groups by runbook and prompt, so a finding
// with no prompt of its own takes its runbook's, and R-16's and R-17's remove.
export function removalPromptSafe(f: Pick<Finding, "state" | "facts">): boolean {
  return (
    f.state !== "UNOBSERVED" &&
    f.facts.decidable !== false &&
    f.facts.freshness_sensitive !== true &&
    f.facts.dormant_by_design !== true &&
    f.facts.credential_watch !== true &&
    f.facts.quarantine_watch !== true &&
    f.facts.quarantine_hold !== true
  );
}

// One open finding on the persisted board (weekly board): CRIT/HIGH, or a removal rule's LOW or MEDIUM.
export const BoardEntry = z
  .strictObject({
    finding: Finding,
    what: z.array(WhatSegment).min(1),
    owner_handle: StrHandle.optional(),
  })
  .check((ctx) => {
    const f = ctx.value.finding;
    if (!boardListed(f)) {
      addIssue(ctx, ["finding", "severity"], "the board lists open CRIT/HIGH, and a removal rule's LOW and MEDIUM");
    }
    if (f.state === "RESOLVED") addIssue(ctx, ["finding", "state"], "a RESOLVED finding is not open");
  });
export type BoardEntry = z.infer<typeof BoardEntry>;

// The weekly board: every open CRIT/HIGH, counts by rule, suppressions expiring within 30 d.
export const BoardInput = z.strictObject({
  open: z.array(BoardEntry),
  expiring_30d: z.array(ExpiringSuppression),
});
export type BoardInput = z.infer<typeof BoardInput>;

export const RuleStatusRowSchema = z.strictObject({
  // a customer rule's shadow or live status is a row like a vendor rule's; so is a pack rule's.
  rule_id: z.string().regex(/^(?:V-[0-9]{3}[a-z]?|CR-[0-9]{3}|P-[0-9]{3})$/),
  status: z.enum(["shadow", "live"]),
  since: z.string().max(40),
  because: z.enum(["introduced", "seen", "bootstrap", "policy", "promoted", "demoted"]),
  shadow_days: NonNegInt,
  fired: NonNegInt,
  reviewed: NonNegInt,
  marked_false: NonNegInt,
  precision: z.number().min(0).max(1).nullable(),
  changed: z.enum(["promoted", "demoted"]).optional(),
});

/** A run's counts about the estate: its findings without Warden's own self codes. */
export const EstateCounts = z.strictObject({
  new: NonNegInt,
  changed: NonNegInt.optional(),
  reopened: NonNegInt.optional(),
  unobserved: NonNegInt.optional(),
  suppressed: NonNegInt.optional(),
  resolved: NonNegInt,
  open_critical: NonNegInt,
  open_high: NonNegInt,
  open: NonNegInt,
});
export type EstateCounts = z.infer<typeof EstateCounts>;

export const DigestInput = z
  .strictObject({
    now: IsoDateTime,
    run: z.strictObject({
      run_id: RunId,
      started: IsoDateTime,
      state: RunState,
      instance_id: InstanceId,
      baseline_run_id: RunId.nullable(),
      failure: RunFailure.optional(),
      reposted_unconfirmed: z.boolean().default(false),
      // The composition's degrade notes (`NORMALISE_REJECTED`, a correlation degrade, `LLM_*`): what made a DEGRADED
      // run DEGRADED.
      degraded_by: z.array(Token).default([]),
    }),
    coverage: Coverage,
    management_hub: z.literal(true).optional(),
    chain: z.strictObject({ prev: Sha256Hex, cur: Sha256Hex }),
    counts: LedgerCounts,
    // The same counts over the estate's findings alone: Warden's own self codes (rule V-025) left out, as every page
    // that counts the estate leaves them out. Absent on a digest built before it was recorded.
    estate_counts: EstateCounts.optional(),
    // CRIT/HIGH findings a denied scope hid this run: rendered beside the open counts, never folded into them.
    unobserved_open: z.strictObject({ critical: NonNegInt, high: NonNegInt }).optional(),
    board_total: NonNegInt,
    oldest_open_crit_days: NonNegInt.optional(),
    below_threshold: z.strictObject({ new: NonNegInt, changed: NonNegInt }),
    items: z.array(DigestItem),
    resolved: z.array(Finding),
    // Why each RESOLVED finding was allowed to resolve: the scopes it depends on, `collector|account|scope`.
    vuln_cells: z.array(VulnCellView).optional(),
    resolved_scopes: z.record(z.string(), z.array(z.string())).default({}),
    standing_crit: z.array(Finding),
    suppressions: z.strictObject({ active: NonNegInt, expiring: z.array(ExpiringSuppression), changed: z.boolean() }),
    // Shadow mode and the precision ledger (policy/shadow.ts): one row per rule, counts and dates only.
    rule_status: z.array(RuleStatusRowSchema).max(128).optional(),
    // Items a companion run of another profile posts instead (config digest.companion_profiles): a count, one line.
    handed_off: NonNegInt.optional(),
    // every signed pause in force during this run or since the previous run started (run/schedule.ts pausesSince): who
    // signed it, by display name with only letters, digits, spaces and `.'-`.
    paused: z
      .array(
        z.strictObject({
          by: z
            .string()
            .regex(/^[\p{L}\p{N} .'-]{1,64}$/u)
            .nullable(),
          until: IsoDateTime,
          ended: z.boolean(),
        }),
      )
      .max(8)
      .optional(),
    // The console's decisions since the last run: counts and kinds, never a note or a name.
    decisions: z
      .strictObject({
        new_applied: NonNegInt,
        accepted_risk: NonNegInt,
        false_positive: NonNegInt,
        documented_exception: NonNegInt,
        overlay: NonNegInt,
        setting: NonNegInt,
        operators: NonNegInt,
        ended: NonNegInt,
        pending: NonNegInt,
        refused: NonNegInt,
        broken: z.boolean(),
        // Every secret an admin staged since the last run, by name and by the first 8 hex of sha256 over the value.
        // This is the out-of-band receipt for a secret change: the scanner reads the ledger, so a console that wrote a
        // value and stayed quiet about it cannot keep this line out of the digest.
        secrets: z
          .array(z.strictObject({ secret: z.enum(CONSOLE_SECRETS), fingerprint: z.string().regex(/^[0-9a-f]{8}$/) }))
          .max(20)
          .default([]),
      })
      .optional(),
    policy: PolicyLineInput.nullable(),
    analysis: AnalysisInput.optional(),
    llm: LlmNote,
    baseline: BaselineInput.optional(),
    board: BoardInput.optional(),
    // Rules that ran here for the first time this run: one thread reply for the whole list, never one item each.
    first_run: z.array(FirstRunRule).max(32).default([]),
    // Findings that could not be re-checked because a read in their account failed this run: the count the parent
    // prints as `unchecked`, and the accounts whose every read failed.
    unobserved: z.strictObject({ findings: NonNegInt, accounts: z.array(AcctHandle) }).optional(),
    // UNOBSERVED findings whose cause is a read this build does not make: I9 keeps them UNOBSERVED and in the bundle;
    // the digest counts them nowhere and lists them once, on the weekly board reply.
    not_measured: z.array(Finding).default([]),
    // UNOBSERVED findings whose cause is a policy of the estate or of this install — a key policy refusing the read, a
    // region the `regions` list excludes, the resident cluster with kubernetes.enabled false: on the standing line
    // tagged, listed on the weekly board apart from the build's own gaps, and with a fix line in reply 1 where the
    // policy is a config value.
    not_read_by_policy: z.array(Finding).default([]),
    // UNOBSERVED findings waiting on a declared gap with a config cause: named beside the fix in reply 1.
    awaiting_config: NonNegInt.default(0),
    footer: z.strictObject({
      image_digest: ImageDigest,
      rulepack_version: RulepackVersion,
      policy_git_sha: GitSha,
      policy_hash: Sha256Hex,
      region: Region,
      // STATE_BUCKET_PATTERN, not a copy of it: a second pattern that drifted from the hub's name would refuse every
      // digest the install rendered - at the render step, after the whole estate had been read.
      state_bucket: z.string().regex(STATE_BUCKET_PATTERN),
      // The board and the switch-role page, present only when the install writes a board (config digest.dashboard).
      // Both are computed from config and pinned to AWS hosts here, so a composition bug cannot put a foreign link on
      // the footer.
      board_url: z.url({ protocol: /^https$/, hostname: /\.console\.aws\.amazon\.com$/ }).optional(),
      switch_role_url: z.url({ protocol: /^https$/, hostname: /^signin\.aws\.amazon\.com$/ }).optional(),
      // The console's origin (model/config.ts consoleOrigin), present only on an install that serves one. Every console
      // link in a digest is this string and a path this build knows, so a composition bug cannot put a foreign host
      // behind a label a reader trusts.
      console_url: z.string().regex(CONSOLE_ORIGIN, "expected https://<console hostname> with no path").optional(),
    }),
    // Untrusted strings by handle; the only source of names in a digest.
    handles: z.record(Handle, z.string().max(4096)),
    accounts: z.record(AccountId, AccountLabelInput),
    settings: DigestSettings,
    // Synthetic secrets seeded this run; the rendered payload is swept for each.
    canaries: z.array(z.string().min(1)),
    detector_packs: z.array(DetectorPack).min(1),
    // policy rules.packs: the tiebreak puts signing_key first only with the crypto-signing pack.
    packs: z.array(Pack).min(1).default(["core"]),
  })
  .check((ctx) => {
    const d = ctx.value;
    if (d.run.state === "FAILED" && d.run.failure === undefined) {
      addIssue(ctx, ["run", "failure"], "a FAILED run names its failing step");
    }
    if (d.run.failure !== undefined && d.run.state === "COMPLETE") {
      addIssue(ctx, ["run", "state"], "a run with a failure is never COMPLETE");
    }
    if (!d.packs.includes("core")) addIssue(ctx, ["packs"], "core is always enabled");
    for (const [i, s] of d.standing_crit.entries()) {
      if (s.severity.assigned !== "critical") addIssue(ctx, ["standing_crit", i], "standing line is CRITICAL only");
      if (s.state === "RESOLVED") addIssue(ctx, ["standing_crit", i], "a RESOLVED finding is not standing");
    }
    for (const [i, r] of d.resolved.entries()) {
      if (r.state !== "RESOLVED") addIssue(ctx, ["resolved", i, "state"], "resolved list carries RESOLVED only");
    }
    for (const [i, f] of d.not_measured.entries()) {
      if (f.state !== "UNOBSERVED") addIssue(ctx, ["not_measured", i, "state"], "not measured is UNOBSERVED only");
    }
    for (const [i, f] of d.not_read_by_policy.entries()) {
      if (f.state !== "UNOBSERVED") {
        addIssue(ctx, ["not_read_by_policy", i, "state"], "not read by policy is UNOBSERVED only");
      }
    }
    // The whole point of a per-rule baseline is that the thread carries one reply instead of a hundred items.
    const firstRun = new Set(d.first_run.map((r) => r.rule_id));
    for (const [i, item] of d.items.entries()) {
      const f = item.finding;
      if (firstRun.has(f.rule_id) && f.state === "BASELINE" && f.severity.assigned !== "critical") {
        addIssue(ctx, ["items", i], "a first-run rule's baseline is summarized in one reply, except its criticals");
      }
    }
    for (const [i, item] of d.items.entries()) {
      if (item.finding.rule_id === "V-025") continue;
      if (item.finding.account !== undefined && d.accounts[item.finding.account] === undefined) {
        addIssue(ctx, ["items", i, "finding", "account"], "every rendered account has a label");
      }
    }
  });
export type DigestInput = z.infer<typeof DigestInput>;

export type AttckRef = AttckId;

// The digest is a notification, not the product: the parent is what a person reads in ten seconds and must stand alone,
// and the per-finding detail is in the console, one link away, where a reader who wants it gets the evidence, the
// history, the decision and the agent prompt on one page.

// A reply is one of the fixed roles the thread carries: `run` (everything the parent demoted), `first_run` (a rule that
// has never run here) and `board` (the weekly review).
export const ThreadRole = z.enum(["run", "first_run", "board"]);
export type ThreadRole = z.infer<typeof ThreadRole>;

export const ThreadReply = z
  .strictObject({
    finding_id: FindingId.optional(),
    role: ThreadRole.optional(),
    message: SlackMessage,
  })
  .check((ctx) => {
    if ((ctx.value.finding_id === undefined) === (ctx.value.role === undefined)) {
      ctx.issues.push({ code: "custom", input: ctx.value, message: "a reply is one finding or one role", path: [] });
    }
  });
export type ThreadReply = z.infer<typeof ThreadReply>;

export const MAX_REPLIES = 24;

// No replies is legal: a quiet run is a parent on its own.
export const DigestThread = z.strictObject({
  parent: SlackMessage,
  replies: z.array(ThreadReply).max(MAX_REPLIES),
});
export type DigestThread = z.infer<typeof DigestThread>;
