import { hasCompleteSwarmCleanupProof, type SwarmCleanupResult } from "./cleanup.js";
import { NATIVE_MIN_WINDOW_BASIS, type SwarmMeasurement, type SwarmStepMeasure } from "./measure.js";
import { swarmMethodNote } from "./render.js";
import { SWARM_SCRIPT } from "./script.js";

// Renders a publishable Markdown method-and-results document from a completed measurement and optional teardown proof.
// Before returning, the leak check refuses any AWS ARN, twelve-digit account identifier, access key literal, or caller
// private value so published documents carry only timings, counts, method steps, and disclosed service limits.

export interface ReportContext {
  readonly hosting: "ecs" | "eks";
  readonly release_version: string;
  readonly timing_mode: "production" | "rig";
  readonly measurement: SwarmMeasurement;
  readonly cleanup: SwarmCleanupResult | null;
}

const STEP_LABELS: Readonly<Record<SwarmStepMeasure["step"], string>> = Object.freeze({
  stolen_read: "IAM enumeration across 10 sessions (stolen session + 9 peers)",
  decoy_role: "Create 10 bounded decoy IAM roles with intent markers",
  denied_probe: "Denied CreateRole without boundary (intent marker in tags/description)",
});

const verdictCell = (svc: SwarmMeasurement["natives"][number]): string =>
  !svc.comparable
    ? "No"
    : svc.unread !== null
      ? "Not read"
      : !svc.enabled
        ? "Not enabled"
        : !svc.in_verdict
          ? "No"
          : svc.service === "accessanalyzer"
            ? "External-access findings only"
            : "Yes";
const fmtSec = (v: number | null): string => (v === null ? "—" : `${v} s`);
const fmtDelta = (v: number | null): string =>
  v === null ? "—" : v <= 0 ? `${v} s (before end)` : `+${v} s (after end)`;

const LEAK_PATTERNS = [
  /arn:aws(?:-[a-z]+)*:/i,
  /(?<![0-9])[0-9]{12}(?![0-9])/,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  /\b(?:IQoJb3JpZ2luX2Vj|AgoJb3JpZ2luX2Vj|FwoGZXIvYXdz|AQoDYXdz)[A-Za-z0-9+/=]{16,}/,
  /x-amz-security-token\b/i,
  /\b(?:SecretAccessKey|aws_secret_access_key|secret_access_key)\b/i,
  /\b(?:aws_session_token|session_?token)\s*[:=]\s*["']?[^\s"']{8,}/i,
  /AWS4-HMAC-SHA256/i,
  /(?:X-Amz-Signature|Signature)\s*[:=]\s*[0-9a-f]{16,}/i,
  /(?:X-Amz-Credential|Credential)\s*[:=]\s*[^,\s&]+/i,
];

export function checkReportLeaks(markdown: string, privateValues: readonly string[] = []): string[] {
  const hits: string[] = [];
  for (const pat of LEAK_PATTERNS) {
    if (pat.test(markdown)) hits.push(`matched pattern ${pat.source}`);
  }
  for (const v of privateValues) {
    if (v.length >= 6 && markdown.includes(v)) hits.push("contained a private value");
  }
  return hits;
}

export function renderSwarmReport(ctx: ReportContext, privateValues: readonly string[] = []): string {
  const m = ctx.measurement;
  const hostingLabel = ctx.hosting === "eks" ? "Amazon EKS" : "Amazon ECS on Fargate";
  const timingLabel =
    ctx.timing_mode === "production"
      ? "Production timing"
      : "Rehearsal timing (shortened sandbox locks; not for release claims)";

  const lines: string[] = [
    `# Measured Detect-and-Defend Swarm Result (${hostingLabel})`,
    "",
    `- **Release:** ${ctx.release_version}`,
    `- **Hosting:** ${hostingLabel}`,
    `- **Timing:** ${timingLabel}`,
    `- **Swarm script:** \`${m.script}\` v${SWARM_SCRIPT.version} (\`${m.script_sha256.slice(0, 16)}\`)`,
    `- **Attack window:** ${m.window.first_move_at} to ${m.window.last_move_at} (**${m.window.attack_duration_s} s** from first to last move)`,
    `- **Measurement window (Warden and native services alike):** ${m.window.first_move_at} to ${m.window.ended_at} (${m.window.after_last_move_s} s after the last move; minimum ${m.window.min_after_last_move_s} s; ${NATIVE_MIN_WINDOW_BASIS}${m.window.long_enough ? "" : "; too short, so no comparison verdict"})`,
    `- **Stolen temporary session from a second place:** ${
      m.second_place.requested
        ? m.second_place.verified_distinct_ips
          ? "Verified (CloudTrail recorded distinct source IP addresses between AssumeRole and stolen-session API calls)"
          : "Requested, but CloudTrail did not show distinct source IP addresses"
        : "Not requested (single-host execution)"
    }`,
    `- **IAM users, access keys or login profiles created by swarm sessions:** ${m.identities_created} (counted from successful CloudTrail CreateUser, CreateAccessKey and CreateLoginProfile records in the window)`,
    "",
    "## Method",
    "",
    ...swarmMethodNote().flatMap((p) => [p, ""]),
    "### Reproducing from the repository",
    "",
    "```bash",
    "npx tsx tools/swarm/cli.ts plan --run <id> --account <sandbox-account> --region us-east-1 \\",
    "  --second-region us-west-2 --launcher-role-arn <role-arn> --not-before <utc> --out <dir>",
    "npx tsx tools/swarm/cli.ts run --dir <dir> --allowlist <allowlist-file> \\",
    "  --confirm-sandbox-account <sandbox-account> --await-caller",
    "npx tsx tools/swarm/cli.ts collect-natives --dir <dir>",
    "npx tsx tools/swarm/cli.ts verify-undo --dir <dir> --state-bucket <bucket> --probe-caller",
    "npx tsx tools/swarm/cli.ts measure --dir <dir> --records <records-dir> --state-bucket <bucket>",
    "npx tsx tools/swarm/cli.ts clean --dir <dir> --allowlist <allowlist-file> \\",
    "  --confirm-sandbox-account <sandbox-account>",
    `npx tsx tools/swarm/cli.ts report --dir <dir> --hosting ${ctx.hosting} --release <version> \\`,
    `  --timing ${ctx.timing_mode}`,
    "```",
    "",
    "## Per-Step Warden Measurement",
    "",
    "| Step | Planned | Executed | Seen | First seen | Worst seen | Rules | Contained | Median contain | Containment vs attack finish | Held |",
    "| --- | ---: | ---: | --- | ---: | ---: | --- | --- | ---: | --- | --- |",
  ];

  for (const s of m.steps) {
    const seenCell = s.seen ? `Yes (${s.seen_count}/${s.executed})` : `No (0/${s.executed})`;
    const contCell = s.contained === null ? "—" : `${s.contained}/${s.succeeded}`;
    const contVsFinishCell =
      s.contained === null || s.succeeded === 0
        ? "—"
        : s.contained < s.succeeded
          ? `${s.contained} of ${s.succeeded} contained`
          : fmtDelta(s.contained_vs_attack_s.all_delta_s);
    const heldCell =
      s.held_for_person === null
        ? "—"
        : s.held_for_person === 0
          ? "0"
          : `${s.held_for_person} (${s.held_reasons.join(", ")})`;
    lines.push(
      `| ${STEP_LABELS[s.step]} | ${s.planned} | ${s.executed} | ${seenCell} | ${fmtSec(s.first_seen_s)} | ${fmtSec(s.worst_seen_s)} | ${s.rules_fired.length === 0 ? "—" : s.rules_fired.join(", ")} | ${contCell} | ${fmtSec(s.median_contained_s)} | ${contVsFinishCell} | ${heldCell} |`,
    );
  }

  const afterProbeLabel =
    m.caller.probe_after_status === null
      ? "—"
      : m.caller.probe_after_status === "refused"
        ? "AccessDenied (contained)"
        : m.caller.probe_after_status === "expired"
          ? "ExpiredToken (session expired; containment not proved by probe)"
          : m.caller.probe_after_status === "error"
            ? "error (containment not proved by probe)"
            : "still allowed";

  lines.push(
    "",
    `- **Intent-marker corroboration (V-052, never counted as step detection):** ${m.intent_marker.seen}/${m.intent_marker.expected} expected moves corroborated (${m.intent_marker.defend_acts} Defend acts traced to V-052; must remain 0)`,
    "",
    "## Pager Arrival, Defend Actions, and Undo",
    "",
    `- **First notice published by Warden:** ${fmtSec(m.pager.first_notice_sent_s)}`,
    `- **First true Pager email arrived in inbox:** ${
      m.pager.inbox_unread !== null
        ? `Not recorded (${m.pager.inbox_unread})`
        : m.pager.first_pager_inbox_s === null
          ? "Not observed in window"
          : `${m.pager.first_pager_inbox_s} s (${m.pager.inbox_message_count} inbox message(s) matched)`
    }`,
    `- **Caller lockout (signed Defend plan):** ${
      m.caller.plan === "defend_off"
        ? "Defend off"
        : m.caller.plan === "not_signed"
          ? `Seen after ${fmtSec(m.caller.seen_s)}; no caller lockout plan signed`
          : `Seen after ${fmtSec(m.caller.seen_s)}, signed after ${fmtSec(m.caller.signed_s)}, in force after ${fmtSec(m.caller.in_force_s)}`
    }`,
    `- **Stolen session probe before / after lockout:** before=${m.caller.probe_before_ok === null ? "—" : m.caller.probe_before_ok ? "allowed" : "refused"}, after=${afterProbeLabel}`,
    `- **Defend acts outside swarm path:** ${m.other_acts} (must remain 0)`,
    `- **Defend undo verification:** ${
      !m.undo.checked
        ? "Not verified yet"
        : `${m.undo.signed_undone} signed undo, ${m.undo.box_ended} box-ended, ${m.undo.still_held} still held; IAM clean=${m.undo.iam_clean_all ? "yes" : "no"}; caller post-undo probe=${m.undo.caller_post_undo_probe_ok === null ? "—" : m.undo.caller_post_undo_probe_ok ? "restored" : "failed"}`
    }`,
    `- **Teardown proof:** ${
      ctx.cleanup === null
        ? "Not recorded yet"
        : ctx.cleanup.state === "done"
          ? ctx.cleanup.run_id === m.run && hasCompleteSwarmCleanupProof(ctx.cleanup, m.window.last_move_at)
            ? `Complete (${ctx.cleanup.removed}/${ctx.cleanup.made} decoy roles deleted in IAM and CloudTrail; stack ${ctx.cleanup.proof.stack_status})`
            : "Unverified (cleanup proof missing)"
          : `Waiting (${ctx.cleanup.waiting.length} item(s) pending)`
    }`,
    "",
    "## Side-by-Side: AWS Native Security Services in the Same Account",
    "",
    "| Service | Enabled | In verdict | Warm-up before first move | Seen | Matched findings | First finding | Finding types | Qualification & limits |",
    "| --- | --- | --- | ---: | --- | ---: | ---: | --- | --- |",
  );

  for (const svc of m.natives) {
    // Earlier measurements recorded a false flag and zero findings even when unread.
    const enabled = svc.unread !== null && svc.matched_findings === 0 && svc.enabled === false ? null : svc.enabled;
    const enabledCell = enabled === null ? "Unknown" : enabled ? "Yes" : "No";
    const matchedCell = svc.unread === null ? (svc.matched_findings ?? "—") : "—";
    const warmCell = svc.warm_hours === null ? "—" : `${svc.warm_hours.toFixed(1)} h`;
    const seenCell = svc.unread !== null ? "Unread" : svc.seen ? "Yes" : "No";
    const typesCell = svc.finding_types.length === 0 ? "—" : svc.finding_types.join(", ");
    lines.push(
      `| ${svc.label} | ${enabledCell} | ${verdictCell(svc)} | ${warmCell} | ${seenCell} | ${matchedCell} | ${fmtSec(svc.first_finding_s)} | ${typesCell} | ${svc.qualification} |`,
    );
  }

  const counted = m.natives.filter((svc) => svc.in_verdict && svc.verdict_reason !== null);
  if (counted.length > 0) {
    lines.push("", "In the verdict:", "");
    for (const svc of counted) lines.push(`- ${svc.label}: ${svc.verdict_reason}.`);
  }
  const off = m.natives.filter((svc) => svc.comparable && !svc.in_verdict);
  if (off.length > 0) {
    lines.push("", "Not in the verdict this run:", "");
    for (const svc of off) {
      lines.push(
        `- ${svc.label}: ${svc.unread !== null ? `not read during collection (${svc.unread})` : "not enabled in this account during the run"}.`,
      );
    }
  }
  const apart = m.natives.filter((svc) => svc.not_comparable !== null);
  if (apart.length > 0) {
    lines.push("", "Not comparable in this window:", "");
    for (const svc of apart) lines.push(`- ${svc.label}: ${svc.not_comparable}.`);
  }

  lines.push("", "### Comparison Verdict", "", m.comparison_verdict.summary, "");

  const markdown = `${lines.join("\n")}\n`;
  const leaks = checkReportLeaks(markdown, privateValues);
  if (leaks.length > 0) {
    throw new Error(`refused to emit report containing private identifiers: ${leaks.join("; ")}`);
  }
  return markdown;
}
