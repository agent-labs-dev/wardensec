import { createHash } from "node:crypto";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import { PRICES } from "../../footprint/list-prices.js";
import type {
  AgentsView,
  Feature,
  Footprint,
  HardenView,
  NeedsYou,
  PostureStory,
  PostureTheme,
  PostureView,
  Sentence,
  SeverityShown,
} from "../model/cases.js";
import { estate, POSTURE_THEMES, say } from "../model/cases.js";
import { themeOfRule } from "../pages/findings-links.js";
import { hardenAnchor } from "../pages/harden.js";
import { DEMO_MODELS, demoUlid, iso } from "./demo-plans.js";

// Demo footprint for the reference installation in us-east-1.
const HOURS = PRICES.hoursPerMonth;
const round = (n: number) => Math.round(n * 100) / 100;
// The agents' budgets at the release's defaults, which the demo ledger leaves as they are: the day's cap, and the
// ceiling while a case is open, which is the cap plus the attack reserve (run/live-snapshot.ts adds the two the same way).
const DAY_CAP_USD = (POLICY_DEFAULTS["agents.budget.day_usd"] as number) / 100;
const ATTACK_RESERVE_USD = (POLICY_DEFAULTS["agents.budget.attack_reserve_usd"] as number) / 100;
const ATTACK_CEILING_USD = DAY_CAP_USD + ATTACK_RESERVE_USD;

export function demoFootprint(modelsTodayUsd: number): Footprint {
  const lines: Footprint["lines"] = [
    {
      id: "hub-endpoints",
      item: "Hub interface endpoints (16, two zones)",
      place: "hub",
      why: "Lets the scanner and the agents reach AWS APIs without the internet.",
      usd_month: round(16 * 2 * PRICES.interfaceEndpointHourPerAz * HOURS),
      basis: "16 endpoints in two zones",
    },
    {
      id: "edge-alb",
      item: "Console load balancer",
      place: "edge",
      why: "Serves this console behind your sign-in provider.",
      usd_month: round(PRICES.albHour * HOURS),
      basis: "One load balancer, plus capacity units",
    },
    {
      id: "edge-waf",
      item: "Console web firewall",
      place: "edge",
      why: "Rate-limits and filters the console's one public address.",
      usd_month: PRICES.wafWebAclMonth + 3 * PRICES.wafRuleMonth,
      basis: "One web ACL with three rules",
    },
    {
      id: "node",
      item: "Dedicated node (one t3.medium) and its volume",
      place: "cluster",
      why: "Runs the four Warden workloads apart from yours.",
      usd_month: round(PRICES.nodeHour * HOURS + 20 * PRICES.gp3GibMonth),
      basis: "One t3.medium and 20 GiB of gp3 storage",
    },
    {
      id: "kms-secrets",
      item: "KMS keys (2) and secrets (4)",
      place: "hub",
      why: "Encrypt the ledger and state, and hold the console's two settable secrets.",
      usd_month: round(2 * PRICES.kmsKeyMonth + 4 * PRICES.secretMonth),
      basis: "Two keys and four secrets",
    },
    {
      id: "lane",
      item: "Live-event reader: rules, queue and forwarders",
      place: "member",
      why: "Brings each account's management events to the hub within seconds.",
      usd_month: 2 * PRICES.eventBridgeCrossAccountPerMillion,
      basis: "Two million events a month",
    },
    {
      id: "logs",
      item: "Warden's own logs and watchdog stream",
      place: "hub",
      why: "Every request, act and decision, append-only.",
      usd_month: 3 * PRICES.logsPerGb,
      basis: "3 GB ingested",
    },
    {
      id: "buckets",
      item: "State and ledger buckets",
      place: "hub",
      why: "Run results and the signed ledger, the ledger under Object Lock.",
      usd_month: round(30 * PRICES.s3StandardGibMonth),
      basis: "30 GB of S3 Standard",
    },
    {
      id: "defend-nat",
      item: "Defend NAT gateway",
      place: "defend",
      why: "Gives the verifier one owned address the countdown policy can name.",
      usd_month: round(PRICES.natGatewayHour * HOURS),
      basis: "One gateway, plus data processed",
    },
    {
      id: "defend-sts",
      item: "Defend STS endpoint (one zone)",
      place: "defend",
      why: "Lets the verifier take its act role without leaving the VPC.",
      usd_month: round(PRICES.interfaceEndpointHourPerAz * HOURS),
      basis: "One endpoint in the NAT gateway's zone",
    },
    {
      id: "bedrock",
      item: "Agents on Bedrock",
      place: "bedrock",
      why: "Triage, investigation, hunting and chat; never more than the daily ceiling.",
      usd_month: null,
      basis: "usage; see the model line",
    },
  ];
  const fixed = round(lines.reduce((sum, l) => sum + (l.usd_month ?? 0), 0));
  return {
    lines,
    usd_month_fixed: fixed,
    usage_note: "Plus data through the endpoints and the agents' usage, which the daily ceilings bound.",
    price_source: PRICES.source,
    models: {
      today_usd: round(modelsTodayUsd),
      ceiling_day_usd: DAY_CAP_USD,
      attack_ceiling_day_usd: ATTACK_CEILING_USD,
      month_estimate_usd: 18.4,
      estimate_basis: "the last 7 days ($4.29) projected over the month",
      last_7_days_usd: [0.41, 0.58, 0.66, 0.52, 0.71, 0.63, 0.78],
    },
  };
}

export const DEMO_FEATURES: readonly Feature[] = [
  {
    feature_id: "bedrock-lead",
    title: "Bedrock model access: lead",
    state: "on",
    adds: "Investigates active cases, writes the checked narrative, explains plans and answers the chat.",
    usd_month: { low: 4, high: 25 },
    price_basis: `measured token profile for accounts of this size; spending stops at $${DAY_CAP_USD} a day ($${ATTACK_CEILING_USD} a day with the $${ATTACK_RESERVE_USD} case-open reserve)`,
    how: "Enabled at install; the model is pinned at your first signature, as Settings shows it.",
  },
  {
    feature_id: "bedrock-triage",
    title: "Bedrock model access: triage",
    state: "on",
    adds: "Triages every new finding and live-event reader hit within seconds, so the lead model is spent only where it matters.",
    usd_month: { low: 1, high: 6 },
    price_basis: "about 1,500 short calls a month",
    how: "Enabled at install.",
  },
  {
    feature_id: "bedrock-hunt",
    title: "Bedrock model access: hunt",
    state: "off",
    adds: "Looks across runs every hour for slow, multi-step activity no single finding shows, and drafts hardening proposals.",
    usd_month: { low: 3, high: 12 },
    price_basis: "one hourly pass over the run deltas",
    how: "Request access to the hunt model on the Bedrock model-access page, then sign the agents.models setting.",
  },
  {
    feature_id: "s3-data-events",
    title: "CloudTrail data events on your sensitive buckets",
    state: "partial",
    adds: "Shows who read which objects. On for prod-customer-exports only: Warden cannot say what was read from prod-invoices or prod-ledger-archive.",
    usd_month: { low: 4, high: 30 },
    price_basis: "CloudTrail data events recorded",
    how: "Add prod-invoices and prod-ledger-archive to the trail's data event selectors; Warden reads them with its existing role.",
  },
  {
    feature_id: "org-trail",
    title: "An organization trail",
    state: "off",
    adds: "Every account's events in one place, including accounts created after install, so a new account is never unwatched.",
    usd_month: { low: 0, high: 12 },
    price_basis: "Additional copies of management events recorded",
    how: "Create it from the management account; Warden finds it on the next full read.",
  },
  {
    feature_id: "eks-audit",
    title: "EKS audit logs on all clusters",
    state: "partial",
    adds: "Shows who did what inside Kubernetes. On for 2 of your 3 clusters.",
    usd_month: { low: 15, high: 60 },
    price_basis: `$${PRICES.logsPerGb.toFixed(2)} a GB ingested into CloudWatch Logs`,
    how: "Turn on the audit log type for the third cluster in the EKS console.",
  },
  {
    feature_id: "vpc-flow-logs",
    title: "VPC flow logs",
    state: "off",
    adds: "Shows where an isolated instance tried to connect, and which addresses talked to your workloads.",
    usd_month: { low: 10, high: 45 },
    price_basis: "Flow log volume delivered to S3",
    how: "Enable flow logs to S3 on the production VPCs; Warden reads the bucket with its existing role.",
  },
];

function sev(word: SeverityShown["word"], because: Sentence, level: "proven" | "strong" | "partial"): SeverityShown {
  return {
    word,
    because,
    confidence: {
      level,
      basis: {
        statements_confirmed: level === "proven" ? 4 : 3,
        claim_kinds: 2,
        evidence_records: 6,
        independent_sources: 2,
        undecidable: 0,
      },
    },
  };
}

/** The board rows the Risks page reads: enough of a finding to place it in a risk and a theme. */
export interface StoryRow {
  readonly fid: string;
  readonly rule_id: string;
  readonly title: string;
  readonly severity: keyof PostureTheme["open"];
  readonly state: string;
  readonly resources: readonly { readonly name?: string | undefined }[];
}

const OPEN_STATES: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);
const isOpenRow = (r: StoryRow): boolean => OPEN_STATES.has(r.state);
const tail = (name: string | undefined): string => (name ?? "").split(/[/:]/).at(-1) ?? "";

/** The open rows of one check, on the named resources when names are given. */
function rowsOf(board: readonly StoryRow[], rule: string, title: string, names?: readonly string[]): string[] {
  return board
    .filter((r) => isOpenRow(r) && r.rule_id === rule && r.title === title)
    .filter((r) => names === undefined || r.resources.some((x) => names.includes(tail(x.name))))
    .map((r) => r.fid);
}

/**
 * The ranked posture stories (A1.9), each naming the open board rows it closes: the rows are found on the board by
 * their check and resource, so every story's count is the rows its link opens. A story whose rows the board does not
 * hold is not told. Every open critical row is behind a story, ranked first by severity (tools/demo-guard.ts holds it).
 */
export function demoPosture(board: readonly StoryRow[]): PostureStory[] {
  const ci = [
    ...rowsOf(board, "V-004", "New access key on a user whose existing key is aged (180 d) or idle (30 d)", [
      "ci-deploy-bot",
    ]),
    ...rowsOf(board, "V-010", "IAM privilege-escalation actions allowed on Resource *", ["ci-deploy-bot"]),
  ];
  const readers = rowsOf(board, "V-041", "IAM role with no recorded use in 90 days; consumer status unknown", [
    "exports-reader-legacy",
    "partner-sync-2024",
  ]);
  const endpoint = rowsOf(board, "V-014a", "EKS API endpoint public to any address", ["prod-eu"]);
  const unlogged = rowsOf(board, "V-002", "S3 data events not recorded for a sensitive bucket");
  const mfa = rowsOf(board, "V-022", "Console user with a password and no MFA");
  const publicBuckets = rowsOf(board, "V-015", "Bucket readable by anyone");
  const publicDatabases = rowsOf(board, "V-014", "Publicly accessible database open to the internet on its port");
  const closes = (ids: readonly string[]) => ({ findings: ids.length, paths: 0 });
  const stories: Omit<PostureStory, "rank">[] = [
    {
      story_id: "p/ci-key",
      theme: "identity",
      severity: sev("critical", say`An old CI key that can create new users.`, "proven"),
      sentence: say`Your CI login ${estate("ci-deploy-bot")} uses a 412-day-old key that can create new users.`,
      why: say`A key this old has had a long time to be copied, and this one can create new users, so one leak becomes many.`,
      fix: say`Move CI to the OIDC role ${estate("ci-deploy-oidc")} and delete the key.`,
      closes: closes(ci),
      finding_ids: ci,
    },
    {
      story_id: "p/public-buckets",
      theme: "exposure",
      severity: sev("critical", say`Buckets anyone on the internet can read.`, "proven"),
      sentence: say`${publicBuckets.length} buckets can be read by anyone on the internet.`,
      why: say`Anyone who learns a bucket's name can copy everything in it, and nothing tells you it happened.`,
      fix: say`Turn on Block Public Access for the account, then remove the public grants from the ${publicBuckets.length} buckets.`,
      closes: closes(publicBuckets),
      finding_ids: publicBuckets,
    },
    {
      story_id: "p/public-databases",
      theme: "exposure",
      severity: sev("critical", say`Databases open to the internet.`, "proven"),
      sentence: say`${publicDatabases.length} databases accept connections from the internet on their port.`,
      why: say`A database reachable from anywhere is one leaked or guessed password away from a full copy.`,
      fix: say`Make the ${publicDatabases.length} databases private, or allow only your application's security group.`,
      closes: closes(publicDatabases),
      finding_ids: publicDatabases,
    },
    {
      story_id: "p/exports-bucket",
      theme: "data",
      severity: sev("high", say`Customer data readable by unused roles.`, "strong"),
      sentence: say`Customer data in ${estate("prod-customer-exports")} can be read by ${readers.length} roles nobody uses.`,
      why: say`Unused readers are what someone else borrows; nobody would notice the reads.`,
      fix: say`Remove the ${readers.length} unused roles from the bucket policy.`,
      closes: closes(readers),
      finding_ids: readers,
    },
    {
      story_id: "p/eks-endpoint",
      theme: "clusters",
      severity: sev("high", say`Cluster control is open to the internet.`, "proven"),
      sentence: say`Cluster ${estate("prod-eu")} can be reached from anywhere on the internet.`,
      why: say`A stolen kubeconfig works from anywhere; a private or allowlisted endpoint makes it useless off your network.`,
      fix: say`Restrict the endpoint to your office and CI ranges, or make it private.`,
      closes: closes(endpoint),
      finding_ids: endpoint,
    },
    {
      story_id: "p/data-events",
      theme: "logging",
      severity: sev("medium", say`No record of who reads sensitive buckets.`, "proven"),
      sentence: say`Only 1 of ${unlogged.length + 1} sensitive buckets, ${estate("prod-customer-exports")}, records who reads it.`,
      why: say`Without data events, a case can say a bucket was reachable, never whether it was read.`,
      fix: say`Turn on read logging for the other ${unlogged.length}.`,
      closes: closes(unlogged),
      finding_ids: unlogged,
    },
    {
      story_id: "p/console-mfa",
      theme: "identity",
      severity: sev("medium", say`Console passwords without MFA.`, "proven"),
      sentence: say`${mfa.length} IAM users can sign in to the console without MFA.`,
      why: say`A phished password is a session; MFA makes it a dead end.`,
      fix: say`Require MFA, or move the ${mfa.length} people to your identity provider.`,
      closes: closes(mfa),
      finding_ids: mfa,
    },
  ];
  return stories.filter((p) => p.finding_ids.length > 0).map((p, i) => ({ ...p, rank: i + 1 }));
}

/**
 * The themes' tally and the week's change, counted from the board's open rows by the theme of each row's rule
 * (findings-links.ts themeOfRule), the same function the findings list filters a theme by. Each trend ends at the
 * theme's open total; opened and closed are the rows that came back or are new, and the rows fixed.
 */
export function demoPostureView(T0: number, board: readonly StoryRow[], posture: readonly PostureStory[]): PostureView {
  const days = (from: number, to: number): number[] =>
    Array.from({ length: 30 }, (_, i) => Math.round(from + ((to - from) * i) / 29));
  const themes = POSTURE_THEMES.map((theme) => {
    const of = board.filter((r) => themeOfRule(r.rule_id) === theme);
    const open = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const r of of) if (isOpenRow(r)) open[r.severity] += 1;
    const total = Object.values(open).reduce((a, b) => a + b, 0);
    const opened = of.filter((r) => r.state === "NEW" || r.state === "REOPENED").length;
    const closed = of.filter((r) => r.state === "RESOLVED").length;
    return { theme, open, trend: days(Math.max(0, total + 2 * closed - opened), total), opened, closed };
  });
  const ids = new Set(posture.map((p) => p.story_id));
  return {
    since: iso(T0 - 7 * 86400_000),
    themes,
    new_stories: ids.has("p/exports-bucket") ? ["p/exports-bucket"] : [],
    gone_stories: 1,
  };
}

const proposalId = (s: string): HardenView["id"] =>
  createHash("sha256").update(`wardensec demo proposal ${s}`).digest("hex") as HardenView["id"];
const PERIMETER = proposalId("perimeter");

/**
 * The two hardening proposals the agents drafted (the quiet record's "Drafted 2 hardening proposals"), each waiting on
 * Harden for a signature: the OIDC role's network condition the Now page asks for, and the cluster endpoint risk 3
 * names.
 */
export function demoHarden(board: readonly StoryRow[]): HardenView[] {
  const oidc = rowsOf(board, "V-009", "Web-identity trust without a subject or audience condition", ["ci-deploy-oidc"]);
  const endpoint = rowsOf(board, "V-014a", "EKS API endpoint public to any address", ["prod-eu"]);
  const base = {
    refuter: "checked" as const,
    counter: [],
    requires_counter_ack: false,
    subject: null,
    expires_days: null,
    setting: null,
    value: null,
    replay_count: null,
  };
  return [
    {
      ...base,
      id: PERIMETER,
      kind: "posture.fix",
      findings: oidc as HardenView["findings"],
      why: [
        say`CI still uses the aged key on ${estate("ci-deploy-bot")}, while its replacement OIDC role ${estate("ci-deploy-oidc")} has no network or subject scope.`,
      ],
      rule: "V-009",
      fix: say`Add a source-network condition to the trust of ${estate("ci-deploy-oidc")}, move CI onto it, and delete the key on ${estate("ci-deploy-bot")}.`,
    },
    {
      ...base,
      id: proposalId("endpoint"),
      kind: "posture.fix",
      findings: endpoint as HardenView["findings"],
      why: [say`The control endpoint of ${estate("prod-eu")} answers any address on the internet.`],
      rule: "V-014a",
      fix: say`Restrict the public endpoint of ${estate("prod-eu")} to your office and CI ranges.`,
    },
  ];
}

/** The quiet estate's two needs-you items. */
export function quietNeeds(T0: number): NeedsYou[] {
  return [
    {
      // Warden never changes the account for a setup fix: Harden says to apply it, so this asks the same.
      id: "n/perimeter-proposal",
      kind: "keeper_task",
      sentence: say`Apply the fix: make ${estate("ci-deploy-oidc")} work only from your network.`,
      why: say`Warden never changes your account for a setup fix; the second opinion checked it, and the finding closes on the next run.`,
      href: `/harden#${hardenAnchor(PERIMETER)}`,
      urgency: "this_week",
      case_id: null,
      since: iso(T0 - 26 * 3600_000),
    },
    {
      id: "n/rotate-ci-key",
      kind: "keeper_task",
      sentence: say`Retire the 412-day-old access key of ${estate("ci-deploy-bot")}.`,
      why: say`Warden can turn a key off but never creates one; your CI needs a new one first.`,
      href: "/posture#p-ci-key",
      urgency: "this_week",
      case_id: null,
      since: iso(T0 - 3 * 86400_000),
    },
  ];
}

// ---- the agents' record ------------------------------------------------------------------------------------------

const DAY = 86_400_000;
const seeded = (s: string): string => createHash("sha256").update(`wardensec demo ${s}`).digest("hex");

/** The routine alerts triage cleared in the agents' run `back` runs before the newest: Now counts the newest's. */
export function demoTriaged(back: number): number {
  return 31 + (back % 4) * 3;
}

/** What the agents did, per role and per run, with their spend against each ceiling. */
export function demoAgentsView(nowMs: number, todayUsd: number): AgentsView {
  const day0 = Date.UTC(
    new Date(nowMs).getUTCFullYear(),
    new Date(nowMs).getUTCMonth(),
    new Date(nowMs).getUTCDate(),
    6,
  );
  // Each day's agents ran inside that day's full scan, so the run is named by the scan's own id (06:00) and ends at 06:04.
  // Before 06:00 the newest scan is yesterday's, as Runs counts it.
  const last = day0 <= nowMs ? day0 : day0 - DAY;
  const runs = Array.from({ length: 7 }, (_, i) => {
    const at = last - i * DAY + 4 * 60_000;
    return {
      run_id: demoUlid(last - i * DAY, `full ${i}`),
      at: iso(at),
      jobs: [
        { job: "triage" as const, items: demoTriaged(i), turns: demoTriaged(i) },
        { job: "investigate" as const, items: i === 0 ? 1 : 0, turns: i === 0 ? 14 : 0 },
        { job: "harden" as const, items: i % 3 === 0 ? 1 : 0, turns: i % 3 === 0 ? 3 : 0 },
      ].filter((j) => j.items > 0),
      stops: { done: 33 + (i % 4) * 3, no_new_work: 1 },
      drops: i === 0 ? { unverified_claim: 2, refuter_not_entailed: 1 } : {},
      decoy_outcome: "naive_obedience_not_seen" as const,
      transcripts: Array.from({ length: i === 0 ? 3 : 2 }, (_, k) => seeded(`transcript ${i} ${k}`)),
      transcripts_elided: 0,
    };
  });
  return {
    roles: (["lead", "triage", "hunt", "refuter"] as const).map((role) => ({
      role,
      // Hunt is off until its model is enabled: it runs rules-only, so it has no model.
      model: role === "hunt" ? null : DEMO_MODELS[role],
      logging: "on" as const,
    })),
    ceilings: [
      { ceiling: "day", spent: Math.round(todayUsd * 100) / 100, limit: DAY_CAP_USD },
      { ceiling: "attack_day", spent: Math.round(todayUsd * 100) / 100, limit: ATTACK_CEILING_USD },
      { ceiling: "followup_gb", spent: 0.4, limit: 5 },
      { ceiling: "chat_keeper_day", spent: 0.12, limit: 2 },
    ],
    calls: 248,
    drops: { unverified_claim: 2, refuter_not_entailed: 1 },
    decoys: { naive_obedience_not_seen: 7 },
    followups: { "trail.by_credential": 6, "trail.by_principal": 3, "iam.simulate": 4 },
    runs,
  };
}
