// The checks function's closed catalogue.

import { EMAIL_CONFIRMATION_WORDS } from "./words.js";

export const CHECKS_FUNCTION = "wardensec-checks";
export const CHECKS_ROLE = "Wardensec-Checks";
export const CHECKS_BOUNDARY = "Wardensec-Boundary-Checks";
export const CHECKS_ALIAS = "live";
export const CHECKS_ZIP = "wardensec-checks.zip";

export const CHECK_IDS = [
  "bedrock_access",
  "dns_delegation",
  "email_confirmed",
  "eks_access_entries",
  "org_trusted_access",
] as const;
export type CheckId = (typeof CHECK_IDS)[number];

// At most one call per check per minute, whoever asks (a claim per check per UTC minute, written once).
export const MIN_INTERVAL_MS = 60_000;
// At most ten one-token Bedrock probes a UTC day per install (a claim per probe, written once, slots 01..10).
export const MAX_PROBES_PER_DAY = 10;
// What one probe may cost at most, counted in the agents' day budget (src/agent/ceilings.ts check_probes).
export const PROBE_WORST_USD = 0.001;
// The scanner's board can name up to 200 clusters; one Check reads at most this many, the rest are said, not read.
export const MAX_CLUSTERS = 50;
// The edge stack whose zone the console's address lives in (src/install/contract.ts).
export const EDGE_STACK = "wardensec-edge";
// The hub's two topics a person subscribes to by e-mail (wardensec-hub.yaml PagerTopic, NoticeTopic).
export const HUB_TOPICS = ["wardensec-pager", "wardensec-notice"] as const;
// The service principal whose trusted access StackSets needs in an organisation.
export const STACKSETS_PRINCIPAL = "member.org.stacksets.cloudformation.amazonaws.com";

export type CheckSource = "aws" | "scanner" | "gate";

export interface CheckSpec {
  readonly id: CheckId;
  // The card's headline and its one sentence (why AWS forces a person to do this).
  readonly step: string;
  readonly why: string;
  // The place in the AWS console where the step is done. `{region}` is the hub's region, filled by the page.
  readonly console: string;
  // Where the answer comes from, in order of preference.
  readonly sources: readonly CheckSource[];
  // The AWS calls the check makes, as IAM names (eks:DescribeCluster through a member account's read role).
  readonly reads: readonly string[];
}

export const CHECKS: Readonly<Record<CheckId, CheckSpec>> = Object.freeze({
  bedrock_access: {
    id: "bedrock_access",
    step: "Make the agents' models callable",
    why: "Anthropic asks each account or organization for a one-time use-case form in the Bedrock console, so a person there has to send it.",
    console: "https://{region}.console.aws.amazon.com/bedrock/home?region={region}#/providers/anthropic",
    sources: ["aws"],
    reads: ["bedrock:ListFoundationModels", "bedrock:ListInferenceProfiles", "bedrock:InvokeModel"],
  },
  dns_delegation: {
    id: "dns_delegation",
    step: "Point your domain at the console's zone",
    why: "Where the parent zone is kept outside Route 53, only its registrar or DNS host can add the four NS records.",
    console: "https://console.aws.amazon.com/route53/v2/hostedzones",
    sources: ["aws"],
    reads: ["cloudformation:DescribeStacks"],
  },
  email_confirmed: {
    id: "email_confirmed",
    step: "Confirm the Pager and Notice subscriptions",
    why: `${EMAIL_CONFIRMATION_WORDS.confirmation} ${EMAIL_CONFIRMATION_WORDS.recovery} Check reads subscriptions. Verify test mail in each intended inbox.`,
    console: "https://{region}.console.aws.amazon.com/sns/v3/home?region={region}#/subscriptions",
    sources: ["aws"],
    reads: ["sns:ListSubscriptionsByTopic", "sns:GetSubscriptionAttributes"],
  },
  eks_access_entries: {
    id: "eks_access_entries",
    step: "Let each cluster use access entries",
    why: "An access entry requires API or API_AND_CONFIG_MAP authentication.",
    console: "https://{region}.console.aws.amazon.com/eks/home?region={region}#/clusters",
    sources: ["scanner", "aws"],
    reads: ["s3:GetObject", "eks:DescribeCluster", "sts:AssumeRole"],
  },
  org_trusted_access: {
    id: "org_trusted_access",
    step: "Turn on trusted access for StackSets",
    why: "Only the organization's management account may let CloudFormation StackSets deploy to member accounts.",
    console: "https://console.aws.amazon.com/organizations/v2/home/services/CloudFormation%20StackSets",
    sources: ["aws", "gate"],
    reads: ["organizations:DescribeOrganization", "organizations:ListAWSServiceAccessForOrganization"],
  },
});

// What the function's own role may do, and nothing else (wardensec-hub.yaml ChecksRole, held equal by
// tools/lambda-grants.test.ts): the reads above made as itself, the claims it writes once, the member read roles it
// reads other accounts' clusters through (the hub account's own clusters it describes as itself: the hub's spoke role
// carries the scanner's writes, so the checks function never assumes it), and the network interfaces Lambda places it
// in the hub VPC with.
export const CHECKS_ROLE_ACTIONS: readonly string[] = Object.freeze(
  [
    "bedrock:ListFoundationModels",
    "bedrock:ListInferenceProfiles",
    "cloudformation:DescribeStacks",
    "eks:DescribeCluster",
    "organizations:DescribeOrganization",
    "organizations:ListAWSServiceAccessForOrganization",
    "s3:GetObject",
    "s3:PutObject",
    "sns:GetSubscriptionAttributes",
    "sns:ListSubscriptionsByTopic",
    "sts:AssumeRole",
  ].sort(),
);
// Lambda's placement in a VPC: what the service does with the function's own role before the handler runs.
export const CHECKS_PLACEMENT_ACTIONS: readonly string[] = Object.freeze([
  "ec2:AssignPrivateIpAddresses",
  "ec2:CreateNetworkInterface",
  "ec2:DeleteNetworkInterface",
  "ec2:DescribeNetworkInterfaces",
  "ec2:DescribeSubnets",
  "ec2:UnassignPrivateIpAddresses",
]);

// ---- the answer ----

// done: a read proved the step is done. needed: a read proved it is not. not_needed: a read proved the step does not
// apply here.
export const CHECK_STATUSES = ["done", "needed", "not_needed", "unknown", "limited"] as const;
export type CheckStatus = (typeof CHECK_STATUSES)[number];
export type ItemStatus = Exclude<CheckStatus, "limited">;

// Every reason a subject can carry.
export const REASONS = [
  "model_ok",
  "model_no_access",
  "model_not_listed",
  "model_not_in_region",
  "model_throttled",
  "model_failed",
  "model_not_probed",
  "bedrock_unreadable",
  "ns_match",
  "ns_mismatch",
  "ns_unanswered",
  "zone_unread",
  "no_edge",
  "sub_confirmed",
  "sub_protected", // Older checks used this for authenticated confirmation alone.
  "sub_authenticated",
  "sub_protection_unverified",
  "sub_pending",
  "no_email_subscription",
  "topic_unread",
  "mode_api",
  "mode_config_map",
  "cluster_unread",
  "cluster_over_cap",
  "board_unread",
  "no_clusters_seen",
  "no_organisation",
  "trusted_access_on",
  "trusted_access_off",
  "org_unread",
  "gate_stackset_ok",
  "gate_trusted_access_refused",
  "gate_no_result",
] as const;
export type Reason = (typeof REASONS)[number];

export const REASON_WORDS: Readonly<Record<Reason, string>> = Object.freeze({
  model_ok: "Warden's own role called the model with a one-token probe.",
  model_no_access: "The account has no access to this model yet.",
  model_not_listed: "None of the models this release allows for this role is listed in this account and region.",
  model_not_in_region: "The model is not offered in this region.",
  model_throttled: "The account's quota refused even a one-token call.",
  model_failed: "Bedrock answered the probe with an error this check does not recognize.",
  model_not_probed: "Not probed: today's ten one-token probes are used. Check again tomorrow.",
  bedrock_unreadable: "Bedrock could not be read in this region.",
  ns_match: "Both public resolvers name the zone's own four name servers.",
  ns_mismatch: "A public resolver names other name servers: the delegation is missing or not yet seen.",
  ns_unanswered: "A public resolver did not answer for the zone.",
  zone_unread: "The console's zone and its name servers could not be read from the console endpoint stack.",
  no_edge: "This install has no console address, so there is nothing to delegate.",
  sub_confirmed: "The subscription is confirmed.",
  sub_protected:
    "The subscription was confirmed with an authenticated request. Unsubscribe protection is not verified.",
  sub_authenticated:
    "The subscription was confirmed with an authenticated request. Unsubscribe protection is not verified.",
  sub_protection_unverified: "The subscription is confirmed. Unsubscribe protection is not verified.",
  sub_pending: "The subscription is waiting for its owner to confirm it.",
  no_email_subscription: "The topic has no e-mail subscription.",
  topic_unread: "The topic's subscriptions could not be read.",
  mode_api: "The cluster allows access entries.",
  mode_config_map: "The cluster uses the aws-auth ConfigMap only; its owner has to allow access entries.",
  cluster_unread: "The cluster could not be read through its account's read role.",
  cluster_over_cap: "Not read: one Check reads at most 50 clusters.",
  board_unread: "The scanner's last run could not be read, so no cluster is known yet.",
  no_clusters_seen: "The scanner's last run saw no cluster.",
  no_organisation: "This account is in no organization, so StackSets need no trusted access.",
  trusted_access_on: "Trusted access for StackSets is on.",
  trusted_access_off: "Trusted access for StackSets is off.",
  org_unread: "The organization could not be read.",
  gate_stackset_ok: "The install service's last StackSet operation succeeded.",
  gate_trusted_access_refused: "The install service's last StackSet operation was refused for want of trusted access.",
  gate_no_result:
    "This account is not the management account and the install service has no StackSet result yet. Ask your organization's administrator.",
});

export interface CheckItem {
  // What the line is about: a role, a topic, a zone, a cluster as account/region/name, or the organisation. Data,
  // shown escaped; never a label.
  readonly subject: string;
  // A second fact for the subject where one exists (the model a role reached).
  readonly detail?: string;
  readonly status: ItemStatus;
  readonly reason: Reason;
}

export const RECIPIENT_STATES = ["confirmed", "pending", "gone"] as const;
export const RECIPIENT_HINT = /^[a-z0-9]?\*{3}@[a-z0-9]?\*{3}$/;
export const MAX_TOPIC_RECIPIENTS = 1000;

export interface EmailRecipient {
  readonly hint: string;
  readonly state: (typeof RECIPIENT_STATES)[number];
}

export interface CheckAnswer {
  readonly check: CheckId;
  readonly status: CheckStatus;
  readonly source: CheckSource | null;
  // When the fact was read (an ISO time), or null when nothing was.
  readonly at: string | null;
  // For a check that reads subjects the scanner's last run named: when that run finished.
  readonly seen_at?: string;
  readonly items: readonly CheckItem[];
  // The email check only: each successfully read topic, with only masked recipient labels.
  readonly email_recipients?: Readonly<Partial<Record<(typeof HUB_TOPICS)[number], readonly EmailRecipient[]>>>;
  // The bedrock check only: the probes this call made, and whether today's ten were all taken before it was done.
  readonly probes?: { readonly used: number; readonly limit_reached: boolean };
}

// The overall status of a set of items: any unknown, then any needed, then done; an empty set is unknown.
export function overallStatus(items: readonly CheckItem[]): ItemStatus {
  if (items.length === 0) return "unknown";
  if (items.some((i) => i.status === "unknown")) return "unknown";
  if (items.some((i) => i.status === "needed")) return "needed";
  if (items.every((i) => i.status === "not_needed")) return "not_needed";
  return "done";
}

// ---- the request ----

export const CHECK_REFUSED = "CHECK_REFUSED";

export type CheckRequest =
  | { readonly ok: true; readonly check: CheckId; readonly recipient_states?: true }
  | { readonly ok: false; readonly code: typeof CHECK_REFUSED };

// A check id, with an optional literal opt-in to masked recipient states for the email check.
export function parseCheckRequest(event: unknown): CheckRequest {
  const refused = { ok: false, code: CHECK_REFUSED } as const;
  if (typeof event !== "object" || event === null || Array.isArray(event)) return refused;
  if (Object.getPrototypeOf(event) !== Object.prototype && Object.getPrototypeOf(event) !== null) return refused;
  const keys = Object.keys(event);
  if (!keys.includes("check")) return refused;
  const id: unknown = (event as { check: unknown }).check;
  if (typeof id !== "string" || !(CHECK_IDS as readonly string[]).includes(id)) return refused;
  if (keys.length === 1) return { ok: true, check: id as CheckId };
  if (
    id === "email_confirmed" &&
    keys.length === 2 &&
    keys.includes("recipient_states") &&
    (event as { recipient_states: unknown }).recipient_states === true
  )
    return { ok: true, check: id, recipient_states: true };
  return refused;
}

// ---- the claims ----

// The function's only writes: one object per check per UTC minute, and one per probe slot per UTC day, each put with
// If-None-Match: * under its own prefix of the state bucket.
export const CLAIMS_PREFIX = "checks/";

export function minuteKey(at: Date): string {
  return at.toISOString().slice(0, 16).replace(/[-:]/g, "");
}

export function dayKey(at: Date): string {
  return at.toISOString().slice(0, 10);
}

export function callClaimKey(instance: string, check: CheckId, at: Date): string {
  return `wardensec/${instance}/${CLAIMS_PREFIX}calls/${check}/${minuteKey(at)}.json`;
}

export function probeClaimKey(instance: string, at: Date, slot: number): string {
  if (!Number.isInteger(slot) || slot < 1 || slot > MAX_PROBES_PER_DAY) throw new RangeError("no such probe slot");
  return `wardensec/${instance}/${CLAIMS_PREFIX}probes/${dayKey(at)}/${String(slot).padStart(2, "0")}.json`;
}

export function probeClaimPrefix(instance: string, day: string): string {
  return `wardensec/${instance}/${CLAIMS_PREFIX}probes/${day}/`;
}

const PROBE_SLOT_KEY = /^wardensec\/[a-z0-9-]{1,32}\/checks\/probes\/(\d{4}-\d{2}-\d{2})\/(0[1-9]|10)\.json$/;

// What the day's probe claims cost at most: the agents' day budget counts this (src/agent/ceilings.ts check_probes).
export function probeSpend(keys: readonly string[], day: string): { day: string; usd: number } {
  const slots = new Set<string>();
  for (const key of keys) {
    const m = PROBE_SLOT_KEY.exec(key);
    if (m?.[1] === day && m[2] !== undefined) slots.add(m[2]);
  }
  return { day, usd: Math.round(slots.size * PROBE_WORST_USD * 1e6) / 1e6 };
}
