import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// These three console entry points help visitors discover capabilities they might otherwise miss.
// Install's "What Warden runs in your account" card, Defend's "Standing orders" card with the case page's
// "Make this a standing order", and Now's "Proactive" panel.

export const FOOTPRINT_CARD_WORDS = Object.freeze({
  title: "What Warden runs in your account",
  count: (n: number) => `${n} ${n === 1 ? "resource" : "resources"}`,
  month: (usd: string) => `${usd} a month at list price`,
  // One figure leads, and its parts add up to it: the same total the running costs below show.
  lead: (total: string, install: string, ai: string) => `${total} a month: ${install} install + ${ai} AI`,
  lead_install: (install: string) => `${install} a month for the install at list price`,
  preview_ai: (usd: string) => `Recorded separately: ${usd} a month for AI`,
  top_head: "The three that cost the most",
  link: "See every resource on Footprint",
  // Said so it agrees with the running-costs table below it, which prices the release's templates meanwhile.
  none: "No full scan has counted every resource yet. Until one does, the running costs below are estimated from the release's templates.",
  none_unpriced:
    "No full scan has counted every resource yet. The first one lists each resource Warden runs and prices it.",
  unread: failureCopy`Warden could not read the install inventory just now. The inventory read failed. Check the latest full run and reload Pieces.`,
  // The places where the list of Warden's own resources could not be read: not the full scan's reads of your estate,
  // which Now and Runs count.
  unlisted_banner: (places: string) => readFailures.drift("incomplete", places),
  unlisted_summary: (places: string) => `Warden's own resources not listed in ${places}`,
  unlisted_note:
    "These are the reads of what Warden itself runs, not the full scan's reads of your accounts. Nothing in these places is called missing until a full scan lists them.",
  unlisted_source: Object.freeze({
    stack: "its stack's resources",
    k8s: "its cluster objects",
    tag: "its resources by tag",
  }),
});

export const ORDERS_CARD_WORDS = Object.freeze({
  // One name for the feature everywhere: the card, its body, its button and the page are all "Standing orders".
  title: "Standing orders",
  in_force: (n: number) => (n === 1 ? "1 standing order is in force." : `${n} standing orders are in force.`),
  none: "No standing order is in force.",
  unread: failureCopy`The standing orders could not be read. No usable signed order list was returned. Check the signed policy in Settings.`,
  manage: "See every standing order",
  create: "New standing order",
});

export const START_ORDER_WORDS = Object.freeze({
  link: "Make this a standing order",
  note: "Opens the standing order form. Nothing is signed there until an approver reviews it and signs with a passkey.",
  from_case: "Started from a case. Choose the rule and the target kind below; nothing is signed until you review it.",
});

export const PROACTIVE_WORDS = Object.freeze({
  clusterAuditUnread: (n: number) =>
    `${n} cluster audit ${n === 1 ? "setting has" : "settings have"} no receipt in this view.`,
  // One name for the idea everywhere: the nav, this block and the page say "Risks".
  title: "Risks",
  // Ranked by reach; the calm screens carry no attack word (words/plain.ts ATTACK_WORD).
  lede: "What to fix first, ranked by what each one would let someone reach.",
  fix: "Fix",
  // No ranking written is never "none open": the ranking says what is open only once a run has written it.
  unranked: "Not ranked yet.",
  features_unchecked: "Not checked",
  feature_enable: "How to turn it on",
  features_from_scan: "Not checked means the available records did not establish that setting.",
  see_more: "Warden only reads these settings.",
  costs_unpriced: "The install is not priced yet: the next full scan counts its resources.",
  costs_ai_no_month: "No month estimate for AI: no whole day of model spend is recorded yet.",
  feature_finding: "The finding that says so",
  feature_fact: "The last full scan found",
  unranked_open: (critical: number, high: number): string => {
    const parts = [
      ...(critical > 0 ? [`${critical.toLocaleString("en-US")} critical`] : []),
      ...(high > 0 ? [`${high.toLocaleString("en-US")} high`] : []),
    ];
    return `${parts.join(" and ")} ${critical + high === 1 ? "is" : "are"} on Findings`;
  },
  unranked_quiet: "Not ranked yet. No critical or high finding is open.",
  all_risks: "All risks",
  vuln_head: "Top vulnerabilities",
  vuln_slot: "Waiting for a full scan with software inventory before ranking vulnerabilities.",
  vuln_now: (n: number): string => `Vulnerabilities: ${n.toLocaleString("en-US")} to fix now`,
  vuln_link: "Open Vulnerabilities",
  night: "Standing orders",
  footprint: "What Warden runs in your account",
  pack_inputs_unread: (detail: string) => failureCopy`Pack observations ${detail}`,
  pack_adoption_unread: failureCopy`Signing-key pack adoption could not be read from the ledger. The signed history read failed. Open Ledger and retry.`,
  pack_signing_keys_title: "Signing-key rule pack",
  pack_signing_keys_gap: (n: number): string =>
    n === 1
      ? "1 KMS signing key was found; the signing-key pack that watches their use is not adopted."
      : `${n} KMS signing keys were found; the signing-key pack that watches their use is not adopted.`,
  pack_signing_keys_link: "Open Rules",
});

// Now's line under the scope: what the newest full scan left unread, or that nothing was. "Every source is reporting"
// is a claim about the newest full scan, so a full scan that did not read everything says so even after a clean change
// check, and before any full scan the line says there is none yet.
export const NOW_SCOPE_WORDS = Object.freeze({
  all_reporting: "Every source Warden reads is reporting.",
  no_full_scan:
    "No full scan has written its results yet. Until one does, Warden does not say every source is reporting.",
  full_missed: (at: string): string => `The full scan of ${at} did not read everything:`,
  full_partial: (at: string): string => `The full scan of ${at} did not read or finish everything.`,
  full_late: (at: string, steps: readonly string[]): string =>
    `The full scan of ${at} read and wrote everything; its ${steps.length === 1 ? `${steps[0]} step` : `${steps.slice(0, -1).join(", ")} and ${steps.at(-1)} steps`} ran past ${steps.length === 1 ? "its time budget" : "their time budgets"}.`,
  /** The change check whose read this record is, by its start; and the newer one, when one has started since. */
  check_unseen: (at: string, newer: string | null): string =>
    newer === null
      ? `The change check of ${at} could not see`
      : `The change check of ${at}, the newest whose read this page holds (the one of ${newer} has not written its own), could not see`,
  check_unknown: "Change check time not recorded",
  on_runs: "See the run",
});

/** What the install is priced for, said once under its total: the count each priced line multiplies by. */
export function configWords(c: {
  zones: number | null;
  /** On: Defend's stack is there. Chosen: picked at setup, its stack not deployed yet, so nothing of it is priced. */
  defend: boolean | "chosen";
  accounts: number;
  regions: number;
  member_stacks: number;
}): string {
  const n = (k: number, one: string, many = `${one}s`) => `${k} ${k === 1 ? one : many}`;
  // Defend's state is its own sentence: a clause with "so" inside a list reads as part of the next item.
  const parts = [
    ...(c.zones === null ? [] : [n(c.zones, "zone")]),
    n(c.accounts, "account"),
    n(c.regions, "region"),
    ...(c.member_stacks === 0 ? [] : [n(c.member_stacks, "member stack")]),
  ];
  const defend =
    c.defend === "chosen" ? " Defend chosen. No Defend costs." : c.defend ? " Includes Defend." : " Excludes Defend.";
  return `Priced for ${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}.${defend}`;
}

// A priced resource kind as a buyer reads it, one name and its plural; the AWS type stays on Footprint's rows.
export const COST_KIND_WORDS: Readonly<Record<string, readonly [string, string]>> = Object.freeze({
  "AWS::CloudWatch::Alarm": ["Alarm", "Alarms"],
  "AWS::CloudWatch::Dashboard": ["Health dashboard", "Health dashboards"],
  "AWS::EC2::EIP": ["Fixed public address", "Fixed public addresses"],
  "AWS::EC2::NatGateway": ["NAT gateway", "NAT gateways"],
  "AWS::EC2::VPCEndpoint": ["VPC endpoint", "VPC endpoints"],
  "AWS::EKS::Nodegroup": ["Node group", "Node groups"],
  "AWS::ElasticLoadBalancingV2::LoadBalancer": ["Load balancer", "Load balancers"],
  "AWS::KMS::Key": ["Encryption key", "Encryption keys"],
  "AWS::Logs::MetricFilter": ["Log metric filter", "Log metric filters"],
  "AWS::Route53::HostedZone": ["DNS zone", "DNS zones"],
  "AWS::SecretsManager::Secret": ["Secret", "Secrets"],
  "AWS::WAFv2::WebACL": ["Web firewall", "Web firewalls"],
});

// What a group of one priced kind is for, when its members serve different purposes: one member's reason never speaks
// for the whole line. A kind not listed gets COST_GROUP_WHY.
export const COST_KIND_PURPOSE: Readonly<Record<string, string>> = Object.freeze({
  "AWS::CloudWatch::Alarm":
    "Each alarm pages on one watched change or failure, such as a change to Warden's own resources or a missing run.",
  "AWS::EC2::VPCEndpoint":
    "Private endpoints, one per AWS service Warden calls (STS, CloudWatch Logs, KMS, EC2, EKS and others), so its AWS calls stay inside its own network.",
  "AWS::Logs::MetricFilter": "Each counts one kind of log line that an alarm or the health dashboard reads.",
});
/** The endpoint group on ECS, whose own network holds these endpoints and the hub makes none. */
export const ECS_ENDPOINT_PURPOSE =
  "Private endpoints for S3, the image registry, CloudWatch Logs and Secrets Manager, so those calls stay inside Warden's own network.";
export const COST_GROUP_WHY = "Each has its own purpose; Footprint gives the reason for every one.";
export const FOOTPRINT_NOT_READ =
  "The install inventory could not be read because no usable inventory was returned. Check access to the scan records.";

/** "VPC endpoints (17)": the kind's words and, past one, the count; a kind not listed is split into plain words. */
export function costKindWords(kind: string, n: number): string {
  const w = COST_KIND_WORDS[kind];
  const split = (kind.split(/::|\//).pop() ?? kind)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2");
  const plain =
    split.charAt(0) + split.slice(1).replace(/\b([A-Z])([a-z])/g, (_, a: string, b: string) => a.toLowerCase() + b);
  const name = w === undefined ? plain : n === 1 ? w[0] : w[1];
  return n === 1 ? name : `${name} (${n})`;
}
