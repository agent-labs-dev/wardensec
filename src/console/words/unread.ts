import type { CollectorId, ReceiptReason } from "../../model/receipt.js";
import { estate, type Sentence, say } from "../model/cases.js";
import { gapReceipt, proxyBusy, receiptGapReason, resultCapped } from "./run-gaps.js";
import { EKS_READER_WORDS } from "./status.js";

// What a run did not read, as Now says it after "Warden cannot see:": the gaps the read model counts (run-gaps.ts
// gapReceipt), so Now, Install and the run's page name the same ones.

/** A receipt as the run's evidence store and the board both carry it. */
export interface UnreadReceipt {
  readonly collector: string;
  readonly account: string;
  readonly region?: string | undefined;
  readonly cluster?: string | undefined;
  readonly status: string;
  readonly reason?: string | undefined;
  readonly detail?: string | undefined;
  readonly errors?: readonly { readonly code: string }[] | undefined;
}

// Each source by what a buyer knows it as. Typed by the collector catalog, so a new collector cannot ship unnamed.
const SOURCE_WORDS: Readonly<Record<CollectorId, string>> = Object.freeze({
  iam: "IAM users, roles and policies",
  orgs: "The organization's settings",
  "cloudtrail-posture": "The trail settings",
  "cloudtrail-events": "The event trail",
  kms: "Encryption keys",
  s3: "Buckets",
  ec2: "Instances, networks and security groups",
  rds: "Databases",
  eks: "EKS clusters",
  guardduty: "GuardDuty",
  k8s: "The objects inside a cluster",
  selfcheck: "Warden's own self-checks",
  elb: "Load balancers",
  apigateway: "API Gateway stages",
  lambda: "Functions",
  ecr: "Container registries",
  secretsmanager: "Secrets Manager secrets",
  ssm: "Systems Manager",
  sns: "SNS topics",
  sqs: "SQS queues",
  cognito: "Cognito user pools",
  accessanalyzer: "IAM Access Analyzer",
  config: "AWS Config",
  securityhub: "Security Hub",
  wafv2: "Web firewalls",
  route53: "DNS zones",
  cloudfront: "CloudFront distributions",
  events: "EventBridge rules",
  logs: "Log groups",
  "eks-audit": "The cluster audit log",
  flowlogs: "VPC flow logs",
  "trail-stream": "The organization trail's log group",
  backup: "Backup vaults",
  inspector2: "Running software and images",
  beanstalk: "Elastic Beanstalk environments",
  dataservices: "Data services",
  "ai-surface": "Function URLs that serve AI tools",
  "cicd-identity": "CI/CD sign-in providers",
  cloudhsm: "CloudHSM clusters",
  "identity-center": "IAM Identity Center",
  "ssm-parameters": "Parameter Store parameters",
  "account-contacts": "Account contacts",
});

// Why, in the words that fit in brackets after the source.
const REASON_WORDS: Readonly<Record<ReceiptReason, string>> = Object.freeze({
  Throttled: "AWS slowed the read and it did not finish",
  AccessDenied: "Warden's role was refused",
  ResourcePolicy: "the resource's own policy refused Warden",
  Timeout: "the read ran out of time",
  BudgetExhausted: "the read stopped at its budget",
  PaginationIncomplete: "not every page was read",
  ReadFailed: "the read failed",
  EksEndpointUnreachable: EKS_READER_WORDS.unreachable,
  ByteBudget: "the read stopped at its size limit",
  HighVolumeSkipped: "read only within its volume budget",
  WriteStreamQuiet: "the write stream was quiet",
  DeliveryLag: "the newest records had not arrived yet",
  FieldPolicy: "a field was outside what Warden may read",
  SchemaRejected: "AWS answered in a shape this release does not accept",
  NotResident: "no Warden reader runs inside it",
  ByPolicy: "excluded by your settings",
  NoOrganization: "the account is in no organization",
  ByProfile: "not part of this kind of run",
  NoInClusterReader: "no Warden reader runs inside it",
  CollectorSilent: "its reader inside the cluster sent nothing",
  CollectorStale: "its reader inside the cluster has not reported lately",
  SignatureUnverified: "the report from inside the cluster did not verify",
  LedgerBroken: "the report from inside the cluster broke its chain",
  BeaconUnknown: "the report from inside the cluster was not one Warden asked for",
  ClusterIdentityChanged: "the cluster changed identity under the same name",
  CollectorSkew: "its reader inside the cluster runs a version this release does not accept",
  PolicySkew: "its reader inside the cluster used a different field policy",
  ClustersNotEnumerated: "the region is excluded, so its clusters were never listed",
  AuditLogAbsent: "the cluster writes no audit log",
  StreamSilent: "it delivered nothing in the newest hour",
  ControlFailed: "a self-check failed",
  FootprintUnverified: "Warden's previous run was not confirmed in the trail",
  MassGone: "many records went missing at once",
  NotForwarded: "these events are not forwarded to Warden",
});

/** Whether a receipt is a gap a person must know: what Now says it cannot see, counted as every page counts it. */
export function unreadReceipt(r: UnreadReceipt): boolean {
  return gapReceipt(r);
}

const MAX_LINES = 12;

export function sourceWords(collector: string): string {
  return (SOURCE_WORDS as Readonly<Record<string, string>>)[collector] ?? "One more source";
}

// A stream read only up to its volume budget, by its own source: where a person changes that budget.
const CAPPED_WORDS: Readonly<Partial<Record<string, string>>> = {
  "eks-audit": "read only within its volume budget, set in Settings › Watching › Clusters",
  flowlogs: "read only within its volume budget, set in the install's configuration",
};

const RESULT_CAP_WORDS: Readonly<Partial<Record<string, string>>> = {
  "eks-audit":
    "results cut at the query's fixed limit of 10,000 groups, which no setting changes; impersonation and requests by anyone but the cluster's own machinery kept first",
};

export function reasonWords(r: UnreadReceipt): string {
  if (proxyBusy(r)) return receiptGapReason(r);
  if (r.reason === "HighVolumeSkipped")
    return (resultCapped(r) ? RESULT_CAP_WORDS : CAPPED_WORDS)[r.collector] ?? REASON_WORDS.HighVolumeSkipped;
  const known = r.reason === undefined ? undefined : (REASON_WORDS as Readonly<Record<string, string>>)[r.reason];
  return known ?? (r.status === "FAILED" ? "the read failed" : "the read did not finish");
}

function scopeKey(r: UnreadReceipt): string {
  if (r.cluster !== undefined) return `c|${r.account}|${r.cluster}`;
  if (r.region !== undefined && r.region !== "global") return `r|${r.account}|${r.region}`;
  return `a|${r.account}`;
}

/** Where, after the source: a cluster by its name, a region by its code, several by their count. */
function whereOf(scopes: readonly UnreadReceipt[], accounts: number): Sentence {
  const one = scopes[0] as UnreadReceipt;
  const inAccount = accounts > 1 ? say` in account ${estate(one.account)}` : [];
  if (scopes.length === 1) {
    if (one.cluster !== undefined) return [...say` in cluster ${estate(one.cluster)}`, ...inAccount];
    if (one.region !== undefined && one.region !== "global") return [` in ${one.region}`, ...inAccount];
    return inAccount.length === 0 ? [] : inAccount;
  }
  const clusters = scopes.filter((s) => s.cluster !== undefined).length;
  const regions = scopes.filter((s) => s.cluster === undefined && s.region !== undefined && s.region !== "global");
  const parts: string[] = [];
  if (clusters > 0) parts.push(`${clusters} ${clusters === 1 ? "cluster" : "clusters"}`);
  if (regions.length > 0) parts.push(`${regions.length} ${regions.length === 1 ? "region" : "regions"}`);
  const rest = scopes.length - clusters - regions.length;
  if (rest > 0) parts.push(`${rest} ${rest === 1 ? "account" : "accounts"}`);
  return [` in ${parts.join(" and ")}`];
}

/**
 * One sentence per source and reason the run left unread, in the run's own order of severity: a failed read before a
 * partial one. Empty when every read the run made came back.
 */
export function unreadSentences(receipts: readonly UnreadReceipt[]): Sentence[] {
  const unread = receipts.filter(unreadReceipt);
  if (unread.length === 0) return [];
  const accounts = new Set(unread.map((r) => r.account)).size;
  const groups = new Map<string, UnreadReceipt[]>();
  for (const r of unread) {
    const key = `${r.status === "FAILED" ? 0 : 1}|${r.collector}|${reasonWords(r)}`;
    const g = groups.get(key) ?? [];
    if (!g.some((x) => scopeKey(x) === scopeKey(r))) g.push(r);
    groups.set(key, g);
  }
  const ordered = [...groups.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, g]) => g);
  const lines = ordered.map((g): Sentence => {
    const first = g[0] as UnreadReceipt;
    return [sourceWords(first.collector), ...whereOf(g, accounts), ` (${reasonWords(first)}).`];
  });
  if (lines.length <= MAX_LINES) return lines;
  const more = lines.length - (MAX_LINES - 1);
  return [...lines.slice(0, MAX_LINES - 1), say`${more} more sources, each named on Runs.`];
}

/**
 * One sentence as an item joined after a colon: its first word lowercased ("Object reads" reads "object reads"), unless
 * that word is a name or an acronym (a capital past its first letter, "AWS", "CloudTrail") or an estate name.
 */
export function joined(s: Sentence): Sentence {
  const [first, ...rest] = s;
  if (typeof first !== "string") return s;
  const word = /^\S+/.exec(first)?.[0] ?? "";
  if (!/^[A-Z][a-z'’-]*$/.test(word)) return s;
  return [`${first.charAt(0).toLowerCase()}${first.slice(1)}`, ...rest];
}
