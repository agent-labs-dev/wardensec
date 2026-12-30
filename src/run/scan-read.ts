import type { Clock } from "../aws/ratelimit.js";
import { AwsError } from "../awslite/http.js";
import { classifyAwsError, knownCause, tokenOf } from "../collectors/aws/errors.js";
import { backoffMs, DEFAULT_RETRY } from "../collectors/aws/ratelimit.js";
import { K8sApiError } from "../collectors/k8s/client.js";
import { ReceiptBuilder, type ReceiptScope } from "../collectors/receipt.js";
import type { CollectorId, CollectorReceipt, IsoDateTime, ReadObservation, RunId } from "../model/index.js";
import { ApiName, IamAction } from "../model/primitives.js";

export type ScanReadClass = "trust_stop" | "recoverable_gap";

export interface ScanReadEntrySpec {
  readonly files: readonly string[];
  readonly surface: string;
  readonly api: string;
  readonly class: ScanReadClass;
  readonly onGap: string;
  readonly gapCode: string;
  readonly trustStopReason?: string;
}

const REGISTRY_SPECS = {
  aws_collector: {
    files: [
      "src/run/collect.ts",
      "src/run/lite-reads.ts",
      "src/run/pq-alb-reads.ts",
      "src/run/pq-api-endpoints.ts",
      "src/run/pq-cloudfront.ts",
      "src/run/pq-load-balancers.ts",
      "src/run/vulns.ts",
    ],
    surface: "AWS collector cell reads (SDK and awslite service reads)",
    api: "scan:Collect",
    class: "recoverable_gap",
    onGap:
      "Records a FAILED or PARTIAL collector receipt with error code and denial metadata; degrades run to PARTIAL and continues remaining cells.",
    gapCode: "COLLECT_PARTIAL",
  },
  broker_session: {
    files: ["src/run/collect.ts"],
    surface: "Credential broker account session lookup for collector cells",
    api: "sts:AssumeRole",
    class: "recoverable_gap",
    onGap:
      "Records a FAILED receipt citing sts:AssumeRole with hub role attribution; degrades run to PARTIAL and continues other accounts.",
    gapCode: "COLLECT_PARTIAL",
  },
  hub_session: {
    files: [
      "src/run/case-notice-writer.ts",
      "src/run/collect.ts",
      "src/run/lifecycle.ts",
      "src/run/stages.ts",
      "src/run/gate-fold.ts",
      "src/run/scope.ts",
      "src/run/tick-build.ts",
      "src/run/steps/selfcheck.ts",
    ],
    surface: "Hub AWS caller identity session (sts:GetCallerIdentity)",
    api: "sts:GetCallerIdentity",
    class: "trust_stop",
    onGap: "Fails closed and stops before attributing or writing state when hub AWS identity cannot be proven.",
    gapCode: "TRUST_HUB_SESSION_UNVERIFIED",
    trustStopReason:
      "Without a verified hub AWS caller identity, the scanner cannot distinguish hub from spoke accounts or prove which state bucket belongs to this install.",
  },
  resident_k8s_connect: {
    files: ["src/run/collect.ts"],
    surface: "Resident Kubernetes API transport setup",
    api: "k8s:Connect",
    class: "recoverable_gap",
    onGap:
      "Records a FAILED k8s receipt with service-account denial metadata; degrades run to PARTIAL and continues remaining clusters.",
    gapCode: "K8S_PARTIAL",
  },
  remote_eks_describe: {
    files: ["src/run/collect.ts"],
    surface: "Remote EKS cluster describe, endpoint probe, and reader proof",
    api: "eks:DescribeCluster",
    class: "recoverable_gap",
    onGap:
      "Records a FAILED k8s receipt (ReadFailed, EksEndpointUnreachable, or AccessDenied); degrades run to PARTIAL and never reads an unproved remote cluster.",
    gapCode: "K8S_PARTIAL",
  },
  permission_sets_history: {
    files: ["src/run/collect.ts"],
    surface: "Prior full-run history for Identity Center permission-set sight",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Treats unread history as denied_before so a refused permission-set read is never downgraded to not-applicable.",
    gapCode: "PERMISSION_SETS_HISTORY_UNREAD",
  },
  console_edge_reads: {
    files: ["src/run/steps/collect_aws.ts"],
    surface: "Console edge delegation and setup-plane reads",
    api: "secretsmanager:DescribeSecret",
    class: "recoverable_gap",
    onGap:
      "Records non-OK selfcheck receipts for unread console edge surfaces; degrades run to PARTIAL and never claims the console edge is clean.",
    gapCode: "COLLECT_PARTIAL",
  },
  observe_plane: {
    files: ["src/run/scheduled-reads.ts"],
    surface: "Observability alarms, links, streams and export forwarding",
    api: "oam:ListLinks",
    class: "recoverable_gap",
    onGap: "Keeps unobserved self-check receipts and marks incomplete collection partial.",
    gapCode: "COLLECT_PARTIAL",
  },
  deadman_hub_scope: {
    files: ["src/run/steps/collect_aws.ts"],
    surface: "Hub scope acquisition for dead-man self-check",
    api: "logs:DescribeMetricFilters",
    class: "recoverable_gap",
    onGap:
      "Records a FAILED selfcheck receipt with unread observation and hub role attribution; degrades run to PARTIAL and preserves collector outcome.",
    gapCode: "COLLECT_PARTIAL",
  },
  deadman_filters: {
    files: ["src/run/steps/collect_aws.ts"],
    surface: "Dead-man ledger metric filter read (logs:DescribeMetricFilters)",
    api: "logs:DescribeMetricFilters",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt with unread observation for logs:DescribeMetricFilters while independent alarm reads still run.",
    gapCode: "COLLECT_PARTIAL",
  },
  deadman_alarms: {
    files: ["src/run/steps/collect_aws.ts"],
    surface: "Dead-man CloudWatch alarm read (cloudwatch:DescribeAlarms)",
    api: "cloudwatch:DescribeAlarms",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for cloudwatch:DescribeAlarms while independent filter reads still run and never claims alarm health.",
    gapCode: "COLLECT_PARTIAL",
  },
  deadman_subscriptions: {
    files: ["src/run/steps/collect_aws.ts"],
    surface: "Dead-man SNS pager subscriptions read (sns:ListSubscriptionsByTopic)",
    api: "sns:ListSubscriptionsByTopic",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for sns:ListSubscriptionsByTopic while independent filter and alarm reads still complete.",
    gapCode: "COLLECT_PARTIAL",
  },
  footprint_list_stacks: {
    files: ["src/run/footprint-step.ts"],
    surface: "Install footprint CloudFormation stack census (cloudformation:ListStacks)",
    api: "cloudformation:ListStacks",
    class: "recoverable_gap",
    onGap:
      "Records unread stack census gap on inventory and FAILED selfcheck receipt; degrades run to PARTIAL and never claims drift is none.",
    gapCode: "FOOTPRINT_STACKS_UNREAD",
  },
  footprint_list_stack_resources: {
    files: ["src/run/footprint-step.ts"],
    surface: "Install footprint stack resources read (cloudformation:ListStackResources)",
    api: "cloudformation:ListStackResources",
    class: "recoverable_gap",
    onGap:
      "Records unread stack gap on inventory and FAILED selfcheck receipt; degrades run to PARTIAL and continues remaining stacks.",
    gapCode: "FOOTPRINT_RESOURCES_UNREAD",
  },
  footprint_tag_search: {
    files: ["src/run/footprint-step.ts"],
    surface: "Install footprint tagged resource search (tag:GetResources)",
    api: "tag:GetResources",
    class: "recoverable_gap",
    onGap:
      "Records unread tag search gap on inventory and FAILED selfcheck receipt; degrades run to PARTIAL and never claims zero unexpected resources.",
    gapCode: "FOOTPRINT_TAGS_UNREAD",
  },
  ecs_egress_output: {
    files: ["src/run/footprint-step.ts"],
    surface: "Runtime stack NAT egress CIDR output (cloudformation:DescribeStacks)",
    api: "cloudformation:DescribeStacks",
    class: "recoverable_gap",
    onGap:
      "Marks runtime stack unread in inventory and records FAILED selfcheck receipt for ecs_egress_cidr; never collapses unread output to absent.",
    gapCode: "FOOTPRINT_EGRESS_UNREAD",
  },
  footprint_ec2_subnet: {
    files: ["src/run/footprint-step.ts"],
    surface: "Install footprint confirmation of an unmatched subnet tag (ec2:DescribeSubnets)",
    api: "ec2:DescribeSubnets",
    class: "recoverable_gap",
    onGap: "Records an unread tag gap and a FAILED selfcheck receipt when EC2 cannot confirm the subnet.",
    gapCode: "FOOTPRINT_OWNER_UNREAD",
  },
  footprint_ec2_addresses: {
    files: ["src/run/footprint-owners.ts"],
    surface: "Footprint elastic IP ownership resolution (ec2:DescribeAddresses)",
    api: "ec2:DescribeAddresses",
    class: "recoverable_gap",
    onGap:
      "Marks queried elastic IPs ownershipUnread and emits FAILED selfcheck receipt; never treats unread IP as clean.",
    gapCode: "FOOTPRINT_OWNER_UNREAD",
  },
  footprint_ec2_instances: {
    files: ["src/run/footprint-owners.ts"],
    surface: "Footprint EC2 instance ownership resolution (ec2:DescribeInstances)",
    api: "ec2:DescribeInstances",
    class: "recoverable_gap",
    onGap:
      "Marks queried instances and dependent volumes or interfaces ownershipUnread and emits FAILED selfcheck receipt.",
    gapCode: "FOOTPRINT_OWNER_UNREAD",
  },
  footprint_eks_nodegroup: {
    files: ["src/run/footprint-owners.ts"],
    surface: "Footprint EKS managed nodegroup ownership and desired size (eks:DescribeNodegroup)",
    api: "eks:DescribeNodegroup",
    class: "recoverable_gap",
    onGap:
      "Marks affected instances ownershipUnread with unreadNodeGroup, leaves the group unpriced and emits a FAILED selfcheck receipt.",
    gapCode: "FOOTPRINT_OWNER_UNREAD",
  },
  footprint_ecs_tasks: {
    files: ["src/run/footprint-owners.ts"],
    surface: "Footprint ECS task ownership resolution (ecs:DescribeTasks)",
    api: "ecs:DescribeTasks",
    class: "recoverable_gap",
    onGap:
      "Marks queried tasks and dependent ENIs ownershipUnread and emits FAILED selfcheck receipt; never claims drift is none.",
    gapCode: "FOOTPRINT_OWNER_UNREAD",
  },
  state_lock_verify: {
    files: ["src/run/steps/scope.ts"],
    surface: "State bucket S3 Object Lock verification",
    api: "s3:GetObjectLockConfiguration",
    class: "trust_stop",
    onGap: "Fails closed and stops the scan before trusting or writing bucket state.",
    gapCode: "TRUST_STATE_LOCK_UNVERIFIED",
    trustStopReason:
      "Without verified S3 Object Lock on the state bucket, a compromised writer could overwrite or erase sealed manifests, snapshots, and audit receipts undetected.",
  },
  ledger_heads: {
    files: ["src/run/steps/scope.ts"],
    surface: "Append-only run ledger head verification (CloudWatch Logs and S3 head)",
    api: "logs:DescribeLogStreams",
    class: "trust_stop",
    onGap: "Fails closed and stops the scan when the append-only ledger head cannot be read to anchor the run chain.",
    gapCode: "TRUST_LEDGER_HEADS_UNREAD",
    trustStopReason:
      "Without reading the append-only run ledger head, the scanner cannot anchor the hash chain or detect rewritten S3 manifests and tampered run history.",
  },
  baseline_listing: {
    files: ["src/run/steps/scope.ts"],
    surface: "State bucket run history listing (s3:ListObjectsV2)",
    api: "s3:ListObjectsV2",
    class: "recoverable_gap",
    onGap:
      "Marks baseline unread (BASELINE_UNREAD), records FAILED selfcheck receipt for baseline_history, and runs without false NEW or clean claims.",
    gapCode: "BASELINE_UNREAD",
  },
  baseline_snapshot: {
    files: ["src/run/steps/scope.ts"],
    surface: "Baseline snapshot read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Marks baseline unread (BASELINE_UNREAD), suppresses false NEW diff claims, and records FAILED selfcheck receipt for baseline_snapshot.",
    gapCode: "BASELINE_UNREAD",
  },
  baseline_board: {
    files: ["src/run/steps/scope.ts"],
    surface: "Baseline findings board read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Marks baseline unread (BASELINE_UNREAD), suppresses false diff claims, and records FAILED selfcheck receipt for baseline_board.",
    gapCode: "BASELINE_UNREAD",
  },
  baseline_shown: {
    files: ["src/run/steps/scope.ts", "src/run/carried.ts"],
    surface: "Baseline shown names and Contain offers read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Marks baseline unread (BASELINE_UNREAD) and records FAILED selfcheck receipt for baseline_shown; invalid Contain alone sets contain_unread.",
    gapCode: "BASELINE_UNREAD",
  },
  manifest_chain_get: {
    files: ["src/run/steps/scope.ts"],
    surface: "Run-chain manifest verification read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Stops chain link extension at the hole, sets chainReceipt unobserved, records FAILED selfcheck receipt, and degrades run to PARTIAL.",
    gapCode: "CHAIN_MANIFEST_UNREAD",
  },
  manifest_observations_sidecar: {
    files: ["src/run/steps/scope.ts"],
    surface: "Manifest read-observations sidecar read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for receipt_observations and degrades run to PARTIAL without dropping the manifest.",
    gapCode: "OBSERVATIONS_SIDECAR_UNREAD",
  },
  namespace_pods: {
    files: ["src/run/steps/scope.ts"],
    surface: "Instance namespace Job pods listing for image digest cross-check",
    api: "k8s:ListPods",
    class: "recoverable_gap",
    onGap:
      "Returns null pod list so verifyDigest reports UNREADABLE (never OK) and raises BASELINE_UNVERIFIED when unattested.",
    gapCode: "BASELINE_PODS_UNREAD",
  },
  enrolments_read: {
    files: ["src/run/steps/scope.ts"],
    surface: "Console credential enrolment ledger read",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Marks enrolment chain broken (unreadable), emits ENROLMENTS_CHAIN_BROKEN, and falls back only to the static operator roster.",
    gapCode: "ENROLMENTS_UNREAD",
  },
  sibling_ledger_read: {
    files: ["src/run/steps/scope.ts"],
    surface: "Sibling profile ledger head, chain walk, and candidate record reads",
    api: "logs:GetLogEvents",
    class: "recoverable_gap",
    onGap:
      "Marks chain walk failed or candidate unattested without aborting the scan; never treats an unread record as attestation.",
    gapCode: "SIBLING_LEDGER_UNREAD",
  },
  scope_ancillary_state: {
    files: ["src/run/steps/scope.ts"],
    surface: "Scope ancillary state reads (anchor manifests, set-aside versions, died/start markers, refused requests)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Keeps unread markers unobserved. A failed request listing or record leaves a scoped gap and a lower bound on refusals.",
    gapCode: "SCOPE_STATE_UNREAD",
  },
  tick_overlay_list: {
    files: ["src/run/steps/rules.ts", "src/run/tick-records.ts"],
    surface: "Tick overlay key listing (s3:ListObjectsV2)",
    api: "s3:ListObjectsV2",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for tick_overlay (unread or stale with prior run id) and degrades run to PARTIAL; never collapses to absent.",
    gapCode: "TICK_OVERLAY_UNREAD",
  },
  tick_overlay_get: {
    files: ["src/run/steps/rules.ts", "src/run/tick-records.ts"],
    surface: "Tick overlay object read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for tick_overlay with s3:GetObject denial attribution and degrades run to PARTIAL.",
    gapCode: "TICK_OVERLAY_UNREAD",
  },
  held_observations_sidecar: {
    files: ["src/run/steps/rules.ts"],
    surface: "Held full-run manifest read-observations sidecar read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for receipt_observations and degrades log run to PARTIAL while retaining verified held evidence.",
    gapCode: "RECEIPT_OBSERVATIONS_UNREAD",
  },
  measurement_list: {
    files: ["src/run/analyse.ts"],
    surface: "Keeper measurement request listing (s3:ListObjectsV2)",
    api: "s3:ListObjectsV2",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for measurement_requests, degrades run to PARTIAL, and returns unread=true (never absent).",
    gapCode: "MEASUREMENT_REQUESTS_UNREAD",
  },
  measurement_request: {
    files: ["src/run/analyse.ts"],
    surface: "Keeper measurement request object read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Records FAILED selfcheck receipt for measurement_request/<id>, degrades run to PARTIAL, and continues reading remaining requests.",
    gapCode: "MEASUREMENT_REQUEST_UNREAD",
  },
  rules_upgrade_read: {
    files: ["src/run/analyse.ts"],
    surface: "Custom rules field-table upgrade marker read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Logs rules.custom.upgrade_unread and defers upgrade comparison to the next run while continuing rule evaluation.",
    gapCode: "RULES_UPGRADE_UNREAD",
  },
  scheduled_listing: {
    files: ["src/run/gate.ts"],
    surface: "Tick gate runs listing (s3:ListObjectsV2)",
    api: "s3:ListObjectsV2",
    class: "recoverable_gap",
    onGap:
      "Returns GateSkip with reason='unreadable' and explicit cause code without writing any run state or claiming clean.",
    gapCode: "GATE_RUNS_UNREADABLE",
  },
  gate_enrolments: {
    files: ["src/run/gate.ts"],
    surface: "Tick gate operator enrolment ledger read (s3:ListObjectsV2 / s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Logs gate.credentials.unreadable and falls back solely to the static operator file without accepting unverified keys.",
    gapCode: "GATE_CREDENTIALS_UNREADABLE",
  },
  gate_run_start: {
    files: ["src/run/gate.ts"],
    surface: "Tick gate run start marker read (s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap: "Treats an unreadable start marker as answering the schedule rather than double-firing a scan.",
    gapCode: "GATE_START_MARKER_UNREAD",
  },
  gate_run_requests: {
    files: ["src/run/gate.ts"],
    surface: "Tick gate signed run request and daily verdict reads (s3:ListObjectsV2 / s3:GetObject)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Refuses manual request as uncounted or skips unreadable candidate cleanly; never accepts an unverified or uncounted request.",
    gapCode: "GATE_REQUESTS_UNREAD",
  },
  cadence_store_read: {
    files: ["src/run/tick.ts"],
    surface: "Cadence state store read (last tick mark and overrun streak)",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap: "Records store.read='failed' (distinct from 'absent') and continues executing the scheduled tick.",
    gapCode: "CADENCE_STATE_UNREAD",
  },
  authority_fold: {
    files: ["src/run/authority.ts"],
    surface: "Authority ledger, release trust facts, role tags, run facts, and LKG reads",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Degrades authority state and holds verified last-known-good state; never applies unverified policy, release, or Defend changes.",
    gapCode: "AUTHORITY_UNREAD",
  },
  scope_discovery: {
    files: ["src/run/scope.ts", "src/run/self.ts", "src/run/steps/selfcheck.ts"],
    surface: "Estate discovery (Organizations, Account regions, EKS clusters) and boot self-check reads",
    api: "organizations:ListAccounts",
    class: "recoverable_gap",
    onGap:
      "Records discovery issues, provisional scope, or self-check gaps without aborting independent estate discovery.",
    gapCode: "SCOPE_DISCOVERY_UNREAD",
  },
  lane_checks: {
    files: ["src/run/lane-checks.ts", "src/run/lane-health.ts", "src/run/lane-store.ts", "src/run/lane-custom-hits.ts"],
    surface: "Event lane rules, trails, CloudWatch metrics, and lane state reads",
    api: "events:DescribeRule",
    class: "recoverable_gap",
    onGap: "Records lane unread or partial status and selfcheck gaps; never claims lane forwarding or health is clean.",
    gapCode: "LANE_CHECK_UNREAD",
  },
  defend_checks: {
    files: [
      "src/run/defend-checks.ts",
      "src/run/verdict-probe.ts",
      "src/run/s3-path-check.ts",
      "src/run/posture-live.ts",
    ],
    surface: "Defend residue, verdict probe, S3 gateway path, and posture live reads",
    api: "ec2:DescribeVpcEndpoints",
    class: "recoverable_gap",
    onGap:
      "Records non-OK selfcheck receipts or unread signals; never evaluates an unread posture or path check as healthy.",
    gapCode: "DEFEND_CHECK_UNREAD",
  },
  board_continuity: {
    files: ["src/run/full-announced.ts", "src/run/log-announced.ts", "src/run/read-continuity.ts"],
    surface: "Prior full and log board announcement and lookup continuity reads",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Counts unread or truncated boards and emits COVERAGE_GAP signals; never silently treats unread boards as announcing everything.",
    gapCode: "BOARD_CONTINUITY_UNREAD",
  },
  cases_and_render_state: {
    files: [
      "src/run/steps/cases.ts",
      "src/run/steps/render.ts",
      "src/run/steps/persist_post.ts",
      "src/run/case-publication.ts",
      "src/run/case-review.ts",
      "src/run/case-notice-writer.ts",
      "src/run/live-snapshot.ts",
      "src/run/live-snapshot-store.ts",
      "src/run/alert-test.ts",
    ],
    surface: "Case history, dashboard projections, live snapshot, writer ownership and delivery reads",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Records unread state or skips optional enrichment without aborting scan persistence or claiming absent history is clean.",
    gapCode: "POST_STEP_STATE_UNREAD",
  },
  agents_reads: {
    files: [
      "src/run/agents/iam-read.ts",
      "src/run/agents/ports.ts",
      "src/run/agents/signed-model-ports.ts",
      "src/run/agents/signed-model-state.ts",
      "src/run/agents/result.ts",
      "src/run/agents/vulns-input.ts",
      "src/run/steps/agents.ts",
    ],
    surface: "Investigation lane grant, endpoint, target, evidence, and state reads",
    api: "iam:GetRole",
    class: "recoverable_gap",
    onGap:
      "Reports unreadable evidence to the investigation step without aborting the deterministic scan or fabricating clean findings.",
    gapCode: "AGENT_READ_UNREAD",
  },
  vulns_state: {
    files: [
      "src/run/steps/vulns.ts",
      "src/run/vuln-chain.ts",
      "src/run/tick-vulns.ts",
      "src/run/tick-vuln-hits.ts",
      "src/run/first-match.ts",
      "src/run/list-floor.ts",
    ],
    surface: "Vulnerability knowledge, stocked pack, and tick vulnerability hit reads",
    api: "s3:GetObject",
    class: "recoverable_gap",
    onGap:
      "Marks vulnerability sources unread or partial without collapsing unread packages or feeds to zero vulnerabilities.",
    gapCode: "VULNS_READ_UNREAD",
  },
  tick_runtime: {
    files: [
      "src/run/tick-build.ts",
      "src/run/tick-custom.ts",
      "src/run/tick-reads.ts",
      "src/run/tick-describe.ts",
      "src/run/native-alerts.ts",
    ],
    surface: "Five-minute tick live AWS state describe and custom-rule board reads",
    api: "iam:GetRole",
    class: "recoverable_gap",
    onGap:
      "Leaves affected tick subjects unread and records tick partial or failed outcome without claiming clean state.",
    gapCode: "TICK_READ_UNREAD",
  },
} as const satisfies Record<string, ScanReadEntrySpec>;

export type ScanReadId = keyof typeof REGISTRY_SPECS;

export interface ScanReadEntry extends ScanReadEntrySpec {
  readonly id: ScanReadId;
}

const registry = {} as Record<ScanReadId, ScanReadEntry>;
for (const id of Object.keys(REGISTRY_SPECS) as ScanReadId[]) {
  registry[id] = Object.freeze({ id, ...REGISTRY_SPECS[id] });
}
export const SCAN_READ_REGISTRY: Readonly<Record<ScanReadId, ScanReadEntry>> = Object.freeze(registry);

export const SCAN_READ_IDS: readonly ScanReadId[] = Object.freeze(Object.keys(SCAN_READ_REGISTRY) as ScanReadId[]);

export interface ScanReadGap {
  readonly id: ScanReadId;
  readonly surface: string;
  readonly gapCode: string;
  readonly api: string;
  readonly code: string;
  readonly error: unknown;
  readonly retryable: boolean;
  readonly accessDenied: boolean;
}

export type ScanReadResult<T> =
  | { readonly kind: "ok"; readonly value: T }
  | { readonly kind: "absent" }
  | { readonly kind: "gap"; readonly gap: ScanReadGap };

export interface ScanReadRetryOptions {
  readonly clock: Clock;
  readonly signal: AbortSignal;
  readonly remaining: () => number;
  readonly canRetry?: (error: unknown) => boolean;
}

export interface ScanReadOptions<T> {
  readonly isAbsent?: (value: T) => boolean;
  readonly retry?: ScanReadRetryOptions;
  readonly api?: string;
  readonly mapError?: (error: unknown) => unknown;
}

function classifyErrorForGap(error: unknown) {
  const typed = error instanceof AwsError;
  const sdkError = typed
    ? { name: error.code, $metadata: { httpStatusCode: error.status } }
    : error instanceof K8sApiError
      ? { name: error.name, $metadata: { httpStatusCode: error.status } }
      : error;
  const classified = classifyAwsError(sdkError);
  const code = typed
    ? classified.code
    : tokenOf(typeof error === "object" && error !== null && "code" in error ? error.code : classified.code);
  const retryable = typed ? error.kind === "server" || error.kind === "throttled" : classified.retryable;
  return { classified, code, retryable };
}

function makeGap(entry: ScanReadEntry, error: unknown, apiOverride?: string): ScanReadGap {
  const { classified, code, retryable } = classifyErrorForGap(error);
  return {
    id: entry.id,
    surface: entry.surface,
    gapCode: entry.gapCode,
    api: apiOverride ?? entry.api,
    code,
    error,
    retryable,
    accessDenied: classified.cls === "AccessDenied",
  };
}

function retryableRead(error: unknown): boolean {
  if (error instanceof AwsError) return error.kind === "server" || error.kind === "throttled";
  return classifyAwsError(
    error instanceof K8sApiError ? { name: error.name, $metadata: { httpStatusCode: error.status } } : error,
  ).retryable;
}

export async function retryScanRead<T>(
  read: () => Promise<T>,
  clock: Clock,
  signal: AbortSignal,
  remaining: () => number,
  canRetry = retryableRead,
): Promise<T> {
  for (let attempt = 1; ; attempt += 1) {
    signal.throwIfAborted();
    let stop: (() => void) | undefined;
    try {
      return await new Promise<T>((resolve, reject) => {
        stop = () => reject(signal.reason);
        signal.addEventListener("abort", stop, { once: true });
        Promise.resolve()
          .then(() => {
            signal.throwIfAborted();
            return read();
          })
          .then(resolve, reject);
      });
    } catch (error) {
      const delay = backoffMs(DEFAULT_RETRY, attempt - 1);
      if (!canRetry(error) || attempt >= DEFAULT_RETRY.maxAttempts || remaining() <= delay || signal.aborted) {
        throw error;
      }
      await clock.sleep(delay, signal);
    } finally {
      if (stop !== undefined) signal.removeEventListener("abort", stop);
    }
  }
}

export async function scanRead<T>(
  id: ScanReadId,
  fn: () => Promise<T> | T,
  options: ScanReadOptions<T> = {},
): Promise<ScanReadResult<T>> {
  const entry = SCAN_READ_REGISTRY[id];
  try {
    const value =
      options.retry === undefined
        ? await fn()
        : await retryScanRead(
            () => Promise.resolve().then(fn),
            options.retry.clock,
            options.retry.signal,
            options.retry.remaining,
            options.retry.canRetry,
          );
    if (options.isAbsent?.(value) === true) return { kind: "absent" };
    return { kind: "ok", value };
  } catch (rawError) {
    const error = options.mapError ? options.mapError(rawError) : rawError;
    if (entry.class === "trust_stop") throw error;
    return { kind: "gap", gap: makeGap(entry, error, options.api) };
  }
}

export function scanReadSync<T>(
  id: ScanReadId,
  fn: () => T,
  options: { readonly isAbsent?: (value: T) => boolean; readonly api?: string } = {},
): ScanReadResult<T> {
  const entry = SCAN_READ_REGISTRY[id];
  try {
    const value = fn();
    if (options.isAbsent?.(value) === true) return { kind: "absent" };
    return { kind: "ok", value };
  } catch (error) {
    if (entry.class === "trust_stop") throw error;
    return { kind: "gap", gap: makeGap(entry, error, options.api) };
  }
}

/**
 * A trust-stop read propagates its failure unchanged. Return the original promise so a cached read
 * does not delay a concurrent collector's receipt or change which work consumes its time budget.
 */
export function scanReadTrust<T>(id: ScanReadId, fn: () => T): T {
  if (SCAN_READ_REGISTRY[id]?.class !== "trust_stop")
    throw new Error(`scanReadTrust requires a trust_stop scanRead id: ${id}`);
  return fn();
}

export function scanReadPass<T>(id: ScanReadId, fn: () => Promise<T>): Promise<T>;
export function scanReadPass<T>(id: ScanReadId, fn: () => T): T;
export function scanReadPass<T>(id: ScanReadId, fn: () => Promise<T> | T): Promise<T> | T {
  if (!(id in SCAN_READ_REGISTRY)) throw new Error(`Unregistered scanRead id: ${id}`);
  // The pass-through door carries no class handling, so a trust_stop read through it would lose its
  // fail-closed meaning. Refuse it here; trust_stop reads go through a checked door.
  if (SCAN_READ_REGISTRY[id].class === "trust_stop")
    throw new Error(`scanReadPass cannot carry trust_stop scanRead id: ${id}`);
  return fn();
}

export function absentReadReceipt(scope: ReceiptScope, subject: string): CollectorReceipt {
  return {
    ...new ReceiptBuilder("selfcheck", scope).finish(),
    read_observations: [{ subject, status: "absent" }],
  };
}

export function recordReadReceipt(receipts: CollectorReceipt[], receipt: CollectorReceipt): void {
  if (receipt.collector === "selfcheck" && receipt.status === "OK" && receipt.read_observations !== undefined) {
    const index = receipts.findIndex(
      (prior) =>
        prior.collector === "selfcheck" &&
        prior.status === "OK" &&
        prior.account === receipt.account &&
        prior.region === receipt.region &&
        prior.cluster === receipt.cluster,
    );
    const prior = receipts[index];
    if (prior !== undefined) {
      receipts[index] = {
        ...prior,
        read_observations: [...(prior.read_observations ?? []), ...receipt.read_observations],
      };
      return;
    }
  }
  receipts.push(receipt);
}

export function failedReadReceipt(
  collector: CollectorId,
  scope: ReceiptScope,
  api: string,
  error: unknown,
  options: {
    subject?: string;
    role?: string | null;
    permission?: string;
    prior?: { run_id: RunId; at: IsoDateTime };
  } = {},
): CollectorReceipt {
  const typed = error instanceof AwsError;
  const awsOperation = typed ? ApiName.safeParse(`${error.service}:${error.operation}`).data : undefined;
  const operation = awsOperation ?? api;
  const { classified, code } = classifyErrorForGap(error);
  const permission = IamAction.safeParse(
    options.permission ??
      (operation === "s3:ListObjectsV2"
        ? "s3:ListBucket"
        : operation === "s3:HeadObject"
          ? "s3:GetObject"
          : operation.startsWith("scan:")
            ? undefined
            : operation),
  ).data;
  const role = options.role;
  const denial =
    classified.cls === "AccessDenied" && (role != null || permission !== undefined)
      ? { ...(role == null ? {} : { role }), ...(permission === undefined ? {} : { permission }) }
      : undefined;
  const details = { subject: options.subject ?? api, cause: code, ...(denial === undefined ? {} : { denial }) };
  const read: ReadObservation =
    options.prior === undefined
      ? { ...details, status: "unread" }
      : { ...details, status: "stale", observed_at: options.prior.at, previous_run_id: options.prior.run_id };
  const builder = new ReceiptBuilder(collector, scope);
  builder.error(operation, code, knownCause(classified.cause));
  builder.fail(
    classified.cls === "AccessDenied" || classified.cls === "Timeout" || classified.cls === "Throttled"
      ? classified.cls
      : "ReadFailed",
  );
  return { ...builder.finish(), read_observations: [read] };
}

export function withReadDenials(receipt: CollectorReceipt, role: string | null): CollectorReceipt {
  if (role === null) return receipt;
  const existing = receipt.read_observations ?? [];
  const observations = receipt.errors.flatMap(({ api, code }): ReadObservation[] => {
    if (classifyAwsError({ name: code }).cls !== "AccessDenied" || existing.some(({ subject }) => subject === api))
      return [];
    const permission = IamAction.safeParse(
      api === "s3:ListObjectsV2" ? "s3:ListBucket" : api === "s3:HeadObject" ? "s3:GetObject" : api,
    ).data;
    return [
      {
        subject: api,
        status: "unread",
        cause: code,
        denial: {
          role,
          ...(permission === undefined ? {} : { permission }),
        },
      },
    ];
  });
  return observations.length === 0
    ? receipt
    : {
        ...receipt,
        read_observations: [...existing, ...observations].slice(0, 64),
      };
}
