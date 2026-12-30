// What the rule wizard reads in production: the pickers' records, the preview file, and the ask for a preview.

import { randomBytes } from "node:crypto";
import type { EvidenceKind, EvidenceRecord } from "../model/evidence.js";
import { type StateScope, stateKeys } from "../model/manifest.js";
import type { ReadCalls } from "../model/read-calls.js";
import type { PreviewRequest } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { previewQueue, type QueuedPreview } from "../policy/run-requests.js";
import { FIELD_TABLE, FIELDS_SHA256, fieldOf } from "../rules/custom/fields.js";
import { previewKey } from "../rules/custom/preview.js";
import { recordView, resourceArnHash } from "../rules/custom/read.js";
import { keysOf } from "../rules/custom/relations.js";
import { Wdc1Rule } from "../rules/custom/types.js";
import { isWdcRefusal, validateRule } from "../rules/custom/validate.js";
import type { RuleWizardReads } from "./types.js";

const MIN_MS = 60_000;
const DAY_MS = 86_400_000;
/** A request lives this long: the job's cadence is a minute, so a longer life only lets a refusal wait it out. */
const REQUEST_TTL_MS = 9 * MIN_MS;
/** How many records a picker offers. */
const PICKER_MAX = 500;
/** How far back the pickers look for the newest snapshot. */
const SNAPSHOT_LOOKBACK_MS = 2 * DAY_MS;

/** How many of the newest runs the draft read looks through for an agents result, and the most one may be. */
const DRAFT_RUNS_MAX = 30;
const AGENTS_RESULT_MAX_BYTES = 4 * 1024 * 1024;
const ROW_ID = /^[0-9a-f]{64}$/;

/** The slice of the state store the wizard's reads use (StateStore satisfies it). */
export interface RuleReadsStore {
  /** The scope the agents results are keyed under. */
  readonly scope: StateScope;
  getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null>;
  getPreviewBytes(key: string): Promise<Uint8Array | null>;
  putPreviewRequest(id: string, request: PreviewRequest): Promise<void>;
  listPreviewRequests(
    fromMs: number,
    toMs: number,
    opts?: { keepPartial: true },
  ): Promise<{ ids: string[]; truncated: boolean }>;
  getPreviewRequest(id: string): Promise<PreviewRequest | null>;
  listRunsSince(
    sinceMs: number,
    maxKeys?: number,
  ): Promise<{ runs: readonly { run_id: string; manifest: boolean }[]; truncated: boolean }>;
  getBaselineSnapshot(runId: never): Promise<{ evidence: readonly EvidenceRecord[] } | null>;
}

export interface RuleReadsDeps {
  readonly store: RuleReadsStore;
  readonly instanceId: string;
  readonly clock: () => Date;
  /** What holds a preview back; null is "could not be read", which the job decides again. */
  readonly guards?: {
    underAttack(): Promise<boolean | null>;
    laneBehind(): Promise<boolean | null>;
  };
  readonly read_calls_on?: ReadCalls | (() => Promise<ReadCalls>);
}

function probe(match: unknown): unknown {
  return {
    lang: "wdc1",
    id: "CR-000",
    version: 1,
    title: "preview",
    what: "preview",
    severity: "info",
    fields_sha256: FIELDS_SHA256,
    match,
    tests: { matched: [], unmatched: [] },
  };
}

async function settle(p: Promise<boolean | null> | undefined): Promise<boolean | null> {
  if (p === undefined) return null;
  try {
    return await p;
  } catch {
    return null;
  }
}

const PRINCIPALS = ["iam.user", "iam.role", "iam.credential_report", "eksaudit.principal"];

// Some identifiers have no standalone evidence kind. Those are picked from the actual field below.
function referenceKinds(over: string, field: string): readonly string[] {
  if (over === "event") return field === "principal" ? PRINCIPALS : [];
  if (
    field === "id" ||
    ["Arn", "arn", "ARN", "DBInstanceArn", "DBClusterArn", "DBSnapshotArn", "AccessKeyId"].includes(field)
  )
    return [over];
  if (field === "IamInstanceProfile.Arn" || field === "InstanceProfileList[].Arn") return ["iam.instance_profile"];
  if (field === "Roles[].Arn") return ["iam.role"];
  if (field === "Targets[].TargetId" || field === "IpPermissions[].UserIdGroupPairs[].UserId") return ["orgs.account"];
  switch (field.split(".").at(-1)) {
    case "principalArn":
    case "iam_arn":
    case "GranteePrincipal":
    case "RetiringPrincipal":
    case "LastModifiedUser":
      return PRINCIPALS;
    case "Role":
    case "RoleArn":
    case "RoleId":
    case "roleArn":
    case "roleARN":
    case "roleArns[]":
    case "IamRoleArn":
    case "nodeRole":
    case "serviceRole":
    case "ServiceRole":
    case "CloudWatchLogsRoleArn":
    case "serviceAccountRoleArn":
      return ["iam.role"];
    case "KmsKeyArn":
    case "s3KmsKeyArn":
    case "KmsKeyId":
    case "KMSMasterKeyID":
    case "keyArn":
    case "KeyId":
    case "TargetKeyId":
      return ["kms.key"];
    case "VpcId":
    case "vpcId":
    case "vpc":
      return ["ec2.vpc"];
    case "SubnetId":
    case "SubnetIds[]":
    case "subnetIds[]":
    case "subnets[]":
    case "subnet":
      return ["ec2.subnet"];
    case "GroupId":
    case "VpcSecurityGroupId":
    case "clusterSecurityGroupId":
    case "group":
    case "securityGroupIds[]":
    case "securityGroups[]":
    case "sourceSecurityGroups[]":
      return ["ec2.security_group"];
    case "InstanceId":
    case "instance":
    case "instanceTargets[]":
      return ["ec2.instance"];
    case "NetworkInterfaceId":
    case "NetworkInterfaceIds[]":
    case "interface_id":
    case "eni":
      return ["ec2.eni"];
    case "S3Bucket":
    case "s3BucketName":
    case "S3BucketName":
    case "TargetBucket":
      return ["s3.bucket", "cloudtrail.trail_bucket"];
    case "PolicyArn":
    case "PermissionsBoundaryArn":
    case "managedPolicies[]":
      return ["iam.policy"];
    case "FunctionArn":
    case "RotationLambdaArn":
    case "openLambdaTargets[]":
    case "openLambdaRoutes[].function":
    case "lambdaTargets[]":
      return ["lambda.function"];
    case "SnsTopicARN":
    case "snsTopicARN":
      return ["sns.topic"];
    case "UserId":
      return ["iam.user"];
    case "AllocationId":
      return ["ec2.address"];
    case "ImageId":
      return ["ec2.image"];
    case "VolumeId":
      return ["ec2.volume"];
    case "SnapshotId":
      return ["ec2.snapshot"];
    case "SourceArn":
      return ["rds.snapshot", "rds.cluster", "rds.instance"];
    case "DetectorId":
      return ["guardduty.detector"];
    case "permissionSetArn":
      return ["identitycenter.permission_set"];
    case "instanceArn":
      return ["identitycenter.instance"];
    case "balancerTargets[]":
    case "balancerTargetPaths[].balancer":
    case "openBalancerTargets[]":
      return ["elb.load_balancer"];
    default:
      return [];
  }
}

function referenceItems(records: readonly EvidenceRecord[], over: string, field: string) {
  const def = fieldOf(FIELD_TABLE, over as EvidenceKind | "event", field);
  const kinds = referenceKinds(over, field);
  const useArn = over === "event" || /arn$/i.test(field) || field === "Role";
  const items = new Map<string, string>();
  const seen = new Set<string>();
  const add = (hash: string, name: string) => {
    if (items.size < PICKER_MAX && !seen.has(hash)) items.set(hash, name);
    seen.add(hash);
  };
  for (const r of records) {
    if (items.size >= PICKER_MAX) break;
    if (field === "IamInstanceProfile.Arn" && r.kind === "iam.role") {
      const profiles = fieldOf(FIELD_TABLE, r.kind, "InstanceProfileList[].Arn");
      if (profiles) for (const h of keysOf(recordView(r, r.observed_at).values(profiles))) add(h, r.resource.handle);
    }
    if (!(over === "event" && field === "resource") && !kinds.includes(r.kind)) continue;
    const id = r.resource.stable_id_h;
    const arn = resourceArnHash(r);
    add(useArn && arn ? arn : id, r.resource.handle);
    if (arn && !useArn) seen.add(arn);
  }
  // For uncollected targets (including VPCs), use the exact keyed values the interpreter
  // reads, including dotted list paths. A handle labels the source without exposing raw text.
  if (def?.type === "ref" && field !== "id" && over !== "event") {
    for (const r of records) {
      if (items.size >= PICKER_MAX) break;
      if (r.kind !== over) continue;
      const hashes = keysOf(recordView(r, r.observed_at).values(def));
      for (const [i, h] of hashes.entries()) {
        const suffix = hashes.length > 1 ? ` ${i + 1}` : "";
        add(h, `${field}${suffix} on ${r.resource.handle}`);
      }
    }
  }
  return Array.from(items, ([ref_h, name]) => ({ ref_h, name }));
}

export function ruleWizardReads(d: RuleReadsDeps): RuleWizardReads {
  const { store } = d;
  const readCalls = async () =>
    typeof d.read_calls_on === "function" ? d.read_calls_on().catch(() => false) : (d.read_calls_on ?? false);
  return {
    readCalls,
    async inventory(over, field) {
      const runs = await store.listRunsSince(d.clock().getTime() - SNAPSHOT_LOOKBACK_MS, 1000);
      if (runs.truncated) throw new Error("The run list reached its read limit.");
      const newest = runs.runs
        .filter((r) => r.manifest)
        .map((r) => r.run_id)
        .sort()
        .at(-1);
      if (newest === undefined) return [];
      const snap = await store.getBaselineSnapshot(newest as never);
      if (snap === null) return [];
      return referenceItems(snap.evidence, over, field);
    },

    preview: (key) => store.getPreviewBytes(key),

    // the `rule.draft` row of this id in the newest agents result, as stored.
    async ruleDraft(rowId) {
      if (!ROW_ID.test(rowId)) return null;
      const runs = await store.listRunsSince(d.clock().getTime() - SNAPSHOT_LOOKBACK_MS, 1000);
      if (runs.truncated) throw new Error("The run list reached its read limit.");
      const newest = runs.runs
        .map((r) => r.run_id)
        .sort()
        .reverse()
        .slice(0, DRAFT_RUNS_MAX);
      for (const runId of newest) {
        const bytes = await store.getBytes(stateKeys.agentRun(store.scope, runId as never), AGENTS_RESULT_MAX_BYTES);
        // A run with no agents result (an hourly run) is passed over; the first result found is the newest.
        if (bytes === null) continue;
        let parsed: unknown;
        try {
          parsed = JSON.parse(Buffer.from(bytes).toString("utf8"));
        } catch {
          return null;
        }
        const harden = (parsed as { harden?: unknown } | null)?.harden;
        if (!Array.isArray(harden)) return null;
        const hit = harden.find(
          (r: unknown) =>
            typeof r === "object" &&
            r !== null &&
            (r as { id?: unknown }).id === rowId &&
            (r as { kind?: unknown }).kind === "rule.draft",
        ) as { rule_draft?: unknown } | undefined;
        return hit?.rule_draft ?? null;
      }
      return null;
    },

    async requestPreview(key, match, keeper) {
      // The conditions are the ones the key names and this release reads, or nothing is queued.
      const body = probe(match);
      const v = validateRule(body, {
        table: FIELD_TABLE,
        fields_sha256: FIELDS_SHA256,
        pack: false,
        read_calls_on: await readCalls(),
      });
      const parsed = Wdc1Rule.safeParse(body);
      if (isWdcRefusal(v) || !parsed.success || previewKey(parsed.data.match, FIELDS_SHA256) !== key) {
        return { ok: false, reason: "unavailable" };
      }
      if ((await store.getPreviewBytes(key)) !== null) return { ok: true };

      const now = d.clock();
      const listed = await store.listPreviewRequests(now.getTime() - 20 * MIN_MS, now.getTime() + 10 * MIN_MS, {
        keepPartial: true,
      });
      const queued: QueuedPreview[] = [];
      for (const id of listed.ids) {
        const request = await store.getPreviewRequest(id);
        if (request !== null) queued.push({ id, request });
      }
      const waiting = previewQueue(queued, { instanceId: d.instanceId, now, written: () => false });
      // Asking again for conditions already queued is the same ask.
      if (waiting.some((q) => q.request.key === key)) return { ok: true };
      if (listed.truncated) return { ok: false, reason: "unavailable" };
      if (waiting.filter((q) => q.request.actor === keeper).length >= 3) return { ok: false, reason: "queue_full" };

      if ((await settle(d.guards?.underAttack())) === true) return { ok: false, reason: "under_attack" };
      if ((await settle(d.guards?.laneBehind())) === true) return { ok: false, reason: "lane_behind" };

      const request = {
        v: 1,
        kind: "preview",
        instance_id: d.instanceId,
        created: now.toISOString(),
        not_after: new Date(now.getTime() + REQUEST_TTL_MS).toISOString(),
        actor: keeper,
        nonce: randomBytes(16).toString("base64url"),
        key,
        match,
      } as PreviewRequest;
      try {
        await store.putPreviewRequest(ulid(now.getTime()), request);
      } catch {
        return { ok: false, reason: "unavailable" };
      }
      return { ok: true };
    },
  };
}
