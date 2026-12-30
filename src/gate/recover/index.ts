import { withheldIdWords } from "../../footprint/physical-id-words.js";
import { deployRoleArnOf } from "../../install/deploy-window-fuse.js";
import { ECS_TASK_FAMILIES } from "../../model/ecs-task-families.js";
import type { GateIssue } from "../api.js";
import { RecoveryStepFailed, whyOf } from "../recovery-failed.js";

export const FAILED_CREATE: ReadonlySet<string> = new Set(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED"]);

/** The gate's own operation token, set as the ClientRequestToken of the ExecuteChangeSet it starts (deploy-window.ts). */
export const GATE_OPERATION_TOKEN = /^wardensec-[0-9a-f]{16}$/;
const RELEASE_SHA = /^[0-9a-f]{64}$/;
/** How long a plan waits for a create's rollback, or a delete it started, to settle, and how often it looks. */
export const ROLLBACK_WAIT_MS = 300_000;
export const ROLLBACK_POLL_MS = 10_000;

export interface FailedStack {
  readonly edgeWebAclArn?: string;
  readonly edgeProtection?: string;
  readonly stackId: string;
  readonly status: string;
  readonly createdMs: number;
  readonly roleArn: string | null;
  readonly changeSetId: string | null;
  readonly tags: Readonly<Record<string, string>>;
}

/** The stack's own CREATE_IN_PROGRESS event, the oldest one: what CloudFormation records of who started the create. */
export interface CreateEvent {
  readonly stackId: string | null;
  readonly reason: string | null;
  readonly token: string | null;
}

export interface StackResource {
  readonly logicalId: string;
  readonly type: string;
  readonly physicalId: string | null;
  readonly status: string;
  readonly created: boolean;
  /** The stack the resource's latest event is filed under: CloudFormation's own record of whose resource it is. */
  readonly stackId: string | null;
}

export type BucketRead = null | { readonly tags: Readonly<Record<string, string>> | null; readonly held: number };

export type LogGroupRead = null | { readonly streams: number };

export interface RecoverReads {
  /** Physical ALB state in the original edge create. */
  edgeProtection?(arn: string): Promise<"on" | "off" | "absent" | "unread">;
  stack(name: string): Promise<FailedStack | null>;
  resources(name: string): Promise<readonly StackResource[]>;
  /** The stack's oldest CREATE_IN_PROGRESS event, or null when its events show none. */
  creation(name: string): Promise<CreateEvent | null>;
  /** Whether this install's release bucket stocks the release (`stock/<sha>.txt`). */
  releaseStocked(sha256: string): Promise<boolean>;
  bucket(name: string): Promise<BucketRead>;
  logGroup(name: string): Promise<LogGroupRead>;
}

export interface RecoverWrites {
  deleteLogGroup(name: string): Promise<void>;
  deleteBucket(name: string): Promise<void>;
}

export type Removal = "delete" | "schedule_deletion_7_days" | "deactivate_protection_then_delete" | "none";

export interface RecoveryLine {
  logical_id: string;
  resource_type: string;
  physical_id: string;
  proof: string;
  removal: Removal;
}

export interface Recovery {
  stack: string;
  stack_id: string;
  status: string;
  /** Why the stack is this install's own create, or why it is not proved to be. */
  stack_proof: string;
  kept: RecoveryLine[];
}

export interface RecoverInput extends RecoverNames {
  readonly stackName: string;
}

const GATE_CHANGE_SET = /:changeSet\/wd-gate-[0-9a-f]{16}-[0-9a-f]{32}\//;

const NEVER_REMOVED: Readonly<Record<string, string>> = {
  "AWS::KMS::Key": "the administrator owns installation keys",
  "AWS::KMS::Alias": "the administrator owns installation key aliases",
  "AWS::Cognito::UserPool": "the administrator owns the sign-in pool",
  "AWS::Route53::HostedZone": "a hosted zone's name servers may already be delegated to, so Warden never removes one",
  "AWS::IAM::OIDCProvider": "roles Warden did not make may trust the provider, so Warden never removes one",
  "AWS::EKS::Addon": "other workloads may already depend on the add-on, so Warden never removes one",
};

const ORDER = ["AWS::Logs::LogGroup", "AWS::S3::Bucket"];

export interface RecoverNames {
  readonly deployRoleSuffix?: "" | "V2";
  readonly partition?: string;
  readonly account: string;
  readonly installId: string;
}

export function recoveryRole(n: RecoverNames) {
  return deployRoleArnOf({
    partition: n.partition ?? "aws",
    account: n.account,
    ...(n.deployRoleSuffix ? { deployRoleSuffix: n.deployRoleSuffix } : {}),
  });
}

export const bucketName = (n: RecoverNames): RegExp =>
  new RegExp(
    `^wardensec-(state|authority|spool|advisories|signed|edge-logs)-${n.account}-${n.installId}(-g[0-9]{2})?$`,
  );
export const logGroupName = (n: RecoverNames): RegExp => new RegExp(`^/wardensec/ledger/${n.installId}$`);

function namePattern(type: string, i: RecoverInput): RegExp | null {
  if (type === "AWS::S3::Bucket") return bucketName(i);
  if (type === "AWS::Logs::LogGroup") return logGroupName(i);
  return null;
}

/** What must hold of the stack itself before anything it kept is read: this install's tags, role and stocked release. */
async function stackFacts(reads: RecoverReads, s: FailedStack, i: RecoverInput): Promise<string | null> {
  if (s.tags["wardensec:install"] !== i.installId) return `it carries no wardensec:install tag of ${i.installId}`;
  if (s.roleArn !== recoveryRole(i)) return `it does not run as this account's ${recoveryRole(i).split("/").at(-1)}`;
  // CloudFormation clears a stack's ChangeSetId once the executed change set is gone, so none is no evidence either
  // way; one that is there must be the gate's.
  if (s.changeSetId !== null && !GATE_CHANGE_SET.test(s.changeSetId))
    return "its last change set is not the install service's";
  const sha = s.tags["wardensec:release"];
  if (sha === undefined || !RELEASE_SHA.test(sha)) return "it carries no wardensec:release tag naming a release";
  const stocked = await reads.releaseStocked(sha).then(
    (x) => x,
    () => null,
  );
  if (stocked === null)
    return `the release it names (${sha.slice(0, 16)}) could not be looked up in this install's release bucket`;
  if (!stocked) return `the release it names (${sha.slice(0, 16)}) is not loaded in this install's release bucket`;
  return null;
}

/** The facts of the stack, in the words the card prints. */
const factWords = (s: FailedStack): string =>
  `it runs as ${s.roleArn}, carries wardensec:install ${s.tags["wardensec:install"]} and the loaded release ${(s.tags["wardensec:release"] ?? "").slice(0, 16)}`;

/** How the stack's create is shown to be the gate's, or null when its change set and events do not show it. */
async function gateCreate(reads: RecoverReads, s: FailedStack, name: string): Promise<string | null> {
  if (s.changeSetId !== null) return `its last change set ${s.changeSetId} is the install service's`;
  const c = await reads.creation(name).then(
    (x) => x,
    () => null,
  );
  if (
    c !== null &&
    c.stackId === s.stackId &&
    c.reason === "User Initiated" &&
    c.token !== null &&
    GATE_OPERATION_TOKEN.test(c.token)
  ) {
    return `its create was User Initiated under the install service's operation token ${c.token}`;
  }
  return null;
}

const SETTLING: ReadonlySet<string> = new Set(["ROLLBACK_IN_PROGRESS", "DELETE_IN_PROGRESS"]);

export interface RecoverWait {
  now(): number;
  sleep(ms: number): Promise<void>;
}

// A first create still rolling back, or a stack still being deleted, settles on its own: wait for it, then plan the
// recovery (or, once the stack is gone, the create), rather than ask the person to plan again. Not settled in time reads
// as no recovery, and the plan refuses it as stuck.
async function settledStack(reads: RecoverReads, i: RecoverInput, wait?: RecoverWait): Promise<FailedStack | null> {
  let s = await reads.stack(i.stackName);
  if (wait === undefined) return s;
  const deadline = wait.now() + ROLLBACK_WAIT_MS;
  while (s !== null && SETTLING.has(s.status) && wait.now() + ROLLBACK_POLL_MS <= deadline) {
    await wait.sleep(ROLLBACK_POLL_MS);
    s = await reads.stack(i.stackName);
  }
  return s;
}

export async function readRecovery(
  reads: RecoverReads,
  i: RecoverInput,
  wait?: RecoverWait,
): Promise<{ recovery: Recovery; refusals: GateIssue[] } | null> {
  const s = await settledStack(reads, i, wait);
  // A stack that was never executed (its change set failed at creation) is an empty shell in REVIEW_IN_PROGRESS.
  const shell = s !== null && s.status === "REVIEW_IN_PROGRESS";
  if (s === null || !(FAILED_CREATE.has(s.status) || shell)) return null;
  const recovery: Recovery = { stack: i.stackName, stack_id: s.stackId, status: s.status, stack_proof: "", kept: [] };
  const refusals: GateIssue[] = [];
  const refuse = (what: string, why: string) =>
    refusals.push({
      code: "GATE_STACK_FAILED_CREATE",
      detail: `${i.stackName} is ${s.status}: ${what} ${why}. Nothing was removed`,
    });
  // Everything CloudFormation kept is listed first, whatever the stack's own proof says, so the card never says
  // nothing was kept when something was.
  const all = await reads.resources(i.stackName);
  const alb = all.find(
    (r) => r.logicalId === "Alb" && r.type === "AWS::ElasticLoadBalancingV2::LoadBalancer" && r.stackId === s.stackId,
  );
  const stackRegion = s.stackId.split(":")[3],
    prefix = `arn:aws:elasticloadbalancing:${stackRegion}:${i.account}:loadbalancer/app/wardensec-${i.installId}-e1/`;
  const verifiedEdge =
    i.stackName === "wardensec-edge" &&
    s.edgeProtection === "off" &&
    alb?.physicalId?.startsWith(prefix) &&
    /^[a-f0-9]{16}$/.test(alb.physicalId.slice(prefix.length));
  const protection =
    verifiedEdge && alb?.physicalId && reads.edgeProtection
      ? await reads.edgeProtection(alb.physicalId).catch(() => "unread" as const)
      : "unread";
  const aclPrefix = `arn:aws:wafv2:${stackRegion}:${i.account}:regional/webacl/wardensec-edge/`;
  const aclId = s.edgeWebAclArn?.startsWith(aclPrefix) ? s.edgeWebAclArn.slice(aclPrefix.length) : null;
  const kept = all.filter((r) => r.status === "DELETE_SKIPPED" && (r.physicalId ?? "") !== "");
  for (const r of all) {
    const never = r.status === "CREATE_FAILED" && (r.physicalId ?? "") === "";
    // The original failed create may still hold its unprotected ALB. DeleteStack uses the recorded deploy role.
    const deletableAlb =
      verifiedEdge && r === alb && protection === "off" && ["CREATE_FAILED", "CREATE_COMPLETE"].includes(r.status);
    if (r.status !== "DELETE_COMPLETE" && r.status !== "DELETE_SKIPPED" && !never && !deletableAlb) {
      refuse(`${r.logicalId} (${r.type})`, `is ${r.status}: the rollback did not settle it`);
    }
  }
  const sorted = [...kept].sort((a, b) => rank(a.type) - rank(b.type) || (a.logicalId < b.logicalId ? -1 : 1));
  const unproved = (why: string) => {
    for (const r of sorted) {
      recovery.kept.push({
        logical_id: r.logicalId,
        resource_type: r.type,
        physical_id: r.physicalId as string,
        proof: "kept by the stack; left as it is because the stack is not proved to be this install's own create",
        removal: "none",
      });
    }
    recovery.stack_proof = `not proved: ${why}`;
    refusals.unshift({
      code: "GATE_STACK_FAILED_CREATE",
      detail: `${i.stackName} is ${s.status}: the stack is not provably this install's own create: ${why}. Nothing was removed`,
    });
    return { recovery, refusals };
  };
  const facts = await stackFacts(reads, s, i);
  if (facts !== null) return unproved(facts);
  const gate = shell ? "it was never executed and holds no resource" : await gateCreate(reads, s, i.stackName);

  const tagged: boolean[] = [];
  const taggedKinds = new Set<string>();
  const recordKinds = new Set<string>();
  for (const r of sorted) {
    const name = r.physicalId as string;
    const what = `${r.logicalId} (${r.type}) ${withheldIdWords(name) ?? name}`;
    const line = (proof: string, removal: Removal) =>
      recovery.kept.push({ logical_id: r.logicalId, resource_type: r.type, physical_id: name, proof, removal });
    if (
      r.type === "AWS::WAFv2::WebACLAssociation" &&
      r.logicalId === "WebAclAlbAssociation" &&
      r.stackId === s.stackId &&
      verifiedEdge &&
      aclId &&
      /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(aclId) &&
      (name === `wardensec-edge|${aclId}|REGIONAL` || name === `${s.edgeWebAclArn}|${alb?.physicalId}`) &&
      (protection === "absent" || (protection === "off" && alb?.status !== "DELETE_COMPLETE"))
    ) {
      line(
        protection === "absent"
          ? "the approved load balancer is physically absent"
          : "the original load balancer is unprotected and DeleteStack will remove it",
        "none",
      );
      continue;
    }
    const family = ECS_TASK_FAMILIES[r.logicalId];
    if (
      i.stackName === "wardensec-ecs" &&
      r.type === "AWS::ECS::TaskDefinition" &&
      family &&
      r.created &&
      r.stackId === s.stackId
    ) {
      const prefix = `arn:aws:ecs:${stackRegion}:${i.account}:task-definition/${family}:`;
      if (name.startsWith(prefix) && /^[1-9][0-9]*$/.test(name.slice(prefix.length))) {
        line("this stack registered the exact revision; the administrator removes it at uninstall", "none");
        continue;
      }
    }
    const never = NEVER_REMOVED[r.type];
    const pattern = namePattern(r.type, i);
    if (never !== undefined || pattern === null) {
      const why = never ?? `is a ${r.type}, which nothing here can prove empty`;
      line(why, "none");
      refuse(what, why);
      continue;
    }
    if (!pattern.test(name)) {
      line("is not named for this install", "none");
      refuse(what, "is not named for this install");
      continue;
    }
    if (!r.created) {
      const why = "has no CREATE_COMPLETE in this stack's events, so it is not provably this create's";
      line(why, "none");
      refuse(what, why);
      continue;
    }
    const proved = await prove(reads, r, name, s, i).catch((e: unknown) =>
      no(`could not be read (${String((e as { code?: unknown }).code ?? (e as Error).name)})`),
    );
    line(proved.proof, proved.removal);
    if (proved.refusal !== undefined) refuse(what, proved.refusal);
    if (proved.tagged !== undefined) {
      tagged.push(proved.tagged);
      (proved.by === "record" ? recordKinds : taggedKinds).add("bucket");
    }
  }
  const orphans = await scanEarlier(reads, i, s, new Set(sorted.map((r) => r.physicalId as string)), refuse);
  recovery.kept.push(...orphans);
  recovery.kept.sort((a, b) => rank(a.resource_type) - rank(b.resource_type) || (a.logical_id < b.logical_id ? -1 : 1));
  let how = gate;
  if (how === null && tagged.length > 0 && tagged.every((t) => t)) {
    const words = (ks: ReadonlySet<string>) => {
      const kinds = ["bucket", "key", "user pool"].filter((k) => ks.has(k));
      return kinds.length < 3 ? kinds.join(" and ") : "bucket, key and user pool";
    };
    how =
      recordKinds.size === 0
        ? `every ${words(taggedKinds)} it kept carries this stack's id and this install's tag`
        : [
            ...(taggedKinds.size > 0
              ? [`every ${words(taggedKinds)} it kept carries this stack's id and this install's tag`]
              : []),
            `every ${words(recordKinds)} it kept is named by the stack's own resource record (DELETE_SKIPPED) and carries this install's tag`,
          ].join("; ");
  }
  if (how === null) {
    // Nothing shows who started the create: remove nothing.
    const why =
      "its create is not shown to be the install service's (its change set is gone and its events carry no install service token)";
    for (const k of recovery.kept) {
      if (k.removal !== "none") {
        k.proof = `${k.proof}; left as it is because the stack's create is not shown to be the install service's`;
        k.removal = "none";
      }
    }
    recovery.stack_proof = `not proved: ${why}`;
    refusals.unshift({
      code: "GATE_STACK_FAILED_CREATE",
      detail: `${i.stackName} is ${s.status}: the stack is not provably this install's own create: ${why}. Nothing was removed`,
    });
    return { recovery, refusals };
  }
  recovery.stack_proof = `${factWords(s)}; ${how}`;
  return { recovery, refusals };
}

interface Fixed {
  readonly logicalId: string;
  readonly type: string;
  readonly name: string;
}

/** The names the hub's retained resources take, fixed by the account and the install; no other stack keeps any. */
function fixedNames(i: RecoverInput): readonly Fixed[] {
  if (i.stackName !== "wardensec-hub") return [];
  const bucket = (kind: string, logicalId: string, tail = ""): Fixed => ({
    logicalId,
    type: "AWS::S3::Bucket",
    name: `wardensec-${kind}-${i.account}-${i.installId}${tail}`,
  });
  return [
    bucket("state", "StateBucket"),
    // the first generation: a later one exists only after a genesis, and nothing here removes a ledger.
    bucket("authority", "AuthorityBucket", "-g01"),
    bucket("spool", "SpoolBucket"),
    bucket("advisories", "AdvisoriesBucket"),
    bucket("signed", "SignedCodeBucket"),
    { logicalId: "LedgerLogGroup", type: "AWS::Logs::LogGroup", name: `/wardensec/ledger/${i.installId}` },
  ];
}

/**
 * What an earlier rollback of the same stack name kept and this stack's own rows do not name: a name fixed by the
 * install that still exists makes the next create fail CloudFormation's existence check. Each one is removed only on
 * the same terms as a kept row: made by an earlier stack of this name (its stack-id tag) and this install's, empty.
 */
async function scanEarlier(
  reads: RecoverReads,
  i: RecoverInput,
  s: FailedStack,
  known: ReadonlySet<string>,
  refuse: (what: string, why: string) => void,
): Promise<RecoveryLine[]> {
  const earlier = new RegExp(
    `^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:${i.account}:stack/${i.stackName}/[0-9a-f-]{36}$`,
  );
  const isEarlier = (tag: string | null | undefined) => tag != null && tag !== s.stackId && earlier.test(tag);
  const out: RecoveryLine[] = [];
  const add = (f: Fixed, name: string, type: string, proof: string, removal: Removal, logicalId = f.logicalId) =>
    out.push({ logical_id: logicalId, resource_type: type, physical_id: name, proof, removal });
  for (const f of fixedNames(i)) {
    if (known.has(f.name)) continue;
    const what = `${f.logicalId} (${f.type}) ${f.name}`;
    const left = `kept by an earlier rollback of ${i.stackName}`;
    try {
      if (f.type === "AWS::S3::Bucket") {
        const b = await reads.bucket(f.name);
        if (b === null) continue;
        if (
          b.tags === null ||
          !isEarlier(b.tags["aws:cloudformation:stack-id"]) ||
          b.tags["wardensec:install"] !== i.installId
        ) {
          add(
            f,
            f.name,
            f.type,
            "is not provably an earlier rollback's: no stack-id and install tags of this stack name",
            "none",
          );
          refuse(
            what,
            "is not provably kept by an earlier rollback of this stack: its stack-id and install tags do not show it",
          );
        } else if (b.held > 0) {
          add(f, f.name, f.type, "holds object versions or delete markers", "none");
          refuse(what, "holds object versions or delete markers");
        } else {
          add(
            f,
            f.name,
            f.type,
            `${left} (its stack-id tag); no object version or delete marker, so even an Object Lock bucket holds nothing`,
            "delete",
          );
        }
      } else if (f.type === "AWS::Logs::LogGroup") {
        const g = await reads.logGroup(f.name);
        if (g === null) continue;
        if (g.streams > 0) {
          add(f, f.name, f.type, "holds log streams", "none");
          refuse(what, "holds log streams");
        } else add(f, f.name, f.type, `${left}; named for this install; no log stream, so nothing stored`, "delete");
      }
    } catch (e) {
      const code = String((e as { code?: unknown }).code ?? (e as Error).name);
      add(f, f.name, f.type, `could not be read (${code})`, "none");
      refuse(what, `could not be read (${code})`);
    }
  }
  return out;
}

const rank = (type: string): number => {
  const n = ORDER.indexOf(type);
  return n === -1 ? ORDER.length : n;
};

/** The statuses under which CloudFormation records that it kept a resource its rollback was to delete. */
const STACK_RECORDS: ReadonlySet<string> = new Set(["DELETE_SKIPPED", "DELETE_FAILED"]);

type Proved = { proof: string; removal: Removal; refusal?: string; tagged?: boolean; by?: "tag" | "record" };
const no = (refusal: string): Proved => ({ proof: refusal, removal: "none", refusal });
const GONE: Proved = { proof: "already gone", removal: "none" };

async function prove(
  reads: RecoverReads,
  r: StackResource,
  name: string,
  s: FailedStack,
  i: RecoverInput,
): Promise<Proved> {
  switch (r.type) {
    case "AWS::S3::Bucket": {
      const b = await reads.bucket(name);
      if (b === null) return GONE;
      // Two proofs that this create made the bucket: CloudFormation's tag on it, or CloudFormation's own record under
      // this stack's id that it kept the resource. A template that sets Tags on a bucket gets no stack-id tag from
      // CloudFormation, so the record is the proof there; a tag naming another stack contradicts either.
      const stackTag = b.tags?.["aws:cloudformation:stack-id"];
      const byTag = stackTag === s.stackId;
      const byRecord = stackTag === undefined && r.stackId === s.stackId && STACK_RECORDS.has(r.status);
      if (!byTag && !byRecord) {
        return no(
          "carries no aws:cloudformation:stack-id tag of this stack and is not named by this stack's own resource record, so it is not provably this create's",
        );
      }
      if (byRecord && b.tags?.["wardensec:install"] !== i.installId) {
        return no(`carries no wardensec:install tag of ${i.installId}`);
      }
      if (b.held > 0) {
        return no(
          name.startsWith("wardensec-authority-")
            ? "holds object versions or delete markers: the ledger bucket is removed only while it lists no record"
            : "holds object versions or delete markers",
        );
      }
      const empty = "no object version or delete marker, so even an Object Lock bucket holds nothing";
      return {
        tagged: b.tags?.["wardensec:install"] === i.installId,
        by: byTag ? "tag" : "record",
        proof: byTag
          ? `made by this create (its stack-id tag); ${empty}`
          : `made by this create (named by the stack's own resource record (${r.status}), and carries this install's tag); ${empty}`,
        removal: "delete",
      };
    }
    case "AWS::Logs::LogGroup": {
      const g = await reads.logGroup(name);
      if (g === null) return GONE;
      if (g.streams > 0) return no("holds log streams");
      return {
        proof: "made by this create (CloudFormation's record of it); no log stream, so nothing stored",
        removal: "delete",
      };
    }
    default:
      return no(`is a ${r.type}`);
  }
}

/** The call AWS refused when it said so (a removal is more than one call for a user pool), else the one tried. */
function callOf(e: unknown, tried: string): string {
  if (e instanceof RecoveryStepFailed) return e.call;
  const op = (e as { operation?: unknown } | null)?.operation;
  return e instanceof Error && e.name === "AwsError" && typeof op === "string" && /^[A-Za-z]{1,64}$/.test(op)
    ? op
    : tried;
}

export async function removeKept(w: RecoverWrites, recovery: Recovery): Promise<number> {
  const removed: string[] = [];
  for (const k of recovery.kept) {
    if (k.removal === "none") continue;
    let tried: string;
    let run: () => Promise<void>;
    if (k.resource_type === "AWS::Logs::LogGroup")
      [tried, run] = ["DeleteLogGroup", () => w.deleteLogGroup(k.physical_id)];
    else if (k.resource_type === "AWS::S3::Bucket")
      [tried, run] = ["DeleteBucket", () => w.deleteBucket(k.physical_id)];
    else throw new Error(`no removal for ${k.resource_type}`);
    try {
      await run();
    } catch (e) {
      throw new RecoveryStepFailed(
        callOf(e, tried),
        `${k.logical_id} (${k.resource_type}) ${withheldIdWords(k.physical_id) ?? k.physical_id}`,
        whyOf(e),
        removed,
      );
    }
    removed.push(`${k.logical_id} (${k.resource_type}) ${withheldIdWords(k.physical_id) ?? k.physical_id}`);
  }
  return removed.length;
}
