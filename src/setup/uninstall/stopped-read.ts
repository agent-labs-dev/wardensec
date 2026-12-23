import { z } from "zod";
import { RETAINED_LEDGER } from "../../footprint/expected.js";
import { withheldIdWords } from "../../footprint/physical-id-words.js";
import { strandedCertificates } from "../../footprint/stranded-certificate.js";
import {
  EDGE_LOGS,
  KEEPER_DECIDES,
  LEFT_BY_DELETE,
  SIGNING_PROFILE,
  STACK_RETAINS,
} from "../../footprint/survivors.js";
import { DELETION_PROTECTED } from "../../footprint/uninstall-plan.js";
import { RETIRE_STACK_ORDER } from "../../gate/retire/index.js";
import { AwsCallError, callAllListed } from "../../install/aws-call.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  edgeLogBucketName,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import { removalRegion } from "../../install/removal-target.js";
import { codeOf, type RetainedInput, type RetainedOps, readKeySchedule } from "../../install/retained.js";
import { retainedIdentity, scopedKmsKeyArn } from "../../install/retained-identity.js";
import { StackResourceId } from "../../install/stack-resource-id.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";
import { redactString } from "../../redact/log-text.js";
import type { Described } from "../a02.js";
import { NO_GENESIS } from "../a17-walk.js";
import type { GateGenesisStatus } from "../gate-client.js";
import { UNINSTALL_UPGRADE } from "../uninstall-words.js";
import { installOf, type Kept, type Read, type StoppedDeps, TEMPLATE_OF } from "./kept.js";
import { callerFor } from "./remove-stack.js";
import { rollbackKeys } from "./rollback.js";

export function applierRemovalBucket(d: Pick<StoppedDeps, "account" | "region">, name: string, install: string) {
  return [
    `wardensec-apply-${d.account}-${d.region}-${install}`,
    `wardensec-templates-${d.account}-${d.region}-${install}`,
  ].includes(name);
}

export function stoppedInstallId(found: ReadonlyMap<string, Described>, localInstallId?: string) {
  // The install is the base's id, as every act reads it (install-id.ts). Only a base already removed leaves the id to
  // the bootstrap stacks after it, so a re-run finishes what an earlier one began.
  const idFrom = found.has(STACK_NAMES.base)
    ? [STACK_NAMES.base]
    : [
        RELEASE_STACK,
        STACK_NAMES.gate,
        APPLIER_STACK,
        BASE_DEPLOY_STACK,
        BOUNDARIES_STACK,
        SIGN_IN_STACK,
        RELEASE_FOUNDATION_STACK,
      ];
  return idFrom
    .concat([...found].filter(([, row]) => row.StackStatus === "REVIEW_IN_PROGRESS").map(([name]) => name))
    .map((s) => installOf(found.get(s) ?? null) ?? "")
    .concat(
      localInstallId && [...found.values()].some((row) => row.StackStatus === "REVIEW_IN_PROGRESS")
        ? [localInstallId]
        : [],
    )
    .find((v) => INSTALL_ID_PATTERN.test(v));
}

export const ResourceOut = z.object({
  StackResourceDetail: z
    .object({
      StackId: z.string(),
      LogicalResourceId: z.string(),
      PhysicalResourceId: StackResourceId.optional(),
      ResourceType: z.string().optional(),
    })
    .optional(),
});

const StackResources = z.object({
  StackResourceSummaries: z.array(
    z.object({
      LogicalResourceId: z.string().min(1),
      PhysicalResourceId: StackResourceId.optional(),
      ResourceType: z.string().min(1),
      ResourceStatus: z.string().optional(),
    }),
  ),
  NextToken: z.string().optional(),
});

function fateOf(key: string, kind: string): { kept: Kept["reason"] } | "removable" {
  if (key === EDGE_LOGS) return { kept: "access_logs" };
  if (key.startsWith("applier/")) return "removable";
  if (KEEPER_DECIDES.has(key)) return { kept: "keeper_decides" };
  if (RETAINED_LEDGER.has(key)) return { kept: kind.startsWith("AWS::KMS::") ? "ledger_key" : "object_lock" };
  return "removable";
}

/**
 * What the stacks about to go keep when they are deleted, by exact name, read while they still stand: the resources
 * their templates retain, as CloudFormation names them now, sorted into what stays (Object Lock, the ledger key, what
 * the keeper decides) and what is removed after its stack, with the load balancer and user pool whose deletion
 * protection comes off first. A bucket that holds an Object Lock configuration is kept, never emptied. A read AWS
 * refuses is reported as unread, never as absent and never as removable.
 */
export async function readKept(
  d: StoppedDeps,
  stacks: ReadonlyMap<string, Described>,
  keepLedgerKeys: boolean,
): Promise<Read> {
  const out: Read = {
    emptyRollbacks: new Set(),
    kept: [],
    unread: [],
    removable: [],
    protect: [],
    strandedCertificates: [],
  };
  for (const [stack, target] of stacks) {
    const template = TEMPLATE_OF[stack];
    const aws = callerFor(d, stack);
    const rolledBack = target.StackStatus === "ROLLBACK_COMPLETE" || target.StackStatus === "ROLLBACK_FAILED";
    const failedDelete = target.StackStatus === "DELETE_FAILED";
    if (
      (!rolledBack && !failedDelete && template === undefined) ||
      aws === null ||
      target.StackStatus === "DELETE_IN_PROGRESS"
    )
      continue;
    const keys = new Set(
      [...STACK_RETAINS, ...DELETION_PROTECTED, ...LEFT_BY_DELETE, SIGNING_PROFILE].filter((k) =>
        k.startsWith(`${template}/`),
      ),
    );
    let resources: z.infer<typeof StackResources>["StackResourceSummaries"];
    try {
      const result = await callAllListed(
        aws,
        "cloudformation",
        "ListStackResources",
        { StackName: target.StackId },
        StackResources,
        "StackResourceSummaries",
        { region: removalRegion(stack, d.region) },
      );
      resources = result.StackResourceSummaries.sort((a, b) => a.LogicalResourceId.localeCompare(b.LogicalResourceId));
      if (new Set(resources.map((resource) => resource.LogicalResourceId)).size !== resources.length)
        throw new Error("the resource listing repeated a logical id");
    } catch (e) {
      const code = e instanceof AwsCallError ? codeOf(e) : "listing incomplete";
      out.unread.push(`cloudformation:ListStackResources on ${target.StackId}: ${code}.`);
      continue;
    }
    if (target.StackStatus === "ROLLBACK_COMPLETE" && resources.every((r) => r.ResourceStatus === "DELETE_COMPLETE"))
      out.emptyRollbacks.add(stack);
    // The plan names the edge's own Certificate when CloudFormation may leave it; what is left is read after.
    const certificate =
      stack === STACK_NAMES.edge ? resources.filter((r) => r.LogicalResourceId === "Certificate") : [];
    for (const arn of strandedCertificates(
      certificate.map((r) => ({
        type: r.ResourceType,
        physicalId: r.PhysicalResourceId,
        status: r.ResourceStatus ?? "",
      })),
    ))
      if (!out.strandedCertificates.includes(arn)) out.strandedCertificates.push(arn);
    const keyIds = new Set<string>();
    for (const item of resources) {
      const logical = item.LogicalResourceId;
      const key = `${template}/${logical}`;
      const name = item.PhysicalResourceId;
      const kind = item.ResourceType;
      if (
        !name &&
        (item.ResourceStatus === "DELETE_COMPLETE" ||
          ((rolledBack || failedDelete) && item.ResourceStatus === "CREATE_FAILED"))
      )
        continue;
      if (!name || ((rolledBack || failedDelete) && !item.ResourceStatus)) {
        out.unread.push(
          `${stack} ${/^[A-Za-z][A-Za-z0-9]{0,254}$/.test(logical) ? redactString(logical) : "(logical ID withheld)"}`,
        );
        continue;
      }
      if (
        (rolledBack || failedDelete) &&
        item.ResourceStatus === "DELETE_COMPLETE" &&
        !LEFT_BY_DELETE.has(key) &&
        key !== SIGNING_PROFILE
      ) {
        if (kind === "AWS::KMS::Key") keyIds.add(name);
        continue;
      }
      if (!keys.has(key) || (stack === APPLIER_STACK && kind === "AWS::S3::BucketPolicy")) continue;
      if (stack === APPLIER_STACK && kind === "AWS::S3::Bucket") {
        const expectedPolicy = logical === "ApplierJournal" ? "ApplierJournalCustody" : "DeploymentArtifactCustody";
        const policy = resources.find((row) => row.LogicalResourceId === expectedPolicy);
        if (policy && (policy.ResourceType !== "AWS::S3::BucketPolicy" || policy.PhysicalResourceId !== name)) {
          out.unread.push(`${stack} ${expectedPolicy}: its bucket binding could not be verified.`);
          continue;
        }
      }
      if (key === EDGE_LOGS && name !== edgeLogBucketName(d.account, installOf(target) ?? "")) {
        out.unread.push(`${stack} ${logical}: the access-log bucket could not be verified.`);
        continue;
      }
      const withheld = withheldIdWords(name);
      if (withheld !== null) {
        out.unread.push(`${stack} ${logical} (${kind}): ${withheld}`);
        continue;
      }
      if (DELETION_PROTECTED.has(key)) {
        out.protect.push({ stack, logical, kind: logical === "Alb" ? "Alb" : "UserPool", name });
      }
      if (key === SIGNING_PROFILE && kind === "AWS::Signer::SigningProfile") {
        out.kept.push({ stack, logical, name, kind, reason: "canceled_signing_profile" });
        continue;
      }
      if (!STACK_RETAINS.has(key) && !LEFT_BY_DELETE.has(key)) continue;
      const fate =
        !keepLedgerKeys && (key === "base/LedgerKey" || key === "base/LedgerKeyAlias")
          ? "removable"
          : fateOf(key, kind);
      if (fate !== "removable") {
        out.kept.push({ stack, logical, name, kind, reason: fate.kept });
      } else if (kind === "AWS::S3::Bucket") {
        let lock: "locked" | "none" | "unread";
        if (stack === STACK_NAMES.hub && logical === "SpoolBucket" && d.spoolLocked !== undefined) {
          const install = installOf(target) ?? "";
          if (name !== `wardensec-spool-${d.account}-${install}`) {
            out.unread.push(`${stack} ${logical}`);
            continue;
          }
          try {
            lock = (await d.spoolLocked(install)) ? "locked" : "none";
          } catch (e) {
            if (e instanceof Error && e.message === UNINSTALL_UPGRADE) out.unread.push(e.message);
            lock = "unread";
          }
        } else {
          lock = await lockOf(d, name);
        }
        if (lock === "locked") out.kept.push({ stack, logical, name, kind, reason: "object_lock" });
        else if (lock === "none") out.removable.push({ stack, logical, kind, name });
        else out.unread.push(`${stack} ${logical}`);
      } else {
        out.removable.push({ stack, logical, kind, name });
      }
    }
    if (rolledBack && target.StackId) {
      try {
        out.kept.push(...(await rollbackKeys(d, stack, target.StackId, keyIds)));
      } catch {
        out.unread.push(`${stack}: could not check keys left by rollback.`);
      }
    }
  }
  return out;
}

const LockConfiguration = z.object({
  ObjectLockConfiguration: z.object({ ObjectLockEnabled: z.string().optional() }).optional(),
});

export async function lockOf(
  d: Pick<StoppedDeps, "aws" | "account" | "region">,
  bucket: string,
): Promise<"locked" | "none" | "unread"> {
  try {
    const out = await d.aws.call(
      "s3",
      "GetObjectLockConfiguration",
      { Bucket: bucket, ExpectedBucketOwner: d.account },
      LockConfiguration,
      { region: d.region },
    );
    return out.ObjectLockConfiguration?.ObjectLockEnabled === "Enabled" ? "locked" : "none";
  } catch (e) {
    if (
      e instanceof AwsCallError &&
      (e.code === "ObjectLockConfigurationNotFoundError" || NOT_THERE.includes(e.code))
    ) {
      return "none";
    }
    if (e instanceof AwsCallError) return "unread";
    throw e;
  }
}
const NOT_THERE = ["NoSuchBucket", "NotFound"];

export const STOPPED_ORDER: readonly string[] = Object.freeze([
  ...RETIRE_STACK_ORDER,
  STACK_NAMES.gate,
  APPLIER_STACK,
  RELEASE_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  SIGN_IN_STACK,
  STACK_NAMES.base,
  RELEASE_FOUNDATION_STACK,
]);

/** What the authority fold says of genesis: `none` only when it read a ledger that holds none. */
export async function ledgerGenesis(
  fold: StoppedDeps["fold"],
): Promise<"none" | "genesis" | { readonly unread: string }> {
  let f: Awaited<ReturnType<StoppedDeps["fold"]>>;
  try {
    f = await fold();
  } catch {
    return { unread: "the fold failed" };
  }
  if ("unread" in f) return f.unread === NO_GENESIS ? "none" : { unread: f.unread };
  const st = f.state;
  return st.status === "awaiting_genesis" && st.genesis === null && st.degraded === null ? "none" : "genesis";
}

/**
 * Whether the install service says no first signature is written, for a ledger this session cannot read. Believed
 * only as `pre_genesis` with no genesis hash (the caller has already returned for a non-empty GenesisHash parameter);
 * unlike a base update's, this answer is taken after the bootstrap window too: the window gates what the gate applies,
 * and it closes on the clock, so a person who never reached the first signature would otherwise have no way out. The
 * removal still asks for the install id, deletes only this install's stacks, and leaves the ledger bucket (retained).
 */
export async function gateGenesis(
  gateStatus: StoppedDeps["gateStatus"],
): Promise<"none" | "genesis" | { readonly unread: string }> {
  if (gateStatus === undefined) return { unread: "the install service could not be asked" };
  let said: GateGenesisStatus | null;
  try {
    said = await gateStatus();
  } catch {
    said = null;
  }
  if (said === null) return { unread: "the install service did not answer" };
  if (said.mode === "post_genesis" || said.genesis_hash !== null) return "genesis";
  return said.mode === "pre_genesis" ? "none" : { unread: "the install service reports its ledger unreadable" };
}

export async function confirmRetainedGone(
  sleep: StoppedDeps["sleep"],
  read: () => ReturnType<RetainedOps["liveIdentity"]>,
): Promise<boolean> {
  for (const delay of [0, 1000, 2000, 4000, 8000, 16000, 29000]) {
    if (delay > 0) await sleep(delay);
    const identity = await read();
    if (identity === "absent") return true;
    if (typeof identity === "object" && identity?.failed === "ResourceIdentityChanged") return false;
  }
  return false;
}

export async function removeStoppedKey(
  d: StoppedDeps,
  input: RetainedInput,
  ops: RetainedOps,
  scheduledKeys: Map<string, number | "absent">,
  id: string,
  region: string,
  install: string,
): ReturnType<RetainedOps["removeRetained"]> {
  try {
    const kind = "AWS::KMS::Key";
    const arn = scopedKmsKeyArn({ ...input, region }, id);
    if (arn === null) return { failed: "The approved key identity was invalid." };
    const ledgerKey = input.identities?.get(`stopped-ledger-key:${id}`);
    if (ledgerKey && arn !== ledgerKey) return { failed: "The ledger key identity changed." };
    const kms = await input.signed("kms", "TrentService", region);
    const now = d.now ?? Date.now;
    let date = await readKeySchedule(kms, arn, now, d.sleep);
    if (scheduledKeys.get(id) === "absent" && date !== "absent")
      return { failed: "KMS reported the key absent when Warden checked it and present now." };
    if (date === null) {
      if (scheduledKeys.has(id)) return { failed: "The deletion schedule changed after Warden checked it." };
      const exact = await retainedIdentity(input, kind, arn, region, install);
      if (exact === null) return "absent";
      if (exact !== arn) return { failed: "The approved key identity changed." };
      const scheduled = await ops.removeRetained(kind, id, region, install);
      date = await readKeySchedule(kms, arn, now, d.sleep, scheduled !== "absent");
      if (date === null)
        return {
          failed:
            typeof scheduled === "object"
              ? `KMS answered ${scheduled.failed} and did not confirm a deletion date.`
              : "KMS did not confirm a deletion date.",
        };
    }
    if (date === "absent") return "absent";
    scheduledKeys.set(id, date);
    d.print([`${id}: scheduled for deletion at ${new Date(date).toISOString()}.`]);
    return "removed";
  } catch (error) {
    return { failed: `The key deletion could not be verified (${codeOf(error)}).` };
  }
}
