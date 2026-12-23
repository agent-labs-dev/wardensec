import { z } from "zod";
import type { FoldState } from "../../authority/kernel/fold.js";
import { expectedFromListing, templateOfStack } from "../../footprint/expected.js";
import { LISTING_BASIS } from "../../footprint/list-prices.js";
import { withheldIdWords } from "../../footprint/physical-id-words.js";
import { type FootprintRow, type InstallInventory, isAwsPlace, parseInventory } from "../../footprint/record.js";
import {
  restorationReadback,
  retainedDnsLines,
  SURVIVORS_UNREAD,
  survivorReport,
} from "../../footprint/survivor-report.js";
import { SIGNING_PROFILE, STACK_RETAINS } from "../../footprint/survivors.js";
import { DELETION_PROTECTED, type ValidationRecord } from "../../footprint/uninstall-plan.js";
import { fenceAttachmentWords } from "../../footprint/uninstall-words.js";
import { AwsCallError, type AwsCaller, callAllPages } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { fenceArn } from "../../install/fence-policy.js";
import { footprintSizeOf } from "../../install/footprint-size.js";
import { memberAuditNames, memberAuditRegion } from "../../install/regional-audit.js";
import { signedStackTargets } from "../../install/removal-stack-binding.js";
import {
  eksClusterArnParts,
  isDefendClusterStack,
  type RemovalScope,
  type RemovalTargets,
  removalRegion,
} from "../../install/removal-target.js";
import { readFenceAttachments } from "../../install/retained-identity.js";
import { deployRoleArnOf } from "../../install/serial-window-authority.js";
import { EdgeProtectionRoleError, readRemovalStack, removalResources } from "../../install/stack-removal.js";
import { type ValidationSnapshot, validationSurvivors } from "../../install/validation-records.js";
import { consoleHostnameFor, HOSTNAME_PATTERN, signingHostnameFor } from "../../model/hostnames.js";
import { redactString } from "../../redact/log-text.js";
import type { SetupAws } from "../aws.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { sharedRemoval } from "../shared-restoration.js";
import type { UninstallEntryDeps, UninstallEntryResult } from "../uninstall-entry.js";
import { isInstallerUnread, ORIGINAL_MACHINE } from "../uninstall-words.js";
import type { RemovalPath, RemovalPhase } from "./progress.js";
import { UNINSTALL_STACKS } from "./targets.js";

function failedRead(action: string, resource: string, error: unknown): string {
  const code =
    error instanceof AwsCallError && /^[A-Za-z][A-Za-z0-9.]{1,63}$/.test(error.code)
      ? redactString(error.code)
      : "could not be verified";
  const safe = (value: string) =>
    redactString(value.slice(0, 2048))
      .replace(/[^\x20-\x7e]/g, "?")
      .slice(0, 400);
  return `${safe(action)} on ${safe(resource)}: ${code}.`;
}

/** Record request details where readers may catch an AWS failure and return only an unread result. */
export function reportReads(aws: SetupAws, scope: RemovalScope, faults: Set<string>): SetupAws {
  return {
    async call(service, action, input, output, opts) {
      try {
        switch (`${service}:${action}`) {
          case "s3:ListObjectsV2":
            return await aws.call("s3", "ListObjectsV2", input, output, opts);
          case "s3:ListObjectVersions":
            return await aws.call("s3", "ListObjectVersions", input, output, opts);
          case "s3:GetObject":
            return await aws.call("s3", "GetObject", input, output, opts);
          case "iam:ListRoleTags":
            return await aws.call("iam", "ListRoleTags", input, output, opts);
          default:
            throw new Error("the uninstall reader cannot make this call");
        }
      } catch (e) {
        if (isInstallerUnread(e)) faults.add(e.message);
        if (service === "s3" && typeof input.Bucket === "string" && e instanceof AwsCallError) {
          const key = typeof input.Key === "string" ? `/${input.Key}` : "";
          const permission =
            action === "ListObjectsV2"
              ? "ListBucket"
              : action === "ListObjectVersions"
                ? "ListBucketVersions"
                : action === "GetObject" && input.VersionId !== undefined
                  ? "GetObjectVersion"
                  : action;
          const prefix = typeof input.Prefix === "string" ? ` (prefix ${JSON.stringify(input.Prefix)})` : "";
          const version = typeof input.VersionId === "string" ? ` (version ${JSON.stringify(input.VersionId)})` : "";
          const resource = `arn:${scope.partition}:s3:::${input.Bucket}${key}`;
          const reportedAction = e.deniedAction?.startsWith("s3:") === true ? e.deniedAction : `s3:${permission}`;
          if (e.code !== "NoSuchKey" || input.VersionId !== undefined)
            faults.add(failedRead(reportedAction, JSON.stringify(resource) + prefix + version, e));
        } else if (service === "iam" && typeof input.RoleName === "string" && e instanceof AwsCallError) {
          faults.add(
            failedRead(`iam:${action}`, `arn:${scope.partition}:iam::${scope.account}:role/${input.RoleName}`, e),
          );
        }
        throw e;
      }
    },
  };
}

export function stackReadFault(scope: Pick<RemovalScope, "account" | "region">, name: string, error: unknown): string {
  if (error instanceof EdgeProtectionRoleError) return error.message;
  return failedRead(
    "cloudformation:DescribeStacks",
    `${name} in account ${scope.account}, Region ${removalRegion(name, scope.region)}`,
    error,
  );
}

/** Current stack identities only. An approved stack ID from a journal is never treated as a live read. */
export async function independentInventory(
  aws: AwsCaller,
  scope: RemovalScope | null,
  includeResources = false,
  priorTargets?: RemovalTargets,
  read: typeof readRemovalStack = readRemovalStack,
  hints: { inventory?: InstallInventory | null; clusters?: readonly string[] } = {},
): Promise<{ targets: RemovalTargets | null; lines: string[]; regionalReviews?: string[]; zone?: string }> {
  if (scope === null)
    return { targets: null, lines: ["Stack inventory unavailable: the hub's install and account could not be bound."] };
  const targets: Record<string, string | null> = {};
  const verified: string[] = [];
  const regionalReviews: string[] = [];
  const absent: string[] = [];
  const unverified: string[] = [];
  let zone: string | undefined;
  // The scan and Defend scope supply names and Regions. Recheck ownership there, including
  // pinned stacks missing from a later scan.
  const clusters = new Map<string, string>();
  const add = (name: string, region: string) => {
    if (!isDefendClusterStack(name)) return;
    if (!/^[a-z]{2}(?:-[a-z]+)+-[0-9]$/.test(region) || (clusters.has(name) && clusters.get(name) !== region))
      unverified.push("A Defend cluster stack could not be bound to one Region.");
    else clusters.set(name, region);
  };
  for (const [name, id] of Object.entries(priorTargets ?? {})) if (id) add(name, removalRegion(name, scope.region, id));
  for (const row of hints.inventory?.rows ?? []) {
    if (
      row.part === "defend-cluster" &&
      row.origin.startsWith("stack:") &&
      isAwsPlace(row.place) &&
      row.place.account === scope.account
    )
      add(row.origin.slice("stack:".length), row.place.region);
  }
  for (const arn of hints.clusters ?? []) {
    const cluster = eksClusterArnParts(arn);
    if (cluster.partition === scope.partition && cluster.account === scope.account)
      add("wardensec-defend-cluster-" + cluster.name, cluster.region);
  }
  const names = [...clusters.keys(), ...UNINSTALL_STACKS];
  for (const name of names) {
    const where = { ...scope, region: clusters.get(name) ?? scope.region };
    try {
      const stack = await read(aws, where, name);
      if (stack !== null || !clusters.has(name) || priorTargets?.[name]) targets[name] = stack?.StackId ?? null;
      if (name === STACK_NAMES.edge || name === STACK_NAMES.address) {
        const value = stack?.Parameters?.find((p) => p.ParameterKey === "ZoneName")?.ParameterValue;
        if (value && HOSTNAME_PATTERN.test(value)) zone ??= value;
      }
      if (
        stack?.StackStatus === "REVIEW_IN_PROGRESS" &&
        memberAuditRegion(name) &&
        !stack.Tags?.some((t) => t.Key === "wardensec:install") &&
        !stack.Parameters?.some((p) => p.ParameterKey === "InstallId")
      )
        regionalReviews.push(stack.StackId);
      if (name === STACK_NAMES.hub)
        names.push(
          ...(stack === null
            ? Object.keys(priorTargets ?? {}).filter((key) => memberAuditRegion(key) !== null)
            : memberAuditNames(
                stack.Parameters?.find((p) => p.ParameterKey === "RegionalAuditRegions")?.ParameterValue,
              )),
        );

      if (stack === null) absent.push(name);
      else {
        const status = /^[A-Z_]{1,40}$/.test(stack.StackStatus) ? stack.StackStatus : "status unverified";
        const role = stack.RoleARN ?? "the account administrator's CloudFormation session";
        verified.push(
          includeResources
            ? `  ${stack.StackId} (${status}); CloudFormation role: ${role}.`
            : `  ${stack.StackId} (${status})`,
        );
        if (includeResources) verified.push(...(await resourceLines(aws, where, name, stack.StackId)));
      }
    } catch (e) {
      unverified.push(`  ${stackReadFault(where, name, e)} Ownership unverified.`);
    }
  }
  return {
    targets: unverified.length === 0 ? targets : null,
    ...(zone ? { zone } : {}),
    ...(unverified.length === 0 && regionalReviews.length ? { regionalReviews } : {}),
    lines: [
      `Independently checked Warden stack names for install ${scope.install} in account ${scope.account}.`,
      includeResources
        ? "Verified AWS stack identities in removal order:"
        : "Stacks whose identity and install ownership matched:",
      ...(verified.length === 0 ? ["  None verified."] : verified),
      ...(absent.length === 0 ? [] : [`Stack names absent: ${absent.join(", ")}.`]),
      ...(unverified.length === 0 ? [] : ["Stacks not verified:", ...unverified]),
    ],
  };
}

/** Read the signed stack set, or verify the live one as the signing preview does. */
export async function planStackTargets(
  aws: AwsCaller,
  address: RemovalScope,
  hubRole: string | undefined,
  inventory: InstallInventory,
  state: FoldState | null,
  read: typeof readRemovalStack,
): Promise<RemovalTargets | null> {
  const scope: RemovalScope =
    hubRole === deployRoleArnOf({ ...address, deployRoleSuffix: "V2" })
      ? { ...address, deployRoleSuffix: "V2" }
      : address;
  const adopted = state?.trust.adopted?.release_sha256;
  const signed = state?.install_records.decommissions
    .filter((record) => record.status !== "ended" && record.release_sha256 === adopted)
    .at(-1);
  if (signed?.stack_targets !== undefined) return signedStackTargets(signed, scope);
  const live = await independentInventory(aws, scope, false, undefined, read, {
    inventory,
    clusters: state?.defend.on?.scope.clusters ?? [],
  });
  return live.targets;
}

/** Build a removal inventory from exact stack incarnations. Kubernetes is read separately by the retirement service. */
export async function stackRemovalInventory(
  aws: AwsCaller,
  scope: RemovalScope,
  targets: RemovalTargets,
  release: string,
  now: number,
  read: typeof readRemovalStack = readRemovalStack,
): Promise<InstallInventory> {
  const rows: FootprintRow[] = [];
  const regions = new Set<string>();
  for (const [name, id] of Object.entries(targets)) {
    if (id === null) continue;
    const template = templateOfStack(name);
    if (template === null) throw new Error("The stack has no known removal template.");
    const stack = await read(aws, scope, name, id);
    const { StackResourceSummaries } = await removalResources(aws, scope, id);
    if (
      StackResourceSummaries === undefined ||
      (stack?.StackStatus === "REVIEW_IN_PROGRESS" && StackResourceSummaries.length)
    )
      throw new Error("AWS did not return the stack's resources.");
    const resources = new Map(
      StackResourceSummaries.filter((row) => row.ResourceStatus !== "DELETE_COMPLETE").map((row) => [
        row.LogicalResourceId,
        row,
      ]),
    );
    const place = { account: scope.account, region: removalRegion(name, scope.region, id) };
    regions.add(place.region);
    const expected = expectedFromListing({
      template,
      stack: name,
      place,
      nodeCount: stack?.Parameters?.find(({ ParameterKey }) => ParameterKey === "NodeCount")?.ParameterValue ?? null,
      ecsFootprint: footprintSizeOf(
        stack?.Parameters?.find(({ ParameterKey }) => ParameterKey === "FootprintSize")?.ParameterValue,
      ),
      resources: [...resources.values()].map((r) => ({ logical_id: r.LogicalResourceId, type: r.ResourceType })),
    });
    for (const { match: _match, ...row } of expected) {
      rows.push({
        ...row,
        id: resources.get(row.name)?.PhysicalResourceId ?? "",
        state: "present",
        quarantined: false,
      });
    }
  }
  const inventory = parseInventory({
    v: 1,
    install_id: scope.install,
    at: new Date(now).toISOString(),
    release: release.startsWith("v") ? release : `v${release}`,
    rows,
    totals: {
      pods: 0,
      stacks: Object.values(targets).filter((id) => id !== null).length,
      accounts: 1,
      regions: regions.size,
      usd_month_fixed: rows.reduce((total, row) => total + (row.usd_month ?? 0), 0),
      usd_month_usage_note: LISTING_BASIS,
      usd_billed_last_30d: null,
    },
    drift: { unexpected: [], missing: [] },
    unread: [],
    application: null,
  });
  if (inventory === null) throw new Error("The verified stack inventory could not be recorded.");
  return inventory;
}

export const ADMINISTRATOR_REMOVAL_GUIDE = "Runbook: https://wardensec.ai/docs/removal#administrator-removal";
export function regionalCallerReport(stack: string): string[] {
  return renderRemovalReport("R0", {
    path: "stopped",
    prerequisite: `${stack}: the Regional caller is unavailable. Restore access to that Region and run warden uninstall.`,
    noChangesVerified: true,
    command: removalCommand(),
  });
}

export const STOPPED_NO_GENESIS_DISCLOSURE =
  "After you type the install id, this install can never take a first signature, even if removal stops halfway.";

export interface ReconciledPendingKey {
  readonly key: string;
  readonly until: string;
}

export interface RemovalReportEvidence {
  readonly path?: RemovalPath;
  readonly prerequisite?: string | null;
  readonly noChangesVerified?: boolean;
  readonly paused?: readonly string[];
  readonly runningWriters?: readonly string[];
  readonly unreadWriters?: readonly string[];
  readonly retries?: readonly string[];
  readonly freezeChecks?: readonly string[];
  readonly leaseOwner?: string | null;
  readonly leaseExpiry?: string | null;
  readonly recoveryPrerequisite?: string | null;
  readonly completed?: readonly string[];
  readonly accepted?: readonly string[];
  readonly running?: readonly string[];
  readonly unknown?: readonly string[];
  readonly waitingDependency?: string | null;
  readonly handoverDone?: readonly string[];
  readonly authorizedNext?: string | null;
  readonly receiptDisposition?: string | null;
  readonly originalWorkstationRequired?: boolean;
  readonly deletedStacks?: readonly string[];
  readonly unresolvedClose?: readonly string[];
  readonly closeVerified?: boolean;
  readonly reconciledAbsent?: readonly string[];
  readonly reconciledPendingKeys?: readonly ReconciledPendingKey[];
  readonly kept?: readonly string[];
  readonly remaining?: readonly string[];
  readonly reportError?: string | null;
  readonly finished?: boolean;
  readonly corruptReceipts?: boolean;
  readonly observedAt?: string | null;
  readonly command?: string | null;
}

export function removalCommand(
  opts: {
    readonly wait?: boolean;
    readonly afterUninstall?: boolean;
    readonly refreshFirst?: boolean;
    readonly recoverWindow?: boolean;
  } = {},
): string {
  if (opts.afterUninstall) return "warden footprint --after-uninstall";
  if (opts.recoverWindow) return "warden setup recover --window";
  if (opts.refreshFirst) return "warden refresh`, then `warden uninstall";
  return opts.wait ? "warden uninstall --wait" : "warden uninstall";
}

function cleanReportItem(value: string): string {
  return redactString(value.slice(0, 2048))
    .replace(/[^\x20-\x7e]/g, "?")
    .slice(0, 400);
}

function ageWords(observedAt: string | number, nowMs?: number): string {
  const iso = typeof observedAt === "number" ? new Date(observedAt).toISOString() : observedAt;
  if (nowMs === undefined) return `Observed at ${iso}.`;
  const parsed = typeof observedAt === "number" ? observedAt : Date.parse(observedAt);
  if (!Number.isFinite(parsed) || nowMs < parsed) return `Observed at ${iso}.`;
  const sec = Math.floor((nowMs - parsed) / 1000);
  if (sec < 60) return `Observed at ${iso} (${sec}s ago).`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `Observed at ${iso} (${min}m ago).`;
  return `Observed at ${iso} (${Math.floor(min / 60)}h ${min % 60}m ago).`;
}

export function formatObservationStop(opts: {
  readonly observation: string;
  readonly observedAt?: string | number | null;
  readonly now?: number;
  readonly unknown?: string | null;
  readonly preserved?: readonly string[];
  readonly command: string;
  readonly unchanged?: boolean;
}): string[] {
  const lines: string[] = [opts.observation];
  if (opts.observedAt !== undefined && opts.observedAt !== null && opts.observedAt !== "") {
    lines.push(ageWords(opts.observedAt, opts.now));
  }
  if (opts.unknown) lines.push(`Unverified: ${cleanReportItem(opts.unknown)}.`);
  if (opts.preserved?.length) lines.push(...opts.preserved);
  if (opts.unchanged && !opts.observation.includes("Nothing was ")) lines.push("Nothing was removed.");
  if (!opts.observation.includes(opts.command)) {
    lines.push(`Run \`${opts.command}\` to continue.`);
  }
  return lines;
}

/** Shared R0-R6 CLI removal report renderer for signed and stopped paths. */
export function renderRemovalReport(state: RemovalPhase, evidence: RemovalReportEvidence): string[] {
  const lines: string[] = [];
  const cmd = evidence.command ?? removalCommand();
  const list = (items: readonly string[] | undefined) => (items ?? []).map(cleanReportItem).filter(Boolean);
  const completed = list(evidence.completed);
  const accepted = list(evidence.accepted);
  const running = list(evidence.running);
  const unknown = list(evidence.unknown);
  const remaining = list(evidence.remaining);
  const kept = evidence.kept ?? [];

  if (evidence.observedAt) lines.push(`Observed at ${cleanReportItem(evidence.observedAt)}.`);

  switch (state) {
    case "R0": {
      if (evidence.prerequisite) lines.push(evidence.prerequisite);
      if (
        evidence.noChangesVerified &&
        !lines.some(
          (l) =>
            l.includes("Nothing was removed.") ||
            l.includes("Nothing was started.") ||
            l.includes("Nothing was changed.") ||
            l.includes("No stack deletion was started"),
        )
      ) {
        lines.push("Nothing was removed.");
      }
      if (unknown.length > 0) lines.push(`Could not be verified: ${unknown.join(", ")}.`);
      if (completed.length > 0) lines.push(`Observed: ${completed.join(", ")}.`);
      if (kept.length > 0) lines.push(...kept);
      if (!lines.some((l) => l.includes(cmd))) lines.push(`Run \`${cmd}\` after resolving the prerequisite.`);
      return lines;
    }
    case "R1": {
      const paused = list(evidence.paused);
      const runningWriters = list(evidence.runningWriters);
      const unreadWriters = list(evidence.unreadWriters);
      const retries = list(evidence.retries);
      if (paused.length > 0) lines.push(`Confirmed paused: ${paused.join(", ")}.`);
      if (runningWriters.length > 0) lines.push(`Still running: ${runningWriters.join(", ")}.`);
      if (unreadWriters.length > 0) lines.push(`Writers not verified: ${unreadWriters.join(", ")}.`);
      if (retries.length > 0) lines.push(`Retries: ${retries.join("; ")}.`);
      if (!lines.some((l) => l.includes(cmd))) lines.push(`Run \`${cmd}\` to continue.`);
      return lines;
    }
    case "R2": {
      const checks = list(evidence.freezeChecks);
      if (checks.length > 0) lines.push(`Freeze checks completed: ${checks.join(", ")}.`);
      if (evidence.leaseOwner) {
        const until = evidence.leaseExpiry ? ` until ${cleanReportItem(evidence.leaseExpiry)}` : "";
        lines.push(`Deploy window lease held by ${cleanReportItem(evidence.leaseOwner)}${until}.`);
      }
      if (evidence.recoveryPrerequisite) lines.push(evidence.recoveryPrerequisite);
      if (!lines.some((l) => l.includes(cmd))) lines.push(`Run \`${cmd}\` to continue.`);
      return lines;
    }
    case "R3": {
      if (completed.length > 0) lines.push(`Verified removed: ${completed.join(", ")}.`);
      if (accepted.length > 0) lines.push(`Accepted (not yet verified removed): ${accepted.join(", ")}.`);
      if (running.length > 0) lines.push(`Running: ${running.join(", ")}.`);
      if (unknown.length > 0) lines.push(`Unknown outcome: ${unknown.join(", ")}.`);
      if (evidence.waitingDependency) lines.push(`Waiting on: ${cleanReportItem(evidence.waitingDependency)}.`);
      if (!lines.some((l) => l.includes(cmd))) lines.push(`Run \`${cmd}\` to continue.`);
      return lines;
    }
    case "R4": {
      const handoverDone = list(evidence.handoverDone);
      if (handoverDone.length > 0) lines.push(`Verified completed before handover stop: ${handoverDone.join(", ")}.`);
      if (evidence.receiptDisposition)
        lines.push(`Receipt disposition: ${cleanReportItem(evidence.receiptDisposition)}.`);
      if (evidence.authorizedNext) lines.push(...evidence.authorizedNext.split("\n"));
      if (evidence.originalWorkstationRequired) lines.push(ORIGINAL_MACHINE);
      if (!lines.some((l) => l.includes(cmd))) lines.push(`Run \`${cmd}\` to continue.`);
      return lines;
    }
    case "R5": {
      const deletedStacks = list(evidence.deletedStacks);
      const unresolved = list(evidence.unresolvedClose);
      if (deletedStacks.length > 0) lines.push(`Stacks confirmed deleted: ${deletedStacks.join(", ")}.`);
      if (unresolved.length > 0) lines.push(`Deploy close unverified: ${unresolved.join("; ")}.`);
      if (!lines.some((l) => l.includes(cmd))) lines.push(`Run \`${cmd}\` to continue.`);
      return lines;
    }
    case "R6": {
      if (evidence.corruptReceipts) {
        lines.push("Local removal receipts could not be verified (unknown state). Completion is not claimed.");
        if (unknown.length > 0) lines.push(`Unknown outcome: ${unknown.join(", ")}.`);
        if (kept.length > 0) lines.push(...kept);
        lines.push(`Run \`${cmd}\` or \`${removalCommand({ afterUninstall: true })}\` to verify live state.`);
        return lines;
      }
      for (const item of list(evidence.reconciledAbsent)) lines.push(`${item}: already absent.`);
      for (const entry of evidence.reconciledPendingKeys ?? []) {
        lines.push(`${cleanReportItem(entry.key)}: scheduled for deletion at ${cleanReportItem(entry.until)}.`);
      }
      if (kept.length > 0) lines.push(...kept);
      if (evidence.reportError && remaining.length === 0 && unknown.length === 0) {
        lines.push(
          `Removed: ${completed.length === 0 ? "all approved resources" : completed.join(", ")}. All approved infrastructure and close checks are verified complete; local report cleanup failed: ${cleanReportItem(evidence.reportError)}.`,
        );
        lines.push(`Run ${cmd} again to finish local report cleanup without making AWS changes.`);
        return lines;
      }
      if (remaining.length > 0 || unknown.length > 0) {
        const removedPart = completed.length === 0 ? "nothing" : completed.join(", ");
        if (remaining.length > 0) lines.push(`Removed: ${removedPart}. Still there: ${remaining.join(", ")}.`);
        else lines.push(`Removed: ${removedPart}.`);
        if (unknown.length > 0) lines.push(`Could not be verified: ${unknown.join(", ")}.`);
        if (evidence.reportError) lines.push(`Local report cleanup failed: ${cleanReportItem(evidence.reportError)}.`);
        lines.push(`Run ${cmd} again: it continues from what is left.`);
        return lines;
      }
      if (evidence.finished && evidence.closeVerified !== false) {
        lines.push("Uninstall finished.");
      }
      return lines;
    }
  }
}

function reportId(id: string): string {
  return withheldIdWords(id) ?? JSON.stringify(redactString(id));
}

async function resourceLines(aws: AwsCaller, scope: RemovalScope, name: string, id: string): Promise<string[]> {
  try {
    const result = await removalResources(aws, scope, id);
    const resources = result.StackResourceSummaries ?? [];
    const ids = new Set(resources.map((row) => row.LogicalResourceId));
    if (ids.size !== resources.length) throw new Error("duplicate logical IDs");
    return resources.map((row) => {
      const key = `${name.slice("wardensec-".length)}/${row.LogicalResourceId}`;
      const retained = STACK_RETAINS.has(key) ? " (retained by template)" : "";
      const canceled = key === SIGNING_PROFILE ? " (AWS keeps the canceled profile record)" : "";
      const protectedResource = DELETION_PROTECTED.has(key) ? " (deletion protection)" : "";
      const physical =
        row.PhysicalResourceId === undefined ? "no physical ID reported" : reportId(row.PhysicalResourceId);
      return `    ${reportId(row.LogicalResourceId)} ${reportId(row.ResourceType)}: ${physical}${retained}${protectedResource}${canceled}`;
    });
  } catch (error) {
    return [`    ${failedRead("cloudformation:ListStackResources", id, error)}`];
  }
}

/** Local IAM policies belong to the administrator's account. Never give a detach command for another account. */
export async function earlierFenceLines(aws: AwsCaller, scope: RemovalScope): Promise<string[]> {
  const lines: string[] = [];
  const unread = `Warden could not verify all earlier permission fences in account ${scope.account}.`;
  try {
    const pages = await callAllPages(
      aws,
      "iam",
      "ListPolicies",
      { Scope: "Local", PathPrefix: "/wardensec/" },
      z.object({
        Policies: z.array(z.object({ Arn: z.string() })),
        IsTruncated: z.boolean(),
      }),
    );
    const seen = new Set<string>();
    for (const { Policies } of pages)
      for (const { Arn } of Policies) {
        const install = /\/Wardensec-Defend-Fence-([a-z2-7]{8})$/.exec(Arn)?.[1];
        if (!install || install === scope.install || seen.has(Arn)) continue;
        if (Arn !== fenceArn({ ...scope, install })) {
          lines.push(unread);
          continue;
        }
        seen.add(Arn);
        const held = await readFenceAttachments(aws, Arn).catch(() => null);
        lines.push(...fenceAttachmentWords(held, Arn));
      }
  } catch {
    lines.push(unread);
  }
  return [...new Set(lines)];
}

export async function readSurvivors(
  reader: AwsCaller,
  d: Pick<UninstallEntryDeps, "now" | "restorationReceipt">,
  scope: RemovalScope,
  inventory: InstallInventory,
  hub: string | null,
  terminal: boolean,
  validation?: ValidationSnapshot | null,
  shared?: Awaited<ReturnType<typeof sharedRemoval>>,
): Promise<string[]> {
  // Evidence only: a failed read is said as unread and never stops the plan or the end of a finished removal. The
  // validation records are named either way: unread, each one the certificate gave is named as possibly still there.
  let dns: readonly ValidationRecord[] = terminal && validation ? validation.records : [];
  const lines = await Promise.resolve()
    .then(async () => {
      if (terminal && validation) dns = await validationSurvivors(reader, validation);
      return survivorReport(reader, scope, inventory, hub, d.now(), dns, terminal);
    })
    .catch(() => [...retainedDnsLines(dns), SURVIVORS_UNREAD]);
  lines.push(...(await earlierFenceLines(reader, scope)));
  if (terminal) lines.push(restorationReadback(scope, hub, d.restorationReceipt, await shared?.readback()));
  return lines;
}

export function issuedPreview(
  d: Pick<UninstallEntryDeps, "print">,
  live: Awaited<ReturnType<typeof independentInventory>>,
  expires: number,
): UninstallEntryResult {
  const lines = [`Removal preview issued. It expires at ${new Date(expires).toISOString()}.`];
  if (live.targets?.[STACK_NAMES.edge]) {
    const hosts = live.zone
      ? `${consoleHostnameFor(live.zone)} and ${signingHostnameFor(live.zone)}`
      : "the console and signing hosts";
    lines.push(`If you used an existing hosted zone, removal keeps the two ACM validation CNAME records for ${hosts}.`);
  }
  d.print(lines);
  return { exit: 0, code: null };
}

export const localPreview = (
  d: Pick<UninstallEntryDeps, "print">,
  live: Awaited<ReturnType<typeof independentInventory>>,
): UninstallEntryResult => {
  d.print([
    "Local removal preview. The install service could not confirm this preview for signing. Nothing was removed.",
    ...live.lines,
    ...(live.regionalReviews ?? []).map(
      (id) => `Planned for removal: ${id} (empty review record owned through its change sets).`,
    ),
    "Keep the change sets in place until ownership can be verified by the install service.",
  ]);
  return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
};
