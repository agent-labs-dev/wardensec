import { lstatSync } from "node:fs";
import { isIPv4 } from "node:net";
import { z } from "zod";
import { AwsError, type Transport } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import { list, map, num, opt, str, struct } from "../awslite/shape.js";
import { taggingClient } from "../awslite/svc/tagging.js";
import type { FootprintView } from "../cli/args.js";
import {
  callerWords,
  FOOTPRINT_DEPS,
  type FootprintCliDeps,
  footprintCommandWith,
  footprintStopLine,
  isSurvivor,
  type Left,
  leftLines,
} from "../cli/footprint-view.js";
import { SETUP_JOURNAL_DIR } from "../cli/mode.js";
import { terminalWidth, wrapLines } from "../cli/terminal.js";
import type { CommandContext } from "../cli/types.js";
import { FOOTPRINT_WORDS } from "../cli/words.js";
import { elsewhereOwned } from "../footprint/after-uninstall-scope.js";
import { parseArn, podIdentityAddonCluster } from "../footprint/live.js";
import { FootprintReadError } from "../footprint/read.js";
import { isAwsPlace } from "../footprint/record.js";
import {
  readRetainedAuthority,
  restorationReadback,
  retainedDnsLines,
  SURVIVOR_READS,
  SURVIVORS_UNREAD,
  survivorReport,
} from "../footprint/survivor-report.js";
import { AWS_RECORDS, DECOYS_MAY_STAY, defendLeftovers } from "../footprint/uninstall-words.js";
import { AwsCallError, type AwsCaller, type CredentialSnapshot, runtimeAwsCaller } from "../install/aws-call.js";
import { edgeLogBucketName, STACK_NAMES } from "../install/contract.js";
import { STATE_BUCKET_SHAPE } from "../install/hub-names.js";
import { MAX_PAGES, reportStoppedStorage, signedClientOf } from "../install/retained.js";
import { readRemovalStack } from "../install/stack-removal.js";
import { tagState } from "../install/tag-states.js";
import { afterUninstallSearch } from "../install/uninstall-ports.js";
import { validationSurvivors } from "../install/validation-records.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import type { SetupAws } from "./aws.js";
import { raiseSetupRefusal } from "./refusal.js";
import { SharedEvidenceError } from "./shared-baseline.js";
import { sharedRemoval } from "./shared-restoration.js";
import { describeOneStack } from "./stack-reads.js";
import { keptEdgeLogLines } from "./uninstall/kept.js";
import { bucketTagOwner, stoppedStorageReads } from "./uninstall/leftovers.js";
import {
  approvalFile,
  localApproval,
  nameProof,
  stoppedApproval,
  stoppedApprovalFile,
} from "./uninstall/local-approval.js";
import { nodeNamesIo, readNames } from "./uninstall/names.js";
import { targetsJournal } from "./uninstall/targets.js";
import type { UninstallEntryDeps } from "./uninstall-entry.js";
/** The install id encoded by a deployed state bucket. */
export function installOfStateBucket(bucket: string): string | null {
  return STATE_BUCKET_SHAPE.test(bucket) ? bucket.slice(bucket.lastIndexOf("-") + 1) : null;
}

const DECOYS_NOT_FOUND =
  "Decoys carry no Warden tag, so this search cannot find them. If this install made any, remove them with the identifiers shown at creation.";

export async function liveEcsEgressCidr(aws: SetupAws): Promise<string | undefined> {
  const [base, network] = await Promise.all([
    describeOneStack(aws, STACK_NAMES.base, true),
    describeOneStack(aws, STACK_NAMES.runtime, true),
  ]);
  const installId = base?.Outputs?.find(({ OutputKey }) => OutputKey === "InstallId")?.OutputValue;
  if (
    installId === undefined ||
    !/^[a-z2-7]{8}$/.test(installId) ||
    !network?.Parameters?.some((p) => p.ParameterKey === "InstallId" && p.ParameterValue === installId)
  ) {
    return undefined;
  }
  const cidr = network.Outputs?.find(({ OutputKey }) => OutputKey === "NatEgressCidrs")?.OutputValue;
  return cidr?.endsWith("/32") && isIPv4(cidr.slice(0, -3)) ? cidr : undefined;
}

/** Runs the Footprint for one view and answers its exit code. */
export async function setupFootprint(d: {
  read: () => Promise<unknown>;
  caller?: string;
  hubId?: string;
  removalPlan?: FootprintCliDeps["removalPlan"];
  tagSearch?: FootprintCliDeps["tagSearch"];
  administratorGroups?: FootprintCliDeps["administratorGroups"];
  uninstallPlan?: FootprintCliDeps["uninstallPlan"];
  view: FootprintView;
  columns?: number;
  stderr?: (t: string) => void;
  stdout: (t: string) => void;
}): Promise<number> {
  const run = footprintCommandWith({ ...FOOTPRINT_DEPS, ...d, columns: terminalWidth(d.columns) });
  // The command logs nothing of its own; setup's words are its output, so its log goes nowhere.
  const quiet: LogTarget = {
    debug: () => undefined,
    info: () => undefined,
    warn: () => undefined,
    error: () => undefined,
    fatal: () => undefined,
    child: () => quiet,
  };
  const ctx: CommandContext = {
    command: { name: "footprint", view: d.view },
    log: obsLog(quiet),
    stdout: d.stdout,
    ...(d.stderr === undefined ? {} : { stderr: d.stderr }),
  };
  const r = await run(ctx);
  if (r.kind === "exit" && r.code === 0) {
    const words =
      "Setup does not read certificate details. See Install › Footprint in the console, or run warden footprint in the deployed CLI.";
    const note = `${wrapLines([words], terminalWidth(d.columns)).join("\n")}\n`;
    if (d.view === "table") d.stdout(note);
    if (d.view === "json") d.stderr?.(note);
  }
  return r.kind === "exit" ? r.code : 1;
}

/** Read the original removal scope without resuming removal or depending on the deleted state store. */
export async function setupAfterUninstall(
  d: Pick<
    UninstallEntryDeps,
    | "account"
    | "region"
    | "partition"
    | "credentials"
    | "loader"
    | "transport"
    | "now"
    | "journalDir"
    | "namesIo"
    | "restorationReceipt"
    | "administratorGroups"
  > & { caller?: string; columns?: number; stdout: (text: string) => void; stderr: (text: string) => void },
): Promise<number> {
  const columns = d.columns;
  const wrapped = (to: (text: string) => void) =>
    columns === undefined ? to : (text: string) => to(wrapLines([text], columns).join("\n"));
  // The report is stdout's alone: what stopped it, or could not be read for it, goes to stderr.
  const write = wrapped(d.stdout);
  const fail = wrapped(d.stderr);
  const journal = (message: string) =>
    new FootprintReadError(message, {
      code: raiseSetupRefusal("AFTER_UNINSTALL_JOURNAL", "APPROVED"),
    });
  try {
    if (!d.credentials) throw new Error("missing read scope");
    const journalDir = d.journalDir;
    const credentials = d.credentials;
    const io = d.namesIo ?? nodeNamesIo();
    const candidates =
      journalDir === undefined
        ? []
        : io
            .dirs(journalDir)
            .filter((install) => /^[a-z2-7]{8}$/.test(install) && io.read(approvalFile(journalDir, install)) !== null);
    const install = candidates[0];
    // The existing caller's read ports only; never hand the standalone command a write-capable caller.
    const admin = runtimeAwsCaller({
      region: d.region,
      allow: [
        ...[
          "DescribeVpcEndpoints",
          "DescribeVolumes",
          "DescribeNetworkInterfaces",
          "DescribeInstances",
          "DescribeVpcs",
          "DescribeSubnets",
          "DescribeSecurityGroups",
          "DescribeInternetGateways",
          "DescribeRouteTables",
          "DescribeNatGateways",
          "DescribeAddresses",
          "DescribeVpcPeeringConnections",
        ].map((action) => ["ec2", action] as const),
        ["cognito-idp", "DescribeUserPool"],
        ["signer", "GetSigningProfile"],
        ["cloudformation", "DescribeStacks"],
        ["acm", "DescribeCertificate"],
        ["s3", "GetBucketTagging"],
        ["s3", "HeadBucket"],
        ["s3", "GetObject"],
        ...SURVIVOR_READS,
      ],
      ...(d.loader === undefined ? {} : { loader: d.loader }),
      credentials: d.credentials,
    });
    let unread = false;
    const kept = new Set<string>();
    const addons = new Map<string, string>();
    let completedStopped = false;
    const stoppedInstalls = new Set<string>();
    if (journalDir !== undefined) {
      for (const install of io.dirs(journalDir).filter((id) => /^[a-z2-7]{8}$/.test(id))) {
        const address = { account: d.account, region: d.region, partition: d.partition, install };
        const scope = targetsJournal(io, journalDir, address, "stopped").recordedScope();
        if (!scope && io.read(stoppedApprovalFile(journalDir, install)) === null) continue;
        if (!scope) throw journal("The approved stopped removal targets are missing.");
        const names = readNames(io, journalDir, install, { ...scope, stopped: true });
        const record = targetsJournal(io, journalDir, scope, "stopped");
        const targets = record.read();
        const saved = targets && stoppedApproval(io, journalDir, scope, targets).read();
        if (
          !saved ||
          !targets ||
          names.state !== "read" ||
          names.record.rows.some((row) => !saved.names.includes(nameProof(row))) ||
          Object.entries(targets).some(([name, id]) => id !== null && !record.completed(name, id))
        )
          throw journal("The stopped removal approval or its completion receipts could not be verified.");
        completedStopped = true;
        stoppedInstalls.add(install);
        const arn = (name: string) => `arn:${scope.partition}:s3:::${name}`;
        if (saved.locked) {
          const storage = await reportStoppedStorage(
            admin,
            scope,
            saved.locked,
            io,
            journalDir,
            d.now(),
            "read",
            stoppedStorageReads(admin),
          );
          for (const line of storage.lines) write(`${line}\n`);
          for (const line of storage.failures) fail(`${line}\n`);
          if (!storage.gone.includes(saved.locked.authority))
            for (const line of await readRetainedAuthority(admin, scope, saved.locked.authority, d.now))
              write(`${line}\n`);
          unread ||= storage.unread;
          if (!storage.unread) {
            for (const name of [saved.locked.authority, saved.locked.state]) {
              if (name && !storage.gone.includes(name)) kept.add(arn(name));
            }
            if (saved.locked.ledger && !storage.gone.includes(saved.locked.authority))
              kept.add(`arn:${scope.partition}:kms:${scope.region}:${scope.account}:key/${saved.locked.ledger.key}`);
          }
        }
        for (const row of names.record.rows) {
          if (row.verb !== "keep" || row.reason !== "keeper_decides" || row.kind !== "AWS::EKS::Addon") continue;
          if (
            row.source &&
            (row.source.stackId !== targets[STACK_NAMES.cluster] || row.source.logical !== "PodIdentityAgent")
          )
            continue;
          const cluster = /^([A-Za-z0-9][A-Za-z0-9_-]{0,99})\|eks-pod-identity-agent$/.exec(row.name)?.[1];
          if (cluster) addons.set(install, cluster);
        }
        const edge = edgeLogBucketName(d.account, install);
        if (saved.names.includes(nameProof({ verb: "keep", kind: "AWS::S3::Bucket", name: edge }))) {
          const ownership = await bucketTagOwner({ aws: admin, ...scope }, edge, install);
          if (ownership === "ours") {
            kept.add(arn(edge));
            write(`${keptEdgeLogLines(edge, d).join("\n")}\n`);
          } else if (ownership !== "gone") {
            unread = true;
            fail(
              `${edge}: the access-log bucket could not be verified (observed at ${new Date(d.now()).toISOString()}). Run warden footprint --after-uninstall after restoring access.\n`,
            );
          }
        }
      }
    }
    if (install === undefined || journalDir === undefined) {
      // A machine without the default setup directory can still report an independent
      // regional tag search. An empty or incomplete setup directory cannot prove removal.
      const standalone =
        !d.namesIo &&
        journalDir === SETUP_JOURNAL_DIR &&
        lstatSync(journalDir, { throwIfNoEntry: false }) === undefined;
      const code = await unjudgedSearch(
        d,
        admin,
        credentials,
        kept,
        write,
        fail,
        completedStopped || standalone,
        stoppedInstalls,
        standalone,
        addons,
      );
      return unread ? 1 : code;
    }
    if (candidates.length !== 1)
      throw journal("More than one removal journal was found. Use the setup directory for the install you removed.");
    const address = { account: d.account, region: d.region, partition: d.partition, install };
    const scope = targetsJournal(io, journalDir, address).recordedScope();
    if (!scope) throw journal("The approved removal targets are missing.");
    const journalRecord = targetsJournal(io, journalDir, scope);
    const targets = journalRecord.read();
    const approval = targets && localApproval(io, journalDir, scope, targets);
    const saved = approval?.read();
    if (!saved || !targets || !approval)
      throw journal(
        "The local journal could not verify the approved removal scope. Check the setup directory, account and Region.",
      );
    const elsewhere = [...saved.inventory.rows, ...saved.inventory.drift.unexpected].find(
      (r) => isAwsPlace(r.place) && r.place.account !== d.account && !elsewhereOwned(r, d.account),
    );
    if (elsewhere !== undefined && isAwsPlace(elsewhere.place))
      throw new FootprintReadError(
        `The removal journal lists resources in account ${elsewhere.place.account}, and this check searches only account ${d.account}. Signed in to ${elsewhere.place.account}, run: aws resourcegroupstaggingapi get-resources --tag-filters Key=wardensec:install,Values=${saved.inventory.install_id} --region ${elsewhere.place.region === "global" ? d.region : elsewhere.place.region}`,
        { code: raiseSetupRefusal("AFTER_UNINSTALL_UNREAD", "APPROVED") },
      );
    const hubId = targets[STACK_NAMES.hub];
    const hub = hubId ?? null;
    const authority = saved.binding?.authority;
    const hubGone =
      hub !== null &&
      (journalRecord.completed(STACK_NAMES.hub, hub) ||
        (await readRemovalStack(admin, scope, STACK_NAMES.hub, hub).catch(() => null))?.StackStatus ===
          "DELETE_COMPLETE");
    const authorityFacts = hubGone && authority ? await readRetainedAuthority(admin, scope, authority, d.now) : [];
    const shared =
      hubGone && saved.binding && hub
        ? await sharedRemoval(d, scope, hub, saved.binding).catch((error: unknown) => {
            unread = true;
            fail(
              (error instanceof SharedEvidenceError
                ? error.message
                : "The shared settings could not be verified against the founder’s removal signature.") + "\n",
            );
            return null;
          })
        : null;
    // Preserve restoration diagnostics on an interrupted removal, without printing a clean search.
    if (
      Object.entries(targets).some(([name, id]) => id !== null && !journalRecord.completed(name, id)) ||
      saved.plan.steps.some(
        (step) =>
          step.by !== "keeper" &&
          step.action !== "after_uninstall_proof" &&
          step.action !== "delete_stack" &&
          approval.step(saved.run, step.n).result() === null,
      )
    )
      throw journal("The removal is incomplete or its completion receipts are missing. Run warden uninstall.");
    write(
      `Searching for install ${saved.inventory.install_id} in account ${d.account} at ${new Date(d.now()).toISOString()} using the Regions in the removal journal. Supported tagged types are checked with their own AWS APIs. Retained buckets and account service-linked roles have separate direct reads. Kubernetes objects and places outside the removal journal need independent checks.\n${DECOYS_NOT_FOUND}\n`,
    );
    const code = await setupFootprint({
      read: async () => saved.inventory,
      removalPlan: saved.plan,
      ...(d.caller === undefined ? {} : { caller: d.caller }),
      ...(hubId ? { hubId } : {}),
      ...(d.administratorGroups === undefined ? {} : { administratorGroups: d.administratorGroups }),
      tagSearch: afterUninstallSearch({
        admin,
        credentials: async () => credentials,
        account: d.account,
        region: d.region,
        partition: d.partition,
        inventory: saved.inventory,
        now: d.now,
        ...(d.transport === undefined ? {} : { transport: d.transport }),
      }),
      view: "after_uninstall",
      ...(columns === undefined ? {} : { columns }),
      stdout: d.stdout,
      stderr: fail,
    });
    const validation = saved.validation ? await validationSurvivors(admin, saved.validation) : [];
    const retained = await survivorReport(admin, scope, saved.inventory, hub, d.now(), validation).catch(() => [
      ...retainedDnsLines(validation),
      SURVIVORS_UNREAD,
    ]);
    write(
      `${[...retained, ...authorityFacts, restorationReadback(scope, hub, d.restorationReceipt, await shared?.readback())].join("\n")}\n`,
    );
    // A verified stopped removal beside the signed one is its own removal: check its installs too and
    // preserve any failure, instead of letting the signed verdict speak for both.
    const otherStopped = new Set([...stoppedInstalls].filter((id) => id !== saved.inventory.install_id));
    const stoppedCode =
      otherStopped.size === 0
        ? 0
        : await unjudgedSearch(d, admin, credentials, kept, write, fail, true, otherStopped, false, addons);
    return unread || stoppedCode !== 0 ? 1 : code;
  } catch (e) {
    const refusal =
      e instanceof FootprintReadError
        ? e
        : journal("Could not verify the local removal journal. Check the setup directory, account and Region.");
    fail(footprintStopLine(refusal, callerWords(d.caller)));
    return 1;
  }
}

// The after-uninstall tag search, in the caller's own session: both install tags, any value, one Region.

export const INSTALL_TAG_KEYS = ["wardensec:install-id", "wardensec:install"] as const;

/** The reads the tagged resources' state check makes, beside tag:GetResources. */
export const TAG_STATE_READS = [
  ...[
    "DescribeVpcEndpoints",
    "DescribeVolumes",
    "DescribeNetworkInterfaces",
    "DescribeInstances",
    "DescribeVpcs",
    "DescribeSubnets",
    "DescribeSecurityGroups",
    "DescribeInternetGateways",
    "DescribeRouteTables",
    "DescribeNatGateways",
    "DescribeAddresses",
    "DescribeVpcPeeringConnections",
  ].map((action) => ["ec2", action] as const),
  ["cognito-idp", "DescribeUserPool"],
  ["signer", "GetSigningProfile"],
  ["cloudformation", "DescribeStacks"],
  ["acm", "DescribeCertificate"],
  ["s3", "GetBucketTagging"],
] as const;

function taggedRows(
  region: string,
  credentials: CredentialSnapshot,
  transport: Transport | undefined,
  key: (typeof INSTALL_TAG_KEYS)[number],
) {
  const tags = taggingClient({
    region,
    credentials: () => credentials,
    ...(transport === undefined ? {} : { transport }),
  });
  return collectPages((token) => tags.getResources([{ key, values: [] }], token), {
    maxPages: MAX_PAGES,
    maxItems: 10_000,
  });
}

/** Every ARN in this Region carrying the requested install tag, with that tag's install id. A refused search throws. */
export async function installTagged(
  region: string,
  credentials: CredentialSnapshot,
  transport: Transport | undefined,
  key: (typeof INSTALL_TAG_KEYS)[number],
): Promise<Map<string, string | undefined>> {
  const found = new Map<string, string | undefined>();
  for (const row of await taggedRows(region, credentials, transport, key)) {
    const install = row.tags.find((tag) => tag.key === key)?.value;
    found.set(row.arn, install);
  }
  return found;
}

/**
 * Every install-tag value on each ARN one key's search returns, across both install keys on the row: ownership is
 * reconciled from all of them together, so no single key's value can hide a match on the other.
 */
export async function installTagValues(
  region: string,
  credentials: CredentialSnapshot,
  transport: Transport | undefined,
  key: (typeof INSTALL_TAG_KEYS)[number],
): Promise<Map<string, string[]>> {
  const found = new Map<string, string[]>();
  for (const row of await taggedRows(region, credentials, transport, key)) {
    const values = row.tags
      .filter((tag) => (INSTALL_TAG_KEYS as readonly string[]).includes(tag.key))
      .map((tag) => tag.value);
    found.set(row.arn, [...(found.get(row.arn) ?? []), ...values]);
  }
  return found;
}

/**
 * What a set of observed install-tag values proves about ownership by one of `installs`: any valid matching id makes
 * the resource theirs, however the other values read; only values that are all valid ids of other installs prove a
 * different install; a blank, malformed or absent value proves nothing.
 */
export function installOwnership(
  values: readonly string[],
  installs: ReadonlySet<string>,
): "ours" | "foreign" | "unresolved" {
  const valid = values.filter((value) => INSTALL_ID_PATTERN.test(value));
  if (valid.some((value) => installs.has(value))) return "ours";
  if (valid.length > 0 && valid.length === values.length) return "foreign";
  return "unresolved";
}

const BucketTags = z.object({ TagSet: z.array(z.object({ Key: z.string(), Value: z.string() })).optional() });

/** A bucket's own install-tag values for this read-only report, under both keys; removal eligibility is judged elsewhere. */
async function bucketInstallTagValues(
  admin: AwsCaller,
  bucket: string,
  account: string,
  region: string,
): Promise<"gone" | "unread" | string[]> {
  try {
    const tags = await admin.call(
      "s3",
      "GetBucketTagging",
      { Bucket: bucket, ExpectedBucketOwner: account },
      BucketTags,
      {
        region,
      },
    );
    return (tags.TagSet ?? [])
      .filter((tag) => (INSTALL_TAG_KEYS as readonly string[]).includes(tag.Key))
      .map((tag) => tag.Value);
  } catch (e) {
    if (e instanceof AwsCallError && e.httpStatus === 404 && e.code === "NoSuchBucket") return "gone";
    // No tag set at all is a completed read, like an empty one: the bucket carries neither install key.
    if (e instanceof AwsCallError && e.code === "NoSuchTagSet") return [];
    return "unread";
  }
}

const RegistryVersions = struct({
  Description: opt(str({ maxLength: 2048 })),
  DeletedDate: opt(num()),
  VersionIdsToStages: opt(map(list(str({ maxLength: 256 })))),
});

/** The decoy registry's version metadata, never its value. Null when AWS says there is no such secret. */
export async function readDecoyRegistry(d: Parameters<typeof signedClientOf>[0], region: string, path: string) {
  const client = await signedClientOf(d)("secretsmanager", "secretsmanager", region);
  try {
    return (await client.call("DescribeSecret", { SecretId: path }, RegistryVersions)).value;
  } catch (e) {
    if (e instanceof AwsError && e.code === "ResourceNotFoundException") return null;
    throw e;
  }
}

export function readTaggedState(
  admin: AwsCaller,
  arn: string,
  place: Parameters<typeof tagState>[2],
  context: { credentials: CredentialSnapshot; transport?: Transport | undefined; now: () => number },
) {
  const readers = {
    admin,
    signed: signedClientOf({
      credentials: async () => context.credentials,
      ...(context.transport ? { transport: context.transport } : {}),
    }),
    now: context.now,
  };
  return tagState(readers, arn, place);
}

/**
 * With no removal journal here, the caller's own session searches its Region for both install tags with any value and
 * reads each resource's state; nothing says which removal keeps, so anything left beyond AWS's records stops it.
 */
async function unjudgedSearch(
  d: Parameters<typeof setupAfterUninstall>[0],
  admin: AwsCaller,
  credentials: CredentialSnapshot,
  keptFromJournal: ReadonlySet<string>,
  write: (text: string) => void,
  fail: (text: string) => void,
  canJudge: boolean,
  stoppedInstalls: ReadonlySet<string> = new Set(),
  standalone = false,
  addons: ReadonlyMap<string, string> = new Map(),
): Promise<number> {
  const arns = new Set<string>();
  const unresolved = new Set<string>();
  const keptAddons = new Set<string>();
  try {
    // Reconcile every observed value by ARN across both tag keys first: any value that identifies a checked
    // install puts the ARN in scope, whatever the other key holds, and only values that are all valid ids of
    // other installs exclude it. A blank or malformed value proves no other install.
    const byArn = new Map<string, string[]>();
    for (const key of INSTALL_TAG_KEYS) {
      for (const [arn, values] of await installTagValues(d.region, credentials, d.transport, key)) {
        byArn.set(arn, [...(byArn.get(arn) ?? []), ...values]);
      }
    }
    for (const [arn, values] of byArn) {
      // A verified stopped-removal journal judges only its own removed install(s): resources other installs
      // left in this account belong to those installs' own checks, never to this one's verdict. Only an ARN
      // proven to carry a different install id is excluded; unresolved ownership is unchecked, never clean.
      if (stoppedInstalls.size > 0) {
        const ownership = installOwnership(values, stoppedInstalls);
        if (ownership === "foreign") continue;
        if (ownership === "unresolved") unresolved.add(arn);
        const parsed = parseArn(arn);
        if (
          ownership === "ours" &&
          parsed?.partition === d.partition &&
          parsed.account === d.account &&
          parsed.region === d.region
        ) {
          const cluster = podIdentityAddonCluster(parsed);
          if (cluster && values.some((id) => stoppedInstalls.has(id) && addons.get(id) === cluster))
            keptAddons.add(arn);
        }
      }
      arns.add(arn);
    }
  } catch (e) {
    fail(footprintStopLine(e, callerWords(d.caller), true));
    return 1;
  }
  const left: Left[] = [];
  const keptLogs = new Set<string>();
  const logLines: string[] = [];
  const prefix = `arn:${d.partition}:s3:::wardensec-edge-logs-${d.account}-`;
  for (const arn of [...arns].sort()) {
    if (arn.startsWith(prefix) && !keptFromJournal.has(arn)) {
      const install = arn.slice(prefix.length);
      if (/^[a-z2-7]{8}$/.test(install)) {
        const name = edgeLogBucketName(d.account, install);
        const owner = await bucketTagOwner({ aws: admin, account: d.account, region: d.region }, name, install);
        if (owner === "ours") {
          keptLogs.add(arn);
          logLines.push(...keptEdgeLogLines(name, d));
        }
      }
    }
    const place = { account: d.account, region: d.region };
    if (unresolved.has(arn)) {
      // A bucket's own tag read is authoritative where the tagging index gave no value: it can prove the
      // bucket ours or another install's under either install key. Anything it cannot prove stays unchecked.
      const bucket = /^arn:[^:]+:s3:::([^/]+)$/.exec(arn)?.[1];
      const unread = {
        ...place,
        arn,
        unread: `aws resourcegroupstaggingapi get-resources --region ${d.region} --tag-filters Key=wardensec:install`,
      };
      if (bucket !== undefined) {
        const values = await bucketInstallTagValues(admin, bucket, d.account, d.region);
        if (values === "gone") continue;
        // The bucket's own completed read carries neither install key: the index row is stale, not this install's.
        if (values !== "unread" && values.length === 0) continue;
        const ownership = values === "unread" ? "unresolved" : installOwnership(values, stoppedInstalls);
        if (ownership === "foreign") continue;
        if (ownership !== "ours") {
          left.push(unread);
          continue;
        }
      } else {
        left.push(unread);
        continue;
      }
    }
    const state = await readTaggedState(
      admin,
      arn,
      { ...place, partition: d.partition },
      {
        credentials,
        transport: d.transport,
        now: d.now,
      },
    );
    if (state.is === "gone") continue;
    if (state.is === "record")
      left.push({
        ...place,
        arn,
        record: { state: state.state, ...(state.until === undefined ? {} : { until: state.until }) },
      });
    else left.push(state.is === "unread" ? { ...place, arn, unread: state.read } : { ...place, arn });
  }
  const records = left.filter((l) => l.record !== undefined).length;
  const unread = left.filter((l) => l.unread !== undefined).length;
  const installs = [...stoppedInstalls].sort().join(", ");
  const at = new Date(d.now()).toISOString();
  const searched =
    stoppedInstalls.size > 0
      ? FOOTPRINT_WORDS.searchedInstalls(d.account, d.region, at, installs)
      : FOOTPRINT_WORDS.searched(d.account, d.region, at);
  const coverage = `Untagged resources are outside this search. A tag without a direct read is an unverified result.\n${DECOYS_NOT_FOUND}`;
  const independent = standalone && stoppedInstalls.size === 0 ? [FOOTPRINT_WORDS.independentSearch] : [];
  if (canJudge && left.length === 0) {
    const none =
      stoppedInstalls.size > 0
        ? FOOTPRINT_WORDS.noneLeftFor(installs, d.account, d.region)
        : FOOTPRINT_WORDS.noneLeft(d.account, d.region);
    write(`${[searched, ...independent, coverage, ...defendLeftovers(), ...DECOYS_MAY_STAY, none].join("\n")}\n`);
    return 0;
  }
  const kept = (l: Left) =>
    l.unread === undefined &&
    l.record === undefined &&
    (keptFromJournal.has(l.arn) || keptAddons.has(l.arn) || keptLogs.has(l.arn) || isSurvivor(l.arn, null));
  const judged = canJudge && left.every((l) => l.record !== undefined || kept(l));
  // Confirmed leftovers and unread rows get different advice: only a confirmed leftover is said to be
  // present, and only it is sent to uninstall; an unread row asks for read access and another check.
  const confirmed = left.filter((l) => l.record === undefined && l.unread === undefined && !kept(l)).length;
  const stoppedHeader =
    unread > 0 && confirmed === 0
      ? [FOOTPRINT_WORDS.uncheckedLeft(installs)]
      : unread > 0
        ? [FOOTPRINT_WORDS.stillLeftConfirmed(installs), FOOTPRINT_WORDS.uncheckedLeft(installs)]
        : [FOOTPRINT_WORDS.stillLeft(installs)];
  // A machine that holds a verified removal journal never hears that it has none: with one, leftovers are
  // named as leftovers of the removed install; without one, they cannot be judged at all.
  if (!judged && stoppedInstalls.size === 0)
    fail(
      `${FOOTPRINT_WORDS.stopped(raiseSetupRefusal("AFTER_UNINSTALL_NO_JOURNAL", "LOCAL"), FOOTPRINT_WORDS.noJournal)}\n`,
    );
  const lines = [
    ...(judged || stoppedInstalls.size === 0 ? [] : stoppedHeader),
    searched,
    ...independent,
    coverage,
    ...leftLines(left, kept, "TAGGED"),
    ...logLines,
    ...defendLeftovers(),
    ...DECOYS_MAY_STAY,
    FOOTPRINT_WORDS.unjudgedCount(confirmed, left.filter(kept).length, unread, records),
    ...(records === 0 ? [] : [`AWS-RECORD: ${AWS_RECORDS}`]),
  ];
  write(`${lines.join("\n")}\n`);
  return judged ? 0 : 1;
}
