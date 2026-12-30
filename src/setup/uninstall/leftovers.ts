import { join } from "node:path";
import { z } from "zod";
import { readRetainedAuthority } from "../../footprint/survivor-report.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { edgeLogBucketName, STACK_NAMES } from "../../install/contract.js";
import { hostedZoneId, listDnsRecords } from "../../install/dns-records.js";
import { FENCE_POLICY_KIND, FENCE_POLICY_LOGICAL_ID, fenceArn } from "../../install/fence-policy.js";
import { type RemovalScope, type RemovalTargets, retainCertificateRemovalToken } from "../../install/removal-target.js";
import {
  aliasNames,
  type RetainedOps,
  readKeySchedule,
  reportStoppedStorage,
  type StoppedStorageReads,
  signedClientOf,
  taggedWith,
} from "../../install/retained.js";
import { needsContinuity, scopedKmsKeyArn } from "../../install/retained-identity.js";
import { readRemovalStack, removalCompleted } from "../../install/stack-removal.js";
import type { LockedStorage } from "../../install/stopped-storage-record.js";
import type { ValidationSnapshot } from "../../install/validation-records.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";
import { earlierStack, ORIGINAL_MACHINE } from "../uninstall-words.js";
import {
  type CertificateJournalEntry,
  type CertificatesJournal,
  certificatePlanLines,
  certificatesJournal,
  journalNote,
  type KeptCertificate,
  keptCertificateLines,
  readEdgeCertificate,
  settleCertificate,
} from "./console-certificate.js";
import {
  doneRemovalsLine,
  type Kept,
  type KeptReason,
  planRemovalsLine,
  printedName,
  type Removable,
  STOPPED_LEAVES,
  staysLines,
} from "./kept.js";
import { nameProof, resourceProof, stoppedApproval } from "./local-approval.js";
import {
  installsWithNames,
  journalReadFault,
  matchesJournalReference,
  type NameRow,
  type NamesRecord,
  nameIdentity,
  namesWriteFault,
  pruneNamesWithRetry,
  readNames,
  retryRemovalIo,
} from "./names.js";
import { phaseReceiptLog, tryAppendReceipt } from "./progress.js";
import { ADMINISTRATOR_REMOVAL_GUIDE, removalCommand, renderRemovalReport } from "./read-report.js";
import { callerFor } from "./remove-stack.js";
import { checkpointRetainedRows, orderedRetainedRows, removeRows } from "./retained-rows.js";
import { auditReviewDeletion } from "./review-removal.js";
import { lockOf, type StoppedDeps, type StoppedResult } from "./stopped.js";
import { leftInPlaceLine } from "./stopped-exceptions.js";
import { targetsJournal } from "./targets.js";

// Only the original approval can authorize removal once the stacks are gone.

export const stoppedStorageReads = (aws: AwsCaller): StoppedStorageReads => ({
  head: (input, region) => aws.call("s3", "HeadBucket", input, z.unknown(), { region }),
  retention: (input, region) => aws.call("s3", "GetObjectRetention", input, z.unknown(), { region }),
  legalHold: (input, region) => aws.call("s3", "GetObjectLegalHold", input, z.unknown(), { region }),
});

const TAG_KEY = "wardensec:install";
const Tags = z.object({ TagSet: z.array(z.object({ Key: z.string(), Value: z.string() })).optional() });
const KEEP_REASONS: readonly string[] = [
  "object_lock",
  "ledger_key",
  "access_logs",
  "keeper_decides",
  "canceled_signing_profile",
];

type Last = () => string | null;

const taggedArns = (d: StoppedDeps): Promise<{ arn: string; install: string }[] | null> => taggedWith(d, TAG_KEY);

export async function bucketOwner(
  d: Pick<StoppedDeps, "aws" | "region" | "account">,
  bucket: string,
  install: string,
): Promise<"ours" | "gone" | "foreign" | "unread"> {
  try {
    await d.aws.call("s3", "HeadBucket", { Bucket: bucket, ExpectedBucketOwner: d.account }, z.unknown(), {
      region: d.region,
    });
  } catch (e) {
    if (e instanceof AwsCallError && e.httpStatus === 404 && (e.code === "NotFound" || e.code === "NoSuchBucket"))
      return "gone";
    return "unread";
  }
  return bucketTagOwner(d, bucket, install);
}

export async function bucketTagOwner(
  d: Pick<StoppedDeps, "aws" | "region" | "account">,
  bucket: string,
  install: string,
): Promise<"ours" | "gone" | "foreign" | "unread"> {
  try {
    const t = await d.aws.call("s3", "GetBucketTagging", { Bucket: bucket, ExpectedBucketOwner: d.account }, Tags, {
      region: d.region,
    });
    const owners = (t.TagSet ?? []).filter((x) => x.Key === TAG_KEY);
    return owners.length === 1 && owners[0]?.Value === install ? "ours" : "foreign";
  } catch (e) {
    if (e instanceof AwsCallError && e.httpStatus === 404 && e.code === "NoSuchBucket") return "gone";
    if (e instanceof AwsCallError && e.code === "NoSuchTagSet") return "foreign";
    return "unread";
  }
}

/** Whether the key is the install's secrets key: no alias but `alias/wardensec-secrets-<install>` (the tag sits on the ledger key too). */
async function secretsKey(d: StoppedDeps, key: string, install: string): Promise<"secrets" | "other" | "unread"> {
  const names = await aliasNames(d, key);
  if (names === null) return "unread";
  return names.every((n) => n === `alias/wardensec-secrets-${install}`) ? "secrets" : "other";
}

/** The run stops at a resource it could not remove: what was removed, and what is still there, are said. */
export function stoppedAt(
  d: StoppedDeps,
  kept: Kept[],
  rows: readonly Removable[],
  done: readonly Removable[],
  detail: string,
  also: {
    readonly removed?: readonly string[];
    readonly left?: readonly string[];
    readonly absent?: ReadonlySet<Removable>;
    readonly reportError?: string;
  } = {},
): StoppedResult {
  const pending = [
    ...rows.filter((r) => !done.includes(r) && also.absent?.has(r) !== true).map((r) => r.name),
    ...(also.left ?? []),
  ];
  const removed = [...(also.removed ?? []), ...done.map((r) => r.name)];
  const reportOnly = pending.length === 0 && (also.reportError !== undefined || detail.length > 0);
  const rendered = renderRemovalReport("R6", {
    path: "stopped",
    completed: removed,
    remaining: pending,
    reportError: reportOnly ? (also.reportError ?? detail) : undefined,
    command: removalCommand(),
  });
  d.print(reportOnly ? rendered : [detail, ...rendered]);
  return {
    state: "stopped",
    removed: [...(also.removed ?? [])],
    at: pending[0] ?? "",
    detail,
    left: pending,
    kept,
    retained: done.map((r) => r.name),
  };
}

const asKept = (rows: readonly NameRow[]): Kept[] =>
  rows.flatMap((r) =>
    r.verb === "keep" && KEEP_REASONS.includes(r.reason)
      ? [{ stack: "", name: r.name, kind: r.kind, reason: r.reason as KeptReason, source: r.source }]
      : [],
  );

const arnMatches = (arn: string, row: { kind: string; name: string }): boolean => {
  const bare = row.name.replace(/^\/hostedzone\//, "");
  switch (row.kind) {
    case "AWS::Cognito::UserPool":
      return arn.endsWith(`:userpool/${row.name}`);
    case "AWS::Route53::HostedZone":
      return arn.endsWith(`:hostedzone/${bare}`);
    case "AWS::KMS::Key":
      return arn === row.name || arn.endsWith(`:key/${row.name}`);
    default:
      return false;
  }
};

/** Finishes what an earlier run left; null when there is nothing to finish and nothing to say. */
export async function finishLeftovers(
  d: StoppedDeps,
  ops: RetainedOps,
  last: Last,
  identities: Map<string, string | null>,
  scheduledKeys: Map<string, number | "absent">,
  restoreValidation: (snapshot: ValidationSnapshot | null | undefined) => void,
): Promise<StoppedResult | null> {
  const lines: string[] = [];
  const records: NamesRecord[] = [];
  let homeInstall: string | undefined;
  let homeNamed = false;
  if (d.names !== undefined) {
    const { files, dir } = d.names;
    try {
      // The install this home's setup recorded: it chooses only what the tag search shows, never what is removed.
      homeInstall = files.read(join(dir, "install-id"))?.trim();
      const named = await retryRemovalIo(d.sleep, () => installsWithNames(files, dir));
      homeNamed = homeInstall !== undefined && named.includes(homeInstall);
      for (const id of named) {
        const r = await retryRemovalIo(d.sleep, () =>
          readNames(files, dir, id, { account: d.account, region: d.region, stopped: true }),
        );
        if (r.state === "ignored") {
          lines.push(`The names file for install ${id} is ignored: ${r.why}. Nothing was removed because of it.`);
        } else if (r.state === "read") {
          records.push(r.record);
        }
      }
    } catch (cause) {
      const detail = journalReadFault(cause);
      d.print([
        `Stopped-install removal could not proceed: ${detail}.`,
        "Restore access to the journal and run `warden uninstall`.",
      ]);
      return { state: "unconfirmed", detail };
    }
  }
  if (lines.length > 0) d.print(lines);
  if (d.confirmInstall !== undefined && !records.some((rec) => rec.install === d.confirmInstall)) {
    d.print(["--confirm-install does not match a recorded removal. Nothing was removed."]);
    return { state: "not_executed" };
  }
  let result: StoppedResult | null = null;
  for (const rec of records) {
    if (d.confirmInstall !== undefined && d.confirmInstall !== rec.install) continue;
    if (d.names === undefined) return null;
    const named = { install: rec.install, account: rec.account, region: rec.region, partition: d.partition ?? "aws" };
    d.print([`Removal journal for install ${rec.install} in account ${rec.account}, Region ${rec.region}.`]);
    // The receipts this machine wrote carry the scope the removal was approved under, its deploy-role generation too.
    let scope: RemovalScope = named;
    try {
      scope = targetsJournal(d.names.files, d.names.dir, named, "stopped").recordedScope() ?? named;
    } catch {
      // Read again below, where an unreadable snapshot is reported for what it is.
    }
    const remaining: string[] = [];
    let locked: LockedStorage | undefined;
    let approvedResources: readonly string[];
    let approvedTargets: RemovalTargets;
    const journal = targetsJournal(d.names.files, d.names.dir, scope, "stopped");
    let validation: ValidationSnapshot | null | undefined;
    let certJournal: CertificatesJournal;
    let certs: CertificateJournalEntry[] = [];
    let pendingEdgeId: string | null = null;
    let unreadableEdgeCert: { id: string; why: string } | null = null;
    // Only the snapshot read is caught here: nothing has been removed for this install before it ends.
    let recorded = true;
    try {
      const targets = journal.read();
      if (targets === null) {
        recorded = false;
        throw new Error("no immutable removal snapshot");
      }
      approvedTargets = targets;
      const approval = stoppedApproval(d.names.files, d.names.dir, scope, targets);
      const original = approval.read();
      if (!original || rec.rows.some((row) => !original.names.includes(nameProof(row))))
        throw new Error("missing original approval");
      if (original.leftInPlace?.length)
        d.print(["Left in place", ...original.leftInPlace.map((row) => `  ${leftInPlaceLine(row, scope)}`)]);
      for (const row of approval.lateLeft())
        d.print([`  ${leftInPlaceLine(row, scope)} (found after approval, left in place)`]);
      locked = original.locked;
      approvedResources = original.resources;
      validation = original.validation ?? (targets[STACK_NAMES.edge] === null ? undefined : null);
      certJournal = certificatesJournal(d.names.files, d.names.dir, scope);
      certs = certJournal.read();
      identities.clear();
      for (const [k, v] of original.identities) identities.set(k, v);
      for (const [name, id] of Object.entries(targets)) {
        if (id === null) continue;
        const reviewFault = identities.has(`review-shell:${id}`) ? journal.reviewFault(name, id) : null;
        if (reviewFault !== null) {
          d.print([reviewFault, "This attempt removed nothing."]);
          return { state: "unconfirmed", detail: reviewFault };
        }
        if (journal.completed(name, id)) {
          d.print([earlierStack(name)]);
          continue;
        }
        const aws = callerFor(d, name);
        try {
          if (
            aws !== null &&
            (await readRemovalStack(aws, scope, name, id, identities.has(`review-shell:${id}`)))?.StackStatus ===
              "DELETE_COMPLETE"
          ) {
            const token = journal.activeAttempt(name, id);
            const normalDone = await removalCompleted(aws, scope, name, id, token);
            if (normalDone && identities.has(`review-shell:${id}`)) {
              const reviewFault = await auditReviewDeletion(aws, scope, name, id, token, d.sleep, d.recoveringSession);
              if (reviewFault !== null) {
                d.print([reviewFault.detail, "This attempt removed nothing."]);
                journal.recordReviewAudit(name, id, reviewFault);
                return { state: "unconfirmed", detail: reviewFault.detail };
              }
            }
            if (normalDone && !(name === STACK_NAMES.edge && certs.some((c) => c.stackId === id))) {
              journal.record(name, id);
              continue;
            }
            // Deleted outside this removal (an administrator's delete): the exact approved stack ARN reads
            // DELETE_COMPLETE, so it is gone. No receipt claims this removal deleted it; each row below is still
            // removed only by its recorded identity.
            if (!normalDone && name !== STACK_NAMES.edge && !identities.has(`review-shell:${id}`)) {
              d.print([`${name} was deleted outside this removal: its approved stack reads DELETE_COMPLETE.`]);
              continue;
            }
            if (
              name === STACK_NAMES.edge &&
              (normalDone ||
                (await removalCompleted(aws, scope, name, id, retainCertificateRemovalToken(id, rec.install))))
            ) {
              if (!certs.some((c) => c.stackId === id)) {
                const edgeEvidence = original.stacks[STACK_NAMES.edge];
                const certRead = edgeEvidence
                  ? await readEdgeCertificate(aws, scope, id, edgeEvidence)
                  : { ok: false as const, why: "the approved stack resources could not be read" };
                if (certRead.ok) {
                  certJournal.markPending(certRead.arn, id);
                  certs = certJournal.read();
                  pendingEdgeId = id;
                } else {
                  unreadableEdgeCert = { id, why: certRead.why };
                }
              } else {
                pendingEdgeId = id;
              }
              continue;
            }
          }
        } catch {
          // An unread exact identity is still unresolved.
        }
        remaining.push(id);
      }
    } catch (error) {
      d.print([
        "The exact stack removal snapshot is unavailable. No retained resources were removed.",
        // Only a machine that holds no approval record is sent to the one that does.
        recorded
          ? `This machine's removal record could not be read: ${error instanceof Error ? error.message : "unreadable"}.`
          : ORIGINAL_MACHINE,
      ]);
      return { state: "unconfirmed", detail: "the exact removal snapshot is unavailable" };
    }
    if (unreadableEdgeCert !== null) {
      const detail = `the retained Certificate of ${STACK_NAMES.edge} could not be read (${unreadableEdgeCert.why})`;
      const keptCerts = new Map<string, KeptCertificate>([
        [`${STACK_NAMES.edge}/Certificate`, { why: unreadableEdgeCert.why, unknownArn: scope.region }],
      ]);
      const left = [unreadableEdgeCert.id, `${STACK_NAMES.edge}/Certificate`];
      d.print([
        `${STACK_NAMES.edge} was not removed: ${detail}`,
        ...keptCertificateLines(keptCerts),
        `Removed: nothing. Still there: ${left.join(", ")}.`,
        "Run `warden uninstall` again: it continues from what is left.",
      ]);
      return {
        state: "stopped",
        at: STACK_NAMES.edge,
        detail,
        removed: [],
        left,
        kept: [],
        retained: [],
      };
    }
    if (remaining.length > 0) {
      d.print([
        "Stack removal has not been proved for:",
        ...remaining,
        "Their exact stacks could not be read as deleted. Run warden uninstall again once they are deleted or readable: it continues from what is left.",
      ]);
      return {
        state: "stopped",
        at: remaining[0] ?? "stacks",
        detail: "unconfirmed stack removal",
        removed: [],
        left: [...remaining, ...certs.map((c) => c.arn)],
        kept: [],
        retained: [],
      };
    }
    restoreValidation(validation);
    const edgeToRecord = pendingEdgeId;
    const recordEdge =
      edgeToRecord === null
        ? undefined
        : () => {
            journal.record(STACK_NAMES.edge, edgeToRecord);
          };
    const reference = (kind: string, name: string, stack: string, logical: string) => {
      const stackId = approvedTargets[stack];
      return { kind, name, source: stackId ? { stackId, logical } : undefined };
    };
    let removedStorage: string[] = [];
    let goneStorage: string[] = [];
    if (locked) {
      const storage = await reportStoppedStorage(
        d.aws,
        scope,
        locked,
        d.names.files,
        d.names.dir,
        (d.now ?? Date.now)(),
        "resume",
        stoppedStorageReads(d.aws),
      );
      d.print([...storage.lines, ...storage.failures]);
      if (!storage.gone.includes(locked.authority))
        d.print(await readRetainedAuthority(d.aws, scope, locked.authority, d.now ?? Date.now));
      removedStorage = storage.removed;
      goneStorage = storage.gone;
      if (storage.unread) return { state: "unconfirmed", detail: "the retained storage could not be verified" };
      if (
        locked.ledger &&
        storage.gone.includes(locked.authority) &&
        (!locked.state || storage.gone.includes(locked.state))
      ) {
        for (const [kind, name, logical] of [
          ["AWS::KMS::Alias", locked.ledger.alias, "LedgerKeyAlias"],
          ["AWS::KMS::Key", locked.ledger.key, "LedgerKey"],
        ] as const) {
          const key = reference(kind, name, STACK_NAMES.base, logical);
          if (!rec.rows.some((row) => row.verb === "keep" && matchesJournalReference(row, key)))
            return { state: "unconfirmed", detail: "the original ledger key approval could not be verified" };
          const result = await ops.removeRetained(kind, name, d.region, rec.install);
          if (typeof result === "object") {
            d.print([
              `${name} was kept (${last() ?? result.failed}). Run warden uninstall after correcting the cause.`,
            ]);
            return { state: "unconfirmed", detail: "the retained ledger key or alias could not be removed" };
          }
          if (result === "removed") removedStorage.push(name);
          goneStorage.push(name);
        }
      }
    }
    const clearedStorage = locked
      ? [
          reference("AWS::S3::Bucket", locked.authority, STACK_NAMES.hub, "AuthorityBucket"),
          ...(locked.state ? [reference("AWS::S3::Bucket", locked.state, STACK_NAMES.hub, "StateBucket")] : []),
          ...(locked.ledger
            ? [
                reference("AWS::KMS::Alias", locked.ledger.alias, STACK_NAMES.base, "LedgerKeyAlias"),
                reference("AWS::KMS::Key", locked.ledger.key, STACK_NAMES.base, "LedgerKey"),
              ]
            : []),
        ].filter(({ name }) => goneStorage.includes(name))
      : [];
    result = await fromNames(
      d,
      ops,
      last,
      {
        ...rec,
        rows: rec.rows.filter((row) => !clearedStorage.some((entry) => matchesJournalReference(row, entry))),
      },
      identities,
      scope,
      certs,
      certJournal,
      recordEdge,
      approvedResources,
      scheduledKeys,
    );
    if (removedStorage.length > 0 && result.state === "nothing")
      result = { state: "removed", removed: [], left: [], kept: [], retained: removedStorage };
    const removedHere = new Set([
      ...removedStorage,
      ...("removed" in result ? [...result.removed, ...result.retained] : []),
    ]);
    d.print([
      removedHere.size ? `This attempt removed ${[...removedHere].join(", ")}.` : "This attempt removed nothing.",
    ]);
  }
  // The signed uninstall finishes only from the names it wrote itself while its removal was in force: with none, the tag
  // search has no such word behind it.
  if (records.length > 0) return result;
  return fromTags(
    d,
    homeInstall !== undefined && INSTALL_ID_PATTERN.test(homeInstall) ? homeInstall : undefined,
    homeNamed,
  );
}

/** What a names file still says is to be removed, checked against the account now; `skip` names what this run already holds. */
export async function verifyRows(
  d: StoppedDeps,
  rec: NamesRecord,
  skip: ReadonlySet<string>,
  ops: RetainedOps,
  identities: ReadonlyMap<string, string | null>,
  approvedResources: readonly string[],
  scheduledKeys: Map<string, number | "absent">,
): Promise<{ pending: Removable[]; kept: Kept[]; left: string[]; reconciled: Removable[] }> {
  const kept: Kept[] = [];
  const pending: Removable[] = [];
  const left: string[] = [];
  const reconciled: Removable[] = [];
  let owned: { arn: string; install: string }[] | null | undefined;
  const policy = fenceArn({ ...rec, partition: d.partition });
  if (
    !skip.has(nameIdentity({ kind: FENCE_POLICY_KIND, name: policy })) &&
    !rec.rows.some((row) => row.kind === FENCE_POLICY_KIND && row.name === policy) &&
    approvedResources.includes(
      resourceProof({
        stack: STACK_NAMES.base,
        logical: FENCE_POLICY_LOGICAL_ID,
        kind: FENCE_POLICY_KIND,
        name: policy,
      }),
    ) &&
    (await ops.liveIdentity(FENCE_POLICY_KIND, policy, d.region, rec.install)) !== "absent"
  )
    left.push(`${policy} (the original names file did not record it for removal)`);
  const signed = signedClientOf({ credentials: d.credentials, transport: d.transport });
  for (const k of asKept(rec.rows)) {
    if (skip.has(nameIdentity(k))) continue;
    if (k.reason === "access_logs" && k.kind === "AWS::S3::Bucket") {
      const owner = await bucketOwner(d, k.name, rec.install);
      if (owner === "gone") continue;
      if (owner !== "ours") {
        left.push(`${k.name} (the access-log bucket could not be verified)`);
        continue;
      }
    }
    const arn =
      k.reason === "ledger_key" && k.kind === "AWS::KMS::Key"
        ? scopedKmsKeyArn({ ...rec, partition: d.partition }, k.name)
        : null;
    if (arn === null) kept.push(k);
    else {
      const scheduled = await signed("kms", "TrentService", rec.region)
        .then((kms) => readKeySchedule(kms, arn, d.now ?? Date.now))
        .then(
          (date) => (date === "absent" ? ("absent" as const) : (date ?? false)),
          () => null,
        );
      if (scheduled === "absent") continue;
      kept.push({ ...k, scheduled });
    }
  }
  const zoneAbsent = async (name: string): Promise<"absent" | "present" | "unread"> => {
    try {
      await listDnsRecords(d.aws, hostedZoneId(name));
      return "present";
    } catch (error) {
      if (error instanceof AwsCallError && error.code === "NoSuchHostedZone" && error.httpStatus === 404)
        return "absent";
      return "unread";
    }
  };
  for (const r of rec.rows) {
    if (r.verb !== "remove" || skip.has(nameIdentity(r))) continue;
    const row: Removable = { stack: "", logical: "", kind: r.kind, name: r.name, source: r.source };
    if (needsContinuity(r.kind)) {
      if (r.kind === "AWS::S3::Bucket") {
        const who = await bucketOwner(d, r.name, rec.install);
        if (who === "gone") {
          reconciled.push(row);
          continue;
        }
        const lock = who === "ours" ? await lockOf(d, r.name) : "unread";
        if (lock === "unread") {
          left.push(`${r.name} (ownership or Object Lock could not be verified)`);
          continue;
        }
        if (lock === "locked") {
          kept.push({ ...row, reason: "object_lock" });
          continue;
        }
      }
      const identity = await ops.liveIdentity(r.kind, r.name, d.region, rec.install);
      if (identity === null) pending.push(row);
      else if (identity === "absent") reconciled.push(row);
      else
        left.push(
          `${r.name} (${typeof identity !== "object" || identity.failed === "ResourceIdentityNotApproved" ? "the original physical identity was not recorded" : identity.failed})`,
        );
      continue;
    }
    if (r.kind === "AWS::KMS::Key") {
      try {
        const arn = scopedKmsKeyArn({ ...rec, partition: d.partition }, r.name);
        if (arn === null) throw new Error("Invalid approved key identity");
        const date = await readKeySchedule(await signed("kms", "TrentService", rec.region), arn, d.now ?? Date.now);
        if (date !== null) scheduledKeys.set(r.name, date);
        if (date !== null) {
          pending.push(row);
          continue;
        }
      } catch {
        left.push(`${r.name} (its deletion schedule could not be verified)`);
        continue;
      }
    }
    if (arnMatchesNeeded(r.kind)) {
      owned ??= await taggedArns(d);
      if (owned === null) {
        if (r.kind === "AWS::Route53::HostedZone" && (await zoneAbsent(r.name)) === "absent") {
          reconciled.push(row);
        } else left.push(`${r.name} (the tag search could not be read)`);
      } else if (owned.some((o) => o.install === rec.install && arnMatches(o.arn, r))) {
        if (r.kind !== "AWS::KMS::Key") pending.push(row);
        else if (identities.has(`stopped-ledger-key:${r.name}`)) pending.push(row);
        else {
          const which = await secretsKey(d, r.name, rec.install);
          if (which === "secrets") pending.push(row);
          else
            left.push(
              `${r.name} (${which === "other" ? "it is not this install's secrets key" : "its aliases could not be read"})`,
            );
        }
      } else if (r.kind === "AWS::Route53::HostedZone") {
        const state = await zoneAbsent(r.name);
        if (state === "absent") reconciled.push(row);
        else
          left.push(
            `${r.name} (${state === "present" ? "the tag index did not prove ownership" : "the hosted zone could not be verified"})`,
          );
      } else left.push(`${r.name} (the tag index did not prove ownership)`);
    } else {
      pending.push(row);
    }
  }
  return { pending, kept, left, reconciled };
}

async function fromNames(
  d: StoppedDeps,
  ops: RetainedOps,
  last: Last,
  rec: NamesRecord,
  identities: ReadonlyMap<string, string | null>,
  scope: RemovalScope,
  certs: readonly CertificateJournalEntry[],
  certJournal: CertificatesJournal,
  recordEdge: (() => void) | undefined,
  approvedResources: readonly string[],
  scheduledKeys: Map<string, number | "absent">,
): Promise<StoppedResult> {
  const { pending, kept, left, reconciled } = await verifyRows(
    d,
    rec,
    new Set(),
    ops,
    identities,
    approvedResources,
    scheduledKeys,
  );
  const receiptLog = d.names
    ? phaseReceiptLog(d.names.files, d.names.dir, {
        scope,
        path: "stopped",
        run: `stopped-${scope.install}`,
        actor: d.recoveringSession ?? null,
        now: d.now,
      })
    : null;
  if (pending.length === 0 && certs.length === 0) {
    if (reconciled.length > 0 && left.length === 0) {
      if (d.names !== undefined) {
        const saved = await pruneNamesWithRetry(
          d.names.files,
          d.names.dir,
          rec,
          reconciled,
          d.now?.() ?? Date.now(),
          d.sleep,
          true,
        );
        if (saved.state !== "written") {
          const fault = namesWriteFault(saved);
          tryAppendReceipt(receiptLog, {
            phase: "R6",
            target: "uninstall-names",
            kind: "report-error",
            outcome: fault,
          });
          return stoppedAt(d, kept, [], [], fault, {
            absent: new Set(reconciled),
            removed: reconciled.map((r) => r.name),
            reportError: fault,
          });
        }
      }
      tryAppendReceipt(receiptLog, {
        phase: "R6",
        target: reconciled.map((r) => r.name).join(","),
        kind: "absent",
        outcome: "reconciled-absent",
        close_evidence: { verified_delete: true, verified_close: true },
      });
      d.print([
        ...renderRemovalReport("R6", {
          path: "stopped",
          reconciledAbsent: reconciled.map((r) => r.name),
          kept: staysLines(kept, [], d),
          finished: true,
          closeVerified: true,
        }),
        ...STOPPED_LEAVES.slice(0, 1),
      ]);
      return { state: "removed", removed: [], left: [], kept, retained: [] };
    }
    d.print([
      `Install ${rec.install}'s stacks are gone. No retained resources were cleared for removal.`,
      ...(rec.read ? [`Observed at ${rec.read}.`] : []),
      ...(left.length === 0
        ? []
        : [
            `Left as they were: ${left.join(", ")}.`,
            `Run \`${removalCommand()}\` or \`${removalCommand({ afterUninstall: true })}\` after restoring access.`,
          ]),
      ...staysLines(kept, [], d),
      ...STOPPED_LEAVES.slice(0, 1),
    ]);
    return left.length === 0
      ? { state: "nothing" }
      : { state: "unconfirmed", detail: "some retained identities were not recorded" };
  }
  const certArns = certs.map((c) => c.arn);
  d.print([
    `Install ${rec.install}'s stacks are gone, and it left resources behind that no lock holds. They are removed with your own AWS session.`,
    ...certificatePlanLines(certArns),
    ...(kept.length === 0 && certArns.length > 0 ? [] : staysLines(kept, [], d)),
    ...planRemovalsLine(pending, scheduledKeys).map((l) =>
      l.replace("After their stacks go, this also removes what they kept and nothing locks:", "This removes:"),
    ),
    ...(left.length === 0 ? [] : [`Left as they are: ${left.join(", ")}.`]),
    ...STOPPED_LEAVES.slice(0, 1),
  ]);
  const keptCerts = new Map<string, KeptCertificate>();
  const removedCerts: string[] = [];
  const cleared = new Set<string>();
  const done: Removable[] = [];
  const absent = new Set<Removable>(reconciled);
  // A step that fails after an ACM or retained delete stops the run, saying what was removed and what is left.
  const halt = (detail: string, reportError?: string): StoppedResult => {
    for (const c of certs) if (!cleared.has(c.arn) && !keptCerts.has(c.arn)) keptCerts.set(c.arn, journalNote(c));
    if (keptCerts.size > 0) d.print(keptCertificateLines(keptCerts));
    return stoppedAt(d, kept, pending, done, detail, {
      absent,
      removed: removedCerts,
      left: [...left, ...keptCerts.keys()],
      ...(reportError === undefined ? {} : { reportError }),
    });
  };
  const report = {
    print: d.print,
    kept: (arn: string, note: KeptCertificate) => keptCerts.set(arn, note),
    cleared: (arn: string, removed: boolean) => {
      cleared.add(arn);
      if (removed) removedCerts.push(arn);
    },
  };
  try {
    for (const cert of certs) await settleCertificate(d.aws, scope, certJournal, cert, report);
  } catch {
    return halt("The certificate journal could not be written.");
  }
  if (recordEdge !== undefined) {
    try {
      recordEdge();
    } catch {
      return halt(`The receipt of ${STACK_NAMES.edge}'s completed deletion could not be written.`);
    }
    d.print([earlierStack(STACK_NAMES.edge)]);
  }
  const deferred: Removable[] = [];
  let failure: string | null;
  try {
    failure = await removeRows(d, ops, last, orderedRetainedRows(pending), done, absent, rec.install, deferred);
  } catch {
    return halt("A retained resource's removal or its record could not be completed.");
  }
  const checkpoint = async (): Promise<StoppedResult | null> => {
    try {
      await checkpointRetainedRows(d, rec, done, absent);
      return null;
    } catch (error) {
      const fault = error instanceof Error ? error.message : "the local names journal could not be pruned";
      tryAppendReceipt(receiptLog, {
        phase: "R6",
        target: "uninstall-names",
        kind: "report-error",
        outcome: fault,
      });
      if (failure === null && left.length === 0 && keptCerts.size === 0) return halt(fault, fault);
      return halt(failure ?? "A retained resource's removal or its record could not be completed.");
    }
  };
  const checkpointFailure = await checkpoint();
  if (checkpointFailure !== null) return checkpointFailure;
  if (failure === null && deferred.length > 0) {
    try {
      failure = await removeRows(d, ops, last, deferred, done, absent, rec.install);
    } catch {
      return halt("A retained resource's removal or its record could not be completed.");
    }
    const retryCheckpointFailure = await checkpoint();
    if (retryCheckpointFailure !== null) return retryCheckpointFailure;
  }
  if (failure !== null) {
    if (keptCerts.size > 0) d.print(keptCertificateLines(keptCerts));
    return stoppedAt(d, kept, pending, done, failure, {
      absent,
      removed: removedCerts,
      left: [...left, ...keptCerts.keys()],
    });
  }
  if (left.length > 0) {
    if (keptCerts.size > 0) d.print(keptCertificateLines(keptCerts));
    return stoppedAt(d, kept, pending, done, "Some retained identities could not be verified.", {
      absent,
      removed: removedCerts,
      left: [...left, ...keptCerts.keys()],
    });
  }
  tryAppendReceipt(receiptLog, {
    phase: "R6",
    target: "leftovers",
    kind: "verified",
    outcome: "removed",
    close_evidence: { verified_delete: true, verified_close: true },
  });
  const staysWithCerts =
    kept.length === 0 && keptCerts.size > 0
      ? keptCertificateLines(keptCerts)
      : [...staysLines(kept, [], d), ...keptCertificateLines(keptCerts)];
  d.print([
    ...(keptCerts.size > 0
      ? [`Install ${rec.install}'s stacks are gone from ${d.region}.`]
      : [`Install ${rec.install}'s leftovers are removed from ${d.region}.`]),
    ...staysWithCerts,
    ...doneRemovalsLine(done, scheduledKeys),
    ...STOPPED_LEAVES.slice(0, 1),
  ]);
  return {
    state: "removed",
    removed: [],
    left: [...keptCerts.keys()],
    kept,
    retained: [...done.map((r) => r.name), ...removedCerts],
  };
}

const arnMatchesNeeded = (kind: string): boolean =>
  kind === "AWS::Cognito::UserPool" || kind === "AWS::Route53::HostedZone" || kind === "AWS::KMS::Key";

const plural = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

/**
 * A tag names a resource's install but proves nothing: this lists and never removes. It names only this home's install
 * (or, with none, counts each), so another install's resources are never offered as this removal's.
 */
async function fromTags(d: StoppedDeps, home: string | undefined, homeNamed: boolean): Promise<StoppedResult | null> {
  const found = await taggedArns(d);
  if (found === null) {
    d.print([
      "tag:GetResources could not verify resources in this Region. Restore that read and run warden uninstall.",
    ]);
    return { state: "unconfirmed", detail: "the tag search could not be read" };
  }
  const edgeLogs = ({ arn, install }: { arn: string; install: string }) =>
    INSTALL_ID_PATTERN.test(install) &&
    arn === `arn:${d.partition ?? "aws"}:s3:::${edgeLogBucketName(d.account, install)}`;
  const observed = `Observed at ${new Date((d.now ?? Date.now)()).toISOString()}.`;
  if (home === undefined) {
    const counts = new Map<string, number>();
    for (const row of found) {
      if (edgeLogs(row)) continue;
      const key = INSTALL_ID_PATTERN.test(row.install) ? `install ${row.install}` : "no valid install id";
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    if (counts.size === 0) return null;
    const total = [...counts.values()].reduce((a, b) => a + b, 0);
    const each = [...counts].sort(([a], [b]) => a.localeCompare(b)).map(([key, n]) => `${n} of ${key}`);
    d.print([
      `The tag search found ${plural(total, "resource")}: ${each.join(", ")}. The local removal approval is unavailable. Nothing was removed.`,
      observed,
      ORIGINAL_MACHINE,
    ]);
    return { state: "unconfirmed", detail: "the original approval is unavailable" };
  }
  const otherIds = [...new Set(found.map((r) => r.install))]
    .filter((id) => id !== home && INSTALL_ID_PATTERN.test(id))
    .sort();
  const unnamed = found.filter((r) => r.install !== home && !INSTALL_ID_PATTERN.test(r.install)).length;
  const leftLines = [
    ...(otherIds.length ? [`Left as they are (another install's): ${otherIds.join(", ")}.`] : []),
    ...(unnamed ? [`Left as they are: ${plural(unnamed, "tagged resource")} with no valid install id.`] : []),
  ];
  const mine = found.filter((r) => r.install === home);
  const keepsLog = mine.some(edgeLogs);
  const kept: Kept = {
    stack: "",
    kind: "AWS::S3::Bucket",
    name: edgeLogBucketName(d.account, home),
    reason: "access_logs",
  };
  const stays = keepsLog ? staysLines([kept], [], d) : [];
  const rest = mine.filter((r) => !edgeLogs(r));
  if (rest.length === 0) {
    d.print([...stays, ...leftLines]);
    return keepsLog ? { state: "nothing" } : null;
  }
  d.print([
    ...stays,
    homeNamed
      ? `The removal record for install ${home} on this machine was not used. Its stacks are gone, so Warden cannot prove which tagged resources are ${home}'s, and removes nothing.`
      : `No removal approval for install ${home} was recorded on this machine: an earlier removal stopped before recording one. Its stacks are gone, so Warden cannot prove which tagged resources are ${home}'s, and removes nothing.`,
    `The tag search found ${plural(rest.length, "resource")} tagged for install ${home}${rest.length > 20 ? ", the first 20 here" : ""}:`,
    ...rest.slice(0, 20).map(({ arn }) => `  ${printedName(arn)}`),
    observed,
    ADMINISTRATOR_REMOVAL_GUIDE,
    ...leftLines,
  ]);
  return { state: "unconfirmed", detail: "no removal approval was recorded on this machine" };
}
