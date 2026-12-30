import { createHash } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import { GENESIS_CLAIM_KEY } from "../authority/kernel/genesis-claim.js";
import { recordKey } from "../authority/kernel/record.js";
import { AwsError, type Transport } from "../awslite/http.js";
import { jsonClient } from "../awslite/json.js";
import { bool, list, num, opt, req, str, struct } from "../awslite/shape.js";
import type { Credentials } from "../awslite/sigv4.js";
import { clientOptions } from "../awslite/svc/service.js";
import { taggingClient } from "../awslite/svc/tagging.js";
import {
  AUTHORITY_RETENTION_YEARS,
  RETAINED_STORAGE_BASIS,
  retainedStorageReference,
} from "../footprint/list-prices.js";
import { priceOf } from "../footprint/prices.js";
import {
  AUTHORITY_ACCESS_AFTER_HUB,
  AUTHORITY_LOCK_PLAN,
  FINDINGS_ACCESS_AFTER_HUB,
  fenceAttachmentWords,
} from "../footprint/uninstall-words.js";
import { poolConfig } from "../gate/cognito-settings.js";
import { normaliseName } from "../launch/dns.js";
import { JsonValue } from "../model/primitives.js";
import { redactString } from "../redact/log-text.js";
import type { DnsChangeJournal } from "../setup/dns-change-journal.js";
import type { StepRun } from "../setup/uninstall/execute.js";
import {
  type DelegationRead,
  delegationRecords,
  delegationWithdrawn,
  effectiveCacheTtlSeconds,
} from "../setup/uninstall/parent-dns.js";
import { AwsCallError, type AwsCaller, callAllListed, callAllPages } from "./aws-call.js";
import { DnsChangePending, RecordChange, waitForRecordChange } from "./dns-change-status.js";
import type { DnsCutEvidence } from "./dns-cut.js";
import {
  DnsChangeUnverified,
  type DnsRecordSet,
  dnsRecordName,
  hostedZoneId,
  listDnsRecords,
  MAX_DNS_WAIT_MS,
  negativeCacheTtl,
  propagationWaitMs,
  sameDnsRecord,
} from "./dns-records.js";
import { approvalRevisions, type RetainedWait, removeTaskDefinitions, taskFamilyOf } from "./ecs-teardown.js";
import { FENCE_POLICY_KIND } from "./fence-policy.js";
import { isRemovalMutation } from "./removal-evidence.js";
import { pollRemoval, removalRead, transientRemovalRead } from "./removal-reconcile.js";
import type { RemovalScope } from "./removal-target.js";
import { needsContinuity, readFenceAttachments, retainedIdentity } from "./retained-identity.js";
import type { LockedStorage } from "./stopped-storage-record.js";
import { VALIDATION_TTL_SECONDS, type ValidationSnapshot, validationDnsRecord } from "./validation-records.js";
import { type BatchRecorder, deleteVersionBatch, Version, versionProof } from "./version-delete.js";

// What both uninstalls do to a resource its stack retained, and to a stack's protection. The signed one runs them as plan
// steps (uninstall-ports.ts), the stopped one after each stack it deletes (remove-stack.ts): one body, so they agree.

export const MAX_PAGES = 1000;
/**
 * The most pages read of a kept bucket, 1,000 versions to a page. 10,000 events discarded under a pause leave 40,000
 * versions in the state bucket (index, record, place and slot each), and the rest of its history stands beside them.
 */
const KEPT_BUCKET_PAGES = 50;

export const codeOf = (e: unknown): string => {
  const raw = e instanceof AwsCallError || e instanceof AwsError ? e.code : e instanceof Error ? e.name : "Unknown";
  return /^[A-Za-z][A-Za-z0-9.]{1,63}$/.test(raw) && redactString(raw) === raw ? raw : "Unknown";
};
export const failed = (code: string): StepRun => ({ failed: code });

const Versions = z.object({
  Versions: z.array(Version).optional(),
  DeleteMarkers: z.array(Version).optional(),
});
const PoolRead = z.object({ UserPool: z.record(z.string(), z.unknown()) });
const ZoneTags = z.object({
  ResourceTagSet: z.object({ ResourceId: z.string(), Tags: z.array(z.object({ Key: z.string(), Value: z.string() })) }),
});
const Any = z.unknown();
const NONE = struct({});

/** A signed awslite JSON client for a service the SDK door has no client for (KMS, Logs). */
export type SignedClient = (prefix: string, target: string, region: string) => Promise<ReturnType<typeof jsonClient>>;

export function signedClientOf(opts: {
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport;
  readonly beforeWrite?: () => void;
}): SignedClient {
  return async (prefix, target, region) => {
    const creds = await opts.credentials();
    const client = jsonClient({
      ...clientOptions(prefix, { region, credentials: () => creds, transport: opts.transport }),
      version: "1.1",
      targetPrefix: target,
    });
    return {
      ...client,
      call(operation, input, shape, options) {
        if (isRemovalMutation(operation)) opts.beforeWrite?.();
        return client.call(operation, input, shape, options);
      },
    };
  };
}

const KeyDeletion = struct({
  KeyMetadata: req(
    struct({
      Arn: req(str({ maxLength: 2048 })),
      KeyState: req(str({ maxLength: 64 })),
      DeletionDate: opt(num()),
    }),
  ),
});

export const KEY_WAIT_DAYS = 30;
const DAY_MS = 86_400_000;

export async function pendingKeyDeletion(
  kms: Awaited<ReturnType<SignedClient>>,
  arn: string,
  now: () => number,
): Promise<number | null> {
  const { value } = await kms.call("DescribeKey", { KeyId: arn }, KeyDeletion);
  const key = value.KeyMetadata;
  if (key.Arn !== arn) throw Object.assign(new Error("the key identity changed"), { name: "KmsKeyIdentityChanged" });
  if (key.KeyState !== "PendingDeletion") return null;
  const date = (key.DeletionDate ?? 0) * 1000;
  const time = now();
  // KMS may add up to a day to the requested waiting period.
  if (!Number.isFinite(date) || date <= time || date > time + (KEY_WAIT_DAYS + 1) * DAY_MS)
    throw Object.assign(new Error("the key's deletion date could not be verified"), {
      name: "KmsDeletionDateUnverified",
    });
  return date;
}

export async function readKeySchedule(
  kms: Awaited<ReturnType<SignedClient>>,
  arn: string,
  now: () => number,
  sleep?: (ms: number) => Promise<void>,
  submitted = false,
): Promise<number | "absent" | null> {
  let pending = submitted;
  const read = async () => {
    try {
      const date = await pendingKeyDeletion(kms, arn, now);
      return date === null && pending ? undefined : date;
    } catch (error) {
      if (error instanceof AwsError && error.operation === "DescribeKey" && error.code === "NotFoundException")
        return "absent" as const;
      if (!sleep) throw error;
      if (error instanceof Error && error.name === "KmsDeletionDateUnverified") {
        pending = true;
        return undefined;
      }
      if (transientRemovalRead(error)) return undefined;
      throw error;
    }
  };
  const value = sleep
    ? await pollRemoval({ now, sleep, waitMs: 30_000, intervalMs: 5000, observe: read })
    : await read();
  if (value === undefined)
    throw Object.assign(new Error("KMS did not confirm the key's deletion schedule."), {
      name: "KmsDeletionDateUnverified",
    });
  return value;
}

/** Route 53 rejects DELETE unless the supplied record still matches, including its TTL and value. */
export async function removeValidationRecords(
  aws: AwsCaller,
  snapshot: ValidationSnapshot | null | undefined,
  zone: string,
  listing: readonly DnsRecordSet[] | (() => Promise<readonly DnsRecordSet[]>),
  sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  journal?: DnsChangeJournal,
  edgeGone?: () => Promise<boolean>,
  notice?: (line: string) => void,
  deferDns = false,
): Promise<readonly DnsRecordSet[]> {
  const receipt = journal?.("delete-validation", zone);
  const legacy = snapshot && journal?.("delete-validation", [zone, snapshot.records]);
  const id = receipt?.id() ?? legacy?.id();
  if (id) await waitForRecordChange(aws, id, sleep, deferDns);
  const live = typeof listing === "function" ? await listing() : listing;
  if (snapshot?.owned && edgeGone && !(await edgeGone()))
    throw new DnsChangeUnverified("The console endpoint removal could not be verified. The zone was kept.");
  const pending = receipt?.requested() ? receipt : legacy?.requested() ? legacy : undefined;
  if (id || pending?.absentAfterWait()) return live;
  const approved = snapshot?.owned && snapshot.records.every((r) => r.zone === zone) ? snapshot.records : [];
  const matches = approved.flatMap((record) => live.filter((r) => sameDnsRecord(r, validationDnsRecord(record))));
  if (pending && (matches.length === 0 || pending === legacy)) {
    if (deferDns) throw new DnsChangePending("The saved DNS deletion needs a propagation wait before readback.");
    const ttl = negativeCacheTtl(live.find((r) => r.Type === "SOA"));
    await sleep(ttl === null ? MAX_DNS_WAIT_MS : propagationWaitMs(VALIDATION_TTL_SECONDS, ttl));
    const after = await listDnsRecords(aws, zone);
    if (
      !after.some(
        (r) =>
          r.Type === "CNAME" &&
          (!approved.length || approved.some((a) => dnsRecordName(a.name) === dnsRecordName(r.Name))),
      )
    ) {
      pending.recordAbsent();
      notice?.(
        "Route 53 change status could not be read. The certificate records were absent after the propagation wait.",
      );
    }
    return after;
  }
  if (matches.length === 0) return live;
  if (!receipt) throw new DnsChangeUnverified("The DNS change journal is unavailable. The zone was kept.");
  const changes = receipt.request(matches.map((r) => ({ Action: "DELETE", ResourceRecordSet: r })));
  let change: z.infer<typeof RecordChange>;
  try {
    change = await aws.call(
      "route53",
      "ChangeResourceRecordSets",
      { HostedZoneId: zone, ChangeBatch: { Changes: changes } },
      RecordChange,
      { singleAttempt: true },
    );
  } catch (error) {
    if (error instanceof AwsCallError && error.code === "InvalidChangeBatch")
      throw new DnsChangeUnverified("Route 53 refused the recorded certificate record deletion. The zone was kept.");
    throw error;
  }
  receipt.reply(change.ChangeInfo.Id);
  await waitForRecordChange(aws, change.ChangeInfo.Id, sleep, deferDns);
  return listDnsRecords(aws, zone);
}

export interface RetainedInput {
  readonly resumeRemoval?: string;
  readonly releaseVersions?: ((bucket: string) => Promise<readonly string[]> | undefined) | undefined;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly recordBatch?: BatchRecorder;
  readonly dnsChanges?: DnsChangeJournal;
  readonly readDelegation?: (zone: string, cut: DnsCutEvidence | null) => Promise<DelegationRead>;
  readonly signedKeyRemovalAt?: () => number;
  readonly identities?: Map<string, string | null>;
  readonly admin: AwsCaller;
  readonly signed: SignedClient;
  readonly account: string;
  readonly region: string;
  readonly partition?: string;
  /** Told, in words, what AWS answered when a step failed or was refused: the stopped uninstall says it to the person. */
  readonly refused?: (what: string) => void;
  readonly edgeGone?: () => Promise<boolean>;
  readonly validation?: () => ValidationSnapshot | null | undefined | Promise<ValidationSnapshot | null | undefined>;
  readonly notice?: (what: string) => void;
  readonly now?: () => number;
}

export interface RetainedOps {
  liveIdentity(kind: string, id: string, region: string, install: string): Promise<StepRun | null>;
  approveIdentity(kind: string, id: string, region: string, install: string): Promise<string | undefined>;
  emptyBucket(bucket: string, region: string, andDelete: boolean, install: string): Promise<StepRun>;
  protectionOff(kind: "Alb" | "UserPool", id: string, region: string): Promise<StepRun>;
  removeRetained(kind: string, id: string, region: string, install: string, deferWait?: RetainedWait): Promise<StepRun>;
}

export const retainedIdentityKey = (kind: string, id: string, region: string, install: string) =>
  JSON.stringify([kind, id, region, install]);

export function retainedOps(x: RetainedInput): RetainedOps {
  const at = (region: string | null) => ({ region: region === null || region === "global" ? x.region : region });
  const said = (e: unknown): void => {
    if (e instanceof AwsCallError) x.refused?.(`${e.service}:${e.action} answered ${codeOf(e)}`);
  };

  const approved = x.identities ?? new Map<string, string | null>();

  async function approveIdentity(
    kind: string,
    id: string,
    region: string,
    install: string,
  ): Promise<string | undefined> {
    if (kind === "AWS::ECS::TaskDefinition") {
      const family = taskFamilyOf(id, x.account, at(region).region);
      if (!family) throw new Error("the task family could not be bound");
      const scope = { region: at(region).region, account: x.account, partition: x.partition ?? "aws", install };
      try {
        const revisions = await approvalRevisions(
          await x.signed("ecs", "AmazonEC2ContainerServiceV20141113", scope.region),
          await x.signed("tagging", "ResourceGroupsTaggingAPI_20170126", scope.region),
          family,
          scope,
        );
        for (const arn of revisions) approved.set(arn, "approved");
        const digest = createHash("sha256").update(JSON.stringify(revisions)).digest("hex");
        return `${revisions.length} approved revisions (SHA-256 ${digest}): ${revisions.slice(0, 5).join(", ")}${revisions.length > 5 ? " (first 5)" : ""}`;
      } catch (e) {
        x.refused?.(
          `${e instanceof AwsError && e.operation === "GetResources" ? "tag:GetResources" : "ECS revision inventory"} on ${family}: ${codeOf(e)}.`,
        );
        throw new Error("the ECS revisions could not be approved");
      }
    }
    if (!needsContinuity(kind) && !(kind === "AWS::KMS::Key" && x.signedKeyRemovalAt)) return undefined;
    const key = retainedIdentityKey(kind, id, region, install);
    try {
      if (!approved.has(key)) approved.set(key, await retainedIdentity(x, kind, id, at(region).region, install, true));
      return approved.get(key) ?? "already absent";
    } catch {
      return "kept because ownership or identity could not be read";
    }
  }

  async function liveIdentity(kind: string, id: string, region: string, install: string): Promise<StepRun | null> {
    try {
      const key = retainedIdentityKey(kind, id, region, install);
      const live = await retainedIdentity(x, kind, id, at(region).region, install);
      if (live === null) return "absent";
      if (!approved.has(key)) return failed("ResourceIdentityNotApproved");
      return approved.get(key) === live ? null : failed("ResourceIdentityChanged");
    } catch {
      return failed("ResourceIdentityNotRead");
    }
  }

  async function emptyBucket(bucket: string, region: string, andDelete: boolean, install: string): Promise<StepRun> {
    if (bucket === `wardensec-edge-logs-${x.account}-${install}`) return failed("AccessLogsKept");
    const validate = () => liveIdentity("AWS::S3::Bucket", bucket, region, install);
    const initial = await validate();
    if (initial !== null) return initial;
    const releaseVersions =
      bucket === `wardensec-release-${x.account}-${install}` ? await x.releaseVersions?.(bucket) : undefined;
    const bucketRequest = { Bucket: bucket, ExpectedBucketOwner: x.account };
    let versions: z.infer<typeof Version>[];
    try {
      const pages = await callAllPages(x.admin, "s3", "ListObjectVersions", bucketRequest, Versions, {
        ...at(region),
        maxPages: MAX_PAGES,
      });
      versions = pages.flatMap((page) => [...(page.Versions ?? []), ...(page.DeleteMarkers ?? [])]);
    } catch (e) {
      // A bucket the listing found missing counts as absent only when its identity read says so too.
      if (e instanceof AwsCallError && e.code === "NoSuchBucket" && (await validate()) === "absent") return "absent";
      if (e instanceof AwsCallError && ["MalformedPage", "PageLimit", "PageLoop"].includes(e.code)) {
        x.refused?.(`s3:ListObjectVersions on ${bucket}: incomplete listing. Its contents were kept.`);
        return failed("ListingIncomplete");
      }
      x.refused?.(`s3:ListObjectVersions on ${bucket}: ${codeOf(e)}. Its contents were kept.`);
      return failed(codeOf(e));
    }
    if (versions.length > 200_000) {
      x.refused?.(`s3:ListObjectVersions on ${bucket}: incomplete listing. Its contents were kept.`);
      return failed("ListingIncomplete");
    }
    if (new Set(versions.map(({ Key, VersionId }) => JSON.stringify([Key, VersionId]))).size !== versions.length)
      return failed("ListingIncomplete");
    if (releaseVersions) {
      const allowed = new Set(releaseVersions);
      if (versions.some((v) => !allowed.has(versionProof(v)))) return failed("ReleaseVersionNotApproved");
    }
    let reported = 0;
    try {
      for (let i = 0; i < versions.length; i += 1000) {
        const current = await validate();
        if (current !== null) return current;
        const batch = versions.slice(i, i + 1000);
        const outcome = await deleteVersionBatch(
          x.admin,
          bucketRequest,
          batch,
          at(region).region,
          x.recordBatch ? { install, record: x.recordBatch } : undefined,
        );
        for (const line of outcome.lines.slice(0, Math.max(0, 5 - reported))) x.notice?.(line);
        reported += batch.length;
        const { failed: failedCount, unknown, code } = outcome;
        if (failedCount + unknown > 0) {
          x.refused?.(
            `S3 refused ${failedCount} ${failedCount === 1 ? "object" : "objects"}${code === undefined ? "" : ` (${code})`}${unknown > 0 ? `; ${unknown} unconfirmed` : ""}`,
          );
          return failed("ObjectsNotDeleted");
        }
      }
      if (reported > 5) x.notice?.(`S3 accepted removal of ${reported} versions. Showing the first 5.`);
      if (andDelete) {
        const current = await validate();
        if (current !== null) return current;
        await x.admin.call("s3", "DeleteBucket", bucketRequest, Any, at(region));
      }
      return "removed";
    } catch (e) {
      said(e);
      return failed(codeOf(e));
    }
  }

  async function protectionOff(kind: "Alb" | "UserPool", id: string, region: string): Promise<StepRun> {
    try {
      if (kind === "UserPool") {
        // Cognito resets omitted settings to their defaults, so read the pool and carry every writable setting.
        const where = at(region);
        const { UserPool } = await x.admin.call("cognito-idp", "DescribeUserPool", { UserPoolId: id }, PoolRead, where);
        const { CreationDate: _created, LastModifiedDate: _modified, ...raw } = UserPool;
        const arn = `arn:${x.partition ?? "aws"}:cognito-idp:${where.region}:${x.account}:userpool/${id}`;
        const { UserPoolTags: _tags, ...settings } = poolConfig(z.record(z.string(), JsonValue).parse(raw), {
          pool: id,
          arn,
        });
        await x.admin.call(
          "cognito-idp",
          "UpdateUserPool",
          { ...settings, DeletionProtection: "INACTIVE", UserPoolId: id },
          Any,
          where,
        );
      } else return failed("NoVerbForKind");
      return "removed";
    } catch (e) {
      const code = codeOf(e);
      if (kind === "Alb" ? code === "LoadBalancerNotFound" : code === "ResourceNotFoundException") return "absent";
      said(e);
      return failed(codeOf(e));
    }
  }

  async function removeZone(id: string, install: string, deferDns: boolean): Promise<StepRun> {
    const liveRecords = () => listDnsRecords(x.admin, id);
    const zone = hostedZoneId(id);
    const stillOwned = async () => {
      const { ResourceTagSet } = await x.admin.call(
        "route53",
        "ListTagsForResource",
        { ResourceType: "hostedzone", ResourceId: zone },
        ZoneTags,
      );
      const owners = ResourceTagSet.Tags.filter((t) => t.Key === "wardensec:install");
      return ResourceTagSet.ResourceId === zone && owners.length === 1 && owners[0]?.Value === install;
    };
    if (!(await stillOwned())) return failed("ZoneOwnershipUnverified");
    const records = await removeValidationRecords(
      x.admin,
      await x.validation?.(),
      zone,
      liveRecords,
      x.sleep,
      x.dnsChanges,
      x.edgeGone,
      x.notice,
      deferDns,
    );
    const apex = records.filter((r) => r.Type === "SOA");
    if (apex.length !== 1) return failed("ZoneRecordsUnverified");
    const retained = records.filter(
      (r) => dnsRecordName(r.Name) !== dnsRecordName(apex[0]?.Name ?? "") || (r.Type !== "SOA" && r.Type !== "NS"),
    );
    if (retained.length > 0) {
      const names = retained.slice(0, 5).map(
        (r) =>
          `${redactString(r.Name.slice(0, 1024))
            .replace(/[^a-zA-Z0-9_.-]/g, "?")
            .slice(0, 120)} ${/^[A-Z0-9]{1,10}$/.test(r.Type) ? r.Type : "unknown type"}`,
      );
      x.refused?.(
        `Kept DNS zone ${redactString(id).slice(0, 128)}: ${retained.length} record(s) without approval (${names.join(", ")}).`,
      );
      return failed("ZoneRecordsNotApproved");
    }
    const apexName = apex[0]?.Name ?? "";
    const name = normaliseName(apexName);
    const ns = records.filter((r) => dnsRecordName(r.Name) === dnsRecordName(apexName) && r.Type === "NS");
    const delegation =
      ns.length === 1 ? delegationRecords(name, ns[0]?.ResourceRecords?.map((r) => r.Value) ?? []) : null;
    if (delegation === null) return failed("ZoneRecordsUnverified");
    let cut: DnsCutEvidence | null;
    try {
      cut = x.dnsChanges?.readCut?.(name) ?? null;
    } catch {
      return failed("ZoneRecordsUnverified");
    }
    const cacheTtl = effectiveCacheTtlSeconds(ns[0]?.TTL, cut);
    // The saved setup observation can outlast both the current apex TTL and a later positive parent answer.
    const now = x.now ?? Date.now;
    const journal = x.recordBatch;
    let dependency = "ZoneDelegationUnread";
    const check = async () => {
      const parent = await (x.readDelegation?.(name, cut) ?? delegationWithdrawn(name, undefined, cut)).catch(() => ({
        state: "unread_dns" as const,
      }));
      if (parent.state !== "withdrawn") {
        journal?.resetDelegationWithdrawal?.(install, id, parent.state === "still_delegated" ? parent.ttl : undefined);
        dependency = parent.state === "still_delegated" ? "ZoneDelegationUnconfirmed" : "ZoneDelegationUnread";
        return deferDns && parent.state === "still_delegated" ? false : undefined;
      }
      const prior = journal?.delegationWithdrawnAt?.(install, id);
      const ttl = prior?.ttl ?? journal?.delegationTtl?.(install, id) ?? cut?.observedTtl;
      if (ttl == null || !journal?.recordDelegationWithdrawn) {
        dependency = "ZoneDelegationUnjournaled";
        return false;
      }
      const at = prior?.at ?? now();
      if (at > now()) {
        dependency = "ZoneDelegationUnjournaled";
        return false;
      }
      const lifetime = Math.max(ttl, cacheTtl ?? 0);
      if (!prior) journal.recordDelegationWithdrawn(install, id, at, lifetime);
      if (now() < at + lifetime * 1000) {
        dependency = "ZoneDelegationCachePending";
        return deferDns ? false : undefined;
      }
      return true;
    };
    const ready = x.sleep
      ? await pollRemoval({ now, sleep: x.sleep, waitMs: MAX_DNS_WAIT_MS, intervalMs: 30_000, observe: check })
      : await check();
    const explain = (waiting: boolean) => {
      const code = dependency;
      const prior = journal?.delegationWithdrawnAt?.(install, id);
      const prefix = waiting ? "" : `The DNS zone ${name} stays. `;
      const resume = waiting ? "." : ", then run warden uninstall.";
      if (code === "ZoneDelegationUnconfirmed") {
        const parent = waiting ? "The parent still delegates to this zone." : "Its parent still delegates to it.";
        return `${prefix}${parent} Ask the parent DNS owner to remove ${delegation}${resume}`;
      }
      if (code === "ZoneDelegationCachePending" && prior) {
        const until = new Date(prior.at + Math.max(prior.ttl, cacheTtl ?? 0) * 1000).toISOString();
        return `${prefix}Wait until ${until} for the recorded delegation TTL${resume}`;
      }
      if (code === "ZoneDelegationUnjournaled")
        return (
          prefix +
          "The prior parent NS TTL or its recorded withdrawal could not be verified. Confirm both with the parent DNS owner before removing the zone."
        );
      return (
        prefix +
        "The authoritative parent DNS could not be read. Restore access to the parent's name servers on port 53 and run warden uninstall. See https://wardensec.ai/docs/removal#networks-that-block-public-checks"
      );
    };
    const blocked = (): StepRun => {
      const waiting =
        deferDns && (dependency === "ZoneDelegationUnconfirmed" || dependency === "ZoneDelegationCachePending");
      const detail = explain(waiting);
      if (waiting) return { failed: dependency, dnsPending: true, detail };
      x.refused?.(detail);
      return { failed: dependency, detail };
    };
    if (ready !== true) return blocked();
    if (!(await stillOwned())) return failed("ZoneOwnershipUnverified");
    const latest = await liveRecords();
    if (latest.length !== records.length || !records.every((record) => latest.some((r) => sameDnsRecord(record, r))))
      return failed("ZoneRecordsChanged");
    if ((await check()) !== true) return blocked();
    const finish = journal?.(install, "DeleteHostedZone", [id]);
    try {
      await x.admin.call("route53", "DeleteHostedZone", { Id: id }, Any, { singleAttempt: true });
    } catch (error) {
      if (!transientRemovalRead(error)) throw error;
      try {
        await (x.sleep ? removalRead(x.sleep, liveRecords) : liveRecords());
      } catch (readError) {
        if (codeOf(readError) === "NoSuchHostedZone") {
          finish?.(["removal accepted"]);
          return "removed";
        }
      }
      throw error;
    }
    finish?.(["removal accepted"]);
    return "removed";
  }

  async function removeRetained(
    kind: string,
    id: string,
    region: string,
    install: string,
    deferWait: RetainedWait = false,
  ): Promise<StepRun> {
    try {
      switch (kind) {
        case FENCE_POLICY_KIND: {
          const live = await liveIdentity(kind, id, region, install);
          if (live !== null) return live;
          const names = await readFenceAttachments(x.admin, id);
          if (names === null) return "absent";
          if (names.length > 0) {
            const detail = fenceAttachmentWords(names, id).join("\n");
            x.refused?.(detail);
            return { failed: "FencePolicyInUse", detail };
          }
          const beforeDelete = await liveIdentity(kind, id, region, install);
          if (beforeDelete !== null) return beforeDelete;
          await x.admin.call("iam", "DeletePolicy", { PolicyArn: id }, Any, { ...at(region), singleAttempt: true });
          return "removed";
        }
        case "AWS::S3::Bucket":
          return await emptyBucket(id, region, true, install);
        case "AWS::Route53::HostedZone":
          return await removeZone(id, install, deferWait === true);
        case "AWS::Cognito::UserPool":
          // Retained with protection already off by the plan's earlier step; a pool still protected is refused, not forced.
          await x.admin.call("cognito-idp", "DeleteUserPool", { UserPoolId: id }, Any, at(region));
          return "removed";
        case "AWS::KMS::Key": {
          const keyRegion = at(region).region;
          const kms = await x.signed("kms", "TrentService", keyRegion);
          let target = id;
          const now = x.signedKeyRemovalAt;
          const report = (date: number | "absent") => {
            if (date === "absent") return "absent" as const;
            x.notice?.(`AWS has scheduled ${target} for deletion on ${new Date(date).toISOString()}.`);
            return "removed" as const;
          };
          if (now !== undefined) {
            const approvedArn = approved.get(retainedIdentityKey(kind, id, region, install));
            if (!approvedArn) return failed("ResourceIdentityNotApproved");
            target = approvedArn;
            const date = await readKeySchedule(kms, target, now, x.sleep);
            if (date !== null) return report(date);
            const live = await liveIdentity(kind, id, region, install);
            if (live !== null) return live;
          }
          const finish = x.recordBatch?.(install, "ScheduleKeyDeletion", [target]);
          try {
            await kms.call(
              "ScheduleKeyDeletion",
              { KeyId: target, PendingWindowInDays: KEY_WAIT_DAYS },
              struct({ KeyId: opt(str({ maxLength: 2048 })) }),
            );
          } catch (error) {
            if (now === undefined || (!transientRemovalRead(error) && codeOf(error) !== "KMSInvalidStateException"))
              throw error;
          }
          if (now !== undefined) {
            const date = await readKeySchedule(kms, target, now, x.sleep, true);
            if (date === null) return failed("KmsDeletionDateUnverified");
            finish?.(["removal accepted"]);
            return report(date);
          }
          finish?.(["removal accepted"]);
          return "removed";
        }
        case "AWS::KMS::Alias": {
          const live = await liveIdentity(kind, id, region, install);
          if (live !== null) return live;
          await (await x.signed("kms", "TrentService", at(region).region)).call("DeleteAlias", { AliasName: id }, NONE);
          return "removed";
        }
        case "AWS::Logs::LogGroup": {
          const live = await liveIdentity(kind, id, region, install);
          if (live !== null) return live;
          const logs = await x.signed("logs", "Logs_20140328", at(region).region);
          try {
            await logs.call("DeleteLogGroup", { logGroupName: id }, NONE);
          } catch (error) {
            if (codeOf(error) !== "InvalidParameterException" || id !== `/wardensec/ledger/${install}`) throw error;
            const recheck = await liveIdentity(kind, id, region, install);
            if (recheck !== null) return recheck;
            await logs.call(
              "PutLogGroupDeletionProtection",
              { logGroupIdentifier: id, deletionProtectionEnabled: false },
              NONE,
            );
            const afterUnprotect = await liveIdentity(kind, id, region, install);
            if (afterUnprotect !== null) return afterUnprotect;
            await logs.call("DeleteLogGroup", { logGroupName: id }, NONE);
          }
          return "removed";
        }
        case "AWS::ECS::TaskDefinition": {
          const where = at(region).region;
          const family = taskFamilyOf(id, x.account, where);
          if (family === null) return failed("IdNotStackOwned");
          return await removeTaskDefinitions(
            await x.signed("ecs", "AmazonEC2ContainerServiceV20141113", where),
            await x.signed("tagging", "ResourceGroupsTaggingAPI_20170126", where),
            family,
            { account: x.account, region: where, partition: x.partition ?? "aws", install },
            x.refused,
            x.notice ?? x.refused,
            x.recordBatch,
            approved,
            x.sleep,
            deferWait,
            x.resumeRemoval,
          );
        }
        default:
          return failed("NoVerbForKind");
      }
    } catch (e) {
      if (e instanceof DnsChangePending) return { failed: "DnsChangeUnverified", dnsPending: true, detail: e.message };
      if (e instanceof DnsChangeUnverified) {
        x.refused?.(e.message);
        return { failed: "DnsChangeUnverified", detail: e.message };
      }
      const code = codeOf(e);
      if (
        (kind === FENCE_POLICY_KIND && (code === "NoSuchEntity" || code === "NoSuchEntityException")) ||
        (kind === "AWS::Route53::HostedZone" && code === "NoSuchHostedZone") ||
        (kind === "AWS::S3::Bucket" && code === "NoSuchBucket") ||
        ((kind === "AWS::Cognito::UserPool" || kind === "AWS::Logs::LogGroup") &&
          code === "ResourceNotFoundException") ||
        ((kind === "AWS::KMS::Alias" || kind === "AWS::KMS::Key") && code === "NotFoundException")
      )
        return "absent";
      said(e);
      return failed(code);
    }
  }

  return { approveIdentity, liveIdentity, emptyBucket, protectionOff, removeRetained };
}

export type { Credentials, Transport };

interface Reach {
  readonly region: string;
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport | undefined;
}

/** Every resource in the Region carrying the tag key, by ARN, with the tag's value; null when the lookup failed. */
export async function taggedWith(d: Reach, tagKey: string): Promise<{ arn: string; install: string }[] | null> {
  try {
    const creds = await d.credentials();
    const tags = taggingClient({
      region: d.region,
      credentials: () => creds,
      ...(d.transport === undefined ? {} : { transport: d.transport }),
    });
    const out: { arn: string; install: string }[] = [];
    let token: string | null = null;
    for (let n = 0; n < MAX_PAGES; n++) {
      const page = await tags.getResources([{ key: tagKey, values: [] }], token);
      for (const m of page.items) {
        const v = m.tags.find((t) => t.key === tagKey)?.value;
        if (v !== undefined) out.push({ arn: m.arn, install: v });
      }
      token = page.next;
      if (token === null) return out;
    }
    return null;
  } catch {
    return null;
  }
}

const Aliases = struct({
  Aliases: opt(list(struct({ AliasName: opt(str({ maxLength: 256 })) }), { maxItems: 100 })),
  Truncated: opt(bool()),
});

export async function aliasNames(d: Reach, key: string): Promise<string[] | null> {
  try {
    const kms = await signedClientOf({
      credentials: d.credentials,
      ...(d.transport === undefined ? {} : { transport: d.transport }),
    })("kms", "TrentService", d.region);
    const { value: out } = await kms.call("ListAliases", { KeyId: key, Limit: 100 }, Aliases);
    if (out.Truncated === true) return null;
    return (out.Aliases ?? []).map((a) => a.AliasName ?? "");
  } catch {
    return null;
  }
}

const DATE = z.union([z.date(), z.iso.datetime({ offset: true })]).transform((date) => new Date(date).getTime());
const TAGS = z.object({ TagSet: z.array(z.object({ Key: z.string(), Value: z.string() })) });
const BUCKETS = z.object({
  Buckets: z.array(z.object({ Name: z.string(), CreationDate: DATE })),
  ContinuationToken: z.string().optional(),
});
const RETENTION = z.object({ Retention: z.object({ Mode: z.literal("COMPLIANCE"), RetainUntilDate: DATE }) });
const HOLD = z.object({ LegalHold: z.object({ Status: z.literal("OFF") }) });
const CLAIM = z.object({
  ContentLength: z.literal(9),
  Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(),
});
const RECEIPT = z.object({ identity: z.number(), versions: z.array(Version) }).strip();
const proofOf = ({ Key, VersionId }: z.infer<typeof Version>) => JSON.stringify([Key, VersionId]);
const iso = (ms: number) => new Date(ms).toISOString();

function authorityUnlockIso(now: number): string {
  const d = new Date(now);
  return new Date(
    Date.UTC(
      d.getUTCFullYear() + AUTHORITY_RETENTION_YEARS,
      d.getUTCMonth(),
      d.getUTCDate(),
      d.getUTCHours(),
      d.getUTCMinutes(),
      d.getUTCSeconds(),
      d.getUTCMilliseconds(),
    ),
  ).toISOString();
}

// The kept ledger key, said one way on every screen: why it stays, that the locked buckets do not need it, what an
// administrator may do with it and what it costs until then.
function keptLedgerKey(ledger: NonNullable<LockedStorage["ledger"]>, region: string | undefined, done: boolean) {
  const price = priceOf("AWS::KMS::Key", {}, region)?.usd_month;
  const cost = price == null ? "is billed monthly at the regional KMS rate" : `costs $${price.toFixed(2)} a month`;
  return `${ledger.key} and ${ledger.alias} ${done ? "are kept: they encrypted the ledger log group that uninstall removed" : "will be kept: they encrypt the ledger log group that uninstall removes"}, and the locked buckets use S3 encryption, not this key. ${done ? "After" : "After removal, and after"} checking for other uses, an administrator can remove the alias and schedule the key's deletion; until then the key ${cost}.`;
}

export function stoppedStoragePlan(storage: LockedStorage, now: number, days: number, region?: string): string[] {
  const unlock = authorityUnlockIso(now);
  return [
    `${storage.authority} will keep the removal claim under a ${AUTHORITY_RETENTION_YEARS}-year compliance lock (expected to unlock at ${unlock}). ${AUTHORITY_LOCK_PLAN} ${retainedStorageReference("authority")} ${RETAINED_STORAGE_BASIS}`,
    AUTHORITY_ACCESS_AFTER_HUB,
    ...(storage.state
      ? [
          `${storage.state} will keep any locked versions. Versions written now are expected to unlock at ${iso(now + days * 86_400_000)}. ${retainedStorageReference("findings", days)} ${FINDINGS_ACCESS_AFTER_HUB}`,
        ]
      : []),
    ...(storage.ledger
      ? [
          `${keptLedgerKey(storage.ledger, region, false)} Left alone, both stay until the locks end (expected at ${unlock}).`,
        ]
      : []),
    "Run warden uninstall after the locks end to remove the retained storage.",
  ];
}

function scoped(storage: LockedStorage, scope: RemovalScope) {
  const suffix = `${scope.account}-${scope.install}`;
  if (
    !new RegExp(`^wardensec-authority-${suffix}-g[0-9]{2}$`).test(storage.authority) ||
    (storage.state !== undefined && storage.state !== `wardensec-state-${suffix}`) ||
    (storage.ledger !== undefined &&
      (storage.ledger.alias !== `alias/wardensec-ledger-${scope.install}` ||
        !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(storage.ledger.key)))
  )
    throw new Error("The retained bucket names do not match the approved install.");
}

type BucketRead = { Bucket: string; ExpectedBucketOwner: string };
type VersionRead = BucketRead & z.infer<typeof Version>;

export interface StoppedStorageReads {
  head: (input: BucketRead, region: string) => Promise<unknown>;
  retention: (input: VersionRead, region: string) => Promise<unknown>;
  legalHold: (input: VersionRead, region: string) => Promise<unknown>;
}

async function inspect(
  aws: AwsCaller,
  scope: RemovalScope,
  name: string,
  authority: boolean,
  reads: StoppedStorageReads,
  receipt?: z.infer<typeof RECEIPT>,
  signed = false,
) {
  const input = { Bucket: name, ExpectedBucketOwner: scope.account };
  const at = { region: scope.region };
  const listed = await callAllListed(
    aws,
    "s3",
    "ListBuckets",
    { Prefix: name, MaxBuckets: 1000 },
    BUCKETS,
    "Buckets",
    at,
  );
  const exact = listed.Buckets.filter((b) => b.Name === name);
  if (exact.length > 1) throw new Error("The bucket listing repeated an identity.");
  const identity = exact[0]?.CreationDate;
  if (identity === undefined) {
    try {
      await reads.head(input, scope.region);
    } catch (error) {
      if (
        error instanceof AwsCallError &&
        error.httpStatus === 404 &&
        ["NotFound", "NoSuchBucket"].includes(error.code)
      )
        return null;
      throw error;
    }
    if (authority) throw new Error("The bucket exists but its identity could not be read.");
  }
  if (identity !== undefined && receipt && receipt.identity !== identity)
    throw new Error("The approved bucket identity changed.");
  // ListBuckets and HeadBucket can disagree just after deletion. Only a direct, owner-bound
  // NoSuchBucket settles that discrepancy for the state bucket.
  let tags: z.infer<typeof TAGS>;
  try {
    tags = await aws.call("s3", "GetBucketTagging", input, TAGS, at);
  } catch (error) {
    if (!authority && error instanceof AwsCallError && error.httpStatus === 404 && error.code === "NoSuchBucket")
      return null;
    throw error;
  }
  if (identity === undefined) throw new Error("The bucket exists but its identity could not be read.");
  const owners = tags.TagSet.filter((tag) => tag.Key === "wardensec:install");
  if (owners.length !== 1 || owners[0]?.Value !== scope.install)
    throw new Error("The bucket's install tag could not be verified.");
  const pages = await callAllPages(aws, "s3", "ListObjectVersions", input, Versions, {
    ...at,
    maxPages: KEPT_BUCKET_PAGES,
  });
  const objects = pages.flatMap((p) => p.Versions ?? []);
  const markers = pages.flatMap((p) => p.DeleteMarkers ?? []);
  const versions = [...objects, ...markers];
  if (new Set(versions.map(proofOf)).size !== versions.length)
    throw new Error("The version listing repeated an identity.");
  const previouslyRead = new Set(receipt?.versions.map(proofOf));
  if (receipt && versions.some((v) => !previouslyRead.has(proofOf(v))))
    throw new Error("The bucket gained versions after cleanup began.");
  // A signed removal's records bucket holds the signed records themselves; only a stopped one holds the bare claim.
  if (authority && !signed) {
    if (versions.some((v) => v.Key === recordKey(0)))
      throw new Error("The bucket holds a first signature or its deletion record.");
    const claim = objects[0];
    if (markers.length !== 0 || objects.length > 1 || (claim ? claim.Key !== GENESIS_CLAIM_KEY : !receipt))
      throw new Error("The original stopped-removal claim could not be proved.");
    if (claim) {
      const object = await aws.call("s3", "GetObject", { ...input, ...claim }, CLAIM, at);
      if (Buffer.from(await object.Body.transformToByteArray()).toString("utf8") !== '"stopped"')
        throw new Error("The removal claim could not be verified.");
    }
  }
  let until = 0;
  for (const version of objects) {
    const target = { ...input, ...version };
    const [retention] = await Promise.all([
      reads.retention(target, scope.region).then((value) => RETENTION.parse(value)),
      reads
        .legalHold(target, scope.region)
        .then((value) => HOLD.parse(value))
        .catch((error: unknown) => {
          if (
            !(
              error instanceof AwsCallError &&
              error.httpStatus === 404 &&
              error.code === "NoSuchObjectLockConfiguration"
            )
          )
            throw error;
        }),
    ]);
    until = Math.max(until, retention.Retention.RetainUntilDate);
  }
  return { identity, until, versions };
}

export async function reportStoppedStorage(
  aws: AwsCaller,
  scope: RemovalScope,
  storage: LockedStorage,
  files: { read(path: string): string | null; writeNew?(path: string, text: string): void },
  dir: string,
  now: number,
  mode: "read" | "initial" | "resume",
  reads: StoppedStorageReads,
  options: {
    /** A signed removal's kept records: nothing is offered until every version of every bucket is past its lock. */
    readonly signed?: boolean;
    /** Shown the exact versions before anything is recorded or deleted; false deletes nothing. */
    readonly confirm?: (
      ready: readonly { name: string; versions: readonly z.infer<typeof Version>[] }[],
    ) => Promise<boolean>;
  } = {},
): Promise<{
  lines: string[];
  /** One line for each bucket that could not be verified, apart from the report so each has its own stream. */
  failures: string[];
  gone: string[];
  removed: string[];
  unread: boolean;
  said: LockedStorage["ledger"];
}> {
  const signed = options.signed === true;
  scoped(storage, scope);
  const lines: string[] = [];
  const failures: string[] = [];
  const gone: string[] = [];
  const removed: string[] = [];
  let unread = false;
  const errorLine = (name: string, error: unknown) => {
    unread = true;
    const detail =
      error instanceof AwsCallError
        ? `${error.service}:${error.action} answered ${error.code}`
        : error instanceof Error
          ? error.message
          : "read failed";
    failures.push(
      `${name}: removal or retention could not be verified (${detail}). Run warden uninstall after checking it.`,
    );
  };
  const ready: {
    name: string;
    authority: boolean;
    path: string;
    receipt?: z.infer<typeof RECEIPT>;
    live: NonNullable<Awaited<ReturnType<typeof inspect>>>;
  }[] = [];
  let heldUntil = 0;
  for (const name of [storage.authority, storage.state]) {
    if (!name) continue;
    const authority = name === storage.authority;
    const path = join(dir, scope.install, `uninstall-stopped-expired-${name}`);
    try {
      const stored = files.read(path);
      const receipt = stored === null ? undefined : RECEIPT.parse(JSON.parse(stored));
      const live = await inspect(aws, scope, name, authority, reads, receipt, signed);
      if (!live) {
        if (authority && !receipt && !signed) throw new Error("The approved signed-records bucket could not be found.");
        gone.push(name);
        continue;
      }
      if (live.until > now) {
        const why = !authority
          ? "it holds locked installation records"
          : signed
            ? "it holds the signed records under a lock"
            : "it holds the stopped-removal claim under a lock";
        lines.push(
          `${name} is kept until ${iso(live.until)} because ${why}. Run warden uninstall after that time.`,
          retainedStorageReference(authority ? "authority" : "findings"),
          authority ? AUTHORITY_ACCESS_AFTER_HUB : FINDINGS_ACCESS_AFTER_HUB,
        );
        heldUntil = Math.max(heldUntil, live.until);
      } else ready.push({ name, authority, path, receipt, live });
    } catch (error) {
      errorLine(name, error);
    }
  }
  // The ledger key and alias these lines explain, for the caller that lists what stays beside them.
  const said = storage.ledger && heldUntil > 0 ? storage.ledger : undefined;
  if (said)
    lines.push(
      `${keptLedgerKey(said, scope.region, true)} Left alone, both stay until ${iso(heldUntil)}: run warden uninstall after that time.`,
    );
  if (unread || mode === "read" || ((mode === "resume" || signed) && heldUntil > 0)) {
    for (const { name } of ready)
      lines.push(
        `${name} is present and its locks have ended. Run warden uninstall to remove it once the retained storage is ready.`,
      );
    return { lines, failures, gone, removed, unread, said };
  }
  if (
    ready.length > 0 &&
    options.confirm !== undefined &&
    !(await options.confirm(ready.map(({ name, live }) => ({ name, versions: live.versions }))))
  ) {
    lines.push("Nothing was deleted.");
    return { lines, failures, gone, removed, unread, said };
  }
  for (const { name, authority, path, receipt, live } of ready) {
    try {
      if (!receipt) {
        if (!files.writeNew) throw new Error("The expired storage could not be recorded.");
        files.writeNew(path, JSON.stringify(RECEIPT.parse(live)));
      }
      const same = await inspect(aws, scope, name, authority, reads, receipt ?? live, signed);
      if (!same || same.until > now) throw new Error("The bucket changed before cleanup.");
      const input = { Bucket: name, ExpectedBucketOwner: scope.account };
      for (let offset = 0; offset < same.versions.length; offset += 1000) {
        const result = await deleteVersionBatch(aws, input, same.versions.slice(offset, offset + 1000), scope.region);
        if (result.failed || result.unknown) throw new Error("S3 could not verify every version deletion.");
      }
      const empty = await inspect(aws, scope, name, authority, reads, receipt ?? live, signed);
      if (empty?.versions.length !== 0) throw new Error("S3 could not verify an empty bucket.");
      await aws.call("s3", "DeleteBucket", input, z.unknown(), { region: scope.region });
      if (await inspect(aws, scope, name, authority, reads, receipt ?? live, signed))
        throw new Error("S3 still reports the bucket after deletion.");
      removed.push(name);
      gone.push(name);
      lines.push(`${name}: removed.`);
    } catch (error) {
      errorLine(name, error);
      break;
    }
  }
  return { lines, failures, gone, removed, unread, said };
}
