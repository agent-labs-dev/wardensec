import { listenerPolicyClient } from "../awslite/svc/listener-policy.js";
import type { Obj } from "./hands/common.js";
import { scoped } from "./hands/containment.js";
// The Defend verifier's ports over src/awslite (`aws/`). The verifier's own AWS client: the execution role's
// credentials as Lambda holds them, the state and authority buckets over the S3 gateway endpoint, STS over the
// enclave's interface endpoint (WD_STS_VPCE_DNS), the hub role's tags over IAM, and the echo group over CloudWatch
// Logs. Nothing here decides anything: each port turns one AWS answer into the shape the sweep's steps take, and every
// failure is thrown to the step that called it, which fails (Principle 7).
//
// - **Instance.** The hub's InstallId (WD_INSTALL_ID): the store's root and the wd-instance session tag.
// - **Authority.** The kernel's reader (src/authority/kernel/read.ts) is fed from the authority bucket by version and
//   from the hub read-only role's tags (the genesis and recovery commitments and A17's readback, which
//   `defendOn` reads). The verifier reads no Witness mailbox and no checkpoint: it holds no grant on the Witness
//   account, and the reader takes a null mailbox as an empty one.
// - **Health.** `assumeObserve` assumes the act role in `observe` mode with an inline session policy that denies
//   everything, so the probe proves the trust path and can do nothing with what it gets back.

import { setTimeout as delay } from "node:timers/promises";
import type { BucketFacts } from "../authority/kernel/genesis.js";
import type { Fetched, HubSource, ListedObject, ListPage, TagSource } from "../authority/kernel/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { AwsError, type Transport } from "../awslite/http.js";
import { type Environment, lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { publicBlockClient, type S3Client, s3Client } from "../awslite/s3.js";
import { autoScalingClient } from "../awslite/svc/autoscaling.js";
import {
  type CloudTrailLookupClient,
  CREATION_HISTORY_REGION,
  cloudTrailLookupClient,
  type HistoryPage,
  type HistoryQuery,
  readCreationPage,
} from "../awslite/svc/cloudtrail-lookup.js";

import { ec2Client, ecsIsolationClient, eksDefendClient } from "../awslite/svc/ec2.js";
import { type IamClient, iamClient } from "../awslite/svc/iam.js";
import { type KmsClient, kmsClient } from "../awslite/svc/kms.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { type LogsClient, logsClient } from "../awslite/svc/logs.js";
import { type SnsClient, snsClient } from "../awslite/svc/sns.js";
import { type SqsClient, sqsClient } from "../awslite/svc/sqs.js";
import { type StsClient, stsClient } from "../awslite/svc/sts.js";
import { wafv2Client } from "../awslite/svc/wafv2.js";
import { parseUnknown } from "../json/parse.js";
import { confirmTopicArn, kmsConfirmKey } from "./confirm.js";
import type { PagerTopic } from "./echo.js";
import type { FollowReads } from "./follow/step.js";
import {
  type HandClients,
  type SessionKeys,
  type TrailLookup,
  type TransportDeps,
  transportHands,
} from "./hands/transport.js";
import type { HeartbeatPut } from "./heartbeat.js";
import type { VerifierEnv } from "./inputs.js";
import type { IntakeStore } from "./intake/event-index.js";
import type { EchoLogs } from "./ledger.js";
import { CREATION_HISTORY_SESSION } from "./modes.js";
import { packedSizeOk } from "./session-policy.js";
import { type CallerHistoryRead, readCallerHistory } from "./standing/caller-history.js";
import type { IamLastUse } from "./standing/night-use.js";
import type { ActStepPorts } from "./steps-acts.js";
import { DefendStore, type StoreS3 } from "./store.js";

/** The runtime's timer, for the hands' read-back and the plan steps' retry pauses (the one edge that holds it). */
export const timerSleep = (ms: number): Promise<void> => delay(ms).then(() => undefined);

/** The hub role whose tags carry the authority commitments and A17's readback. */
export const HUB_ROLE = "Wardensec-Hub-ReadOnly";
/** The act role the health probe assumes in `observe` mode. */
export const ACT_ROLE = "Wardensec-Defend-Act";
/** An S3 object is fetched whole up to this many bytes (awslite's ceiling). */
const MAX_OBJECT_BYTES = 64 * 1024 * 1024;
/** The probe's session can do nothing: every action is denied by its own inline policy. */
export const DENY_EVERYTHING = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}';

/** The AWS clients the verifier calls with its own role. */
export interface VerifierAws {
  readonly s3: Pick<S3Client, keyof StoreS3 | "listObjects">;
  readonly sqs: Pick<SqsClient, "receiveMessage" | "deleteMessageBatch">;
  readonly sns: Pick<SnsClient, "publish">;
  readonly kms: Pick<KmsClient, "generateMac">;
  /** An IAM client signed with one assumed session's keys (an act role session, never the verifier's own). */
  readonly iamAs: TransportDeps["iam"];
  /** The other hands' clients, each signed with one assumed act session's keys, in `region`. */
  readonly ec2As: HandClients["ec2"];
  readonly asgAs: HandClients["asg"];
  readonly kubeAs?: HandClients["kube"];
  readonly entryAs?: HandClients["entry"];
  readonly bucketAs?: HandClients["bucket"];
  readonly ecsAs: NonNullable<HandClients["ecs"]>;
  readonly listenerAs: NonNullable<HandClients["listener"]>;
  readonly wafAs: (keys: SessionKeys, region: string) => ReturnType<typeof wafv2Client>;
  /** Lambda's synchronous invoke under one act session, in the function's own region (the fence writer). */
  readonly invokeAs: (
    keys: SessionKeys,
    region: string,
  ) => { invoke(fn: string, qualifier: string, payload: Readonly<Record<string, unknown>>): Promise<string> };
  /** IAM's last-use reads signed with one assumed `observe` session's keys (night watch's live use check). */
  readonly lastUseAs: (
    keys: SessionKeys,
  ) => Pick<IamClient, "getAccessKeyLastUsed" | "getRole" | "getUser" | "listInstanceProfilesForRole">;
  /** The same, for the reads planning makes under an observe session (steps-plans.ts). */
  readonly iamReadAs: (
    keys: SessionKeys,
  ) => Pick<
    IamClient,
    | "getRole"
    | "getUser"
    | "listAttachedRolePolicies"
    | "listAttachedUserPolicies"
    | "listRolePolicies"
    | "listAccessKeys"
    | "getAccessKeyLastUsed"
    | "getLoginProfile"
  >;
  /** A CloudTrail client in `region` signed with one assumed session's keys. */
  readonly trailAs: (keys: SessionKeys, region: string) => Pick<CloudTrailLookupClient, "lookupAll">;
  readonly historyTrailAs: (keys: SessionKeys) => Pick<CloudTrailLookupClient, "lookupEvents">;
  readonly historyS3: VerifierAws["s3"];
  readonly historySts: Pick<StsClient, "assumeRole">;
  readonly sts: Pick<StsClient, "assumeRole">;
  readonly iam: Pick<IamClient, "listRoleTags">;
  readonly logs: Pick<LogsClient, "putLogEvents" | "createLogStream">;
  /** The function's own region (AWS_REGION). */
  readonly region: string;
}

/** The clients over the Lambda role's credentials. `transport` is for tests; the default is HTTPS. */
export function verifierAws(env: VerifierEnv, raw: Environment, transport?: Transport): VerifierAws {
  const region = lambdaRegion(raw);
  const credentials = lambdaCredentialSource(raw);
  const base = { region, credentials, ...(transport === undefined ? {} : { transport }) };
  return Object.freeze({
    s3: s3Client(base),
    sts: stsClient({ ...base, host: env.WD_STS_VPCE_DNS }),
    iam: iamClient(base),
    logs: logsClient(base),
    sqs: sqsClient(base),
    sns: snsClient(base),
    kms: kmsClient(base),
    iamAs: (keys: SessionKeys) => iamClient({ ...base, credentials: () => keys }),
    ec2As: (keys: SessionKeys, r: string) => ec2Client({ ...base, region: r, credentials: () => keys }),
    asgAs: (keys: SessionKeys, r: string) => autoScalingClient({ ...base, region: r, credentials: () => keys }),
    kubeAs: (keys: SessionKeys, r: string, arn: string, before?: () => Promise<void>) =>
      eksDefendClient({ ...base, region: r, credentials: () => keys }).kube(arn, before),
    entryAs: (keys: SessionKeys, r: string, t: Obj) =>
      eksDefendClient({ ...base, region: r, credentials: () => keys }).accessEntry(
        String(t.cluster),
        String(t.principal_arn),
        String(t.arn),
      ),
    bucketAs: (keys: SessionKeys, r: string, t: Obj) =>
      publicBlockClient({ ...base, region: r, credentials: () => keys }, String(t.bucket), String(t.account)),
    ecsAs: (keys: SessionKeys, r: string) => ecsIsolationClient({ ...base, region: r, credentials: () => keys }),
    listenerAs: (keys: SessionKeys, r: string) => listenerPolicyClient({ ...base, region: r, credentials: () => keys }),
    wafAs: (keys: SessionKeys, r: string) => wafv2Client({ ...base, region: r, credentials: () => keys }),
    invokeAs: (keys: SessionKeys, r: string) => lambdaClient({ ...base, region: r, credentials: () => keys }),
    lastUseAs: (keys: SessionKeys) => iamClient({ ...base, credentials: () => keys }),
    iamReadAs: (keys: SessionKeys) => iamClient({ ...base, credentials: () => keys }),
    trailAs: (keys: SessionKeys, r: string) =>
      cloudTrailLookupClient({ ...base, region: r, credentials: () => keys, retryReads: false }),
    historyTrailAs: (keys: SessionKeys) =>
      cloudTrailLookupClient({ ...base, region: CREATION_HISTORY_REGION, credentials: () => keys, deadlineMs: 2_000 }),
    historyS3: s3Client({ ...base, deadlineMs: 2_000 }),
    historySts: stsClient({ ...base, host: env.WD_STS_VPCE_DNS, deadlineMs: 2_000 }),
    region,
  });
}

/** The partition every ARN the verifier builds is in: the pager topic's (the template's own). */
export function partitionOf(env: VerifierEnv): string {
  return /^arn:(aws(?:-[a-z]+)*):/.exec(env.WD_PAGER_TOPIC)?.[1] ?? "aws";
}

/** The authority bucket's facts: its name and the generation its `-gNN` suffix names; null off that shape. */
export function bucketFacts(name: string): BucketFacts | null {
  const m = /^wardensec-authority-[0-9]{12}-[a-z0-9-]{1,40}-g([0-9]{2,4})$/.exec(name);
  if (m === null) return null;
  const generation = Number(m[1]);
  return generation >= 1 ? Object.freeze({ name, generation }) : null;
}

/** The authority bucket by version, for the kernel's reader. */
export function authorityHub(s3: VerifierAws["s3"], bucket: string): HubSource {
  return {
    async listVersions(after: string | null): Promise<ListPage> {
      let marker: { keyMarker?: string; versionIdMarker?: string } = {};
      if (after !== null) {
        const parsed = parseUnknown(after);
        if (!Array.isArray(parsed) || parsed.length !== 2 || !parsed.every((v) => typeof v === "string"))
          throw new RangeError("not a listing marker");
        marker = { keyMarker: parsed[0] as string, versionIdMarker: parsed[1] as string };
      }
      const page = await s3.listObjectVersions(bucket, marker);
      const objects: ListedObject[] = page.entries.map((e) => {
        const version = e.kind === "version" ? e : null;
        return {
          key: e.key,
          version_id: e.versionId,
          lm: e.lastModified.getTime(),
          size: version?.size ?? 0,
          etag: version?.etag ?? "",
          storage_class: version?.storageClass ?? "",
          delete_marker: version === null,
        };
      });
      const next =
        page.truncated && page.nextKeyMarker !== null
          ? JSON.stringify([page.nextKeyMarker, page.nextVersionIdMarker ?? ""])
          : null;
      return { objects, next };
    },
    async getObject(key: string, version_id: string, maxBytes: number): Promise<Fetched> {
      const o = await s3.getObject(bucket, key, {
        versionId: version_id,
        maxBytes: Math.min(maxBytes, MAX_OBJECT_BYTES),
      });
      return {
        bytes: new Uint8Array(o.body),
        ...(o.objectLockMode === null && o.objectLockRetainUntil === null
          ? {}
          : {
              retention: {
                mode: o.objectLockMode,
                retain_until_ms: o.objectLockRetainUntil === null ? null : o.objectLockRetainUntil.getTime(),
              },
            }),
      };
    },
  };
}

/** The hub read-only role's tags, every page, or a throw (the reader then names the commitments unread). */
export function hubRoleTags(iam: VerifierAws["iam"]): TagSource {
  return {
    async roleTags() {
      const out: Record<string, string> = {};
      let token: string | null = null;
      for (let page = 0; page < 10; page++) {
        const p = await iam.listRoleTags(HUB_ROLE, token);
        for (const t of p.items) out[t.key] = t.value;
        if (p.next === null) return out;
        token = p.next;
      }
      throw new RangeError("tag listing did not end");
    },
  };
}

/** The echo group writer: every event accepted, or a throw. Creates the stream once if it is missing. */
export function echoLogs(logs: VerifierAws["logs"]): EchoLogs {
  return {
    async putLogEvents(group, stream, events) {
      const put = async (): Promise<void> => {
        const r = await logs.putLogEvents(group, stream, events);
        if (!r.accepted) throw new RangeError("echo events rejected");
      };
      try {
        await put();
      } catch (e) {
        if ((e as { code?: unknown })?.code !== "ResourceNotFoundException") throw e;
        await logs.createLogStream(group, stream);
        await put();
      }
    },
  };
}

/** The sweep minute as a session-name suffix: `wd-o-health-<YYYYMMDDHHMM>`, under the trust policy's `wd-*`. */
function minuteOf(ms: number): string {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}${iso.slice(14, 16)}`;
}

/**
 * The health probe's assume: the act role in `account`, mode `observe`, with every tag the trust policy requires and a
 * session that denies everything. True only when credentials came back.
 */
export function observeAssumer(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "sts" | "region">,
  now: () => number,
): (account: string) => Promise<boolean> {
  const partition = partitionOf(env);
  return async (account: string) => {
    if (!/^[0-9]{12}$/.test(account)) return false;
    const minute = minuteOf(now());
    const r = await aws.sts.assumeRole({
      roleArn: `arn:${partition}:iam::${account}:role/${ACT_ROLE}`,
      roleSessionName: `wd-o-health-${minute}`,
      sourceIdentity: "wd-defend-health",
      durationSeconds: 900,
      policy: DENY_EVERYTHING,
      tags: [
        { key: "wd-instance", value: env.WD_INSTALL_ID },
        { key: "wd-mode", value: "observe" },
        { key: "wd-action", value: "aws.iam.role.quarantine" },
        { key: "wd-act", value: `health${minute}` },
        { key: "wd-region", value: aws.region },
        { key: "wd-target", value: ACT_ROLE },
      ],
    });
    return typeof r.credentials.accessKeyId === "string" && r.credentials.accessKeyId !== "";
  };
}

const LAST_USE_POLICY = (action: string): string =>
  JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: [action], Resource: "*" }] });

/**
 * IAM's own word on a night watch target's last use (night-use.ts `IamLastUse`): iam:GetAccessKeyLastUsed for a key,
 * iam:GetRole's RoleLastUsed for a role, each through the act role in the target's account in `observe` mode, bound
 * to that target by `wd-target` (the role policy's ReadTarget statement) and to that one read by its session policy.
 * A key's user is named without a path, as AWS's CreateAccessKey response names it: a user under a path is then not
 * readable and the target holds (`use_unknown`).
 */
export function iamLastUse(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "sts" | "lastUseAs">,
  now: () => number,
): IamLastUse {
  const session = nightObserve(env, aws, now);
  return {
    async accessKey(t) {
      const keys = await session(t.account, "aws.iam.access_key.deactivate", t.user_name, "iam:GetAccessKeyLastUsed");
      const r = await aws.lastUseAs(keys).getAccessKeyLastUsed(t.key_id);
      if (r.userName !== t.user_name) return null;
      return r.lastUsedDate === null ? "never" : r.lastUsedDate.getTime();
    },
    async role(t) {
      const name = /:role\/(?:.*\/)?([^/]+)$/.exec(t.arn)?.[1];
      const path = /:role\/(.+)$/.exec(t.arn)?.[1];
      if (name === undefined || path === undefined) return null;
      const keys = await session(t.account, "aws.iam.role.quarantine", path, "iam:GetRole");
      const r = await aws.lastUseAs(keys).getRole(name);
      if (r.arn !== t.arn) return null;
      return r.lastUsedDate === null ? "never" : r.lastUsedDate.getTime();
    },
  };
}

/**
 * The user a night watch firing's minted key belongs to, as IAM names it now (firing-act.ts `KeyOwnerRead`):
 * iam:GetUser through the act role's observe session in the key's account, bound to that user by `wd-target` and to
 * that one read by its session policy. The key's act is pinned to the ARN and unique id IAM answers; a user IAM does
 * not answer for (a path, a deleted user) is not pinned, and the target holds.
 */
export function keyOwnerRead(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "sts" | "lastUseAs">,
  now: () => number,
): (account: string, user_name: string) => Promise<{ arn: string; unique_id: string } | null> {
  const session = nightObserve(env, aws, now);
  return async (account, user_name) => {
    const keys = await session(account, "aws.iam.access_key.deactivate", user_name, "iam:GetUser");
    const u = await aws.lastUseAs(keys).getUser(user_name);
    return u.userName === user_name && /^AIDA[A-Z0-9]{12,28}$/.test(u.userId)
      ? { arn: u.arn, unique_id: u.userId }
      : null;
  };
}

/**
 * One night watch (or follow clause) observe session: the act role in `account`, bound to `target` and to the one
 * `read`. The session's name and source identity say which of the two read.
 */
function nightObserve(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "sts">,
  now: () => number,
  who: "night" | "follow" | "creation-history" = "night",
) {
  const partition = partitionOf(env);
  const history = who === "creation-history";
  return async (account: string, action: string, target: string, read: string): Promise<SessionKeys> => {
    if ((history && partition !== "aws") || !/^[0-9]{12}$/.test(account) || !/^[\x21-\x7e]{1,256}$/.test(target))
      throw new RangeError("unbound");
    const minute = minuteOf(now());
    const r = await aws.sts.assumeRole({
      roleArn: `arn:${partition}:iam::${account}:role/${ACT_ROLE}`,
      roleSessionName: history ? "wd-c-creation-history" : `wd-o-${who}-${minute}`,
      sourceIdentity: `wd-defend-${who}`,
      durationSeconds: 900,
      policy: history ? HISTORY_POLICY : LAST_USE_POLICY(read),
      tags: [
        { key: "wd-instance", value: env.WD_INSTALL_ID },
        { key: "wd-mode", value: history ? CREATION_HISTORY_SESSION.mode : "observe" },
        { key: "wd-action", value: action },
        { key: "wd-act", value: history ? who : `${who}${minute}` },
        { key: "wd-region", value: history ? CREATION_HISTORY_REGION : iamRegionOf(partition) },
        { key: "wd-target", value: target },
      ],
    });
    if (history && r.packedPolicySize !== null && !packedSizeOk(r.packedPolicySize))
      throw new RangeError("history_policy");
    return r.credentials;
  };
}

const GONE_CODE = /(NoSuchEntity|NotFound)/;
/** The trust of a role a workload or a service assumes it through: a federated principal or a service principal. */
const CONSUMED_TRUST = /"(Federated|Service)"\s*:/;

/**
 * The follow clause's live reads (follow/step.ts `FollowReads`), each one IAM read through the act role in the
 * target's account in `observe` mode, bound to that target by `wd-target` and to that one read by its session policy:
 * a minted key's user (iam:GetUser), a role or user pinned by its ARN and unique id (iam:GetRole, iam:GetUser), and a
 * role's consumers (iam:ListInstanceProfilesForRole, and iam:GetRole's trust naming a federated or service principal).
 * A principal under a path is read by its path; one IAM does not answer for is gone; any other failure is unread.
 */
export function followReads(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "sts" | "lastUseAs">,
  now: () => number,
): FollowReads {
  const session = nightObserve(env, aws, now, "follow");
  const named = (arn: string) => {
    const m = /^arn:[a-z-]+:iam::([0-9]{12}):(role|user)\/((?:.*\/)?([^/]+))$/.exec(arn);
    return m === null
      ? null
      : { account: m[1] as string, kind: m[2] as "role" | "user", path: m[3] as string, name: m[4] as string };
  };
  const gone = (e: unknown): "gone" | "unread" =>
    GONE_CODE.test(String((e as { code?: unknown } | null)?.code ?? "")) ? "gone" : "unread";
  return {
    async keyOwner(account, user_name) {
      try {
        const keys = await session(account, "aws.iam.access_key.deactivate", user_name, "iam:GetUser");
        const u = await aws.lastUseAs(keys).getUser(user_name);
        return u.userName === user_name && /^AIDA[A-Z0-9]{12,28}$/.test(u.userId)
          ? { arn: u.arn, unique_id: u.userId }
          : "unread";
      } catch (e) {
        return gone(e);
      }
    },
    async principal(arn) {
      const n = named(arn);
      if (n === null) return "unread";
      try {
        if (n.kind === "role") {
          const keys = await session(n.account, "aws.iam.role.quarantine", n.path, "iam:GetRole");
          const r = await aws.lastUseAs(keys).getRole(n.name);
          if (r.arn !== arn) return "unread";
          return {
            cloud: "aws",
            account: n.account,
            region: "global",
            type: "iam.role",
            arn,
            unique_id: r.roleId,
          } as never;
        }
        const keys = await session(n.account, "aws.iam.user.quarantine", n.path, "iam:GetUser");
        const u = await aws.lastUseAs(keys).getUser(n.name);
        if (u.arn !== arn) return "unread";
        return {
          cloud: "aws",
          account: n.account,
          region: "global",
          type: "iam.user",
          arn,
          unique_id: u.userId,
        } as never;
      } catch (e) {
        return gone(e);
      }
    },
    async roleConsumers(t) {
      const n = named(String(t.arn));
      if (n === null || n.kind !== "role") return null;
      try {
        const k1 = await session(n.account, "aws.iam.role.quarantine", n.path, "iam:ListInstanceProfilesForRole");
        const profiles = await aws.lastUseAs(k1).listInstanceProfilesForRole(n.name, null);
        if (profiles.next !== null) return null;
        const k2 = await session(n.account, "aws.iam.role.quarantine", n.path, "iam:GetRole");
        const r = await aws.lastUseAs(k2).getRole(n.name);
        if (r.arn !== t.arn || r.roleId !== t.unique_id || r.assumeRolePolicyDocument === null) return null;
        // The client decodes the document IAM URL-encodes; a federated or service principal is a consumer.
        return {
          count: profiles.items.length + (CONSUMED_TRUST.test(r.assumeRolePolicyDocument) ? 1 : 0),
          profiles: profiles.items.map((profile) => profile.instanceProfileName),
          trust: r.assumeRolePolicyDocument,
        };
      } catch {
        return null;
      }
    },
  };
}

/** The ports the sweep's first steps and its health step read, over one set of clients. */
export interface CorePorts {
  readonly store: DefendStore;
  readonly hub: HubSource;
  readonly tags: TagSource;
  /** Null when WD_AUTHORITY_BUCKET is not an authority bucket's name: the fold then fails. */
  readonly bucket: BucketFacts | null;
  readonly echo: EchoLogs;
  readonly assumeObserve: (account: string) => Promise<boolean>;
}

export function corePorts(env: VerifierEnv, aws: VerifierAws, now: () => number): CorePorts {
  return Object.freeze({
    store: new DefendStore({ s3: aws.s3, bucket: env.WD_STATE_BUCKET, instance: env.WD_INSTALL_ID }),
    hub: authorityHub(aws.s3, env.WD_AUTHORITY_BUCKET),
    tags: hubRoleTags(aws.iam),
    bucket: bucketFacts(env.WD_AUTHORITY_BUCKET),
    echo: echoLogs(aws.logs),
    assumeObserve: observeAssumer(env, aws, now),
  });
}

/**
 * The heartbeat's rewrite (heartbeat.ts) in the client's only writes, both conditional: the object's ETag, then a swap
 * by it, or a first put while there is none. A lost race throws; the next sweep writes it again.
 */
export function heartbeatWriter(store: Pick<IntakeStore, "get" | "putIfAbsent" | "putIfMatch">): HeartbeatPut {
  return {
    async put(rel, body) {
      const text = body.toString("utf8");
      const held = await store.get(rel);
      const r = held === null ? await store.putIfAbsent(rel, text) : await store.putIfMatch(rel, text, held.etag);
      if (r !== "ok") throw new Error(`the heartbeat was not written: ${r}`);
    },
  };
}

/** The region IAM's calls and events are in, by partition (IAM is global; CloudTrail records it here). */
export function iamRegionOf(partition: string): string {
  return (
    ({ "aws-cn": "cn-north-1", "aws-us-gov": "us-gov-west-1" } as Record<string, string>)[partition] ?? "us-east-1"
  );
}

const HISTORY_POLICY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Action: "cloudtrail:LookupEvents",
      Resource: "*",
      Condition: { StringEquals: { "aws:RequestedRegion": CREATION_HISTORY_REGION } },
    },
  ],
});

export type HistorySessions = Map<string, { until: number; keys: SessionKeys }>;
/** Use the existing account-bound, read-only IAM event history session. */
export function callerHistoryReader(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "historySts" | "historyTrailAs">,
  now: () => number,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
): CallerHistoryRead {
  const assume = nightObserve(env, { sts: aws.historySts }, now, "creation-history");
  return async (t, trigger) => {
    const account = String((trigger.raw as { recipientAccountId: string }).recipientAccountId);
    const keys = await assume(account, CREATION_HISTORY_SESSION.id, "creation-history", "cloudtrail:LookupEvents");
    return readCallerHistory(aws.historyTrailAs(keys), t, trigger, now, wait);
  };
}

export function creationHistoryReader(
  env: VerifierEnv,
  aws: Pick<VerifierAws, "historySts" | "historyTrailAs">,
  now = Date.now,
  sessions: HistorySessions = new Map(),
): (query: HistoryQuery, token: string | null) => Promise<HistoryPage> {
  const assume = nightObserve(env, { sts: aws.historySts }, now, "creation-history");
  for (const [account, session] of sessions) if (session.until <= now()) sessions.delete(account);
  return async (query, token) => {
    try {
      let session = sessions.get(query.account);
      if (session === undefined || session.until <= now()) {
        const until = now() + 14 * 60_000;
        const keys = await assume(
          query.account,
          CREATION_HISTORY_SESSION.id,
          "creation-history",
          "cloudtrail:LookupEvents",
        );
        session = { until, keys };
        sessions.set(query.account, session);
      }
      return readCreationPage(aws.historyTrailAs(session.keys), query, token, now);
    } catch (e) {
      if (e instanceof AwsError && e.kind === "denied") return { ok: false, reason: "denied" };
      if (e instanceof AwsError && e.kind === "throttled") return { ok: false, reason: "throttled" };
      return { ok: false, reason: "unreadable page" };
    }
  };
}

/** An SNS topic as the mail code takes it. */
export function topicOf(sns: VerifierAws["sns"], arn: string): PagerTopic {
  return {
    async publish(subject, message) {
      await sns.publish(arn, message, { subject });
    },
  };
}

const LOOKUP_BOUNDS = Object.freeze({ maxPages: 20, maxItems: 1_000 });
const LOOKUP_GAP_MS = 500;
const LOOKUP_TRIES = 3;

/** CloudTrail under an assumed session, two calls a second per Region: every page, or null when unread. */
export function trailLookup(
  aws: Pick<VerifierAws, "trailAs">,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
  now: () => number = Date.now,
): TrailLookup {
  const next = new Map<string, number>();
  return async (keys, region, attribute, since) => {
    for (let n = 0; n < LOOKUP_TRIES; n++) {
      const at = Math.max(now(), next.get(region) ?? 0);
      next.set(region, at + LOOKUP_GAP_MS * 2 ** n);
      if (at > now()) await wait(at - now());
      try {
        const r = await aws.trailAs(keys, region).lookupAll({ attribute, startTime: since }, LOOKUP_BOUNDS);
        if (r.outcome === "read") return r.events;
        if (r.outcome !== "throttled") return null;
      } catch {
        return null;
      }
    }
    return null;
  };
}

/**
 * The hands' other clients over the verifier's own client factory. The share estate is the signed Defend scope's
 * accounts, the hub and its signed organization pin. No reader of the estate's egress set exists yet: a perimeter's
 * read-back throws, so its step fails rather than claim a set it never read.
 */
export function handClients(
  env: VerifierEnv,
  aws: Pick<
    VerifierAws,
    "ec2As" | "kubeAs" | "bucketAs" | "entryAs" | "asgAs" | "wafAs" | "ecsAs" | "listenerAs" | "invokeAs" | "region"
  >,
  scope: () => readonly string[],
  organization: () => string | null = () => null,
): HandClients {
  const c: HandClients = {
    ec2: aws.ec2As,
    ...(aws.kubeAs && { kube: aws.kubeAs }),
    ...(aws.entryAs && { entry: aws.entryAs }),
    ...(aws.bucketAs && { bucket: aws.bucketAs }),
    asg: aws.asgAs,
    waf: aws.wafAs,
    ecs: aws.ecsAs,
    listener: aws.listenerAs,
    invoke: (keys, fn, payload) => aws.invokeAs(keys, aws.region).invoke(fn.name, fn.qualifier, payload),
    estate: () =>
      Promise.resolve({ accounts: new Set([...scope(), env.WD_HUB_ACCOUNT]), organization_id: organization() }),
    egress: () => Promise.reject(new RangeError("egress set unread")),
  };
  return Object.freeze(c);
}

/** The act steps' ports: the hands over the verifier's own transport, the confirm key and topics. */
export function actPorts(
  env: VerifierEnv,
  aws: VerifierAws,
  core: CorePorts,
  now: () => number,
  log: ActStepPorts["log"],
  scope: () => readonly string[] = () => [],
  sleep: (ms: number) => Promise<void> = timerSleep,
  protectedIds: () => ReadonlySet<string>,
  clusters: () => readonly string[] = () => [],
  nodeGroupHash: () => string | undefined = () => undefined,
  organization?: () => string | null,
  blockAllowed?: (address: string) => boolean,
  nodeGroups?: () => Json | undefined,
): ActStepPorts {
  const partition = partitionOf(env);
  const lookup = trailLookup(aws);
  const clients = handClients(env, aws, scope, organization);
  const principals = followReads(env, aws, now);
  return Object.freeze({
    store: core.store,
    echo: core.echo,
    hands: (entries: Parameters<ActStepPorts["hands"]>[0], plans?: Parameters<ActStepPorts["hands"]>[1]) =>
      transportHands({
        assume: async (input) => {
          const r = await aws.sts.assumeRole(input);
          return { keys: r.credentials, packed: r.packedPolicySize };
        },
        iam: aws.iamAs,
        clients,
        protectedIds,
        principalId: async (arn) => {
          if (!scope().includes(arn.split(":")[4] ?? "")) return "outside";
          const t = await principals.principal(arn);
          return typeof t === "string" ? t : { id: String(t.unique_id) };
        },
        nodeGroupHash,
        nodeGroups,
        inScope: (t) =>
          scoped(t, new Set(scope()), clusters()) &&
          (t.type !== "wafv2.ipset" || blockAllowed?.(String(t.address)) === true),
        ...(plans === undefined ? {} : { plans }),
        lookup,
        entries,
        tags: { instance: env.WD_INSTALL_ID, iam_region: iamRegionOf(partition) },
        partition,
        now,
        sleep,
      }),
    confirm: {
      key: kmsConfirmKey(aws.kms, env.WD_CONFIRM_MAC_ARN),
      topic: topicOf(aws.sns, confirmTopicArn(env.WD_PAGER_TOPIC)),
    },
    pager: topicOf(aws.sns, env.WD_PAGER_TOPIC),
    hub_account_id: env.WD_HUB_ACCOUNT,
    now,
    log,
  });
}
