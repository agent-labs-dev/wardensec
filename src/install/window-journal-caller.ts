import { z } from "zod";
import { AwsCallError, type AwsCaller, isTransient } from "./aws-call.js";
import { readStack } from "./context.js";
import { APPLIER_STACK, STACK_NAMES } from "./contract.js";
import {
  type FuseLockStore,
  FuseLockStoreAbsent,
  fuseLockKey,
  SERIAL_DEPLOY_ROLE_NAME,
  WindowDiagnostic,
  WindowJournalHold,
  type WindowPort,
} from "./deploy-window.js";
import { journalWindowPort } from "./journal-window-port.js";
import {
  type SerialEstate,
  serialAdmissionVersion,
  serialEstateDigest,
  serialPhysicalRole,
  serialRoleArn,
  serialRoleIntent,
} from "./serial-window-authority.js";
import { closeActiveJournal } from "./window-close-writer.js";
import {
  CloseWindowJournalFound,
  closeWindowBlobs,
  closeWindowJournal,
  type SerialHead,
  serialWindowJournal,
  steadyRead,
  steadyWrite,
  storePause,
  WINDOW_JOURNAL_KEY,
  type WindowJournalStore,
  windowJournal,
} from "./window-journal.js";

const identity = z.object({ ETag: z.string(), VersionId: z.string() });
const contents = (maxBytes: number) =>
  identity.extend({
    LastModified: z.date().optional(),
    ContentLength: z.number().int().min(1).max(maxBytes),
    Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(
      (v) => v !== null && typeof v === "object" && typeof Reflect.get(v, "transformToByteArray") === "function",
    ),
  });

function s3CasStore(aws: AwsCaller, account: string, region: string, withServerDate = false): WindowJournalStore {
  const opts = { region, singleAttempt: true };
  const owner = { ExpectedBucketOwner: account };
  const transient = (error: unknown) =>
    error instanceof AwsCallError && error.service === "s3" && isTransient(error.code, error.httpStatus);
  async function putOnce(
    Bucket: string,
    Key: string,
    Body: Uint8Array,
    condition: { IfMatch: string } | { IfNoneMatch: "*" },
  ) {
    try {
      const result = await aws.call("s3", "PutObject", { Bucket, Key, Body, ...owner, ...condition }, identity, opts);
      return { ok: true as const, etag: result.ETag, versionId: result.VersionId };
    } catch (error) {
      if (
        error instanceof AwsCallError &&
        ((error.code === "PreconditionFailed" && error.httpStatus === 412) ||
          (error.code === "ConditionalRequestConflict" && error.httpStatus === 409))
      )
        return { ok: false as const };
      throw error;
    }
  }
  const store: WindowJournalStore = {
    retryableRead: transient,
    pause: storePause,
    async getObject(Bucket, Key, { versionId, maxBytes }) {
      try {
        let date: unknown;
        const result = await aws.call(
          "s3",
          "GetObject",
          { Bucket, Key, ...owner, ...(versionId === undefined ? {} : { VersionId: versionId }) },
          contents(maxBytes),
          {
            ...opts,
            ...(withServerDate && Key === WINDOW_JOURNAL_KEY
              ? {
                  timeoutMs: 4500,
                  s3ResponseDate: (value: unknown) => {
                    date = value;
                  },
                }
              : {}),
          },
        );
        const body = Buffer.from(await result.Body.transformToByteArray());
        if (body.length !== result.ContentLength) throw new WindowDiagnostic("The window journal read was incomplete.");
        return {
          body,
          lastModified: result.LastModified ?? null,
          versionId: result.VersionId,
          etag: result.ETag,
          date,
        };
      } catch (error) {
        if (error instanceof AwsCallError && error.httpStatus === 404 && error.code === "NoSuchKey") return null;
        throw error;
      }
    },
    putObjectIfAbsent: (bucket, key, bytes) => put(bucket, key, bytes, { IfNoneMatch: "*" }),
    putObjectIfMatch: (bucket, key, bytes, etag) => put(bucket, key, bytes, { IfMatch: etag }),
  };
  const put = (bucket: string, key: string, bytes: Uint8Array, condition: Parameters<typeof putOnce>[3]) =>
    steadyWrite(store, { bucket, key, bytes }, transient, () => putOnce(bucket, key, bytes, condition));
  return store;
}

export function callerWindowJournal(aws: AwsCaller, account: string, install: string, region: string) {
  return windowJournal(s3CasStore(aws, account, region), `wardensec-release-${account}-${install}`);
}

/** The verified-generation caller opens the same versioned object with the strict serial reader. */
export function callerSerialWindowJournal(aws: AwsCaller, account: string, install: string, region: string) {
  return serialWindowJournal(s3CasStore(aws, account, region, true), `wardensec-release-${account}-${install}`);
}

export function callerCloseWindowJournal(aws: AwsCaller, account: string, install: string, region: string) {
  const bucket = `wardensec-release-${account}-${install}`;
  const store = s3CasStore(aws, account, region, true);
  return { journal: closeWindowJournal(store, bucket), blobs: closeWindowBlobs(store, bucket) };
}

function administratorRole<T>(aws: AwsCaller, name: string, output: z.ZodType<T>) {
  return aws.call("iam", "GetRole", { RoleName: name }, output);
}

const roleFacts = z.object({
  Role: z.object({
    RoleName: z.literal(SERIAL_DEPLOY_ROLE_NAME),
    RoleId: z.string().regex(/^AROA[A-Z0-9]{8,124}$/),
    Arn: z.string(),
    Path: z.literal("/"),
  }),
});

export async function readSerialRoleIdentity(aws: AwsCaller, account: string, partition: string) {
  const { Role } = await administratorRole(aws, SERIAL_DEPLOY_ROLE_NAME, roleFacts);
  if (Role.Arn !== serialRoleArn(account, partition))
    throw new WindowJournalHold("The deploy role does not belong to the verified account.");
  return { roleArn: Role.Arn, roleId: Role.RoleId };
}

export async function readSerialRoleDigest(aws: AwsCaller, account: string, partition: string) {
  const role = await readSerialRoleIdentity(aws, account, partition);
  return serialPhysicalRole(role.roleArn, role.roleId);
}

/** Re-read the original admission by its immutable version and compare the live physical role to the current head. */
export async function readSerialWindowEstate(aws: AwsCaller, scope: SerialEstate) {
  const base = await readStack(aws, STACK_NAMES.base, scope.region, { conclusive: true });
  if (!base) return null;
  const version = serialAdmissionVersion(base, scope);
  if (version === null) return null;
  const initialJournal = callerSerialWindowJournal(aws, scope.account, scope.install, scope.region);
  const close = callerCloseWindowJournal(aws, scope.account, scope.install, scope.region);
  const compatible = await initialJournal.read().then(
    () => null,
    (error: unknown) => {
      if (!(error instanceof CloseWindowJournalFound)) throw error;
      return closeActiveJournal(close, false, base.id);
    },
  );
  const journal = compatible ?? initialJournal;
  type Bound = { readonly state: Pick<SerialHead["state"], "scope" | "role" | "initialVersion"> };
  /** `role`: the physical role a caller is reading for this same check, so it is read once. */
  const verify = async (head: Bound, role = readSerialRoleIdentity(aws, scope.account, scope.partition)) => {
    const [live, initial, physical] = await Promise.all([
      readStack(aws, STACK_NAMES.base, scope.region, { conclusive: true }),
      initialJournal.readVersion(version),
      role,
    ]);
    if (!live || live.id !== base.id || serialAdmissionVersion(live, scope) !== version)
      throw new WindowJournalHold("The deploy role's base stack or initial journal version changed.");
    if (
      !initial ||
      initial.state.previous !== null ||
      initial.state.phase !== "admitted" ||
      initial.state.scope !== serialEstateDigest(scope) ||
      initial.state.role !== serialRoleIntent(scope) ||
      head.state.scope !== initial.state.scope ||
      (compatible && head.state.initialVersion !== version) ||
      head.state.role !== serialPhysicalRole(physical.roleArn, physical.roleId)
    )
      throw new WindowJournalHold("The deploy journal does not verify this physical role's admission.");
  };
  return {
    base,
    journal,
    verify(head: Bound, role?: ReturnType<typeof readSerialRoleIdentity>) {
      return verify(head, role);
    },
    close: compatible
      ? { ...close, readRole: () => readSerialRoleIdentity(aws, scope.account, scope.partition), scope }
      : null,
  };
}

const absentRole = (error: unknown) =>
  error instanceof AwsCallError &&
  (error.code === "NoSuchEntity" || error.code === "NoSuchEntityException") &&
  error.httpStatus === 404;

/**
 * Whether the account holds no fuse writer but this administrator: wardensec-applier (which makes DeploymentArtifacts,
 * the lock's bucket, and Wardensec-Applier-Fuse), wardensec-gate and Wardensec-Applier-Fuse each read back absent. A
 * stack is absent only as CloudFormation's "does not exist" (an exact read); a present stack or role is false; a
 * failed or incomplete read throws, naming that read. Either way the caller stops.
 */
async function noOtherFuseWriter(aws: AwsCaller, region: string): Promise<boolean> {
  const unread = (call: string, error: unknown) =>
    new WindowDiagnostic(
      `The fuse lock's bucket does not exist, and ${call} did not read back (${error instanceof AwsCallError ? error.code : "an unexpected answer"}).`,
    );
  const stackAbsent = async (name: string) => {
    try {
      return (await readStack(aws, name, region, { conclusive: true })) === null;
    } catch (error) {
      throw unread(`cloudformation:DescribeStacks ${name}`, error);
    }
  };
  const roleAbsent = async () => {
    try {
      await administratorRole(aws, "Wardensec-Applier-Fuse", z.object({}).passthrough());
      return false;
    } catch (error) {
      if (absentRole(error)) return true;
      throw unread("iam:GetRole Wardensec-Applier-Fuse", error);
    }
  };
  return (await stackAbsent(APPLIER_STACK)) && (await stackAbsent(STACK_NAMES.gate)) && roleAbsent();
}

/**
 * Administrator-side S3 ETag CAS lock store on the install's DeploymentArtifacts bucket (`fuse-lock/<hosting>.json`).
 * A fresh A02 opens its first window before wardensec-applier makes that bucket: S3 answers NoSuchBucket, and only
 * when no other fuse writer can exist does the store say so (FuseLockStoreAbsent); otherwise the S3 error stands.
 */
export function callerFuseLock(aws: AwsCaller, account: string, install: string, region: string): FuseLockStore {
  const bucket = `wardensec-templates-${account}-${region}-${install}`;
  const store = s3CasStore(aws, account, region);
  const enc = new TextEncoder();
  const read = async (hosting: "eks" | "ecs") => {
    try {
      return await steadyRead(store, () => store.getObject(bucket, fuseLockKey(hosting), { maxBytes: 4096 }));
    } catch (error) {
      if (error instanceof AwsCallError && error.httpStatus === 404 && error.code === "NoSuchBucket") {
        if (await noOtherFuseWriter(aws, region)) throw new FuseLockStoreAbsent();
      }
      throw error;
    }
  };
  return {
    async get(hosting) {
      const got = await read(hosting);
      if (got === null) return null;
      if (got.etag === null) throw new WindowDiagnostic("The fuse lock returned no ETag.");
      return { body: got.body.toString("utf8"), etag: got.etag };
    },
    async putIfAbsent(hosting, body) {
      const res = await store.putObjectIfAbsent(bucket, fuseLockKey(hosting), enc.encode(body));
      return res.ok ? { ok: true, etag: res.etag } : { ok: false };
    },
    async putIfMatch(hosting, body, etag) {
      const res = await store.putObjectIfMatch(bucket, fuseLockKey(hosting), enc.encode(body), etag);
      return res.ok ? { ok: true, etag: res.etag } : { ok: false };
    },
  };
}

async function resolveBaseInstallId(aws: AwsCaller, account: string, partition: string, region: string) {
  const row = z.object({
    StackName: z.literal("wardensec-base"),
    StackId: z.string(),
    Parameters: z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() })),
  });
  const result = await aws.call(
    "cloudformation",
    "DescribeStacks",
    { StackName: "wardensec-base" },
    z.object({ Stacks: z.tuple([row]), NextToken: z.never().optional() }),
    { region },
  );
  const base = result.Stacks[0];
  const ids = base.Parameters.filter((p) => p.ParameterKey === "InstallId");
  if (
    !base.StackId.startsWith(`arn:${partition}:cloudformation:${region}:${account}:stack/wardensec-base/`) ||
    ids.length !== 1 ||
    !ids[0]
  )
    throw new WindowDiagnostic("The install identity for the deploy window is unread.");
  return ids[0].ParameterValue;
}

/** Lazy administrator S3 ETag CAS fuse lock resolved from wardensec-base's InstallId. */
export function lazyCallerFuseLock(aws: AwsCaller, account: string, partition: string, region: string): FuseLockStore {
  let held: Promise<FuseLockStore> | undefined;
  const lock = () =>
    (held ??= resolveBaseInstallId(aws, account, partition, region).then((id) =>
      callerFuseLock(aws, account, id, region),
    ));
  return {
    get: async (h) => (await lock()).get(h),
    putIfAbsent: async (h, b) => (await lock()).putIfAbsent(h, b),
    putIfMatch: async (h, b, e) => (await lock()).putIfMatch(h, b, e),
  };
}

/** Normal administrator doors admit S3 only through the install's exact window-journal and fuse-lock objects. */
export function sharedAdministratorWindow(
  raw: WindowPort,
  aws: AwsCaller,
  account: string,
  partition: string,
  region: string,
): WindowPort {
  let held: Promise<{ readonly port: WindowPort; readonly lock: FuseLockStore }> | undefined;
  const resolve = async () => {
    const installId = await resolveBaseInstallId(aws, account, partition, region);
    const lock = callerFuseLock(aws, account, installId, region);
    const fencedRaw: WindowPort = {
      ...raw,
      fuse: { ...raw.fuse, lock, lockNow: raw.now, lockSleep: raw.sleep },
    };
    return { port: journalWindowPort(fencedRaw, callerWindowJournal(aws, account, installId, region), true), lock };
  };
  const resolved = () => (held ??= resolve());
  const port = async () => (await resolved()).port;
  const lazyLock: FuseLockStore = {
    get: async (h) => (await resolved()).lock.get(h),
    putIfAbsent: async (h, b) => (await resolved()).lock.putIfAbsent(h, b),
    putIfMatch: async (h, b, e) => (await resolved()).lock.putIfMatch(h, b, e),
  };
  return {
    ...raw,
    fuse: { ...raw.fuse, lock: raw.fuse.lock ?? lazyLock, lockNow: raw.now, lockSleep: raw.sleep },
    confirmClosedReceipt: async (key, verify) => (await port()).confirmClosedReceipt?.(key, verify) ?? false,
    tagRole: async (tags, prepare) => (await port()).tagRole(tags, prepare),
    untagRole: async (keys, markers) => (await port()).untagRole(keys, markers),
    attachPolicy: async (arn, owner, prepare) => (await port()).attachPolicy(arn, owner, prepare),
    detachPolicy: async (arn, owner) => (await port()).detachPolicy(arn, owner),
  };
}

export { serialAdmissionVersion } from "./serial-window-authority.js";
