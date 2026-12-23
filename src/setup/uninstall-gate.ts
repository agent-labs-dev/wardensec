import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import type { Credentials } from "../awslite/sigv4.js";
import { stsClient } from "../awslite/svc/sts.js";
import { FootprintReadError, footprintReadReason, type InventoryStore } from "../footprint/read.js";
import { ProgressWriteError } from "../footprint/uninstall-progress-write.js";
import { AttemptRefusal, type FreezeReport } from "../gate/retire/freeze-attempt.js";
import type { RetireUninstallRequest } from "../gate/retire/uninstall.js";
import { type CredentialSnapshot, runtimeAwsCaller, type SdkLoader, sdkCredentials } from "../install/aws-call.js";
import { DNS_SUBDOMAIN, KUBE_KINDS, type KubeKind } from "../install/kube/address.js";
import { KUBE_UID } from "../install/kube/identity.js";
import { REMOVAL_STACK_MISMATCH, RemovalStackMismatch } from "../install/removal-stack-binding.js";
import { lambdaRetireInvoke, type RetireInvoke } from "../install/uninstall-ports.js";
import { redactString } from "../redact/log-text.js";
import type { StoreS3 } from "../verifier/store.js";
import type { SetupAws } from "./aws.js";
import { setupCredentialSource } from "./gate-client.js";
import { classifyExpiry } from "./session.js";
import type { UninstallEntryDeps } from "./uninstall-entry.js";
import {
  isInstallerUnread,
  UNINSTALL_CHART_RENDER_UNREAD,
  UNINSTALL_INSTALLER_UNREAD,
  UNINSTALL_KUBE_METADATA_UNREAD,
  UNINSTALL_UPGRADE,
  uninstallMfaAge,
} from "./uninstall-words.js";

/** The administrator's isolated session as the awslite signer takes it. */
export function uninstallCredentials(d: { credentials?: CredentialSnapshot | undefined; loader?: SdkLoader }) {
  const snapshot = d.credentials;
  return snapshot === undefined ? setupCredentialSource(d.loader) : () => Promise.resolve(sdkCredentials(snapshot));
}

const installerReads = [
  ["s3", "ListObjectVersions"],
  ["s3", "GetObject"],
  ["iam", "ListRoleTags"],
] as const;

export type RecordOperation = "plan" | "inventory" | "handoff" | "snapshot" | "undo";
type Operation = RecordOperation | "uninstall";

function sessionPolicy(
  d: Pick<UninstallEntryDeps, "account" | "partition" | "region">,
  install: string,
  operation: Operation,
  generation?: string,
) {
  const bucket = `arn:${d.partition}:s3:::wardensec-authority-${d.account}-${install}-g${generation ?? "??"}`;
  const statements = [];
  if (operation === "plan" || operation === "inventory" || operation === "undo" || operation === "uninstall")
    statements.push({
      Effect: "Allow",
      Action: "lambda:InvokeFunction",
      Resource: `arn:${d.partition}:lambda:${d.region}:${d.account}:function:wardensec-gate-retire:uninstall`,
    });
  if (operation !== "inventory" && (operation !== "plan" || generation !== undefined)) {
    const keys = [`${bucket}/r/????????????.json`];
    if (operation === "uninstall") keys.push(`${bucket}/uninstall/manifests/${"?".repeat(64)}`);
    statements.push(
      { Effect: "Allow", Action: "s3:ListBucketVersions", Resource: bucket },
      { Effect: "Allow", Action: "s3:GetObjectVersion", Resource: keys },
    );
    if (operation !== "handoff")
      statements.push({
        Effect: "Allow",
        Action: "iam:ListRoleTags",
        Resource: `arn:${d.partition}:iam::${d.account}:role/Wardensec-Hub-ReadOnly`,
      });
  }
  return JSON.stringify({ Version: "2012-10-17", Statement: statements });
}

function uninstallSession(
  d: Pick<
    UninstallEntryDeps,
    "credentials" | "loader" | "region" | "partition" | "account" | "caller" | "now" | "transport" | "mfa"
  >,
  install: string,
  operation: Operation,
  generation?: string,
): SetupAws & { credentials(): Promise<Credentials> } {
  let session: Promise<Awaited<ReturnType<typeof assume>>> | undefined;
  // The installer trust honours an IAM user's MFA sign-in only while it is younger than its window: past it, no
  // AssumeRole is sent and the refusal names the age.
  const mfaRefusal = () =>
    d.mfa === undefined ? null : uninstallMfaAge(d.mfa.startedMs, d.mfa.windowSeconds, d.now());
  async function assume() {
    if (d.mfa !== undefined && d.now() - d.mfa.startedMs >= d.mfa.windowSeconds * 1000)
      throw new Error(mfaRefusal() ?? UNINSTALL_INSTALLER_UNREAD);
    const creds = await uninstallCredentials(d)();
    const sts = stsClient({ region: d.region, credentials: () => creds, transport: d.transport });
    const sourceIdentity = (d.caller.split(/[/:]/).at(-1) ?? "").replace(/[^\w+=,.@-]/g, "").slice(0, 64);
    const request = {
      roleArn: `arn:${d.partition}:iam::${d.account}:role/Wardensec-Installer`,
      roleSessionName: `wardensec-install-uninstall-${Math.floor(d.now() / 1000)}`,
      policy: sessionPolicy(d, install, operation, generation),
    };
    // STS carries an assumed role's existing source identity forward. Only a denial permits the caller-name retry.
    const assumedRole = /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\//.test(d.caller);
    const assumed = await sts
      .assumeRole(assumedRole ? request : { ...request, sourceIdentity })
      .catch((error: unknown) => {
        if (!assumedRole || !(error instanceof AwsError) || !/^AccessDenied(?:Exception)?$/.test(error.code))
          throw error;
        return sts.assumeRole({ ...request, sourceIdentity }).catch(() => {
          throw error;
        });
      });
    return {
      credentials: assumed.credentials,
      aws: runtimeAwsCaller({
        region: d.region,
        credentials: assumed.credentials,
        allow: installerReads,
        ...(d.loader === undefined ? {} : { loader: d.loader }),
        timeoutMs: 20_000,
      }),
      expires: assumed.credentials.expiration.getTime(),
    };
  }
  async function activeSession() {
    const previous = session;
    const current = await previous;
    if ((current === undefined || current.expires - d.now() < 60_000) && session === previous) {
      session = assume().catch((e: unknown) => {
        session = undefined;
        if (isInstallerUnread(e)) throw e;
        const denied = e instanceof AwsError && /AccessDenied/.test(e.code);
        throw new Error((denied ? mfaRefusal() : null) ?? UNINSTALL_INSTALLER_UNREAD, { cause: e });
      });
    }
    const active = await session;
    if (active === undefined) throw new Error(UNINSTALL_INSTALLER_UNREAD);
    return active;
  }
  return {
    credentials: async () => (await activeSession()).credentials,
    async call(service, action, input, output, options) {
      const active = await activeSession();
      switch (`${service}:${action}`) {
        case "s3:ListObjectVersions":
          return active.aws.call("s3", "ListObjectVersions", input, output, options);
        case "s3:GetObject":
          return active.aws.call("s3", "GetObject", input, output, options);
        case "iam:ListRoleTags":
          return active.aws.call("iam", "ListRoleTags", input, output, options);
        default:
          throw new Error("the installer read session cannot make this call");
      }
    },
  };
}

export class UninstallUpgrade extends Error {
  constructor(cause?: unknown) {
    super(UNINSTALL_UPGRADE, { cause });
  }
}
export class UninstallGateUnread extends Error {
  constructor(
    message: string,
    readonly request?: RetireUninstallRequest,
    cause?: unknown,
  ) {
    super(message, { cause });
  }
}

export function stateReadFault(failure: unknown, partition: string, bucket: string, fallback: string): string {
  const error: unknown = failure instanceof FootprintReadError ? failure.cause : failure;
  if (error instanceof UninstallUpgrade || isInstallerUnread(error)) return error.message;
  const request = error instanceof UninstallGateUnread ? error.request : undefined;
  const arn = `arn:${partition}:s3:::${bucket}`;
  const quoted = (value: string) => JSON.stringify(redactString(value.slice(0, 2048)).slice(0, 400));
  switch (request?.op) {
    case "uninstall.footprint.list":
      return `s3:ListBucket on ${quoted(arn)} (prefix ${quoted(request.prefix)}): could not be verified.`;
    case "uninstall.footprint.get":
      return `s3:GetObject on ${quoted(`${arn}/${request.key}`)}: could not be verified.`;
    case "uninstall.holds.list":
      return `s3:ListBucketVersions on ${quoted(arn)} (prefix ${quoted(request.prefix)}): could not be verified.`;
    case "uninstall.holds.get":
      return `s3:GetObjectVersion on ${quoted(`${arn}/${request.key}`)} (version ${quoted(request.version)}): could not be verified.`;
    default:
      return fallback;
  }
}

const envelope = z.object({ ok: z.literal(true), data: z.unknown() });
const refusal = z.object({
  ok: z.literal(false),
  code: z.string(),
  detail: z.unknown().optional(),
  storeCode: z
    .string()
    .regex(/^[A-Za-z][A-Za-z0-9._]{0,63}$/)
    .optional(),
});
const listed = z.object({ keys: z.array(z.string()), next: z.string().nullable() });
const chunk = z.object({
  bytes: z.string(),
  etag: z.string(),
  total: z
    .number()
    .int()
    .nonnegative()
    .max(8 * 1024 * 1024),
});
const version = z.object({
  key: z.string(),
  versionId: z.string(),
  isLatest: z.boolean(),
  lastModified: z.coerce.date(),
});
const versionPage = z.object({
  versions: z.array(
    z.discriminatedUnion("kind", [
      version.extend({ kind: z.literal("version"), etag: z.string(), size: z.number(), storageClass: z.string() }),
      version.extend({ kind: z.literal("delete_marker") }),
    ]),
  ),
  keyMarker: z.string().nullable(),
  versionMarker: z.string().nullable(),
});
const chartSnapshot = z
  .object({
    cluster: z.string().max(256),
    release: z.string().regex(/^[a-f0-9]{64}$/),
    objects: z
      .array(
        z
          .object({
            apiVersion: z.string(),
            kind: z.string(),
            namespace: z.literal("wardensec").nullable(),
            name: z.string().regex(DNS_SUBDOMAIN),
            uid: z.string().regex(KUBE_UID).nullable(),
          })
          .strict()
          .refine((ref) => {
            if (!Object.hasOwn(KUBE_KINDS, ref.kind)) return false;
            const kind = KUBE_KINDS[ref.kind as KubeKind];
            return ref.apiVersion === kind.apiVersion && kind.namespaced === (ref.namespace !== null);
          }),
      )
      .min(1)
      .max(512),
  })
  .strict();

const hold = z.object({ bytes: z.string(), etag: z.string().nullable() });

export function uninstallGate(
  d: Parameters<typeof uninstallSession>[0],
  install: string,
  operation: Operation,
  authorityBucket?: string,
) {
  const generation = authorityBucket?.match(/^wardensec-authority-([0-9]{12})-([a-z2-7]{8})-g([0-9]{2})$/);
  const exact = generation && generation[1] === d.account && generation[2] === install ? generation[3] : undefined;
  const authority = uninstallSession(d, install, operation, exact);
  const invoke = lambdaRetireInvoke({ region: d.region, credentials: authority.credentials, transport: d.transport });
  let attempt: { id: string; removal: string; token?: string } | undefined;
  let confirmation: { at: number; count: number } | undefined;
  async function ask<T>(req: RetireUninstallRequest, schema: z.ZodType<T>): Promise<T> {
    let raw: unknown;
    try {
      raw = await invoke(
        attempt && !("decommission" in req) ? { ...req, session: { id: attempt.id, removal: attempt.removal } } : req,
      );
    } catch (e) {
      if (isInstallerUnread(e)) throw e;
      // A 403 that says the session is over is not an install without this operation.
      if (e instanceof AwsError && (e.status === 404 || e.status === 403) && classifyExpiry(e) !== "expired")
        throw new UninstallUpgrade(e);
      throw new UninstallGateUnread(
        req.op,
        req.op === "uninstall.attempt.report" ? undefined : req,
        req.op === "uninstall.attempt.report" ? undefined : e,
      );
    }
    const result = envelope.safeParse(raw);
    if (result.success) {
      const data = schema.safeParse(result.data.data);
      if (data.success) return data.data;
      throw new UninstallGateUnread(req.op, req.op === "uninstall.attempt.report" ? undefined : req);
    }
    const failure = refusal.safeParse(raw);
    if (failure.success && failure.data.code === REMOVAL_STACK_MISMATCH) {
      const detail = failure.data.detail;
      const sentence =
        typeof detail === "string"
          ? detail.match(/^([a-zA-Z0-9 ,.:-]{1,185}), so run `warden uninstall --wait` to preview again[.]$/)?.[1]
          : undefined;
      throw new RemovalStackMismatch(sentence ?? "The live stack digest differs from the signed digest");
    }
    if (
      failure.success &&
      ["RETIRE_ATTEMPT_LIVE", "RETIRE_ATTEMPT_REPLACED", "RETIRE_WRITER_UNVERIFIED"].includes(failure.data.code)
    ) {
      const detail = z.object({ detail: z.string().max(220) }).safeParse(raw);
      if (
        detail.success &&
        /^(?:A removal attempt started at [0-9TZ.:-]+ and is still running|This attempt was replaced by another session at [0-9TZ.:-]+|Could not confirm [A-Za-z '-]+, so run warden uninstall to resume)\.$/.test(
          detail.data.detail,
        )
      )
        throw new AttemptRefusal(failure.data.code as AttemptRefusal["code"], detail.data.detail);
    }
    if (
      (operation === "inventory" || operation === "plan") &&
      (req.op === "uninstall.footprint.list" || req.op === "uninstall.footprint.get") &&
      failure.success &&
      failure.data.storeCode !== undefined
    ) {
      const action = req.op === "uninstall.footprint.list" ? "s3:ListBucket" : "s3:GetObject";
      throw new FootprintReadError(
        `${action} for the install inventory failed (${redactString(failure.data.storeCode)}). Open Install › Footprint to check whether the console can read it.`,
      );
    }
    if (req.op === "uninstall.kubernetes" && failure.success) {
      if (failure.data.code === "RETIRE_KUBE_RENDER_UNREAD")
        throw new UninstallGateUnread(UNINSTALL_CHART_RENDER_UNREAD);
      if (failure.data.code === "RETIRE_KUBE_METADATA_UNREAD")
        throw new UninstallGateUnread(UNINSTALL_KUBE_METADATA_UNREAD);
    }
    if (
      failure.success &&
      ["RETIRE_REQUEST_INVALID", "RETIRE_FOLD_DEGRADED", "RETIRE_UNINSTALL_UPGRADE"].includes(failure.data.code)
    )
      throw new UninstallUpgrade();
    if (req.op === "uninstall.progress" && failure.success) {
      const { code, storeCode } = failure.data;
      if (
        code === "RETIRE_PROOF_CONFLICT" ||
        code === "RETIRE_PROGRESS_REGRESSION" ||
        code === "RETIRE_PROGRESS_UNCHECKED" ||
        (code === "RETIRE_PROGRESS_WRITE_FAILED" && storeCode)
      )
        throw new ProgressWriteError(code, storeCode);
    }
    throw new UninstallGateUnread(req.op, req.op === "uninstall.attempt.report" ? undefined : req);
  }

  async function inventoryRead<T>(req: RetireUninstallRequest, schema: z.ZodType<T>): Promise<T> {
    try {
      return await ask(req, schema);
    } catch (e) {
      if ((operation !== "inventory" && operation !== "plan") || e instanceof FootprintReadError) throw e;
      if (isInstallerUnread(e)) {
        throw new FootprintReadError(
          `sts:AssumeRole for Wardensec-Installer failed (${footprintReadReason(e.cause)}). Sign in as a principal trusted by that role and retry.`,
        );
      }
      if ((e instanceof UninstallUpgrade || e instanceof UninstallGateUnread) && e.cause !== undefined) {
        const reason = footprintReadReason(e.cause);
        throw new FootprintReadError(
          `lambda:InvokeFunction for the install inventory failed (${reason}). Check access to the install service and retry.`,
        );
      }
      if (e instanceof UninstallUpgrade)
        throw new FootprintReadError(
          "The install service does not support this inventory read. Check the installed release.",
        );
      throw new FootprintReadError(
        `${stateReadFault(e, d.partition, `wardensec-state-${d.account}-${install}`, "The install service did not return a valid inventory response.")} Open Install › Footprint to check whether the console can read it.`,
      );
    }
  }

  const inventory: InventoryStore = {
    baseInventoryOnly: true,
    prefix: `wardensec/${install}`,
    async listKeys(prefix, opts) {
      const keys: string[] = [];
      let next: string | undefined;
      for (let n = 0; n < (opts?.maxPages ?? 1); n++) {
        const page = await inventoryRead({ op: "uninstall.footprint.list", install, prefix, next }, listed);
        keys.push(...page.keys);
        if (page.next === null) return { keys, complete: true };
        if (page.next === next) return { keys, complete: false };
        next = page.next;
      }
      return { keys, complete: false };
    },
    async getBytes(key, maxBytes = 8 * 1024 * 1024) {
      const parts: Buffer[] = [];
      let offset = 0;
      let etag: string | undefined;
      for (let n = 0; n < 4; n++) {
        const p = await inventoryRead({ op: "uninstall.footprint.get", install, key, offset, etag }, chunk);
        if (p.total > maxBytes) return null;
        const bytes = Buffer.from(p.bytes, "base64");
        if ((etag !== undefined && p.etag !== etag) || offset + bytes.length > p.total) return null;
        etag = p.etag;
        parts.push(bytes);
        offset += bytes.length;
        if (offset === p.total) return Buffer.concat(parts);
      }
      return null;
    },
  };

  const bucket = `wardensec-state-${d.account}-${install}`;
  async function page(name: string, prefix: string | null, keyMarker?: string, versionMarker?: string) {
    if (name !== bucket || prefix === null) throw new UninstallGateUnread("holds");
    return await ask({ op: "uninstall.holds.list", install, prefix, keyMarker, versionMarker }, versionPage);
  }
  const all: StoreS3["listAllVersions"] = async (name, prefix, limits) => {
    const versions: Awaited<ReturnType<typeof page>>["versions"] = [];
    let keyMarker: string | undefined;
    let versionMarker: string | undefined;
    for (let n = 0; n < limits.maxPages; n++) {
      const read = await page(name, prefix, keyMarker, versionMarker);
      versions.push(...read.versions);
      if (versions.length > limits.maxEntries) break;
      if (read.keyMarker === null && read.versionMarker === null) return versions;
      if (
        read.keyMarker === null ||
        read.versionMarker === null ||
        (read.keyMarker === keyMarker && read.versionMarker === versionMarker)
      )
        break;
      keyMarker = read.keyMarker;
      versionMarker = read.versionMarker;
    }
    throw new UninstallGateUnread("holds");
  };
  const readOnly = () => Promise.reject(new UninstallGateUnread("holds"));
  const holds: StoreS3 = {
    async listObjectVersions(name, opts) {
      return { entries: (await page(name, opts?.prefix ?? null)).versions };
    },
    listAllVersions: all,
    async versionsOfKey(name, key, limits = { maxPages: 2, maxEntries: 1000 }) {
      return (await all(name, key, limits)).filter((v) => v.key === key);
    },
    async getObject(name, key, opts) {
      if (name !== bucket || opts?.versionId === undefined) throw new UninstallGateUnread("holds");
      const p = await ask({ op: "uninstall.holds.get", install, key, version: opts.versionId }, hold);
      const body = Buffer.from(p.bytes, "base64");
      if (opts.maxBytes !== undefined && body.length > opts.maxBytes) throw new UninstallGateUnread("holds");
      return { body, etag: p.etag };
    },
    putObjectIfAbsent: readOnly,
    putObjectIfMatch: readOnly,
  };

  return {
    inventory,
    preview: (targets: string, release: string) =>
      ask({ op: "uninstall.preview", install, targets, release }, z.null()),
    refreshPreview: (targets: string, release: string) =>
      ask(
        { op: "uninstall.preview", install, targets, release, refresh: true },
        z.object({ expires: z.number().int().positive().max(8_640_000_000_000_000) }).strict(),
      ),
    kubernetes: () => ask({ op: "uninstall.kubernetes", install }, chartSnapshot),
    authority,
    retire: (request: Parameters<RetireInvoke>[0]) =>
      invoke({ ...request, ...(attempt ? { attempt: attempt.id } : {}) }),
    async startAttempt(decommission: string) {
      const reply = await ask(
        { op: "uninstall.attempt.start", install, decommission },
        z.object({
          id: z.string().regex(/^[0-9a-f]{32}$/),
          token: z.string().regex(/^[0-9a-f]{64}$/),
          started: z.number(),
          count: z.number().int().positive(),
        }),
      );
      attempt = { id: reply.id, removal: decommission, token: reply.token };
    },
    async reportAttempt(decommission: string, report: FreezeReport | null) {
      if (!attempt?.token) throw new Error("Missing live removal attempt.");
      const { id, token } = attempt;
      if (report === null) attempt = { id, removal: decommission };
      const reply = await ask(
        { op: "uninstall.attempt.report", install, decommission, attempt: id, token, report },
        z.object({ at: z.number(), count: z.number().int().positive() }),
      );
      if (report) confirmation = reply;
      return { ...reply, id };
    },
    confirmation: () => confirmation,
    hasAttempt: () => Boolean(attempt?.token),
    holds,
    async writeProgress(decommission: string, key: string, json: string, begin?: true) {
      return await ask(
        {
          op: "uninstall.progress",
          install,
          decommission,
          key,
          json,
          ...(attempt ? { attempt: attempt.id } : {}),
          ...(begin ? { begin } : {}),
        },
        z.union([
          z.string().regex(/^[!-~]{1,1024}$/),
          z.object({ progress: z.unknown(), version: z.string().regex(/^[!-~]{1,1024}$/) }),
        ]),
      );
    },
    receiptPlan: () =>
      ask(
        { op: "uninstall.receipts.list", install },
        z.object({ count: z.number().int().min(0).max(50000), digest: z.string().regex(/^[a-f0-9]{64}$/) }),
      ),
    async drainReceipts(decommission: string, receipts: string) {
      await ask(
        { op: "uninstall.receipts", install, decommission, receipts, ...(attempt ? { attempt: attempt.id } : {}) },
        z.null(),
      );
    },
    spoolLocked: () => ask({ op: "uninstall.spool-lock", install }, z.boolean()),
    stopUnsigned: (hub: string | null, receipts: string | null) =>
      ask({ op: "uninstall.stop", install, hub, receipts }, z.enum(["stopped", "genesis"])),
  };
}
