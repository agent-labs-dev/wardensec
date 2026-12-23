import { createHash } from "node:crypto";
import { recordKey } from "../../authority/kernel/record.js";
import { AwsError, safeErrorCode, TransportError } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import type { s3Client } from "../../awslite/s3.js";
import type { retirementS3 } from "../../awslite/s3-retirement.js";
import type { cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { decommissionRunId } from "../../footprint/uninstall-id.js";
import { progressKey, readProgress } from "../../footprint/uninstall-progress.js";
import { PROGRESS_BYTES, ProgressWriteError, saveProgress } from "../../footprint/uninstall-progress-write.js";
import { STACK_NAMES } from "../../install/contract.js";
import { RemovalWindowEnded } from "../../install/removal-evidence.js";
import { REMOVAL_STACK_MISMATCH, RemovalStackMismatch } from "../../install/removal-stack-binding.js";
import { type RemovalScope, removalArn, removalOwned } from "../../install/removal-target.js";
import { claimGenesis } from "../../notary/genesis-claim.js";
import { RetireStackAbsent } from "./aws.js";
import { AttemptRefusal, type FreezeReport, freezeAttempts } from "./freeze-attempt.js";
import { checkRetireWindow, decommissionInForce, type RetireState } from "./index.js";

const INSTALL = /^[a-z2-7]{8}$/;
const FOOTPRINT_OBJECT = /^[0-9A-HJKMNP-TV-Z]{26}\.json$/;
const HEX = /^[0-9a-f]{64}$/;
type Request =
  | { op: "uninstall.attempt.start"; decommission: string }
  | {
      op: "uninstall.attempt.report";
      decommission: string;
      attempt: string;
      token: string;
      report: FreezeReport | null;
    }
  | { op: "uninstall.preview"; targets: string; release: string; refresh?: true }
  | { op: "uninstall.kubernetes" }
  | { op: "uninstall.footprint.list"; prefix: string; next?: string }
  | { op: "uninstall.footprint.get"; key: string; offset: number; etag?: string }
  | { op: "uninstall.holds.list"; prefix: string; keyMarker?: string; versionMarker?: string }
  | { op: "uninstall.holds.get"; key: string; version: string }
  | { op: "uninstall.progress"; decommission: string; key: string; json: string; begin?: true; attempt?: string }
  | { op: "uninstall.receipts.list" }
  | { op: "uninstall.receipts"; decommission: string; receipts: string; attempt?: string }
  | { op: "uninstall.stop"; hub: string | null; receipts: string | null }
  | { op: "uninstall.spool-lock" };
export type RetireUninstallRequest = Request & { install: string; session?: { removal: string; id: string } };

const bounded = (max: number) => (x: unknown) => typeof x === "string" && x.length > 0 && x.length <= max;
const token = bounded(4096);
const objectKey = bounded(1024);
const digest = (x: unknown) => typeof x === "string" && HEX.test(x);
const optional = (f: (v: unknown) => boolean) => (x: unknown) => x === undefined || f(x);
const attemptId = (v: unknown) => typeof v === "string" && /^[0-9a-f]{32}$/.test(v);
const fields = {
  "uninstall.attempt.start": { decommission: digest },
  "uninstall.attempt.report": {
    decommission: digest,
    attempt: attemptId,
    token: digest,
    report: (v: unknown) => v === null || typeof v === "object",
  },
  "uninstall.preview": { targets: bounded(8192), release: digest, refresh: optional((v) => v === true) },
  "uninstall.kubernetes": {},
  "uninstall.footprint.list": { prefix: objectKey, next: optional(token) },
  "uninstall.footprint.get": {
    key: objectKey,
    offset: (x: unknown) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0,
    etag: optional(token),
  },
  "uninstall.holds.list": { prefix: objectKey, keyMarker: optional(objectKey), versionMarker: optional(token) },
  "uninstall.holds.get": { key: objectKey, version: token },
  "uninstall.progress": {
    decommission: digest,
    key: objectKey,
    json: bounded(1024 * 1024),
    attempt: optional(attemptId),
    begin: optional((v) => v === true),
  },
  "uninstall.receipts.list": {},
  "uninstall.receipts": { decommission: digest, receipts: digest, attempt: optional(attemptId) },
  "uninstall.stop": {
    hub: (x: unknown) => x === null || bounded(512)(x),
    receipts: (x: unknown) => x === null || digest(x),
  },
  "uninstall.spool-lock": {},
} satisfies Record<Request["op"], Record<string, (value: unknown) => boolean>>;

function readRequest(event: unknown): RetireUninstallRequest | null {
  if (typeof event !== "object" || event === null || Array.isArray(event)) return null;
  const { op, install, session, ...rest } = event as Record<string, unknown>;
  if (typeof op !== "string" || !Object.hasOwn(fields, op) || typeof install !== "string" || !INSTALL.test(install))
    return null;
  if (session !== undefined) {
    if (typeof session !== "object" || session === null || Array.isArray(session)) return null;
    const context = session as Record<string, unknown>;
    if (
      Object.keys(context).length !== 2 ||
      !digest(context.removal) ||
      !attemptId(context.id) ||
      op.startsWith("uninstall.attempt.") ||
      "decommission" in rest
    )
      return null;
  }
  const shape = fields[op as Request["op"]];
  if (
    Object.keys(rest).some((key) => !Object.hasOwn(shape, key)) ||
    Object.entries(shape).some(([key, check]) => !check(rest[key]))
  )
    return null;
  return event as RetireUninstallRequest;
}

const FOOTPRINT_MAX = 8 * 1024 * 1024;
// A base64 chunk and the rest of the response must fit Lambda's synchronous payload limit.
const CHUNK = 2 * 1024 * 1024;
export const CREATE_RECEIPTS_PREFIX = "gate/create-receipts/";
export function receiptSet(bucket: string, versions: readonly { key: string; versionId: string }[]) {
  const pairs = versions
    .map(({ key, versionId }) => {
      if (
        !/^gate\/create-receipts\/(?:(?:intent|vacancy)\/[0-9a-f]{64}|[0-9a-f]{64}\/(?:create|execute|complete|unread))\.json$/.test(
          key,
        ) ||
        !versionId ||
        versionId === "null"
      )
        throw new Error("unverified receipt version");
      return JSON.stringify([key, versionId]);
    })
    .sort();
  if (new Set(pairs).size !== pairs.length) throw new Error("duplicate receipt version");
  return createHash("sha256")
    .update(JSON.stringify([bucket, pairs]))
    .digest("hex");
}
const refused = { ok: false, code: "RETIRE_UNINSTALL_REFUSED" } as const;
const unread = { ok: false, code: "RETIRE_UNINSTALL_UNREAD" } as const;
const chartRenderUnread = { ok: false, code: "RETIRE_KUBE_RENDER_UNREAD" } as const;
const chartMetadataUnread = { ok: false, code: "RETIRE_KUBE_METADATA_UNREAD" } as const;
const upgrade = { ok: false, code: "RETIRE_UNINSTALL_UPGRADE" } as const;

export type RetireUninstallAnswer =
  | { readonly ok: true; readonly data: unknown }
  | {
      readonly ok: false;
      readonly code: "RETIRE_PROOF_CONFLICT" | "RETIRE_PROGRESS_REGRESSION" | "RETIRE_PROGRESS_UNCHECKED";
    }
  | { readonly ok: false; readonly code: "RETIRE_PROGRESS_WRITE_FAILED"; readonly storeCode: string }
  | { readonly ok: false; readonly code: typeof REMOVAL_STACK_MISMATCH; readonly detail: string }
  | { readonly ok: false; readonly code: AttemptRefusal["code"]; readonly detail: string }
  | typeof refused
  | ((typeof unread | typeof upgrade) & { readonly storeCode?: string })
  | typeof chartRenderUnread
  | typeof chartMetadataUnread;

export function uninstallOperations(d: {
  install: string;
  account: string;
  releaseBucket: string;
  s3: Pick<
    ReturnType<typeof s3Client>,
    "listObjects" | "listObjectVersions" | "listAllVersions" | "getObject" | "versionsOfKey" | "putObjectIfAbsent"
  > &
    Pick<ReturnType<typeof retirementS3>, "objectLockEnabled" | "putUninstallProgress">;
  state: () => Promise<RetireState | null>;
  now?: () => number;
  authorityForStopped: (hub: string | null) => Promise<StoppedAuthority>;
  uninstallAlias: () => boolean;
  verifyReceiptRemoval?: (approval: RetireState["decommissions"][number]) => Promise<void>;
  publishPreview?: (targets: string, release: string, refresh: boolean) => Promise<number>;
  invokeKube?: (payload: string) => Promise<string>;
  deleteReceipt: (key: string, version: string) => Promise<void>;
}) {
  const root = `wardensec/${d.install}/`;
  const state = `wardensec-state-${d.account}-${d.install}`;
  const spool = `wardensec-spool-${d.account}-${d.install}`;
  const footprint = `${root}footprint/`;
  const head = `${root}defend/head.json`;
  const ledger = `${root}defend/ledger/`;
  const holdsKey = (key: string) => key === head || (key.startsWith(ledger) && key.length > ledger.length);
  const listReceipts = () =>
    d.s3.listAllVersions(d.releaseBucket, CREATE_RECEIPTS_PREFIX, {
      maxPages: 100,
      maxEntries: 50_000,
    });
  const receipts = async (approved: string, beforeWrite?: () => void | Promise<void>) => {
    const versions = await listReceipts();
    if (receiptSet(d.releaseBucket, versions) !== approved)
      throw new Error("the receipt versions changed after approval");
    for (const v of versions) {
      await beforeWrite?.();
      await d.deleteReceipt(v.key, v.versionId);
    }
  };
  return async (event: unknown): Promise<RetireUninstallAnswer | undefined> => {
    if (!d.uninstallAlias()) return refused;
    const op = (event as { op?: unknown } | null)?.op;
    if (typeof op !== "string" || !op.startsWith("uninstall.")) return undefined;
    const r = readRequest(event);
    if (r === null && op === "uninstall.attempt.report")
      return {
        ok: false,
        code: "RETIRE_WRITER_UNVERIFIED",
        detail: "Could not confirm a valid attempt report and token, so run warden uninstall to resume.",
      };
    if (r === null || r.install !== d.install) return refused;
    try {
      if (r.session) {
        const stateNow = await d.state();
        const decision = stateNow?.decommissions.find((row) => row.body_sha256 === r.session?.removal);
        if (!stateNow || !decision || !decommissionInForce(stateNow, decision.body_sha256).ok) return refused;
        await freezeAttempts(
          d.s3,
          state,
          d.install,
          decommissionRunId(decision),
          decision.body_sha256,
          d.now ?? Date.now,
          () => checkRetireWindow(stateNow, decision.body_sha256, d.now),
        ).checkCurrent(r.session.id);
      }
      switch (r.op) {
        case "uninstall.preview": {
          if (d.publishPreview === undefined) return upgrade;
          const expires = await d.publishPreview(r.targets, r.release, r.refresh === true);
          return { ok: true, data: r.refresh ? { expires } : null };
        }
        case "uninstall.kubernetes": {
          const state = await d.state();
          if (state === null || d.invokeKube === undefined) return unread;
          const answer: unknown = JSON.parse(
            await d.invokeKube(
              JSON.stringify({
                op: "chart-identities",
                release: state.running_release_sha256,
                commitments: state.commitments,
              }),
            ),
          );
          if (typeof answer === "object" && answer !== null && "code" in answer) {
            if (answer.code === chartRenderUnread.code) return chartRenderUnread;
            if (answer.code === chartMetadataUnread.code) return chartMetadataUnread;
          }
          if (
            typeof answer !== "object" ||
            answer === null ||
            !("ok" in answer) ||
            answer.ok !== true ||
            !("data" in answer)
          )
            return unread;
          return { ok: true, data: answer.data };
        }
        case "uninstall.footprint.list": {
          if (r.prefix !== footprint) return refused;
          const page = await d.s3.listObjects(state, { prefix: footprint, continuationToken: r.next });
          return { ok: true, data: { keys: page.entries.map((e) => e.key), next: page.nextContinuationToken } };
        }
        case "uninstall.footprint.get": {
          if (
            !r.key.startsWith(footprint) ||
            !FOOTPRINT_OBJECT.test(r.key.slice(footprint.length)) ||
            r.offset >= FOOTPRINT_MAX ||
            r.offset % CHUNK !== 0 ||
            (r.offset === 0) !== (r.etag === undefined)
          )
            return refused;
          const o = await d.s3.getObject(state, r.key, { maxBytes: FOOTPRINT_MAX });
          if (o.etag === null || (r.etag !== undefined && r.etag !== o.etag) || r.offset > o.body.length) return unread;
          return {
            ok: true,
            data: {
              bytes: o.body.subarray(r.offset, r.offset + CHUNK).toString("base64"),
              etag: o.etag,
              total: o.body.length,
            },
          };
        }
        case "uninstall.holds.list": {
          if (
            (r.prefix !== ledger && !holdsKey(r.prefix)) ||
            (r.keyMarker !== undefined && !r.keyMarker.startsWith(r.prefix)) ||
            (r.keyMarker === undefined) !== (r.versionMarker === undefined)
          )
            return refused;
          const page = await d.s3.listObjectVersions(state, {
            prefix: r.prefix,
            keyMarker: r.keyMarker,
            versionIdMarker: r.versionMarker,
          });
          return {
            ok: true,
            data: {
              versions: page.entries.filter((e) => holdsKey(e.key)),
              keyMarker: page.nextKeyMarker,
              versionMarker: page.nextVersionIdMarker,
            },
          };
        }
        case "uninstall.holds.get": {
          if (!holdsKey(r.key)) return refused;
          const o = await d.s3.getObject(state, r.key, { versionId: r.version, maxBytes: 256 * 1024 });
          return { ok: true, data: { bytes: o.body.toString("base64"), etag: o.etag } };
        }
        case "uninstall.receipts.list": {
          const versions = await listReceipts();
          return { ok: true, data: { count: versions.length, digest: receiptSet(d.releaseBucket, versions) } };
        }
        case "uninstall.spool-lock":
          return { ok: true, data: await d.s3.objectLockEnabled(spool) };
        case "uninstall.stop": {
          const configured = await d.authorityForStopped(r.hub);
          const bucket =
            (typeof configured === "object" ? configured?.rolledBack : configured) ??
            `wardensec-authority-${d.account}-${d.install}-g01`;
          const hasGenesis = async () => {
            const versions = await d.s3.versionsOfKey(bucket, recordKey(0));
            if (versions.some((v) => v.kind !== "version")) throw new Error("the first position is unread");
            return versions.length > 0;
          };
          let before: boolean | null;
          try {
            before = await hasGenesis();
          } catch (e) {
            if (
              typeof configured === "string" ||
              !(e instanceof AwsError) ||
              e.status !== 404 ||
              e.code !== "NoSuchBucket"
            )
              throw e;
            before = null;
          }
          if (before) return { ok: true, data: "genesis" };
          if (before === false) {
            const claim = await claimGenesis(d.s3, bucket, "stopped");
            if (await hasGenesis()) return { ok: true, data: "genesis" };
            if (claim !== "stopped") return unread;
          }
          if (r.receipts !== null) await receipts(r.receipts);
          return { ok: true, data: "stopped" };
        }
        case "uninstall.attempt.start":
        case "uninstall.attempt.report":
        case "uninstall.progress":
        case "uninstall.receipts": {
          const s = await d.state();
          if (s === null || !decommissionInForce(s, r.decommission).ok)
            return r.op === "uninstall.attempt.report"
              ? {
                  ok: false,
                  code: "RETIRE_WRITER_UNVERIFIED",
                  detail: "Could not confirm the signed removal for this attempt, so run warden uninstall to resume.",
                }
              : refused;
          const beforeWrite = () => checkRetireWindow(s, r.decommission, d.now);
          const decision = s.decommissions.find((v) => v.body_sha256 === r.decommission);
          if (!decision) return refused;
          const attempts = freezeAttempts(
            d.s3,
            state,
            d.install,
            decommissionRunId(decision),
            r.decommission,
            d.now ?? Date.now,
            beforeWrite,
          );
          if (r.op === "uninstall.attempt.start") return { ok: true, data: await attempts.start() };
          if (r.op === "uninstall.attempt.report")
            return { ok: true, data: await attempts.report(r.attempt, r.token, r.report) };
          if (r.op === "uninstall.receipts") await attempts.require(r.attempt);
          else if (r.attempt) await attempts.checkCurrent(r.attempt);
          if (r.op === "uninstall.receipts") {
            await d.verifyReceiptRemoval?.(decision);
            await receipts(r.receipts, async () => {
              await attempts.require(r.attempt);
              beforeWrite();
            });
          } else {
            const id = decommissionRunId(decision);
            const p = readProgress(JSON.parse(r.json) as unknown);
            if (
              r.key !== progressKey(id) ||
              p?.uninstall_id !== id ||
              p.install_id !== d.install ||
              p.decommission !== "in_force" ||
              p.started_at !== new Date(decision.effective_at_ms ?? 0).toISOString().replace(/\.\d{3}Z$/, "Z")
            )
              return refused;
            const key = root + r.key;
            const bytes = Buffer.from(JSON.stringify({ ...p, evidence: "reported" }));
            if (bytes.length > PROGRESS_BYTES) return refused;
            try {
              const version = await saveProgress<string | { progress: typeof p; version: string }>(p, {
                ...(r.begin
                  ? {
                      existing: (progress: typeof p, version: string | null) => {
                        if (!version) throw new Error("missing progress version");
                        return { progress, version };
                      },
                    }
                  : {}),
                put: (condition) => {
                  beforeWrite();
                  return d.s3.putUninstallProgress(state, key, bytes, condition);
                },
                read: () => d.s3.getObject(state, key, { maxBytes: PROGRESS_BYTES }),
                lost: (e, creating) =>
                  e instanceof AwsError &&
                  (e.status === 412 || (!creating && e.status === 409 && e.code === "ConditionalRequestConflict")),
              });
              return { ok: true, data: version };
            } catch (error) {
              if (error instanceof RemovalWindowEnded) throw error;
              if (error instanceof ProgressWriteError && error.code !== "RETIRE_PROGRESS_WRITE_FAILED")
                return { ok: false, code: error.code };
              return {
                ok: false,
                code: "RETIRE_PROGRESS_WRITE_FAILED",
                storeCode:
                  error instanceof AwsError
                    ? error.code
                    : error instanceof TransportError
                      ? error.failure
                      : "Unconfirmed",
              };
            }
          }
          return { ok: true, data: null };
        }
      }
    } catch (e) {
      if (e instanceof RemovalStackMismatch) return { ok: false, code: REMOVAL_STACK_MISMATCH, detail: e.message };
      if (e instanceof AttemptRefusal) return { ok: false, code: e.code, detail: e.message };
      const result = e instanceof AwsError && e.status === 403 ? upgrade : unread;
      if ((r.op === "uninstall.footprint.list" || r.op === "uninstall.footprint.get") && e instanceof AwsError)
        return { ...result, storeCode: safeErrorCode(e.code) };
      return result;
    }
  };
}

type StoppedAuthority = string | { rolledBack: string } | null;

export async function readStoppedAuthority(
  scope: RemovalScope,
  id: string | null,
  cfn: Pick<ReturnType<typeof cloudFormationClient>, "describeStacks" | "listStackResources">,
  configuredAuthority: string,
): Promise<StoppedAuthority> {
  try {
    const { items, next } = await cfn.describeStacks(STACK_NAMES.hub, null);
    const hub = items[0];
    const outputs = hub?.outputs.filter((o) => o.key === "AuthorityBucketName") ?? [];
    const bucket = outputs[0]?.value ?? "";
    const authority = `wardensec-authority-${scope.account}-${scope.install}-g`;
    if (
      !removalArn(id ?? undefined, STACK_NAMES.hub, scope) ||
      hub?.stackName !== STACK_NAMES.hub ||
      next !== null ||
      items.length !== 1 ||
      outputs.length > 1 ||
      hub?.stackId !== id ||
      !removalOwned(
        scope,
        hub.parameters.filter((p) => p.key === "InstallId").map((p) => p.value ?? ""),
        hub.tags.filter((t) => t.key === "wardensec:install").map((t) => t.value),
      )
    )
      throw new Error("the hub or its signed-record bucket changed");
    const valid = (name: string) => name.startsWith(authority) && /^\d{2}$/.test(name.slice(authority.length));
    if (valid(bucket)) return bucket;
    if (bucket || hub.stackStatus !== "ROLLBACK_COMPLETE") throw new Error("missing authority binding");
    const rows = (
      await collectPages(
        async (t) => {
          const page = await cfn.listStackResources(hub.stackId, t);
          if (page.next === "") throw new Error("invalid rollback resource cursor");
          return page;
        },
        { maxPages: 20, maxItems: 500 },
      )
    ).filter((r) => r.logicalResourceId === "AuthorityBucket");
    const row = rows[0];
    if (rows.length !== 1 || row?.resourceType !== "AWS::S3::Bucket" || row.resourceStatus !== "DELETE_COMPLETE")
      throw new Error("authority rollback could not be proved");
    if (row.physicalResourceId === null) return configuredAuthority || null;
    if (row.physicalResourceId !== (configuredAuthority || `${authority}01`) || !valid(row.physicalResourceId))
      throw new Error("authority binding changed");
    return configuredAuthority || { rolledBack: row.physicalResourceId };
  } catch (e) {
    if (id === null && e instanceof RetireStackAbsent) return configuredAuthority || null;
    throw e;
  }
}
