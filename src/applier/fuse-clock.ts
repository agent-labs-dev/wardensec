import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { S3Client } from "../awslite/s3.js";
import type { IamClient } from "../awslite/svc/iam.js";
import {
  ensureFuse,
  extendFuseIfDue,
  FUSE_CLOCK_IAM_TIMEOUT_MS,
  FuseDamagedError,
  FuseDefaultChangedError,
  type FuseLockStore,
  type FusePort,
  FuseReadbackError,
  FuseVersionCapError,
  isValidClockMs,
  isValidFuseEpochS,
  MAX_FUSE_EPOCH_S,
  MAX_FUSE_SPAN_SECONDS,
  notAttached,
} from "../install/deploy-window-fuse.js";
import { logApplierFailure } from "./log.js";

export type FuseClockResponse =
  | { readonly ok: true; readonly deadline_s: number; readonly version_id: string; readonly drift: boolean }
  | {
      readonly ok: false;
      readonly code:
        | "FUSE_CLOCK_BAD_REQUEST"
        | "FUSE_MISSING"
        | "FUSE_DAMAGED"
        | "FUSE_VERSION_CAP"
        | "FUSE_CLOCK_FAILED";
      readonly detail: string;
    };

export interface FuseClockDeps {
  readonly iam: Pick<
    IamClient,
    "getPolicy" | "getPolicyVersion" | "createPolicyVersion" | "deletePolicyVersion" | "listPolicyVersions"
  >;
  readonly lock: FuseLockStore;
  readonly fuseArn: string;
  readonly now: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly iamTimeoutMs?: number;
}

async function withIamTimeout<T>(op: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      op,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new FuseReadbackError("An IAM call inside the fuse clock exceeded its per-attempt deadline.")),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** S3 ETag CAS lock store over `awslite` S3Client (`s3:GetObject` + conditional `s3:PutObject` only). */
export function s3FuseLockStore(
  s3: Pick<S3Client, "getObject" | "putObjectIfAbsent" | "putObjectIfMatch">,
  bucket: string,
  expectedKey: string,
): FuseLockStore {
  const keyFor = (hosting: "eks" | "ecs") => {
    const want = `fuse-lock/${hosting}.json`;
    if (expectedKey !== want) throw new FuseReadbackError("The fuse lock key does not match this hosting.");
    return expectedKey;
  };
  return {
    async get(hosting) {
      try {
        const obj = await s3.getObject(bucket, keyFor(hosting), { maxBytes: 4096 });
        if (!obj.etag) throw new FuseReadbackError("The fuse lock object returned no ETag.");
        return { body: new TextDecoder("utf-8", { fatal: true }).decode(obj.body), etag: obj.etag };
      } catch (e) {
        if (e instanceof AwsError && e.status === 404 && e.code === "NoSuchKey") return null;
        throw e;
      }
    },
    async putIfAbsent(hosting, body) {
      const res = await s3.putObjectIfAbsent(bucket, keyFor(hosting), new TextEncoder().encode(body), {
        contentType: "application/json",
      });
      return res.ok ? { ok: true, etag: res.etag } : { ok: false };
    },
    async putIfMatch(hosting, body, etag) {
      const res = await s3.putObjectIfMatch(bucket, keyFor(hosting), new TextEncoder().encode(body), etag, {
        contentType: "application/json",
      });
      return res.ok ? { ok: true, etag: res.etag } : { ok: false };
    },
  };
}

const ALLOWED_KEYS = new Set(["mode", "requiredDeadlineS"]);

/**
 * Strictly validates the deadline-only request: only `{ mode: "ensure" | "extend", requiredDeadlineS: number }`.
 * Rejects any policy document, ARN, or extraneous field so no caller can supply an IAM document.
 */
export function parseFuseClockRequest(
  raw: unknown,
): { readonly mode: "ensure" | "extend"; readonly requiredDeadlineS: number } | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== 2 || !keys.every((k) => ALLOWED_KEYS.has(k))) return null;
  const { mode, requiredDeadlineS } = obj;
  if (mode !== "ensure" && mode !== "extend") return null;
  if (typeof requiredDeadlineS !== "number" || !isValidFuseEpochS(requiredDeadlineS) || requiredDeadlineS <= 0)
    return null;
  return { mode, requiredDeadlineS };
}

/** Reads the live default fuse document and confirms version identity via GetPolicyVersion + GetPolicy. */
export async function readVerifiedDefaultFuseDocument(
  iam: Pick<IamClient, "getPolicy" | "getPolicyVersion">,
  arn: string,
): Promise<{ readonly text: string; readonly versionId: string }> {
  const before = await iam.getPolicy(arn);
  const v = await iam.getPolicyVersion(arn, before.defaultVersionId);
  if (!v.isDefaultVersion || v.versionId !== before.defaultVersionId) throw new FuseDefaultChangedError();
  const after = await iam.getPolicy(arn);
  if (after.defaultVersionId !== before.defaultVersionId) throw new FuseDefaultChangedError();
  return { text: v.document, versionId: v.versionId };
}

export async function runFuseClock(request: unknown, deps: FuseClockDeps): Promise<FuseClockResponse> {
  const parsed = parseFuseClockRequest(request);
  if (parsed === null) {
    return {
      ok: false,
      code: "FUSE_CLOCK_BAD_REQUEST",
      detail: "Request must contain only mode ('ensure' | 'extend') and integer requiredDeadlineS.",
    };
  }
  const initialNowMs = deps.now();
  if (!isValidClockMs(initialNowMs)) {
    return {
      ok: false,
      code: "FUSE_CLOCK_FAILED",
      detail: "The fuse clock observed an invalid local timestamp.",
    };
  }
  const initialNowS = Math.floor(initialNowMs / 1000);
  const initialMaxS = Math.min(MAX_FUSE_EPOCH_S, initialNowS + MAX_FUSE_SPAN_SECONDS);
  if (!isValidFuseEpochS(initialNowS) || !isValidFuseEpochS(initialMaxS)) {
    return {
      ok: false,
      code: "FUSE_CLOCK_FAILED",
      detail: "The fuse clock deadline bounds are outside representable epoch seconds.",
    };
  }
  const iamTimeoutMs = Math.min(FUSE_CLOCK_IAM_TIMEOUT_MS, Math.max(1, deps.iamTimeoutMs ?? FUSE_CLOCK_IAM_TIMEOUT_MS));
  const boundedIam: FuseClockDeps["iam"] = {
    getPolicy: (arn) => withIamTimeout(deps.iam.getPolicy(arn), iamTimeoutMs),
    getPolicyVersion: (arn, id) => withIamTimeout(deps.iam.getPolicyVersion(arn, id), iamTimeoutMs),
    createPolicyVersion: (arn, doc) => withIamTimeout(deps.iam.createPolicyVersion(arn, doc), iamTimeoutMs),
    deletePolicyVersion: (arn, id) => withIamTimeout(deps.iam.deletePolicyVersion(arn, id), iamTimeoutMs),
    listPolicyVersions: (arn, marker) => withIamTimeout(deps.iam.listPolicyVersions(arn, marker), iamTimeoutMs),
  };
  const freshNowS = (): number => {
    const ms = deps.now();
    if (!isValidClockMs(ms)) throw new FuseReadbackError("The fuse clock observed an invalid local timestamp.");
    const s = Math.floor(ms / 1000);
    if (!isValidFuseEpochS(s))
      throw new FuseReadbackError("The fuse clock deadline bounds are outside representable epoch seconds.");
    return s;
  };
  const fuse: FusePort = {
    document: (arn) => readVerifiedDefaultFuseDocument(boundedIam, arn),
    async setDocument(arn, text, beforeSend) {
      beforeSend?.();
      const created = await boundedIam.createPolicyVersion(arn, text);
      return created.versionId;
    },
    async versions(arn) {
      const items = await collectPages((token) => boundedIam.listPolicyVersions(arn, token), {
        maxPages: 10,
        maxItems: 50,
      });
      return items.map((v) => ({
        id: v.versionId,
        isDefault: v.isDefaultVersion,
        createDate: v.createDate ? v.createDate.getTime() : null,
      }));
    },
    async deleteVersion(arn, id, beforeSend) {
      beforeSend?.();
      await boundedIam.deletePolicyVersion(arn, id);
    },
    lock: deps.lock,
    lockNow: deps.now,
    ...(deps.sleep ? { lockSleep: deps.sleep } : {}),
  };
  try {
    const out =
      parsed.mode === "extend"
        ? { ...(await extendFuseIfDue({ fuse }, deps.fuseArn, parsed.requiredDeadlineS, freshNowS)), drift: false }
        : await ensureFuse({ fuse }, deps.fuseArn, parsed.requiredDeadlineS, freshNowS);
    return {
      ok: true,
      deadline_s: out.deadlineS,
      version_id: out.versionId ?? "",
      drift: "drift" in out && out.drift === true,
    };
  } catch (e) {
    if (e instanceof FuseDamagedError) {
      return {
        ok: false,
        code: e.message.includes("does not exist") ? "FUSE_MISSING" : "FUSE_DAMAGED",
        detail: e.message,
      };
    }
    if (e instanceof FuseVersionCapError) return { ok: false, code: "FUSE_VERSION_CAP", detail: e.message };
    if (e instanceof FuseReadbackError) return { ok: false, code: "FUSE_CLOCK_FAILED", detail: e.message };
    if (notAttached(e)) return { ok: false, code: "FUSE_MISSING", detail: "The deploy-window fuse policy is absent." };
    logApplierFailure("fuse", e);
    return { ok: false, code: "FUSE_CLOCK_FAILED", detail: "The fuse clock could not verify the fuse deadline." };
  }
}
