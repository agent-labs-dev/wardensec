import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { AwsError } from "../awslite/http.js";
import { runtimeAwsCaller } from "../install/aws-call.js";
import { callerWindowPort } from "../install/deploy-window-caller.js";
import {
  ensureFuse,
  FUSE_GRACE_SECONDS,
  FUSE_LOCK_TTL_MS,
  FUSE_TEMPLATE_DEADLINE_S,
  type FuseLockStore,
  type FusePort,
  fuseDocumentText,
  MAX_FUSE_EPOCH_S,
  MAX_FUSE_SPAN_SECONDS,
  parseFuseDocument,
  repairDamagedFuse,
} from "../install/deploy-window-fuse.js";
import { lineStdout } from "../obs/line.js";
import { type FuseClockDeps, parseFuseClockRequest, runFuseClock, s3FuseLockStore } from "./fuse-clock.js";

const FUSE_ARN = "arn:aws:iam::111122223333:policy/Wardensec-Deploy-Fuse";
const NOW_S = 1_900_000_000;

class FakeFuseLock implements FuseLockStore {
  private readonly objs = new Map<string, { body: string; etag: string }>();
  private seq = 0;
  puts = 0;

  get(hosting: "eks" | "ecs") {
    const hit = this.objs.get(hosting);
    return Promise.resolve(hit ? { body: hit.body, etag: hit.etag } : null);
  }
  putIfAbsent(hosting: "eks" | "ecs", body: string) {
    if (this.objs.has(hosting)) return Promise.resolve({ ok: false as const });
    const etag = `"e${++this.seq}"`;
    this.objs.set(hosting, { body, etag });
    this.puts++;
    return Promise.resolve({ ok: true as const, etag });
  }
  putIfMatch(hosting: "eks" | "ecs", body: string, etag: string) {
    const hit = this.objs.get(hosting);
    if (!hit || hit.etag !== etag) return Promise.resolve({ ok: false as const });
    const next = `"e${++this.seq}"`;
    this.objs.set(hosting, { body, etag: next });
    this.puts++;
    return Promise.resolve({ ok: true as const, etag: next });
  }
  seed(hosting: "eks" | "ecs", body: string) {
    const etag = `"e${++this.seq}"`;
    this.objs.set(hosting, { body, etag });
    return etag;
  }
}

class FakeFuseIam {
  versions: { id: string; text: string; createDate: Date }[];
  nextId = 2;
  pageSize = 5;
  flipDefaultOnce = false;
  deleteError: AwsError | null = null;
  onCreate?: () => Promise<void>;
  private getPolicyCalls = 0;
  readonly createdDocs: string[] = [];
  readonly deletedIds: string[] = [];
  readonly lock = new FakeFuseLock();

  constructor(initialText: string | null = fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S)) {
    this.versions =
      initialText === null ? [] : [{ id: "v1", text: initialText, createDate: new Date("2026-01-01T00:00:00Z") }];
  }

  deps(now = () => NOW_S * 1000, lock: FuseLockStore = this.lock): FuseClockDeps {
    const missing = () => new AwsError("iam", "GetPolicy", "client", 404, "NoSuchEntity", "req");
    return {
      fuseArn: FUSE_ARN,
      now,
      lock,
      sleep: () => Promise.resolve(),
      iam: {
        getPolicy: () => {
          if (this.versions.length === 0) return Promise.reject(missing());
          this.getPolicyCalls++;
          const def =
            this.flipDefaultOnce && this.getPolicyCalls === 2
              ? (this.versions[0]?.id ?? "v99")
              : (this.versions.at(-1)?.id ?? "v1");
          if (this.flipDefaultOnce && this.getPolicyCalls === 2) this.flipDefaultOnce = false;
          return Promise.resolve({
            policyName: "Wardensec-Deploy-Fuse",
            policyId: "ANPAFIXTUREFUSE000001",
            arn: FUSE_ARN,
            path: "/",
            defaultVersionId: def,
            attachmentCount: 0,
            permissionsBoundaryUsageCount: 0,
            isAttachable: true,
            createDate: new Date("2026-01-01T00:00:00Z"),
            updateDate: new Date("2026-01-01T00:00:00Z"),
          });
        },
        getPolicyVersion: (_arn, versionId) => {
          const v = this.versions.find((x) => x.id === versionId);
          if (!v) return Promise.reject(missing());
          return Promise.resolve({
            versionId: v.id,
            isDefaultVersion: v === this.versions.at(-1),
            document: v.text,
            createDate: v.createDate,
          });
        },
        listPolicyVersions: (_arn, token = null) => {
          if (this.versions.length === 0) return Promise.reject(missing());
          const start = token ? Number(token) : 0;
          const slice = this.versions.slice(start, start + this.pageSize);
          const end = start + slice.length;
          return Promise.resolve({
            items: slice.map((v) => ({
              versionId: v.id,
              isDefaultVersion: v === this.versions.at(-1),
              createDate: v.createDate,
            })),
            next: end < this.versions.length ? String(end) : null,
          });
        },
        createPolicyVersion: async (_arn, document) => {
          if (this.versions.length === 0) throw missing();
          if (this.versions.length >= 5)
            throw new AwsError("iam", "CreatePolicyVersion", "client", 409, "LimitExceeded", "req");
          await this.onCreate?.();
          const made = {
            id: `v${this.nextId++}`,
            text: document,
            createDate: new Date(NOW_S * 1000 + this.nextId * 1000),
          };
          this.versions.push(made);
          this.createdDocs.push(document);
          return { versionId: made.id, isDefaultVersion: true, createDate: made.createDate };
        },
        deletePolicyVersion: (_arn, versionId) => {
          if (this.deleteError !== null) return Promise.reject(this.deleteError);
          const idx = this.versions.findIndex((v) => v.id === versionId);
          if (idx < 0) return Promise.reject(missing());
          if (idx === this.versions.length - 1)
            return Promise.reject(new AwsError("iam", "DeletePolicyVersion", "client", 409, "DeleteConflict", "req"));
          this.versions.splice(idx, 1);
          this.deletedIds.push(versionId);
          return Promise.resolve({ requestId: "req" });
        },
      },
    };
  }
}

describe("a fuse clock that could not say why it failed", () => {
  it("logs the AWS code and status behind the fixed answer, never the policy or the message", async () => {
    const iam = new FakeFuseIam();
    const deps = iam.deps();
    const denied = () =>
      Promise.reject(new AwsError("iam", "GetPolicy", "denied", 403, "AccessDenied", "REQ0123456789", FUSE_ARN));
    const lines: string[] = [];
    const original = lineStdout.write;
    lineStdout.write = (line) => void lines.push(line);
    let answer: Awaited<ReturnType<typeof runFuseClock>>;
    try {
      answer = await runFuseClock(
        { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
        { ...deps, iam: { ...deps.iam, getPolicy: denied } },
      );
    } finally {
      lineStdout.write = original;
    }
    expect(answer).toEqual({
      ok: false,
      code: "FUSE_CLOCK_FAILED",
      detail: "The fuse clock could not verify the fuse deadline.",
    });
    expect(lines.map((l) => JSON.parse(l))).toEqual([
      expect.objectContaining({
        level: "error",
        component: "applier",
        msg: "applier.failed",
        fn: "fuse",
        aws_service: "iam",
        aws_code: "AccessDenied",
        http_status: 403,
      }),
    ]);
    expect(lines.join("")).not.toMatch(/arn:|111122223333|Wardensec-Deploy-Fuse/);
  });
});

describe("fuse-clock deadline-only Lambda handler", () => {
  it("rejects any caller-supplied policy document, Allow payload, ARN, or extra field", async () => {
    const allowDoc = JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
    });
    for (const bad of [
      null,
      [],
      "ensure",
      { mode: "ensure", requiredDeadlineS: NOW_S + 3600, PolicyDocument: allowDoc },
      { mode: "ensure", requiredDeadlineS: NOW_S + 3600, document: allowDoc },
      { mode: "ensure", requiredDeadlineS: NOW_S + 3600, policyArn: FUSE_ARN },
      { mode: "write", requiredDeadlineS: NOW_S + 3600 },
      { mode: "ensure", requiredDeadlineS: -1 },
      { mode: "ensure", requiredDeadlineS: 1.5 },
      { mode: "ensure" },
    ]) {
      expect(parseFuseClockRequest(bad)).toBeNull();
      const iam = new FakeFuseIam();
      const res = await runFuseClock(bad, iam.deps());
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("FUSE_CLOCK_BAD_REQUEST");
      expect(iam.createdDocs).toEqual([]);
    }
  });

  it("clamps requested deadlines to [now, now + MAX_FUSE_SPAN] and emits only the canonical Deny document", async () => {
    const iam = new FakeFuseIam();
    const res = await runFuseClock({ mode: "ensure", requiredDeadlineS: NOW_S + 365 * 86400 }, iam.deps());
    expect(res).toEqual({
      ok: true,
      deadline_s: NOW_S + MAX_FUSE_SPAN_SECONDS,
      version_id: "v2",
      drift: false,
    });
    expect(iam.createdDocs).toHaveLength(1);
    const parsed = parseFuseDocument(iam.createdDocs[0] ?? "");
    expect(parsed).toEqual({ deadlineS: NOW_S + MAX_FUSE_SPAN_SECONDS });
  });

  it("refuses a damaged fuse policy without overwriting it, and refuses a missing fuse", async () => {
    const damaged = new FakeFuseIam(
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
    );
    const r1 = await runFuseClock({ mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS }, damaged.deps());
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.code).toBe("FUSE_DAMAGED");
    expect(damaged.createdDocs).toEqual([]);

    const missing = new FakeFuseIam(null);
    const r2 = await runFuseClock({ mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS }, missing.deps());
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.code).toBe("FUSE_MISSING");
  });

  it("paginates truncated ListPolicyVersions at the 5-version cap and prunes the oldest non-default", async () => {
    const iam = new FakeFuseIam();
    // Seed 5 versions out of chronological order so oldest-by-CreateDate must be chosen from complete paginated list.
    iam.versions = [
      { id: "v4", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-04T00:00:00Z") },
      { id: "v2", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-01T00:00:00Z") },
      { id: "v3", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-03T00:00:00Z") },
      { id: "v1", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-02T00:00:00Z") },
      { id: "v5", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-05T00:00:00Z") },
    ];
    iam.nextId = 6;
    iam.pageSize = 2; // Forces 3 pages!
    const target = NOW_S + FUSE_GRACE_SECONDS;
    const res = await runFuseClock({ mode: "ensure", requiredDeadlineS: target }, iam.deps());
    expect(res).toEqual({ ok: true, deadline_s: target, version_id: "v6", drift: false });
    // Oldest non-default v2 (Jan 1) deleted first to make room, then v1 (Jan 2) and v3 (Jan 3) pruned down to keep=3.
    expect(iam.deletedIds[0]).toBe("v2");
    expect(iam.versions.length).toBeLessThanOrEqual(3);
  });

  it("retries when the default version changes between GetPolicy and GetPolicyVersion", async () => {
    const iam = new FakeFuseIam();
    iam.flipDefaultOnce = true;
    const target = NOW_S + FUSE_GRACE_SECONDS;
    const res = await runFuseClock({ mode: "ensure", requiredDeadlineS: target }, iam.deps());
    expect(res).toEqual({ ok: true, deadline_s: target, version_id: "v2", drift: false });
  });

  it("lowers an above-window deadline and reports drift: true", async () => {
    const iam = new FakeFuseIam(fuseDocumentText(NOW_S + MAX_FUSE_SPAN_SECONDS + 7200));
    const target = NOW_S + FUSE_GRACE_SECONDS;
    const res = await runFuseClock({ mode: "ensure", requiredDeadlineS: target }, iam.deps());
    expect(res).toEqual({ ok: true, deadline_s: target, version_id: "v2", drift: true });
  });

  it("R2-H1: estate-wide S3 CAS lock serializes independent clock writers and clock vs direct administrator writers", async () => {
    const iam = new FakeFuseIam();
    const sharedLock = new FakeFuseLock();
    const later = NOW_S + FUSE_GRACE_SECONDS + 600;
    const earlier = NOW_S + FUSE_GRACE_SECONDS;
    const clockTimeMs = NOW_S * 1000;
    const now = () => clockTimeMs;

    // 1. Two independent clock invocations race (different locks' holders, same S3 CAS lock); delayed earlier writer
    // cannot overwrite the later valid deadline.
    let gateRelease!: () => void;
    const gate = new Promise<void>((r) => {
      gateRelease = r;
    });
    let holdFirst = true;
    iam.onCreate = async () => {
      if (holdFirst) {
        holdFirst = false;
        await gate;
      }
    };
    const pLater = runFuseClock({ mode: "ensure", requiredDeadlineS: later }, iam.deps(now, sharedLock));
    // Yield so pLater acquires the S3 CAS lock and pauses inside createPolicyVersion.
    await new Promise((r) => setTimeout(r, 10));
    const pEarlier = runFuseClock({ mode: "ensure", requiredDeadlineS: earlier }, iam.deps(now, sharedLock));
    gateRelease();
    const [rLater, rEarlier] = await Promise.all([pLater, pEarlier]);
    expect(rLater.ok).toBe(true);
    expect(rEarlier.ok).toBe(true);
    expect(parseFuseDocument(iam.versions.at(-1)?.text ?? "")?.deadlineS).toBe(later);
    // Lock was acquired and released via S3 CAS (puts >= 2) and pEarlier did not write a regressing version.
    expect(sharedLock.puts).toBeGreaterThanOrEqual(2);
    expect(iam.createdDocs).toHaveLength(1);

    // 2. Direct administrator writer racing against clock writer on the exact same S3 CAS lock:
    const evenLater = NOW_S + FUSE_GRACE_SECONDS + 1200;
    const d = iam.deps(now, sharedLock);
    const adminFuse: FusePort = {
      document: async (arn) => {
        const p = await d.iam.getPolicy(arn);
        const v = await d.iam.getPolicyVersion(arn, p.defaultVersionId);
        return { text: v.document, versionId: v.versionId };
      },
      setDocument: async (arn, text) => {
        await d.iam.createPolicyVersion(arn, text);
      },
      versions: async (arn) =>
        (await d.iam.listPolicyVersions(arn, null)).items.map((v) => ({
          id: v.versionId,
          isDefault: v.isDefaultVersion,
          createDate: v.createDate ? v.createDate.getTime() : null,
        })),
      deleteVersion: async (arn, id) => {
        await d.iam.deletePolicyVersion(arn, id);
      },
      lock: sharedLock,
      lockNow: now,
      lockSleep: () => Promise.resolve(),
    };
    const [adminRes, clockRes] = await Promise.all([
      ensureFuse({ fuse: adminFuse }, FUSE_ARN, evenLater, NOW_S),
      runFuseClock({ mode: "ensure", requiredDeadlineS: later }, iam.deps(now, sharedLock)),
    ]);
    expect(adminRes.deadlineS).toBe(evenLater);
    expect(clockRes.ok).toBe(true);
    expect(parseFuseDocument(iam.versions.at(-1)?.text ?? "")?.deadlineS).toBe(evenLater);

    // 3. Stale/crashed writer lock is taken over once TTL expires.
    sharedLock.seed("eks", JSON.stringify({ holder: "crashed-container", expiresAt: clockTimeMs - 1 }));
    const afterTakeover = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: evenLater + 60 },
      iam.deps(now, sharedLock),
    );
    expect(afterTakeover.ok).toBe(true);
    expect(parseFuseDocument(iam.versions.at(-1)?.text ?? "")?.deadlineS).toBe(evenLater + 60);
    // Live lock held by another writer refuses when contention does not clear before retries exhaust.
    sharedLock.seed("eks", JSON.stringify({ holder: "other-live-writer", expiresAt: clockTimeMs + FUSE_LOCK_TTL_MS }));
    const blocked = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: evenLater + 120 },
      iam.deps(now, sharedLock),
    );
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) expect(blocked.code).toBe("FUSE_CLOCK_FAILED");
  });

  it("R2-L1: rejects pre-epoch, NaN, or unrepresentable local clock before any IAM or S3 call", async () => {
    for (const badNow of [-1000, Number.NaN, Number.POSITIVE_INFINITY, (MAX_FUSE_EPOCH_S + 10) * 1000]) {
      const iam = new FakeFuseIam();
      const res = await runFuseClock(
        { mode: "ensure", requiredDeadlineS: NOW_S + 3600 },
        iam.deps(() => badNow),
      );
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("FUSE_CLOCK_FAILED");
      expect(iam.createdDocs).toEqual([]);
      expect(iam.lock.puts).toBe(0);
    }
  });

  it("R2-L2: preserves FUSE_VERSION_CAP diagnosis with prune detail when oldest-version delete is refused at 5 versions", async () => {
    const iam = new FakeFuseIam();
    iam.versions = [
      { id: "v1", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-01T00:00:00Z") },
      { id: "v2", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-02T00:00:00Z") },
      { id: "v3", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-03T00:00:00Z") },
      { id: "v4", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-04T00:00:00Z") },
      { id: "v5", text: fuseDocumentText(NOW_S + 100), createDate: new Date("2026-01-05T00:00:00Z") },
    ];
    iam.deleteError = new AwsError("iam", "DeletePolicyVersion", "client", 403, "AccessDenied", "req");
    const res = await runFuseClock({ mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS }, iam.deps());
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe("FUSE_VERSION_CAP");
      expect(res.detail).toContain("Wardensec-Deploy-Fuse");
      expect(res.detail).toContain("five versions");
      expect(res.detail).toContain("AccessDenied");
    }
  });

  it("R3-H1: initializes a missing lock key when S3 GetObject returns 403 without s3:ListBucket and fails closed on true denial or unreadable existing key", async () => {
    const BUCKET = "wardensec-templates-111122223333-us-east-1-abcd2345";
    const KEY = "fuse-lock/eks.json";
    const target = NOW_S + FUSE_GRACE_SECONDS;

    // (a) Real AWS S3 behavior without s3:ListBucket: missing key -> GetObject 403 -> PutObject(IfNoneMatch: "*") 200.
    const objects = new Map<string, { body: Uint8Array; etag: string }>();
    let seq = 0;
    const makeS3 = (opts: { denyGetAlways?: boolean; denyPutAlways?: boolean } = {}) => ({
      getObject: (_b: string, k: string) => {
        if (opts.denyGetAlways)
          return Promise.reject(new AwsError("s3", "GetObject", "client", 403, "AccessDenied", "req"));
        const hit = objects.get(k);
        if (!hit) return Promise.reject(new AwsError("s3", "GetObject", "client", 403, "AccessDenied", "req"));
        return Promise.resolve({
          body: hit.body,
          etag: hit.etag,
          versionId: null,
          contentType: "application/json",
          lastModified: new Date(NOW_S * 1000),
        });
      },
      putObjectIfAbsent: (_b: string, k: string, body: Uint8Array) => {
        if (opts.denyPutAlways)
          return Promise.reject(new AwsError("s3", "PutObject", "client", 403, "AccessDenied", "req"));
        if (objects.has(k)) return Promise.resolve({ ok: false as const, reason: "exists" as const, date: null });
        const etag = `"e${++seq}"`;
        objects.set(k, { body: new Uint8Array(body), etag });
        return Promise.resolve({ ok: true as const, etag, versionId: `v${seq}`, date: null });
      },
      putObjectIfMatch: (_b: string, k: string, body: Uint8Array, etag: string) => {
        if (opts.denyPutAlways)
          return Promise.reject(new AwsError("s3", "PutObject", "client", 403, "AccessDenied", "req"));
        const hit = objects.get(k);
        if (!hit || hit.etag !== etag)
          return Promise.resolve({ ok: false as const, reason: "mismatch" as const, date: null });
        const next = `"e${++seq}"`;
        objects.set(k, { body: new Uint8Array(body), etag: next });
        return Promise.resolve({ ok: true as const, etag: next, versionId: `v${seq}`, date: null });
      },
    });

    const iamA = new FakeFuseIam();
    const lockA = s3FuseLockStore(makeS3() as never, BUCKET, KEY);
    const resA = await runFuseClock({ mode: "ensure", requiredDeadlineS: target }, iamA.deps(undefined, lockA));
    expect(resA).toEqual({ ok: true, deadline_s: target, version_id: "v2", drift: false });
    expect(objects.has(KEY)).toBe(true);
    const persisted = JSON.parse(new TextDecoder().decode(objects.get(KEY)?.body)) as Record<string, unknown>;
    expect(persisted).toMatchObject({ holder: null, expiresAt: 0, lastVersionId: "v2", lastDeadline: target });

    // (b) True AccessDenied on both GetObject (403) and PutObject (403): fails closed with zero IAM writes.
    objects.clear();
    const iamB = new FakeFuseIam();
    const lockB = s3FuseLockStore(makeS3({ denyGetAlways: true, denyPutAlways: true }) as never, BUCKET, KEY);
    const resB = await runFuseClock({ mode: "ensure", requiredDeadlineS: target }, iamB.deps(undefined, lockB));
    expect(resB.ok).toBe(false);
    if (!resB.ok) expect(resB.code).toBe("FUSE_CLOCK_FAILED");
    expect(iamB.createdDocs).toEqual([]);

    // (c) Key already exists, GetObject 403 + PutObject(IfNoneMatch: "*") 412 (exists): fails closed, zero IAM writes.
    objects.set(KEY, {
      body: new TextEncoder().encode(JSON.stringify({ holder: null, expiresAt: 0 })),
      etag: '"existing"',
    });
    const iamC = new FakeFuseIam();
    const lockC = s3FuseLockStore(makeS3({ denyGetAlways: true }) as never, BUCKET, KEY);
    const resC = await runFuseClock({ mode: "ensure", requiredDeadlineS: target }, iamC.deps(undefined, lockC));
    expect(resC.ok).toBe(false);
    if (!resC.ok) expect(resC.code).toBe("FUSE_CLOCK_FAILED");
    expect(iamC.createdDocs).toEqual([]);
  });

  it("R3-H2: independent writers hold lease on uncertain IAM writes, check lastVersionId propagation, compute fresh in-lock bounds, and recheck repair predicates", async () => {
    // 0. Template hard-bounds FuseClockFunction Timeout (25s) well below 60s S3 CAS lease TTL, with zero kms:Decrypt.
    const tpl = parseTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml", "utf8")) as {
      Resources: Record<string, { Properties: Record<string, unknown> }>;
    };
    expect(tpl.Resources.FuseClockFunction?.Properties.Timeout).toBe(25);
    expect(FUSE_LOCK_TTL_MS).toBe(60_000);
    expect(JSON.stringify(tpl.Resources.FuseClockBoundary?.Properties.PolicyDocument)).not.toContain("kms:Decrypt");

    // 1. Uncertain IAM write persists durable `pending` in S3 and holds the lock without releasing in finally.
    // Even well past lease TTL (+600s), takeover NEVER auto-clears an unresolved pending mutation while IAM
    // still reports baseVersionId, and reconciles immediately once IAM propagates past baseVersionId.
    let nowMs = NOW_S * 1000;
    const lock = new FakeFuseLock();
    const iamUncertain = new FakeFuseIam();
    const failOnceDeps = iamUncertain.deps(() => nowMs, lock);
    const failingIam = {
      ...failOnceDeps.iam,
      createPolicyVersion: () => Promise.reject(new Error("socket hang up")),
    };
    const rFail = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      { ...failOnceDeps, iam: failingIam },
    );
    expect(rFail.ok).toBe(false);
    const heldAfterFailure = JSON.parse((await lock.get("eks"))?.body ?? "{}") as {
      holder: string | null;
      expiresAt: number;
      pending: {
        holder: string;
        startedAt: number;
        baseVersionId: string;
        targetDeadline: number;
      } | null;
    };
    expect(heldAfterFailure.holder).not.toBeNull();
    expect(heldAfterFailure.expiresAt).toBe(NOW_S * 1000 + FUSE_LOCK_TTL_MS);
    expect(heldAfterFailure.pending).toEqual({
      holder: heldAfterFailure.holder,
      startedAt: NOW_S * 1000,
      baseVersionId: "v1",
      targetDeadline: NOW_S + FUSE_GRACE_SECONDS,
    });

    // At +30s (inside 60s lease), a second writer is blocked by active lease ownership.
    nowMs = NOW_S * 1000 + 30_000;
    const rBlocked = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      iamUncertain.deps(() => nowMs, lock),
    );
    expect(rBlocked.ok).toBe(false);

    // At +60s and even at +600s with IAM still at v1: STILL refused (never blindly clears unresolved pending)!
    for (const offsetMs of [FUSE_LOCK_TTL_MS, 600_000]) {
      nowMs = NOW_S * 1000 + offsetMs;
      const rFenced = await runFuseClock(
        { mode: "ensure", requiredDeadlineS: Math.floor(nowMs / 1000) + FUSE_GRACE_SECONDS },
        iamUncertain.deps(() => nowMs, lock),
      );
      expect(rFenced.ok).toBe(false);
      if (!rFenced.ok) {
        expect(rFenced.code).toBe("FUSE_CLOCK_FAILED");
        expect(rFenced.detail).toContain("unresolved IAM mutation from v1");
      }
    }
    expect(iamUncertain.createdDocs).toEqual([]);

    // 1b. If the lost in-flight IAM write lands BEFORE +300s, a successor at +60s reconciles IAM and never regresses
    // lastDeadline even when requesting an earlier deadline.
    const reconcileLock = new FakeFuseLock();
    const reconcileIam = new FakeFuseIam();
    const targetHigh = NOW_S + FUSE_GRACE_SECONDS;
    const rLost = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: targetHigh },
      {
        ...reconcileIam.deps(() => NOW_S * 1000, reconcileLock),
        iam: {
          ...reconcileIam.deps(() => NOW_S * 1000, reconcileLock).iam,
          createPolicyVersion: () => Promise.reject(new Error("timeout after send")),
        },
      },
    );
    expect(rLost.ok).toBe(false);
    // Simulate the lost IAM request landing on AWS at +20s before writer 2 arrives at +60s.
    await reconcileIam
      .deps(() => NOW_S * 1000 + 20_000, reconcileLock)
      .iam.createPolicyVersion(FUSE_ARN, fuseDocumentText(targetHigh));
    const rReconciled = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 3600 },
      reconcileIam.deps(() => NOW_S * 1000 + FUSE_LOCK_TTL_MS, reconcileLock),
    );
    expect(rReconciled).toMatchObject({ ok: true, deadline_s: targetHigh, version_id: "v2", drift: false });
    expect(reconcileIam.createdDocs).toHaveLength(1);
    const afterReconcile = JSON.parse((await reconcileLock.get("eks"))?.body ?? "{}") as {
      pending: unknown;
      lastVersionId: string | null;
      lastDeadline: number | null;
    };
    expect(afterReconcile.pending).toBeNull();
    expect(afterReconcile.lastVersionId).toBe("v2");
    expect(afterReconcile.lastDeadline).toBe(targetHigh);

    // 1c. Acknowledged creation + stale readback + subsequent LimitExceeded MUST NOT clear pending or release
    // the lock with the stale old version/deadline.
    const capRaceLock = new FakeFuseLock();
    const capRaceIam = new FakeFuseIam(fuseDocumentText(NOW_S + 600));
    // Pre-populate IAM to 4 versions (v1..v4) so the first create yields v5 and a retry hits LimitExceeded.
    for (let i = 0; i < 3; i++) {
      await capRaceIam
        .deps(() => NOW_S * 1000, capRaceLock)
        .iam.createPolicyVersion(FUSE_ARN, fuseDocumentText(NOW_S + 600 + i));
    }
    const capDeps = capRaceIam.deps(() => NOW_S * 1000, capRaceLock);
    let createCalls = 0;
    const staleCapIam = {
      ...capDeps.iam,
      // Always serve stale v4 on GetPolicy/GetPolicyVersion even after v5 is acknowledged.
      getPolicy: () =>
        Promise.resolve({
          policyName: "Wardensec-Deploy-Fuse",
          policyId: "ANPAFIXTUREFUSE000001",
          arn: FUSE_ARN,
          path: "/",
          defaultVersionId: "v4",
          attachmentCount: 0,
          permissionsBoundaryUsageCount: 0,
          isAttachable: true,
          createDate: new Date("2026-01-01T00:00:00Z"),
          updateDate: new Date("2026-01-01T00:00:00Z"),
        }),
      getPolicyVersion: (_arn: string, versionId: string) =>
        Promise.resolve({
          versionId,
          isDefaultVersion: true,
          document: fuseDocumentText(NOW_S + 602),
          createDate: new Date("2026-01-01T00:00:00Z"),
        }),
      listPolicyVersions: () =>
        Promise.resolve({
          items: [
            { versionId: "v1", isDefaultVersion: false, createDate: new Date("2026-01-01T00:00:01Z") },
            { versionId: "v2", isDefaultVersion: false, createDate: new Date("2026-01-01T00:00:02Z") },
            { versionId: "v3", isDefaultVersion: false, createDate: new Date("2026-01-01T00:00:03Z") },
            { versionId: "v4", isDefaultVersion: true, createDate: new Date("2026-01-01T00:00:04Z") },
          ],
          next: null,
        }),
      createPolicyVersion: (_arn: string, doc: string) => {
        createCalls++;
        if (createCalls === 1) {
          capRaceIam.createdDocs.push(doc);
          return Promise.resolve({
            versionId: "v5",
            isDefaultVersion: true,
            createDate: new Date("2026-01-01T00:00:05Z"),
          });
        }
        return Promise.reject(new AwsError("iam", "CreatePolicyVersion", "client", 409, "LimitExceeded", "req"));
      },
    };
    const rCapRace = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      { ...capDeps, iam: staleCapIam },
    );
    expect(rCapRace.ok).toBe(false);
    expect(createCalls).toBeGreaterThanOrEqual(2);
    const lockAfterCapRace = JSON.parse((await capRaceLock.get("eks"))?.body ?? "{}") as {
      holder: string | null;
      lastVersionId: string | null;
      pending: { baseVersionId: string; targetDeadline: number; acknowledgedVersionId?: string } | null;
    };
    // Lock must stay held with durable pending (including acknowledged v5), NEVER released with stale v4!
    expect(lockAfterCapRace.holder).not.toBeNull();
    expect(lockAfterCapRace.pending).toMatchObject({
      baseVersionId: "v4",
      targetDeadline: NOW_S + FUSE_GRACE_SECONDS,
      acknowledgedVersionId: "v5",
    });

    // 1d. Positively acknowledged v5 is NEVER dropped even past +600s if IAM readback still lags at v4.
    const rStillLagging = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 600 + FUSE_GRACE_SECONDS },
      { ...capRaceIam.deps(() => NOW_S * 1000 + 600_000, capRaceLock), iam: staleCapIam },
    );
    expect(rStillLagging.ok).toBe(false);
    if (!rStillLagging.ok) expect(rStillLagging.detail).toContain("positively acknowledged IAM mutation (v5)");

    // 1e. Ambiguous retry after an earlier acknowledged v5 keeps previousAcknowledgedVersionId="v5" and leaves
    // acknowledgedVersionId unset, so seeing v5 inside the 300s fence does NOT treat the retry as settled!
    const ambigLock = new FakeFuseLock();
    const ambigIam = new FakeFuseIam(fuseDocumentText(NOW_S + 600));
    for (let i = 0; i < 3; i++) {
      await ambigIam
        .deps(() => NOW_S * 1000, ambigLock)
        .iam.createPolicyVersion(FUSE_ARN, fuseDocumentText(NOW_S + 600 + i));
    }
    const ambigDeps = ambigIam.deps(() => NOW_S * 1000, ambigLock);
    let ambigCreates = 0;
    const rAmbigRetry = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      {
        ...ambigDeps,
        iam: {
          ...staleCapIam,
          createPolicyVersion: (_arn: string, doc: string) => {
            ambigCreates++;
            if (ambigCreates === 1) {
              ambigIam.createdDocs.push(doc);
              return Promise.resolve({
                versionId: "v5",
                isDefaultVersion: true,
                createDate: new Date("2026-01-01T00:00:05Z"),
              });
            }
            return Promise.reject(new Error("connection reset after retry send"));
          },
        },
      },
    );
    expect(rAmbigRetry.ok).toBe(false);
    const lockAfterAmbig = JSON.parse((await ambigLock.get("eks"))?.body ?? "{}") as {
      pending: { acknowledgedVersionId?: string; previousAcknowledgedVersionId?: string } | null;
    };
    expect(lockAfterAmbig.pending?.acknowledgedVersionId).toBeUndefined();
    expect(lockAfterAmbig.pending?.previousAcknowledgedVersionId).toBe("v5");
    // Even if IAM now returns v5, takeover at +60s MUST stay fenced because create #2 is still unresolved!
    await ambigIam
      .deps(() => NOW_S * 1000, ambigLock)
      .iam.createPolicyVersion(FUSE_ARN, fuseDocumentText(NOW_S + FUSE_GRACE_SECONDS));
    const rBlockedByAmbig = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 60 + FUSE_GRACE_SECONDS },
      ambigIam.deps(() => NOW_S * 1000 + FUSE_LOCK_TTL_MS, ambigLock),
    );
    expect(rBlockedByAmbig.ok).toBe(false);
    if (!rBlockedByAmbig.ok) expect(rBlockedByAmbig.detail).toContain("previously acknowledged mutation v5");
    // Even at +600s while IAM still only reports v5, takeover MUST NOT clear the unresolved retry.
    const rStillBlockedByAmbig = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 600 + FUSE_GRACE_SECONDS },
      ambigIam.deps(() => NOW_S * 1000 + 600_000, ambigLock),
    );
    expect(rStillBlockedByAmbig.ok).toBe(false);
    if (!rStillBlockedByAmbig.ok) expect(rStillBlockedByAmbig.detail).toContain("previously acknowledged mutation v5");

    // 1f. Post-S3-put headroom check: if S3 putIfMatch exhausts lease headroom, CreatePolicyVersion is NEVER sent.
    const slowLock = new FakeFuseLock();
    const slowIam = new FakeFuseIam();
    let slowNow = NOW_S * 1000;
    const slowStore: FuseLockStore = {
      get: (h) => slowLock.get(h),
      putIfAbsent: (h, b) => slowLock.putIfAbsent(h, b),
      putIfMatch: async (h, b, e) => {
        const res = await slowLock.putIfMatch(h, b, e);
        slowNow += FUSE_LOCK_TTL_MS;
        return res;
      },
    };
    const rHeadroom = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      slowIam.deps(() => slowNow, slowStore),
    );
    expect(rHeadroom.ok).toBe(false);
    expect(slowIam.createdDocs).toEqual([]);
    // Because the attempt was provably unsent, pending was durably retired so a fresh writer immediately renews v1 -> v2!
    const rAfterSlowS3 = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: Math.floor(slowNow / 1000) + FUSE_GRACE_SECONDS },
      slowIam.deps(() => slowNow, slowLock),
    );
    expect(rAfterSlowS3).toMatchObject({
      ok: true,
      version_id: "v2",
      deadline_s: Math.floor(slowNow / 1000) + FUSE_GRACE_SECONDS,
    });

    // 1g. Completed idle repair that exits before checkpointing reconciles its authorized template reset on takeover
    // so subsequent ordinary renewals succeed cleanly without rejecting the repaired document as stale.
    const resetLock = new FakeFuseLock();
    const repairIam = new FakeFuseIam(fuseDocumentText(NOW_S + FUSE_GRACE_SECONDS));
    // Seed lock with an earlier live lastDeadline > FUSE_TEMPLATE_DEADLINE_S.
    expect(
      (
        await runFuseClock(
          { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
          repairIam.deps(() => NOW_S * 1000, resetLock),
        )
      ).ok,
    ).toBe(true);
    // Damage the fuse policy out of band, then run repairDamagedFuse where post-create readback throws before checkpoint.
    await repairIam
      .deps(() => NOW_S * 1000 + 5_000, resetLock)
      .iam.createPolicyVersion(FUSE_ARN, JSON.stringify({ Version: "2012-10-17", Statement: [] }));
    let repairReads = 0;
    const baseRepairDeps = repairIam.deps(() => NOW_S * 1000 + 10_000, resetLock);
    const brokenRepairFuse: FusePort = {
      lock: resetLock,
      lockNow: () => NOW_S * 1000 + 10_000,
      lockSleep: () => Promise.resolve(),
      document: async (arn) => {
        repairReads++;
        if (repairReads >= 2) throw new Error("readback lost after repair create");
        const p = await baseRepairDeps.iam.getPolicy(arn);
        const v = await baseRepairDeps.iam.getPolicyVersion(arn, p.defaultVersionId);
        return { text: v.document, versionId: v.versionId };
      },
      versions: async (arn) =>
        (await baseRepairDeps.iam.listPolicyVersions(arn)).items.map((v) => ({
          id: v.versionId,
          isDefault: v.isDefaultVersion,
          createDate: v.createDate?.getTime() ?? null,
        })),
      setDocument: async (arn, text) => (await baseRepairDeps.iam.createPolicyVersion(arn, text)).versionId,
      deleteVersion: async (arn, id) => {
        await baseRepairDeps.iam.deletePolicyVersion(arn, id);
      },
    };
    await expect(repairDamagedFuse({ fuse: brokenRepairFuse }, FUSE_ARN)).rejects.toThrow(/readback lost/);
    // Now after lease TTL, an ordinary renewal takes over, reconciles the authorized repair reset, and succeeds!
    const rAfterRepair = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 120 + FUSE_GRACE_SECONDS },
      repairIam.deps(() => NOW_S * 1000 + 120_000, resetLock),
    );
    expect(rAfterRepair.ok).toBe(true);
    if (rAfterRepair.ok) expect(rAfterRepair.deadline_s).toBe(NOW_S + 120 + FUSE_GRACE_SECONDS);

    // 1h. A failed S3 acknowledgment write fails closed (never swallows), preserves uncertainty past +600s while
    // IAM still lags at baseVersionId, and reconciles cleanly once IAM propagates the acknowledged version.
    const ackFailLock = new FakeFuseLock();
    const ackFailIam = new FakeFuseIam();
    let ackPutCount = 0;
    const ackFailStore: FuseLockStore = {
      get: (h) => ackFailLock.get(h),
      putIfAbsent: (h, b) => ackFailLock.putIfAbsent(h, b),
      putIfMatch: (h, b, e) => {
        ackPutCount++;
        // Put #1 is recordPendingMutation; Put #2 is recordAcknowledgedVersion — fail it!
        if (ackPutCount === 2) return Promise.reject(new Error("S3 transient failure on ack write"));
        return ackFailLock.putIfMatch(h, b, e);
      },
    };
    const rAckFail = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      ackFailIam.deps(() => NOW_S * 1000, ackFailStore),
    );
    expect(rAckFail.ok).toBe(false);
    if (!rAckFail.ok) expect(rAckFail.detail).toContain("could not persist the acknowledged IAM mutation (v2)");
    // Lock still holds the pre-send pending record (never released in finally).
    const lockAfterAckFail = JSON.parse((await ackFailLock.get("eks"))?.body ?? "{}") as {
      holder: string | null;
      pending: { baseVersionId: string; acknowledgedVersionId?: string } | null;
    };
    expect(lockAfterAckFail.holder).not.toBeNull();
    expect(lockAfterAckFail.pending?.baseVersionId).toBe("v1");
    expect(lockAfterAckFail.pending?.acknowledgedVersionId).toBeUndefined();
    // At +600s, if IAM readback STILL lags at v1, takeover MUST refuse rather than discarding v2!
    const ackLagDeps = ackFailIam.deps(() => NOW_S * 1000 + 600_000, ackFailLock);
    const rAckStillLagging = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 600 + FUSE_GRACE_SECONDS },
      {
        ...ackLagDeps,
        iam: {
          ...ackLagDeps.iam,
          getPolicy: () =>
            Promise.resolve({
              policyName: "Wardensec-Deploy-Fuse",
              policyId: "ANPAFIXTUREFUSE000001",
              arn: FUSE_ARN,
              path: "/",
              defaultVersionId: "v1",
              attachmentCount: 0,
              permissionsBoundaryUsageCount: 0,
              isAttachable: true,
              createDate: new Date("2026-01-01T00:00:00Z"),
              updateDate: new Date("2026-01-01T00:00:00Z"),
            }),
          getPolicyVersion: (_arn: string, versionId: string) =>
            Promise.resolve({
              versionId,
              isDefaultVersion: true,
              document: fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S),
              createDate: new Date("2026-01-01T00:00:00Z"),
            }),
        },
      },
    );
    expect(rAckStillLagging.ok).toBe(false);
    if (!rAckStillLagging.ok) expect(rAckStillLagging.detail).toContain("unresolved IAM mutation from v1");
    // Once IAM readback catches up to v2, takeover immediately reconciles v2 cleanly!
    const rAckReconciled = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + 3600 },
      ackFailIam.deps(() => NOW_S * 1000 + 600_000, ackFailLock),
    );
    expect(rAckReconciled).toMatchObject({ ok: true, version_id: "v2", deadline_s: NOW_S + FUSE_GRACE_SECONDS });

    // 1i. Pre-send baseVersionId selects the highest known version (including a newer default from ListPolicyVersions)
    // so a version that was already default before CreatePolicyVersion can never satisfy takeover settlement.
    const highBaseLock = new FakeFuseLock();
    const highBaseIam = new FakeFuseIam(fuseDocumentText(NOW_S + 600));
    const highBaseDeps = highBaseIam.deps(() => NOW_S * 1000, highBaseLock);
    const rHighBase = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      {
        ...highBaseDeps,
        iam: {
          ...highBaseDeps.iam,
          // GetPolicy initially returned v1, while ListPolicyVersions already shows a newer default v2!
          listPolicyVersions: () =>
            Promise.resolve({
              items: [
                { versionId: "v1", isDefaultVersion: false, createDate: new Date("2026-01-01T00:00:01Z") },
                { versionId: "v2", isDefaultVersion: true, createDate: new Date("2026-01-01T00:00:02Z") },
              ],
              next: null,
            }),
          createPolicyVersion: () => Promise.reject(new Error("connection dropped before response")),
        },
      },
    );
    expect(rHighBase.ok).toBe(false);
    const lockAfterHighBase = JSON.parse((await highBaseLock.get("eks"))?.body ?? "{}") as {
      pending: { baseVersionId: string } | null;
    };
    expect(lockAfterHighBase.pending?.baseVersionId).toBe("v2");

    // 1j. Administrator caller enforces lease headroom via `beforeSend` AFTER the async SDK loader resolves,
    // preventing CreatePolicyVersion from being dispatched if SDK loading exhausts the lease.
    const adminLock = new FakeFuseLock();
    let adminNow = NOW_S * 1000;
    let createSent = 0;
    class FakeCommand {
      readonly input: Record<string, unknown>;
      readonly middlewareStack = {
        add: () => undefined,
      };
      constructor(input: Record<string, unknown>) {
        this.input = input;
      }
    }
    class GetPolicyCommand extends FakeCommand {}
    class GetPolicyVersionCommand extends FakeCommand {}
    class ListPolicyVersionsCommand extends FakeCommand {}
    class CreatePolicyVersionCommand extends FakeCommand {}
    class DeletePolicyVersionCommand extends FakeCommand {}
    let currentAdminVersion = "v1";
    let currentAdminDoc = fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S);
    class IAMClient {
      send(cmd: FakeCommand): Promise<unknown> {
        if (cmd instanceof GetPolicyCommand) {
          return Promise.resolve({ Policy: { DefaultVersionId: currentAdminVersion } });
        }
        if (cmd instanceof GetPolicyVersionCommand) {
          return Promise.resolve({
            PolicyVersion: {
              VersionId: currentAdminVersion,
              IsDefaultVersion: true,
              Document: encodeURIComponent(currentAdminDoc),
            },
          });
        }
        if (cmd instanceof ListPolicyVersionsCommand) {
          return Promise.resolve({
            Versions: [
              {
                VersionId: currentAdminVersion,
                IsDefaultVersion: true,
                CreateDate: new Date("2026-01-01T00:00:01Z"),
              },
            ],
            IsTruncated: false,
          });
        }
        if (cmd instanceof CreatePolicyVersionCommand) {
          createSent++;
          currentAdminVersion = "v2";
          currentAdminDoc = String(cmd.input.PolicyDocument ?? "");
          return Promise.resolve({ PolicyVersion: { VersionId: "v2" } });
        }
        return Promise.resolve({});
      }
    }
    let iamLoads = 0;
    const adminAws = runtimeAwsCaller({
      region: "eu-central-1",
      allow: [
        ["iam", "GetPolicy"],
        ["iam", "GetPolicyVersion"],
        ["iam", "ListPolicyVersions"],
        ["iam", "CreatePolicyVersion"],
        ["iam", "DeletePolicyVersion"],
      ],
      loader: (pkg) => {
        if (pkg === "@aws-sdk/client-iam") {
          iamLoads++;
          // Calls 1..3 are GetPolicy/GetPolicyVersion/GetPolicy (readFuse), call 4 is ListPolicyVersions,
          // call 5 is CreatePolicyVersion: simulate slow SDK load exhausting lease headroom before dispatch!
          if (iamLoads === 5) adminNow += FUSE_LOCK_TTL_MS;
          return Promise.resolve({
            IAMClient,
            GetPolicyCommand,
            GetPolicyVersionCommand,
            ListPolicyVersionsCommand,
            CreatePolicyVersionCommand,
            DeletePolicyVersionCommand,
          });
        }
        return Promise.reject(new Error(`unexpected pkg ${pkg}`));
      },
      now: () => adminNow,
      sleep: () => Promise.resolve(),
    });
    const adminBasePort = callerWindowPort({
      aws: adminAws,
      partition: "aws",
      account: "111122223333",
      now: () => adminNow,
      sleep: () => Promise.resolve(),
    });
    const adminPort = {
      ...adminBasePort,
      fuse: {
        ...adminBasePort.fuse,
        lock: adminLock,
        lockNow: () => adminNow,
        lockSleep: () => Promise.resolve(),
      },
    };
    await expect(
      ensureFuse(adminPort, FUSE_ARN, NOW_S + FUSE_GRACE_SECONDS, () => Math.floor(adminNow / 1000)),
    ).rejects.toThrow(/expired or lacks sufficient headroom/);
    expect(createSent).toBe(0);
    // Because dispatch was blocked before client.send, pending was durably retired and a fresh writer renews v1 -> v2!
    const refreshedTarget = Math.floor(adminNow / 1000) + FUSE_GRACE_SECONDS;
    const afterBlockedDispatch = await ensureFuse(adminPort, FUSE_ARN, refreshedTarget, () =>
      Math.floor(adminNow / 1000),
    );
    expect(afterBlockedDispatch.deadlineS).toBe(refreshedTarget);
    expect(createSent).toBe(1);

    // 1k. Lease guard refusal inside cap pruning's beforeSend (at 5 versions, after markMutationPending) propagates
    // FUSE_CLOCK_FAILED (not FUSE_VERSION_CAP), sends zero DeletePolicyVersion calls, and releases cleanly.
    const pruneLock = new FakeFuseLock();
    const pruneIam = new FakeFuseIam(fuseDocumentText(NOW_S + 600));
    for (let i = 0; i < 4; i++) {
      await pruneIam
        .deps(() => NOW_S * 1000, pruneLock)
        .iam.createPolicyVersion(FUSE_ARN, fuseDocumentText(NOW_S + 600 + i));
    }
    let pruneNow = NOW_S * 1000;
    let sawPruneList = false;
    let nowAfterPruneList = 0;
    let pruneDeleteCalls = 0;
    const basePruneDeps = pruneIam.deps(() => {
      if (sawPruneList) {
        nowAfterPruneList++;
        // Call 1 after list is dropOldest's pre-check (passes); call 2 is deleteVersion's beforeSend (exhausted!).
        if (nowAfterPruneList === 2) pruneNow += FUSE_LOCK_TTL_MS;
      }
      return pruneNow;
    }, pruneLock);
    const rPruneGuard = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      {
        ...basePruneDeps,
        iam: {
          ...basePruneDeps.iam,
          listPolicyVersions: async (arn, marker) => {
            const res = await basePruneDeps.iam.listPolicyVersions(arn, marker);
            sawPruneList = true;
            return res;
          },
          deletePolicyVersion: (arn, id) => {
            pruneDeleteCalls++;
            return basePruneDeps.iam.deletePolicyVersion(arn, id);
          },
        },
      },
    );
    expect(rPruneGuard.ok).toBe(false);
    expect(pruneDeleteCalls).toBe(0);
    if (!rPruneGuard.ok) {
      expect(rPruneGuard.code).toBe("FUSE_CLOCK_FAILED");
      expect(rPruneGuard.detail).toContain("expired or lacks sufficient headroom");
    }
    // Fresh writer recovers immediately from unchanged 5-version policy.
    const rAfterPruneGuard = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: Math.floor(pruneNow / 1000) + FUSE_GRACE_SECONDS },
      pruneIam.deps(() => pruneNow, pruneLock),
    );
    expect(rAfterPruneGuard.ok).toBe(true);

    // 1l. A pre-dispatch block on retry #2 AFTER an earlier acknowledged v5 retires retry #2 while preserving v5 in S3.
    const retryBlockLock = new FakeFuseLock();
    const retryBlockIam = new FakeFuseIam(fuseDocumentText(NOW_S + 600));
    for (let i = 0; i < 3; i++) {
      await retryBlockIam
        .deps(() => NOW_S * 1000, retryBlockLock)
        .iam.createPolicyVersion(FUSE_ARN, fuseDocumentText(NOW_S + 600 + i));
    }
    let retryBlockNow = NOW_S * 1000;
    let retryBlockPuts = 0;
    const retryBlockStore: FuseLockStore = {
      get: (h) => retryBlockLock.get(h),
      putIfAbsent: (h, b) => retryBlockLock.putIfAbsent(h, b),
      putIfMatch: async (h, b, e) => {
        const res = await retryBlockLock.putIfMatch(h, b, e);
        retryBlockPuts++;
        // Put #1 = pending(attempt 1), Put #2 = ack(v5), Put #3 = pending(attempt 2): exhaust headroom right after Put #3!
        if (retryBlockPuts === 3) retryBlockNow += FUSE_LOCK_TTL_MS;
        return res;
      },
    };
    const rRetryBlocked = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      {
        ...retryBlockIam.deps(() => retryBlockNow, retryBlockStore),
        iam: {
          ...staleCapIam,
          createPolicyVersion: (_arn: string, doc: string) => {
            retryBlockIam.createdDocs.push(doc);
            return Promise.resolve({
              versionId: "v5",
              isDefaultVersion: true,
              createDate: new Date("2026-01-01T00:00:05Z"),
            });
          },
        },
      },
    );
    expect(rRetryBlocked.ok).toBe(false);
    const lockAfterRetryBlock = JSON.parse((await retryBlockLock.get("eks"))?.body ?? "{}") as {
      holder: string | null;
      pending: { acknowledgedVersionId?: string; previousAcknowledgedVersionId?: string } | null;
    };
    expect(lockAfterRetryBlock.holder).not.toBeNull();
    expect(lockAfterRetryBlock.pending?.acknowledgedVersionId).toBe("v5");
    expect(lockAfterRetryBlock.pending?.previousAcknowledgedVersionId).toBeUndefined();

    // 1m. Local ActionNotAllowed refusal from runtimeAwsCaller retires the unsent pending attempt so an authorized
    // successor renews cleanly from unchanged IAM default v1 -> v2.
    const restrictedLock = new FakeFuseLock();
    let restrictedVersion = "v1";
    let restrictedDoc = fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S);
    let restrictedCreateSent = 0;
    class RestrictedIamClient {
      send(cmd: FakeCommand): Promise<unknown> {
        if (cmd instanceof GetPolicyCommand) {
          return Promise.resolve({ Policy: { DefaultVersionId: restrictedVersion } });
        }
        if (cmd instanceof GetPolicyVersionCommand) {
          return Promise.resolve({
            PolicyVersion: {
              VersionId: restrictedVersion,
              IsDefaultVersion: true,
              Document: encodeURIComponent(restrictedDoc),
            },
          });
        }
        if (cmd instanceof ListPolicyVersionsCommand) {
          return Promise.resolve({
            Versions: [
              {
                VersionId: restrictedVersion,
                IsDefaultVersion: true,
                CreateDate: new Date("2026-01-01T00:00:01Z"),
              },
            ],
            IsTruncated: false,
          });
        }
        if (cmd instanceof CreatePolicyVersionCommand) {
          restrictedCreateSent++;
          restrictedVersion = "v2";
          restrictedDoc = String(cmd.input.PolicyDocument ?? "");
          return Promise.resolve({ PolicyVersion: { VersionId: "v2" } });
        }
        return Promise.resolve({});
      }
    }
    const restrictedLoader = (pkg: string) =>
      pkg === "@aws-sdk/client-iam"
        ? Promise.resolve({
            IAMClient: RestrictedIamClient,
            GetPolicyCommand,
            GetPolicyVersionCommand,
            ListPolicyVersionsCommand,
            CreatePolicyVersionCommand,
            DeletePolicyVersionCommand,
          })
        : Promise.reject(new Error(`unexpected pkg ${pkg}`));
    const restrictedNow = NOW_S * 1000;
    const makeRestrictedPort = (allowCreate: boolean) => {
      const aws = runtimeAwsCaller({
        region: "eu-central-1",
        allow: [
          ["iam", "GetPolicy"],
          ["iam", "GetPolicyVersion"],
          ["iam", "ListPolicyVersions"],
          ["iam", "DeletePolicyVersion"],
          ...(allowCreate ? ([["iam", "CreatePolicyVersion"]] as const) : []),
        ],
        loader: restrictedLoader,
        now: () => restrictedNow,
        sleep: () => Promise.resolve(),
      });
      const base = callerWindowPort({
        aws,
        partition: "aws",
        account: "111122223333",
        now: () => restrictedNow,
        sleep: () => Promise.resolve(),
      });
      return {
        ...base,
        fuse: {
          ...base.fuse,
          lock: restrictedLock,
          lockNow: () => restrictedNow,
          lockSleep: () => Promise.resolve(),
        },
      };
    };
    await expect(
      ensureFuse(makeRestrictedPort(false), FUSE_ARN, NOW_S + FUSE_GRACE_SECONDS, () => NOW_S),
    ).rejects.toThrow(/ActionNotAllowed/);
    expect(restrictedCreateSent).toBe(0);
    // Authorized successor immediately renews v1 -> v2 without waiting or being wedged.
    const authorizedRenew = await ensureFuse(
      makeRestrictedPort(true),
      FUSE_ARN,
      NOW_S + FUSE_GRACE_SECONDS,
      () => NOW_S,
    );
    expect(authorizedRenew.deadlineS).toBe(NOW_S + FUSE_GRACE_SECONDS);
    expect(restrictedCreateSent).toBe(1);

    // 2. Stale IAM GetPolicy read lagging behind lastVersionId OR regressing behind lastDeadline is refused.
    const staleIam = new FakeFuseIam();
    const staleLock = new FakeFuseLock();
    const rFirst = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      staleIam.deps(() => NOW_S * 1000, staleLock),
    );
    expect(rFirst.ok).toBe(true);
    // Lock now persists lastVersionId: "v2". Simulate IAM replica returning stale "v1".
    const staleDeps = staleIam.deps(() => NOW_S * 1000 + 5_000, staleLock);
    const laggingIam = {
      ...staleDeps.iam,
      getPolicy: () =>
        Promise.resolve({
          policyName: "Wardensec-Deploy-Fuse",
          policyId: "ANPAFIXTUREFUSE000001",
          arn: FUSE_ARN,
          path: "/",
          defaultVersionId: "v1",
          attachmentCount: 0,
          permissionsBoundaryUsageCount: 0,
          isAttachable: true,
          createDate: new Date("2026-01-01T00:00:00Z"),
          updateDate: new Date("2026-01-01T00:00:00Z"),
        }),
      getPolicyVersion: (_arn: string, versionId: string) =>
        Promise.resolve({
          versionId,
          isDefaultVersion: true,
          document: fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S),
          createDate: new Date("2026-01-01T00:00:00Z"),
        }),
      listPolicyVersions: () =>
        Promise.resolve({
          items: [{ versionId: "v1", isDefaultVersion: true, createDate: new Date("2026-01-01T00:00:00Z") }],
          next: null,
        }),
    };
    const rStale = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS + 120 },
      { ...staleDeps, iam: laggingIam },
    );
    expect(rStale.ok).toBe(false);
    if (!rStale.ok) {
      expect(rStale.code).toBe("FUSE_CLOCK_FAILED");
      expect(rStale.detail).toContain("stale IAM default version");
    }
    expect(staleIam.createdDocs).toHaveLength(1);

    // 2b. Even if versionId matches lastVersionId, a stale document deadline regressing behind lastDeadline is refused.
    const regressedIam = {
      ...staleDeps.iam,
      getPolicy: () =>
        Promise.resolve({
          policyName: "Wardensec-Deploy-Fuse",
          policyId: "ANPAFIXTUREFUSE000001",
          arn: FUSE_ARN,
          path: "/",
          defaultVersionId: "v2",
          attachmentCount: 0,
          permissionsBoundaryUsageCount: 0,
          isAttachable: true,
          createDate: new Date("2026-01-01T00:00:00Z"),
          updateDate: new Date("2026-01-01T00:00:00Z"),
        }),
      getPolicyVersion: (_arn: string, versionId: string) =>
        Promise.resolve({
          versionId,
          isDefaultVersion: true,
          document: fuseDocumentText(NOW_S + 60),
          createDate: new Date("2026-01-01T00:00:00Z"),
        }),
    };
    const rRegressed = await runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS + 120 },
      { ...staleDeps, iam: regressedIam },
    );
    expect(rRegressed.ok).toBe(false);
    if (!rRegressed.ok) {
      expect(rRegressed.code).toBe("FUSE_CLOCK_FAILED");
      expect(rRegressed.detail).toContain("stale deadline");
    }
    expect(staleIam.createdDocs).toHaveLength(1);

    // 3. Fresh in-lock clock: writer 1 advances clock and writes max-span deadline; waiting writer 2 computes bounds
    // inside the lock and does NOT misclassify writer 1's valid max-span deadline as above-window drift.
    let sharedClockMs = NOW_S * 1000;
    const raceIam = new FakeFuseIam();
    const raceLock = new FakeFuseLock();
    let releaseW1!: () => void;
    const w1Gate = new Promise<void>((r) => {
      releaseW1 = r;
    });
    let pauseOnce = true;
    raceIam.onCreate = async () => {
      if (pauseOnce) {
        pauseOnce = false;
        await w1Gate;
      }
    };
    // Writer 1 starts at T+10s and writes max-span for T+10s; writer 2 starts at T+0s and waits until T+12s.
    const w1TimeMs = NOW_S * 1000 + 10_000;
    const maxSpanAtW1 = Math.floor(w1TimeMs / 1000) + MAX_FUSE_SPAN_SECONDS;
    const p1 = runFuseClock(
      { mode: "ensure", requiredDeadlineS: maxSpanAtW1 },
      raceIam.deps(() => w1TimeMs, raceLock),
    );
    await new Promise((r) => setTimeout(r, 10));
    // Writer 2 begins at NOW_S (before w1TimeMs), sleeps/advances its clock to NOW_S + 12s while waiting for lock.
    sharedClockMs = NOW_S * 1000;
    const p2 = runFuseClock(
      { mode: "ensure", requiredDeadlineS: NOW_S + FUSE_GRACE_SECONDS },
      {
        ...raceIam.deps(() => sharedClockMs, raceLock),
        sleep: async () => {
          sharedClockMs = NOW_S * 1000 + 12_000;
          releaseW1();
          await new Promise((r) => setTimeout(r, 5));
        },
      },
    );
    const [res1, res2] = await Promise.all([p1, p2]);
    expect(res1).toMatchObject({ ok: true, deadline_s: maxSpanAtW1, drift: false });
    expect(res2).toMatchObject({ ok: true, deadline_s: maxSpanAtW1, drift: false });
    expect(raceIam.createdDocs).toHaveLength(1);

    // 4. repairDamagedFuse rechecks BOTH damaged-default predicate and idle condition INSIDE the S3 lock.
    const repairLock = new FakeFuseLock();
    const healthyIam = new FakeFuseIam(fuseDocumentText(NOW_S + FUSE_GRACE_SECONDS));
    const healthyDeps = healthyIam.deps(() => NOW_S * 1000, repairLock);
    const makeAdminPort = (d: FuseClockDeps, attached: string[] = [], tags: Record<string, string> = {}) => ({
      fuse: {
        document: async (arn: string) => {
          const p = await d.iam.getPolicy(arn);
          const v = await d.iam.getPolicyVersion(arn, p.defaultVersionId);
          return { text: v.document, versionId: v.versionId };
        },
        setDocument: async (arn: string, text: string) => {
          await d.iam.createPolicyVersion(arn, text);
        },
        versions: async (arn: string) =>
          (await d.iam.listPolicyVersions(arn, null)).items.map((v) => ({
            id: v.versionId,
            isDefault: v.isDefaultVersion,
            createDate: v.createDate ? v.createDate.getTime() : null,
          })),
        deleteVersion: async (arn: string, id: string) => {
          await d.iam.deletePolicyVersion(arn, id);
        },
        lock: repairLock,
        lockNow: () => NOW_S * 1000,
        lockSleep: () => Promise.resolve(),
      },
      roleTags: () => Promise.resolve(tags),
      attachedPolicies: () => Promise.resolve(attached),
      inlinePolicies: () => Promise.resolve([]),
    });
    // Fuse became healthy before lock acquired -> refused, zero writes.
    await expect(repairDamagedFuse(makeAdminPort(healthyDeps), FUSE_ARN)).rejects.toThrow(/no longer damaged/);
    expect(healthyIam.createdDocs).toEqual([]);
    // Fuse is damaged, but role is active inside the lock -> refused, zero writes.
    const damagedIam = new FakeFuseIam('{"Version":"2012-10-17","Statement":[]}');
    const damagedDeps = damagedIam.deps(() => NOW_S * 1000, repairLock);
    await expect(repairDamagedFuse(makeAdminPort(damagedDeps, [FUSE_ARN]), FUSE_ARN)).rejects.toThrow(
      /still carries window or inline policies/,
    );
    expect(damagedIam.createdDocs).toEqual([]);
  });
});
