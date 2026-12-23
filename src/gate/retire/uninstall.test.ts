import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../../awslite/http.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { decommissionRunId } from "../../footprint/uninstall-id.js";
import { uninstallPlan } from "../../footprint/uninstall-plan.js";
import { initialProgress, progressKey } from "../../footprint/uninstall-progress.js";
import { progressStore } from "../../install/__fixtures__/uninstall-progress-store.js";
import { claimGenesis, GENESIS_CLAIM_KEY } from "../../notary/genesis-claim.js";
import { RetireStackAbsent } from "./aws.js";
import { WRITER_CLASSES } from "./freeze-attempt.js";
import type { RetireState } from "./index.js";
import { readStoppedAuthority, receiptSet, uninstallOperations } from "./uninstall.js";

const INSTALL = "abcd2345";
const ROOT = `wardensec/${INSTALL}/`;
const STATE = "wardensec-state-111111111111-abcd2345";
const authority = "wardensec-authority-111111111111-abcd2345-g01";
const now = Date.parse("2026-11-20T00:00:00Z");
const record = {
  body_sha256: "a".repeat(64),
  release_sha256: "b".repeat(64),
  status: "in_force",
  from_ms: now,
  until_ms: now + 86_400_000,
  effective_at_ms: now,
  seq: 4,
  reason: "retire",
} as const satisfies RetireState["decommissions"][number];

function fixture(
  authorityForStopped: Parameters<typeof uninstallOperations>[0]["authorityForStopped"] = () =>
    Promise.resolve(authority),
) {
  let marker: Buffer | undefined;
  let signed = false;
  let admin = true;
  const versions: string[] = [];
  const store = progressStore(versions);
  const s3 = {
    listObjects: vi.fn<Parameters<typeof uninstallOperations>[0]["s3"]["listObjects"]>(),
    listObjectVersions: vi.fn<Parameters<typeof uninstallOperations>[0]["s3"]["listObjectVersions"]>(),
    listAllVersions: vi.fn<Parameters<typeof uninstallOperations>[0]["s3"]["listAllVersions"]>().mockResolvedValue([]),
    getObject: vi
      .fn<Parameters<typeof uninstallOperations>[0]["s3"]["getObject"]>()
      .mockImplementation(async (_bucket, key) => ({
        body: marker ?? Buffer.alloc(0),
        etag: null,
        versionId: null,
        lastModified: null,
        date: null,
        contentType: null,
        checksumSha256: null,
        objectLockMode: null,
        objectLockRetainUntil: null,
        storageClass: "STANDARD",
        ...(key.includes("/uninstall/") ? store.get(key) : {}),
      })),
    putUninstallProgress: vi
      .fn<Parameters<typeof uninstallOperations>[0]["s3"]["putUninstallProgress"]>()
      .mockImplementation(async (_bucket, key, bytes, condition) =>
        store.put(key, Buffer.from(bytes).toString(), condition),
      ),
    putObjectIfAbsent: vi
      .fn<Parameters<typeof uninstallOperations>[0]["s3"]["putObjectIfAbsent"]>()
      .mockImplementation((_b, key, bytes) => {
        expect(key).toBe(GENESIS_CLAIM_KEY);
        if (marker !== undefined) return Promise.resolve({ ok: false, reason: "exists", date: null });
        marker = Buffer.from(bytes);
        return Promise.resolve({ ok: true, versionId: "v1", etag: null, date: null });
      }),
    objectLockEnabled: vi
      .fn<Parameters<typeof uninstallOperations>[0]["s3"]["objectLockEnabled"]>()
      .mockResolvedValue(false),
    versionsOfKey: vi
      .fn<Parameters<typeof uninstallOperations>[0]["s3"]["versionsOfKey"]>()
      .mockImplementation((_b, key) =>
        Promise.resolve(
          signed
            ? [
                {
                  key,
                  kind: "version",
                  versionId: "v1",
                  isLatest: true,
                  lastModified: new Date(now),
                  etag: "",
                  storageClass: "STANDARD",
                  size: 0,
                },
              ]
            : [],
        ),
      ),
  };
  const deleteReceipt = vi.fn<(key: string, version: string) => Promise<void>>().mockResolvedValue(undefined);
  const run = uninstallOperations({
    now: () => now,
    install: INSTALL,
    account: "111111111111",
    releaseBucket: "wardensec-release-111111111111-abcd2345",
    s3,
    deleteReceipt,
    state: () =>
      Promise.resolve({
        decommissions: [record],
        commitments: { genesis: null, recovery: null },
        running_release_sha256: record.release_sha256,
      }),
    authorityForStopped,
    uninstallAlias: () => admin,
  });
  return {
    s3,
    versions,
    run,
    deleteReceipt,
    setSigned: () => {
      signed = true;
    },
    alias: () => {
      admin = false;
    },
  };
}

function initialReport(id: string) {
  const plan = uninstallPlan({
    inventory: { ...inventory(), install_id: INSTALL },
    defend: { on: false, live_items: 0 },
  });
  return initialProgress(plan, { uninstall_id: id, at: "2026-11-20T00:00:00Z", decommission: "in_force" });
}

function progress(id: string) {
  const p = initialReport(id);
  return JSON.stringify({
    ...p,
    state: "done",
    steps: p.steps.map((s) => ({ ...s, status: s.status === "keeper" ? "keeper" : "done" })),
    observation: 1,
    proof: { left: 0, stray: 0 },
    report_mailed_at: null,
  });
}

describe("the retirement function’s uninstall requests", () => {
  it("requires exact hub absence and checks the configured authority even after hub removal", async () => {
    const scope = { account: "111111111111", region: "us-east-1", partition: "aws", install: INSTALL };
    const missing = { listStackResources: vi.fn(), describeStacks: () => Promise.reject(new RetireStackAbsent()) };
    expect(await readStoppedAuthority(scope, null, missing, authority)).toBe(authority);
    expect(await readStoppedAuthority(scope, null, missing, "")).toBeNull();
    await expect(
      readStoppedAuthority(
        scope,
        null,
        {
          listStackResources: vi.fn(),
          describeStacks: () =>
            Promise.reject(new AwsError("cloudformation", "DescribeStacks", "client", 400, "ValidationError", null)),
        },
        authority,
      ),
    ).rejects.toThrow();
  });
  it("refuses another scope or prefix before S3 and gates version reads to the exact key family", async () => {
    const f = fixture();
    for (const event of [
      { op: "uninstall.footprint.list", install: INSTALL, prefix: `${ROOT}runs/` },
      { op: "uninstall.footprint.list", install: "abcdefgh", prefix: `${ROOT}footprint/` },
      { op: "uninstall.footprint.get", install: INSTALL, key: `${ROOT}footprint/../run.json`, offset: 0 },
      {
        op: "uninstall.footprint.get",
        install: INSTALL,
        key: `${ROOT}footprint/01JA0000000000000000000000.json.${"a".repeat(64)}.extras.json`,
        offset: 0,
      },
      { op: "uninstall.holds.list", install: INSTALL, prefix: `${ROOT}defend/verdicts/` },
      { op: "uninstall.holds.get", install: INSTALL, key: `${ROOT}defend/head.json.other`, version: "1" },
      { op: "uninstall.spool-lock", install: INSTALL, bucket: "other-bucket" },
    ]) {
      expect(await f.run(event)).toEqual({ ok: false, code: "RETIRE_UNINSTALL_REFUSED" });
    }
    expect(f.s3.listObjects).not.toHaveBeenCalled();
    expect(f.s3.getObject).not.toHaveBeenCalled();
    expect(f.s3.listObjectVersions).not.toHaveBeenCalled();
    expect(await f.run({ op: "uninstall.spool-lock", install: INSTALL })).toEqual({ ok: true, data: false });
    expect(f.s3.objectLockEnabled).toHaveBeenCalledWith("wardensec-spool-111111111111-abcd2345");
  });

  it("passes only the provider code for a refused footprint read", async () => {
    const f = fixture();
    f.s3.listObjects.mockRejectedValue(new AwsError("s3", "ListObjectsV2", "denied", 403, "AccessDenied", null));
    expect(await f.run({ op: "uninstall.footprint.list", install: INSTALL, prefix: `${ROOT}footprint/` })).toEqual({
      ok: false,
      code: "RETIRE_UNINSTALL_UPGRADE",
      storeCode: "AccessDenied",
    });
  });

  it.each(["pending", "missing proof"])("rejects %s at the progress writer", async (fault) => {
    const f = fixture();
    const id = decommissionRunId(record);
    const report = JSON.parse(progress(id));
    const send = () =>
      f.run({
        op: "uninstall.progress",
        install: INSTALL,
        decommission: record.body_sha256,
        key: progressKey(id),
        json: JSON.stringify(report),
      });
    if (fault === "missing proof") report.proof = null;
    else report.steps.find((step: { status: string }) => step.status === "done").status = "pending";
    expect(await send()).toMatchObject({ ok: false });
  });
  function writer() {
    const f = fixture();
    const id = decommissionRunId(record);
    const report = JSON.parse(progress(id));
    const send = (value = report) =>
      f.run({
        op: "uninstall.progress",
        install: INSTALL,
        decommission: record.body_sha256,
        key: progressKey(id),
        json: JSON.stringify(value),
      });
    return { ...f, report, send, key: ROOT + progressKey(id) };
  }

  it("refuses an installer report that claims to verify the provider freeze", async () => {
    const f = writer();
    await expect(
      f.send({ ...f.report, evidence: "verified", freeze_verification: { export: "settled" } }),
    ).resolves.toMatchObject({ ok: false });
    expect(f.s3.putUninstallProgress).not.toHaveBeenCalled();
    expect(f.deleteReceipt).not.toHaveBeenCalled();
  });

  it("creates without reading even though an absent progress GET is forbidden", async () => {
    const f = writer();
    await expect(f.s3.getObject(STATE, f.key)).rejects.toMatchObject({ status: 403 });
    f.s3.getObject.mockClear();
    expect(await f.send()).toMatchObject({ ok: false });
    expect(f.versions).toEqual([]);
    f.s3.getObject.mockClear();
    expect(await f.send(initialReport(decommissionRunId(record)))).toMatchObject({ ok: true });
    expect(f.s3.getObject).not.toHaveBeenCalled();
    expect(f.s3.putUninstallProgress.mock.calls[0]?.[3]).toEqual({ IfNoneMatch: "*" });
  });

  it("stores a completion claim as reported and rejects a caller's verification label", async () => {
    const f = writer();
    expect(await f.send(initialReport(decommissionRunId(record)))).toMatchObject({ ok: true });
    expect(await f.send({ ...f.report, evidence: "verified" })).toMatchObject({ ok: false });
    expect(f.versions).toHaveLength(1);
    expect(await f.send(f.report)).toMatchObject({ ok: true });
    const saved = await f.s3.getObject(STATE, f.key);
    expect(JSON.parse(saved.body.toString())).toMatchObject({ state: "done", evidence: "reported" });
  });

  it("keeps the proof phase and refuses stale reports", async () => {
    const f = writer();
    const initial = initialReport(decommissionRunId(record));
    expect(await f.send(initial)).toMatchObject({ ok: true });
    const proving = {
      ...f.report,
      state: "proving",
      observation: 0,
      proof: null,
      steps: f.report.steps.map((step: { action: string }) =>
        step.action === "after_uninstall_proof" ? { ...step, status: "pending" } : step,
      ),
    };
    expect(await f.send(proving)).toMatchObject({ ok: true });
    expect(await f.send({ ...proving, state: "running" })).toMatchObject({
      ok: false,
      code: "RETIRE_PROGRESS_REGRESSION",
    });
    expect(await f.send({ ...proving, updated_at: "2026-11-19T00:00:00Z" })).toMatchObject({
      ok: false,
      code: "RETIRE_PROGRESS_REGRESSION",
    });
    expect(f.versions).toHaveLength(2);
  });

  it.each(["completed step", "step removed", "step replaced", "proof", "release", "started_at"])(
    "refuses regression of %s and preserves the bytes",
    async (fault) => {
      const f = writer();
      if (fault === "completed step" || fault === "step removed") {
        f.report.state = "running";
        f.report.observation = 0;
        f.report.proof = null;
        f.report.steps.at(-1).status = "pending";
      }
      expect(await f.send(initialReport(decommissionRunId(record)))).toMatchObject({ ok: true });
      const next = structuredClone(f.report);
      if (fault === "proof") {
        f.report.state = "proof_failed";
        f.report.proof.stray = f.report.proof.left = 1;
        f.report.steps.at(-1).status = "failed";
        next.state = "proving";
        next.observation = 0;
        next.proof = null;
        next.steps.at(-1).status = "pending";
      } else if (fault === "completed step") {
        next.steps.find((s: { status: string }) => s.status === "done").status = "pending";
      } else if (fault === "step removed") {
        next.steps.pop();
      } else if (fault === "step replaced") next.steps[0].target += "-other";
      else next[fault] = fault === "release" ? "other" : "2026-11-21T00:00:00Z";
      expect(await f.send()).toMatchObject({ ok: true });
      const before = [...f.versions];
      expect(await f.send(next)).toMatchObject({
        ok: false,
        code: fault === "started_at" ? "RETIRE_UNINSTALL_REFUSED" : "RETIRE_PROGRESS_REGRESSION",
      });
      expect(f.versions).toEqual(before);
    },
  );

  it("re-reads a racing winner before trying another update", async () => {
    const f = writer();
    const initial = structuredClone(f.report);
    initial.state = "running";
    initial.observation = 0;
    initial.proof = null;
    const work = initial.steps.filter((s: { status: string }) => s.status === "done");
    for (const step of work) step.status = "pending";
    expect(await f.send(initial)).toMatchObject({ ok: true });
    const a = structuredClone(initial),
      b = structuredClone(initial);
    a.steps[work[0].n - 1].status = "done";
    b.steps[work[1].n - 1].status = "done";
    const answers = await Promise.all([f.send(a), f.send(b)]);
    expect(answers).toContainEqual({ ok: false, code: "RETIRE_PROGRESS_REGRESSION" });
    expect(answers.filter((v) => v?.ok)).toHaveLength(1);
    expect(f.s3.getObject).toHaveBeenCalledTimes(3);
    expect(f.versions).toHaveLength(2);
    expect(JSON.parse(f.versions[1]?.split("\n")[1] ?? "{}").evidence).toBe("reported");
  });
  it("fails closed on an unreadable existing object or an unsuccessful create", async () => {
    const f = writer();
    const report = initialReport(decommissionRunId(record));
    const denied = new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", null);
    f.s3.putUninstallProgress.mockRejectedValueOnce(
      new AwsError("s3", "PutObject", "client", 409, "ConditionalRequestConflict", null),
    );
    expect(await f.send(report)).toMatchObject({
      ok: false,
      code: "RETIRE_PROGRESS_WRITE_FAILED",
      storeCode: "ConditionalRequestConflict",
    });
    expect(f.s3.getObject).not.toHaveBeenCalled();
    expect(await f.send(report)).toMatchObject({ ok: true });
    f.s3.getObject.mockRejectedValueOnce(denied);
    expect(await f.send(report)).toMatchObject({ ok: false, code: "RETIRE_PROGRESS_UNCHECKED" });
    expect(f.versions).toHaveLength(1);
  });

  it("writes the same progress key across copies and never deletes because the progress says done", async () => {
    const f = fixture();
    const id = decommissionRunId(record);
    const wrong = "01JA0000000000000000000000";
    const request = { op: "uninstall.progress", install: INSTALL, decommission: record.body_sha256 };
    expect(await f.run({ ...request, key: progressKey(wrong), json: progress(wrong) })).toMatchObject({ ok: false });
    expect(await f.run({ ...request, key: progressKey(id), json: progress(wrong) })).toMatchObject({ ok: false });
    expect(
      await f.run({ ...request, decommission: "d".repeat(64), key: progressKey(id), json: progress(id) }),
    ).toMatchObject({ ok: false });
    expect(f.s3.putUninstallProgress).not.toHaveBeenCalled();
    expect(await f.run({ ...request, key: progressKey(id), json: JSON.stringify(initialReport(id)) })).toMatchObject({
      ok: true,
    });
    expect(await f.run({ ...request, key: progressKey(id), json: progress(id) })).toMatchObject({ ok: true });
    expect(
      await f.run({ ...request, key: progressKey(decommissionRunId({ ...record })), json: progress(id) }),
    ).toMatchObject({ ok: false, code: "RETIRE_PROOF_CONFLICT" });
    expect(f.s3.putUninstallProgress.mock.calls.map(([bucket, key]) => [bucket, key])).toEqual(
      Array.from({ length: 2 }, () => [STATE, `${ROOT}${progressKey(id)}`]),
    );
    expect(f.deleteReceipt).not.toHaveBeenCalled();
  });

  it("refuses reports with no token even when an attempt ID and signed removal are known", async () => {
    const f = fixture();
    const start = await f.run({ op: "uninstall.attempt.start", install: INSTALL, decommission: record.body_sha256 });
    const { id } = (start as { data: { id: string } }).data;
    await expect(
      f.run({
        op: "uninstall.attempt.report",
        install: INSTALL,
        decommission: record.body_sha256,
        attempt: id,
        report: null,
      }),
    ).resolves.toMatchObject({ ok: false, code: "RETIRE_WRITER_UNVERIFIED" });
    expect(f.versions).toHaveLength(1);
  });

  it("drains receipts only once independently verified and rejects a listing outside the approved prefix", async () => {
    const f = fixture();
    const start = await f.run({ op: "uninstall.attempt.start", install: INSTALL, decommission: record.body_sha256 });
    const { id, token } = (start as { data: { id: string; token: string } }).data;
    await f.run({
      op: "uninstall.attempt.report",
      install: INSTALL,
      decommission: record.body_sha256,
      attempt: id,
      token,
      report: {
        writers: Object.fromEntries(WRITER_CLASSES.map((k) => [k, { state: "stopped", at: now }])),
        export: { state: "none", at: now },
      },
    });
    const version = {
      kind: "delete_marker",
      isLatest: true,
      lastModified: new Date(now),
      versionId: "v1",
      key: `gate/create-receipts/intent/${"a".repeat(64)}.json`,
    } as const;
    const op = {
      op: "uninstall.receipts",
      attempt: id,
      install: INSTALL,
      decommission: record.body_sha256,
      receipts: receiptSet("wardensec-release-111111111111-abcd2345", [version]),
    };
    f.s3.listAllVersions
      .mockResolvedValueOnce([version, { ...version, key: "index/latest" }])
      .mockResolvedValueOnce([version]);
    expect(await f.run(op)).toMatchObject({ ok: false });
    expect(f.deleteReceipt).not.toHaveBeenCalled();
    expect(await f.run(op)).toMatchObject({ ok: true });
    expect(f.deleteReceipt).toHaveBeenCalledExactlyOnceWith(version.key, version.versionId);
  });

  it("serializes the stopped removal with a genesis contender and refuses the installer alias", async () => {
    const op = {
      op: "uninstall.stop",
      install: INSTALL,
      hub: "hub-id",
      receipts: receiptSet("wardensec-release-111111111111-abcd2345", []),
    };
    const blocked = fixture();
    blocked.alias();
    expect(await blocked.run(op)).toMatchObject({ ok: false });
    expect(blocked.s3.putObjectIfAbsent).not.toHaveBeenCalled();

    const genesis = fixture();
    expect(await claimGenesis(genesis.s3, authority, "genesis")).toBe("genesis");
    expect(await genesis.run(op)).toMatchObject({ ok: false });
    expect(genesis.s3.listAllVersions).not.toHaveBeenCalled();
    genesis.setSigned();
    expect(await genesis.run(op)).toEqual({ ok: true, data: "genesis" });
    expect(genesis.deleteReceipt).not.toHaveBeenCalled();

    const stopped = fixture();
    expect(await stopped.run(op)).toEqual({ ok: true, data: "stopped" });
    expect(await claimGenesis(stopped.s3, authority, "genesis")).toBe("stopped");
    expect(await stopped.run(op)).toEqual({ ok: true, data: "stopped" });
  });
});

it("binds the exact deleted authority row on a rolled-back hub and refuses incomplete evidence", async () => {
  const scope = { account: "111111111111", install: INSTALL, region: "us-east-1", partition: "aws" };
  const id = "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/aaaaaaaa-1111-2222-3333-444444444444";
  const hub = {
    stackId: id,
    stackName: "wardensec-hub",
    stackStatus: "ROLLBACK_COMPLETE",
    outputs: [],
    tags: [{ key: "wardensec:install", value: INSTALL }],
    parameters: [],
    creationTime: new Date(now),
    lastUpdatedTime: null,
    changeSetId: null,
    roleArn: null,
    enableTerminationProtection: false,
    driftStatus: null,
    capabilities: [],
  };
  const row = {
    logicalResourceId: "AuthorityBucket",
    resourceType: "AWS::S3::Bucket",
    physicalResourceId: null as string | null,
    resourceStatus: "DELETE_COMPLETE",
  };
  const cfn = {
    describeStacks: async () => ({ items: [hub], next: null }),
    listStackResources: vi.fn(async (_id: string, _token: string | null) => ({
      items: [row],
      next: null as string | null,
    })),
  };
  const gate = fixture((hubId) => readStoppedAuthority(scope, hubId, cfn, ""));
  const op = {
    op: "uninstall.stop",
    install: INSTALL,
    hub: id,
    receipts: receiptSet("wardensec-release-111111111111-abcd2345", []),
  };
  const absent = new AwsError("s3", "ListObjectVersions", "client", 404, "NoSuchBucket", null);
  gate.s3.versionsOfKey.mockRejectedValue(absent);
  expect(await readStoppedAuthority(scope, id, cfn, "")).toBeNull();
  row.physicalResourceId = authority;
  expect(await readStoppedAuthority(scope, id, cfn, "")).toEqual({ rolledBack: authority });
  expect(await gate.run(op)).toEqual({ ok: true, data: "stopped" });
  expect(gate.s3.versionsOfKey.mock.calls[0]?.[0]).toBe(authority);
  gate.s3.versionsOfKey.mockRejectedValueOnce(
    new AwsError("s3", "ListObjectVersions", "denied", 403, "AccessDenied", null),
  );
  expect(await gate.run(op)).toMatchObject({ ok: false });
  row.resourceStatus = "DELETE_FAILED";
  expect(await gate.run(op)).toMatchObject({ ok: false });
  row.resourceStatus = "DELETE_COMPLETE";
  cfn.listStackResources.mockResolvedValue({ items: [row], next: "loop" });
  await expect(readStoppedAuthority(scope, id, cfn, "")).rejects.toThrow();
  cfn.listStackResources.mockRejectedValue(new Error("Access denied"));
  await expect(readStoppedAuthority(scope, id, cfn, "")).rejects.toThrow();
});
