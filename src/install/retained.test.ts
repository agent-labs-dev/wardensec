import { describe, expect, it, vi } from "vitest";
import { bootstrapEstate, ESTATE_ACCOUNT } from "../setup/__fixtures__/bootstrap-estate.js";
import { memoryNamesIo, retainedWorld } from "../setup/__fixtures__/retained-estate.js";
import { batchRecorder } from "../setup/uninstall/local-approval.js";
import { expiredAfterHub } from "../setup/uninstall/window-stop.js";
import { CREDS, jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { AwsCallError } from "./aws-call.js";
import { retainedIdentityKey, retainedOps, signedClientOf } from "./retained.js";
import { UNINSTALL_SIGNED_ACTIONS } from "./uninstall-ports.js";

// The operations the signed uninstall and the stopped uninstall share, moved out of uninstall-ports.ts unchanged.
const INSTALL = "abcd2345";
const TAGS = { "wardensec:install": INSTALL };
const BUCKET = `wardensec-spool-${ESTATE_ACCOUNT}-abcd2345`;
const setup = (buckets: Parameters<typeof retainedWorld>[1] = {}) => {
  const e = bootstrapEstate();
  const w = retainedWorld(e, buckets);
  const ops = retainedOps({
    admin: w.aws,
    signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport: w.transport }),
    account: ESTATE_ACCOUNT,
    region: "us-east-1",
  });
  return { w, ops };
};

describe("retainedOps", () => {
  it("defers a journaled delegation cache wait before sleeping or notifying a refusal", async () => {
    const zone = "Z0123456789ABC";
    const region = "us-east-1";
    const { w } = setup({ zones: [zone], tagged: { [INSTALL]: [`arn:aws:route53:::hostedzone/${zone}`] } });
    const journal = batchRecorder(memoryNamesIo(), "/journal");
    const now = Date.parse("2026-11-01T00:00:00Z");
    journal.recordDelegationWithdrawn?.(INSTALL, zone, now - 1000, 172_800);
    const sleep = vi.fn(() => Promise.resolve());
    const refused = vi.fn();
    const ops = retainedOps({
      admin: w.aws,
      signed: () => Promise.reject(new Error("unexpected signed client")),
      account: ESTATE_ACCOUNT,
      region,
      now: () => now,
      recordBatch: journal,
      readDelegation: () => Promise.resolve({ state: "withdrawn" }),
      sleep,
      refused,
    });

    expect(await ops.removeRetained("AWS::Route53::HostedZone", zone, region, INSTALL, true)).toMatchObject({
      dnsPending: true,
      failed: "ZoneDelegationCachePending",
    });
    expect(sleep).not.toHaveBeenCalled();
    expect(refused).not.toHaveBeenCalled();
    expect(w.aws.calls.filter(({ action }) => action === "DeleteHostedZone")).toEqual([]);
  });

  it("empties every version of a bucket and deletes it", async () => {
    const { w, ops } = setup({ buckets: { [BUCKET]: { versions: 3, tags: TAGS } } });
    await ops.approveIdentity("AWS::S3::Bucket", BUCKET, "us-east-1", INSTALL);
    expect(await ops.emptyBucket(BUCKET, "us-east-1", true, INSTALL)).toBe("removed");
    expect(w.buckets.has(BUCKET)).toBe(false);
  });

  it("keeps the bucket when asked only to empty it", async () => {
    const { w, ops } = setup({ buckets: { [BUCKET]: { versions: 2, tags: TAGS } } });
    await ops.approveIdentity("AWS::S3::Bucket", BUCKET, "us-east-1", INSTALL);
    expect(await ops.emptyBucket(BUCKET, "us-east-1", false, INSTALL)).toBe("removed");
    expect(w.buckets.get(BUCKET)?.versions).toBe(0);
  });

  it("reports a bucket that is already gone as absent", async () => {
    const { ops } = setup();
    await ops.approveIdentity("AWS::S3::Bucket", BUCKET, "us-east-1", INSTALL);
    expect(await ops.emptyBucket(BUCKET, "us-east-1", true, INSTALL)).toBe("absent");
  });

  it.each([{ denySecondPage: true }, { omitVersionId: true }])(
    "keeps every version when the listing is incomplete: %o",
    async (fault) => {
      const { w, ops } = setup({ buckets: { [BUCKET]: { versions: 3, tags: TAGS, ...fault } } });
      await ops.approveIdentity("AWS::S3::Bucket", BUCKET, "us-east-1", INSTALL);
      expect(await ops.emptyBucket(BUCKET, "us-east-1", true, INSTALL)).toHaveProperty("failed");
      expect(w.acts).toEqual([]);
      expect(w.buckets.get(BUCKET)?.versions).toBe(3);
    },
  );

  it("keeps a same-account, same-tag bucket recreated after the approved identity was displayed", async () => {
    const kind = "AWS::S3::Bucket";
    const install = "abcd2345";
    const tags = { "wardensec:install": install };
    const { w, ops } = setup({ buckets: { [BUCKET]: { versions: 3, tags } } });
    expect(await ops.approveIdentity(kind, BUCKET, "us-east-1", install)).toContain("2026-11-01");
    w.buckets.set(BUCKET, { versions: 1, tags, created: new Date("2026-11-20T00:00:00Z") });
    expect(await ops.removeRetained(kind, BUCKET, "us-east-1", install)).toEqual({ failed: "ResourceIdentityChanged" });
    expect(w.acts).toEqual([]);
  });

  it("keeps a recreated log group and a repointed alias even when the replacements carry the install tag", async () => {
    const group = "/wardensec/ledger/abcd2345";
    const alias = "alias/wardensec-secrets-abcd2345";
    const first = "4adacf4c-33a5-4459-ad6a-dc01a6e0548c";
    const second = "2704bb75-fe05-46d0-9952-3dbaaf00cf29";
    const aliases = { [first]: [alias], [second]: [] as string[] };
    const logCreated = { [group]: 1793000000000 };
    const { w, ops } = setup({
      aliases,
      logCreated,
      tagged: {
        [INSTALL]: [
          `arn:aws:logs:us-east-1:${ESTATE_ACCOUNT}:log-group:${group}`,
          ...[first, second].map((id) => `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${id}`),
        ],
      },
    });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", group, "us-east-1", INSTALL)).toContain("1793000000000");
    expect(await ops.approveIdentity("AWS::KMS::Alias", alias, "us-east-1", INSTALL)).toContain(first);
    logCreated[group] = 1793000000001;
    aliases[first] = [];
    aliases[second] = [alias];
    for (const [kind, id] of [
      ["AWS::Logs::LogGroup", group],
      ["AWS::KMS::Alias", alias],
    ] as const) {
      expect(await ops.removeRetained(kind, id, "us-east-1", INSTALL)).toEqual({ failed: "ResourceIdentityChanged" });
    }
    expect(w.writes).toEqual([]);
  });

  it("does not treat a generic validation error as absence", async () => {
    const { w } = setup();
    const ops = retainedOps({
      admin: {
        call: (...args) =>
          args[1] === "DescribeUserPool"
            ? Promise.reject(new AwsCallError("cognito-idp", "DescribeUserPool", "ValidationError", 400))
            : w.aws.call(...args),
      },
      signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport: w.transport }),
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
    });
    expect(await ops.protectionOff("UserPool", "us-east-1_test", "us-east-1")).toEqual({ failed: "ValidationError" });
    expect(w.acts).toEqual([]);
  });

  const poolId = "us-east-1_test";
  const settings = {
    AutoVerifiedAttributes: ["email"],
    UserAttributeUpdateSettings: { AttributesRequireVerificationBeforeUpdate: ["email"] },
    MfaConfiguration: "ON",
    AdminCreateUserConfig: { AllowAdminCreateUserOnly: true },
    Policies: { PasswordPolicy: { MinimumLength: 16, RequireSymbols: true } },
    AccountRecoverySetting: { RecoveryMechanisms: [{ Name: "verified_email", Priority: 1 }] },
    UserPoolTier: "ESSENTIALS",
  };
  const pool = {
    ...settings,
    Id: poolId,
    Arn: `arn:aws:cognito-idp:us-east-1:${ESTATE_ACCOUNT}:userpool/${poolId}`,
    Name: "wardensec-console",
    CreationDate: new Date("2026-11-01T00:00:00Z"),
    LastModifiedDate: new Date("2026-11-20T00:00:00Z"),
    DeletionProtection: "ACTIVE",
    UserPoolTags: TAGS,
  };

  function poolOps(description: unknown, updateError?: AwsCallError) {
    const writes = vi.fn<(input: unknown) => void>();
    const ops = retainedOps({
      admin: {
        call(_service, action, input, shape) {
          if (action === "DescribeUserPool") return Promise.resolve(shape.parse(description));
          expect(action).toBe("UpdateUserPool");
          writes(input);
          if (updateError) return Promise.reject(updateError);
          return Promise.resolve(shape.parse({}));
        },
      },
      signed: () => Promise.reject(new Error("unexpected signed client")),
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
    });
    return { ops, writes };
  }

  it("turns off pool deletion protection with every writable setting and without sending tags", async () => {
    const { ops, writes } = poolOps({ UserPool: pool });
    expect(await ops.protectionOff("UserPool", poolId, "us-east-1")).toBe("removed");
    expect(writes).toHaveBeenCalledExactlyOnceWith({
      ...settings,
      PoolName: pool.Name,
      UserPoolId: poolId,
      DeletionProtection: "INACTIVE",
    });
  });

  it.each([
    ["missing", {}],
    ["wrong pool", { UserPool: { ...pool, Id: "us-east-1_other" } }],
    ["wrong account", { UserPool: { ...pool, Arn: pool.Arn.replace(ESTATE_ACCOUNT, "444455556666") } }],
    ["unknown setting", { UserPool: { ...pool, FutureSetting: true } }],
  ])("keeps protection on when the pool description is %s", async (_reason, description) => {
    const { ops, writes } = poolOps(description);
    expect(await ops.protectionOff("UserPool", poolId, "us-east-1")).toHaveProperty("failed");
    expect(writes).not.toHaveBeenCalled();
  });

  it("reports a refused protection update", async () => {
    const refusal = new AwsCallError("cognito-idp", "UpdateUserPool", "AccessDeniedException", 403);
    const { ops, writes } = poolOps({ UserPool: pool }, refusal);
    expect(await ops.protectionOff("UserPool", poolId, "us-east-1")).toEqual({ failed: "AccessDeniedException" });
    expect(writes).toHaveBeenCalledOnce();
  });

  it("refuses an id it has no business with", async () => {
    const { ops } = setup();
    const r = await ops.removeRetained("AWS::IAM::Role", "x", "us-east-1", "q2r3s4t5");
    expect(typeof r === "string" ? r : "failed").not.toBe("removed");
  });
});

describe("the administrator's retained fence policy", () => {
  it.each(["attached", "boundary", "incomplete", "unread", "replaced", "unused"] as const)(
    "reads before deletion: %s",
    async (state) => {
      const { w } = setup();
      const arn = `arn:aws:iam::${ESTATE_ACCOUNT}:policy/wardensec/Wardensec-Defend-Fence-${INSTALL}`;
      let id = "ANPATEST123456";
      const calls: string[] = [];
      const ops = retainedOps({
        admin: {
          call(service, action, input, output) {
            calls.push(action);
            expect(service).toBe("iam");
            expect(input.PolicyArn).toBe(arn);
            if (action === "GetPolicy")
              return Promise.resolve(
                output.parse({
                  Policy: {
                    Arn: arn,
                    PolicyId: id,
                    AttachmentCount: state === "attached" || state === "incomplete" ? 1 : 0,
                    PermissionsBoundaryUsageCount: state === "boundary" || state === "incomplete" ? 1 : 0,
                  },
                }),
              );
            if (action === "ListEntitiesForPolicy") {
              if (state === "unread") return Promise.reject(new AwsCallError("iam", action, "AccessDenied", 403));
              const attached =
                input.PolicyUsageFilter === "PermissionsPolicy"
                  ? state === "attached" || state === "incomplete"
                  : state === "boundary";
              if (attached && !input.Marker)
                return Promise.resolve(output.parse({ IsTruncated: true, Marker: "second" }));
              return Promise.resolve(
                output.parse({
                  IsTruncated: false,
                  PolicyRoles: attached ? [{ RoleName: "Workload" }] : [],
                }),
              );
            }
            if (action === "DeletePolicy") return Promise.resolve(output.parse({}));
            return Promise.reject(new Error(action));
          },
        },
        signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport: w.transport }),
        account: ESTATE_ACCOUNT,
        region: "us-east-1",
      });
      const kind = "AWS::IAM::ManagedPolicy";
      expect(await ops.approveIdentity(kind, arn, "us-east-1", INSTALL)).toBe(id);
      if (state === "replaced") id = "ANPATEST987654";
      const result = await ops.removeRetained(kind, arn, "us-east-1", INSTALL);
      if (state === "unused") {
        expect(result).toBe("removed");
        expect(calls.at(-1)).toBe("DeletePolicy");
      } else {
        expect(calls).not.toContain("DeletePolicy");
        if (state === "attached" || state === "boundary")
          expect(result).toMatchObject({
            failed: "FencePolicyInUse",
            detail: expect.stringContaining(`Wardensec-Defend-Fence-${INSTALL}`),
          });
        if (state === "incomplete") expect(result).toHaveProperty("failed");
        if (state === "unread") expect(result).toEqual({ failed: "AccessDenied" });
        if (state === "replaced") expect(result).toEqual({ failed: "ResourceIdentityChanged" });
      }
    },
  );
});

describe("protected ledger log group removal", () => {
  const group = `/wardensec/ledger/${INSTALL}`;

  function protectedSetup(
    opts: {
      groupName?: string;
      mutateOnFirstDelete?: boolean;
      mutateOnPut?: "created" | "retag";
      firstDeleteError?: string;
      putError?: string;
      retryDeleteError?: string;
    } = {},
  ) {
    const targetGroup = opts.groupName ?? group;
    const logCreated = { [targetGroup]: 1793000000000 };
    const e = bootstrapEstate();
    const w = retainedWorld(e, {
      logCreated,
      tagged: { [INSTALL]: [`arn:aws:logs:us-east-1:${ESTATE_ACCOUNT}:log-group:${targetGroup}`] },
    });
    let isProtected = true;
    let retagged = false;
    let deleteAttempt = 0;
    const logCalls: Array<{ target: string; body: Record<string, unknown> }> = [];
    const transport: typeof w.transport = (req) => {
      const target = String(req.headers["x-amz-target"] ?? "");
      if (target.startsWith("Logs_20140328.")) {
        const body = JSON.parse(Buffer.from(req.body ?? "").toString("utf8") || "{}") as Record<string, unknown>;
        if (target === "Logs_20140328.ListTagsForResource" && retagged) {
          return Promise.resolve(jsonAnswer({ tags: { "wardensec:install": "other999" } }));
        }
        if (target === "Logs_20140328.DeleteLogGroup") {
          deleteAttempt += 1;
          logCalls.push({ target, body });
          if (deleteAttempt === 1 && opts.firstDeleteError) {
            return Promise.resolve(jsonAnswer({ __type: opts.firstDeleteError, message: "simulated error" }, 400));
          }
          if (deleteAttempt > 1 && opts.retryDeleteError) {
            return Promise.resolve(
              jsonAnswer({ __type: opts.retryDeleteError, message: "simulated retry error" }, 400),
            );
          }
          if (isProtected) {
            if (opts.mutateOnFirstDelete) logCreated[targetGroup] = 1793000000001;
            return Promise.resolve(
              jsonAnswer(
                { __type: "InvalidParameterException", message: "Deletion protection is enabled for this log group." },
                400,
              ),
            );
          }
          return w.transport(req);
        }
        if (target === "Logs_20140328.PutLogGroupDeletionProtection") {
          logCalls.push({ target, body });
          if (opts.putError) {
            return Promise.resolve(jsonAnswer({ __type: opts.putError, message: "simulated put error" }, 400));
          }
          if (body.logGroupIdentifier === targetGroup && body.deletionProtectionEnabled === false) isProtected = false;
          if (opts.mutateOnPut === "created") logCreated[targetGroup] = 1793000000002;
          if (opts.mutateOnPut === "retag") retagged = true;
          return Promise.resolve(jsonAnswer({}));
        }
      }
      return w.transport(req);
    };
    const ops = retainedOps({
      admin: w.aws,
      signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport }),
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
    });
    return { w, ops, targetGroup, logCalls };
  }

  it("lifts deletion protection after re-verifying install identity and deletes the ledger log group", async () => {
    const { ops, targetGroup, logCalls, w } = protectedSetup();
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toBe("removed");
    expect(logCalls).toEqual([
      { target: "Logs_20140328.DeleteLogGroup", body: { logGroupName: targetGroup } },
      {
        target: "Logs_20140328.PutLogGroupDeletionProtection",
        body: { logGroupIdentifier: targetGroup, deletionProtectionEnabled: false },
      },
      { target: "Logs_20140328.DeleteLogGroup", body: { logGroupName: targetGroup } },
    ]);
    expect(w.logs).toEqual([targetGroup]);
    expect(UNINSTALL_SIGNED_ACTIONS).toContainEqual(["logs", "PutLogGroupDeletionProtection"]);
  });

  it("refuses to lift deletion protection when the log group identity changes before retry", async () => {
    const { ops, targetGroup, logCalls, w } = protectedSetup({ mutateOnFirstDelete: true });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toEqual({
      failed: "ResourceIdentityChanged",
    });
    expect(logCalls.map((c) => c.target)).toEqual(["Logs_20140328.DeleteLogGroup"]);
    expect(w.logs).toEqual([]);
  });

  it("never lifts deletion protection on a non-ledger log group", async () => {
    const otherGroup = `/wardensec/other/${INSTALL}`;
    const { ops, logCalls, w } = protectedSetup({ groupName: otherGroup });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", otherGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", otherGroup, "us-east-1", INSTALL)).toEqual({
      failed: "InvalidParameterException",
    });
    expect(logCalls.map((c) => c.target)).toEqual(["Logs_20140328.DeleteLogGroup"]);
    expect(w.logs).toEqual([]);
  });

  it("refuses the retry delete when creation time changes after lifting protection", async () => {
    const { ops, targetGroup, logCalls, w } = protectedSetup({ mutateOnPut: "created" });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toEqual({
      failed: "ResourceIdentityChanged",
    });
    expect(logCalls.map((c) => c.target)).toEqual([
      "Logs_20140328.DeleteLogGroup",
      "Logs_20140328.PutLogGroupDeletionProtection",
    ]);
    expect(w.logs).toEqual([]);
  });

  it("refuses the retry delete when install tag ownership changes after lifting protection", async () => {
    const { ops, targetGroup, logCalls, w } = protectedSetup({ mutateOnPut: "retag" });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toEqual({
      failed: "ResourceIdentityNotRead",
    });
    expect(logCalls.map((c) => c.target)).toEqual([
      "Logs_20140328.DeleteLogGroup",
      "Logs_20140328.PutLogGroupDeletionProtection",
    ]);
    expect(w.logs).toEqual([]);
  });

  it.each([
    ["AccessDeniedException", { failed: "AccessDeniedException" }],
    ["ValidationException", { failed: "ValidationException" }],
    ["ResourceNotFoundException", "absent"],
  ] as const)("never lifts deletion protection when the ledger delete returns %s", async (errorCode, expected) => {
    const { ops, targetGroup, logCalls, w } = protectedSetup({ firstDeleteError: errorCode });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toEqual(expected);
    expect(logCalls.map((c) => c.target)).toEqual(["Logs_20140328.DeleteLogGroup"]);
    expect(w.logs).toEqual([]);
  });

  it("propagates PutLogGroupDeletionProtection failure without issuing a second delete", async () => {
    const { ops, targetGroup, logCalls, w } = protectedSetup({ putError: "AccessDeniedException" });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toEqual({
      failed: "AccessDeniedException",
    });
    expect(logCalls.map((c) => c.target)).toEqual([
      "Logs_20140328.DeleteLogGroup",
      "Logs_20140328.PutLogGroupDeletionProtection",
    ]);
    expect(w.logs).toEqual([]);
  });

  it("propagates a retry DeleteLogGroup failure without looping", async () => {
    const { ops, targetGroup, logCalls, w } = protectedSetup({ retryDeleteError: "InvalidParameterException" });
    expect(await ops.approveIdentity("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toContain(
      "1793000000000",
    );
    expect(await ops.removeRetained("AWS::Logs::LogGroup", targetGroup, "us-east-1", INSTALL)).toEqual({
      failed: "InvalidParameterException",
    });
    expect(logCalls.map((c) => c.target)).toEqual([
      "Logs_20140328.DeleteLogGroup",
      "Logs_20140328.PutLogGroupDeletionProtection",
      "Logs_20140328.DeleteLogGroup",
    ]);
    expect(w.logs).toEqual([]);
  });

  it("prints PutLogGroupDeletionProtection before DeleteLogGroup in manual expired-window instructions", async () => {
    const { w, ops } = protectedSetup();
    const identity = await ops.approveIdentity("AWS::Logs::LogGroup", group, "us-east-1", INSTALL);
    expect(identity).toBeDefined();
    const identities = new Map<string, string | null>([
      [retainedIdentityKey("AWS::Logs::LogGroup", group, "us-east-1", INSTALL), identity ?? null],
    ]);
    const lines = await expiredAfterHub(
      w.aws,
      { account: ESTATE_ACCOUNT, region: "us-east-1", install: INSTALL, partition: "aws" },
      {},
      {
        v: 1,
        install_id: INSTALL,
        release: "v0.1.0",
        inventory_at: "2026-12-16T08:00:00Z",
        refusal: null,
        offer: null,
        steps: [
          {
            n: 1,
            phase: "stacks",
            action: "delete_retained",
            by: "administrator",
            kind: "AWS::Logs::LogGroup",
            target: "LedgerLogGroup",
            id: group,
            count: 1,
            usd_month: null,
            quarantined: false,
            place: { account: ESTATE_ACCOUNT, region: "us-east-1" },
          },
        ],
        survivors: [],
        trail: { state: "none" },
        complete: true,
        not_read: [],
        price_basis: "test",
        usd_month_removed: 0,
        usd_month_kept: 0,
      },
      () => false,
      { roleId: "AROAEXAMPLE", stacks: {} },
      {
        admin: w.aws,
        signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport: w.transport }),
        account: ESTATE_ACCOUNT,
        region: "us-east-1",
        identities,
      },
      () => Date.parse("2026-12-16T08:00:00Z"),
    );
    const unprotectIdx = lines.findIndex((line) =>
      line.includes(
        `logs put-log-group-deletion-protection --log-group-identifier ${group} --no-deletion-protection-enabled`,
      ),
    );
    const deleteIdx = lines.findIndex((line) => line.includes(`logs delete-log-group --log-group-name ${group}`));
    expect(unprotectIdx).toBeGreaterThanOrEqual(0);
    expect(deleteIdx).toBeGreaterThan(unprotectIdx);
  });

  it("omits PutLogGroupDeletionProtection in manual expired-window instructions for non-ledger log groups", async () => {
    const otherGroup = `/wardensec/other/${INSTALL}`;
    const { w, ops } = protectedSetup({ groupName: otherGroup });
    const identity = await ops.approveIdentity("AWS::Logs::LogGroup", otherGroup, "us-east-1", INSTALL);
    expect(identity).toBeDefined();
    const identities = new Map<string, string | null>([
      [retainedIdentityKey("AWS::Logs::LogGroup", otherGroup, "us-east-1", INSTALL), identity ?? null],
    ]);
    const lines = await expiredAfterHub(
      w.aws,
      { account: ESTATE_ACCOUNT, region: "us-east-1", install: INSTALL, partition: "aws" },
      {},
      {
        v: 1,
        install_id: INSTALL,
        release: "v0.1.0",
        inventory_at: "2026-12-16T08:00:00Z",
        refusal: null,
        offer: null,
        steps: [
          {
            n: 1,
            phase: "stacks",
            action: "delete_retained",
            by: "administrator",
            kind: "AWS::Logs::LogGroup",
            target: "OtherLogGroup",
            id: otherGroup,
            count: 1,
            usd_month: null,
            quarantined: false,
            place: { account: ESTATE_ACCOUNT, region: "us-east-1" },
          },
        ],
        survivors: [],
        trail: { state: "none" },
        complete: true,
        not_read: [],
        price_basis: "test",
        usd_month_removed: 0,
        usd_month_kept: 0,
      },
      () => false,
      { roleId: "AROAEXAMPLE", stacks: {} },
      {
        admin: w.aws,
        signed: signedClientOf({ credentials: () => Promise.resolve(CREDS), transport: w.transport }),
        account: ESTATE_ACCOUNT,
        region: "us-east-1",
        identities,
      },
      () => Date.parse("2026-12-16T08:00:00Z"),
    );
    expect(lines.some((line) => line.includes("put-log-group-deletion-protection"))).toBe(false);
    expect(lines.some((line) => line.includes(`logs delete-log-group --log-group-name ${otherGroup}`))).toBe(true);
  });
});
