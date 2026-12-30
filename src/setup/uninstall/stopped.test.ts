import { readdirSync, readFileSync } from "node:fs";
import { assert, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
  ADMIN,
  ADVISORIES,
  AUTH,
  afterGo,
  bucket,
  DEPLOY,
  defaultBuckets,
  EDGE_LOGS,
  FILES,
  freshDeployRole,
  hub,
  hubResources,
  ID,
  JOURNAL,
  KEY,
  KEY_ALIAS,
  LOG_GROUP,
  POOL,
  REGION,
  release,
  run,
  SECRETS_ALIAS,
  SECRETS_KEY,
  SIGNED,
  SPOOL,
  STATE,
  stoppedAfterA02,
  tagged,
  ZONE,
} from "../../../fixtures/setup/stopped-estate.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { GENESIS_CLAIM_KEY } from "../../authority/kernel/genesis-claim.js";
import { AwsError } from "../../awslite/http.js";
import { ORG_POLICIES_STAY } from "../../footprint/organization-words.js";
import { SURVIVOR_SENTENCES } from "../../footprint/uninstall-words.js";
import { FakeCluster } from "../../gate/kube/__fixtures__/apiserver-defaults.js";
import { readStoppedAuthority, uninstallOperations } from "../../gate/retire/uninstall.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { recordedProtectionChange } from "../../install/__fixtures__/edge-protection.js";
import { assumeUninstallInstaller, uninstallBucketPolicies } from "../../install/__fixtures__/uninstall-policy.js";
import { isUninstallWrite } from "../../install/__fixtures__/uninstall-writes.js";
import { AWS_SDK_CLIENTS, AwsCallError, type AwsService, type SdkLoader } from "../../install/aws-call.js";
import { AwsWriterUnverified } from "../../install/aws-writer-freeze.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { RELEASE_FOUNDATION_STACK, STACK_NAMES } from "../../install/contract.js";
import {
  fuseLast,
  LEASE_TTL_SECONDS,
  markerKey,
  markerValue,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WindowJournalHold,
  windowPolicySets,
} from "../../install/deploy-window.js";
import { callerWindowPort, openHeldWindow } from "../../install/deploy-window-caller.js";
import { INITIAL_EMBERS_DESCRIPTION, resetToken } from "../../install/embers.js";
import { FENCE_POLICY_KIND, fenceArn } from "../../install/fence-policy.js";
import { refOf } from "../../install/kube/address.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import { removalToken, retainCertificateRemovalToken } from "../../install/removal-target.js";
import type { RetainedOps } from "../../install/retained.js";
import { callerWindowJournal } from "../../install/window-journal-caller.js";
import { sha256Hex } from "../../model/primitives.js";
import { CREDS, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_BUCKET, ESTATE_NOW } from "../__fixtures__/bootstrap-estate.js";
import { observeUpdate } from "../__fixtures__/observe-update.js";
import { type FakeBucket, memoryNamesIo, type RetainedWorld, retainedWorld } from "../__fixtures__/retained-estate.js";
import { missingStackError, SdkError } from "../__fixtures__/sdk.js";
import { NO_GENESIS } from "../a17-walk.js";
import { setupAws } from "../aws.js";
import { runA02, startReleaseFoundationDrain } from "../bootstrap/index.js";
import { CREDENTIALS_PKG } from "../credentials.js";
import { carrierReader, readInstallId } from "../install-id.js";
import { openJournal } from "../journal.js";
import { uninstallEntry } from "../uninstall-entry.js";
import { ORIGINAL_MACHINE } from "../uninstall-words.js";
import {
  EDGE_CERTIFICATE_UUID,
  type EdgeRow,
  edgeCertificate,
  edgeDeleteFailedEvent,
  edgeRollbackFailed,
  edgeRollbackFailedEvents,
} from "./__fixtures__/edge-rollback-failed.js";
import { certificatesJournal } from "./console-certificate.js";
import { verifyRows } from "./leftovers.js";
import { batchRecorder, nameProof, resourceProof, stoppedApproval } from "./local-approval.js";
import { installsWithNames, NAMES_FILE, type NameRow, namesText, readNames } from "./names.js";
import { delegationWithdrawn } from "./parent-dns.js";
import { ADMINISTRATOR_REMOVAL_GUIDE } from "./read-report.js";
import { STOPPED_LEAVES, STOPPED_ORDER, type StoppedDeps, stoppedUninstall } from "./stopped.js";
import { currentProtocolGate } from "./stopped-plan.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";
import * as windowFreeze from "./window-freeze.js";

// Restore the stack name when passing the estate's normalized absence through a simulated SDK client.
function sdkFailure(error: unknown, stack: unknown) {
  if (!(error instanceof AwsCallError)) return error;
  if (error.service === "cloudformation" && error.code === "ValidationError" && error.detail === "Stack does not exist")
    return missingStackError(stack);
  return new SdkError(error.code, error.httpStatus ?? 400);
}

/** A home whose setup recorded this install's id, and no removal of it. */
const homeOf = (install: string) => {
  const names = memoryNamesIo();
  names.write(`${JOURNAL}/install-id`, `${install}\n`);
  return names;
};

describe("warden uninstall of an install that stopped before the first signature", () => {
  it.each([true, false])(
    "resumes a saved Kubernetes approval and asks only for additions (added=%s)",
    async (added) => {
      const { e, world } = await stoppedAfterA02();
      const gate = e.stacks.get("wardensec-gate");
      if (!gate) throw new Error("missing fixture gate");
      gate.parameters.BootstrapObjectUIDs = "{}";
      const names = memoryNamesIo();
      const original = "ClusterRole/wardensec-gate role-uid";
      const extra = "ValidatingAdmissionPolicyBinding/wardensec-guard-shared shared-uid";
      let current = [original];
      let interrupted = true;
      const verify: NonNullable<StoppedDeps["verifyFrozenCluster"]> = async (_cluster, _scope, controls) => {
        await Promise.resolve();
        controls?.preview?.(current);
        if (controls?.remove) {
          if (interrupted) throw new AwsWriterUnverified("interrupted removal");
          expect(controls.expected).toEqual(current);
        }
      };
      expect((await run(e, world, "abcd2345", { names, verifyFrozenCluster: verify })).r.state).toBe("stopped");
      if (added) current = [original, extra];
      const asks: string[] = [];
      if (added) {
        const mutations = names.ops.length;
        const declined = await run(e, world, "cancel", { names, verifyFrozenCluster: verify, asks });
        expect(declined.r.state).toBe("not_executed");
        expect(asks).toHaveLength(1);
        expect(names.ops).toHaveLength(mutations);
        asks.length = 0;
        expect((await run(e, world, "abcd2345", { names, verifyFrozenCluster: verify, asks })).r.state).toBe("stopped");
        expect(asks).toHaveLength(1);
        asks.length = 0;
      }
      interrupted = false;
      const removed = await run(e, world, "abcd2345", { names, verifyFrozenCluster: verify, asks });
      expect(removed.r.state).toBe("removed");
      expect(asks).toEqual([]);
      // The organization's policies are said to stay whatever the cluster still holds.
      expect(removed.text).toContain(ORG_POLICIES_STAY);
    },
  );

  it("refuses a stopped install whose cluster writers are unread before any receipt drain", async () => {
    const { e, world } = await stoppedAfterA02();
    const requests: (string | null)[] = [];
    const result = await run(e, world, "abcd2345", {
      stopUnsigned: (_install, _hub, digest) => {
        requests.push(digest);
        return Promise.resolve("stopped");
      },
      verifyFrozenCluster: (_cluster, _scope, controls) =>
        controls?.preview ? Promise.resolve() : Promise.reject(new AwsWriterUnverified("CronJob/wardensec")),
    });
    expect(result.r).toMatchObject({
      state: "stopped",
      removed: [],
      detail: expect.stringContaining("CronJob/wardensec"),
    });
    expect(requests).toEqual([null]);
    expect(e.aws.calls.some((call) => call.action === "DeleteStack")).toBe(false);
  });

  function earlyFoundation(status: string) {
    const world = new WindowWorld(ESTATE_ACCOUNT);
    const e = bootstrapEstate({});
    e.stacks.set(RELEASE_FOUNDATION_STACK, {
      status,
      parameters: { InstallId: "abcd2345", ReleaseCustodyStage: "admit" },
      outputs: status === "CREATE_COMPLETE" ? { ReleaseBucketName: ESTATE_BUCKET, DeployWindowProtocol: "3" } : {},
      resources: {},
    });
    return { e, world };
  }

  it.each(["ROLLBACK_COMPLETE", "REVIEW_IN_PROGRESS"])(
    "deletes only the empty foundation in %s without draining a bucket",
    async (status) => {
      const { e, world } = earlyFoundation(status);
      const result = await run(e, world, "abcd2345");
      expect(result.r, result.text).toMatchObject({ state: "removed", removed: [RELEASE_FOUNDATION_STACK] });
      expect(e.stacks.size).toBe(0);
      expect(e.aws.calls.filter((c) => c.input.Bucket === ESTATE_BUCKET)).toEqual([]);
    },
  );

  it("recognizes a lone serial foundation, freezes its unbound admission and drains it before deletion", async () => {
    const { e, world } = earlyFoundation("CREATE_COMPLETE");
    const freeze = vi.spyOn(windowFreeze, "freezeUnboundAdmission").mockResolvedValue({
      version: "frozen",
      approved: { bucket: ESTATE_BUCKET, versions: [{ Key: "deploy-window.json", VersionId: "frozen" }] },
    });
    const drain = vi.spyOn(windowFreeze, "emptySerialFoundation").mockResolvedValue();
    const result = await run(e, world, "abcd2345");
    expect(result.r, result.text).toMatchObject({ state: "removed", removed: [RELEASE_FOUNDATION_STACK] });
    expect(freeze).toHaveBeenCalledOnce();
    expect(drain).toHaveBeenCalledWith(
      expect.objectContaining({ frozenVersion: "frozen", scope: expect.objectContaining({ deployRoleSuffix: "V2" }) }),
    );
    expect(e.stacks.size).toBe(0);
  });

  it.each([59, 210, 240, 300])(
    "keeps the foundation and names renewal with %i seconds left before proposal",
    async (seconds) => {
      const { e, world } = earlyFoundation("CREATE_COMPLETE");
      const freeze = vi.spyOn(windowFreeze, "freezeUnboundAdmission");
      const result = await run(e, world, "abcd2345", { serialSession: { expires: ESTATE_NOW + seconds * 1000 } });
      expect(result.r, result.text).toMatchObject({
        state: "stopped",
        detail: "Refresh your AWS sign-in to continue.",
      });
      expect(freeze).not.toHaveBeenCalled();
      expect(e.aws.calls.some((c) => c.action === "CreateChangeSet" || c.action === "DeleteStack")).toBe(false);
    },
  );

  it("preserves the typed session stop if a slow foundation proposal consumes the execution margin", async () => {
    const { e, world } = earlyFoundation("CREATE_COMPLETE");
    vi.spyOn(windowFreeze, "freezeUnboundAdmission").mockResolvedValue({
      version: "frozen",
      approved: { bucket: ESTATE_BUCKET, versions: [{ Key: "deploy-window.json", VersionId: "frozen" }] },
    });
    const calls: string[] = [];
    vi.spyOn(windowFreeze, "emptySerialFoundation").mockImplementation(async ({ window, sleep, id }) => {
      const aws: StoppedDeps["aws"] = {
        async call(_service, action, _input, output) {
          calls.push(action);
          if (action === "CreateChangeSet") {
            await sleep(61_000);
            return output.parse({ Id: "change", StackId: id });
          }
          if (action === "DescribeChangeSet")
            return output.parse({
              Status: "CREATE_COMPLETE",
              ExecutionStatus: "AVAILABLE",
              StackId: id,
              Changes: [
                {
                  Type: "Resource",
                  ResourceChange: {
                    Action: "Modify",
                    LogicalResourceId: "ReleaseBucketPolicy",
                    ResourceType: "AWS::S3::BucketPolicy",
                    Replacement: "False",
                  },
                },
              ],
            });
          throw Error("unexpected execution");
        },
      };
      await startReleaseFoundationDrain(
        { aws, window, sleep, region: REGION, confirm: async () => true },
        {
          StackName: RELEASE_FOUNDATION_STACK,
          StackId: id,
          StackStatus: "CREATE_COMPLETE",
          Parameters: [
            { ParameterKey: "SetupCustodianArn", ParameterValue: ADMIN },
            { ParameterKey: "ReleaseCustodyStage", ParameterValue: "admit" },
          ],
        },
        async () => undefined,
      );
    });
    const result = await run(e, world, "abcd2345", { serialSession: { expires: ESTATE_NOW + 301_000 } });
    expect(calls, result.text).toEqual(["CreateChangeSet", "DescribeChangeSet"]);
    expect(result.r, result.text).toMatchObject({ state: "stopped", detail: "Refresh your AWS sign-in to continue." });
    expect(e.stacks.has(RELEASE_FOUNDATION_STACK)).toBe(true);
  });

  it("stops before confirmation when a lone foundation's exit inventory cannot be verified", async () => {
    const { e, world } = earlyFoundation("CREATE_COMPLETE");
    const asks: string[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (service === "s3" && input.Bucket === ESTATE_BUCKET)
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return e.aws.call(service, action, input, output, opts);
      },
    };
    const result = await run(e, world, "abcd2345", { aws, asks });
    expect(result.r, result.text).toMatchObject({
      state: "unconfirmed",
      detail: expect.stringContaining("foundation exit"),
    });
    expect(asks).toEqual([]);
    expect(e.aws.calls.some((c) => isUninstallWrite(c.action))).toBe(false);
  });

  it("keeps an outputless completed foundation behind the preview guard", async () => {
    const { e, world } = earlyFoundation("UPDATE_COMPLETE");
    const result = await run(e, world, "abcd2345");
    expect(result.text).toContain("earlier preview release");
    expect(e.stacks.has(RELEASE_FOUNDATION_STACK)).toBe(true);
  });

  it("refuses an earlier preview gate before any write or confirmation", async () => {
    const { e, world } = await stoppedAfterA02();
    const gate = e.stacks.get(STACK_NAMES.gate);
    if (!gate) throw new Error("missing gate");
    delete gate.outputs.DeployWindowProtocol;
    const asks: string[] = [];
    const start = e.aws.calls.length;
    const result = await run(e, world, "abcd2345", { asks });
    expect(result.text).toContain("earlier preview release");
    expect(asks).toEqual([]);
    expect(e.aws.calls.slice(start).some((c) => ["PutObject", "DeleteStack", "TagRole"].includes(c.action))).toBe(
      false,
    );
  });

  // The live ECS stop: this release's gate create rolled back (ROLLBACK_COMPLETE reports no outputs), and the removal
  // of that very install refused it as "created by an earlier preview release".
  it.each([
    { what: "its own deploy role and suffix", suffix: undefined, role: undefined, earlier: false },
    { what: "another suffix", suffix: "V2", role: undefined, earlier: true },
    { what: "another role", suffix: undefined, role: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Someone`, earlier: true },
  ])(
    "reads a gate whose create rolled back under $what as this release's, or refuses it",
    async ({ suffix, role, earlier }) => {
      const { e, world } = await stoppedAfterA02();
      const gate = e.stacks.get(STACK_NAMES.gate);
      if (!gate) throw new Error("missing gate");
      gate.status = "ROLLBACK_COMPLETE";
      gate.outputs = {};
      gate.resources = {};
      if (suffix !== undefined) gate.parameters.DeployRoleSuffix = suffix;
      if (role !== undefined) gate.role = role;
      const start = e.aws.calls.length;
      const result = await run(e, world, "abcd2345");
      if (earlier) {
        expect(result.text).toContain("earlier preview release");
        expect(e.aws.calls.slice(start).some((c) => ["PutObject", "DeleteStack", "TagRole"].includes(c.action))).toBe(
          false,
        );
        return;
      }
      expect(result.text).not.toContain("earlier preview release");
      expect(result.r, result.text).toMatchObject({ state: "removed" });
      expect(e.stacks.has(STACK_NAMES.gate)).toBe(false);
    },
  );

  // Only a gate whose create failed reports no outputs because it never finished: an outputless gate that completed is
  // not inferred to be this protocol's, whatever its role and suffix say.
  it.each([
    ["ROLLBACK_COMPLETE", {}, true],
    ["ROLLBACK_FAILED", {}, true],
    ["CREATE_FAILED", {}, true],
    ["DELETE_FAILED", {}, true],
    ["CREATE_COMPLETE", {}, false],
    ["UPDATE_COMPLETE", {}, false],
    ["UPDATE_ROLLBACK_COMPLETE", {}, false],
    ["ROLLBACK_COMPLETE", { RoleARN: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy` }, false],
    ["ROLLBACK_COMPLETE", { install: "bbbb2345" }, false],
    ["ROLLBACK_COMPLETE", { suffix: "" }, false],
    ["ROLLBACK_COMPLETE", { output: true }, false],
  ] as const)(
    "infers an outputless %s gate's protocol only from a failed create: %j -> %s",
    (status, change, inferred) => {
      const v2 = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-DeployV2`;
      const over = change as { RoleARN?: string; install?: string; suffix?: string; output?: true };
      const gate = {
        StackName: STACK_NAMES.gate,
        StackId: `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:stack/wardensec-gate/00000000-0000-4000-8000-000000000001`,
        StackStatus: status,
        RoleARN: over.RoleARN ?? v2,
        Parameters: [
          { ParameterKey: "InstallId", ParameterValue: over.install ?? "abcd2345" },
          { ParameterKey: "DeployRoleSuffix", ParameterValue: over.suffix ?? "V2" },
        ],
        Outputs: over.output ? [{ OutputKey: "GateFunctionName", OutputValue: "wardensec-gate" }] : [],
      };
      const scope = {
        partition: "aws",
        account: ESTATE_ACCOUNT,
        region: REGION,
        install: "abcd2345",
        deployRoleSuffix: "V2" as const,
      };
      expect(currentProtocolGate(gate, new Map(), scope)).toBe(inferred);
      // A review record and a gate that reports its protocol stay this protocol's, whatever else they hold.
      expect(currentProtocolGate({ ...gate, StackStatus: "REVIEW_IN_PROGRESS" }, new Map(), null)).toBe(true);
      expect(
        currentProtocolGate(
          { ...gate, Outputs: [{ OutputKey: "DeployWindowProtocol", OutputValue: "3" }] },
          new Map(),
          null,
        ),
      ).toBe(true);
    },
  );

  it("reads a Wardensec-DeployV2 gate whose create rolled back as this protocol's, never as an earlier preview", async () => {
    const { e, world } = await stoppedAfterA02(true, true);
    freshDeployRole(e);
    const gate = e.stacks.get(STACK_NAMES.gate);
    if (!gate) throw new Error("missing gate");
    gate.status = "ROLLBACK_COMPLETE";
    gate.outputs = {};
    gate.resources = {};
    gate.parameters.DeployRoleSuffix = "V2";
    gate.role = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-DeployV2`;
    const result = await run(e, world, "abcd2345");
    expect(result.text).not.toContain("earlier preview release");
    expect(result.text).toContain("wardensec-gate");
  });

  it("checks the frozen v2 fuse immediately before the role-deleting stack send", async () => {
    const { e, world } = await stoppedAfterA02();
    const base = e.stacks.get(STACK_NAMES.base);
    if (!base) throw new Error("missing fixture base");
    base.parameters.DeployJournalVersion = "admission-version";
    const order: string[] = [];
    const detach = vi.spyOn(windowFreeze, "detachSerialFuseForBaseDeletion").mockImplementation((input) => {
      expect(input.baseParameters.DeployJournalVersion).toBe("admission-version");
      expect(input.frozenVersion).toBeTruthy();
      order.push("fuse");
      return Promise.resolve();
    });
    const aws: typeof e.aws = {
      ...e.aws,
      call(service, action, input, schema, options) {
        if (
          service === "cloudformation" &&
          action === "DeleteStack" &&
          String(input.StackName).includes("/wardensec-base/")
        )
          order.push("base DeleteStack");
        if (
          service === "cloudformation" &&
          action === "DeleteStack" &&
          String(input.StackName).includes("/wardensec-base-deploy/")
        )
          order.push("policy stack DeleteStack");
        return e.aws.call(service, action, input, schema, options);
      },
    };
    try {
      const out = await run(e, world, "abcd2345", { aws, names: memoryNamesIo() });
      expect(out.r.state, out.text).toBe("removed");
      expect(order).toEqual(["fuse", "base DeleteStack", "policy stack DeleteStack"]);
      expect(detach).toHaveBeenCalledOnce();
    } finally {
      detach.mockRestore();
    }
  });

  // Live: the plan listed wardensec-base-deploy first, then the removal began with the boundaries and stopped at the
  // base without a word about base-deploy. The plan now lists the order the removal follows, and says why.
  it("prints the serial removal order it follows, with base-deploy after the role-deleting base", async () => {
    const { e, world } = await stoppedAfterA02();
    const base = e.stacks.get(STACK_NAMES.base);
    if (!base) throw new Error("missing fixture base");
    base.parameters.DeployJournalVersion = "admission-version";
    const detach = vi.spyOn(windowFreeze, "detachSerialFuseForBaseDeletion").mockResolvedValue(undefined);
    try {
      const out = await run(e, world, "abcd2345", { names: memoryNamesIo() });
      expect(out.r.state, out.text).toBe("removed");
      const lines = out.text.split("\n");
      const at = lines.findIndex((line) => line.includes("removing the approved stacks in this order:"));
      const planned = lines
        .slice(at + 1)
        .filter((line) => /^ {2}wardensec-/.test(line))
        .map((line) => line.trim().split(" ")[0] ?? "");
      const started = lines.flatMap((line) => /^Starting removal of (\S+)\.$/.exec(line)?.[1] ?? []);
      expect(planned.indexOf("wardensec-base")).toBeLessThan(planned.indexOf("wardensec-base-deploy"));
      expect(started).toEqual(planned.filter((name) => started.includes(name)));
      expect(started).toContain("wardensec-base-deploy");
      expect(lines.find((line) => line.startsWith("  wardensec-base-deploy "))).toContain(
        "after wardensec-base: it holds the deploy fuse",
      );
    } finally {
      detach.mockRestore();
    }
  });

  it("resumes the original freeze after S3 accepts it but the administrator loses the reply", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    const start = e.aws.calls.length;
    let interrupted = false;
    const aws: typeof e.aws = {
      ...e.aws,
      async call(service, action, input, schema, options) {
        const result = await e.aws.call(service, action, input, schema, options);
        if (!interrupted && action === "PutObject" && input.Key === "deploy-window.json") {
          interrupted = true;
          throw new Error("lost acknowledgement");
        }
        return result;
      },
    };
    expect((await run(e, world, "abcd2345", { names, aws })).r.state).toBe("stopped");
    expect(interrupted).toBe(true);
    const resumed = await run(e, world, "abcd2345", { names });
    expect(resumed.r.state, resumed.text).toBe("removed");
    expect(
      e.aws.calls.slice(start).filter((c) => c.action === "PutObject" && c.input.Key === "deploy-window.json"),
    ).toHaveLength(1);
  });

  it("rebuilds the freeze inventory after a competing conditional write and resumes after the lost freeze reply", async () => {
    const { e, world } = await stoppedAfterA02();
    const journal = callerWindowJournal(e.aws, ESTATE_ACCOUNT, "abcd2345", REGION);
    await journal.initialize();
    const names = memoryNamesIo();
    let readBase = false;
    let raced = false;
    let committed = false;
    const conditions: unknown[] = [];
    const aws: typeof e.aws = {
      ...e.aws,
      async call(service, action, input, schema, options) {
        if (action === "PutObject" && input.Key === "deploy-window.json") conditions.push(input.IfMatch);
        const reply = await e.aws.call(service, action, input, schema, options);
        if (action === "GetObject" && input.Key === "deploy-window.json") readBase = true;
        if (readBase && !raced && action === "ListObjectVersions" && input.Bucket === ESTATE_BUCKET) {
          raced = true;
          await journal.write({ actor: "gate", action: "tag", target: "receipt", at: 1 }, () => Promise.resolve());
        }
        if (action === "PutObject" && input.Key === "deploy-window.json" && !committed) {
          committed = true;
          throw new Error("lost accepted freeze reply");
        }
        return reply;
      },
    };
    expect((await run(e, world, "abcd2345", { aws, names })).r.state).toBe("stopped");
    expect(committed).toBe(true);
    expect(conditions).toHaveLength(2);
    expect(conditions[0]).not.toEqual(conditions[1]);
    expect(typeof conditions[1]).toBe("string");
    const resumed = await run(e, world, "abcd2345", { aws, names });
    expect(resumed.r.state, resumed.text).toBe("removed");
    expect(conditions).toHaveLength(2);
  });

  it("resumes a protocol-generation approval from before freeze without writing a marker", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    await expect(
      run(e, world, "abcd2345", {
        names,
        onLine(line) {
          if (line.startsWith("Starting removal of")) throw new Error("paused");
        },
      }),
    ).rejects.toThrow("paused");
    const path = `${JOURNAL}/abcd2345/uninstall-stopped-approval`;
    const approval = JSON.parse(names.read(path) ?? "null");
    expect(approval.window_protocol).toBe(1);
    expect(approval.freeze_release).toBe(true);
    delete approval.freeze_release;
    names.write(path, JSON.stringify(approval));
    e.objects.delete("deploy-window.json");
    const before = e.aws.calls.length;
    const resumed = await run(e, world, "abcd2345", { names });
    expect(resumed.r.state, resumed.text).toBe("removed");
    expect(
      e.aws.calls.slice(before).some((c) => c.action === "PutObject" && c.input.Key === "deploy-window.json"),
    ).toBe(false);
  });

  it("reconciles an orphaned deploy policy before resuming stack deletion after the writer freeze", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    let verified = false;
    await expect(
      run(e, world, "abcd2345", {
        names,
        verifyFrozenCluster: () => {
          verified = true;
          return Promise.resolve();
        },
        onLine(line) {
          if (line.startsWith("Starting removal of")) throw new Error("interrupted after writer verification");
        },
      }),
    ).rejects.toThrow("interrupted after writer verification");
    expect(verified).toBe(true);
    world.attached.add(world.policyArns[0] as string);
    world.calls.length = 0;
    const journal: { action: string; state: string; at: number }[] = [];
    const resumed = await run(e, world, "abcd2345", {
      names,
      window: (port) => ({
        ...port,
        recordWrite: (_key, entry) => {
          journal.push(entry);
        },
      }),
    });
    const firstEmpty = journal.find((entry) => entry.action === "empty");
    const firstRelease = journal.find((entry) => entry.action === "untag" && entry.state === "confirmed");
    expect(firstEmpty).toBeDefined();
    expect(firstRelease).toBeDefined();
    expect((firstRelease?.at ?? 0) - (firstEmpty?.at ?? 0)).toBeGreaterThanOrEqual(WINDOW_CLOSURE_SETTLEMENT_MS);
    expect(resumed.r.state, resumed.text).toBe("removed");
    expect(resumed.text).toContain("1 temporary policy detached");
    expect(world.attached.size).toBe(0);
    expect(world.calls.find((call) => /^(Attach|Detach)RolePolicy/.test(call))).toBe(
      "DetachRolePolicy Wardensec-Deploy-1",
    );
  });

  it("removes a stopped earlier install without requiring a Kubernetes creation receipt", async () => {
    const { e, world } = await stoppedAfterA02();
    const cluster = new FakeCluster();
    cluster.put({ apiVersion: "v1", kind: "Namespace", metadata: { name: "wardensec" } });
    const schedule = {
      apiVersion: "batch/v1",
      kind: "CronJob",
      metadata: { name: "wardensec", namespace: "wardensec" },
      spec: { schedule: "0 * * * *", suspend: true },
    };
    const stored = await cluster.apply(schedule);
    if (!stored.ok) throw new Error("the earlier server-side apply failed");
    const live = cluster.live.get("CronJob/wardensec/wardensec");
    if (!live) throw new Error("the earlier schedule is missing");
    const metadata = live.metadata as { managedFields: Record<string, unknown>[] };
    expect(metadata.managedFields.filter((field) => field.manager === "wardensec-gate")).toEqual([
      expect.objectContaining({ operation: "Apply" }),
    ]);
    metadata.managedFields.push({
      manager: "cronjob-controller",
      operation: "Update",
      apiVersion: "batch/v1",
      subresource: "status",
      fieldsType: "FieldsV1",
      fieldsV1: { "f:status": {} },
    });
    const before = structuredClone(live);
    const read = vi.fn(async () => {
      const held = await cluster.get(refOf(schedule));
      expect(held?.spec).toMatchObject({ suspend: true });
    });
    const result = await run(e, world, "abcd2345", { verifyFrozenCluster: read });
    expect(result.r.state, result.text).toBe("removed");
    // Three reads, each with its own job: name the writers before the approval, freeze them inside the approved window,
    // and check once more, without a write, after every other writer is paused.
    const controls = read.mock.calls.map((call) => (call as unknown[])[2] as Record<string, unknown>);
    expect(controls).toHaveLength(3);
    expect(typeof controls[0]?.preview).toBe("function");
    expect(typeof controls[1]?.beforeWrite).toBe("function");
    expect(controls[2]).toHaveProperty("beforeWrite", undefined);
    expect(await cluster.get(refOf(schedule))).toEqual(before);
    expect(cluster.calls.filter((call) => call.startsWith("APPLY "))).toEqual(["APPLY CronJob/wardensec/wardensec"]);
    expect(result.text).toContain("no approved Kubernetes inventory");
  });

  it("says a stack was deleted when only its deploy window's close could not be verified", async () => {
    const { e, world } = await stoppedAfterA02();
    world.failing.set("UntagRole", "Throttling");
    const { r, text, names } = await run(e, world, "abcd2345");
    expect(r.state, text).toBe("stopped");
    if (r.state !== "stopped") throw new Error("expected stopped");
    expect(r.detail).toBe(
      "wardensec-gate was deleted. Warden could not confirm its temporary deploy permissions were closed.",
    );
    // The screen says what happened and what to do. What the window still held goes to the local removal record.
    expect(text).toContain(
      "Run `warden uninstall` again: it continues from what is left. Warden's temporary deploy permissions are still closing; if you run it before they have closed, it tells you the exact time to run it again. Sign in to AWS again first if your session is short.",
    );
    expect(text).not.toMatch(/once the cause is gone|not verified closed|\blease|marker|attachment record/);
    const receipts = (names.read(`${JOURNAL}/abcd2345/uninstall-stopped-receipts.ndjson`) ?? "")
      .split("\n")
      .filter(Boolean)
      .map((row) => JSON.parse(row) as { target?: string; kind?: string; outcome?: string });
    const held = receipts.filter((row) => row.target === "deploy-window");
    expect(held).toHaveLength(1);
    expect(held[0]).toMatchObject({ kind: "report-error" });
    expect(held[0]?.outcome).toMatch(/Throttling|lease|marker|attachment/);
  });

  it("ends the approval screen with what stays, then the estimate, and warns when the session is shorter", async () => {
    const { e, world } = await stoppedAfterA02();
    const short = await run(e, world, "cancel", { serialSession: { expires: ESTATE_NOW + 3 * 60_000 } });
    const rows = short.beforeAsk.split("\n");
    const order = rows.findIndex((row) => row.includes("removing the approved stacks in this order:"));
    const estimate = rows.findIndex((row) => row.startsWith("Estimate: about "));
    const leaves = rows.findIndex((row) => row.startsWith("What this does not reach"));
    expect(order).toBeGreaterThan(-1);
    expect(leaves).toBeGreaterThan(order);
    expect(estimate).toBeGreaterThan(leaves);
    // The stacks are named without their ARNs: the approval is by install id, and the journal holds the identities.
    expect(short.beforeAsk).not.toContain("arn:aws:cloudformation:");
    expect(rows[order + 1]).toMatch(/^ {2}wardensec-[a-z-]+ \([A-Z_]+\)/);
    const minutes = Number(/^Estimate: about (\d+) minutes/.exec(rows[estimate] ?? "")?.[1]);
    expect(minutes).toBeGreaterThan(3);
    expect(rows.slice(estimate + 1)).toEqual([
      `Removing this install usually takes about ${minutes} min, and your AWS session ends in 3 min, at ${new Date(ESTATE_NOW + 3 * 60_000).toISOString().slice(11, 16)} UTC: the removal will stop then, and running \`warden uninstall\` on this machine after you sign in again continues from where it stopped; to finish in one run, start from a session that lasts longer.`,
    ]);

    const long = await run(e, world, "cancel", { serialSession: { expires: ESTATE_NOW + 6 * 3_600_000 } });
    expect(long.beforeAsk.split("\n").at(-1)).toMatch(/^Estimate: about \d+ minutes/);
    const unknown = await run(e, world, "cancel");
    expect(unknown.beforeAsk.split("\n").at(-1)).toMatch(/^Estimate: about \d+ minutes/);
  });

  it("closes the window an earlier step of this removal left open, then removes the stack, and leaves another's", async () => {
    const { e, world } = await stoppedAfterA02();
    // An earlier run's close failed after its delete of a stack this removal approved: its marker is still on the role.
    const gateId = e.stackIdOf("wardensec-gate");
    const own = {
      region: REGION,
      stack: "wardensec-gate",
      token: removalToken(gateId, "abcd2345"),
      exact: { stackId: gateId, owner: "abcd2345" },
    };
    world.tags.set(markerKey(own), markerValue(own));
    const { r, text } = await run(e, world, "abcd2345");
    expect(r.state, text).toBe("removed");
    expect(world.markers()).toEqual([]);

    // A marker of another install is never taken for this removal's own: the step stops and names what holds it.
    const next = await stoppedAfterA02();
    const foreign = {
      region: REGION,
      stack: "wardensec-gate",
      token: removalToken(gateId, "zzzz2345"),
      exact: { stackId: gateId, owner: "zzzz2345" },
    };
    next.world.tags.set(markerKey(foreign), markerValue(foreign));
    const held = await run(next.e, next.world, "abcd2345");
    expect(held.r.state, held.text).toBe("stopped");
    expect(held.text).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(next.world.markers()).toHaveLength(1);
  });

  it("leaves window policies attached when no marker proves who opened the window", async () => {
    const { e, world } = await stoppedAfterA02();
    for (const arn of world.policyArns) world.attached.add(arn);
    const start = world.calls.length;
    const { r, text } = await run(e, world, "abcd2345");
    expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.cluster });
    expect(text).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(
      world.calls.slice(start).filter((c) => /^(TagRole|UntagRole|AttachRolePolicy|DetachRolePolicy) /.test(c)),
    ).toEqual([]);
    expect([...world.attached]).toEqual(world.policyArns);
  });

  it.each([3, 4])("leaves the window alone if its own marker disappears on role read %i", async (disappears) => {
    const { e, world } = await stoppedAfterA02();
    const stack = STACK_NAMES.gate;
    const stackId = e.stackIdOf(stack);
    const marker = {
      region: REGION,
      stack,
      token: removalToken(stackId, "abcd2345"),
      exact: { stackId, owner: "abcd2345" },
    };
    world.tags.set(markerKey(marker), markerValue(marker));
    for (const arn of world.policyArns) world.attached.add(arn);
    let reads = 0;
    const start = world.calls.length;
    const { r, text } = await run(e, world, "abcd2345", {
      window: (port) => ({
        ...port,
        roleTags: () => {
          if (++reads === disappears) world.tags.delete(markerKey(marker));
          return port.roleTags();
        },
      }),
    });
    expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.cluster });
    expect(text).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(
      world.calls.slice(start).filter((c) => /^(TagRole|UntagRole|AttachRolePolicy|DetachRolePolicy) /.test(c)),
    ).toEqual([]);
    expect([...world.attached]).toEqual(world.policyArns);
  });

  it.each([
    ["a previous stack incarnation", false, removalToken],
    ["a certificate-retention token on a non-edge stack", true, retainCertificateRemovalToken],
  ] as const)("leaves a same-install window held by %s", async (_label, approved, tokenize) => {
    const { e, world } = await stoppedAfterA02();
    const stack = STACK_NAMES.gate;
    const id = e.stackIdOf(stack);
    const stackId = approved ? id : id.replace(/[^/]+$/, "10000000-0000-0000-0000-000000000001");
    const marker = {
      region: REGION,
      stack,
      token: tokenize(stackId, "abcd2345"),
      exact: { stackId, owner: "abcd2345" },
    };
    world.tags.set(markerKey(marker), markerValue(marker));
    for (const arn of world.policyArns) world.attached.add(arn);
    const { r, text } = await run(e, world, "abcd2345");
    expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.cluster });
    expect(text).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(world.tags.get(markerKey(marker))).toBe(markerValue(marker));
    expect([...world.attached]).toEqual(world.policyArns);
  });

  it("closes a submitted failed attempt's window after the journal rotates to the next delete token", async () => {
    const { e, world } = await stoppedAfterA02();
    const install = "abcd2345";
    const stack = STACK_NAMES.cluster;
    const id = e.stackIdOf(stack);
    const live = e.stacks.get(stack);
    assert(live);
    const names = memoryNamesIo();
    const journal = targetsJournal(
      names,
      JOURNAL,
      { install, account: ESTATE_ACCOUNT, region: REGION, partition: "aws" },
      "stopped",
    );
    const tokens: string[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && input.StackName === id) {
          const token = String(input.ClientRequestToken);
          tokens.push(token);
          if (tokens.length <= 2) {
            live.status = "DELETE_FAILED";
            e.events.set(stack, [
              ...(e.events.get(stack) ?? []),
              {
                LogicalResourceId: stack,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "DELETE_FAILED",
                ClientRequestToken: token,
              },
            ]);
            if (tokens.length === 2) world.failing.set("UntagRole", "Throttling");
            return Promise.resolve(output.parse({}));
          }
        }
        return e.aws.call(service, action, input, output, opts);
      },
    };

    const first = await run(e, world, install, { aws, names });
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: stack });
    expect(world.markers()).toEqual([]);
    const second = await run(e, world, install, { aws, names });
    expect(second.r, second.text).toMatchObject({ state: "stopped", at: stack });
    // The window's close failed inside the delete: the screen says what that means, and what the window still held
    // (its lease and marker) goes to the local removal record.
    expect(second.text).toContain(
      `${stack} was not removed: Warden could not confirm its temporary deploy permissions were closed.`,
    );
    expect(second.text).toContain("Warden's temporary deploy permissions are still closing;");
    expect(second.text).not.toMatch(/not verified closed|\blease|marker/);
    const held = (names.read(`${JOURNAL}/${install}/uninstall-stopped-receipts.ndjson`) ?? "")
      .split("\n")
      .filter(Boolean)
      .map((row) => JSON.parse(row) as { target?: string; kind?: string; outcome?: string })
      .filter((row) => row.target === "deploy-window");
    expect(held.at(-1)).toMatchObject({ kind: "report-error", outcome: expect.stringMatching(/lease|marker/) });
    const baseToken = removalToken(id, install);
    const failedToken = removalToken(id, install, baseToken);
    expect(tokens).toEqual([baseToken, failedToken]);
    expect(journal.activeAttempt(stack, id)).toBe(failedToken);
    expect(world.markers().map((key) => world.tags.get(key))).toEqual([
      markerValue({ region: REGION, stack, token: failedToken, exact: { owner: install, stackId: id } }),
    ]);

    world.failing.clear();
    world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
    const third = await run(e, world, install, { aws, names });
    expect(third.r, third.text).toMatchObject({ state: "removed" });
    expect(tokens).toEqual([baseToken, failedToken, removalToken(id, install, failedToken)]);
    expect(world.markers()).toEqual([]);
  });

  it("counts a stack as removed when its retried delete completed and only the window's close failed", async () => {
    const { e, world } = await stoppedAfterA02();
    const install = "abcd2345";
    const stack = STACK_NAMES.cluster;
    const id = e.stackIdOf(stack);
    const live = e.stacks.get(stack);
    assert(live);
    const names = memoryNamesIo();
    let deletes = 0;
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && input.StackName === id) {
          deletes += 1;
          if (deletes === 1) {
            live.status = "DELETE_FAILED";
            e.events.set(stack, [
              ...(e.events.get(stack) ?? []),
              {
                LogicalResourceId: stack,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "DELETE_FAILED",
                ClientRequestToken: String(input.ClientRequestToken),
              },
            ]);
            return Promise.resolve(output.parse({}));
          }
          // The second delete is the estate's own and completes; the close that follows it does not.
          world.failing.set("UntagRole", "Throttling");
        }
        return e.aws.call(service, action, input, output, opts);
      },
    };
    const first = await run(e, world, install, { aws, names });
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: stack });
    const second = await run(e, world, install, { aws, names });
    expect(second.r, second.text).toMatchObject({ state: "stopped", at: stack });
    if (second.r.state !== "stopped") throw new Error("expected stopped");
    expect(deletes).toBe(2);
    expect(e.stacks.has(stack)).toBe(false);
    // The stack is gone and is said so once, among what was removed; the stop is for the close alone.
    expect(second.r.removed).toContain(stack);
    expect(second.r.left).not.toContain(stack);
    expect(second.r.detail).toBe(
      `${stack} was deleted. Warden could not confirm its temporary deploy permissions were closed.`,
    );
    expect(second.text).toContain(second.r.detail);
    expect(second.text).not.toContain("was not removed");
    const summary = second.text.split("\n").find((row) => row.startsWith("Removed: "));
    expect(summary).toMatch(new RegExp(`^Removed: [^.]*\\b${stack}\\b[^.]*\\. Still there: `));
    expect(summary?.split("Still there: ")[1]).not.toMatch(new RegExp(`\\b${stack}\\b`));
    expect(second.text).toContain("Warden's temporary deploy permissions are still closing;");

    world.failing.clear();
    world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
    const third = await run(e, world, install, { aws, names });
    expect(third.r, third.text).toMatchObject({ state: "removed" });
    expect(deletes).toBe(2);
  });

  it.each([
    ["denied", "AccessDenied", 403],
    ["throttled", "Throttling", 400],
  ] as const)(
    "says both the AWS refusal and the unconfirmed close when a %s delete leaves the window unconfirmed",
    async (_label, code, http) => {
      for (const stack of [STACK_NAMES.cluster, STACK_NAMES.gate]) {
        const { e, world } = await stoppedAfterA02();
        const id = e.stackIdOf(stack);
        const aws: StoppedDeps["aws"] = {
          call(service, action, input, output, opts) {
            if (action === "DeleteStack" && input.StackName === id) {
              world.failing.set("UntagRole", "Throttling");
              return Promise.reject(new AwsCallError(service, action, code, http));
            }
            return e.aws.call(service, action, input, output, opts);
          },
        };
        const { r, text, names } = await run(e, world, "abcd2345", { aws });
        expect(r, text).toMatchObject({ state: "stopped", at: stack });
        if (r.state !== "stopped") throw new Error("expected stopped");
        expect(r.left).toContain(stack);
        // The refusal, by service, call and code.
        expect(text).toContain(`Remove ${stack}\nAWS operation: cloudformation:DeleteStack\nAWS error code: ${code}`);
        // The close, said once, with what to do about it; neither fact stands in for the other.
        expect(text.split("Warden could not confirm its temporary deploy permissions were closed.")).toHaveLength(2);
        expect(text).toContain(
          "Warden's temporary deploy permissions are still closing; if you run `warden uninstall` before they have closed, it tells you the exact time to run it again.",
        );
        expect(text).not.toMatch(/\blease|marker|attachment record/);
        expect(r.detail).toMatch(
          new RegExp(
            `cloudformation:DeleteStack answered ${code} Warden could not confirm its temporary deploy permissions were closed\\.$`,
          ),
        );
        const held = (names.read(`${JOURNAL}/abcd2345/uninstall-stopped-receipts.ndjson`) ?? "")
          .split("\n")
          .filter(Boolean)
          .map((row) => JSON.parse(row) as { target?: string; kind?: string; outcome?: string })
          .filter((row) => row.target === "deploy-window");
        expect(held.length, stack).toBeGreaterThan(0);
        expect(held.at(-1)).toMatchObject({ kind: "report-error" });
        expect(held.at(-1)?.outcome).toMatch(/Throttling|lease|marker|attachment/);
      }
    },
  );

  it("removes the step stacks, the install service, the release store, the deploy policies and the base, in that order", async () => {
    const { e, world } = await stoppedAfterA02();
    expect(e.objects.size).toBeGreaterThan(0);
    const { r, text } = await run(e, world, "abcd2345");
    expect(r, text).toEqual({
      state: "removed",
      removed: [
        "wardensec-cluster",
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base-deploy",
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-base",
      ],
      left: [],
      kept: [],
      retained: [],
    });
    expect([...e.stacks.keys()]).toEqual([]);
    expect(e.objects.size).toBe(0);
    // The plan is said before the typed id, with what this path never reaches.
    expect(text).toContain("Warden will confirm whether install abcd2345 reached its first signature");
    expect(text).toContain("The plan identified no AWS resources to keep.");
    // The store was set to Retiring as Wardensec-Deploy, on its own template, every other value kept.
    const retiring = e.aws.calls.find(
      (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-retiring-"),
    );
    observeUpdate("Retiring and stopped uninstall", "eks", retiring?.input);
    expect(retiring?.input).toMatchObject({
      StackName: expect.stringMatching(/:stack\/wardensec-release\/[0-9a-f-]{36}$/),
      UsePreviousTemplate: true,
      RoleARN: DEPLOY,
    });
    const ps = retiring?.input.Parameters as {
      ParameterKey: string;
      ParameterValue?: string;
      UsePreviousValue?: true;
    }[];
    expect(ps.find((p) => p.ParameterKey === "Retiring")).toEqual({ ParameterKey: "Retiring", ParameterValue: "yes" });
    expect(ps.filter((p) => p.ParameterKey !== "Retiring").every((p) => p.UsePreviousValue === true)).toBe(true);
    // Its execute names the exact stack, which the protocol-3 journal binds to the window's exact marker.
    const executed = e.aws.calls.find(
      (c) => c.action === "ExecuteChangeSet" && String(c.input.ClientRequestToken).startsWith("wd-retiring-"),
    );
    expect(executed?.input).toMatchObject({
      StackName: retiring?.input.StackName,
      ClientRequestToken: "wd-retiring-abcd2345",
    });
    // Every delete of a stack that runs as Wardensec-Deploy opened a window, and every window is closed again.
    expect(world.attached.size).toBe(0);
    expect(world.calls.filter((c) => c.startsWith("AttachRolePolicy")).length).toBeGreaterThan(0);
    const calls = e.aws.calls.filter((c) => c.action === "DeleteStack");
    expect(calls.every((c) => /^arn:aws:cloudformation:.*\/[0-9a-f-]{36}$/.test(String(c.input.StackName)))).toBe(true);
    const deletes = calls.map((c) => String(c.input.StackName).split("/")[1]);
    expect(deletes).toEqual(STOPPED_ORDER.filter((s) => deletes.includes(s)));
  });

  it("after A03 previews all Gate writers, claims once, stops enabled controls, drains, then deletes", async () => {
    const { e, world } = await stoppedAfterA02();
    const gate = e.stacks.get("wardensec-gate");
    assert(gate);
    const schedules = new Map([
      ["wardensec-gate-reconcile", { group: "wardensec-gate-bell", state: "ENABLED" }],
      ["wardensec-gate-sweep", { group: "wardensec-gate", state: "ENABLED" }],
    ]);
    gate.resources = {
      BellSchedule: { type: "AWS::Scheduler::Schedule", physical: "wardensec-gate-reconcile" },
      BellScheduleGroup: { type: "AWS::Scheduler::ScheduleGroup", physical: "wardensec-gate-bell" },
      SweepSchedule: { type: "AWS::Scheduler::Schedule", physical: "wardensec-gate-sweep" },
      SweepScheduleGroup: { type: "AWS::Scheduler::ScheduleGroup", physical: "wardensec-gate" },
      BellOnRecord: { type: "AWS::Events::Rule", physical: "wardensec-gate-bell" },
      GateFunction: { type: "AWS::Lambda::Function", physical: "wardensec-gate" },
    };
    const calls: string[] = [];
    let reservation: number | undefined;
    let ruleState = "ENABLED";
    const arn = (service: string, resource: string) => `arn:aws:${service}:${REGION}:${ESTATE_ACCOUNT}:${resource}`;
    const functionArn = arn("lambda", "function:wardensec-gate");
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (service === "lambda") {
          expect(input.FunctionName).toBe(functionArn);
          if (action === "PutFunctionConcurrency") {
            expect(input.ReservedConcurrentExecutions).toBe(0);
            calls.push(action);
            reservation = 0;
          }
          if (action === "ListVersionsByFunction")
            return Promise.resolve(
              output.parse({
                Versions: [{ FunctionArn: functionArn, Version: "$LATEST", Timeout: 900, RevisionId: "r1" }],
              }),
            );
          return Promise.resolve(output.parse({ ReservedConcurrentExecutions: reservation }));
        }
        if (action === "DeleteStack" && !calls.includes("delete")) calls.push("delete");
        return e.aws.call(service, action, input, output, opts);
      },
    };
    const transport: NonNullable<StoppedDeps["transport"]> = (request) => {
      const name = request.path.split("/").at(-1) ?? "";
      const schedule = schedules.get(name);
      if (schedule) {
        const id = arn("scheduler", `schedule/${schedule.group}/${name}`);
        const target = {
          Arn: `${functionArn}:live`,
          RoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Gate-Scheduler`,
        };
        if (request.method === "PUT") {
          expect(JSON.parse(request.body.toString())).toMatchObject({ State: "DISABLED", Target: target });
          calls.push(name);
          schedule.state = "DISABLED";
          return Promise.resolve(jsonAnswer({ ScheduleArn: id }));
        }
        return Promise.resolve(
          jsonAnswer({
            Arn: id,
            Name: name,
            GroupName: schedule.group,
            State: schedule.state,
            ScheduleExpression: "rate(1 minute)",
            FlexibleTimeWindow: { Mode: "OFF" },
            Target: target,
          }),
        );
      }
      const operation = request.headers["x-amz-target"];
      if (operation === "AWSEvents.ListTargetsByRule")
        return Promise.resolve(jsonAnswer({ Targets: [{ Arn: functionArn }] }));
      if (operation === "AWSEvents.DisableRule") {
        calls.push("disable bell");
        ruleState = "DISABLED";
      }
      return Promise.resolve(
        jsonAnswer({
          Name: "wardensec-gate-bell",
          State: ruleState,
          Arn: arn("events", "rule/wardensec-gate-bell"),
        }),
      );
    };
    const result = await run(e, world, "abcd2345", {
      aws,
      transport,
      atPrompt: () => expect(calls).toEqual([]),
      stopUnsigned: () => {
        expect(e.stacks.has("wardensec-gate")).toBe(true);
        calls.push("claim");
        return Promise.resolve("stopped");
      },
      sleep: (ms) => {
        if (ms === 900_000) calls.push("drained");
        return Promise.resolve();
      },
    });
    expect(result.r.state, result.text).toBe("removed");
    expect(result.beforeAsk).toContain("wardensec-gate-bell/wardensec-gate-reconcile");
    expect(result.beforeAsk).toContain("wardensec-gate/wardensec-gate-sweep");
    expect(result.beforeAsk).toContain("default/wardensec-gate-bell");
    expect(result.beforeAsk).toContain(`${REGION} wardensec-gate`);
    expect(calls).toEqual([
      "claim",
      "wardensec-gate-reconcile",
      "wardensec-gate-sweep",
      "disable bell",
      "PutFunctionConcurrency",
      "drained",
      "delete",
    ]);
  });

  it.each(["ROLLBACK_FAILED", "DELETE_FAILED"])("handles a stale Cloud Map row from %s", async (initialStatus) => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.delete("wardensec-cluster");
    const runtime = "wardensec-ecs";
    const namespace = "ns-fsdkyivbrtqaqfg4";
    e.stacks.set(runtime, {
      status: initialStatus,
      role: DEPLOY,
      parameters: { InstallId: "abcd2345" },
      outputs: {},
      resources: { ProxyNamespace: { type: "AWS::ServiceDiscovery::PrivateDnsNamespace", physical: namespace } },
    });
    const attempts: unknown[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (String(input.StackName).includes(`/${runtime}/`)) {
          if (action === "ListStackResources")
            return Promise.resolve(
              output.parse({
                StackResourceSummaries: [
                  {
                    LogicalResourceId: "ProxyNamespace",
                    ResourceType: "AWS::ServiceDiscovery::PrivateDnsNamespace",
                    PhysicalResourceId: namespace,
                    ResourceStatus: "DELETE_FAILED",
                  },
                ],
              }),
            );
          if (action === "DeleteStack") {
            attempts.push(input.RetainResources);
            if (!input.RetainResources) {
              const stack = e.stacks.get(runtime);
              assert(stack);
              stack.status = "DELETE_FAILED";
              return Promise.resolve(output.parse({}));
            }
          }
        }
        return e.aws.call(service, action, input, output, opts);
      },
    };
    let probes = 0;
    const result = await run(e, world, "abcd2345", {
      aws,
      transport: (request) => {
        expect(request.headers["x-amz-target"]).toBe("Route53AutoNaming_v20170314.GetNamespace");
        expect(JSON.parse(request.body.toString())).toEqual({ Id: namespace });
        probes++;
        return Promise.resolve(jsonAnswer({ __type: "NamespaceNotFound" }, 400));
      },
    });
    expect(result.r.state, result.text).toBe("removed");
    expect(probes).toBe(1);
    expect(attempts).toEqual(
      initialStatus === "ROLLBACK_FAILED" ? [undefined, ["ProxyNamespace"]] : [["ProxyNamespace"]],
    );
  });

  it.each([
    ["EKS", "first foundation", ["wardensec-base"]],
    ["EKS", "A02", ["wardensec-base", "wardensec-base-sign-in", "wardensec-boundaries", "wardensec-base-deploy"]],
    [
      "EKS",
      "release store created",
      [
        "wardensec-release",
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-base-deploy",
      ],
    ],
    [
      "EKS",
      "A03",
      [
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-base-deploy",
      ],
    ],
    [
      "EKS",
      "A05",
      [
        "wardensec-cluster",
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-base-deploy",
      ],
    ],
    [
      "ECS own-network",
      "A05e",
      [
        "wardensec-ecs",
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-base-deploy",
      ],
    ],
  ] as const)("removes the approved stack inventory after %s %s", async (_hosting, _point, names) => {
    const { e, world } = await stoppedAfterA02();
    if (names.some((name) => name === "wardensec-ecs"))
      e.stacks.set("wardensec-ecs", {
        status: "CREATE_COMPLETE",
        parameters: { InstallId: "abcd2345" },
        outputs: {},
        role: DEPLOY,
      });
    const wanted = new Set<string>(names);
    for (const name of e.stacks.keys()) if (!wanted.has(name)) e.stacks.delete(name);
    const result = await run(e, world, "abcd2345");
    expect(result.r, result.text).toMatchObject({
      state: "removed",
      removed: STOPPED_ORDER.filter((name) => wanted.has(name)),
    });
    expect(e.stacks.size).toBe(0);
  });

  it("creates fresh foundations with a new install ID while old locked and edge log buckets remain", async () => {
    const old = `wardensec-authority-${ESTATE_ACCOUNT}-abcd2345-g01`;
    const retained = [
      old,
      `wardensec-state-${ESTATE_ACCOUNT}-abcd2345`,
      `wardensec-edge-logs-${ESTATE_ACCOUNT}-abcd2345`,
    ];
    const e = bootstrapEstate({ installId: "wxyz2345" });
    e.home(REGION);
    const world = new WindowWorld(ESTATE_ACCOUNT);
    const probes: string[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "ListBuckets")
          return Promise.resolve(
            output.parse({
              Buckets: retained.map((Name) => ({ Name, CreationDate: new Date(ESTATE_NOW) })),
            }),
          );
        if (action === "HeadBucket") {
          probes.push(String(input.Bucket));
          if (retained.includes(String(input.Bucket))) return Promise.resolve(output.parse({}));
        }
        return e.aws.call(service, action, input, output, opts);
      },
    };
    let approval = false;
    const fresh = await runA02(
      {
        aws,
        window: world.port(),
        region: REGION,
        confirm: () => {
          approval = true;
          return Promise.resolve(true);
        },
        sleep: () => Promise.resolve(),
      },
      {
        release,
        read: (name) => FILES[name] ?? null,
        account: ESTATE_ACCOUNT,
        principalArn: ADMIN,
        base: {
          ConsoleHostname: "console.example.com",
          InstallerTrust: "iam-role",
          InstallerPrincipals: ADMIN,
          NodeRoleArn: "",
        },
        gate: {
          ClusterName: "demo",
          ClusterSecurityGroupId: "sg-01234567",
          VpcId: "vpc-01234567",
          PrivateSubnetIds: "subnet-01234567",
          S3PrefixListId: "pl-01234567",
          OwnerEmail: "owner@example.com",
        },
        drawInstallId: () => "wxyz2345",
      },
    );
    expect(approval).toBe(true);
    expect(fresh.state, JSON.stringify(fresh)).toBe("done");
    expect(e.stacks.get("wardensec-base")?.parameters.InstallId).toBe("wxyz2345");
    expect(probes).toContain(`wardensec-signed-${ESTATE_ACCOUNT}-wxyz2345`);
    expect(probes.some((name) => retained.includes(name))).toBe(false);
  });

  it.each([
    { receipt: false, gateShell: false, hubStands: false, deniedRead: false },
    { receipt: true, gateShell: false, hubStands: false, deniedRead: false },
    { receipt: true, gateShell: true, hubStands: false, deniedRead: false },
    { receipt: true, gateShell: true, hubStands: true, deniedRead: false },
    { receipt: true, gateShell: true, hubStands: false, deniedRead: true },
  ])(
    "checks an untagged review shell with $receipt receipt, Gate $gateShell, hub $hubStands and denied read $deniedRead",
    async ({ receipt, gateShell, hubStands, deniedRead }) => {
      const { e, world } = await stoppedAfterA02();
      const name = gateShell ? "wardensec-gate" : "wardensec-ecs";
      if (gateShell) e.stacks.delete("wardensec-cluster");
      if (hubStands)
        e.stacks.set("wardensec-hub", {
          status: "CREATE_COMPLETE",
          parameters: { InstallId: "abcd2345" },
          outputs: {},
          resources: {},
          role: DEPLOY,
        });
      const id = `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`;
      e.stacks.set(name, { status: "REVIEW_IN_PROGRESS", parameters: {}, outputs: {}, resources: {}, tags: {} });
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      if (receipt) {
        const opened = openJournal(
          JOURNAL,
          {
            install_id: "01J0000000000000000000000A",
            actor: ADMIN,
            account: ESTATE_ACCOUNT,
            release: "v1.0.0",
            sessionExpires: null,
            capabilitiesSha256: null,
            actsSha256: null,
          },
          {
            ...names,
            read: (path) => names.read(path) ?? "",
            exists: (path) => names.read(path) !== null,
            append: (path, line) => names.write(path, (names.read(path) ?? "") + line),
          },
        );
        assert(opened.ok);
        opened.journal.append(
          {
            act_id: gateShell ? "A02" : "A05e",
            event: "planned",
            plan_sha256: "a".repeat(64),
            parameters: { InstallId: "abcd2345" },
            status: "no such stack",
          },
          new Date(ESTATE_NOW),
        );
        opened.journal.append(
          {
            act_id: gateShell ? "A02" : "A05e",
            event: "submitted",
            status: "CREATE",
            stack_id: id,
            change_set_id: `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:changeSet/wardensec-a05e-1-0123456789ab/00000000-0000-0000-0000-000000000002`,
            plan_sha256: "a".repeat(64),
            client_token: "wardensec-a05e-0123456789ab",
          },
          new Date(ESTATE_NOW),
        );
      }
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          if (gateShell && action === "ListBuckets" && String(input.Prefix).startsWith("wardensec-authority-")) {
            if (deniedRead) return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
            return Promise.resolve(
              output.parse({ Buckets: [{ Name: `wardensec-authority-${ESTATE_ACCOUNT}-abcd2345-g01` }] }),
            );
          }
          if (action === "DescribeStacks" && [name, id].includes(String(input.StackName)) && e.stacks.has(name))
            return Promise.resolve(
              output.parse({
                Stacks: [
                  {
                    StackName: name,
                    StackId: id,
                    StackStatus: "REVIEW_IN_PROGRESS",
                    Tags: [],
                    Parameters: null,
                    ChangeSetId: null,
                  },
                ],
              }),
            );
          return e.aws.call(service, action, input, output, opts);
        },
      };
      const start = e.aws.calls.length;
      const windowStart = world.calls.length;
      const claim = vi.fn(() => Promise.resolve("stopped" as const));
      const result = await run(e, world, "abcd2345", { aws, names, stopUnsigned: claim });
      if (gateShell) {
        expect(result.r.state, result.text).toBe("unconfirmed");
        expect(result.text).toContain(deniedRead ? "AccessDenied" : "a signed-records bucket exists");
        expect(e.stacks.has(name)).toBe(true);
        expect(e.aws.calls.slice(start).filter(({ action }) => isUninstallWrite(action))).toEqual([]);
        expect(world.calls.slice(windowStart).filter((line) => isUninstallWrite(line.split(" ")[0] ?? ""))).toEqual([]);
        expect(claim).not.toHaveBeenCalled();
        return;
      }
      expect(result.r.state, result.text).toBe("removed");
      expect(e.stacks.has(name)).toBe(!receipt);
      if (!receipt) expect(result.text).toContain(`aws cloudformation delete-stack --stack-name ${id}`);
    },
  );

  // Live on EKS: A05's create change set made wardensec-cluster's REVIEW_IN_PROGRESS record (RoleARN Wardensec-DeployV2,
  // no tag, no parameter). go journals the plan it binds at run time as a runtime-source receipt whose InstallId is a
  // digest, never as `planned`, and the removal left the record as "not proven to be this install's".
  async function a05ReviewRecord(install: string) {
    const { e, world } = await stoppedAfterA02();
    const name = "wardensec-cluster";
    e.stacks.set(name, {
      status: "REVIEW_IN_PROGRESS",
      parameters: {},
      outputs: {},
      resources: {},
      tags: {},
      role: DEPLOY,
    });
    const id = e.stackIdOf(name);
    const names = memoryNamesIo();
    names.write(`${JOURNAL}/install-id`, "abcd2345\n");
    const opened = openJournal(
      JOURNAL,
      {
        install_id: "01J0000000000000000000000A",
        actor: ADMIN,
        account: ESTATE_ACCOUNT,
        release: "v1.0.0",
        sessionExpires: null,
        capabilitiesSha256: null,
        actsSha256: null,
      },
      {
        ...names,
        read: (path) => names.read(path) ?? "",
        exists: (path) => names.read(path) !== null,
        append: (path, line) => names.write(path, (names.read(path) ?? "") + line),
      },
    );
    assert(opened.ok);
    opened.journal.append(
      {
        act_id: "A05",
        event: "planned",
        plan_sha256: "a".repeat(64),
        parameters: { InstallId: install },
        status: "no such stack",
      },
      new Date(ESTATE_NOW),
    );
    opened.journal.append(
      {
        act_id: "A05",
        event: "approved",
        plan_sha256: "b".repeat(64),
        parameters: { InstallId: { noEcho: true, sha256: sha256Hex(install) } },
        status: "runtime-source",
      },
      new Date(ESTATE_NOW),
    );
    opened.journal.append(
      {
        act_id: "A05",
        event: "submitted",
        status: "CREATE",
        stack_id: id,
        change_set_id: `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:changeSet/wardensec-a05-1-ac2dddc84e03/00000000-0000-0000-0000-000000000006`,
        plan_sha256: "b".repeat(64),
        client_token: "wardensec-a05-ac2dddc84e03",
      },
      new Date(ESTATE_NOW),
    );
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DescribeStacks" && [name, id].includes(String(input.StackName)) && e.stacks.has(name))
          return Promise.resolve(
            output.parse({
              Stacks: [
                {
                  StackName: name,
                  StackId: id,
                  StackStatus: "REVIEW_IN_PROGRESS",
                  RoleARN: DEPLOY,
                  Tags: [],
                  Parameters: null,
                },
              ],
            }),
          );
        return e.aws.call(service, action, input, output, opts);
      },
    };
    return { e, world, name, id, names, aws };
  }

  it.each([
    { install: "abcd2345", owned: true },
    { install: "bbbb2345", owned: false },
  ])(
    "proves A05's own review record from go's bound-plan receipt, receipt install $install",
    async ({ install, owned }) => {
      const { e, world, name, id, names, aws } = await a05ReviewRecord(install);
      const result = await run(e, world, "abcd2345", { aws, names });
      expect(result.r.state, result.text).toBe("removed");
      expect(e.stacks.has(name)).toBe(!owned);
      if (owned) expect(result.text).not.toContain("not proven to be this install's");
      else expect(result.text).toContain(`aws cloudformation delete-stack --stack-name ${id}`);
    },
  );

  const CLOSE_UNCONFIRMED = "Warden could not confirm its temporary deploy permissions were closed.";
  const windowReceipts = (names: ReturnType<typeof memoryNamesIo>) =>
    (names.read(`${JOURNAL}/abcd2345/uninstall-stopped-receipts.ndjson`) ?? "")
      .split("\n")
      .filter(Boolean)
      .map((row) => JSON.parse(row) as { target?: string; kind?: string; outcome?: string })
      .filter((row) => row.target === "deploy-window");

  // An empty review record's delete is checked against the stack's own events whatever became of the call. A refused
  // DeleteStack leaves no completed deletion to find, so the check has something to say too: three facts, each said.
  it.each([
    ["denied", "AccessDenied", 403],
    ["throttled", "Throttling", 400],
  ] as const)(
    "says the event check, the %s DeleteStack and the unconfirmed close when an empty review record's delete is refused",
    async (_label, code, http) => {
      const { e, world, name, id, names, aws: reads } = await a05ReviewRecord("abcd2345");
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          if (action === "DeleteStack" && input.StackName === id) {
            world.failing.set("UntagRole", "Throttling");
            return Promise.reject(new AwsCallError(service, action, code, http));
          }
          return reads.call(service, action, input, output, opts);
        },
      };
      const { r, text } = await run(e, world, "abcd2345", { aws, names });
      expect(r, text).toMatchObject({ state: "stopped", at: name });
      if (r.state !== "stopped") throw new Error("expected stopped");
      expect(e.stacks.has(name)).toBe(true);
      expect(r.left).toContain(name);
      // The call AWS refused is the delete, by service, call and code: never the close's own failed call.
      expect(text).toContain(`Remove ${name}\nAWS operation: cloudformation:DeleteStack\nAWS error code: ${code}`);
      expect(text).not.toContain("UntagRole");
      // What the check of the stack's events found, on a line of its own.
      const audit = `${name}: the empty-record deletion events could not verify a completed deletion.`;
      expect(text.split("\n")).toContain(audit);
      // The close, once, with what running the command again does about it.
      expect(text.split(CLOSE_UNCONFIRMED)).toHaveLength(2);
      expect(text).toContain(
        "Warden's temporary deploy permissions are still closing; if you run `warden uninstall` before they have closed, it tells you the exact time to run it again.",
      );
      expect(r.detail).toBe(`${audit} ${CLOSE_UNCONFIRMED}`);
      expect(windowReceipts(names).at(-1)).toMatchObject({ kind: "report-error" });
    },
  );

  // The last look before an empty review record is deleted runs inside the deploy window. When it finds the record
  // changed, or cannot read it, nothing is deleted and the window is left for its own closer: the screen says why the
  // record stayed and that the close is not confirmed, and the local record keeps what the window held.
  it.each([
    {
      found: "a proposal that began executing",
      proposals: (id: string) => [
        {
          ChangeSetId: `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:changeSet/wardensec-a05-1-ac2dddc84e03/00000000-0000-0000-0000-000000000006`,
          StackId: id,
          ExecutionStatus: "EXECUTE_IN_PROGRESS",
        },
      ],
      reason: "wardensec-cluster: a proposal is no longer confirmed unexecuted.",
    },
    {
      found: "a proposal list it could not read",
      proposals: null,
      reason: `wardensec-cluster in ${REGION}: ListChangeSets could not be read (AccessDenied).`,
    },
  ])(
    "says why an empty review record stayed, and the unconfirmed close, when its last review finds $found",
    async ({ proposals, reason }) => {
      const { e, world, name, id, names, aws: reads } = await a05ReviewRecord("abcd2345");
      let deletes = 0;
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          if (action === "DeleteStack" && input.StackName === id) deletes += 1;
          if (action === "ListChangeSets" && input.StackName === id)
            return proposals === null
              ? Promise.reject(new AwsCallError(service, action, "AccessDenied", 403))
              : Promise.resolve(output.parse({ Summaries: proposals(id) }));
          return reads.call(service, action, input, output, opts);
        },
      };
      const { r, text } = await run(e, world, "abcd2345", { aws, names });
      expect(r, text).toMatchObject({ state: "stopped", at: name });
      if (r.state !== "stopped") throw new Error("expected stopped");
      // Nothing was deleted, and nothing was asked to be.
      expect(deletes).toBe(0);
      expect(e.stacks.has(name)).toBe(true);
      expect(r.left).toContain(name);
      // Why it stayed and the close, each once; then what to run and what that run does about the window.
      expect(r.detail).toBe(`${reason} ${CLOSE_UNCONFIRMED}`);
      expect(text.split("\n")).toContain(`${name} was not removed: ${reason} ${CLOSE_UNCONFIRMED}`);
      expect(text.split(CLOSE_UNCONFIRMED)).toHaveLength(2);
      expect(text).toContain(
        "Run `warden uninstall` again: it continues from what is left. Warden's temporary deploy permissions are still closing; if you run it before they have closed, it tells you the exact time to run it again.",
      );
      expect(text).not.toMatch(/\blease|marker|attachment record/);
      // The local record has what the window still held.
      const held = windowReceipts(names);
      expect(held).toHaveLength(1);
      expect(held[0]).toMatchObject({ kind: "report-error" });
      expect(held[0]?.outcome).toMatch(/lease and marker were retained/);
    },
  );

  // Live on two fresh accounts: A02 stopped after it made the applier's create change set. CloudFormation kept an empty
  // REVIEW_IN_PROGRESS wardensec-applier under the administrator's session, with no tag, no parameter and no install
  // journal line; the uninstall left it to the administrator, and once it was the last stack said "Nothing was changed".
  describe("the applier's own empty review record from a stopped A02", () => {
    // Each proposal on the record is one page of ListChangeSets, as CloudFormation pages them. Every delete the record
    // answers is kept in `writes`.
    type Proposal = { id: string; install: string; describe?: "denied" };
    const proposalArn = (n: number, letter = "b") =>
      `arn:aws:cloudformation:${REGION}:${ESTATE_ACCOUNT}:changeSet/wd-applier-create-${letter.repeat(32)}/00000000-0000-0000-0000-00000000000${n}`;
    const applierShell = (
      e: ReturnType<typeof bootstrapEstate>,
      o: { install?: string; listed?: "denied" | "none"; others?: false; listFailsOnPage?: number } = {},
    ) => {
      const name = "wardensec-applier";
      const id = e.stackIdOf(name);
      if (o.others === false) for (const stack of [...e.stacks.keys()]) e.stacks.delete(stack);
      e.stacks.set(name, { status: "REVIEW_IN_PROGRESS", parameters: {}, outputs: {}, resources: {}, tags: {} });
      const proposals: Proposal[] =
        o.listed === "none" ? [] : [{ id: proposalArn(3), install: o.install ?? "abcd2345" }];
      const writes: string[] = [];
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          const stack = String(input.StackName);
          if (action === "DescribeStacks" && [name, id].includes(stack) && e.stacks.has(name))
            return Promise.resolve(
              output.parse({
                Stacks: [
                  {
                    StackName: name,
                    StackId: id,
                    StackStatus: e.stacks.get(name)?.status,
                    Tags: [],
                    Parameters: null,
                    ChangeSetId: null,
                  },
                ],
              }),
            );
          if (action === "ListChangeSets" && stack === id) {
            const page = input.NextToken === undefined ? 0 : Number(String(input.NextToken).slice(1));
            if (o.listed === "denied" || o.listFailsOnPage === page)
              return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
            const one = proposals[page];
            return Promise.resolve({
              Summaries: one === undefined ? [] : [{ StackId: id, ChangeSetId: one.id, ExecutionStatus: "AVAILABLE" }],
              ...(page + 1 < proposals.length ? { NextToken: `p${page + 1}` } : {}),
            } as never);
          }
          const held = proposals.find((p) => p.id === input.ChangeSetName);
          if (action === "DescribeChangeSet" && held !== undefined) {
            if (held.describe === "denied")
              return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
            return Promise.resolve(
              output.parse({
                ChangeSetId: held.id,
                ChangeSetName: held.id.split("/")[1],
                StackId: id,
                StackName: name,
                Status: "CREATE_COMPLETE",
                ExecutionStatus: "AVAILABLE",
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: held.install },
                  { ParameterKey: "Hosting", ParameterValue: "eks" },
                ],
                Changes: [],
              }),
            );
          }
          if (action === "DeleteChangeSet" && held !== undefined) {
            writes.push(`DeleteChangeSet ${held.id}`);
            proposals.splice(proposals.indexOf(held), 1);
            return Promise.resolve(output.parse({}));
          }
          if (action === "DeleteStack" && stack === id) writes.push("DeleteStack");
          return e.aws.call(service, action, input, output, opts);
        },
      };
      return { aws, id, proposals, writes };
    };

    it("proves it by its change set's install id and removes it beside the stacks A02 made", async () => {
      const { e, world } = await stoppedAfterA02();
      const { aws, id } = applierShell(e);
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      const result = await run(e, world, "abcd2345", { aws, names });
      expect(result.r.state, result.text).toBe("removed");
      expect(e.stacks.has("wardensec-applier")).toBe(false);
      expect(result.text).not.toContain(`aws cloudformation delete-stack --stack-name ${id}`);
    });

    it("finishes a removal that stopped after it deleted the record's change set", async () => {
      const { e, world } = await stoppedAfterA02();
      let refuse = true;
      const shell = applierShell(e);
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          if (action === "DeleteStack" && input.StackName === shell.id && refuse) {
            refuse = false;
            return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
          }
          return shell.aws.call(service, action, input, output, opts);
        },
      };
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      const first = await run(e, world, "abcd2345", { aws, names });
      expect(first.r.state, first.text).not.toBe("removed");
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
      const again = await run(e, world, "abcd2345", { aws, names });
      expect(again.r.state, again.text).toBe("removed");
      expect(e.stacks.has("wardensec-applier")).toBe(false);
      expect(again.text).not.toContain("Nothing was changed");
    });

    it("leaves a record whose change set names another install, with the administrator's command", async () => {
      const { e, world } = await stoppedAfterA02();
      const { aws, id } = applierShell(e, { install: "zzzz2345" });
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      const start = e.aws.calls.length;
      const result = await run(e, world, "abcd2345", { aws, names });
      expect(result.r.state, result.text).toBe("removed");
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
      expect(result.text).toContain(`aws cloudformation delete-stack --stack-name ${id}`);
      expect(
        e.aws.calls
          .slice(start)
          .filter(({ action, input }) => isUninstallWrite(action) && String(input.StackName ?? "").includes("applier")),
      ).toEqual([]);
    });

    // The reviewer's crash and retry: the first attempt deletes the approved proposal and then fails to delete the stack.
    // Before the retry the record gains a second proposal this install never made. The saved approval names the stack,
    // never its later proposals: the retry refuses and deletes nothing until a complete listing is empty again.
    it.each([
      ["names another install", { id: proposalArn(4, "c"), install: "zzzz2345" }],
      ["cannot be described", { id: proposalArn(4, "c"), install: "abcd2345", describe: "denied" as const }],
    ])("refuses a retry whose record gained a proposal that %s, and deletes nothing", async (_how, stranger) => {
      const { e, world } = await stoppedAfterA02();
      let refuse = true;
      const shell = applierShell(e);
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          if (action === "DeleteStack" && input.StackName === shell.id && refuse) {
            refuse = false;
            return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
          }
          return shell.aws.call(service, action, input, output, opts);
        },
      };
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      const first = await run(e, world, "abcd2345", { aws, names });
      expect(first.r.state, first.text).not.toBe("removed");
      expect(shell.proposals).toEqual([]);
      shell.proposals.push(stranger);
      const before = shell.writes.length;
      const retry = await run(e, world, "abcd2345", { aws, names });
      expect(retry.r.state, retry.text).not.toBe("removed");
      expect(shell.writes.slice(before)).toEqual([]);
      expect(shell.proposals).toEqual([stranger]);
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
      // Once a complete listing is empty again, the saved approval finishes deleting the empty record.
      shell.proposals.splice(0);
      const last = await run(e, world, "abcd2345", { aws, names });
      expect(last.r.state, last.text).toBe("removed");
      expect(shell.writes.slice(before)).toEqual(["DeleteStack"]);
      expect(e.stacks.has("wardensec-applier")).toBe(false);
    });

    it("proves again a proposal that appears after the review, before deleting anything", async () => {
      const { e, world } = await stoppedAfterA02();
      const shell = applierShell(e);
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      const result = await run(e, world, "abcd2345", {
        aws: shell.aws,
        names,
        onLine: (line) => {
          if (line === "Waiting for AWS to finish deletion of wardensec-applier." && shell.proposals.length === 1)
            shell.proposals.push({ id: proposalArn(5, "d"), install: "zzzz2345" });
        },
      });
      expect(shell.proposals.map(({ id }) => id)).toEqual([proposalArn(3), proposalArn(5, "d")]);
      expect(shell.writes).toEqual([]);
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
      expect(result.text).toContain("wardensec-applier in eu-central-1: a proposal on it is not proved this install's");
      expect(result.text).toContain("(found after approval, left in place)");
    });

    // Every page counts: an own proposal on page one never vouches for another install's on page two, and a later page
    // or a description that cannot be read leaves the record unread, never ours and never foreign.
    it.each([
      ["a second page naming another install", { install: "zzzz2345" }, "foreign"],
      ["a second page that cannot be listed", { install: "abcd2345", failList: true }, "unread"],
      ["a second proposal that cannot be described", { install: "abcd2345", describe: "denied" as const }, "unread"],
    ] as const)("reads every proposal page: %s", async (_how, second, outcome) => {
      const { e, world } = await stoppedAfterA02();
      const shell = applierShell(e, "failList" in second ? { listFailsOnPage: 1 } : {});
      shell.proposals.push({
        id: proposalArn(6, "e"),
        install: second.install,
        ...("describe" in second ? { describe: second.describe } : {}),
      });
      const names = memoryNamesIo();
      names.write(`${JOURNAL}/install-id`, "abcd2345\n");
      const result = await run(e, world, "abcd2345", { aws: shell.aws, names });
      expect(shell.writes).toEqual([]);
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
      if (outcome === "foreign") {
        expect(result.text).toContain(`aws cloudformation delete-stack --stack-name ${shell.id}`);
      } else {
        expect(result.r.state, result.text).toBe("unconfirmed");
        expect(result.text).toContain("its change sets could not be read (cloudformation:");
        expect(result.text).toContain("answered AccessDenied");
      }
    });

    it.each(["none", "denied"] as const)(
      "never calls the record this install's when its change sets are %s",
      async (listed) => {
        const { e, world } = await stoppedAfterA02();
        const { aws } = applierShell(e, { listed, others: false });
        const names = memoryNamesIo();
        names.write(`${JOURNAL}/install-id`, "abcd2345\n");
        const start = e.aws.calls.length;
        const result = await run(e, world, "abcd2345", { aws, names });
        expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
        expect(e.aws.calls.slice(start).filter(({ action }) => isUninstallWrite(action))).toEqual([]);
        if (listed === "denied") {
          expect(result.r.state, result.text).toBe("unconfirmed");
          expect(result.text).toContain(
            "its change sets could not be read (cloudformation:ListChangeSets answered AccessDenied)",
          );
        } else {
          expect(result.r.state, result.text).toBe("nothing");
        }
      },
    );
  });

  it("rereads an absent hub immediately before sending a delete for a pre-hub install", async () => {
    const { e, world } = await stoppedAfterA02();
    const result = await run(e, world, "abcd2345", {
      window: (port) => ({
        ...port,
        tagRole: async (tags) => {
          await port.tagRole(tags);
          e.stacks.set("wardensec-hub", {
            status: "CREATE_COMPLETE",
            parameters: { InstallId: "abcd2345" },
            outputs: {},
            role: DEPLOY,
          });
        },
      }),
    });
    expect(result.r, result.text).toMatchObject({ state: "stopped", removed: [] });
    expect(result.text).toContain("The hub appeared during removal.");
    expect(e.aws.calls.some(({ action }) => action === "DeleteStack")).toBe(false);
  });

  it.each(["ROLLBACK_FAILED", "DELETE_FAILED"])(
    "deletes an empty failed release store from %s without Retiring",
    async (status) => {
      const { e, world } = await stoppedAfterA02(false);
      const store = e.stacks.get("wardensec-release");
      assert(store);
      store.status = status;
      const aws: StoppedDeps["aws"] = {
        async call(service, action, input, output, opts) {
          if (service === "ecr" && action === "ListImages") return output.parse({ imageIds: [] });
          const out = await e.aws.call(service, action, input, output, opts);
          // AWS names every listed resource's status; the failed store's resources stand.
          if (action !== "ListStackResources" || !String(input.StackName).includes("/wardensec-release/")) return out;
          const listed = out as { StackResourceSummaries?: Record<string, unknown>[] };
          return output.parse({
            ...listed,
            StackResourceSummaries: (listed.StackResourceSummaries ?? []).map((r) => ({
              ResourceStatus: "CREATE_COMPLETE",
              ...r,
            })),
          });
        },
      };
      // AWS rejects a normal delete with images before Retiring. The failed-create estate here has no images.
      const original = e.aws.calls.length;
      const result = await run(e, world, "abcd2345", { aws });
      const writes = e.aws.calls.slice(original);
      expect(result.beforeAsk).not.toContain("Release stack update:");
      expect(writes.some(({ action }) => action === "ExecuteChangeSet")).toBe(false);
      expect(
        writes.find(
          ({ action, input }) => action === "DeleteStack" && String(input.StackName).includes("/wardensec-release/"),
        )?.input.RoleARN,
      ).toBe(DEPLOY);
      expect(result.r.state, result.text).toBe("removed");
    },
  );

  it("refuses a failed unretired release with protected images before any deletion", async () => {
    const { e, world } = await stoppedAfterA02();
    const store = e.stacks.get("wardensec-release");
    assert(store);
    store.status = "DELETE_FAILED";
    const start = e.aws.calls.length;
    const result = await run(e, world, "abcd2345");
    expect(result.r.state, result.text).toBe("unconfirmed");
    expect(result.text).toContain("Their protection allows only the install's own roles");
    expect(result.text).not.toContain("run warden uninstall");
    expect(e.aws.calls.slice(start).some(({ action }) => action === "DeleteStack")).toBe(false);
  });

  it("requires the exact release execution role even after Retiring was applied", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    const blocked: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && String(input.StackName).includes("/wardensec-release/")) {
          const live = e.stacks.get("wardensec-release");
          assert(live);
          live.status = "DELETE_FAILED";
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        }
        return e.aws.call(service, action, input, output, opts);
      },
    };
    expect((await run(e, world, "abcd2345", { aws: blocked, names })).r.state).toBe("stopped");
    const release = e.stacks.get("wardensec-release");
    assert(release);
    expect(release.parameters.Retiring).toBe("yes");
    delete release.role;
    const start = e.aws.calls.length;
    const result = await run(e, world, "abcd2345", { names });
    expect(result.r.state).toBe("unconfirmed");
    expect(result.text).toContain("does not use the exact Wardensec-Deploy role");
    expect(e.aws.calls.slice(start).some(({ action }) => action === "DeleteStack")).toBe(false);
  });

  it("removes nothing when the install's own release did not make its stacks", async () => {
    const { e, world } = await stoppedAfterA02();
    const own = await run(e, world, "abcd2345", { releaseChoice: "own" });
    expect(own.r.state, own.text).toBe("removed");
    const again = await stoppedAfterA02();
    const store = again.e.stacks.get("wardensec-release");
    assert(store);
    store.parameters.GateZipSha256 = "f".repeat(64);
    const start = again.e.aws.calls.length;
    const result = await run(again.e, again.world, "abcd2345", { releaseChoice: "own" });
    expect(result.r).toEqual({ state: "unconfirmed", detail: "the install's own release did not make its stacks" });
    expect(result.text).toContain("did not make this install: its stacks name another release's install service.");
    expect(again.e.aws.calls.slice(start).some(({ action }) => /^(Delete|Update|Create)/.test(action))).toBe(false);
  });

  it("continues an approved release update rollback with Deploy before retiring the store", async () => {
    const { e, world } = await stoppedAfterA02();
    const release = e.stacks.get("wardensec-release");
    assert(release);
    release.status = "UPDATE_ROLLBACK_FAILED";
    const start = e.aws.calls.length;
    const result = await run(e, world, "abcd2345");
    expect(result.r.state, result.text).toBe("removed");
    const calls = e.aws.calls.slice(start);
    const rollback = calls.findIndex(({ action }) => action === "ContinueUpdateRollback");
    const retiring = calls.findIndex(
      ({ action, input }) => action === "ExecuteChangeSet" && String(input.ChangeSetName).includes("wd-retiring"),
    );
    expect(rollback).toBeGreaterThanOrEqual(0);
    expect(calls[rollback]?.input.RoleARN).toBe(DEPLOY);
    expect(retiring).toBeGreaterThan(rollback);
  });

  // The live stop printed "the approved release stack could not be verified (Error)": the class name of the window's
  // own refusal. The cause it names is the check that refused, or the AWS call and its code.
  it.each([
    [
      new WindowJournalHold("The approved stack request does not match its marker."),
      "wardensec-release was not removed: The approved stack request does not match its marker",
    ],
    [
      new AwsCallError("cloudformation", "ExecuteChangeSet", "Throttling", 400),
      "the approved release stack could not be verified (cloudformation:ExecuteChangeSet answered Throttling)",
    ],
  ])("names why the release store's Retiring execute stopped, never a bare error class: %s", async (refusal, words) => {
    const { e, world } = await stoppedAfterA02();
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "ExecuteChangeSet" && String(input.ClientRequestToken).startsWith("wd-retiring-"))
          return Promise.reject(refusal);
        return e.aws.call(service, action, input, output, opts);
      },
    };
    const { r, text } = await run(e, world, "abcd2345", { aws });
    expect(r.state).toBe("stopped");
    expect(text).toContain(words);
    expect(text).not.toContain("(Error)");
    expect(e.stacks.has("wardensec-release")).toBe(true);
  });

  it("does not poll an attributed release deletion after the Deploy window is refused", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    let id = "";
    const failed: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && String(input.StackName).includes("/wardensec-release/")) {
          id = String(input.StackName);
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        }
        return e.aws.call(service, action, input, output, opts);
      },
    };
    expect((await run(e, world, "abcd2345", { aws: failed, names })).r.state).toBe("stopped");
    const release = e.stacks.get("wardensec-release");
    assert(release && id);
    release.status = "DELETE_IN_PROGRESS";
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DescribeStacks" && ["wardensec-release", id].includes(String(input.StackName)))
          return Promise.resolve(
            output.parse({
              Stacks: [
                {
                  StackName: "wardensec-release",
                  StackId: id,
                  StackStatus: "DELETE_IN_PROGRESS",
                  RoleARN: DEPLOY,
                  Parameters: Object.entries(release.parameters).map(([ParameterKey, ParameterValue]) => ({
                    ParameterKey,
                    ParameterValue,
                  })),
                  Outputs: Object.entries(release.outputs).map(([OutputKey, OutputValue]) => ({
                    OutputKey,
                    OutputValue,
                  })),
                },
              ],
            }),
          );
        if (action === "DescribeStackEvents" && input.StackName === id)
          return Promise.resolve(
            output.parse({
              StackEvents: [
                {
                  StackId: id,
                  LogicalResourceId: "wardensec-release",
                  ResourceType: "AWS::CloudFormation::Stack",
                  ResourceStatus: "DELETE_IN_PROGRESS",
                  ClientRequestToken: removalToken(id, "abcd2345"),
                },
              ],
            }),
          );
        return e.aws.call(service, action, input, output, opts);
      },
    };
    let windowRequested = false;
    const result = await run(e, new WindowWorld(ESTATE_ACCOUNT), "abcd2345", {
      aws,
      names,
      window: (port) => ({
        ...port,
        tagRole: () => {
          windowRequested = true;
          return Promise.reject(new AwsCallError("iam", "TagRole", "AccessDenied", 403));
        },
      }),
      sleep: () => Promise.reject(new Error("cannot poll the provider outside the resumed window")),
    });
    expect(windowRequested, result.text).toBe(true);
    expect(result.r.state).toBe("stopped");
    expect(result.text).toContain("deploy window");
  });

  it("announces each stopped stack before deletion and finishes after its readback", async () => {
    const { e, world } = await stoppedAfterA02();
    const starts: string[] = [],
      ends: string[] = [];
    const { r } = await run(e, world, "abcd2345", {
      onLine(line) {
        const start = /^Starting removal of (wardensec-[a-z-]+)\.$/.exec(line)?.[1];
        if (start) {
          expect(e.stacks.has(start)).toBe(true);
          starts.push(start);
        }
        const end = /^(wardensec-[a-z-]+): removed\.$/.exec(line)?.[1];
        if (end) {
          expect(e.stacks.has(end)).toBe(false);
          ends.push(end);
        }
      },
    });
    expect(r.state).toBe("removed");
    expect(starts).toEqual(ends);
    expect(starts.length).toBeGreaterThan(1);
  });
  it("names the last stack status once a minute during a stopped deletion", async () => {
    const { e, world } = await stoppedAfterA02();
    let polls = 0;
    vi.useFakeTimers();
    try {
      const { r, text } = await run(e, world, "abcd2345", {
        aws: {
          async call(service, action, input, output, options) {
            const answer = await e.aws.call(service, action, input, output, options);
            if (
              action === "DescribeStacks" &&
              String(input.StackName).includes("/wardensec-cluster/") &&
              !e.stacks.has("wardensec-cluster") &&
              polls++ < 25
            ) {
              const rows = z.object({ Stacks: z.array(z.object({}).passthrough()) }).parse(answer);
              return output.parse({
                Stacks: rows.Stacks.map((row) => ({ ...row, StackStatus: "DELETE_IN_PROGRESS" })),
              });
            }
            return answer;
          },
        },
        sleep: async (ms) => {
          await vi.advanceTimersByTimeAsync(ms);
        },
      });
      expect(r.state).toBe("removed");
      expect(text.split("\n").filter((l) => l.includes("last stack status"))).toEqual(
        Array(2).fill("Still waiting for wardensec-cluster (last stack status: DELETE_IN_PROGRESS)."),
      );
    } finally {
      vi.useRealTimers();
    }
  });
  it("removes a half-finished install with its later stacks days after it stopped, with no audit-log read", async () => {
    const { e, world } = await stoppedAfterA02();
    // Setup went on to the hub before it stopped; the person comes back after a weekend.
    e.stacks.set("wardensec-hub", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "abcd2345" },
      outputs: {},
      role: DEPLOY,
    });
    const { r, text } = await run(e, world, "abcd2345", { now: ESTATE_NOW + 3 * 24 * 60 * 60 * 1000 });
    expect(r, text).toMatchObject({
      state: "removed",
      removed: [
        "wardensec-cluster",
        "wardensec-hub",
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base-deploy",
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-base",
      ],
    });
    expect([...e.stacks.keys()]).toEqual([]);
    expect(e.aws.calls.some((c) => c.service === "cloudtrail")).toBe(false);
  });

  it("changes nothing unless the install id is typed", async () => {
    const { e, world } = await stoppedAfterA02();
    const before = [...e.stacks.keys()];
    const { r } = await run(e, world, "yes");
    expect(r).toEqual({ state: "not_executed" });
    expect([...e.stacks.keys()]).toEqual(before);
    expect(e.aws.calls.some((c) => c.action === "DeleteStack" || c.action === "DeleteObjects")).toBe(false);
  });

  it("is not the way out once the install service holds a first signature", async () => {
    const { e, world } = await stoppedAfterA02();
    const gate = e.stacks.get("wardensec-gate");
    if (gate !== undefined) gate.parameters = { ...gate.parameters, GenesisHash: "a".repeat(64) };
    const { r, text } = await run(e, world, "abcd2345");
    expect(r.state).toBe("unconfirmed");
    expect(text).toContain("original machine");
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });

  it("is not the way out when the ledger holds a first signature the install service does not carry yet", async () => {
    const { e, world } = await stoppedAfterA02();
    expect(e.stacks.get("wardensec-gate")?.parameters.GenesisHash ?? "").toBe("");
    const signed = {
      status: "folded",
      genesis: { install_id: "abcd2345" },
      degraded: null,
    } as unknown as FoldState;
    const { r } = await run(e, world, "abcd2345", { fold: async () => ({ state: signed }) });
    expect(r).toEqual({ state: "genesis" });
    expect(e.aws.calls.some((c) => c.action === "DeleteStack" || c.action === "DeleteObjects")).toBe(false);
  });

  it("changes nothing when the hub is there and its ledger cannot be read", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.set("wardensec-hub", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "abcd2345" },
      outputs: {},
      role: DEPLOY,
    });
    const before = [...e.stacks.keys()];
    const { r, text } = await run(e, world, "abcd2345", { fold: async () => ({ unread: "access denied" }) });
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(text).toContain("Stopped-install removal could not proceed");
    expect(text).toContain("When the install service can answer again, run `warden uninstall`");
    expect([...e.stacks.keys()]).toEqual(before);
    expect(e.aws.calls.some((c) => c.action === "DeleteStack" || c.action === "DeleteObjects")).toBe(false);
  });

  // The administrator's session is denied by the ledger bucket's policy, so the fold is never
  // readable here; the install service, which lists the ledger as its own role, is the one that can say.
  describe("when the administrator's session cannot read the ledger (the hub is there)", () => {
    const withHub = async () => {
      const w = await stoppedAfterA02();
      w.e.stacks.set("wardensec-hub", {
        status: "CREATE_COMPLETE",
        parameters: { InstallId: "abcd2345" },
        outputs: {},
        role: DEPLOY,
      });
      return w;
    };
    const denied = async () => ({ unread: "the ledger bucket wardensec-authority-x-g01 could not be listed" });

    it("removes the install when the install service says pre_genesis and carries no genesis hash, window closed or not", async () => {
      const { e, world } = await withHub();
      expect(e.stacks.get("wardensec-gate")?.parameters.GenesisHash ?? "").toBe("");
      const { r, text } = await run(e, world, "abcd2345", {
        fold: denied,
        gateStatus: async () => ({ mode: "pre_genesis", genesis_hash: null }),
      });
      expect(r).toMatchObject({ state: "removed" });
      expect(text).not.toContain("cannot confirm");
      expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(true);
    });

    it("checks again after the typed approval and refuses if genesis landed during the prompt", async () => {
      const { e, world } = await withHub();
      let landed = false;
      const stopUnsigned = () => Promise.reject(new Error("the claim should not be attempted once signed"));
      const before = [...e.stacks.keys()];
      const { r } = await run(e, world, "abcd2345", {
        fold: denied,
        gateStatus: () =>
          Promise.resolve(
            landed
              ? { mode: "post_genesis", genesis_hash: "b".repeat(64) }
              : { mode: "pre_genesis", genesis_hash: null },
          ),
        atPrompt: () => {
          landed = true;
          e.aws.calls.length = 0;
        },
        stopUnsigned,
      });
      expect(r).toEqual({ state: "genesis" });
      expect([...e.stacks.keys()]).toEqual(before);
      expect(e.aws.calls.some((c) => ["DeleteStack", "DeleteObjects", "ExecuteChangeSet"].includes(c.action))).toBe(
        false,
      );
    });

    it("refuses and names the signed path when the install service says a first signature exists", async () => {
      const { e, world } = await withHub();
      const { r } = await run(e, world, "abcd2345", {
        fold: denied,
        gateStatus: async () => ({ mode: "post_genesis", genesis_hash: "b".repeat(64) }),
      });
      expect(r).toEqual({ state: "genesis" });
      expect(e.aws.calls.some((c) => c.action === "DeleteStack" || c.action === "DeleteObjects")).toBe(false);
    });

    it.each([
      ["degraded", async () => ({ mode: "degraded" as const, genesis_hash: null })],
      ["cannot be invoked", async () => null],
      ["throws", async () => Promise.reject(new Error("no route"))],
    ])("changes nothing when the install service is %s", async (_n, gateStatus) => {
      const { e, world } = await withHub();
      const before = [...e.stacks.keys()];
      const { r, text } = await run(e, world, "abcd2345", { fold: denied, gateStatus });
      expect(r).toMatchObject({ state: "unconfirmed" });
      expect(text).toContain("Stopped-install removal could not proceed");
      expect([...e.stacks.keys()]).toEqual(before);
    });

    it("changes nothing when no way to ask the install service was given", async () => {
      const { e, world } = await withHub();
      const { r } = await run(e, world, "abcd2345", { fold: denied });
      expect(r).toMatchObject({ state: "unconfirmed" });
    });
  });

  it("changes nothing when a step stack is there without the install service", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.delete("wardensec-gate");
    const before = [...e.stacks.keys()];
    const { r, text } = await run(e, world, "abcd2345");
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(text).toContain("wardensec-gate is not in eu-central-1, yet wardensec-cluster is");
    expect([...e.stacks.keys()]).toEqual(before);
    expect(e.aws.calls.some((c) => c.action === "DeleteStack" || c.action === "DeleteObjects")).toBe(false);
  });

  it("stops at the release store and says what is left when its template cannot uninstall, and continues on a re-run", async () => {
    const { e, world } = await stoppedAfterA02();
    // A store made by a release whose template declares no Retiring, and no release here that does.
    const store = e.stacks.get("wardensec-release");
    if (store !== undefined) {
      const { Retiring: _gone, ...rest } = store.parameters;
      store.parameters = rest;
    }
    const names = memoryNamesIo();
    const first = await run(e, world, "abcd2345", { release: false, names });
    expect(first.r).toMatchObject({
      state: "stopped",
      removed: ["wardensec-cluster", "wardensec-gate"],
      at: "wardensec-release",
      left: [
        "wardensec-release",
        "wardensec-base-deploy",
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-base",
      ],
    });
    expect(first.text).toContain("declares no Retiring");
    expect(first.text).toContain(
      "Still there: wardensec-release, wardensec-base-deploy, wardensec-boundaries, wardensec-base-sign-in, wardensec-base.",
    );
    // With the release setup last ran, whose template declares it, the next run finishes.
    const again = await run(e, world, "abcd2345", { names });
    expect(again.text).toContain("Earlier removal record: wardensec-cluster");
    expect(again.r).toMatchObject({
      state: "removed",
      removed: [
        "wardensec-release",
        "wardensec-base-deploy",
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-base",
      ],
    });
    expect(
      e.aws.calls.find(
        (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-retiring-"),
      )?.input,
    ).toHaveProperty("TemplateBody");
  });

  it("leaves a stack of another install alone", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.set("wardensec-edge", { status: "CREATE_COMPLETE", parameters: { InstallId: "zzzz2345" }, outputs: {} });
    const { r, text } = await run(e, world, "abcd2345");
    expect(r).toMatchObject({ state: "removed", left: ["wardensec-edge"] });
    expect(e.stacks.has("wardensec-edge")).toBe(true);
    expect(text).toContain("Left as they were: wardensec-edge (install zzzz2345).");
    expect(ESTATE_BUCKET).toMatch(/^wardensec-release-/);
  });

  it("takes the install's id from the base, as every step does, even when another stack says otherwise", async () => {
    const { e, world } = await stoppedAfterA02();
    expect(await readInstallId(carrierReader(e.aws))).toMatchObject({ ok: true, installId: "abcd2345" });
    e.stacks.set("wardensec-release", {
      ...(e.stacks.get("wardensec-release") as NonNullable<ReturnType<typeof e.stacks.get>>),
      parameters: { ...e.stacks.get("wardensec-release")?.parameters, InstallId: "zzzz2345" },
    });
    expect(await readInstallId(carrierReader(e.aws))).toMatchObject({ ok: false, code: "INSTALL_ID_SPLIT" });
    const { r, text } = await run(e, world, "zzzz2345");
    expect(r).toEqual({ state: "not_executed" });
    expect(text).toContain("Warden will confirm whether install abcd2345 reached its first signature");
    expect(text).toContain(
      "Left as they are (another install's, or no install id): wardensec-release (install zzzz2345).",
    );
  });

  it("leaves a stack that names no install id alone", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.set("wardensec-edge", { status: "CREATE_COMPLETE", parameters: {}, outputs: {} });
    const { r, text } = await run(e, world, "abcd2345");
    expect(r).toMatchObject({ state: "removed", left: ["wardensec-edge"] });
    expect(e.stacks.has("wardensec-edge")).toBe(true);
    expect(text).toContain("Left as they were: wardensec-edge.");
  });
});

// A person who installs and wants out must not have to find anything: the uninstall removes what it can in one order,
// and names, with the exact names, what stays and why. Over the same fake account, with every stack the one-approval
// install makes before the first signature, and the resources those stacks retain. The four buckets whose policies deny
// every delete are emptied only after their stack, as S3 would have it: the fake refuses a delete while that stack stands.
describe("the stopped install's uninstall, after a one-approval install reached the hub", () => {
  const at = (w: RetainedWorld, action: string, pred: (i: Record<string, unknown>) => boolean = () => true) =>
    w.aws.calls.findIndex((c) => c.action === action && pred(c.input));

  it("names each live stand-alone ECS task before taking any approval", async () => {
    const { e, world, w } = await afterGo();
    e.stacks.delete("wardensec-cluster");
    const clusterArn = `arn:aws:ecs:us-east-1:${ESTATE_ACCOUNT}:cluster/wardensec`;
    const taskArn = `arn:aws:ecs:us-east-1:${ESTATE_ACCOUNT}:task/wardensec/${"a".repeat(32)}`;
    const taskDefinitionArn = `arn:aws:ecs:us-east-1:${ESTATE_ACCOUNT}:task-definition/wardensec-scanner:1`;
    e.stacks.set("wardensec-ecs", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: ID },
      role: DEPLOY,
      outputs: {},
      resources: {
        Cluster: { type: "AWS::ECS::Cluster", physical: "wardensec" },
        ScannerTaskDefinition: { type: "AWS::ECS::TaskDefinition", physical: taskDefinitionArn },
      },
    });
    const result = await run(e, world, "cancel", {
      region: "us-east-1",
      world: w,
      transport: (request) => {
        const action = request.headers["x-amz-target"]?.split(".").at(-1);
        if (action === "ListTaskDefinitions")
          return Promise.resolve(jsonAnswer({ taskDefinitionArns: [taskDefinitionArn] }));
        if (action === "GetResources")
          return Promise.resolve(
            jsonAnswer({
              ResourceTagMappingList: [
                { ResourceARN: taskDefinitionArn, Tags: [{ Key: "wardensec:install", Value: ID }] },
              ],
            }),
          );
        if (action === "ListTasks") return Promise.resolve(jsonAnswer({ taskArns: [taskArn] }));
        if (action === "DescribeTasks")
          return Promise.resolve(
            jsonAnswer({
              tasks: [{ taskArn, clusterArn, taskDefinitionArn, lastStatus: "RUNNING", desiredStatus: "RUNNING" }],
            }),
          );
        expect(action).not.toBe("StopTask");
        return w.transport(request);
      },
    });
    expect(result.r, result.text).toMatchObject({ state: "not_executed" });
    expect(result.beforeAsk).toContain(taskArn);
  });

  it("removes the ten-stack ECS estate after the network was created and before the workload update", async () => {
    const { e, world, w } = await afterGo({ front: true, suppliedZone: true }, "us-east-1");
    e.stacks.delete("wardensec-cluster");
    e.stacks.set("wardensec-ecs", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: ID },
      role: DEPLOY,
      outputs: {},
      resources: {
        Vpc: { type: "AWS::EC2::VPC", physical: "vpc-0123456789abcdef0" },
        Cluster: { type: "AWS::ECS::Cluster", physical: "wardensec" },
      },
    });
    w.pools.set(POOL, { protectedOn: true, users: [{ status: "FORCE_CHANGE_PASSWORD" }] });
    const order = [
      "edge",
      "address",
      "hub-global",
      "hub",
      "ecs",
      "gate",
      "release",
      "base-deploy",
      "boundaries",
      "base-sign-in",
      "base",
    ].map((name) => `wardensec-${name}`);
    expect([...e.stacks.keys()].sort()).toEqual([...order].sort());
    const asks: string[] = [];
    const options = {
      world: w,
      transport: (request: Parameters<typeof w.transport>[0]) =>
        request.headers["x-amz-target"]?.endsWith(".ListTasks")
          ? Promise.resolve({ status: 200, headers: {}, body: Buffer.from('{"taskArns":[]}') })
          : w.transport(request),
      asks,
      region: "us-east-1",
      fold: async () => ({ unread: "ledger access denied" }),
      gateStatus: async () => ({ mode: "pre_genesis" as const, genesis_hash: null }),
    };
    const cancelled = await run(e, world, "cancel", options);
    expect(cancelled.r, cancelled.text).toMatchObject({ state: "not_executed" });
    expect(w.pools.get(POOL)?.users).toHaveLength(1);
    const { r, beforeAsk, text } = await run(e, world, ID, options);
    expect(asks).toEqual(Array(2).fill("Type the install id (abcd2345) to remove it, anything else to stop: "));
    expect(beforeAsk).toContain("Warden will confirm whether install abcd2345 reached its first signature");
    expect(beforeAsk).toContain(`the user pool ${POOL}`);
    expect(beforeAsk).toContain("Stand-alone tasks in arn:aws:ecs:");
    expect(beforeAsk).not.toContain("controllers");
    expect(beforeAsk.match(/^ {2}(wardensec-[a-z-]+) \(/gm)?.map((row) => row.trim().split(" ")[0])).toEqual(order);
    expect(r, text).toMatchObject({ state: "removed", removed: order, left: [] });
    const deletes = e.aws.calls
      .filter((c) => c.action === "DeleteStack")
      .map((c) => String(c.input.StackName).split("/")[1]);
    expect(deletes).toEqual(order);
    expect(e.stacks.size).toBe(0);
    expect(w.pools.size).toBe(0);
    expect(w.zones.has(ZONE)).toBe(true);
    expect(beforeAsk).not.toContain(ZONE);
    expect(text).toContain(`Install abcd2345 is removed from us-east-1: ${order.join(", ")}.`);
    for (const kept of [AUTH, STATE, EDGE_LOGS, KEY_ALIAS, "AWSServiceRoleForECS"]) expect(text).toContain(kept);
  });

  it.each([
    ["EKS", "A06", [hub]],
    ["EKS", "A07", [hub, "wardensec-hub-global"]],
    ["EKS", "A08", [hub, "wardensec-hub-global", "wardensec-address"]],
    ["EKS", "A10", [hub, "wardensec-hub-global", "wardensec-address", "wardensec-edge"]],
    ["ECS", "A06", [hub]],
    ["ECS", "A07", [hub, "wardensec-hub-global"]],
    ["ECS", "A08", [hub, "wardensec-hub-global", "wardensec-address"]],
    ["ECS", "A10", [hub, "wardensec-hub-global", "wardensec-address", "wardensec-edge"]],
  ])("removes the %s stack inventory created through %s", async (hosting, _step, supplied) => {
    const names = new Set(supplied as readonly string[]);
    const { e, world, w } = await afterGo({ front: names.has("wardensec-edge") });
    if (!names.has("wardensec-hub-global")) e.stacks.delete("wardensec-hub-global");
    if (names.has("wardensec-address") && !e.stacks.has("wardensec-address"))
      e.stacks.set("wardensec-address", {
        status: "CREATE_COMPLETE",
        parameters: { InstallId: ID },
        outputs: {},
        role: DEPLOY,
      });
    if (hosting === "ECS") {
      e.stacks.delete("wardensec-cluster");
      e.stacks.set("wardensec-ecs", {
        status: "CREATE_COMPLETE",
        parameters: { InstallId: ID },
        outputs: {},
        role: DEPLOY,
      });
    }
    const before = new Set(e.stacks.keys());
    const result = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(result.r, result.text).toMatchObject({
      state: "removed",
      removed: STOPPED_ORDER.filter((stack) => before.has(stack)),
    });
    expect(e.stacks.size).toBe(0);
  });

  it.each([
    "wardensec-ecs",
    "wardensec-gate",
    "wardensec-release",
    "wardensec-base-deploy",
    "wardensec-boundaries",
    "wardensec-base-sign-in",
    "wardensec-base",
  ])("resumes the approved removal when the delete of %s is refused", async (target) => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.delete("wardensec-cluster");
    e.stacks.set("wardensec-ecs", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: ID },
      outputs: {},
      role: DEPLOY,
    });
    const names = memoryNamesIo();
    const asks: string[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && String(input.StackName).includes(`/${target}/`))
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return e.aws.call(service, action, input, output, opts);
      },
    };
    const first = await run(e, world, ID, { aws, names, asks });
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: target });
    expect(e.stacks.has(target)).toBe(true);
    const second = await run(e, world, ID, { names, asks });
    expect(second.r.state, second.text).toBe("removed");
    expect(asks).toHaveLength(1);
    expect(e.stacks.size).toBe(0);
  });

  it("refuses to continue past Gate deletion when the recorded signed-records bucket is missing", async () => {
    const { e, world, w } = await afterGo();
    const base = e.stacks.get("wardensec-base");
    const hubStack = e.stacks.get(hub);
    assert(base?.resources && hubStack);
    delete base.resources.LedgerKey;
    delete base.resources.LedgerKeyAlias;
    hubStack.parameters.AuthorityGeneration = "01";
    hubStack.parameters.StateRetentionDays = "400";
    const names = memoryNamesIo();
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && String(input.StackName).includes("/wardensec-release/"))
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return w.aws.call(service, action, input, output, opts);
      },
    };
    const first = await run(e, world, ID, { region: "us-east-1", world: w, aws, names });
    expect(first.r.state, first.text).toBe("stopped");
    expect(e.stacks.has("wardensec-gate")).toBe(false);
    w.buckets.delete(AUTH);
    const start = e.aws.calls.length;
    const result = await run(e, world, ID, { region: "us-east-1", world: w, names });
    expect(result.r.state, result.text).toBe("unconfirmed");
    expect(
      e.aws.calls.slice(start).some(({ action }) => action === "DeleteStack" || action === "ExecuteChangeSet"),
    ).toBe(false);
  });

  it("prints the A06 removal claim deadline and leaves the locked bucket on terminal readback", async () => {
    const { e, world, w } = await afterGo();
    const base = e.stacks.get("wardensec-base");
    const hubStack = e.stacks.get(hub);
    assert(base?.resources && hubStack);
    delete base.resources.LedgerKey;
    delete base.resources.LedgerKeyAlias;
    hubStack.parameters.AuthorityGeneration = "01";
    hubStack.parameters.StateRetentionDays = "400";
    let claimed = false;
    const expiry = new Date(ESTATE_NOW);
    expiry.setUTCFullYear(expiry.getUTCFullYear() + 10);
    expiry.setUTCMinutes(expiry.getUTCMinutes() + 2);
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (input.Bucket === AUTH && claimed) {
          if (action === "ListObjectVersions")
            return Promise.resolve(
              output.parse({ IsTruncated: false, Versions: [{ Key: GENESIS_CLAIM_KEY, VersionId: "claim-v1" }] }),
            );
          if (action === "GetObject")
            return Promise.resolve(
              output.parse({
                ContentLength: 9,
                Body: { transformToByteArray: () => Promise.resolve(Buffer.from('"stopped"')) },
              }),
            );
          if (action === "GetObjectRetention") {
            expect(e.stacks.has(hub)).toBe(false);
            return Promise.resolve(output.parse({ Retention: { Mode: "COMPLIANCE", RetainUntilDate: expiry } }));
          }
          if (action === "GetObjectLegalHold") return Promise.resolve(output.parse({ LegalHold: { Status: "OFF" } }));
        }
        if (input.Bucket === STATE && action === "ListObjectVersions")
          return Promise.resolve(output.parse({ IsTruncated: false, Versions: [] }));
        if (input.Bucket === STATE && action === "DeleteBucket") {
          expect(e.stacks.has(hub)).toBe(false);
          expect(w.buckets.delete(STATE)).toBe(true);
          return Promise.resolve(output.parse({}));
        }
        return w.aws.call(service, action, input, output, opts);
      },
    };
    const result = await run(e, world, ID, {
      region: "us-east-1",
      world: w,
      aws,
      stopUnsigned: () => {
        claimed = true;
        return Promise.resolve("stopped");
      },
    });
    expect(result.r.state, result.text).toBe("removed");
    expect(result.beforeAsk).toContain(`${AUTH} will keep the removal claim`);
    expect(result.beforeAsk).not.toContain(expiry.toISOString());
    expect(result.text).toContain(
      `Object Lock protects all kept versions from deletion or changes until at least ${expiry.toISOString()}.`,
    );
    expect(result.text).toContain("Your account's IAM rules then decide who can read it or add versions.");
    expect(result.text).toContain(`${AUTH} is kept until ${expiry.toISOString()}`);
    expect(w.buckets.has(AUTH)).toBe(true);
    expect(w.buckets.has(STATE)).toBe(false);
  });

  it("removes the two approved applier custody policies and reads both buckets absent", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = [
      `wardensec-apply-${ESTATE_ACCOUNT}-${REGION}-${ID}`,
      `wardensec-templates-${ESTATE_ACCOUNT}-${REGION}-${ID}`,
    ] as const;
    e.stacks.set("wardensec-applier", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: ID },
      outputs: {},
      resources: {
        ApplierJournal: bucket(names[0]),
        ApplierJournalCustody: { type: "AWS::S3::BucketPolicy", physical: names[0] },
        DeploymentArtifacts: bucket(names[1]),
        DeploymentArtifactCustody: { type: "AWS::S3::BucketPolicy", physical: names[1] },
      },
    });
    const w = retainedWorld(e, {
      buckets: Object.fromEntries(names.map((name) => [name, { versions: 2, tags: tagged }])),
    });
    const policies = new Set<string>(names);
    const removed: string[] = [];
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, output, opts) {
        const name = String(input.Bucket);
        expect(action).not.toBe("DeleteBucketPolicy");
        if (action === "DeleteBucket" && names.some((expected) => expected === name)) {
          expect(e.stacks.has("wardensec-applier")).toBe(false);
          expect(policies.has(name)).toBe(true);
          const result = await w.aws.call(service, action, input, output, opts);
          policies.delete(name);
          removed.push(name);
          return result;
        }
        return w.aws.call(service, action, input, output, opts);
      },
    };
    const result = await run(e, world, ID, { aws, world: w });
    expect(result.r.state, result.text).toBe("removed");
    expect(new Set(removed), result.text).toEqual(new Set(names));
    expect(policies.size).toBe(0);
    expect(result.text.toLowerCase()).toContain("not captured before install");
    for (const name of names) {
      expect(result.beforeAsk).toContain(`${name}: remove the bucket and its policy`);
      expect(w.buckets.has(name)).toBe(false);
    }
  });

  it("gets the spool lock status from Retire while the hub denies the administrator", async () => {
    const { e, world, w } = await afterGo();
    const policy = uninstallBucketPolicies(ESTATE_ACCOUNT, ID, () => e.stacks.has(hub));
    const guarded: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (service === "s3" && policy.denied("role/Admin", action, String(input.Bucket)))
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return w.aws.call(service, action, input, output, opts);
      },
    };
    const reads: string[] = [];
    const { r, text } = await run(e, world, ID, {
      world: w,
      aws: guarded,
      spoolLocked: (install) => {
        expect(e.stacks.has(hub)).toBe(true);
        expect(policy.denied("role/Wardensec-Gate-Retire", "GetBucketObjectLockConfiguration", SPOOL)).toBe(false);
        reads.push(install);
        return Promise.resolve(false);
      },
      stopUnsigned: (install, hubId) => {
        expect(reads).toEqual([install]);
        expect(hubId).toContain(":stack/wardensec-hub/");
        return Promise.resolve("stopped");
      },
    });
    expect(r.state, text).toBe("removed");
    expect(reads).toEqual([ID]);
    expect(w.buckets.has(SPOOL)).toBe(false);
  });

  it("removes the global watchers too when they sit in this Region, before the hub", async () => {
    const { e, world, w } = await afterGo();
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(r.state, text).toBe("removed");
    expect(e.stacks.has("wardensec-hub-global")).toBe(false);
    const deletes = e.aws.calls
      .filter((c) => c.action === "DeleteStack")
      .map((c) => String(c.input.StackName).split("/")[1]);
    expect(deletes.indexOf("wardensec-hub-global")).toBeGreaterThanOrEqual(0);
    expect(deletes.indexOf("wardensec-hub-global")).toBeLessThan(deletes.indexOf("wardensec-hub"));
    expect(text).not.toContain("wardensec-hub-global in us-east-1, other");
  });

  it("keeps the hub, and every stack after it, while an endpoint it created serves private DNS", async () => {
    const { e, world, w } = await afterGo();
    const endpoint = "vpce-0123456789abcdef0";
    const hubStack = e.stacks.get(hub);
    if (hubStack === undefined) throw new Error("no hub");
    e.stacks.set(hub, {
      ...hubStack,
      parameters: { ...hubStack.parameters, VpcId: "vpc-0123456789abcdef0" },
      resources: { ...hubResources, StsEndpoint: { type: "AWS::EC2::VPCEndpoint", physical: endpoint } },
    });
    const names = memoryNamesIo();
    const live = {
      VpcEndpointId: endpoint,
      VpcId: "vpc-0123456789abcdef0",
      VpcEndpointType: "Interface",
      ServiceName: "com.amazonaws.eu-central-1.sts",
      State: "available",
      PrivateDnsEnabled: true,
    };
    const aws: StoppedDeps["aws"] = {
      call: (service, action, input, output, opts) =>
        service === "ec2" && action === "DescribeVpcEndpoints"
          ? Promise.resolve(output.parse({ VpcEndpoints: [live] }))
          : w.aws.call(service, action, input, output, opts),
    };
    const { r, text } = await run(e, world, ID, { world: w, aws, names });
    expect(r, text).not.toMatchObject({ state: "removed" });
    expect(text).toContain(
      "wardensec-hub was not removed: SharedPrivateDnsOn: Private DNS is still on for 1 endpoint(s)",
    );
    expect(text).toContain(`modify-vpc-endpoint --vpc-endpoint-id ${endpoint} --no-private-dns-enabled`);
    expect(e.stacks.has(hub)).toBe(true);
    expect(e.stacks.has("wardensec-base")).toBe(true);
    live.PrivateDnsEnabled = false;
    const again = await run(e, world, ID, { world: w, aws, names });
    expect(again.r, again.text).toMatchObject({ state: "removed" });
    expect(e.stacks.has(hub)).toBe(false);
  });

  it("stops before DeleteStack on wardensec-base-sign-in when podIdentityCheck fails early or right before delete", async () => {
    const { e, world } = await stoppedAfterA02();
    let mode: "early" | "late" | "ok" = "early";
    let describes = 0;
    const aws: StoppedDeps["aws"] = {
      call: async (service, action, input, output, opts) => {
        const raw = await e.aws.call(service, action, input, z.unknown(), opts);
        if (service === "eks" && action === "DescribePodIdentityAssociation") {
          describes++;
          if (mode === "early" || (mode === "late" && describes > 2)) {
            const r = raw as { association: { roleArn: string } };
            return output.parse({
              association: { ...r.association, roleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin` },
            });
          }
        }
        return output.parse(raw);
      },
    };
    const deleteCallsFor = (stack: string) =>
      e.aws.calls.filter((c) => c.action === "DeleteStack" && String(c.input.StackName).includes(`:stack/${stack}/`));

    // Early refusal: stops before touching wardensec-base-sign-in or wardensec-base.
    const early = await run(e, world, "abcd2345", { aws });
    expect(early.r.state, early.text).not.toBe("removed");
    expect(early.text).toContain("wardensec-base-sign-in was not removed: PodIdentityChanged:");
    expect(early.text).toContain(
      "Uninstall deletes nothing more and stops before DeleteStack on wardensec-base-sign-in; review the association with the cluster administrator.",
    );
    expect(early.text).toContain(
      "Removed: wardensec-cluster, wardensec-gate, wardensec-release, wardensec-base-deploy, wardensec-boundaries. Still there: wardensec-base-sign-in, wardensec-base.",
    );
    expect(early.text).not.toContain("Setup changes nothing");
    expect(deleteCallsFor("wardensec-base-sign-in")).toEqual([]);
    expect(e.stacks.has("wardensec-base-sign-in")).toBe(true);
    expect(e.stacks.has("wardensec-base")).toBe(true);

    // Late refusal (authorize re-check right before DeleteStack): passes the early check, fails on the re-check.
    mode = "late";
    describes = 0;
    const late = await run(e, world, "abcd2345", { aws });
    expect(late.r.state, late.text).not.toBe("removed");
    expect(late.text).toContain("wardensec-base-sign-in was not removed: PodIdentityChanged:");
    expect(describes).toBeGreaterThan(2);
    expect(deleteCallsFor("wardensec-base-sign-in")).toEqual([]);
    expect(e.stacks.has("wardensec-base-sign-in")).toBe(true);

    // Once intact, removal deletes wardensec-base-sign-in and finishes.
    mode = "ok";
    const ok = await run(e, world, "abcd2345", { aws });
    expect(ok.r.state, ok.text).toBe("removed");
    expect(e.stacks.has("wardensec-base-sign-in")).toBe(false);
  });

  it("deletes a ROLLBACK_COMPLETE embedded wardensec-base-sign-in stack with empty Outputs", async () => {
    const e = bootstrapEstate();
    e.home(REGION);
    const world = new WindowWorld(ESTATE_ACCOUNT);
    e.stacks.set("wardensec-base", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "abcd2345", Hosting: "eks" },
      outputs: { InstallId: "abcd2345", DeployWindowProtocol: "1" },
    });
    e.stacks.set("wardensec-base-sign-in", {
      status: "ROLLBACK_COMPLETE",
      parameters: { InstallId: "abcd2345", Hosting: "eks", ClusterName: "demo" },
      outputs: {},
      resources: {},
    });
    const out = await run(e, world, "abcd2345");
    expect(out.r.state, out.text).toBe("removed");
    expect(
      e.aws.calls.some(
        (c) => c.action === "DeleteStack" && String(c.input.StackName).includes(":stack/wardensec-base-sign-in/"),
      ),
    ).toBe(true);
    expect(e.stacks.has("wardensec-base-sign-in")).toBe(false);
    expect(e.stacks.has("wardensec-base")).toBe(false);
  });

  it("removes them through a caller for the global Region when the install lives elsewhere", async () => {
    const { e, world, w } = await afterGo();
    const gone = await stoppedAfterA02();
    gone.e.stacks.clear();
    gone.e.stacks.set("wardensec-hub-global", {
      status: "CREATE_COMPLETE",
      parameters: { GlobalRegion: "us-east-1" },
      outputs: {},
      role: DEPLOY,
      tags: tagged,
    });
    e.stacks.delete("wardensec-hub-global");
    const { r, text } = await run(e, world, ID, { globalAws: gone.e.aws, world: w });
    expect(r.state, text).toBe("removed");
    expect(gone.e.stacks.has("wardensec-hub-global")).toBe(false);
    expect(gone.e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(true);
  });

  it("leaves global watchers another install made, and says so", async () => {
    const { e, world, w } = await afterGo({ globalTags: { "wardensec:install": "zzzz2345" } });
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(r.state, text).toBe("removed");
    expect(e.stacks.has("wardensec-hub-global")).toBe(true);
    expect(text).toContain("Left as they were: wardensec-hub-global (install zzzz2345)");
  });

  it("opens the global watchers' deploy window in their own Region, not the install's", async () => {
    const { e, world, w } = await afterGo();
    const gone = await stoppedAfterA02();
    gone.e.stacks.clear();
    gone.e.stacks.set("wardensec-hub-global", {
      status: "CREATE_COMPLETE",
      parameters: { GlobalRegion: "us-east-1" },
      outputs: {},
      role: DEPLOY,
      tags: { "wardensec:install": "abcd2345" },
    });
    e.stacks.delete("wardensec-hub-global");
    const asked: { region: string; stack: string }[] = [];
    const { r, text } = await run(e, world, "abcd2345", {
      globalAws: gone.e.aws,
      world: w,
      window: (port) => ({
        ...port,
        tagRole: (tags) => {
          for (const value of Object.values(tags)) {
            const [region, stack] = value.split(" ");
            if (region !== undefined && stack !== undefined) asked.push({ region, stack });
          }
          return port.tagRole(tags);
        },
      }),
    });
    expect(r.state, text).toBe("removed");
    const global = asked.filter((a) => a.stack === "wardensec-hub-global");
    expect(global.length).toBeGreaterThan(0);
    for (const a of global) expect(a.region).toBe("us-east-1");
  });

  it("names where the global watchers were removed and leaves resources of other installs for review", async () => {
    const { e, world, w } = await afterGo({ globalTags: { "wardensec:install": "zzzz2345" } });
    const mine = await run(e, world, "abcd2345", { region: "us-east-1", world: w });
    expect(mine.text).toContain(
      "wardensec-hub-global in us-east-1 was left for review because its ownership did not match this install",
    );
    const fresh = await afterGo();
    const gone = await stoppedAfterA02();
    gone.e.stacks.clear();
    gone.e.stacks.set("wardensec-hub-global", {
      status: "CREATE_COMPLETE",
      parameters: { GlobalRegion: "us-east-1" },
      outputs: {},
      role: DEPLOY,
      tags: { "wardensec:install": "abcd2345" },
    });
    fresh.e.stacks.delete("wardensec-hub-global");
    const order = await run(fresh.e, fresh.world, "abcd2345", { globalAws: gone.e.aws, world: fresh.w });
    expect(order.beforeAsk).toContain("wardensec-hub-global (in us-east-1)");
    expect(order.text).toMatch(/is removed from eu-central-1: .*wardensec-hub-global \(in us-east-1\)/);
  });

  it("names, before the typed id, exactly what stays and what it removes after the stacks", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const { beforeAsk } = await run(e, world, "yes", { region: "us-east-1", world: w });
    const stays = beforeAsk.slice(beforeAsk.indexOf("What stays, and why"));
    for (const name of [AUTH, STATE, KEY, KEY_ALIAS, EDGE_LOGS]) expect(stays, name).toContain(name);
    expect(stays).toContain(SURVIVOR_SENTENCES.object_lock);
    // What is emptied and deleted after its stack is named as removed, not as staying.
    expect(beforeAsk).toContain("contents at the time of removal");
    expect(beforeAsk).toContain("After their stacks go, this also removes");
    for (const name of [SPOOL, ADVISORIES, SIGNED, LOG_GROUP, POOL, ZONE]) {
      expect(beforeAsk, name).toContain(name);
      expect(stays.split("After their stacks go")[0], name).not.toContain(name);
    }
    expect(beforeAsk).not.toContain("Delete it in the console");
    // Names are read before anything is deleted: nothing was removed by showing them.
    expect(e.stacks.has("wardensec-hub")).toBe(true);
    expect(w.acts).toEqual([]);
  });

  it("writes the names to the journal before anything is removed", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const { names } = await run(e, world, ID, {
      region: "us-east-1",
      world: w,
      aws: {
        ...w.aws,
        call: (service, action, input, output, opts) => {
          if (action === "DeleteStack") return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
          return w.aws.call(service, action, input, output, opts);
        },
      },
    });
    const file = names.files.get(`${JOURNAL}/${ID}/${NAMES_FILE}`);
    expect(file?.mode).toBe(0o600);
    const text = file?.text ?? "";
    expect(text).toContain(`keep object_lock AWS::S3::Bucket ${AUTH}`);
    expect(text).toContain(`keep object_lock AWS::S3::Bucket ${STATE}`);
    expect(text).toContain(`keep ledger_key AWS::KMS::Key ${KEY}`);
    expect(text).toContain(`remove AWS::S3::Bucket ${SPOOL}`);
    expect(text).toContain(`keep access_logs AWS::S3::Bucket ${EDGE_LOGS}`);
    expect(text).toContain(`remove AWS::Cognito::UserPool ${POOL}`);
    expect(text).toContain(`remove AWS::Route53::HostedZone ${ZONE}`);
    expect(names.ops.some((o) => o.startsWith("rename "))).toBe(true);
    expect(w.acts.every((a) => a.startsWith("unprotect "))).toBe(true);
  });

  it("empties and deletes spool, advisories and signed-code after wardensec-hub, and keeps the edge logs", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(text).toContain(`${EDGE_LOGS}: Kept as the record of who reached the console.`);
    expect(text).toContain(`aws s3 rb s3://${EDGE_LOGS} --force --region us-east-1`);
    expect(r.state, text).toBe("removed");
    const hubGone = at(w, "DeleteStack", (i) => String(i.StackName).split("/")[1] === hub);
    const edgeGone = at(w, "DeleteStack", (i) => String(i.StackName).split("/")[1] === "wardensec-edge");
    expect(hubGone).toBeGreaterThanOrEqual(0);
    for (const b of [SPOOL, ADVISORIES, SIGNED]) {
      expect(
        at(w, "DeleteObjects", (i) => i.Bucket === b),
        b,
      ).toBeGreaterThan(hubGone);
      expect(w.buckets.has(b), b).toBe(false);
    }
    expect(edgeGone).toBeGreaterThanOrEqual(0);
    expect(at(w, "DeleteObjects", (i) => i.Bucket === EDGE_LOGS)).toBe(-1);
    expect(w.buckets.has(EDGE_LOGS)).toBe(true);
  });

  it.each(["accepted", "replacement", "foreign template", "first unreadable", "second unreadable"])(
    "checks the recorded edge change set and its own template before execution (%s)",
    async (scenario) => {
      const { e, world, w } = await afterGo({ front: true });
      let reads = 0;
      let expectedTemplateRead: unknown;
      let templateReads = 0;
      const aws: StoppedDeps["aws"] = {
        async call(service, action, input, schema, opts) {
          const result = await w.aws.call(service, action, input, schema, opts);
          if (action === "GetTemplate" && String(input.ChangeSetName).includes("wd-edge-unprotect-")) {
            expect(input).toEqual(expectedTemplateRead);
            templateReads++;
            if (
              (templateReads === 1 && scenario === "first unreadable") ||
              (templateReads === 2 && scenario === "second unreadable")
            )
              throw new Error("AccessDenied");
            if (templateReads === 2 && scenario === "foreign template")
              return schema.parse({ TemplateBody: "Resources: {}" });
          }
          if (action !== "DescribeChangeSet" || !String(input.ChangeSetName).includes("wd-edge-unprotect-"))
            return result;
          const { StackId, ChangeSetId } = result as { StackId: string; ChangeSetId: string };
          expectedTemplateRead = { StackName: StackId, ChangeSetName: ChangeSetId, TemplateStage: "Original" };
          const fixture = recordedProtectionChange(ID);
          const dependent = fixture.Changes[1];
          assert(dependent);
          if (++reads === 2 && scenario === "replacement") dependent.ResourceChange.Replacement = "True";
          return schema.parse({ ...result, ...fixture });
        },
      };
      const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w, aws });
      expect(reads, text).toBe(scenario === "first unreadable" ? 1 : 2);
      expect(templateReads, text).toBe(reads);
      const changed = scenario !== "accepted";
      if (changed) expect(text).toContain("EdgeProtectionChangeSet");
      expect(r.state, text).toBe(changed ? "stopped" : "removed");
      expect(at(w, "ExecuteChangeSet", (i) => String(i.StackName).includes("/wardensec-edge/")) >= 0).toBe(!changed);
    },
  );

  it.each(["output", "property", "parameter", "tag", "capability", "notification", "late tag"])(
    "refuses a fresh edge proposal with altered settings (%s)",
    async (scenario) => {
      const { e, world, w } = await afterGo({ front: true });
      let descriptions = 0;
      const aws: StoppedDeps["aws"] = {
        async call(service, action, input, schema, opts) {
          const result = await w.aws.call(service, action, input, schema, opts);
          if (!String(input.ChangeSetName).includes("wd-edge-unprotect-")) return result;
          if (action === "GetTemplate" && ["output", "property"].includes(scenario)) {
            const body = (result as { TemplateBody: string }).TemplateBody;
            const change =
              scenario === "property"
                ? body.replace(
                    "routing.http.desync_mitigation_mode, Value: strictest",
                    "routing.http.desync_mitigation_mode, Value: monitor",
                  )
                : body.replace("Outputs:", "Outputs:\n  ExtraOutput: {Value: unexpected}");
            return schema.parse({ TemplateBody: change });
          }
          if (action === "DescribeChangeSet") {
            descriptions++;
            if (scenario === "parameter") {
              const params = (result as { Parameters: { ParameterKey: string; ParameterValue: string }[] }).Parameters;
              return schema.parse({
                ...result,
                Parameters: params.map((p) => (p.ParameterKey === "InstallId" ? { ...p, ParameterValue: "other" } : p)),
              });
            }
            if (scenario === "tag" || (scenario === "late tag" && descriptions === 2))
              return schema.parse({ ...result, Tags: [{ Key: "extra", Value: "changed" }] });
            if (scenario === "capability") return schema.parse({ ...result, Capabilities: [] });
            if (scenario === "notification") return schema.parse({ ...result, NotificationARNs: ["extra"] });
          }
          return result;
        },
      };
      const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w, aws });
      expect(r.state, text).toBe("stopped");
      expect(text).toContain("EdgeProtectionChangeSet");
      expect(at(w, "ExecuteChangeSet", (i) => String(i.StackName).includes("/wardensec-edge/"))).toBe(-1);
    },
  );

  it.each(["initial", "retry", "execute"].flatMap((when) => [undefined, ADMIN].map((role) => ({ when, role }))))(
    "refuses the stack service role $role before $when",
    async ({ when, role }) => {
      const { e, world, w } = await afterGo({ front: true });
      const stack = e.stacks.get("wardensec-edge");
      assert(stack);
      const replaceRole = () => {
        if (role === undefined) delete stack.role;
        else stack.role = role;
      };
      if (when === "initial") replaceRole();
      const aws: StoppedDeps["aws"] = {
        async call(service, action, input, schema, opts) {
          const result = await w.aws.call(service, action, input, schema, opts);
          if (String(input.ChangeSetName).includes("wd-edge-unprotect-")) {
            if (when === "retry" && action === "CreateChangeSet")
              throw new AwsCallError(service, action, "AlreadyExistsException", 400);
            if (when === "retry" && action === "DeleteChangeSet") replaceRole();
            if (when === "execute" && action === "GetTemplate") replaceRole();
          }
          return result;
        },
      };
      const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w, aws });
      expect(r.state).toBe("stopped");
      expect(text).toContain(`EdgeProtectionChangeSetRole (found ${role ?? "no service role"})`);
      const calls = w.aws.calls.filter((c) => String(c.input.ChangeSetName).includes("wd-edge-unprotect-"));
      expect(calls.filter((c) => c.action === "CreateChangeSet")).toHaveLength(when === "initial" ? 0 : 1);
      expect(calls.filter((c) => c.action === "ExecuteChangeSet")).toHaveLength(0);
    },
  );

  it.each([undefined, "eks", "unknown"])(
    "closes every edge execution exit when IAM reads hosting as %s",
    async (hosting) => {
      async function attempt(failAt?: number | "wait timeout" | "wait read" | "refusal") {
        const { e, world, w } = await afterGo({ front: true });
        world.tags.set("wardensec:hosting", "ecs");
        const calls: string[] = [];
        let executed = false;
        const aws: StoppedDeps["aws"] = {
          async call(service, action, input, schema, opts) {
            if (!executed && [...world.tags.values()].some((v) => v.includes(" wd-edge-unprotect-"))) {
              calls.push(action);
              if (calls.length === failAt)
                throw new AwsCallError(
                  service,
                  action,
                  action === "DescribeChangeSet" ? "ChangeSetNotFound" : "Timeout",
                  action === "DescribeChangeSet" ? 404 : 500,
                );
              if (failAt === "refusal" && action === "DescribeChangeSet") {
                const reply = await w.aws.call(service, action, input, schema, opts);
                return schema.parse({ ...reply, ExecutionStatus: "UNAVAILABLE" });
              }
              executed = action === "ExecuteChangeSet";
            }
            if (executed && failAt === "wait read" && action === "DescribeStacks") throw new Error("Throttling");
            if (executed && failAt === "wait timeout" && action === "DescribeStacks") {
              const stack = e.stacks.get("wardensec-edge");
              assert(stack);
              stack.status = "UPDATE_IN_PROGRESS";
            }
            return w.aws.call(service, action, input, schema, opts);
          },
        };
        const { r, text } = await run(e, world, ID, {
          region: "us-east-1",
          world: w,
          aws,
          window: (port) => ({
            ...port,
            async roleTags() {
              const tags = { ...(await port.roleTags()) };
              if (calls.length && Object.values(tags).some((v) => v.includes(" wd-edge-unprotect-"))) {
                if (hosting === undefined) delete tags["wardensec:hosting"];
                else tags["wardensec:hosting"] = hosting;
              }
              return tags;
            },
            untagRole(keys) {
              if ([...world.tags.values()].some((v) => v.includes(" wd-edge-unprotect-"))) {
                const lastDetach = world.calls.map((c) => c.split(" ")[0]).lastIndexOf("DetachRolePolicy");
                expect(lastDetach).toBeGreaterThan(0);
                expect(world.calls.slice(lastDetach + 1)).toContain("ListAttachedRolePolicies");
                expect([...world.attached]).toEqual([]);
              }
              return port.untagRole(keys);
            },
          }),
        });
        expect(r.state, text).toBe(failAt === undefined ? "removed" : "stopped");
        expect(executed).toBe(typeof failAt !== "number" && failAt !== "refusal");
        const point = failAt === "wait timeout" ? failAt : calls.join(", ");
        // A lost ExecuteChangeSet reply or an unsettled/unread wait leaves wardensec-edge potentially
        // UPDATE_IN_PROGRESS, so the window must stay retained rather than detaching deploy policies mid-update.
        const mayBeRunning =
          (typeof failAt === "number" && calls.at(-1) === "ExecuteChangeSet") ||
          failAt === "wait timeout" ||
          failAt === "wait read";
        const openTags = [...world.tags.keys()].filter((key) => /:window:(admin|stack):/.test(key));
        if (mayBeRunning) {
          expect.soft(world.attached.size, point).toBeGreaterThan(0);
          expect.soft(openTags.length, point).toBeGreaterThan(0);
        } else {
          expect.soft([...world.attached], point).toEqual([]);
          expect.soft(openTags, point).toEqual([]);
        }
        return calls;
      }
      const calls = await attempt();
      expect(calls).toEqual([
        "ListStackResources",
        "DescribeStacks",
        "ListStackResources",
        "ListStackResources",
        "GetWebACLForResource",
        "DescribeChangeSet",
        "GetTemplate",
        "GetTemplate",
        "ExecuteChangeSet",
      ]);
      for (let i = 1; i <= calls.length; i++) expect(await attempt(i)).toEqual(calls.slice(0, i));
      expect(await attempt("wait timeout")).toEqual(calls);
      expect(await attempt("wait read")).toEqual(calls);
      expect((await attempt("refusal")).at(-1)).toBe("DescribeChangeSet");
    },
  );

  it.each([
    { phase: "create", inventory: "ecs", hosting: "absent", record: "present" },
    ...["ecs", "eks", "none"].flatMap((inventory) =>
      ["present", "absent", "unreadable"].flatMap((record) =>
        ["correct", "wrong", "absent"].map((hosting) => ({ phase: "execute", inventory, hosting, record })),
      ),
    ),
  ])(
    "resumes edge $phase with $inventory policies, $hosting hosting and $record attachment record",
    async ({ phase, inventory, hosting, record }) => {
      const { e, world, w } = await afterGo({ front: true });
      const names = memoryNamesIo();
      const options = { region: "us-east-1", world: w, names };
      const original = inventory === "eks" ? "eks" : "ecs";
      world.tags.set("wardensec:hosting", original);
      const first = await run(e, world, ID, {
        ...options,
        window: (port) => ({
          ...port,
          async detachPolicy(arn) {
            const edgeRecord = [...world.tags.values()].some((v) => v.includes("@wd-edge-unprotect-"));
            const executing = [...world.tags.values()].some((v) => v.includes(" wd-edge-unprotect-"));
            if (edgeRecord && executing === (phase !== "create")) throw new Error("AccessDenied");
            await port.detachPolicy(arn);
          },
        }),
      });
      expect(first.r.state, first.text).toBe("stopped");
      expect(world.leases()).toHaveLength(1);
      expect(world.markers()).toHaveLength(phase === "create" ? 0 : 1);
      const expected = [...world.attached];
      // The window's six grants and its fuse.
      expect(expected).toHaveLength(7);
      world.nowMs += 21 * 60_000;
      const lease = world.leases()[0];
      assert(lease);
      const key = lease.replace(":window:", ":window:targets:");
      if (phase === "execute") expect([...w.albs.values()].map((alb) => alb.protectedOn)).toEqual([false]);
      if (inventory === "none") world.attached.clear();
      const detached: string[] = [];
      const retry = (fail: boolean) =>
        run(e, world, ID, {
          ...options,
          window: (port) => ({
            ...port,
            async roleTags() {
              const tags = { ...(await port.roleTags()) };
              if (world.tags.has(lease)) {
                if (hosting === "absent") delete tags["wardensec:hosting"];
                if (hosting === "wrong") tags["wardensec:hosting"] = original === "ecs" ? "eks" : "ecs";
                if (record === "absent") delete tags[key];
                if (record === "unreadable") tags[key] = "damaged";
              }
              return tags;
            },
            attachedPolicies: callerWindowPort({
              partition: "aws",
              account: world.account,
              aws: {
                async call(service, action, input, schema) {
                  expect([service, action, input.RoleName]).toEqual([
                    "iam",
                    "ListAttachedRolePolicies",
                    "Wardensec-Deploy",
                  ]);
                  if (!input.Marker) return schema.parse({ AttachedPolicies: [], IsTruncated: true, Marker: "more" });
                  if (fail) throw new AwsCallError(service, action, "AccessDenied", 403);
                  return schema.parse({
                    AttachedPolicies: (await port.attachedPolicies()).map((PolicyArn) => ({ PolicyArn })),
                    IsTruncated: false,
                  });
                },
              },
            }).attachedPolicies,
            async detachPolicy(arn) {
              if (world.tags.has(lease)) detached.push(arn);
              await port.detachPolicy(arn);
            },
            untagRole(keys) {
              if (keys.includes(lease)) expect(world.attached.size).toBe(0);
              return port.untagRole(keys);
            },
          }),
        });
      const held = await retry(true);
      expect(held.r.state, held.text).toBe("stopped");
      expect(held.text).toContain("AccessDenied");
      expect(held.text).toContain("warden uninstall");
      expect(world.leases()).toEqual([lease]);
      expect(world.markers()).toHaveLength(phase === "create" ? 0 : 1);
      expect([...world.attached]).toEqual(inventory === "none" ? [] : expected);
      const resumed = await retry(false);
      // Detached grants first and the fuse last, whatever order they were attached in.
      expect(detached).toEqual(record === "present" || inventory !== "none" ? fuseLast(expected) : []);
      expect(resumed.r.state, resumed.text).toBe("removed");
      expect([...world.attached]).toEqual([]);
    },
  );

  it.each(["other role", "failed", "unavailable", "delete denied", "create denied", "swapped"])(
    "replaces a colliding edge proposal and executes only its own verified ID (%s)",
    async (scenario) => {
      const { e, world, w } = await afterGo({ front: true });
      let deleting = false;
      let deletionReads = 0;
      const ids: string[] = [];
      const requests: Readonly<Record<string, unknown>>[] = [];
      let freshReads = 0;
      const aws: StoppedDeps["aws"] = {
        async call(service, action, input, schema, opts) {
          if (!String(input.ChangeSetName).includes("wd-edge-unprotect-"))
            return w.aws.call(service, action, input, schema, opts);
          if (deleting && action === "DescribeChangeSet" && input.ChangeSetName === ids[0] && ++deletionReads === 1)
            return schema.parse({ Status: "DELETE_IN_PROGRESS" });
          if (action === "CreateChangeSet") {
            requests.push(input);
            if ("RoleARN" in input) throw new AwsCallError(service, action, "AccessDenied", 403);
            if (requests.length === 2 && scenario === "create denied")
              throw new AwsCallError(service, action, "AccessDenied", 403);
          }
          if (action === "DeleteChangeSet" && scenario === "delete denied")
            throw new AwsCallError(service, action, "AccessDenied", 403);
          const result = await w.aws.call(service, action, input, schema, opts);
          if (action === "DeleteChangeSet") deleting = true;
          if (action === "CreateChangeSet") {
            const id = (result as { Id: string }).Id;
            ids.push(id);
            if (ids.length === 1) {
              const stale = e.changeSets.get(id);
              assert(stale);
              stale.role = `${DEPLOY}-other`;
              throw new AwsCallError(service, action, "AlreadyExistsException", 400);
            }
          }
          if (action === "DescribeChangeSet" && ids.length === 1) {
            if (scenario === "failed") return schema.parse({ ...result, Status: "FAILED" });
            if (scenario === "unavailable") return schema.parse({ ...result, ExecutionStatus: "UNAVAILABLE" });
          }
          if (action === "DescribeChangeSet" && ids.length === 2 && ++freshReads === 2 && scenario === "swapped")
            return schema.parse({ ...result, ChangeSetId: ids[0] });
          return result;
        },
      };
      const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w, aws });
      const edge = w.aws.calls.filter((c) => String(c.input.ChangeSetName).includes("wd-edge-unprotect-"));
      const used = (action: string) => edge.filter((c) => c.action === action).map((c) => c.input.ChangeSetName);
      const failures: Record<string, string> = {
        "delete denied": "Delete",
        "create denied": "Create",
        swapped: "Identity",
      };
      const failure = failures[scenario];
      expect(r.state, text).toBe(failure ? "stopped" : "removed");
      if (scenario === "create denied")
        expect(text).toContain("AWS operation: cloudformation:CreateChangeSet\nAWS error code: AccessDenied");
      else if (failure) expect(text).toContain(`EdgeProtectionChangeSet${failure}`);
      expect(used("ExecuteChangeSet"), text).toEqual(failure ? [] : [ids[1]]);
      if (scenario === "delete denied") {
        expect(requests).toHaveLength(1);
      } else {
        expect(used("DeleteChangeSet")).toEqual([ids[0]]);
        expect(requests).toHaveLength(2);
        expect(deletionReads).toBe(2);
        for (const request of requests) expect(request).not.toHaveProperty("RoleARN");
        expect(requests[1]?.ClientToken).not.toBe(requests[0]?.ClientToken);
        expect(requests[0]?.ClientToken).not.toBe(requests[0]?.ChangeSetName);
      }
    },
  );

  it("turn off edge protection then remove the retained pool", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(r.state, text).toBe("removed");
    const edgeGone = at(w, "DeleteStack", (i) => String(i.StackName).split("/")[1] === "wardensec-edge");
    const alb = at(w, "ExecuteChangeSet", (i) => String(i.StackName).includes("/wardensec-edge/"));
    expect(at(w, "ModifyLoadBalancerAttributes")).toBe(-1);
    const pool = at(w, "UpdateUserPool", (i) => i.UserPoolId === POOL);
    expect(alb).toBeGreaterThanOrEqual(0);
    expect(pool).toBeGreaterThanOrEqual(0);
    expect(alb).toBeLessThan(edgeGone);
    expect(pool).toBeGreaterThan(edgeGone);
    // The pool is deleted afterwards, which a still-protected pool would refuse.
    expect(at(w, "DeleteUserPool")).toBeGreaterThan(edgeGone);
  });

  it("requests the key waiting period in the plan and reports the KMS date in the removal summary", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const { r, text, beforeAsk } = await run(e, world, ID, { region: "us-east-1", world: w });
    if (r.state !== "removed") throw new Error(`not removed: ${text}`);
    expect(w.pools.size).toBe(0);
    expect(w.zones.size).toBe(0);
    // The zone has only its default SOA and NS.
    expect(w.acts.filter((a) => a.startsWith("drop "))).toEqual([]);
    expect(w.logs).toEqual([LOG_GROUP]);
    expect([...w.kms].sort()).toEqual([SECRETS_ALIAS, SECRETS_KEY].sort());
    // Each survivor has one inventory line. The edge bucket also appears in its manual command.
    expect(r.kept.map((k) => k.name).sort()).toEqual(
      [AUTH, KEY, KEY_ALIAS, STATE, EDGE_LOGS, "wd_fixture_profile"].sort(),
    );
    expect(text).toContain("wd_fixture_profile (signing profile)");
    const reason = (name: string) => r.kept.find((k) => k.name === name)?.reason;
    expect(reason(AUTH)).toBe("object_lock");
    expect(reason(STATE)).toBe("object_lock");
    expect(reason(KEY)).toBe("ledger_key");
    expect(reason(KEY_ALIAS)).toBe("ledger_key");
    expect(w.buckets.has(AUTH) && w.buckets.has(STATE)).toBe(true);
    const end = text.slice(text.lastIndexOf("Install abcd2345 is removed"));
    for (const k of r.kept) expect(end.split(k.name).length - 1, k.name).toBe(k.name === EDGE_LOGS ? 2 : 1);
    expect(end).toContain("Removed after their stacks:");
    for (const name of [SPOOL, ADVISORIES, SIGNED, EDGE_LOGS, LOG_GROUP]) expect(end, name).toContain(name);
    const schedule = w.writes.find(({ service, action }) => service === "kms" && action === "ScheduleKeyDeletion");
    expect(schedule?.input.PendingWindowInDays).toBe(30);
    expect(beforeAsk).toContain(`request deletion of key ${SECRETS_KEY} with a 30-day waiting period`);
    const date = new Date(ESTATE_NOW + 25 * 86_400_000).toISOString();
    expect(end).toContain(`${SECRETS_KEY} is scheduled for deletion at ${date}`);
    expect(end).not.toContain("30 days");
    expect(end).not.toContain("Delete it in the console");
    expect(r.retained.length).toBeGreaterThanOrEqual(8);
  });

  it.each([3, Number.POSITIVE_INFINITY])("waits for the alias absence read %s after deletion", async (absentAt) => {
    const { e, world, w } = await afterGo();
    let reads = 0;
    const pauses: number[] = [];
    const { r, text } = await run(e, world, ID, {
      region: "us-east-1",
      world: w,
      sleep: (ms) => {
        if (w.kms.includes(SECRETS_ALIAS)) pauses.push(ms);
        return Promise.resolve();
      },
      transport: (req) => {
        if (
          req.headers["x-amz-target"] === "TrentService.DescribeKey" &&
          JSON.parse(req.body.toString()).KeyId === SECRETS_ALIAS &&
          w.kms.includes(SECRETS_ALIAS) &&
          ++reads < absentAt
        )
          return w.transport({ ...req, body: Buffer.from(JSON.stringify({ KeyId: SECRETS_KEY })) });
        return w.transport(req);
      },
    });
    if (absentAt === 3) {
      expect(r.state, text).toBe("removed");
      expect(reads).toBe(3);
      expect(pauses).toEqual([1000, 2000]);
    } else {
      expect(r.state, text).toBe("stopped");
      expect(reads).toBe(7);
      expect(pauses.reduce((total, ms) => total + ms, 0)).toBe(60_000);
      expect(text).toContain(
        `${SECRETS_ALIAS} was not removed (The resource's own service did not confirm that it was gone.)`,
      );
    }
  });

  it("removes the previously approved fence policy after the stacks are gone", async () => {
    const { e, world, w } = await afterGo();
    const name = fenceArn({ account: ESTATE_ACCOUNT, install: ID });
    const base = e.stacks.get("wardensec-base");
    assert(base);
    base.resources = { ...base.resources, FenceDenyPolicy: { type: FENCE_POLICY_KIND, physical: name } };
    let policyExists = true;
    let deletes = 0;
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, schema, opts) {
        if (service === "iam" && input.PolicyArn === name) {
          if (action === "GetPolicy") {
            if (!policyExists) throw new AwsCallError(service, action, "NoSuchEntity", 404);
            return schema.parse({
              Policy: { Arn: name, PolicyId: "ANPAOLDPOLICY", AttachmentCount: 0, PermissionsBoundaryUsageCount: 0 },
            });
          }
          if (action === "ListEntitiesForPolicy") return schema.parse({ IsTruncated: false });
          if (action === "DeletePolicy") {
            deletes++;
            policyExists = false;
            return schema.parse({});
          }
        }
        return await w.aws.call(service, action, input, schema, opts);
      },
    };
    const names = memoryNamesIo();
    const first = await run(e, world, ID, {
      region: "us-east-1",
      world: w,
      aws,
      names,
      transport: (req) =>
        req.headers["x-amz-target"] === "TrentService.DeleteAlias"
          ? Promise.resolve(jsonAnswer({ __type: "AccessDeniedException" }, 400))
          : w.transport(req),
    });
    expect(first.r, first.text).toMatchObject({ state: "stopped", left: expect.arrayContaining([name]) });
    expect(e.stacks.size).toBe(0);
    expect(deletes).toBe(0);
    const asks: string[] = [];
    const resumed = await run(e, world, ID, {
      region: "us-east-1",
      world: w,
      aws,
      names,
      asks,
      originalResources: [SECRETS_ALIAS, KEY_ALIAS, name],
    });
    expect(resumed.r, resumed.text).toMatchObject({ state: "removed", retained: expect.arrayContaining([name]) });
    expect(deletes).toBe(1);
    expect(asks).toEqual([]);
  });

  it("names and removes the unversioned first-Notice store and its replay object", async () => {
    const notice = `wardensec-advisories-${ESTATE_ACCOUNT}-${ID}-n`;
    const { e, world, w } = await afterGo({
      buckets: { ...defaultBuckets(false), [notice]: { versions: 1, policyOf: hub, tags: tagged } },
    });
    const stack = e.stacks.get(hub);
    assert(stack);
    stack.resources = { ...stack.resources, FirstNoticeBucket: bucket(notice) };
    const { r, text, beforeAsk } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(r.state, text).toBe("removed");
    expect(beforeAsk).toContain(notice);
    expect(text.slice(text.lastIndexOf("Removed after their stacks:"))).toContain(notice);
    expect(w.buckets.has(notice)).toBe(false);
    expect(w.buckets.has(STATE)).toBe(true);
  });

  it("never empties a bucket with Object Lock; names it as kept", async () => {
    const { e, world, w } = await afterGo({
      buckets: {
        [AUTH]: { versions: 3, lock: true, policyOf: hub, tags: tagged },
        [STATE]: { versions: 2, lock: true, policyOf: hub, tags: tagged },
        [SPOOL]: { versions: 4, lock: true, policyOf: hub, tags: tagged },
        [ADVISORIES]: { versions: 1, policyOf: hub, tags: tagged },
        [SIGNED]: { versions: 1, policyOf: hub, tags: tagged },
      },
    });
    const { r, text, beforeAsk } = await run(e, world, ID, { region: "us-east-1", world: w });
    if (r.state !== "removed") throw new Error(`not removed: ${text}`);
    const end = text.slice(text.lastIndexOf(`Install ${ID} is removed`)).split("\n");
    for (const name of [AUTH, STATE, SPOOL]) {
      const row = end.find((line) => line.startsWith(`  ${name} (S3 bucket)`));
      expect(row).toContain("your account permissions decide who can list the bucket and read its contents");
      expect(row).toBe(`  ${name} (S3 bucket) in ${ESTATE_ACCOUNT}/us-east-1: ${SURVIVOR_SENTENCES.object_lock}`);
    }
    // The fake throws if a locked bucket is emptied or deleted.
    expect(w.buckets.has(SPOOL)).toBe(true);
    expect(r.kept.find((k) => k.name === SPOOL)?.reason).toBe("object_lock");
    expect(beforeAsk.slice(beforeAsk.indexOf("What stays"))).toContain(SPOOL);
    expect(w.buckets.has(ADVISORIES)).toBe(false);
  });

  it("stops naming the bucket when S3 still refuses deletes", async () => {
    const { e, world, w } = await afterGo({
      buckets: {
        [AUTH]: { versions: 3, lock: true, policyOf: hub, tags: tagged },
        [STATE]: { versions: 2, lock: true, policyOf: hub, tags: tagged },
        [SPOOL]: { versions: 4, policyOf: hub, tags: tagged },
        [ADVISORIES]: { versions: 19, stuck: true, tags: tagged },
        [SIGNED]: { versions: 5, policyOf: hub, tags: tagged },
      },
    });
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(r.state, text).toBe("stopped");
    expect(text).toContain(
      `${ADVISORIES} was not emptied (S3 refused 19 objects (AccessDenied)). wardensec-hub is removed, and its bucket policy with it, so the refusal is not that policy's: the bucket and its objects stay.`,
    );
    expect(text).toMatch(/Removed: [^\n]*wardensec-hub[^\n]*\. Still there: [^\n]*wardensec-base/);
    expect(text).toContain("Run `warden uninstall` again: it continues from what is left.");
    expect(text).not.toContain("once the cause is gone");
    // The bucket before it is gone; the one after it was not touched; the base and the deploy role wait for the next run.
    expect(w.buckets.has(SPOOL)).toBe(false);
    expect(w.buckets.has(SIGNED)).toBe(true);
    expect(e.stacks.has("wardensec-base")).toBe(true);
  });

  it("stops with the window's sentence when the deploy window does not open", async () => {
    const { e, world, w } = await afterGo({ front: true });
    world.failing.set("TagRole", "AccessDenied");
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(r.state, text).toBe("stopped");
    expect(text).toContain("the deploy window did not open");
    expect(text).toContain("Run `warden uninstall` again: it continues from what is left.");
    // Nothing was emptied or deleted; the protection that was turned off first stays off, and a re-run is the same.
    expect(w.acts.every((a) => a.startsWith("unprotect"))).toBe(true);
    expect(e.stacks.has("wardensec-edge")).toBe(true);
  });

  it("stops and says so when deletion protection cannot be turned off", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const refusing = {
      calls: w.aws.calls,
      call: (service: string, action: string, ...rest: unknown[]) => {
        if (action === "UpdateUserPool") {
          return Promise.reject(new AwsCallError("cognito-idp", "UpdateUserPool", "AccessDeniedException", 403));
        }
        return (w.aws.call as (...args: unknown[]) => Promise<unknown>)(service, action, ...rest);
      },
    } as unknown as StoppedDeps["aws"];
    const { r, text } = await run(e, world, ID, { region: "us-east-1", world: w, aws: refusing });
    expect(r.state, text).toBe("stopped");
    expect(text).toContain(
      `${POOL}'s deletion protection could not be turned off (cognito-idp:UpdateUserPool answered AccessDeniedException)`,
    );
    expect(e.stacks.has("wardensec-edge")).toBe(false);
    expect(e.stacks.has("wardensec-base")).toBe(true);
    expect(w.pools.has(POOL)).toBe(true);
  });

  it("a second run after success removes nothing and names what stays", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const names = memoryNamesIo();
    const first = await run(e, world, ID, { region: "us-east-1", world: w, names });
    expect(first.r.state, first.text).toBe("removed");
    const before = [...w.acts];
    const again = await run(e, world, ID, { region: "us-east-1", world: w, names });
    expect(again.r.state).toBe("nothing");
    expect(w.acts).toEqual(before);
    for (const name of [AUTH, STATE, KEY, KEY_ALIAS]) expect(again.text, name).toContain(name);
    expect(again.text).toContain("What stays, and why");
    expect(again.text).not.toContain("never reached the first signature");
  });

  it("checks every field of a stopped receipt independently of field order", async () => {
    const { e, world, w } = await afterGo({ front: true });
    const names = memoryNamesIo();
    const options = { region: "us-east-1", world: w, names };
    expect((await run(e, world, ID, options)).r.state).toBe("removed");
    const path = `${JOURNAL}/${ID}/uninstall-stopped-complete-wardensec-hub`;
    const original = names.read(path);
    if (!original) throw new Error("missing hub receipt");
    const { scope, id, token } = JSON.parse(original);
    for (const invalid of [
      { scope, id, token, extra: true },
      { scope, id },
      { scope: { ...scope, extra: true }, id, token },
      { scope: { account: scope.account, region: scope.region, install: scope.install }, id, token },
      { scope, id, token: "changed" },
    ]) {
      names.write(path, JSON.stringify(invalid));
      expect((await run(e, world, ID, options)).r.state).toBe("unconfirmed");
    }
    names.write(path, `{"id":"other",${original.slice(1)}`);
    expect((await run(e, world, ID, options)).r.state).toBe("unconfirmed");
    names.write(path, JSON.stringify({ token, id, scope: Object.fromEntries(Object.entries(scope).reverse()) }));
    expect((await run(e, world, ID, options)).r.state).toBe("nothing");
  });

  it("a retry after the hub is gone verifies the originally approved identities and finishes", async () => {
    const advisories: FakeBucket = { versions: 19, stuck: true, tags: tagged };
    const { e, world, w } = await afterGo({
      buckets: {
        [AUTH]: { versions: 3, lock: true, policyOf: hub, tags: tagged },
        [STATE]: { versions: 2, lock: true, policyOf: hub, tags: tagged },
        [SPOOL]: { versions: 4, policyOf: hub, tags: tagged },
        [ADVISORIES]: advisories,
        [SIGNED]: { versions: 5, policyOf: hub, tags: tagged },
      },
    });
    const names = memoryNamesIo();
    const originalResources = [...e.stacks.values()].flatMap((s) =>
      Object.values(s.resources ?? {}).map((r) => r.physical),
    );
    const first = await run(e, world, ID, { region: "us-east-1", world: w, names });
    expect(first.r.state, first.text).toBe("stopped");
    expect(e.stacks.has(hub)).toBe(false);
    // The cause goes away; the hub stack is gone, so only the file can say what is left.
    advisories.stuck = false;
    const asks: string[] = [];
    const again = await run(e, world, ID, { region: "us-east-1", world: w, names, asks, originalResources });
    expect(again.r.state, again.text).toBe("removed");
    expect(asks).toEqual([]);
    for (const b of [SPOOL, ADVISORIES, SIGNED]) expect(w.buckets.has(b), b).toBe(false);
    for (const name of [AUTH, STATE, KEY, KEY_ALIAS]) expect(again.text, name).toContain(name);
    expect(w.buckets.has(AUTH) && w.buckets.has(STATE)).toBe(true);
  });

  // The signed uninstall that went on past its hub and stopped on a retained resource: the hub is gone, so the ledger and
  // the inventory cannot be read, but the removal was in force and wrote the names. The signed path finishes from them.
  describe("retained resource verification after the stacks have gone", () => {
    const finish = async (
      w: RetainedWorld,
      e: ReturnType<typeof bootstrapEstate>,
      world: WindowWorld,
      rows: NameRow[],
      typed = ID,
      prepare?: (names: ReturnType<typeof memoryNamesIo>, hubId: string) => void,
      resources: string[] = [],
    ) => {
      const names = memoryNamesIo();
      const scope = { install: ID, account: ESTATE_ACCOUNT, region: "us-east-1", partition: "aws" };
      const journal = targetsJournal(names, JOURNAL, scope, "stopped");
      const hubId = `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/wardensec-hub/00000000-0000-0000-0000-000000000001`;
      journal.approve(
        Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, name === "wardensec-hub" ? hubId : null])),
      );
      journal.record("wardensec-hub", hubId);
      batchRecorder(names, JOURNAL).recordDelegationWithdrawn?.(ID, ZONE, ESTATE_NOW - 3 * 86_400_000, 172_800);
      stoppedApproval(names, JOURNAL, scope, journal.read() ?? {}).save(new Map(), [], resources, rows.map(nameProof), {
        "wardensec-hub": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
      });
      names.files.set(`${JOURNAL}/${ID}/${NAMES_FILE}`, {
        text: namesText({
          install: ID,
          account: ESTATE_ACCOUNT,
          region: "us-east-1",
          read: "2026-11-04T09:00:00Z",
          rows,
        }),
        mode: 0o600,
      });
      prepare?.(names, hubId);
      const printed: string[] = [];
      const r = await stoppedUninstall({
        aws: w.aws,
        credentials: async () => CREDS,
        transport: w.transport,
        names: { dir: JOURNAL, files: names },
        now: () => ESTATE_NOW,
        window: world.port(),
        region: "us-east-1",
        regionalAws: () => null,
        account: ESTATE_ACCOUNT,
        release: null,
        fold: async () => ({ unread: NO_GENESIS }),
        ask: () => Promise.resolve(typed),
        print: (l) => printed.push(...l),
        sleep: () => Promise.resolve(),
      });
      return { r, text: printed.join("\n"), names, e };
    };
    const keep: NameRow[] = [
      { verb: "keep", reason: "object_lock", kind: "AWS::S3::Bucket", name: STATE },
      { verb: "keep", reason: "ledger_key", kind: "AWS::KMS::Key", name: KEY },
    ];
    const seed = async () => {
      const { e, world } = await stoppedAfterA02();
      e.stacks.clear();
      const w = retainedWorld(e, {
        buckets: {
          [SPOOL]: { versions: 4, tags: tagged },
          [STATE]: { versions: 2, lock: true, tags: tagged },
        },
        zones: [ZONE],
        pools: [POOL],
        tagged: {
          [ID]: [
            `arn:aws:s3:::${SPOOL}`,
            `arn:aws:s3:::${STATE}`,
            `arn:aws:route53:::hostedzone/${ZONE}`,
            `arn:aws:cognito-idp:us-east-1:${ESTATE_ACCOUNT}:userpool/${POOL}`,
            `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${KEY}`,
            `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`,
          ],
        },
        aliases: { [KEY]: [KEY_ALIAS], [SECRETS_KEY]: [SECRETS_ALIAS] },
      });
      return { e, world, w };
    };

    // Live: A02 stopped after wardensec-base; this machine's removal took the sign-in stack, an administrator deleted
    // the base and the foundation, and the rerun here said to "run warden uninstall on the original machine".
    it.each([
      ["finishes the leftovers", "events"],
      ["keeps the stack unproved, in true words, when its exact read fails", "unread"],
    ] as const)(
      "on the machine that approved a V2 removal after an administrator deleted its stacks, %s",
      async (_, base) => {
        const { e, world, w } = await seed();
        const names = memoryNamesIo();
        const scope = {
          install: ID,
          account: ESTATE_ACCOUNT,
          region: "us-east-1",
          partition: "aws",
          deployRoleSuffix: "V2" as const,
        };
        const id = (stack: string, n: number) =>
          `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/${stack}/00000000-0000-0000-0000-00000000000${n}`;
        const signIn = id("wardensec-base-sign-in", 1);
        const baseId = id("wardensec-base", 2);
        const journal = targetsJournal(names, JOURNAL, scope, "stopped");
        journal.approve(
          Object.fromEntries(
            [...UNINSTALL_STACKS, "wardensec-release-foundation"].map((name) => [
              name,
              name === "wardensec-base-sign-in" ? signIn : name === "wardensec-base" ? baseId : null,
            ]),
          ),
        );
        journal.record("wardensec-base-sign-in", signIn);
        const rows: NameRow[] = [...keep, { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY }];
        const evidence = await stackEvidence(() => Promise.resolve({ items: [], next: null }));
        stoppedApproval(names, JOURNAL, scope, journal.read() ?? {}).save(new Map(), [], [], rows.map(nameProof), {
          "wardensec-base-sign-in": evidence,
          "wardensec-base": evidence,
        });
        names.files.set(`${JOURNAL}/${ID}/${NAMES_FILE}`, {
          text: namesText({
            install: ID,
            account: ESTATE_ACCOUNT,
            region: "us-east-1",
            read: "2026-11-04T09:00:00Z",
            rows,
          }),
          mode: 0o600,
        });
        const aws: StoppedDeps["aws"] = {
          async call(service, action, input, schema, opts) {
            if (service === "cloudformation" && input.StackName === baseId) {
              if (base === "unread") throw new AwsCallError(service, action, "AccessDenied", 403);
              if (action === "DescribeStacks")
                return schema.parse({
                  Stacks: [
                    {
                      StackId: baseId,
                      StackName: "wardensec-base",
                      StackStatus: "DELETE_COMPLETE",
                      CreationTime: new Date(0).toISOString(),
                      Parameters: [{ ParameterKey: "InstallId", ParameterValue: ID }],
                    },
                  ],
                });
              if (action === "DescribeStackEvents")
                return schema.parse({
                  StackEvents: [
                    {
                      StackId: baseId,
                      EventId: "admin-delete",
                      StackName: "wardensec-base",
                      LogicalResourceId: "wardensec-base",
                      ResourceType: "AWS::CloudFormation::Stack",
                      ResourceStatus: "DELETE_COMPLETE",
                      ClientRequestToken: "an-administrators-own-delete",
                      Timestamp: new Date(ESTATE_NOW - 60_000).toISOString(),
                    },
                  ],
                });
            }
            return await w.aws.call(service, action, input, schema, opts);
          },
        };
        const printed: string[] = [];
        const r = await stoppedUninstall({
          aws,
          credentials: async () => CREDS,
          transport: w.transport,
          names: { dir: JOURNAL, files: names },
          now: () => ESTATE_NOW,
          window: world.port(),
          region: "us-east-1",
          regionalAws: () => null,
          account: ESTATE_ACCOUNT,
          release: null,
          fold: async () => ({ unread: NO_GENESIS }),
          ask: () => Promise.resolve(ID),
          print: (l) => printed.push(...l),
          sleep: () => Promise.resolve(),
        });
        const text = printed.join("\n");
        expect(text).not.toContain("original machine");
        expect(text).not.toContain("snapshot is unavailable");
        if (base === "events") {
          expect(r.state, text).toBe("removed");
          expect(text).toContain("wardensec-base was deleted outside this removal");
          expect(text).toContain(SECRETS_KEY);
        } else {
          expect(r.state, text).toBe("stopped");
          expect(text).toContain("Stack removal has not been proved for:");
          expect(text).toContain(baseId);
          expect(text).toContain("Run warden uninstall again once they are deleted or readable");
        }
        expect(e).toBeDefined();
      },
    );

    it("names a fence policy missing from a legacy names file", async () => {
      const { e, world, w } = await seed();
      const name = fenceArn({ account: ESTATE_ACCOUNT, install: ID });
      const aws: StoppedDeps["aws"] = {
        async call(service, action, input, schema, opts) {
          if (service === "iam" && action === "GetPolicy" && input.PolicyArn === name)
            return schema.parse({
              Policy: { Arn: name, PolicyId: "ANPAOLDPOLICY", AttachmentCount: 0, PermissionsBoundaryUsageCount: 0 },
            });
          expect(action).not.toBe("DeletePolicy");
          return await w.aws.call(service, action, input, schema, opts);
        },
      };
      const out = await finish({ ...w, aws: { ...w.aws, ...aws } }, e, world, [], ID, undefined, [
        resourceProof({ stack: "wardensec-base", logical: "FenceDenyPolicy", kind: FENCE_POLICY_KIND, name }),
      ]);
      expect(out.r.state, out.text).toBe("unconfirmed");
      expect(out.text).toContain(`${name} (the original names file did not record it for removal)`);
    });

    it("reports an already pending key with its KMS date even when alias and tag reads are refused", async () => {
      const { e, world, w } = await seed();
      const date = new Date(ESTATE_NOW + 25 * 86_400_000).toISOString();
      const wire = vi.fn((req: Parameters<typeof w.transport>[0]) => {
        const operation = req.headers["x-amz-target"];
        const target = String(JSON.parse(req.body.toString()).KeyId ?? "")
          .split("/")
          .at(-1);
        const arn = `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${target}`;
        if (operation === "TrentService.DescribeKey" && target === SECRETS_KEY)
          return Promise.resolve(
            jsonAnswer({
              KeyMetadata: {
                Arn: arn,
                KeyId: target,
                KeyState: "PendingDeletion",
                DeletionDate: Date.parse(date) / 1000,
              },
            }),
          );
        if (target === SECRETS_KEY && operation === "TrentService.ListAliases")
          return Promise.resolve(jsonAnswer({ __type: "AccessDeniedException" }, 400));
        if (target === SECRETS_KEY && operation === "TrentService.ListResourceTags")
          return Promise.resolve(jsonAnswer({ __type: "KMSInvalidStateException" }, 400));
        return w.transport(req);
      });
      const out = await finish({ ...w, transport: wire }, e, world, [
        ...keep,
        { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY },
      ]);
      expect(out.r.state, out.text).toBe("removed");
      const line = `key ${SECRETS_KEY} is scheduled for deletion at ${date}`;
      expect(out.text).toContain(`This removes: ${line}.`);
      expect(out.text).toContain(`Removed after their stacks: ${line}.`);
      expect(out.text).toContain(`${SECRETS_KEY}: scheduled for deletion at ${date}.`);
      expect(out.text).toContain(`Key ${KEY}: KMS did not report a pending deletion date.`);
      const operations = wire.mock.calls.map(([req]) => req.headers["x-amz-target"]);
      expect(operations).not.toContain("TrentService.ListAliases");
      expect(operations).not.toContain("TrentService.ScheduleKeyDeletion");
    });

    it.each(["Enabled", "PendingDeletion", "NotFoundException", "AccessDeniedException"])(
      "after a scheduling NotFound, uses the exact key read (%s) to decide whether to prune the saved row",
      async (readback) => {
        const { e, world, w } = await seed();
        const keyArn = `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`;
        const date = ESTATE_NOW + 25 * 86_400_000;
        let wrote = false;
        let readsAfterWrite = 0;
        const transport: RetainedWorld["transport"] = (req) => {
          const action = req.headers["x-amz-target"];
          if (action === "TrentService.ScheduleKeyDeletion") {
            wrote = true;
            return Promise.resolve(jsonAnswer({ __type: "NotFoundException" }, 400));
          }
          if (wrote && action === "TrentService.DescribeKey") {
            expect(JSON.parse(req.body.toString()).KeyId).toBe(keyArn);
            readsAfterWrite++;
            if (readback.endsWith("Exception")) return Promise.resolve(jsonAnswer({ __type: readback }, 400));
            return Promise.resolve(
              jsonAnswer({ KeyMetadata: { Arn: keyArn, KeyState: readback, DeletionDate: date / 1000 } }),
            );
          }
          return w.transport(req);
        };
        const row: NameRow = { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY };
        const out = await finish({ ...w, transport }, e, world, [...keep, row]);
        expect(wrote).toBe(true);
        expect(readsAfterWrite).toBe(1);
        const saved = readNames(out.names, JOURNAL, ID, {
          account: ESTATE_ACCOUNT,
          region: "us-east-1",
          stopped: true,
        });
        const cleared = readback === "PendingDeletion" || readback === "NotFoundException";
        expect(saved).toMatchObject({ state: "read", record: { rows: cleared ? keep : [...keep, row] } });
        expect(out.r.state, out.text).toBe(cleared ? "removed" : "stopped");
        if (readback === "PendingDeletion")
          expect(out.text).toContain(`${SECRETS_KEY}: scheduled for deletion at ${new Date(date).toISOString()}.`);
        if (readback === "Enabled") expect(out.text).toContain("KMS did not confirm a deletion date.");
        expect(out.text.includes(`${SECRETS_KEY}: already absent.`)).toBe(readback === "NotFoundException");
      },
    );

    it("prunes a saved key row whose exact key KMS no longer knows, without consulting the tag index", async () => {
      const { e, world, w } = await seed();
      const keyArn = `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`;
      const transport: RetainedWorld["transport"] = (req) => {
        const action = req.headers["x-amz-target"]?.split(".").at(-1);
        if (action === "DescribeKey" && JSON.parse(req.body.toString()).KeyId === keyArn)
          return Promise.resolve(jsonAnswer({ __type: "NotFoundException" }, 400));
        if (action === "GetResources") return Promise.resolve(jsonAnswer({ ResourceTagMappingList: [] }));
        expect(action).not.toBe("ScheduleKeyDeletion");
        return w.transport(req);
      };
      const row: NameRow = { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY };
      const out = await finish({ ...w, transport }, e, world, [...keep, row]);
      const saved = readNames(out.names, JOURNAL, ID, { account: ESTATE_ACCOUNT, region: "us-east-1", stopped: true });
      expect(saved).toMatchObject({ state: "read", record: { rows: keep } });
      expect(out.r.state, out.text).toBe("removed");
      expect(out.text).toContain(`${SECRETS_KEY}: already absent.`);
      expect(out.text).not.toContain("the tag index did not prove ownership");
    });

    it("keeps a key row when KMS reports the key present after reporting it absent", async () => {
      const { e, world, w } = await seed();
      const keyArn = `arn:aws:kms:us-east-1:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`;
      let reads = 0;
      const transport: RetainedWorld["transport"] = (req) => {
        const action = req.headers["x-amz-target"]?.split(".").at(-1);
        if (action === "DescribeKey" && JSON.parse(req.body.toString()).KeyId === keyArn) {
          reads++;
          if (reads === 1) return Promise.resolve(jsonAnswer({ __type: "NotFoundException" }, 400));
          return Promise.resolve(jsonAnswer({ KeyMetadata: { Arn: keyArn, KeyState: "Enabled" } }));
        }
        if (action === "GetResources") return Promise.resolve(jsonAnswer({ ResourceTagMappingList: [] }));
        expect(action).not.toBe("ScheduleKeyDeletion");
        return w.transport(req);
      };
      const row: NameRow = { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY };
      const out = await finish({ ...w, transport }, e, world, [...keep, row]);
      const saved = readNames(out.names, JOURNAL, ID, { account: ESTATE_ACCOUNT, region: "us-east-1", stopped: true });
      expect(reads).toBeGreaterThan(1);
      expect(saved).toMatchObject({ state: "read", record: { rows: [...keep, row] } });
      expect(out.r.state, out.text).not.toBe("removed");
      expect(out.text).toContain("KMS reported the key absent when Warden checked it and present now.");
    });

    it("removes stable IDs but keeps a bucket whose journal recorded only its name", async () => {
      const { e, world, w } = await seed();
      const rows: NameRow[] = [
        ...keep,
        { verb: "remove", kind: "AWS::S3::Bucket", name: SPOOL },
        { verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE },
        { verb: "remove", kind: "AWS::Cognito::UserPool", name: POOL },
      ];
      w.pools.set(POOL, { protectedOn: false });
      const out = await finish(w, e, world, rows);
      expect(out.r?.state, out.text).toBe("stopped");
      expect(out.text).toContain(`${SPOOL} (the original physical identity was not recorded)`);
      expect(w.buckets.has(SPOOL)).toBe(true);
      expect(w.zones.size).toBe(0);
      expect(w.pools.size).toBe(0);
      expect(w.acts.filter((a) => a.startsWith("drop "))).toEqual([]);
      expect(out.text).toContain("What stays, and why:");
      expect(out.text).toContain(`${STATE} (`);
      expect(out.text).toContain(`Key ${KEY}: KMS did not report a pending deletion date.`);
    });

    it("never says the leftovers are removed above a certificate that is still there, though it removed others", async () => {
      const { e, world, w } = await seed();
      w.pools.set(POOL, { protectedOn: false });
      const scope = { install: ID, account: ESTATE_ACCOUNT, region: "us-east-1", partition: "aws" };
      const foreign = `arn:aws:acm:us-east-1:999999999999:certificate/11111111-2222-4333-8444-555555555555`;
      const out = await finish(
        w,
        e,
        world,
        [
          { verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE },
          { verb: "remove", kind: "AWS::Cognito::UserPool", name: POOL },
        ],
        ID,
        (names, hubId) => certificatesJournal(names, JOURNAL, scope).markPending(foreign, hubId),
      );
      expect(out.r, out.text).toMatchObject({ state: "removed", left: [foreign] });
      expect(w.zones.size + w.pools.size).toBe(0);
      expect(out.text).toContain(`Install ${ID}'s stacks are gone from us-east-1.`);
      expect(out.text).not.toContain("leftovers are removed");
      expect(out.text).toContain(`Certificate ${foreign} is still there:`);
      expect(out.text).toContain(POOL);
    });

    // Live (an ECS install stopped in A02, its stacks deleted by an administrator): setup had turned the pool's deletion
    // protection on once the base settled, so the leftovers step's DeleteUserPool was refused on every rerun and the
    // person was shown only the AWS error code.
    describe("a leftover user pool whose deletion protection is on", () => {
      const poolArn = `arn:aws:cognito-idp:us-east-1:${ESTATE_ACCOUNT}:userpool/${POOL}`;
      const writable = {
        Policies: {
          PasswordPolicy: {
            MinimumLength: 16,
            RequireLowercase: true,
            RequireUppercase: true,
            RequireNumbers: true,
            RequireSymbols: true,
            TemporaryPasswordValidityDays: 7,
          },
          SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] },
        },
        LambdaConfig: {},
        AutoVerifiedAttributes: ["email"],
        VerificationMessageTemplate: { DefaultEmailOption: "CONFIRM_WITH_CODE" },
        UserAttributeUpdateSettings: { AttributesRequireVerificationBeforeUpdate: ["email"] },
        MfaConfiguration: "ON",
        EmailConfiguration: { EmailSendingAccount: "COGNITO_DEFAULT" },
        AdminCreateUserConfig: {
          AllowAdminCreateUserOnly: true,
          InviteMessageTemplate: { EmailSubject: "Warden console: your first sign-in" },
        },
        AccountRecoverySetting: { RecoveryMechanisms: [{ Priority: 1, Name: "verified_email" }] },
        UserPoolTier: "ESSENTIALS",
      };
      const settings = (extra: Record<string, unknown> = {}) => ({
        Id: POOL,
        Name: `wardensec-edge-${ID}`,
        Arn: poolArn,
        CreationDate: new Date(ESTATE_NOW - 3_600_000),
        LastModifiedDate: new Date(ESTATE_NOW - 1_800_000),
        EstimatedNumberOfUsers: 0,
        UserPoolTags: {
          "aws:cloudformation:logical-id": "UserPool",
          "wardensec:edge": "wardensec-edge",
          "wardensec:install": ID,
        },
        ...writable,
        ...extra,
      });
      const poolRow: NameRow = { verb: "remove", kind: "AWS::Cognito::UserPool", name: POOL };
      const poolCalls = (w: RetainedWorld) =>
        w.aws.calls.filter((c) => c.service === "cognito-idp" && c.input.UserPoolId === POOL);

      it("turns the protection off with every setting sent back, reads it back, then deletes the pool", async () => {
        const { e, world, w } = await seed();
        w.pools.set(POOL, { protectedOn: true, settings: settings() });
        const out = await finish(w, e, world, [poolRow]);
        expect(out.r.state, out.text).toBe("removed");
        expect(w.pools.has(POOL)).toBe(false);
        expect(out.text).not.toContain("answered InvalidParameterException");
        expect(w.acts.filter((a) => a.endsWith(POOL))).toEqual([`unprotect ${POOL}`, `delete ${POOL}`]);
        const calls = poolCalls(w).map((c) => c.action);
        const update = calls.indexOf("UpdateUserPool");
        expect(calls.slice(0, update + 1)).toEqual(["DescribeUserPool", "UpdateUserPool"]);
        expect(calls.slice(update + 1, calls.indexOf("DeleteUserPool"))).toContain("DescribeUserPool");
        const input = poolCalls(w).find((c) => c.action === "UpdateUserPool")?.input ?? {};
        expect(Object.hasOwn(input, "UserPoolTags")).toBe(false);
        expect(input).toEqual({
          ...writable,
          DeletionProtection: "INACTIVE",
          PoolName: `wardensec-edge-${ID}`,
          UserPoolId: POOL,
        });
      });

      it.each([
        [
          "names a sign-in domain still attached, not the AWS error",
          { protectedOn: true, settings: settings({ Domain: `wardensec-edge-${ID}` }) },
          `${POOL} was not removed (its sign-in domain wardensec-edge-${ID} is still attached, and Cognito deletes a user pool only after its domain is removed)`,
          true,
        ],
        [
          "leaves the protection on for a pool another install's tag now marks",
          {
            protectedOn: true,
            settings: settings({
              UserPoolTags: { "wardensec:edge": "wardensec-edge", "wardensec:install": "zzzz9999" },
            }),
          },
          `${POOL} was not removed (it no longer carries install ${ID}'s wardensec:install tag, so its deletion protection was left on)`,
          false,
        ],
        [
          "leaves the protection on rather than reset a setting it cannot send back",
          { protectedOn: true, settings: settings({ SomeNewCognitoSetting: { On: true } }) },
          `${POOL} was not removed (Cognito reported a setting Warden cannot send back unchanged, so its deletion protection was left on rather than reset the pool's other settings)`,
          false,
        ],
      ] as const)("%s", async (_, pool, words, updated) => {
        const { e, world, w } = await seed();
        w.pools.set(POOL, { ...pool, settings: { ...pool.settings } });
        const out = await finish(w, e, world, [poolRow]);
        expect(out.r.state, out.text).not.toBe("removed");
        expect(w.pools.has(POOL)).toBe(true);
        expect(out.text).toContain(words);
        expect(out.text).not.toMatch(/cognito-idp:\w+ answered/);
        expect(poolCalls(w).some((c) => c.action === "UpdateUserPool")).toBe(updated);
      });

      // One failure at every step: the first read, the update, each readback. Each is told in words and sends no delete.
      it.each([
        [
          "the first read refused",
          (action: string, n: number) =>
            action === "DescribeUserPool" && n === 1
              ? new AwsCallError("cognito-idp", action, "AccessDeniedException", 403)
              : undefined,
          "this session is not allowed to read the user pool's settings, so Warden made no change and did not delete the pool",
          true,
        ],
        [
          "the first read throttled past its retries",
          (action: string, n: number) =>
            action === "DescribeUserPool" && n === 1
              ? new AwsCallError("cognito-idp", action, "TooManyRequestsException", 400)
              : undefined,
          "Cognito did not answer the read of its settings (AWS error code TooManyRequestsException), so Warden made no change and did not delete the pool",
          true,
        ],
        [
          "the readback failing",
          (action: string, n: number) =>
            action === "DescribeUserPool" && n === 2
              ? new AwsCallError("cognito-idp", action, "InternalErrorException", 500)
              : undefined,
          "the request to turn deletion protection off succeeded, but Cognito did not answer the confirmation read (AWS error code InternalErrorException), so Warden could not confirm the current protection setting and did not delete the pool",
          false,
        ],
        [
          "the readback refused",
          (action: string, n: number) =>
            action === "DescribeUserPool" && n === 2
              ? new AwsCallError("cognito-idp", action, "AccessDeniedException", 403)
              : undefined,
          "the request to turn deletion protection off succeeded, but this session is not allowed to confirm the pool's current protection setting and did not delete the pool",
          false,
        ],
        [
          "an update Cognito accepts that never reads back off",
          (action: string) => (action === "UpdateUserPool" ? "accepted" : undefined),
          "Cognito did not confirm that its deletion protection was turned off",
          true,
        ],
      ] as const)("says why in words and deletes nothing when %s", async (_, fault, words, stillOn) => {
        const { e, world, w } = await seed();
        w.pools.set(POOL, { protectedOn: true, settings: settings() });
        const seen = new Map<string, number>();
        const faulty = {
          ...w,
          aws: {
            calls: w.aws.calls,
            call: (service: string, action: string, ...rest: unknown[]) => {
              const input = rest[0] as Record<string, unknown> | undefined;
              const n = service === "cognito-idp" && input?.UserPoolId === POOL ? (seen.get(action) ?? 0) + 1 : 0;
              if (n > 0) seen.set(action, n);
              const failure = n > 0 ? fault(action, n) : undefined;
              if (failure === "accepted") {
                w.aws.calls.push({ service, action, input: input ?? {} });
                return Promise.resolve({});
              }
              if (failure !== undefined) return Promise.reject(failure);
              return (w.aws.call as (...args: unknown[]) => Promise<unknown>)(service, action, ...rest);
            },
          } as unknown as RetainedWorld["aws"],
        };
        const out = await finish(faulty, e, world, [poolRow]);
        expect(out.r.state, out.text).not.toBe("removed");
        expect(w.pools.has(POOL)).toBe(true);
        expect(w.pools.get(POOL)?.protectedOn).toBe(stillOn);
        expect(out.text).toContain(`${POOL} was not removed (${words})`);
        expect(out.text).not.toContain("its deletion protection is still on");
        expect(out.text).not.toMatch(/cognito-idp:\w+ answered/);
        expect(poolCalls(w).some((c) => c.action === "DeleteUserPool")).toBe(false);
      });

      it("reports the pool absent when Cognito no longer finds it at the update", async () => {
        const { e, world, w } = await seed();
        w.pools.set(POOL, { protectedOn: true, settings: settings() });
        const vanishing = {
          ...w,
          aws: {
            calls: w.aws.calls,
            call: (service: string, action: string, ...rest: unknown[]) => {
              if (action === "UpdateUserPool") {
                w.pools.delete(POOL);
                return Promise.reject(new AwsCallError("cognito-idp", action, "ResourceNotFoundException", 400));
              }
              return (w.aws.call as (...args: unknown[]) => Promise<unknown>)(service, action, ...rest);
            },
          } as unknown as RetainedWorld["aws"],
        };
        const out = await finish(vanishing, e, world, [poolRow]);
        expect(out.text).not.toContain(`${POOL} was not removed`);
        expect(poolCalls(w).some((c) => c.action === "DeleteUserPool")).toBe(false);
      });

      it("says in words that this session may not turn the protection off", async () => {
        const { e, world, w } = await seed();
        w.pools.set(POOL, { protectedOn: true, settings: settings() });
        const refusing = {
          ...w,
          aws: {
            calls: w.aws.calls,
            call: (service: string, action: string, ...rest: unknown[]) =>
              action === "UpdateUserPool"
                ? Promise.reject(new AwsCallError("cognito-idp", "UpdateUserPool", "AccessDeniedException", 403))
                : (w.aws.call as (...args: unknown[]) => Promise<unknown>)(service, action, ...rest),
          } as unknown as RetainedWorld["aws"],
        };
        const out = await finish(refusing, e, world, [poolRow]);
        expect(out.r.state, out.text).not.toBe("removed");
        expect(w.pools.get(POOL)?.protectedOn).toBe(true);
        expect(out.text).toContain(
          `${POOL} was not removed (this session is not allowed to change the user pool, so its deletion protection is still on)`,
        );
        expect(poolCalls(w).some((c) => c.action === "DeleteUserPool")).toBe(false);
      });
    });

    it("refuses tag-only removal when no original approval exists", async () => {
      const { world, w } = await seed();
      const printed: string[] = [];
      const r = await stoppedUninstall({
        aws: w.aws,
        credentials: async () => CREDS,
        transport: w.transport,
        names: { dir: JOURNAL, files: memoryNamesIo() },
        now: () => ESTATE_NOW,
        window: world.port(),
        region: "us-east-1",
        regionalAws: () => null,
        account: ESTATE_ACCOUNT,
        release: null,
        fold: async () => ({ unread: NO_GENESIS }),
        ask: () => Promise.resolve(ID),
        print: (l) => printed.push(...l),
        sleep: () => Promise.resolve(),
      });
      // The install tag alone is not the signed removal's word: with no file the signed path touches nothing.
      expect(r.state).toBe("unconfirmed");
      expect(printed.join(" ")).toContain("original machine");
      expect(w.acts).toEqual([]);
    });

    it("never schedules the ledger key, even when a stale or edited file asks for it", async () => {
      const { e, world, w } = await seed();
      const rows: NameRow[] = [
        ...keep.slice(0, 1),
        { verb: "remove", kind: "AWS::KMS::Key", name: KEY },
        { verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY },
      ];
      const out = await finish(w, e, world, rows);
      expect(w.kms).toEqual([SECRETS_KEY]);
      expect(out.text).toContain("it is not this install's secrets key");
    });

    it("leaves a key whose aliases cannot be read", async () => {
      const { e, world, w } = await seed();
      const down = { ...w.transport } as unknown;
      void down;
      const out = await finish(
        {
          ...w,
          transport: async (req) =>
            String(req.headers["x-amz-target"] ?? "").endsWith("ListAliases")
              ? ({ status: 400, headers: {}, body: Buffer.from("{}") } as never)
              : w.transport(req),
        },
        e,
        world,
        [{ verb: "remove", kind: "AWS::KMS::Key", name: SECRETS_KEY }],
      );
      expect(w.kms).toEqual([]);
      expect(out.text).toContain("its aliases could not be read");
    });

    it.each(["a second zone's delete", "lockOf"] as const)(
      "reports what was removed and exits non-zero, never saying nothing was removed, when %s throws a non-AwsCallError in finishLeftovers after an AWS delete",
      async (fault) => {
        const SECOND = "efgh2345";
        const SECOND_ZONE = "Z9999999999DEF";
        const SECOND_SPOOL = `wardensec-spool-${ESTATE_ACCOUNT}-${SECOND}`;
        const { e, world } = await stoppedAfterA02();
        e.stacks.clear();
        const w = retainedWorld(e, {
          buckets: { [SECOND_SPOOL]: { versions: 1, tags: { "wardensec:install": SECOND } } },
          zones: [ZONE, SECOND_ZONE],
          tagged: {
            [ID]: [`arn:aws:route53:::hostedzone/${ZONE}`],
            [SECOND]: [`arn:aws:route53:::hostedzone/${SECOND_ZONE}`, `arn:aws:s3:::${SECOND_SPOOL}`],
          },
        });
        const names = memoryNamesIo();
        // Both zones' delegations were withdrawn long enough ago for caches to forget them.
        for (const [id, zone] of [
          [ID, ZONE],
          [SECOND, SECOND_ZONE],
        ] as const)
          batchRecorder(names, JOURNAL).recordDelegationWithdrawn?.(id, zone, ESTATE_NOW - 3 * 86_400_000, 172_800);
        const seedInstall = async (
          id: string,
          suffix: string,
          rows: NameRow[],
          identities = new Map<string, string | null>(),
        ) => {
          const scope = { install: id, account: ESTATE_ACCOUNT, region: "us-east-1", partition: "aws" };
          const journal = targetsJournal(names, JOURNAL, scope, "stopped");
          const hubId = `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/wardensec-hub/00000000-0000-0000-0000-${suffix}`;
          journal.approve(
            Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, name === "wardensec-hub" ? hubId : null])),
          );
          journal.record("wardensec-hub", hubId);
          stoppedApproval(names, JOURNAL, scope, journal.read() ?? {}).save(identities, [], [], rows.map(nameProof), {
            "wardensec-hub": await stackEvidence(() => Promise.resolve({ items: [], next: null })),
          });
          names.files.set(`${JOURNAL}/${id}/${NAMES_FILE}`, {
            text: namesText({
              install: id,
              account: ESTATE_ACCOUNT,
              region: "us-east-1",
              read: "2026-11-04T09:00:00Z",
              rows,
            }),
            mode: 0o600,
          });
        };
        await seedInstall(ID, "000000000001", [{ verb: "remove", kind: "AWS::Route53::HostedZone", name: ZONE }]);
        await seedInstall(
          SECOND,
          "000000000002",
          fault !== "lockOf"
            ? [{ verb: "remove", kind: "AWS::Route53::HostedZone", name: SECOND_ZONE }]
            : [{ verb: "remove", kind: "AWS::S3::Bucket", name: SECOND_SPOOL }],
        );
        const printed: string[] = [];
        let prompts = 0;
        const ask = () => {
          prompts += 1;
          return Promise.resolve(ID);
        };
        if (fault !== "lockOf") {
          const byPkg = new Map<string, { service: AwsService; spec: { pkg: string; client: string } }>(
            Object.entries(AWS_SDK_CLIENTS).map(([svc, spec]) => [spec.pkg, { service: svc as AwsService, spec }]),
          );
          const loader: SdkLoader = (pkg) => {
            if (pkg === CREDENTIALS_PKG)
              return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(CREDS) });
            const hit = byPkg.get(pkg);
            if (!hit) return Promise.reject(new Error(`unexpected package ${pkg}`));
            const { service, spec } = hit;
            class Client {
              async send(cmd: { action: string; input: Record<string, unknown> }): Promise<unknown> {
                if (cmd.action === "DeleteHostedZone" && String(cmd.input.Id).includes(SECOND_ZONE))
                  throw new TypeError("connection closed");
                try {
                  return await w.aws.call(service, cmd.action, cmd.input, z.unknown(), { region: "us-east-1" });
                } catch (err) {
                  throw sdkFailure(err, cmd.input.StackName);
                }
              }
            }
            return Promise.resolve(
              new Proxy({} as Record<string, unknown>, {
                get(_t, name) {
                  if (name === spec.client) return Client;
                  if (typeof name === "string" && name.endsWith("Command")) {
                    const action = name.slice(0, -"Command".length);
                    return class {
                      readonly action = action;
                      constructor(readonly input: Record<string, unknown>) {}
                    };
                  }
                  return undefined;
                },
              }),
            );
          };
          const entry = await uninstallEntry({
            aws: setupAws({ region: "us-east-1", loader }),
            readOnly: readOnlyAws({ region: "us-east-1", loader }),
            loader,
            credentials: CREDS,
            transport: w.transport,
            region: "us-east-1",
            account: ESTATE_ACCOUNT,
            partition: "aws",
            caller: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Admin/you`,
            ask,
            print: (l) => printed.push(...l),
            now: () => ESTATE_NOW,
            sleep: () => Promise.resolve(),
            fold: async () => ({ unread: NO_GENESIS }),
            stopped: { release: null },
            journalDir: JOURNAL,
            namesIo: names,
          });
          const text = printed.join("\n");
          expect(prompts).toBe(0);
          expect(w.zones.has(ZONE)).toBe(false);
          expect(entry.exit, text).toBe(1);
          expect(text).toContain(`Removed after their stacks: the DNS zone ${ZONE}.`);
          expect(text).not.toContain(
            "The exact stack removal snapshot is unavailable. No retained resources were removed.",
          );
          expect(text).not.toContain("No retained resources were removed.");
          return;
        }
        const aws: StoppedDeps["aws"] = {
          call(service, action, input, schema, opts) {
            if (service === "s3" && action === "GetObjectLockConfiguration" && input.Bucket === SECOND_SPOOL)
              return Promise.reject(new TypeError("unparseable lock response"));
            return w.aws.call(service, action, input, schema, opts);
          },
        };
        const r = await stoppedUninstall({
          aws,
          credentials: async () => CREDS,
          transport: w.transport,
          names: { dir: JOURNAL, files: names },
          now: () => ESTATE_NOW,
          window: world.port(),
          region: "us-east-1",
          regionalAws: () => null,
          account: ESTATE_ACCOUNT,
          release: null,
          fold: async () => ({ unread: NO_GENESIS }),
          ask,
          print: (l) => printed.push(...l),
          sleep: () => Promise.resolve(),
        });
        const text = printed.join("\n");
        expect(prompts).toBe(0);
        expect(w.zones.has(ZONE)).toBe(false);
        expect(r.state, text).toBe("stopped");
        expect(text).toContain(`Removed after their stacks: the DNS zone ${ZONE}.`);
        expect(text).not.toContain(
          "The exact stack removal snapshot is unavailable. No retained resources were removed.",
        );
        expect(text).not.toContain("No retained resources were removed.");
      },
    );
  });

  it("moves a release store that does not run as the deploy role onto it in its own Retiring update, then removes it", async () => {
    const { e, world } = await stoppedAfterA02();
    const store = e.stacks.get("wardensec-release");
    if (store === undefined) throw new Error("no store");
    store.role = ADMIN;
    const { r, text } = await run(e, world, "abcd2345");
    expect(r.state, text).toBe("removed");
    const create = e.aws.calls.find(
      (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-retiring-"),
    );
    expect(create?.input.RoleARN).toBe(DEPLOY);
    expect(text).not.toContain("does not run as Wardensec-Deploy");
  });

  it("names the retained logs on a stopped card after edge removal", async () => {
    const { e, world, w } = await afterGo({ front: true });
    e.stacks.delete("wardensec-edge");
    const { r, beforeAsk } = await run(e, world, ID, { region: "us-east-1", world: w });
    expect(beforeAsk).toContain(EDGE_LOGS);
    expect(r.state).toBe("removed");
    expect(w.buckets.get(EDGE_LOGS)?.versions).toBe(7);
  });

  it("names the kept log bucket when only its tag remains", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.clear();
    const w = retainedWorld(e, {
      buckets: { [EDGE_LOGS]: { versions: 7, tags: tagged } },
      tagged: { [ID]: [`arn:aws:s3:::${EDGE_LOGS}`] },
    });
    const { r, text } = await run(e, world, ID, { world: w, names: homeOf(ID) });
    expect(text).toContain(EDGE_LOGS);
    expect(r.state).toBe("nothing");
    expect(w.acts).toEqual([]);
    // A home that never named this install keeps no install's log bucket as its own.
    const elsewhere = await run(e, world, ID, { world: w });
    expect(elsewhere.text).not.toContain(EDGE_LOGS);
    expect(w.acts).toEqual([]);
  });

  it("with no approval after hub removal names the leftovers and refuses tag-only deletion", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.clear();
    const OTHER = "zzzz2345";
    const otherBucket = `wardensec-spool-${ESTATE_ACCOUNT}-${OTHER}`;
    const w = retainedWorld(e, {
      buckets: {
        [ADVISORIES]: { versions: 19, tags: tagged },
        [SIGNED]: { versions: 5, tags: tagged },
        [SPOOL]: { versions: 0, tags: tagged },
        [STATE]: { versions: 2, lock: true, tags: tagged },
        [AUTH]: { versions: 3, lock: true, tags: tagged },
        [otherBucket]: { versions: 1, tags: { "wardensec:install": OTHER } },
      },
      tagged: {
        [ID]: [ADVISORIES, SIGNED, SPOOL, STATE, AUTH].map((b) => `arn:aws:s3:::${b}`),
        [OTHER]: [`arn:aws:s3:::${otherBucket}`],
      },
    });
    const asks: string[] = [];
    const { r, text } = await run(e, world, ID, { world: w, asks, names: homeOf(ID) });
    expect(r.state).toBe("unconfirmed");
    expect(asks).toEqual([]);
    expect(w.acts).toEqual([]);
    for (const name of [SPOOL, ADVISORIES, SIGNED, STATE, AUTH]) expect(text).toContain(name);
    expect(text).not.toContain(otherBucket);
    expect(text).toContain(`Left as they are (another install's): ${OTHER}.`);
    expect(text).toContain(`No removal approval for install ${ID} was recorded on this machine`);
  });

  it("with no names file does not remove a leftover bucket that has Object Lock", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.clear();
    const w = retainedWorld(e, {
      buckets: { [SPOOL]: { versions: 2, lock: true, tags: tagged } },
      tagged: { [ID]: [`arn:aws:s3:::${SPOOL}`] },
    });
    const { r, text } = await run(e, world, ID, { world: w, names: homeOf(ID) });
    expect(w.buckets.has(SPOOL)).toBe(true);
    expect(w.acts).toEqual([]);
    expect(r.state).not.toBe("removed");
    expect(text).toContain(SPOOL);
  });

  it("a names file naming another account's bucket is ignored and said", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.clear();
    const w = retainedWorld(e, { buckets: { [SPOOL]: { versions: 2, tags: tagged } } });
    const names = memoryNamesIo();
    names.files.set(`${JOURNAL}/${ID}/${NAMES_FILE}`, {
      mode: 0o600,
      text: [
        "wardensec-uninstall-names 1",
        `install ${ID}`,
        `account ${ESTATE_ACCOUNT}`,
        `region ${REGION}`,
        "read 2026-11-04T09:00:00Z",
        `remove AWS::S3::Bucket wardensec-spool-999999999999-${ID}`,
        "end",
        "",
      ].join("\n"),
    });
    const { r, text } = await run(e, world, ID, { world: w, names });
    expect(text).toMatch(/names file[^\n]*ignored/i);
    expect(text).toContain("999999999999");
    expect(w.acts).toEqual([]);
    expect(r.state).not.toBe("removed");
    expect(w.buckets.has(SPOOL)).toBe(true);
  });

  it("says this home's ignored names file was not used, not that none was recorded", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.clear();
    const w = retainedWorld(e, {
      buckets: { [SPOOL]: { versions: 2, tags: tagged } },
      tagged: { [ID]: [`arn:aws:s3:::${SPOOL}`] },
    });
    const names = homeOf(ID);
    names.files.set(`${JOURNAL}/${ID}/${NAMES_FILE}`, { mode: 0o600, text: "wardensec-uninstall-names 1\nend\n" });
    const { r, text } = await run(e, world, ID, { world: w, names });
    expect(text).toMatch(/names file[^\n]*ignored/i);
    expect(text).toContain(`The removal record for install ${ID} on this machine was not used.`);
    expect(text).not.toContain("was recorded on this machine");
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(w.acts).toEqual([]);
  });

  it("reports what could not be listed instead of claiming nothing stays", async () => {
    const { e, world, w } = await afterGo();
    const refusing = {
      calls: w.aws.calls,
      call: (service: string, action: string, ...rest: unknown[]) => {
        if (action === "ListStackResources") {
          const input = rest[0] as { NextToken?: string };
          if (input.NextToken === undefined) return Promise.resolve({ StackResourceSummaries: [], NextToken: "page2" });
          return Promise.reject(new AwsCallError("cloudformation", "ListStackResources", "AccessDenied", 403));
        }
        return (w.aws.call as (...args: unknown[]) => Promise<unknown>)(service, action, ...rest);
      },
    } as unknown as StoppedDeps["aws"];
    const { r, text } = await run(e, world, ID, { region: "us-east-1", aws: refusing, world: w });
    expect(r.state, text).toBe("unconfirmed");
    expect(e.aws.calls.filter((c) => c.action === "DeleteStack")).toEqual([]);
    expect(text).toMatch(/cloudformation:ListStackResources on arn:aws:cloudformation:.*: AccessDenied/);
    expect(text).not.toContain("Nothing stays");
  });
});

describe("what a stopped install's uninstall leaves in the cluster", () => {
  const CLUSTER_SCOPED: Record<string, string> = {
    Namespace: "namespace",
    ClusterRole: "clusterrole",
    ClusterRoleBinding: "clusterrolebinding",
    ValidatingAdmissionPolicy: "validatingadmissionpolicy",
    ValidatingAdmissionPolicyBinding: "validatingadmissionpolicybinding",
  };
  const dir = "charts/wardensec/templates";
  const kinds = new Set(
    readdirSync(dir)
      .filter((f) => f.endsWith(".yaml"))
      .flatMap((f) => [...readFileSync(`${dir}/${f}`, "utf8").matchAll(/^kind: (\w+)$/gm)].map((m) => m[1] as string)),
  );

  it("names the cluster kinds that need inspection and prints only the manual namespace command", () => {
    const text = STOPPED_LEAVES.join(" ");
    for (const kind of kinds)
      if (CLUSTER_SCOPED[kind] !== undefined && kind !== "Namespace") expect(text).toContain(kind);
    expect(text).toContain("no approved Kubernetes inventory");
    expect(STOPPED_LEAVES.filter((line) => line.includes("kubectl delete"))).toEqual([]);
    expect(text).not.toContain(" -l ");
  });
});

describe("review fixes", () => {
  it("does not tell the person to run it again when the gate is gone and nothing will change", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.delete("wardensec-gate");
    const { r, text } = await run(e, world, "abcd2345");
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(text).not.toContain("Nothing needs to be deleted by hand");
    expect(text).toContain("Stacks requiring review");
    expect(text).toContain("wardensec-cluster");
    expect(text).toContain("/docs/removal#administrator-removal");
    // Only a gate that did not answer keeps the plain "run it again".
    const answered = await stoppedAfterA02();
    answered.e.stacks.set("wardensec-hub", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "abcd2345" },
      outputs: {},
      role: DEPLOY,
    });
    const again = await run(answered.e, answered.world, "abcd2345", { fold: async () => ({ unread: "denied" }) });
    expect(again.text).toContain("When the install service can answer again, run `warden uninstall`");
    expect(again.text).toContain("Verified AWS stack identities in removal order:");
    expect(again.text).toContain("CloudFormation role:");
    expect(again.text).toContain("Runbook:");
  });

  it("says when the global Region was not looked for", async () => {
    const { e, world } = await stoppedAfterA02();
    const { text } = await run(e, world, "wrong", { noGlobal: true });
    expect(text).toContain("the Regional caller is unavailable");
  });
});

it.each(["approval", "prepared", "first batch"])(
  "checks release membership after %s before proceeding",
  async (when) => {
    const { e, world } = await stoppedAfterA02();
    const release = e.stacks.get("wardensec-release");
    const version = [...e.objects.values()][0];
    if (!release || !version) throw new Error("missing release fixture");
    const child = { type: "AWS::IAM::Role", physical: "original" };
    if (when !== "first batch") release.resources = { ...release.resources, Other: child };
    if (when === "first batch") for (let i = 0; i < 1000; i++) e.objects.set(`artifacts/${i}`, version);
    const before = e.objects.size;
    const start = e.aws.calls.length;
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, schema, opts) {
        const result = await e.aws.call(service, action, input, schema, opts);
        if (when === "prepared" && action === "CreateChangeSet") child.physical = "changed";
        if (when === "first batch" && action === "DeleteObjects") {
          const live = e.stacks.get("wardensec-release");
          if (live) live.resources = { ...live.resources, Other: child };
        }
        return result;
      },
    };
    const { r } = await run(e, world, "abcd2345", {
      aws,
      atPrompt: () => {
        if (when === "approval") child.physical = "changed";
      },
    });
    expect(r).toMatchObject({
      state: "stopped",
      at: "wardensec-release",
      detail: expect.stringContaining("Other changed"),
    });
    const calls = e.aws.calls.slice(start);
    expect(calls.filter((c) => c.action === "CreateChangeSet")).toHaveLength(when === "approval" ? 0 : 1);
    expect(calls.filter((c) => c.action === "ExecuteChangeSet")).toHaveLength(when === "first batch" ? 1 : 0);
    expect(e.objects.size).toBe(before + (when === "approval" ? 0 : 1) - (when === "first batch" ? 1000 : 0));
  },
);

it.each(["replacement", "resource", "second page"])(
  "keeps a retiring change unexecuted when its %s evidence is missing",
  async (missing) => {
    const { e, world } = await stoppedAfterA02();
    const start = e.aws.calls.length;
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, schema, opts) {
        const result = await e.aws.call(service, action, input, schema, opts);
        if (action === "DescribeChangeSet") {
          const preview = result as { Changes?: { ResourceChange?: { Replacement?: string } }[] };
          if (missing === "second page") {
            if (input.NextToken === undefined) return schema.parse({ ...preview, NextToken: "more" });
            expect(input.NextToken).toBe("more");
            return schema.parse({ ...preview, Changes: [{}] });
          }
          const row = preview.Changes?.[0];
          if (row && missing === "resource") delete row.ResourceChange;
          else if (row?.ResourceChange) delete row.ResourceChange.Replacement;
          return schema.parse(preview);
        }
        return result;
      },
    };
    const { r, text } = await run(e, world, "abcd2345", { aws });
    expect(r.state, text).toBe("stopped");
    if (missing === "second page")
      expect(e.aws.calls.slice(start).some((c) => c.input.NextToken === "more")).toBe(true);
    expect(e.aws.calls.slice(start).some((c) => c.action === "ExecuteChangeSet")).toBe(false);
  },
);

it("keeps a stopped stack when a child changes during approval", async () => {
  const { e, world } = await stoppedAfterA02();
  const stack = e.stacks.get("wardensec-cluster");
  if (!stack) throw new Error("missing stack fixture");
  const child = { type: "AWS::IAM::Role", physical: "original-child" };
  stack.resources = { ...stack.resources, Worker: child };
  const atPrompt = () => {
    child.physical = "replacement-child";
  };
  const { r } = await run(e, world, "abcd2345", { atPrompt });
  expect(r).toMatchObject({ state: "stopped", at: "wardensec-cluster", detail: expect.stringContaining("Worker") });
  expect(e.stacks.has("wardensec-cluster")).toBe(true);
});

it("rechecks stack children after the administrator opens the delete window", async () => {
  const { e, world } = await stoppedAfterA02();
  const stack = e.stacks.get("wardensec-cluster");
  if (!stack) throw new Error("missing cluster fixture");
  const worker = { type: "AWS::IAM::Role", physical: "original" };
  stack.resources = { Worker: worker };
  const { r, names } = await run(e, world, "abcd2345", {
    window: (port) => ({
      ...port,
      tagRole: async (tags) => {
        await port.tagRole(tags);
        if (Object.values(tags).some((tag) => tag.includes("wardensec-cluster"))) worker.physical = "replacement";
      },
    }),
  });
  expect(r).toMatchObject({ state: "stopped", detail: expect.stringContaining("Worker changed") });
  const again = await run(e, world, "abcd2345", { names });
  expect(again.r).toMatchObject({ state: "unconfirmed", detail: expect.stringContaining("Worker changed") });
  expect(
    e.aws.calls.some((c) => c.action === "DeleteStack" && String(c.input.StackName).includes("wardensec-cluster")),
  ).toBe(false);
});

it.each(["", "V2"])("discloses a deploy window only for the installed stack role %s", async (suffix) => {
  const { e, world } = await stoppedAfterA02();
  const gate = e.stacks.get("wardensec-gate");
  if (!gate) throw new Error("fixture gate missing");
  gate.role = DEPLOY + suffix;
  const { beforeAsk } = await run(e, world, "cancel");
  const line = beforeAsk.split("\n").find((row) => row.startsWith("  wardensec-gate ("));
  expect(line).toBeDefined();
  expect(line?.includes("through a short deploy window")).toBe(suffix === "");
});

it("discloses the release update parameters on the stopped EKS plan", async () => {
  const { e, world } = await stoppedAfterA02();
  const { r, beforeAsk } = await run(e, world, "abcd2345");
  expect(r.state).toBe("removed");
  const change = e.aws.calls.find(
    (c) => c.action === "CreateChangeSet" && String(c.input.ChangeSetName).startsWith("wd-retiring-"),
  );
  if (!change) throw new Error("release update missing");
  for (const parameter of change.input.Parameters as { ParameterKey: string }[])
    expect(beforeAsk).toContain(parameter.ParameterKey);
});

it("keeps the stopped release update unexecuted when the change set returns an extra parameter", async () => {
  const { e, world } = await stoppedAfterA02();
  const aws: StoppedDeps["aws"] = {
    async call(service, action, input, output, options) {
      const result = await e.aws.call(service, action, input, output, options);
      if (action === "DescribeChangeSet" && String(input.ChangeSetName).includes("wd-retiring-")) {
        return output.parse({ ...result, Parameters: [{ ParameterKey: "Surprise", ParameterValue: "unapproved" }] });
      }
      return result;
    },
  };
  const start = e.aws.calls.length;
  const { r, text } = await run(e, world, "abcd2345", { aws });
  expect(r.state).toBe("stopped");
  expect(text).toContain("release change set parameters differ");
  expect(e.aws.calls.slice(start).filter((c) => c.action === "ExecuteChangeSet")).toEqual([]);
});

describe("creation rollback and receipt removal", () => {
  const install = "abcd2345";
  const region = "us-east-1";
  const hub = "wardensec-hub";
  const ledger = "ba775042-1111-4222-8333-444455556666";
  const authority = `wardensec-authority-${ESTATE_ACCOUNT}-${install}-g01`;
  const firstReceipt = `gate/create-receipts/${"a".repeat(64)}/create.json`;
  const receipts = ["create", "execute", "complete", "unread"].map(
    (kind) => `gate/create-receipts/${"a".repeat(64)}/${kind}.json`,
  );
  async function snapshot(status = "DELETE_COMPLETE") {
    const { e, world } = await stoppedAfterA02();
    e.stacks.set(hub, { status: "ROLLBACK_COMPLETE", parameters: { InstallId: install }, outputs: {}, role: DEPLOY });
    const gate = e.stacks.get("wardensec-gate");
    if (!gate) throw new Error("missing gate");
    gate.parameters.GateBootstrap = "yes";
    // The fixture's release template omits this fourth resource; the real stack keeps its bucket policy through Retiring.
    const releasePolicy = {
      LogicalResourceId: "ReleaseBucketPolicy",
      ResourceType: "AWS::S3::BucketPolicy",
      PhysicalResourceId: ESTATE_BUCKET,
    };
    const object = [...e.objects.values()][0];
    if (!object) throw new Error("missing stocked object");
    for (const key of receipts) e.objects.set(key, { ...object, version: `receipt-${receipts.indexOf(key)}` });
    while (e.objects.size < 74) e.objects.set(`sha256/${e.objects.size.toString(16).padStart(64, "0")}`, object);
    const rows = [
      ["LedgerKeyAlias", "AWS::KMS::Alias", undefined, "DELETE_COMPLETE"],
      ["LedgerLogGroup", "AWS::Logs::LogGroup", undefined, "DELETE_COMPLETE"],
      ["SpoolBucket", "AWS::S3::Bucket", `wardensec-spool-${ESTATE_ACCOUNT}-${install}`, "DELETE_COMPLETE"],
      ["AuthorityBucket", "AWS::S3::Bucket", authority, "DELETE_COMPLETE"],
      ["LedgerKey", "AWS::KMS::Key", ledger, "DELETE_COMPLETE"],
      ["Other", "AWS::IAM::Role", undefined, status],
    ].map(([LogicalResourceId, ResourceType, PhysicalResourceId, ResourceStatus]) => ({
      LogicalResourceId,
      ResourceType,
      PhysicalResourceId,
      ResourceStatus,
    }));
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, schema, opts) {
        if (action === "ListStackResources" && String(input.StackName).includes("/wardensec-release/")) {
          const result = await e.aws.call(service, action, input, schema, opts);
          const listed = result as { StackResourceSummaries: unknown[] };
          return schema.parse({ ...result, StackResourceSummaries: [...listed.StackResourceSummaries, releasePolicy] });
        }
        if (action === "ListStackResources" && String(input.StackName).includes(`/${hub}/`))
          return Promise.resolve(schema.parse({ StackResourceSummaries: rows }));
        if (action === "HeadBucket" && input.Bucket !== ESTATE_BUCKET)
          throw new AwsCallError(service, action, "NotFound", 404);
        return e.aws.call(service, action, input, schema, opts);
      },
    };
    const transport: NonNullable<StoppedDeps["transport"]> = (req) => {
      expect(req.headers["x-amz-target"]).toBe("TrentService.DescribeKey");
      return Promise.resolve(
        jsonAnswer({
          KeyMetadata: {
            Arn: `arn:aws:kms:${region}:${ESTATE_ACCOUNT}:key/${ledger}`,
            KeyState: "PendingDeletion",
            DeletionDate: ESTATE_NOW / 1000 + 25 * 86_400,
          },
        }),
      );
    };
    const gateRequest = (id: string) =>
      uninstallOperations({
        account: ESTATE_ACCOUNT,
        install,
        releaseBucket: ESTATE_BUCKET,
        uninstallAlias: () => true,
        state: () => Promise.resolve(null),
        authorityForStopped: (hubId) =>
          readStoppedAuthority(
            { account: ESTATE_ACCOUNT, install, region, partition: "aws" },
            hubId,
            {
              describeStacks: async () => ({
                items: [
                  {
                    stackId: id,
                    stackName: hub,
                    stackStatus: "ROLLBACK_COMPLETE",
                    creationTime: new Date(ESTATE_NOW),
                    lastUpdatedTime: null,
                    changeSetId: null,
                    roleArn: DEPLOY,
                    enableTerminationProtection: false,
                    driftStatus: null,
                    capabilities: [],
                    parameters: [{ key: "InstallId", value: install }],
                    outputs: [],
                    tags: [],
                  },
                ],
                next: null,
              }),
              listStackResources: async () => ({
                items: rows.map((r) => ({
                  logicalResourceId: r.LogicalResourceId ?? "",
                  physicalResourceId: r.PhysicalResourceId ?? null,
                  resourceType: r.ResourceType ?? "",
                  resourceStatus: r.ResourceStatus ?? "",
                })),
                next: null,
              }),
            },
            "",
          ),
        s3: {
          listObjects: vi.fn(),
          listObjectVersions: vi.fn(),
          getObject: vi.fn(),
          putObjectIfAbsent: vi.fn(),
          objectLockEnabled: vi.fn(),
          putUninstallProgress: vi.fn(),
          versionsOfKey: (bucket) => {
            expect(bucket).toBe(authority);
            return Promise.reject(new AwsError("s3", "ListObjectVersions", "client", 404, "NoSuchBucket", null));
          },
          listAllVersions: async () =>
            [...e.objects]
              .filter(([key]) => receipts.includes(key))
              .map(([key, o]) => ({
                kind: "version",
                key,
                versionId: o.version,
                isLatest: true,
                etag: "",
                lastModified: new Date(ESTATE_NOW),
                size: 0,
                storageClass: "STANDARD",
              })),
        },
        deleteReceipt: (key, version) => {
          expect(e.objects.get(key)?.version).toBe(version);
          e.objects.delete(key);
          return Promise.resolve();
        },
      });
    const options = {
      region,
      stopUnsigned: async (install: string, id: string | null, receipts: string | null) => {
        if (!id) throw new Error("missing approved hub");
        const answer = await gateRequest(id)({ op: "uninstall.stop", install, hub: id, receipts });
        if (!answer?.ok || answer.data !== "stopped") throw new Error("gate refused");
        return "stopped" as const;
      },
      aws,
      transport,
      spoolLocked: () => Promise.reject(new Error("already deleted")),
      fold: async () => ({ unread: "the hub's signed-records bucket was not read" }),
      gateStatus: async () => ({ mode: "pre_genesis" as const, genesis_hash: null }),
    };
    return { e, world, options };
  }
  it("removes six stacks and reports the key already scheduled for deletion", async () => {
    const { e, world, options } = await snapshot();
    const asks: string[] = [];
    expect(e.objects.size).toBe(74);
    const { r, text, beforeAsk } = await run(e, world, install, { ...options, asks });
    expect(asks, text).toHaveLength(1);
    expect(asks[0]).toContain(install);
    expect(r, text).toMatchObject({
      state: "removed",
      removed: [
        "wardensec-cluster",
        hub,
        "wardensec-gate",
        "wardensec-release",
        "wardensec-base-deploy",
        "wardensec-boundaries",
        "wardensec-base-sign-in",
        "wardensec-base",
      ],
    });
    expect(beforeAsk).toContain("empty stack record");
    expect(beforeAsk).toContain("Wardensec-Gate-Retire) removes the approved gate/create-receipts/ versions by digest");
    expect(beforeAsk.indexOf("Wardensec-Gate-Retire) removes")).toBeLessThan(
      beforeAsk.indexOf("every object version in"),
    );
    const date = new Date(ESTATE_NOW + 25 * 86_400_000).toISOString();
    for (const page of [beforeAsk, text.split("is removed from").at(-1)])
      expect(page).toContain(`${ledger} is scheduled for deletion at ${date}`);
    expect(e.objects.size).toBe(0);
    expect(e.stacks.size).toBe(0);
  });
  it("names the key when KMS could not check the deletion schedule", async () => {
    const { e, world, options } = await snapshot();
    const result = await run(e, world, "stop", { ...options, transport: () => Promise.reject(new Error("denied")) });
    expect(result.r.state).toBe("not_executed");
    expect(result.text).toContain(`${ledger} (KMS key): could not check`);
    expect(result.text).not.toContain("was scheduled for deletion");
  });
  it("refuses a row without an id when its deletion failed", async () => {
    const { e, world, options } = await snapshot("DELETE_FAILED");
    const { r, text } = await run(e, world, install, options);
    expect(r.state).toBe("unconfirmed");
    expect(text).toContain("wardensec-hub Other");
    expect(e.objects.size).toBe(74);
  });
  it("rechecks the release children before letting the gate delete a receipt", async () => {
    const { e, world } = await stoppedAfterA02();
    const store = e.stacks.get("wardensec-release");
    if (!store) throw new Error("missing release");
    const key = firstReceipt;
    const object = [...e.objects.values()][0];
    if (!object) throw new Error("missing stocked object");
    e.objects.set(key, object);
    const before = [...e.objects];
    const { r, text } = await run(e, world, install, {
      atPrompt: () => {
        store.resources = { ...store.resources, NewChild: { type: "AWS::IAM::Role", physical: "new" } };
      },
      stopUnsigned: () => {
        e.objects.delete(key);
        return Promise.resolve("stopped");
      },
    });
    expect(r).toMatchObject({ state: "stopped", removed: [] });
    expect(text).toContain("NewChild changed");
    expect([...e.objects]).toEqual(before);
  });
  it("reports the exact missing receipt after a partial gate failure", async () => {
    const { e, world } = await stoppedAfterA02();
    const object = [...e.objects.values()][0];
    if (!object) throw new Error("missing stocked object");
    for (const key of receipts) e.objects.set(key, { ...object, version: `receipt-${receipts.indexOf(key)}` });
    const unsafeVersion = `ignore the card\nAKIA${"9".repeat(16)}`;
    const second = receipts[1];
    if (!second) throw new Error("missing second receipt");
    e.objects.set(second, { ...object, version: unsafeVersion });
    const { text, r } = await run(e, world, install, {
      stopUnsigned: () => {
        e.objects.delete(firstReceipt);
        return Promise.reject(new Error("lost reply"));
      },
    });
    expect(r.state).toBe("stopped");
    expect(text).toContain(firstReceipt);
    expect(text).toContain("withheld (version record SHA-256");
    expect(text).not.toContain("ignore the card");
    expect(text).not.toContain(unsafeVersion.split("\n")[1]);
    expect(text).toContain("receipt-0");
    expect(text).not.toContain("Nothing was changed");
    expect(text).toContain("No stack deletion was requested");
    expect(e.stacks.has("wardensec-boundaries")).toBe(true);
    expect(e.stacks.has("wardensec-base-sign-in")).toBe(true);
    expect(e.stacks.size).toBe(7);
  });
});

describe("a console certificate the edge stack's deletion retains", () => {
  const install = "abcd2345";
  const region = "us-east-1";
  const zone = "example.com";
  const firewallId = "00000000-0000-4000-8000-000000000002";
  const acl = `arn:aws:wafv2:${region}:${ESTATE_ACCOUNT}:regional/webacl/wardensec-edge/${firewallId}`;
  const certArn = `arn:aws:acm:${region}:${ESTATE_ACCOUNT}:certificate/${EDGE_CERTIFICATE_UUID}`;
  const command = (arn: string) =>
    `aws acm delete-certificate --certificate-arn ${arn} --region ${arn.split(":")[3] ?? region}`;
  const NO_KEEP = "The plan identified no AWS resources to keep.";

  interface EdgeOptions {
    status?: string;
    rows?: (rows: EdgeRow[]) => void;
    cert?: Partial<ReturnType<typeof edgeCertificate>>;
    refuseDelete?: string | (() => string | undefined);
    refuseReadback?: string;
    refuseTags?: string;
    stillListed?: boolean;
    extraFailed?: string;
    /** The first DeleteStack removes every resource, the certificate with it. */
    cleanDelete?: boolean;
    wafRefused?: () => boolean;
    /** Corrupt the edge stack's InstallId when DescribeStacks reads it after DELETE_COMPLETE. */
    tamperDeletedStack?: boolean;
    /** Edge completes under the retaining token just before removeStack calls deleteStack. */
    finishRetainBeforeDelete?: boolean;
    /** Runs right after the retaining DeleteStack call submits and settles in CloudFormation. */
    afterRetainSubmit?: () => void;
    /** Overrides ListStackResources on wardensec-edge once it has reached DELETE_COMPLETE. */
    afterDeleteListResources?: () => EdgeRow[];
    /** Fails DeleteStack on a non-edge stack so the run stops after wardensec-edge. */
    failStackDelete?: (stack: string) => boolean;
    /** Runs before the retaining DeleteStack reaches CloudFormation: a throw is an interrupt before its submit. */
    beforeRetainSubmit?: () => void;
    /** Fails ListStackResources on wardensec-edge with Throttling while this holds. */
    failEdgeList?: () => boolean;
    /** Refuses every DescribeCertificate with this code. */
    refuseDescribe?: () => string | undefined;
    /** Never answers this ACM action: the run is cut off there, as an interrupted process is. */
    hangAcm?: (action: string) => boolean;
  }

  async function edgeFixture(o: EdgeOptions = {}) {
    const { e, world } = await stoppedAfterA02();
    e.home(region);
    const signIn = e.stacks.get("wardensec-base-sign-in");
    if (!signIn) throw new Error("missing sign-in");
    signIn.resources = { WebAcl: { type: "AWS::WAFv2::WebACL", physical: `wardensec-edge|${firewallId}|REGIONAL` } };
    e.stacks.set(STACK_NAMES.edge, {
      status: o.status ?? "ROLLBACK_FAILED",
      parameters: {
        InstallId: install,
        EdgeWebAclArn: acl,
        EdgeDeletionProtection: "off",
        ConsoleHostname: `console.${zone}`,
        SigningHostname: `sign.${zone}`,
      },
      outputs: {},
      role: DEPLOY,
      resources: {},
    });
    const edgeId = e.stackIdOf(STACK_NAMES.edge);
    const rows = edgeRollbackFailed(ESTATE_ACCOUNT, install, region, zone);
    o.rows?.(rows);
    const certRow = rows.find((r) => r.ResourceType === "AWS::CertificateManager::Certificate");
    const arn = certRow?.PhysicalResourceId ?? "";
    const events = edgeRollbackFailedEvents(edgeId, ESTATE_ACCOUNT, arn);
    const certs = new Map([[arn, { ...edgeCertificate(arn, zone), ...o.cert }]]);
    const log: string[] = [];
    const deleteCalls: Record<string, unknown>[] = [];
    const lbAttrCalls: Record<string, unknown>[] = [];
    const seenTokens = new Set<string>();
    let startingEdge = false;
    let deletedEdgeReads = 0;
    let deleteSent = false;
    let finishingRetain = o.finishRetainBeforeDelete === true;
    let cutOff: () => void = () => undefined;
    const hung = new Promise<void>((resolve) => {
      cutOff = resolve;
    });
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, schema, opts) {
        const stackName = String(input.StackName ?? "");
        const isEdge = stackName === STACK_NAMES.edge || stackName.includes(`:stack/${STACK_NAMES.edge}/`);
        if (service === "acm") {
          log.push(`acm:${action}`);
          if (o.hangAcm?.(action)) {
            cutOff();
            return new Promise<never>(() => undefined);
          }
          const id = String(input.CertificateArn);
          const describeRefused = action === "DescribeCertificate" ? o.refuseDescribe?.() : undefined;
          if (describeRefused) throw new AwsCallError(service, action, describeRefused, 403);
          if (action === "DeleteCertificate") {
            const refused = typeof o.refuseDelete === "function" ? o.refuseDelete() : o.refuseDelete;
            if (refused) throw new AwsCallError(service, action, refused, 400);
            deleteSent = true;
            if (!o.stillListed) certs.delete(id);
            return schema.parse({});
          }
          if (action === "DescribeCertificate" && deleteSent && o.refuseReadback) {
            deleteSent = false;
            throw new AwsCallError(service, action, o.refuseReadback, 403);
          }
          if (action === "ListTagsForCertificate" && o.refuseTags)
            throw new AwsCallError(service, action, o.refuseTags, 400);
          const c = certs.get(id);
          if (c === undefined) throw new AwsCallError(service, action, "ResourceNotFoundException", 400);
          const { Tags, ...described } = c;
          return schema.parse(action === "ListTagsForCertificate" ? { Tags } : { Certificate: described });
        }
        if (service === "elasticloadbalancing" && action === "DescribeLoadBalancerAttributes") lbAttrCalls.push(input);
        if (service === "elasticloadbalancing" && action === "DescribeLoadBalancers")
          throw new AwsCallError(service, action, "LoadBalancerNotFound", 400);
        if (service === "wafv2" && action === "ListResourcesForWebACL") {
          if (o.wafRefused?.()) throw new AwsCallError(service, action, "AccessDeniedException", 400);
          return schema.parse({ ResourceArns: [] });
        }
        if (service === "wafv2" && action === "GetWebACL")
          throw new AwsCallError(service, action, "WAFNonexistentItemException", 400);
        if (service === "cloudformation" && action === "ListStackResources" && isEdge) {
          if (o.failEdgeList?.()) throw new AwsCallError(service, action, "Throttling", 400, "Rate exceeded");
          if (o.afterDeleteListResources && !e.stacks.has(STACK_NAMES.edge))
            return schema.parse({ StackResourceSummaries: o.afterDeleteListResources() });
          return schema.parse({ StackResourceSummaries: rows });
        }
        if (service === "cloudformation" && action === "DescribeStackEvents" && isEdge) {
          const base = (await e.aws.call(service, action, input, z.object({ StackEvents: z.array(z.unknown()) }), opts))
            .StackEvents;
          return schema.parse({ StackEvents: [...base, ...events] });
        }
        if (service === "cloudformation" && action === "DescribeStacks" && isEdge) {
          if (finishingRetain && startingEdge && stackName === edgeId) {
            finishingRetain = false;
            await e.aws.call(
              "cloudformation",
              "DeleteStack",
              { StackName: edgeId, ClientRequestToken: retainCertificateRemovalToken(edgeId, install) },
              z.unknown(),
            );
          }
          const res = await e.aws.call(service, action, input, schema, opts);
          if (o.tamperDeletedStack && stackName === edgeId) {
            const described = res as {
              Stacks?: { StackStatus?: string; Parameters?: { ParameterKey: string; ParameterValue?: string }[] }[];
            };
            const first = described.Stacks?.[0];
            if (first?.StackStatus === "DELETE_COMPLETE" && first.Parameters) {
              deletedEdgeReads += 1;
              if (deletedEdgeReads >= 2) {
                for (const p of first.Parameters) if (p.ParameterKey === "InstallId") p.ParameterValue = "zzzzzzzz";
              }
            }
          }
          return res;
        }
        if (service === "cloudformation" && action === "DeleteStack" && !isEdge) {
          const targetName = stackName.split("/")[1] ?? stackName;
          if (o.failStackDelete?.(targetName)) {
            const live = e.stacks.get(targetName);
            if (live) live.status = "DELETE_FAILED";
            return schema.parse({});
          }
        }
        if (service === "cloudformation" && action === "DeleteStack" && isEdge) {
          if (Array.isArray(input.RetainResources)) o.beforeRetainSubmit?.();
          deleteCalls.push(input);
          const token = String(input.ClientRequestToken ?? "");
          if (seenTokens.has(token)) throw new AwsCallError(service, action, "TokenAlreadyExistsException", 400);
          seenTokens.add(token);
          const live = e.stacks.get(STACK_NAMES.edge);
          if (!live) throw new Error("missing edge stack");
          const retain = Array.isArray(input.RetainResources) ? (input.RetainResources as string[]) : [];
          log.push(`DeleteStack ${retain.join(",")}`);
          if (retain.length > 0 && live.status !== "DELETE_FAILED")
            throw new AwsCallError(service, action, "ValidationError", 400, "RetainResources requires DELETE_FAILED");
          if (o.cleanDelete && retain.length === 0) certs.clear();
          if (
            (o.cleanDelete && retain.length === 0) ||
            (retain.includes("Certificate") && o.extraFailed === undefined)
          ) {
            const submitted = await e.aws.call(service, action, input, schema, opts);
            if (retain.includes("Certificate")) o.afterRetainSubmit?.();
            return submitted;
          }
          for (const row of rows) {
            if (row.LogicalResourceId === "CaaRecords" || row.LogicalResourceId === "SignerCaaRecords")
              row.ResourceStatus = row.LogicalResourceId === o.extraFailed ? "DELETE_FAILED" : "DELETE_COMPLETE";
          }
          events.unshift(edgeDeleteFailedEvent(edgeId, ESTATE_ACCOUNT, arn, token, certRow?.LogicalResourceId));
          live.status = "DELETE_FAILED";
          return schema.parse({});
        }
        return await e.aws.call(service, action, input, schema, opts);
      },
    };
    const afterRetain = () => log.slice(log.indexOf("DeleteStack Certificate") + 1);
    const onLine = (line: string) => {
      if (line.includes(`Starting removal of ${STACK_NAMES.edge}`)) startingEdge = true;
    };
    return { e, world, aws, deleteCalls, lbAttrCalls, log, certs, arn, edgeId, afterRetain, onLine, hung };
  }

  const REMOVED = [
    STACK_NAMES.edge,
    "wardensec-cluster",
    "wardensec-gate",
    "wardensec-release",
    "wardensec-base-deploy",
    "wardensec-boundaries",
    "wardensec-base-sign-in",
    "wardensec-base",
  ];
  const READ_THEN_DELETE = [
    "acm:DescribeCertificate",
    "acm:ListTagsForCertificate",
    "acm:DeleteCertificate",
    "acm:DescribeCertificate",
  ];

  it("names the certificate as deleted in the plan, deletes it after the retaining DeleteStack and reads it back gone", async () => {
    const f = await edgeFixture();
    const plan = `Certificate ${f.arn} goes with ${STACK_NAMES.edge}`;
    const { r, text, beforeAsk } = await run(f.e, f.world, install, {
      region,
      aws: f.aws,
      onLine: (line) => {
        if (line.includes(plan)) f.log.push(plan);
      },
    });
    expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(f.lbAttrCalls).toEqual([]);
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([undefined, ["Certificate"]]);
    const edgeId = String(f.deleteCalls[1]?.StackName ?? "");
    expect(f.deleteCalls[1]?.ClientRequestToken).toBe(retainCertificateRemovalToken(edgeId, install));
    expect(f.log.slice(0, f.log.indexOf("DeleteStack "))).toContain(plan);
    expect(f.afterRetain()).toEqual(READ_THEN_DELETE);
    expect(f.certs.size).toBe(0);
    expect(beforeAsk).toContain(
      `Certificate ${certArn} goes with ${STACK_NAMES.edge}: if CloudFormation cannot delete`,
    );
    // Listed with the stacks to delete, never under "What stays, and why:".
    expect(beforeAsk.indexOf(`Certificate ${certArn} goes with`)).toBeLessThan(
      beforeAsk.indexOf("What stays, and why:"),
    );
    expect(text).toContain(`Certificate ${certArn} is removed: ACM no longer lists it.`);
    expect(text).not.toContain("delete-certificate");
    expect(text).not.toContain("left from this attempt");
    expect(f.e.stacks.size).toBe(0);
  });

  it("starts from DELETE_FAILED with the one DeleteStack that retains the certificate, then deletes it", async () => {
    const f = await edgeFixture({
      status: "DELETE_FAILED",
      rows: (rows) => {
        for (const row of rows) if (row.ResourceStatus === "CREATE_COMPLETE") row.ResourceStatus = "DELETE_COMPLETE";
      },
    });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([["Certificate"]]);
    expect(f.afterRetain()).toEqual(READ_THEN_DELETE);
    expect(f.certs.size).toBe(0);
  });

  it("waits out a stale delete failure without repeating the retaining request", async () => {
    const f = await edgeFixture({ status: "DELETE_FAILED" });
    let stale = 0;
    const aws: StoppedDeps["aws"] = {
      async call(service, action, input, schema, opts) {
        const result = await f.aws.call(service, action, input, schema, opts);
        if (input.StackName !== f.edgeId || !f.deleteCalls.length) return result;
        if (action === "DescribeStacks" && stale === 0) {
          const row = z.object({ Stacks: z.array(z.record(z.string(), z.unknown())) }).parse(result).Stacks[0];
          stale++;
          return schema.parse({ Stacks: [{ ...row, StackStatus: "DELETE_FAILED" }] });
        }
        if (action === "DescribeStackEvents" && stale === 1) {
          stale++;
          return schema.parse({
            StackEvents: [
              {
                StackId: f.edgeId,
                LogicalResourceId: STACK_NAMES.edge,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: "DELETE_FAILED",
                ClientRequestToken: "previous",
              },
            ],
          });
        }
        return result;
      },
    };
    const { r, text } = await run(f.e, f.world, install, { region, aws });
    expect(r, text).toMatchObject({ state: "removed", left: [] });
    expect(stale).toBe(2);
    expect(f.deleteCalls).toHaveLength(1);
  });

  it("rotates a failed retaining delete token on resume after the certificate is gone", async () => {
    const f = await edgeFixture({ status: "DELETE_FAILED" });
    const first = retainCertificateRemovalToken(f.edgeId, install);
    const live = f.e.stacks.get(STACK_NAMES.edge);
    assert(live);
    f.certs.clear();
    f.e.events.set(STACK_NAMES.edge, [
      {
        LogicalResourceId: STACK_NAMES.edge,
        ResourceType: "AWS::CloudFormation::Stack",
        ResourceStatus: "DELETE_FAILED",
        ClientRequestToken: first,
      },
    ]);
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, names: memoryNamesIo() });
    expect(r, text).toMatchObject({ state: "removed", left: [] });
    expect(f.deleteCalls).toEqual([
      expect.objectContaining({
        RetainResources: ["Certificate"],
        ClientRequestToken: removalToken(f.edgeId, install, first),
      }),
    ]);
    expect(f.log).not.toContain("acm:DeleteCertificate");
  });

  async function interruptedRetainDelete() {
    const f = await edgeFixture({
      status: "DELETE_FAILED",
      rows: (rows) => {
        for (const row of rows) if (row.ResourceStatus === "CREATE_COMPLETE") row.ResourceStatus = "DELETE_COMPLETE";
      },
    });
    const live = f.e.stacks.get(STACK_NAMES.edge);
    assert(live);
    const token = retainCertificateRemovalToken(f.edgeId, install);
    const submitted = {
      LogicalResourceId: STACK_NAMES.edge,
      ResourceType: "AWS::CloudFormation::Stack",
      ResourceStatus: "DELETE_IN_PROGRESS",
      ClientRequestToken: token,
    };
    const deletes: unknown[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action === "DeleteStack" && input.StackName === f.edgeId) {
          deletes.push(input);
          live.status = "DELETE_IN_PROGRESS";
          live.deleting = 1000;
          f.e.events.set(STACK_NAMES.edge, [submitted]);
          return Promise.reject(new AwsCallError(service, action, "Timeout", null));
        }
        return f.aws.call(service, action, input, output, opts);
      },
    };
    const names = memoryNamesIo();
    const options = { region, aws, names };
    const first = await run(f.e, f.world, install, options);
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(deletes).toEqual([expect.objectContaining({ RetainResources: ["Certificate"], ClientRequestToken: token })]);
    return { f, options, token, submitted, deletes };
  }

  it("resumes the first retaining delete in progress and refuses a foreign token", async () => {
    const { f, options, token, submitted, deletes } = await interruptedRetainDelete();
    f.world.attached.clear();
    f.world.tags.clear();

    f.e.events.get(STACK_NAMES.edge)?.push({ ...submitted, ClientRequestToken: "foreign-delete-token" });
    const foreign = await run(f.e, f.world, install, options);
    expect(foreign.r, foreign.text).toMatchObject({ state: "unconfirmed" });
    expect(f.log).not.toContain("acm:DeleteCertificate");

    f.e.events.get(STACK_NAMES.edge)?.pop();
    const resumed = await run(f.e, f.world, install, {
      ...options,
      sleep: async () => {
        if (!f.e.stacks.has(STACK_NAMES.edge)) return;
        expect(f.world.markers().map((key) => f.world.tags.get(key))).toEqual([
          markerValue({ region, stack: STACK_NAMES.edge, token, exact: { stackId: f.edgeId, owner: install } }),
        ]);
        await f.e.aws.call(
          "cloudformation",
          "DeleteStack",
          { StackName: f.edgeId, ClientRequestToken: token },
          z.unknown(),
        );
      },
    });
    expect(resumed.r, resumed.text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(deletes).toHaveLength(1);
    expect(f.certs.size).toBe(0);
  });

  it("leaves the expired edge window open while its retaining delete runs and removes the install once it finishes", async () => {
    const { f, options, token, deletes } = await interruptedRetainDelete();
    f.world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
    f.world.stack(region, STACK_NAMES.edge, "DELETE_IN_PROGRESS");
    expect(f.world.markers().map((key) => f.world.tags.get(key))).toEqual([
      markerValue({ region, stack: STACK_NAMES.edge, token, exact: { stackId: f.edgeId, owner: install } }),
    ]);
    expect(f.world.leases()).toHaveLength(1);
    expect(new Set(f.world.attached)).toEqual(new Set(windowPolicySets(f.world.policyArns).eks));
    const tags = [...f.world.tags];
    const windowStart = f.world.calls.length;
    const stackStart = f.e.aws.calls.length;
    const waiting = await run(f.e, f.world, install, options);
    expect(waiting.r, waiting.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(waiting.text).toContain("GATE_DEPLOY_WINDOW_BUSY");
    expect(waiting.text).toContain("AWS is still running the operation this removal started");
    expect(waiting.text).toContain("once that operation has finished");
    expect(f.world.calls.slice(windowStart).filter((c) => /^(TagRole|UntagRole|Attach|Detach)/.test(c))).toEqual([]);
    expect(f.e.aws.calls.slice(stackStart).filter(({ action }) => isUninstallWrite(action))).toEqual([]);
    expect([...f.world.tags]).toEqual(tags);
    expect(new Set(f.world.attached)).toEqual(new Set(windowPolicySets(f.world.policyArns).eks));
    expect(deletes).toHaveLength(1);
    expect(f.certs.size).toBe(1);

    await f.e.aws.call(
      "cloudformation",
      "DeleteStack",
      { StackName: f.edgeId, ClientRequestToken: token },
      z.unknown(),
    );
    f.world.stack(region, STACK_NAMES.edge, "DELETE_COMPLETE");
    const resumed = await run(f.e, f.world, install, options);
    expect(resumed.r, resumed.text).toMatchObject({ state: "removed", removed: REMOVED.slice(1), left: [] });
    expect(resumed.text).toContain(`Earlier removal record: ${STACK_NAMES.edge} was removed.`);
    expect(f.e.stacks.size).toBe(0);
    expect(deletes).toHaveLength(1);
    expect(f.certs.size).toBe(0);
    expect(f.world.markers()).toEqual([]);
    expect(f.world.attached.size).toBe(0);
  });

  it("accepts an edge stack that already completed under the retaining DeleteStack token", async () => {
    const f = await edgeFixture({ finishRetainBeforeDelete: true });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, onLine: f.onLine });
    expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(f.deleteCalls).toEqual([]);
    expect(f.certs.size).toBe(0);
    expect(text).not.toContain("REMOVAL_UNATTRIBUTED");
  });

  it("refuses to retain resources when another edge resource also failed to delete", async () => {
    const f = await edgeFixture({ extraFailed: "SignerCaaRecords" });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([undefined]);
    expect(f.log).not.toContain("acm:DeleteCertificate");
    expect(f.certs.has(certArn)).toBe(true);
    expect(text).toContain("acm:DeleteCertificate");
  });

  it("keeps the stack, and the certificate in it, when the failed resource is not the stack's own Certificate", async () => {
    const f = await edgeFixture({
      rows: (rows) => {
        for (const row of rows)
          if (row.LogicalResourceId === "Certificate") row.LogicalResourceId = "ConsoleCertificate";
      },
    });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([undefined]);
    expect(f.log).not.toContain("acm:DeleteCertificate");
    expect(f.certs.has(certArn)).toBe(true);
  });

  const foreignAccountArn = `arn:aws:acm:${region}:999999999999:certificate/${EDGE_CERTIFICATE_UUID}`;
  const foreignRegionArn = `arn:aws:acm:eu-west-1:${ESTATE_ACCOUNT}:certificate/${EDGE_CERTIFICATE_UUID}`;
  const foreignPartitionArn = `arn:aws-us-gov:acm:${region}:${ESTATE_ACCOUNT}:certificate/${EDGE_CERTIFICATE_UUID}`;
  const nonUuidArn = `arn:aws:acm:${region}:${ESTATE_ACCOUNT}:certificate/0123456789abcdef0123456789abcdef0123`;
  const scopeWhy = `its ARN is not an ACM certificate ARN for partition aws, account ${ESTATE_ACCOUNT} and ${region}`;
  const setCertArn = (target: string) => ({
    rows: (rows: EdgeRow[]) => {
      for (const row of rows) if (row.LogicalResourceId === "Certificate") row.PhysicalResourceId = target;
    },
  });
  it.each([
    {
      what: "the deleted edge stack's ownership fails verification",
      o: { tamperDeletedStack: true },
      why: `${STACK_NAMES.edge}'s identity could not be verified`,
      reads: [],
    },
    {
      what: "its ARN is another account's",
      o: setCertArn(foreignAccountArn),
      why: scopeWhy,
      reads: [],
    },
    {
      what: "its ARN is in another Region",
      o: setCertArn(foreignRegionArn),
      why: scopeWhy,
      reads: [],
    },
    {
      what: "its ARN is in another partition",
      o: setCertArn(foreignPartitionArn),
      why: scopeWhy,
      reads: [],
    },
    {
      what: "its ARN does not end with a UUID",
      o: setCertArn(nonUuidArn),
      why: scopeWhy,
      reads: [],
    },
    {
      what: "ACM names another console hostname",
      o: { cert: { DomainName: `www.${zone}` } },
      why: `ACM shows it is not for exactly console.${zone} and sign.${zone}`,
      reads: ["acm:DescribeCertificate"],
    },
    {
      what: "ACM names a third hostname",
      o: { cert: { SubjectAlternativeNames: [`console.${zone}`, `sign.${zone}`, `login.${zone}`] } },
      why: `ACM shows it is not for exactly console.${zone} and sign.${zone}`,
      reads: ["acm:DescribeCertificate"],
    },
    {
      what: "ACM omits the signing hostname",
      o: { cert: { SubjectAlternativeNames: [`console.${zone}`] } },
      why: `ACM shows it is not for exactly console.${zone} and sign.${zone}`,
      reads: ["acm:DescribeCertificate"],
    },
    {
      what: "a resource uses it",
      o: { cert: { InUseBy: [`arn:aws:elasticloadbalancing:${region}:${ESTATE_ACCOUNT}:loadbalancer/app/x/1`] } },
      why: "ACM shows a resource uses it",
      reads: ["acm:DescribeCertificate"],
    },
    {
      what: "it carries another install's tag",
      o: { cert: { Tags: [{ Key: "wardensec:install", Value: "zzzzzzzz" }] } },
      why: "it carries another install's wardensec:install tag",
      reads: ["acm:DescribeCertificate", "acm:ListTagsForCertificate"],
    },
    {
      what: "its tags cannot be read",
      o: { refuseTags: "AccessDeniedException" },
      why: "it could not be checked (acm:ListTagsForCertificate answered AccessDeniedException)",
      reads: ["acm:DescribeCertificate", "acm:ListTagsForCertificate"],
    },
    {
      what: "ACM refuses the delete",
      o: { refuseDelete: "ResourceInUseException" },
      why: "ACM refused its deletion (ResourceInUseException)",
      reads: READ_THEN_DELETE.slice(0, 3),
    },
    {
      what: "ACM still lists it after the delete",
      o: { stillListed: true },
      why: "ACM still lists it after its deletion",
      reads: READ_THEN_DELETE,
    },
  ] satisfies { what: string; o: EdgeOptions; why: string; reads: string[] }[])(
    "keeps the certificate when $what, says why and prints the one command",
    async ({ o, why, reads }) => {
      const f = await edgeFixture(o);
      const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
      expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [f.arn] });
      expect(f.afterRetain()).toEqual(reads);
      expect(f.certs.has(f.arn)).toBe(true);
      const after = text.split("is removed from").at(-1) ?? "";
      expect(after).toContain(`Certificate ${f.arn} is still there: ${why}.\n`);
      expect(after).toContain(command(f.arn));
      expect(text).not.toContain(`Certificate ${f.arn} is removed`);
    },
  );

  it("never reports a tagged CREATE_FAILED certificate CloudFormation deleted with its stack", async () => {
    const f = await edgeFixture({
      cleanDelete: true,
      cert: { Tags: [{ Key: "wardensec:install", Value: install }] },
      rows: (rows) => {
        for (const row of rows) if (row.LogicalResourceId === "Certificate") row.ResourceStatus = "CREATE_FAILED";
      },
    });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([undefined]);
    expect(f.log.filter((l) => l.startsWith("acm:"))).toEqual([]);
    expect(text.split("is removed from").at(-1)).not.toContain(certArn);
    expect(text).not.toContain("delete-certificate");
    expect(text).not.toContain("left from this attempt");
  });

  it("never says that nothing is kept above a certificate line, in the plan or after the run", async () => {
    const f = await edgeFixture({
      refuseDelete: "ResourceInUseException",
      rows: (rows) => {
        for (const row of rows)
          if (row.LogicalResourceId.startsWith("EdgeLogBucket")) row.ResourceStatus = "DELETE_COMPLETE";
      },
    });
    const { r, text, beforeAsk } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "removed", kept: [], left: [certArn] });
    expect(beforeAsk).toContain(`Certificate ${certArn} goes with ${STACK_NAMES.edge}`);
    expect(beforeAsk).not.toContain(NO_KEEP);
    const after = text.split("is removed from").at(-1) ?? "";
    expect(after).toContain(`Certificate ${certArn} is still there`);
    expect(after).not.toContain(NO_KEEP);
  });

  it("finishes on a re-run once the edge stack's removal is proved by its retaining DeleteStack", async () => {
    let refused = true;
    const f = await edgeFixture({ wafRefused: () => refused });
    const names = memoryNamesIo();
    const first = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(first.text).toContain("deletion completed but its receipt could not be written");
    expect(f.certs.size).toBe(0);
    refused = false;
    const again = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(again.r, again.text).toMatchObject({ state: "removed", removed: REMOVED.slice(1) });
  });

  it("says the deletion was sent and could not be read back, with describe-certificate, when only the readback fails", async () => {
    const f = await edgeFixture({ refuseReadback: "AccessDeniedException" });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [f.arn] });
    expect(f.afterRetain()).toEqual(READ_THEN_DELETE);
    const after = text.split("is removed from").at(-1) ?? "";
    expect(after).toContain(
      `Certificate ${f.arn}: its deletion was sent to ACM and could not be read back (acm:DescribeCertificate answered AccessDeniedException).`,
    );
    expect(after).toContain(`aws acm describe-certificate --certificate-arn ${f.arn} --region ${region}`);
    expect(text).not.toContain("is still there");
    expect(text).not.toContain("delete-certificate");
  });

  it("resumes after an interrupted retaining DeleteStack completes, deleting the certificate with fresh checks before recording edge complete", async () => {
    let interrupt = true;
    const f = await edgeFixture({
      afterRetainSubmit: () => {
        if (!interrupt) return;
        interrupt = false;
        throw new AwsCallError("cloudformation", "DeleteStack", "Timeout", null, "no answer in 5000 ms");
      },
    });
    const scope = { install, account: ESTATE_ACCOUNT, region, partition: "aws" };
    const names = memoryNamesIo();
    const journal = targetsJournal(names, JOURNAL, scope, "stopped");
    const certJournal = certificatesJournal(names, JOURNAL, scope);
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    if (run1.r.state !== "stopped") throw new Error("expected stopped");
    expect(run1.r.left).toContain(f.arn);
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
    expect(certJournal.read()).toEqual([{ arn: f.arn, stackId: f.edgeId, state: "pending" }]);
    expect(f.certs.has(f.arn)).toBe(true);
    f.log.length = 0;
    f.world.attached.clear();
    f.world.tags.clear();

    const plan = `Certificate ${f.arn} goes with ${STACK_NAMES.edge}`;
    const run2 = await run(f.e, f.world, install, {
      region,
      aws: f.aws,
      names,
      onLine: (line) => {
        if (line.includes(plan)) f.log.push(plan);
      },
    });
    expect(run2.r, run2.text).toMatchObject({ state: "removed", removed: REMOVED.slice(1), left: [] });
    expect(f.log).toEqual([plan, ...READ_THEN_DELETE]);
    expect(f.certs.size).toBe(0);
    expect(certJournal.read()).toEqual([]);
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(true);
  });

  it("resumes after an interrupted retaining DeleteStack completes and reports a kept certificate with the one command", async () => {
    let interrupt = true;
    const f = await edgeFixture({
      refuseDelete: "ResourceInUseException",
      afterRetainSubmit: () => {
        if (!interrupt) return;
        interrupt = false;
        throw new AwsCallError("cloudformation", "DeleteStack", "Timeout", null, "no answer in 5000 ms");
      },
    });
    const scope = { install, account: ESTATE_ACCOUNT, region, partition: "aws" };
    const names = memoryNamesIo();
    const journal = targetsJournal(names, JOURNAL, scope, "stopped");
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
    f.log.length = 0;
    f.world.attached.clear();
    f.world.tags.clear();

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.r, run2.text).toMatchObject({ state: "removed", removed: REMOVED.slice(1), left: [f.arn] });
    expect(f.log).toEqual(READ_THEN_DELETE.slice(0, 3));
    expect(f.certs.has(f.arn)).toBe(true);
    expect(run2.text).toContain(
      `Certificate ${f.arn} is still there: ACM refused its deletion (ResourceInUseException).`,
    );
    expect(run2.text).toContain(command(f.arn));
    expect(run2.text).not.toContain("Nothing to remove");
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(true);
  });

  it("finishes leftovers after a retaining DeleteStack completed: never says nothing left while the certificate stands, and retries until it is gone", async () => {
    let interrupt = true;
    let refused: string | undefined = "ResourceInUseException";
    const f = await edgeFixture({
      refuseDelete: () => refused,
      afterRetainSubmit: () => {
        if (!interrupt) return;
        interrupt = false;
        throw new AwsCallError("cloudformation", "DeleteStack", "Timeout", null, "no answer in 5000 ms");
      },
    });
    f.e.stacks.delete("wardensec-release");
    const scope = { install, account: ESTATE_ACCOUNT, region, partition: "aws" };
    const names = memoryNamesIo();
    const journal = targetsJournal(names, JOURNAL, scope, "stopped");
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
    // Suppose all remaining stacks also finished deleting, leaving zero standing stacks so Run 2 enters finishLeftovers.
    for (const name of [...f.e.stacks.keys()]) {
      const id = f.e.stackIdOf(name);
      await f.e.aws.call(
        "cloudformation",
        "DeleteStack",
        { StackName: id, ClientRequestToken: removalToken(id, install) },
        z.unknown(),
      );
      journal.record(name, id);
    }
    expect(f.e.stacks.size).toBe(0);
    f.log.length = 0;

    // Run 2 (finishLeftovers): certificate is refused by ACM, so it is reported kept with the command and stays in journal.
    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.text).toContain(`Certificate ${f.arn} goes with ${STACK_NAMES.edge}`);
    expect(run2.r, run2.text).toMatchObject({ state: "removed", left: [f.arn] });
    expect(f.log).toEqual(READ_THEN_DELETE.slice(0, 3));
    expect(run2.text).toContain(
      `Certificate ${f.arn} is still there: ACM refused its deletion (ResourceInUseException).`,
    );
    expect(run2.text).toContain(command(f.arn));
    expect(run2.text).not.toContain("No retained resources were cleared for removal");
    expect(run2.text).not.toContain("Nothing to remove");
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(true);
    f.log.length = 0;

    // Run 3 (finishLeftovers): ResourceInUseException is gone; retries with fresh checks, deletes, and reads back absent.
    refused = undefined;
    const run3 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run3.text).toContain(`Certificate ${f.arn} goes with ${STACK_NAMES.edge}`);
    expect(run3.r, run3.text).toMatchObject({ state: "removed", left: [], retained: [f.arn] });
    expect(f.log).toEqual(READ_THEN_DELETE);
    expect(f.certs.size).toBe(0);

    // Run 4: certificate is gone, so now and only now nothing is left.
    const run4 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run4.r, run4.text).toEqual({ state: "nothing" });
  });

  it.each([
    {
      what: "AccessDenied",
      afterDeleteListResources: (): EdgeRow[] => {
        throw new AwsCallError("cloudformation", "ListStackResources", "AccessDenied", 403);
      },
      refusal: "cloudformation:ListStackResources answered AccessDenied",
    },
    {
      what: "Timeout",
      afterDeleteListResources: (): EdgeRow[] => {
        throw new AwsCallError("cloudformation", "ListStackResources", "Timeout", null, "no answer in 5000 ms");
      },
      refusal: "cloudformation:ListStackResources answered Timeout",
    },
    {
      what: "an empty result",
      afterDeleteListResources: (): EdgeRow[] => [],
      refusal: "cloudformation:ListStackResources returned no Certificate resource",
    },
  ])(
    "stops on the retained-token path when there is no journaled ARN and ListStackResources fails with $what, reporting the certificate and leaving edge incomplete",
    async ({ afterDeleteListResources, refusal }) => {
      const f = await edgeFixture({ finishRetainBeforeDelete: true, afterDeleteListResources });
      const scope = { install, account: ESTATE_ACCOUNT, region, partition: "aws" };
      const names = memoryNamesIo();
      const journal = targetsJournal(names, JOURNAL, scope, "stopped");
      const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, names, onLine: f.onLine });
      expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
      if (r.state !== "stopped") throw new Error("expected stopped");
      expect(r.detail).toContain(refusal);
      expect(r.left).toContain(`${STACK_NAMES.edge}/Certificate`);
      expect(text).toContain(refusal);
      expect(text).toContain(`aws acm list-certificates --region ${region}`);
      expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
      expect(f.certs.has(f.arn)).toBe(true);
    },
  );

  it("uses the journaled certificate ARN on the retained-token path even when ListStackResources omits Certificate", async () => {
    const allRows = edgeRollbackFailed(ESTATE_ACCOUNT, install, region, zone);
    const f = await edgeFixture({
      finishRetainBeforeDelete: true,
      afterDeleteListResources: () => allRows.filter((row) => row.LogicalResourceId !== "Certificate"),
    });
    const scope = { install, account: ESTATE_ACCOUNT, region, partition: "aws" };
    const names = memoryNamesIo();
    certificatesJournal(names, JOURNAL, scope).markPending(f.arn, f.edgeId);
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, names, onLine: f.onLine });
    expect(r, text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(f.log).toEqual(READ_THEN_DELETE);
    expect(f.certs.size).toBe(0);
  });

  it("remembers a kept certificate across a later stack stop on wardensec-hub, retrying and reporting it until it is gone", async () => {
    let refused: string | undefined = "ResourceInUseException";
    let failStack: string | null = STACK_NAMES.hub;
    const f = await edgeFixture({
      refuseDelete: () => refused,
      failStackDelete: (stack) => stack === failStack,
    });
    f.e.stacks.set(STACK_NAMES.hub, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
      resources: {},
    });
    const names = memoryNamesIo();

    // Run 1: certificate is kept (ResourceInUseException), then wardensec-hub stops.
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.hub });
    if (run1.r.state !== "stopped") throw new Error("expected stopped");
    expect(run1.r.left).toContain(STACK_NAMES.hub);
    expect(run1.r.left).toContain(f.arn);
    expect(run1.text).toContain("Run `warden uninstall` again: it continues from what is left.");
    expect(run1.text).toContain(
      `Certificate ${f.arn} is still there: ACM refused its deletion (ResourceInUseException).`,
    );
    expect(run1.text).toContain(command(f.arn));
    f.log.length = 0;

    // Run 2: ResourceInUseException still holds, and wardensec-gate stops -> retries certificate and still reports it.
    failStack = STACK_NAMES.gate;
    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.text).toContain(`Certificate ${f.arn} goes with ${STACK_NAMES.edge}`);
    expect(run2.r, run2.text).toMatchObject({ state: "stopped", at: STACK_NAMES.gate });
    if (run2.r.state !== "stopped") throw new Error("expected stopped");
    expect(f.log).toEqual(READ_THEN_DELETE.slice(0, 3));
    expect(run2.r.left).toContain(f.arn);
    expect(run2.text).toContain(
      `Certificate ${f.arn} is still there: ACM refused its deletion (ResourceInUseException).`,
    );
    expect(run2.text).toContain(command(f.arn));
    f.log.length = 0;

    // Run 3: ResourceInUseException is cleared and remaining stacks delete -> retries certificate, deletes it, reports left: [].
    refused = undefined;
    failStack = null;
    const run3 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run3.text).toContain(`Certificate ${f.arn} goes with ${STACK_NAMES.edge}`);
    expect(run3.r, run3.text).toMatchObject({ state: "removed", left: [] });
    expect(f.log).toEqual(READ_THEN_DELETE);
    expect(f.certs.size).toBe(0);
    expect(run3.text).toContain(`Certificate ${f.arn} is removed: ACM no longer lists it.`);
    expect(run3.text).not.toContain(command(f.arn));
  });

  const scopeOf = () => ({ install, account: ESTATE_ACCOUNT, region, partition: "aws" });
  const interruptOnce = () => {
    let first = true;
    return () => {
      if (!first) return;
      first = false;
      throw new AwsCallError("cloudformation", "DeleteStack", "Timeout", null, "no answer in 5000 ms");
    };
  };
  const CERT_JOURNAL = `${JOURNAL}/${install}/uninstall-stopped-certificates`;
  const EDGE_RECEIPT = `${JOURNAL}/${install}/uninstall-stopped-complete-${STACK_NAMES.edge}`;
  /** A names store whose certificate journal, or edge receipt, refuses writes while the flag holds. */
  function brittleNames(broken: { certJournal?: boolean; edgeReceipt?: boolean }) {
    const names = memoryNamesIo();
    const { rename, writeNew } = names;
    names.rename = (from, to) => {
      if (broken.certJournal && to === CERT_JOURNAL) throw new Error("EIO");
      rename(from, to);
    };
    names.writeNew = (file, text) => {
      if (broken.edgeReceipt && file === EDGE_RECEIPT) throw new Error("EIO");
      writeNew?.(file, text);
    };
    return names;
  }
  const removedLine = (text: string) => text.split("\n").find((l) => l.startsWith("Removed: ")) ?? "";
  /** Every stack but wardensec-edge finished deleting after run 1 too, so the next run finishes leftovers. */
  async function deleteTheRest(f: Awaited<ReturnType<typeof edgeFixture>>, names: ReturnType<typeof memoryNamesIo>) {
    const journal = targetsJournal(names, JOURNAL, scopeOf(), "stopped");
    for (const name of [...f.e.stacks.keys()]) {
      const id = f.e.stackIdOf(name);
      await f.e.aws.call(
        "cloudformation",
        "DeleteStack",
        { StackName: id, ClientRequestToken: removalToken(id, install) },
        z.unknown(),
      );
      journal.record(name, id);
    }
    expect(f.e.stacks.size).toBe(0);
  }
  /** Run 1 stops with wardensec-edge deleted under its retaining token and its certificate still in ACM. */
  async function edgeAwaitingCertificate(
    how: "journaled before the interrupt" | "read on resume",
    o: EdgeOptions = {},
  ) {
    const ctl = { hang: false, listFails: how === "read on resume" };
    const rows = edgeRollbackFailed(ESTATE_ACCOUNT, install, region, zone);
    const f = await edgeFixture({
      ...o,
      hangAcm: (action) => ctl.hang && action === "DescribeCertificate",
      ...(how === "journaled before the interrupt"
        ? { afterRetainSubmit: interruptOnce() }
        : {
            finishRetainBeforeDelete: true,
            afterDeleteListResources: () => {
              if (ctl.listFails)
                throw new AwsCallError("cloudformation", "ListStackResources", "Timeout", null, "no answer in 5000 ms");
              return rows;
            },
          }),
    });
    f.e.stacks.delete("wardensec-release");
    const names = memoryNamesIo();
    const journal = targetsJournal(names, JOURNAL, scopeOf(), "stopped");
    const certJournal = certificatesJournal(names, JOURNAL, scopeOf());
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names, onLine: f.onLine });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
    expect(f.certs.has(f.arn)).toBe(true);
    f.log.length = 0;
    f.world.attached.clear();
    f.world.tags.clear();
    return { f, ctl, names, journal, certJournal };
  }

  it("stops saying the certificate was removed, never that nothing was, when its journal cannot be written after the delete", async () => {
    let refused: string | undefined = "ResourceInUseException";
    let failStack: string | null = STACK_NAMES.hub;
    const f = await edgeFixture({ refuseDelete: () => refused, failStackDelete: (stack) => stack === failStack });
    f.e.stacks.set(STACK_NAMES.hub, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
      resources: {},
    });
    const broken = { certJournal: false };
    const names = brittleNames(broken);
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.hub });
    refused = undefined;
    failStack = null;
    broken.certJournal = true;

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      detail: "the certificate journal could not be written",
    });
    if (run2.r.state !== "stopped") throw new Error("expected stopped");
    expect(f.certs.size).toBe(0);
    expect(run2.text).toContain(`Certificate ${f.arn} is removed: ACM no longer lists it.`);
    expect(removedLine(run2.text)).toContain(f.arn);
    expect(run2.r.left).not.toContain(f.arn);
    expect(run2.r.left).toContain(STACK_NAMES.hub);
    expect(run2.text).not.toContain("No retained resources were removed");
    expect(run2.text).not.toContain("Removed: no stacks or retained resources");
  });

  it("reports the kept certificate and stops when the edge receipt cannot be written on resume", async () => {
    const broken = { edgeReceipt: false };
    const f = await edgeFixture({ refuseDelete: "ResourceInUseException", afterRetainSubmit: interruptOnce() });
    const names = brittleNames(broken);
    const journal = targetsJournal(names, JOURNAL, scopeOf(), "stopped");
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    f.world.attached.clear();
    f.world.tags.clear();
    broken.edgeReceipt = true;

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      detail: `the receipt of ${STACK_NAMES.edge}'s completed deletion could not be written`,
    });
    if (run2.r.state !== "stopped") throw new Error("expected stopped");
    expect(run2.text).toContain(
      `Certificate ${f.arn} is still there: ACM refused its deletion (ResourceInUseException).`,
    );
    expect(run2.text).toContain(command(f.arn));
    expect(run2.r.left).toContain(f.arn);
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
  });

  it("finishing leftovers, stops saying the certificate was removed when its journal cannot be written after the delete", async () => {
    const broken = { certJournal: false };
    const f = await edgeFixture({ afterRetainSubmit: interruptOnce() });
    f.e.stacks.delete("wardensec-release");
    const names = brittleNames(broken);
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    await deleteTheRest(f, names);
    broken.certJournal = true;

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      detail: "The certificate journal could not be written.",
    });
    expect(f.certs.size).toBe(0);
    expect(run2.text).toContain(`Certificate ${f.arn} is removed: ACM no longer lists it.`);
    expect(removedLine(run2.text)).toContain(f.arn);
    expect(run2.text).not.toContain("No retained resources were removed");
    expect(run2.text).not.toContain("snapshot is unavailable");
  });

  it("finishing leftovers, reports the kept certificate and stops when the edge receipt cannot be written", async () => {
    const broken = { edgeReceipt: false };
    const f = await edgeFixture({ refuseDelete: "ResourceInUseException", afterRetainSubmit: interruptOnce() });
    f.e.stacks.delete("wardensec-release");
    const names = brittleNames(broken);
    const journal = targetsJournal(names, JOURNAL, scopeOf(), "stopped");
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    await deleteTheRest(f, names);
    broken.edgeReceipt = true;

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      detail: `The receipt of ${STACK_NAMES.edge}'s completed deletion could not be written.`,
    });
    if (run2.r.state !== "stopped") throw new Error("expected stopped");
    expect(run2.text).toContain(
      `Certificate ${f.arn} is still there: ACM refused its deletion (ResourceInUseException).`,
    );
    expect(run2.text).toContain(command(f.arn));
    expect(run2.r.left).toContain(f.arn);
    expect(run2.text).not.toContain("No retained resources were removed");
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
  });

  it("settles a certificate journaled before an interrupted retaining DeleteStack when the next run's plain DeleteStack completes", async () => {
    let armed = false;
    const f = await edgeFixture({
      status: "DELETE_FAILED",
      rows: (rows) => {
        for (const row of rows) if (row.ResourceStatus === "CREATE_COMPLETE") row.ResourceStatus = "DELETE_COMPLETE";
      },
      beforeRetainSubmit: interruptOnce(),
      // Only the read of the stack's failed resources, by strandedCertificateOnly, fails.
      failEdgeList: () => armed && (new Error().stack ?? "").includes("strandedCertificateOnly"),
      // CloudFormation's plain DeleteStack deletes the certificate with the stack.
      cleanDelete: true,
    });
    const names = memoryNamesIo();
    const journal = targetsJournal(names, JOURNAL, scopeOf(), "stopped");
    const certJournal = certificatesJournal(names, JOURNAL, scopeOf());
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    expect(f.deleteCalls).toEqual([]);
    expect(certJournal.read()).toEqual([{ arn: f.arn, stackId: f.edgeId, state: "pending" }]);
    f.world.attached.clear();
    f.world.tags.clear();
    armed = true;

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run2.text).toContain(
      `${STACK_NAMES.edge}'s failed resources could not be read (cloudformation:ListStackResources answered Throttling); it is deleted without retaining any.`,
    );
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([undefined]);
    expect(run2.r, run2.text).toMatchObject({ state: "removed", removed: REMOVED, left: [] });
    expect(run2.text).toContain(`Certificate ${f.arn}: already absent.`);
    expect(run2.text).not.toContain("pending deletion");
    expect(certJournal.read()).toEqual([]);
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(true);
  });

  it("names a failed read of the edge stack's failed resources in its stop instead of retaining nothing", async () => {
    const f = await edgeFixture({ failEdgeList: () => (new Error().stack ?? "").includes("strandedCertificateOnly") });
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws });
    expect(r, text).toMatchObject({ state: "stopped", at: STACK_NAMES.edge });
    if (r.state !== "stopped") throw new Error("expected stopped");
    expect(r.detail).toContain(`${f.edgeId} is DELETE_FAILED`);
    expect(r.detail).toContain(
      "; its failed resources could not be read (cloudformation:ListStackResources answered Throttling)",
    );
    expect(f.deleteCalls.map((c) => c.RetainResources)).toEqual([undefined]);
    expect(f.certs.has(f.arn)).toBe(true);
  });

  it("refuses a Certificate that ListStackResources reports otherwise than the approved resources when no ARN is journaled", async () => {
    const tampered = `arn:aws:acm:${region}:${ESTATE_ACCOUNT}:certificate/11111111-2222-4333-8444-555555555555`;
    const rows = edgeRollbackFailed(ESTATE_ACCOUNT, install, region, zone).map((row) =>
      row.LogicalResourceId === "Certificate" ? { ...row, PhysicalResourceId: tampered } : row,
    );
    const f = await edgeFixture({ finishRetainBeforeDelete: true, afterDeleteListResources: () => rows });
    f.certs.set(tampered, edgeCertificate(tampered, zone));
    const names = memoryNamesIo();
    const journal = targetsJournal(names, JOURNAL, scopeOf(), "stopped");
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, names, onLine: f.onLine });
    expect(r, text).toMatchObject({
      state: "stopped",
      at: STACK_NAMES.edge,
      detail: `the retained Certificate of ${STACK_NAMES.edge} could not be read (the Certificate resource did not match the approved stack resources)`,
    });
    expect(f.log).not.toContain("acm:DeleteCertificate");
    expect(f.certs.has(tampered)).toBe(true);
    expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
  });

  it.each([
    ["stopped", "journaled before the interrupt"],
    ["stopped", "read on resume"],
    ["leftovers", "journaled before the interrupt"],
    ["leftovers", "read on resume"],
  ] as const)(
    "keeps wardensec-edge incomplete through the %s path (certificate %s) in a resumed run cut off in its certificate's deletion",
    async (path, how) => {
      const { f, ctl, names, journal, certJournal } = await edgeAwaitingCertificate(how);
      if (path === "leftovers") await deleteTheRest(f, names);
      ctl.listFails = false;
      const pending = [{ arn: f.arn, stackId: f.edgeId, state: "pending" }];
      ctl.hang = true;
      void run(f.e, f.world, install, { region, aws: f.aws, names, onLine: f.onLine });
      await f.hung;
      expect(f.log.at(-1)).toBe("acm:DescribeCertificate");
      expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
      expect(certJournal.read()).toEqual(pending);
      expect(f.certs.has(f.arn)).toBe(true);
    },
  );

  it.each(["stopped", "leftovers"] as const)(
    "stops and reports through the %s path when the retained Certificate still cannot be read on resume",
    async (path) => {
      const { f, names, journal } = await edgeAwaitingCertificate("read on resume");
      if (path === "leftovers") await deleteTheRest(f, names);
      const why = "cloudformation:ListStackResources answered Timeout";

      const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, names, onLine: f.onLine });
      expect(r, text).toMatchObject({
        state: "stopped",
        at: STACK_NAMES.edge,
        detail: `the retained Certificate of ${STACK_NAMES.edge} could not be read (${why})`,
      });
      if (r.state !== "stopped") throw new Error("expected stopped");
      expect(r.left).toContain(`${STACK_NAMES.edge}/Certificate`);
      expect(text).toContain(
        `The Certificate of ${STACK_NAMES.edge} could not be read after its retaining delete (${why}).`,
      );
      expect(text).toContain(`aws acm list-certificates --region ${region}`);
      expect(f.log).toEqual([]);
      expect(journal.completed(STACK_NAMES.edge, f.edgeId)).toBe(false);
    },
  );

  it("persists a certificate kept after a sent deletion as left, with its reason and deleteSent, for the next run", async () => {
    let hang = false;
    const f = await edgeFixture({
      refuseReadback: "AccessDeniedException",
      hangAcm: (action) => hang && action === "DescribeCertificate",
    });
    const names = memoryNamesIo();
    const certJournal = certificatesJournal(names, JOURNAL, scopeOf());
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "removed", left: [f.arn] });
    const left = {
      arn: f.arn,
      stackId: f.edgeId,
      state: "left",
      why: "acm:DescribeCertificate answered AccessDeniedException",
      deleteSent: true,
    };
    expect(certJournal.read()).toEqual([left]);

    hang = true;
    f.log.length = 0;
    void run(f.e, f.world, install, { region, aws: f.aws, names });
    await f.hung;
    expect(f.log).toEqual(["acm:DescribeCertificate"]);
    expect(certJournal.read()).toEqual([left]);
  });

  it("keeps deleteSent when a later retry cannot read ACM, and says the deletion was already sent", async () => {
    let describeRefused: string | undefined;
    const f = await edgeFixture({ refuseReadback: "AccessDeniedException", refuseDescribe: () => describeRefused });
    const names = memoryNamesIo();
    const certJournal = certificatesJournal(names, JOURNAL, scopeOf());
    const run1 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(run1.r, run1.text).toMatchObject({ state: "removed", left: [f.arn] });
    describeRefused = "AccessDeniedException";

    const run2 = await run(f.e, f.world, install, { region, aws: f.aws, names });
    const why = "it could not be checked (acm:DescribeCertificate answered AccessDeniedException)";
    expect(run2.r, run2.text).toMatchObject({ state: "removed", left: [f.arn] });
    expect(run2.text).toContain(
      `Certificate ${f.arn}: its deletion was already sent to ACM and could not be read back (${why}).`,
    );
    expect(run2.text).toContain(`aws acm describe-certificate --certificate-arn ${f.arn} --region ${region}`);
    expect(run2.text).not.toContain("is still there");
    expect(certJournal.read()).toEqual([{ arn: f.arn, stackId: f.edgeId, state: "left", why, deleteSent: true }]);
  });

  const ADDRESS_ZONE = "Z0987654321XYZ";
  async function addressWithCertificate(ctl: { refuseCert?: string; throwZone?: unknown; failBase?: boolean }) {
    const f = await edgeFixture({
      refuseDelete: () => ctl.refuseCert,
      failStackDelete: (stack) => ctl.failBase === true && stack === STACK_NAMES.base,
    });
    f.e.stacks.delete("wardensec-release");
    const edge = f.e.stacks.get(STACK_NAMES.edge);
    if (!edge) throw new Error("missing console endpoint stack");
    edge.parameters.ZoneId = ADDRESS_ZONE;
    f.e.stacks.set("wardensec-address", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install, WhereDnsLives: "elsewhere" },
      outputs: {},
      role: DEPLOY,
      resources: { Zone: { type: "AWS::Route53::HostedZone", physical: ADDRESS_ZONE } },
    });
    const w = retainedWorld(f.e, {
      zones: [ADDRESS_ZONE],
      tagged: { [install]: [`arn:aws:route53:::hostedzone/${ADDRESS_ZONE}`] },
    });
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, schema, opts) {
        if (service === "route53") {
          if (action === "DeleteHostedZone" && ctl.throwZone !== undefined) return Promise.reject(ctl.throwZone);
          return w.aws.call(service, action, input, schema, opts);
        }
        return f.aws.call(service, action, input, schema, opts);
      },
    };
    return { f, w, aws, names: memoryNamesIo() };
  }

  it.each(["after DNS withdrawal", "when a later stack delete fails"] as const)(
    "continues removing stacks while DNS waits and reports the zone %s",
    async (scenario) => {
      const failBase = scenario === "when a later stack delete fails";
      const { f, w, aws, names } = await addressWithCertificate({ failBase });
      const state = vi.mocked(delegationWithdrawn);
      const seen: string[] = [];
      state.mockImplementation(() => {
        const baseGone = !f.e.stacks.has(STACK_NAMES.base);
        seen.push(baseGone ? "base removed" : "base still present");
        return Promise.resolve(baseGone ? { state: "withdrawn" } : { state: "still_delegated", ttl: 60 });
      });
      try {
        const result = await run(f.e, f.world, install, { region, aws, world: w, names });
        expect(result.text).toContain(`Waiting for DNS before removing ${ADDRESS_ZONE}.`);
        if (failBase) {
          expect(result.r).toMatchObject({
            state: "stopped",
            at: STACK_NAMES.base,
            left: expect.arrayContaining([ADDRESS_ZONE]),
          });
          expect(removedLine(result.text)).toContain(ADDRESS_ZONE);
          expect(seen).toEqual(["base still present"]);
          expect(w.zones.has(ADDRESS_ZONE)).toBe(true);
          return;
        }
        expect(result.r).toMatchObject({ state: "stopped", left: [ADDRESS_ZONE] });
        expect(f.e.stacks.has(STACK_NAMES.base)).toBe(false);
        expect(seen[0]).toBe("base still present");
        expect(seen.slice(1)).not.toContain("base still present");
        expect(seen.at(-1)).toBe("base removed");
        expect(w.zones.has(ADDRESS_ZONE)).toBe(true);
        const resumed = await run(f.e, f.world, install, {
          region,
          aws,
          world: w,
          names,
          now: ESTATE_NOW + 3 * 86_400_000,
        });
        expect(resumed.r.state, resumed.text).toBe("removed");
        expect(w.zones.has(ADDRESS_ZONE)).toBe(false);
      } finally {
        state.mockResolvedValue({ state: "withdrawn" });
      }
    },
  );

  it("reports a deleted journaled certificate under Removed when an early retained resource fails on the next run", async () => {
    const ctl: { refuseCert?: string; throwZone?: unknown } = {
      refuseCert: "ResourceInUseException",
      throwZone: new AwsCallError("route53", "DeleteHostedZone", "HostedZoneNotEmpty", 400),
    };
    const { f, w, aws, names } = await addressWithCertificate(ctl);
    const run1 = await run(f.e, f.world, install, { region, aws, world: w, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: "wardensec-address" });
    expect(f.certs.has(f.arn)).toBe(true);
    expect(w.zones.has(ADDRESS_ZONE)).toBe(true);

    ctl.refuseCert = undefined;
    const run2 = await run(f.e, f.world, install, { region, aws, world: w, names });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      at: ADDRESS_ZONE,
      removed: [f.arn],
    });
    if (run2.r.state !== "stopped") throw new Error("expected stopped");
    expect(f.certs.size).toBe(0);
    expect(run2.text).toContain(`Certificate ${f.arn} is removed: ACM no longer lists it.`);
    expect(removedLine(run2.text)).toContain(`Removed: ${f.arn}. Still there: ${ADDRESS_ZONE}, `);
    expect(run2.text).not.toContain("Removed: nothing.");
    expect(run2.r.left).not.toContain(f.arn);
    expect(run2.r.left).toContain(ADDRESS_ZONE);
  });

  it("reports a deleted journaled certificate under Removed when an early retained removal throws unexpectedly", async () => {
    const ctl: { refuseCert?: string; throwZone?: unknown } = {
      refuseCert: "ResourceInUseException",
      throwZone: new AwsCallError("route53", "DeleteHostedZone", "HostedZoneNotEmpty", 400),
    };
    const { f, w, aws, names } = await addressWithCertificate(ctl);
    const run1 = await run(f.e, f.world, install, { region, aws, world: w, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: "wardensec-address" });

    ctl.refuseCert = undefined;
    let armed = true;
    const run2 = await run(f.e, f.world, install, {
      region,
      aws,
      world: w,
      names,
      onLine: (line) => {
        if (armed && line.includes("Starting work on retained resource")) {
          armed = false;
          throw new Error("stream error inside removeRows");
        }
      },
    });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      at: ADDRESS_ZONE,
      detail: "A retained resource's removal or its record could not be completed.",
      removed: [f.arn],
    });
    if (run2.r.state !== "stopped") throw new Error("expected stopped");
    expect(f.certs.size).toBe(0);
    expect(run2.text).toContain(`Certificate ${f.arn} is removed: ACM no longer lists it.`);
    expect(removedLine(run2.text)).toContain(`Removed: ${f.arn}. Still there: ${ADDRESS_ZONE}, `);
    expect(run2.text).not.toContain("Removed: nothing.");
  });

  it("threads a deleted journaled certificate into StoppedResult.retained on completion and into Removed when an earlier retained identity is unverified", async () => {
    // 1. Completion on run 2 includes the deleted journaled certificate in StoppedResult.retained.
    let refused: string | undefined = "ResourceInUseException";
    let failCluster = true;
    const f1 = await edgeFixture({
      refuseDelete: () => refused,
      failStackDelete: (stack) => failCluster && stack === "wardensec-cluster",
    });
    f1.e.stacks.delete("wardensec-release");
    const names1 = memoryNamesIo();
    const first = await run(f1.e, f1.world, install, { region, aws: f1.aws, names: names1 });
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: "wardensec-cluster" });
    refused = undefined;
    failCluster = false;
    const second = await run(f1.e, f1.world, install, { region, aws: f1.aws, names: names1 });
    expect(second.r, second.text).toMatchObject({ state: "removed", left: [], retained: [f1.arn] });

    // 2. Unverified earlier retained identity after stack loop reports both removed stacks and the deleted certificate.
    const ctl: { refuseCert?: string; throwZone?: unknown } = {
      refuseCert: "ResourceInUseException",
      throwZone: new AwsCallError("route53", "DeleteHostedZone", "HostedZoneNotEmpty", 400),
    };
    const { f, w, aws, names } = await addressWithCertificate(ctl);
    const run1 = await run(f.e, f.world, install, { region, aws, world: w, names });
    expect(run1.r, run1.text).toMatchObject({ state: "stopped", at: "wardensec-address" });
    ctl.refuseCert = undefined;
    ctl.throwZone = undefined;
    w.tagged.set(install, []);
    const run2 = await run(f.e, f.world, install, { region, aws, world: w, names });
    expect(run2.r, run2.text).toMatchObject({
      state: "stopped",
      detail: "Some original retained identities were unavailable.",
    });
    expect(removedLine(run2.text)).toContain("wardensec-cluster");
    expect(removedLine(run2.text)).toContain(f.arn);
  });

  it("still reports the retained certificate under Still there when reading the certificate journal fails after the retaining DeleteStack", async () => {
    let failCertRead = false;
    const f = await edgeFixture({
      afterRetainSubmit: () => {
        failCertRead = true;
      },
    });
    const names = memoryNamesIo();
    const { read } = names;
    names.read = (file) => {
      if (failCertRead && file === CERT_JOURNAL) throw new Error("EIO");
      return read(file);
    };
    const { r, text } = await run(f.e, f.world, install, { region, aws: f.aws, names });
    expect(r, text).toMatchObject({
      state: "stopped",
      at: STACK_NAMES.edge,
      detail: `${f.edgeId}: deletion completed but its certificate journal could not be read or written`,
    });
    if (r.state !== "stopped") throw new Error("expected stopped");
    expect(r.left).toContain(f.arn);
    const summary = text.split("\n").find((l) => l.startsWith("Removed: ")) ?? "";
    expect(summary).toContain(`Still there: wardensec-cluster, `);
    expect(summary).toContain(f.arn);
    expect(text).toContain(`Certificate ${f.arn} is pending deletion after ${STACK_NAMES.edge}.`);
  });
});

describe("regional audit stacks from the hub's RegionalAuditRegions", () => {
  const install = "abcd2345";
  const region = "us-east-1";

  async function hubWithAuditRegions(regions: string) {
    const { e, world } = await stoppedAfterA02();
    e.home(region);
    e.stacks.set(STACK_NAMES.hub, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install, RegionalAuditRegions: regions },
      outputs: {},
      role: DEPLOY,
      resources: {},
    });
    return { e, world };
  }

  function regionalEstate(targetRegion: string) {
    const re = bootstrapEstate();
    re.home(targetRegion);
    return re;
  }

  it("L1 refuses a review record that fills immediately after the old final membership read", async () => {
    const target = "ap-northeast-3";
    const stack = `wardensec-member-audit-${target}`;
    const { e, world } = await hubWithAuditRegions(target);
    const ap = regionalEstate(target);
    ap.stacks.set(stack, {
      status: "REVIEW_IN_PROGRESS",
      parameters: { InstallId: install },
      outputs: {},
      resources: {},
    });
    let submitting = false;
    let injected = false;
    const regional: StoppedDeps["aws"] = {
      async call(service, action, input, schema, options) {
        const answer = await ap.aws.call(service, action, input, schema, options);
        if (submitting && !injected && action === "ListStackResources") {
          injected = true;
          const record = ap.stacks.get(stack);
          if (!record) throw new Error("missing review fixture");
          record.status = "CREATE_COMPLETE";
          record.resources = { Added: { type: "AWS::Events::Rule", physical: "new-writer" } };
        }
        return answer;
      },
    };
    const result = await run(e, world, install, {
      region,
      regionalAws: () => regional,
      onLine: (line) => {
        if (line === `Waiting for AWS to finish deletion of ${stack}.`) submitting = true;
      },
    });
    expect(injected).toBe(true);
    expect(result.r.state, result.text).toBe("stopped");
    expect(ap.stacks.has(stack)).toBe(true);
    expect(ap.aws.calls.some((call) => call.action === "DeleteStack")).toBe(false);
  });

  it.each([
    "before proposals",
    "during proposals",
    "before recheck",
    "Q1 resource page two",
    "Q1 proposal page two",
    "Q1 between lists",
    "Q2 partial deletion",
    "S1 denial on continuation",
    "S1 throttling on continuation",
    "S1 malformed continuation",
    "S1 denial on first page",
    "Q2 unknown outcome",
    "Q2 running at the bound",
    "at submission",
    "denied",
    "empty",
  ] as const)("L1 guards the empty-record sequence (%s)", async (stage) => {
    const target = "ap-northeast-3";
    const stack = `wardensec-member-audit-${target}`;
    const { e, world } = await hubWithAuditRegions(target);
    const ap = regionalEstate(target);
    const id = ap.stackIdOf(stack);
    const proposal = `arn:aws:cloudformation:${target}:${ESTATE_ACCOUNT}:changeSet/review/00000000-0000-0000-0000-000000000002`;
    ap.stacks.set(stack, {
      status: "REVIEW_IN_PROGRESS",
      parameters: { InstallId: install },
      outputs: {},
      resources: {},
    });
    const addResource = () => {
      const row = ap.stacks.get(stack);
      if (!row) throw new Error("missing review fixture");
      row.status = "CREATE_COMPLETE";
      row.resources = { Added: { type: "AWS::Events::Rule", physical: "new-writer" } };
    };
    const calls: string[] = [];
    let proposed = true;
    let token: string | undefined;
    let finalProposalRead = false;
    const auditPending = stage === "Q2 running at the bound";
    const partialAudit = stage.startsWith("S1 ");
    let continuationReads = 0;
    const auditFailure =
      partialAudit || stage === "Q2 partial deletion" || stage === "Q2 unknown outcome" || auditPending;
    const leaveReview = () => {
      const row = ap.stacks.get(stack);
      if (!row) throw new Error("missing review fixture");
      row.status = "CREATE_IN_PROGRESS";
    };
    const regional: StoppedDeps["aws"] = {
      async call(service, action, input, schema, options) {
        calls.push(action);
        if (action === "ListChangeSets" && stage === "before proposals") {
          const onSecondPage = input.NextToken === "page-two";
          return schema.parse({
            Summaries: [
              {
                StackId: id,
                ChangeSetId: onSecondPage ? proposal.replace("/review/", "/later/") : proposal,
                ExecutionStatus: onSecondPage ? "EXECUTE_COMPLETE" : "AVAILABLE",
              },
            ],
            ...(onSecondPage ? {} : { NextToken: "page-two" }),
          });
        }
        if (action === "ListChangeSets" && !proposed) {
          finalProposalRead = true;
          if (stage === "Q1 proposal page two") {
            if (input.NextToken === undefined) return schema.parse({ Summaries: [], NextToken: "page-two" });
            leaveReview();
          }
          return schema.parse({ Summaries: [] });
        }
        if (action === "ListStackResources" && finalProposalRead) {
          if (stage === "Q1 resource page two") {
            if (input.NextToken === undefined)
              return schema.parse({ StackResourceSummaries: [], NextToken: "page-two" });
            leaveReview();
          }
          if (stage === "Q1 between lists") leaveReview();
          return schema.parse({ StackResourceSummaries: [] });
        }
        if (action === "ListChangeSets")
          return schema.parse({
            Summaries: proposed
              ? [
                  {
                    StackId: id,
                    ChangeSetId: proposal,
                    ExecutionStatus: "AVAILABLE",
                  },
                ]
              : [],
          });
        if (action === "DeleteChangeSet") {
          expect(input).toEqual({ ChangeSetName: proposal, StackName: id });
          if (stage === "denied") throw new AwsCallError(service, action, "AccessDenied", 403);
          proposed = false;
          if (stage === "during proposals") addResource();
          return schema.parse({});
        }
        if (
          action === "DescribeStacks" &&
          !proposed &&
          stage === "before recheck" &&
          ap.stacks.get(stack)?.status === "REVIEW_IN_PROGRESS"
        )
          addResource();
        if (action === "DeleteStack") {
          token = String(input.ClientRequestToken);
          if (stage === "at submission") addResource();
          if (auditFailure) {
            const row = ap.stacks.get(stack);
            if (!row) throw new Error("missing review fixture");
            row.status = auditPending ? "DELETE_IN_PROGRESS" : "DELETE_FAILED";
            if (auditPending) row.deleting = Number.MAX_SAFE_INTEGER;
            if (stage === "Q2 unknown outcome") throw new AwsCallError(service, action, "RequestTimeout", 408);
            return schema.parse({});
          }
        }
        const response = await ap.aws.call(service, action, input, schema, options);
        if (action === "DescribeStackEvents" && token && auditFailure) {
          const event = { StackId: id, ResourceType: "AWS::Events::Rule", ClientRequestToken: token };
          if (partialAudit) {
            if (stage === "S1 denial on first page" || input.NextToken) {
              if (input.NextToken) continuationReads++;
              if (stage === "S1 malformed continuation") return schema.parse({ StackEvents: "invalid" });
              if (stage === "S1 throttling on continuation") throw new AwsCallError(service, action, "Throttling", 429);
              throw new AwsCallError(service, action, "AccessDenied", 403);
            }
            const child = {
              ...event,
              LogicalResourceId: "Added",
              PhysicalResourceId: "new-writer",
              ResourceStatus: "DELETE_COMPLETE",
            };
            return schema.parse({
              NextToken: "event-page-two",
              StackEvents: [
                child,
                {
                  ...child,
                  LogicalResourceId: "OtherToken",
                  PhysicalResourceId: "foreign-token",
                  ClientRequestToken: "other-request",
                },
                {
                  ...child,
                  LogicalResourceId: "OtherStack",
                  PhysicalResourceId: "foreign-stack",
                  StackId: e.stackIdOf(STACK_NAMES.cluster),
                },
              ],
            });
          }
          return schema.parse({
            StackEvents: [
              {
                ...event,
                LogicalResourceId: stack,
                ResourceType: "AWS::CloudFormation::Stack",
                ResourceStatus: auditPending ? "DELETE_IN_PROGRESS" : "DELETE_FAILED",
              },
              {
                ...event,
                LogicalResourceId: "Failed",
                PhysicalResourceId: "blocked-writer",
                ResourceStatus: "DELETE_FAILED",
                ResourceStatusReason: "fixture denial",
              },
              {
                ...event,
                LogicalResourceId: "Added",
                PhysicalResourceId: "new-writer",
                ResourceStatus: "DELETE_COMPLETE",
              },
              {
                ...event,
                LogicalResourceId: "Kept",
                PhysicalResourceId: "kept-writer",
                ResourceStatus: "DELETE_SKIPPED",
              },
              {
                ...event,
                LogicalResourceId: "Added",
                PhysicalResourceId: "new-writer",
                ResourceStatus: "DELETE_IN_PROGRESS",
              },
            ],
          });
        }
        if (action === "DescribeStackEvents" && token && stage === "at submission") {
          const answer = response as { StackEvents: unknown[] };
          return schema.parse({
            StackEvents: [
              ...answer.StackEvents,
              {
                StackId: id,
                LogicalResourceId: "Added",
                ResourceType: "AWS::Events::Rule",
                PhysicalResourceId: "new-writer",
                ResourceStatus: "DELETE_COMPLETE",
                ClientRequestToken: token,
              },
            ],
          });
        }
        return response;
      },
    };
    const files = memoryNamesIo();
    const names = {
      ...files,
      read(path: string) {
        calls.push("journal read");
        return files.read(path);
      },
      mkdir(path: string) {
        calls.push("directory write");
        files.mkdir(path);
      },
      dirs(path: string) {
        calls.push("directory read");
        return files.dirs(path);
      },
      write(path: string, text: string) {
        calls.push("journal write");
        files.write(path, text);
      },
      writeNew(path: string, text: string) {
        calls.push("journal write");
        files.writeNew?.(path, text);
      },
      rename(from: string, to: string) {
        calls.push("journal rename");
        files.rename(from, to);
      },
    };
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, schema, options) {
        calls.push(`home:${action}`);
        return e.aws.call(service, action, input, schema, options);
      },
    };
    const options = {
      region,
      names,
      ...(partialAudit
        ? { recoveringSession: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/ReviewOperator/session` }
        : {}),
      aws,
      regionalAws: () => regional,
      onLine: () => {
        calls.push("display");
      },
      atPrompt: () => {
        calls.push("prompt");
      },
      sleep: () => {
        calls.push("sleep");
        return Promise.resolve();
      },
    };
    const result = await run(e, world, install, options);
    if (partialAudit) {
      expect(result.r.state, result.text).toBe("stopped");
      const firstPageDenied = stage === "S1 denial on first page";
      const cause =
        stage === "S1 malformed continuation"
          ? "MalformedPage"
          : stage === "S1 throttling on continuation"
            ? "Throttling"
            : "AccessDenied";
      const command = `aws cloudformation describe-stack-events --stack-name ${id} --region ${target}`;
      const receipt =
        [...names.files].find(([path]) => path.endsWith(firstPageDenied ? "-review-observation" : "-review-fault"))?.[1]
          .text ?? "";
      for (const report of [result.text, receipt]) {
        if (firstPageDenied) expect(report).not.toContain("new-writer: removed");
        else expect(report).toContain("new-writer: removed");
        expect(report).not.toMatch(/foreign-token: removed|foreign-stack: removed/);
        expect(report).toContain("the events list could not be read to its end");
        expect(report).toContain("More resources may have been touched than are listed");
        expect(report).toContain(cause);
        expect(report).toContain(command);
        if (cause === "AccessDenied") {
          expect(report).toContain("cloudformation:DescribeStackEvents");
          expect(report).toContain("ReviewOperator");
        }
      }
      expect(continuationReads).toBe(firstPageDenied ? 0 : cause === "Throttling" ? 5 : 1);
    } else if (auditFailure) {
      expect(result.r.state, result.text).toBe("stopped");
      expect(result.text).toContain("Added (AWS::Events::Rule) new-writer: removed");
      expect(result.text).toContain("Failed (AWS::Events::Rule) blocked-writer: failed");
      expect(result.text).toContain("Kept (AWS::Events::Rule) kept-writer: kept");
      expect(result.text).not.toContain("new-writer: in progress");
      expect(
        [...names.files.values()].some(
          ({ text }) => text.includes("new-writer: removed") && text.includes("blocked-writer: failed"),
        ),
      ).toBe(true);
    } else if (stage === "empty" || stage === "at submission") {
      expect(calls[calls.indexOf("DeleteStack") - 1]).toBe("DescribeStacks");
      expect(ap.stacks.has(stack)).toBe(false);
      if (stage === "empty") {
        expect(result.r.state, result.text).toBe("removed");
        expect(result.beforeAsk).toContain("an empty stack record and its unexecuted proposals");
      } else {
        expect(result.r.state, result.text).toBe("stopped");
        expect(result.text).toContain("was not empty when it was deleted");
        expect(result.text).toContain("Added (AWS::Events::Rule) new-writer");
        expect([...names.files.values()].some(({ text }) => text.includes("was not empty when it was deleted"))).toBe(
          true,
        );
        const resumed = await run(e, world, install, options);
        expect(resumed.r.state).not.toBe("removed");
        expect(resumed.text).toContain("was not empty when it was deleted");
      }
    } else {
      expect(calls).not.toContain("DeleteStack");
      if (stage === "before proposals") expect(calls).not.toContain("DeleteChangeSet");
      expect(ap.stacks.has(stack)).toBe(true);
      if (stage === "denied") {
        expect(result.r.state, result.text).toBe("removed");
        expect(result.text).toContain("DeleteChangeSet did not remove");
        expect(result.text).toContain("AccessDenied");
      } else expect(result.r.state, result.text).toBe("stopped");
    }
  });

  it("L2 pins the merged journal bytes across a retry", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    const write = names.write;
    const attempts: string[] = [];
    names.write = (path, bytes) => {
      if (/\/uninstall-names(?:\.[0-9a-f-]+)?\.tmp$/.test(path)) {
        attempts.push(bytes);
        if (attempts.length === 1) {
          write(
            `${JOURNAL}/${install}/uninstall-names`,
            bytes.replace("\nend\n", "\nkeep keeper_decides AWS::EKS::Addon PodIdentityAgent\nend\n"),
          );
          throw Object.assign(new Error("retry fixture"), { code: "EAGAIN" });
        }
      }
      write(path, bytes);
    };
    const result = await run(e, world, install, { region, names });
    expect(result.r.state, result.text).toBe("removed");
    expect(attempts.length).toBeGreaterThan(1);
    expect(attempts[1]).toBe(attempts[0]);
  });

  it("L2 names permanent journal denial after one attempt", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    const write = names.write;
    let attempts = 0;
    names.write = (path, bytes) => {
      if (/\/uninstall-names(?:\.[0-9a-f-]+)?\.tmp$/.test(path)) {
        attempts++;
        throw Object.assign(new Error("denial fixture"), { code: "EACCES" });
      }
      write(path, bytes);
    };
    const result = await run(e, world, install, { region, names });
    expect(attempts).toBe(1);
    expect(result.text).toContain("EACCES");
  });

  it("L3 records an exception found after the first approval", async () => {
    const target = "ap-northeast-3";
    const audit = `wardensec-member-audit-${target}`;
    const { e, world } = await hubWithAuditRegions(target);
    const ap = regionalEstate(target);
    const names = memoryNamesIo();
    const write = names.write;
    names.write = (path, bytes) => {
      if (/\/uninstall-names(?:\.[0-9a-f-]+)?\.tmp$/.test(path))
        throw Object.assign(new Error("fixture"), { code: "EROFS" });
      write(path, bytes);
    };
    const options = { region, names, regionalAws: () => ap.aws };
    expect((await run(e, world, install, options)).r.state).toBe("unconfirmed");
    const approval = `${JOURNAL}/${install}/uninstall-stopped-approval`;
    const original = names.read(approval);
    expect(original).not.toBeNull();
    names.write = write;
    ap.stacks.set(audit, { status: "REVIEW_IN_PROGRESS", parameters: {}, outputs: {}, resources: {} });
    const second = await run(e, world, install, options);
    expect(second.r.state, second.text).toBe("removed");
    expect(second.text).toContain("found after approval, left in place");
    expect(names.read(approval)).toEqual(original);
    e.stacks.clear();
    const third = await run(e, world, install, options);
    expect(third.text).toContain("found after approval, left in place");
    expect(third.text).toContain(ap.stackIdOf(audit));
  });

  it("Q5 resumes only rows whose complete journal identity is still pending", async () => {
    const { e, world } = await stoppedAfterA02();
    const stackId = e.stackIdOf(STACK_NAMES.cluster);
    const source = { stackId, logical: "PodIdentityAgent" };
    const addon = {
      verb: "keep",
      kind: "AWS::EKS::Addon",
      name: "PodIdentityAgent",
      reason: "keeper_decides",
      source,
    } as const;
    const profile = { ...addon, kind: "AWS::Signer::SigningProfile", reason: "canceled_signing_profile" } as const;
    const log = { verb: "remove", kind: "AWS::Logs::LogGroup", name: LOG_GROUP, source } as const;
    const otherLog = { ...log, source: { ...source, logical: "LedgerLogGroup" } };
    const skip = new Set([
      JSON.stringify([addon.kind, addon.name, source.stackId, source.logical]),
      JSON.stringify([log.kind, log.name, source.stackId, source.logical]),
    ]);
    const deps: StoppedDeps = {
      account: ESTATE_ACCOUNT,
      region: REGION,
      aws: e.aws,
      regionalAws: () => null,
      window: world.port(),
      release: null,
      fold: () => Promise.resolve({ unread: NO_GENESIS }),
      credentials: () => Promise.resolve(CREDS),
      ask: () => Promise.resolve(""),
      print: () => undefined,
      sleep: () => Promise.resolve(),
    };
    const ops: RetainedOps = {
      liveIdentity: () => Promise.resolve(null),
      approveIdentity: () => Promise.resolve(undefined),
      emptyBucket: () => Promise.resolve("absent"),
      protectionOff: () => Promise.resolve("absent"),
      removeRetained: () => Promise.resolve("absent"),
    };
    const result = await verifyRows(
      deps,
      {
        account: ESTATE_ACCOUNT,
        region: REGION,
        install,
        read: "",
        rows: [addon, profile, log, otherLog],
      },
      skip,
      ops,
      new Map(),
      [],
      new Map(),
    );
    expect(result.kept.map(({ kind }) => kind)).toEqual([profile.kind]);
    expect(result.pending.map(({ source }) => source)).toEqual([otherLog.source]);
    expect(
      new Set([
        nameProof(addon),
        nameProof(profile),
        nameProof({ ...addon, source: otherLog.source }),
        nameProof({ ...addon, source: { ...source, stackId: e.stackIdOf(STACK_NAMES.base) } }),
      ]).size,
    ).toBe(4);
  });

  it.each([
    ["AWS::Example::Retained", "retained-after-approval", "the journal does not support this identity"],
    ["AWS::EKS::Addon", "demo|eks-pod-identity-agent", "this resource was absent from the original approval"],
  ])("Q4 records a late %s resource even when fresh approval is required", async (kind, physical, reason) => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    const write = names.write;
    names.write = (path, bytes) => {
      if (/\/uninstall-names(?:\.[0-9a-f-]+)?\.tmp$/.test(path))
        throw Object.assign(new Error("fixture"), { code: "EROFS" });
      write(path, bytes);
    };
    const options = { region, names };
    expect((await run(e, world, install, options)).r.state).toBe("unconfirmed");
    const approval = `${JOURNAL}/${install}/uninstall-stopped-approval`;
    const original = names.read(approval);
    names.write = write;
    const cluster = e.stacks.get(STACK_NAMES.cluster);
    if (!cluster) throw new Error("missing cluster");
    cluster.resources = {
      ...cluster.resources,
      PodIdentityAgent: { type: kind, physical },
    };
    const result = await run(e, world, install, options);
    expect(result.r.state, result.text).toBe("unconfirmed");
    expect(result.text).toContain("A fresh uninstall approval is needed.");
    expect(
      result.text
        .split("\n")
        .some(
          (line) =>
            line.includes(physical) && line.includes(reason) && line.includes("found after approval, left in place"),
        ),
    ).toBe(true);
    expect(names.read(approval)).toBe(original);
    expect(
      [...names.files].some(
        ([path, entry]) => path.includes("uninstall-stopped-approval-left/") && entry.text.includes(physical),
      ),
    ).toBe(true);
  });

  it("L4 keeps two different resource identities with the same physical ID separate", async () => {
    const { e, world } = await stoppedAfterA02();
    const cluster = e.stacks.get(STACK_NAMES.cluster);
    if (!cluster) throw new Error("missing cluster fixture");
    const physical = `arn:aws:iam::${ESTATE_ACCOUNT}:oidc-provider/oidc.eks.example/id/READBACK`;
    cluster.resources = {
      OidcProvider: { type: "AWS::IAM::OIDCProvider", physical },
      PodIdentityAgent: { type: "AWS::Unknown::Addon", physical },
    };
    const names = memoryNamesIo();
    const options = { region, names };
    const first = await run(e, world, install, options);
    expect(first.r.state, first.text).toBe("removed");
    expect(first.beforeAsk).toContain("cluster sign-in provider");
    expect(first.beforeAsk).toContain("PodIdentityAgent (AWS::Unknown::Addon)");
    expect(readNames(names, JOURNAL, install, { account: ESTATE_ACCOUNT, region, stopped: true })).toMatchObject({
      state: "read",
      record: {
        rows: expect.arrayContaining([
          expect.objectContaining({
            kind: "AWS::IAM::OIDCProvider",
            name: physical,
            source: { stackId: e.stackIdOf(STACK_NAMES.cluster), logical: "OidcProvider" },
          }),
        ]),
      },
    });
    const resumed = await run(e, world, install, options);
    expect(resumed.text).toContain("cluster sign-in provider");
    expect(resumed.text).toContain("PodIdentityAgent (AWS::Unknown::Addon)");
  });

  it("L5 names the failed Regional DescribeStacks read", async () => {
    const target = "ap-northeast-3";
    const audit = `wardensec-member-audit-${target}`;
    const { e, world } = await hubWithAuditRegions(target);
    const ap = regionalEstate(target);
    ap.stacks.set(audit, {
      status: "REVIEW_IN_PROGRESS",
      parameters: { InstallId: install },
      outputs: {},
      resources: {},
    });
    let reads = 0;
    const regional: StoppedDeps["aws"] = {
      call(service, action, input, schema, options) {
        if (action === "DescribeStacks" && input.StackName === audit && ++reads > 1)
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return ap.aws.call(service, action, input, schema, options);
      },
    };
    const result = await run(e, world, install, { region, regionalAws: () => regional });
    expect(result.r.state, result.text).toBe("unconfirmed");
    expect(result.text).toContain(`cloudformation:DescribeStacks on ${audit} (in ${target}) answered AccessDenied`);
    expect(result.text).toContain("`warden uninstall`");
    expect(result.text).not.toContain("When the install service can answer again");
  });

  it("L5 reports the resumed journal scope and what this attempt removed", async () => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    expect((await run(e, world, install, { region, names })).r.state).toBe("removed");
    const resumed = await run(e, world, install, { region, names });
    expect(resumed.text).toContain(`install ${install} in account ${ESTATE_ACCOUNT}, Region ${region}`);
    expect(resumed.text).toContain("This attempt removed nothing.");
  });

  it("leaves the unrecordable retained resource and removes the rest", async () => {
    const { e, world } = await stoppedAfterA02();
    const cluster = e.stacks.get(STACK_NAMES.cluster);
    if (!cluster) throw new Error("missing cluster stack");
    const physical = "demo|eks-pod-identity-agent";
    cluster.resources = { PodIdentityAgent: { type: "AWS::Unknown::Addon", physical } };
    const names = memoryNamesIo();
    const result = await run(e, world, install, { region, names });
    expect(result.r, result.text).toMatchObject({ state: "removed", left: [physical] });
    expect(e.stacks.size).toBe(0);
    expect(result.beforeAsk).toContain("Will be left in place");
    expect(result.text).toContain("Left in place");
    expect(result.text).toContain(`wardensec-cluster PodIdentityAgent (AWS::Unknown::Addon) ${physical}`);
    const inspection = result.text.split("\n").find((line) => line.includes("Inspect"));
    expect(inspection).toBeDefined();
    expect(inspection).not.toContain("--stack-name");
    expect(inspection).toContain(physical);
    expect(inspection).toContain(region);
    expect(result.text).not.toContain("journal is unavailable");
    expect(names.read(`${JOURNAL}/${install}/uninstall-stopped-approval`)).toContain(physical);
  });

  it.each([
    { operation: "read", failures: 2 },
    { operation: "write", failures: 2 },
    { operation: "read", failures: 5 },
    { operation: "write", failures: 5 },
  ] as const)("retries the journal $operation after $failures throttles", async ({ operation, failures }) => {
    const { e, world } = await stoppedAfterA02();
    const names = memoryNamesIo();
    const read = names.read;
    const write = names.write;
    let throttled = 0;
    const throttle = () => {
      if (throttled >= failures) return;
      throttled++;
      throw new AwsCallError("s3", "GetObject", "Throttling", 429);
    };
    names.read = (path) => {
      if (operation === "read" && path.endsWith("/uninstall-names")) throttle();
      return read(path);
    };
    names.write = (path, text) => {
      if (operation === "write" && /\/uninstall-names(?:\.[0-9a-f-]+)?\.tmp$/.test(path)) throttle();
      write(path, text);
    };
    const result = await run(e, world, install, { region, names });
    expect(throttled).toBe(failures);
    const stops = result.text.match(/the retained-resource journal is unavailable/g) ?? [];
    if (failures === 2) {
      expect(result.r.state, result.text).toBe("removed");
      expect(stops).toEqual([]);
    } else {
      expect(result.r.state, result.text).toBe("unconfirmed");
      expect(stops).toHaveLength(1);
      expect(e.aws.calls.some((call) => call.action === "DeleteStack")).toBe(false);
    }
  });

  it.each([
    { owned: true, resources: false, code: "", status: 0, why: "" },
    { owned: false, resources: false, code: "", status: 0, why: "" },
    { owned: true, resources: true, code: "", status: 0, why: "contains resources" },
    { owned: true, resources: false, code: "AccessDenied", status: 403, why: "resource list could not be read" },
    { owned: true, resources: false, code: "Throttling", status: 429, why: "resource list could not be read" },
    { owned: true, resources: false, code: "ServiceUnavailable", status: 503, why: "resource list could not be read" },
    { owned: true, resources: false, code: "RequestTimeout", status: 408, why: "resource list could not be read" },
  ])("handles Regional review records ($why $code)", async ({ owned, resources, code, status, why }) => {
    const targetRegion = "ap-northeast-3";
    const audit = `wardensec-member-audit-${targetRegion}`;
    const { e, world } = await hubWithAuditRegions(targetRegion);
    const ap = regionalEstate(targetRegion);
    ap.stacks.set(audit, {
      status: "REVIEW_IN_PROGRESS",
      parameters: {},
      tags: owned ? { "wardensec:install": install } : {},
      outputs: {},
      resources: resources ? { TrailForwarder: { type: "AWS::Events::Rule", physical: "wardensec-trail" } } : {},
    });
    let attempts = 0;
    const regionalAws: StoppedDeps["aws"] = {
      call(service, action, input, schema, options) {
        if (code && action === "ListStackResources") {
          attempts++;
          return Promise.reject(new AwsCallError(service, action, code, status));
        }
        return ap.aws.call(service, action, input, schema, options);
      },
    };
    const result = await run(e, world, install, { region, regionalAws: () => regionalAws });
    if (why) {
      expect(result.r.state, result.text).toBe("unconfirmed");
      expect(result.text).toContain(audit);
      expect(result.text).toContain(why);
      if (code) {
        expect(result.text).toContain(code);
        expect(attempts).toBe(status === 403 ? 1 : 5);
      }
      expect([...ap.aws.calls, ...e.aws.calls].some((call) => call.action === "DeleteStack")).toBe(false);
      return;
    }
    if (!owned) {
      const id = ap.stackIdOf(audit);
      expect(result.r, result.text).toMatchObject({ state: "removed", left: [id] });
      expect(result.beforeAsk).toContain("Will be left in place");
      expect(result.text).toContain("not proven to be this install's");
      expect(result.text).toContain(`aws cloudformation delete-stack --stack-name ${id} --region ${targetRegion}`);
      expect(ap.stacks.has(audit)).toBe(true);
      expect(e.stacks.size).toBe(0);
      return;
    }
    expect(result.r, result.text).toMatchObject({ state: "removed", removed: expect.arrayContaining([audit]) });
    expect(result.beforeAsk).toContain("an empty stack record");
    expect(ap.stacks.has(audit)).toBe(false);
  });

  it("proceeds when every regional audit stack listed on the hub is absent in its Region", async () => {
    const { e, world } = await hubWithAuditRegions("ap-northeast-1,eu-west-1");
    const ap = regionalEstate("ap-northeast-1");
    const eu = regionalEstate("eu-west-1");
    const { r, text } = await run(e, world, install, {
      region,
      regionalAws: (reg) => (reg === "ap-northeast-1" ? ap.aws : reg === "eu-west-1" ? eu.aws : null),
    });
    expect(r, text).toMatchObject({ state: "removed", left: [] });
    expect(
      ap.aws.calls.some(
        (c) => c.action === "DescribeStacks" && c.input.StackName === "wardensec-member-audit-ap-northeast-1",
      ),
    ).toBe(true);
    expect(
      eu.aws.calls.some(
        (c) => c.action === "DescribeStacks" && c.input.StackName === "wardensec-member-audit-eu-west-1",
      ),
    ).toBe(true);
    expect(
      e.aws.calls.some(
        (c) => c.action === "DescribeStacks" && String(c.input.StackName ?? "").startsWith("wardensec-member-audit-"),
      ),
    ).toBe(false);
    expect(e.stacks.size).toBe(0);
  });

  it("freezes and removes a present regional audit stack in its own Region before the hub, while skipping absent ones", async () => {
    const { e, world } = await hubWithAuditRegions("ap-northeast-1,eu-west-1");
    const ap = regionalEstate("ap-northeast-1");
    const eu = regionalEstate("eu-west-1");
    const auditStack = "wardensec-member-audit-eu-west-1";
    eu.stacks.set(auditStack, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
      resources: { TrailForwarder: { type: "AWS::Events::Rule", physical: "wardensec-trail" } },
    });
    const ruleCalls: { host: string; target: string }[] = [];
    const transport: NonNullable<StoppedDeps["transport"]> = (req) => {
      const host = req.host;
      const target = String(req.headers["x-amz-target"] ?? "");
      ruleCalls.push({ host, target });
      if (target === "AWSEvents.DescribeRule")
        return Promise.resolve(
          jsonAnswer({
            Name: "wardensec-trail",
            Arn: `arn:aws:events:eu-west-1:${ESTATE_ACCOUNT}:rule/wardensec-trail`,
            State: "DISABLED",
          }),
        );
      if (target === "AWSEvents.ListTargetsByRule") return Promise.resolve(jsonAnswer({ Targets: [] }));
      throw new Error(`unexpected transport call ${host} ${target}`);
    };
    const { r, text, beforeAsk } = await run(e, world, install, {
      region,
      transport,
      regionalAws: (reg) => (reg === "ap-northeast-1" ? ap.aws : reg === "eu-west-1" ? eu.aws : null),
    });
    expect(r, text).toMatchObject({ state: "removed", left: [] });
    if (r.state !== "removed") throw new Error("expected removed");
    expect(r.removed[0]).toBe(auditStack);
    expect(r.removed.indexOf(auditStack)).toBeLessThan(r.removed.indexOf(STACK_NAMES.hub));
    expect(beforeAsk).toContain(`${auditStack} (in eu-west-1)`);
    expect(beforeAsk.indexOf(`${auditStack} (in eu-west-1)`)).toBeLessThan(beforeAsk.indexOf(STACK_NAMES.hub));
    expect(ruleCalls).toEqual(
      expect.arrayContaining([
        { host: "events.eu-west-1.amazonaws.com", target: "AWSEvents.DescribeRule" },
        { host: "events.eu-west-1.amazonaws.com", target: "AWSEvents.ListTargetsByRule" },
      ]),
    );
    expect(eu.aws.calls.some((c) => c.action === "DeleteStack" && String(c.input.StackName).includes(auditStack))).toBe(
      true,
    );
    expect(e.aws.calls.some((c) => c.action === "DeleteStack" && String(c.input.StackName).includes(auditStack))).toBe(
      false,
    );
    expect(eu.stacks.size).toBe(0);
    expect(e.stacks.size).toBe(0);
  });

  it("stops when a present regional audit stack has an active writer rule", async () => {
    const { e, world } = await hubWithAuditRegions("eu-west-1");
    const eu = regionalEstate("eu-west-1");
    const auditStack = "wardensec-member-audit-eu-west-1";
    eu.stacks.set(auditStack, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
      resources: { TrailForwarder: { type: "AWS::Events::Rule", physical: "wardensec-trail" } },
    });
    const transport: NonNullable<StoppedDeps["transport"]> = (req) => {
      const target = String(req.headers["x-amz-target"] ?? "");
      if (target === "AWSEvents.DescribeRule")
        return Promise.resolve(
          jsonAnswer({
            Name: "wardensec-trail",
            Arn: `arn:aws:events:eu-west-1:${ESTATE_ACCOUNT}:rule/wardensec-trail`,
            State: "ENABLED",
          }),
        );
      if (target === "AWSEvents.ListTargetsByRule") return Promise.resolve(jsonAnswer({ Targets: [] }));
      throw new Error(`unexpected transport call ${target}`);
    };
    const { r, text } = await run(e, world, install, {
      region,
      transport,
      regionalAws: (reg) => (reg === "eu-west-1" ? eu.aws : null),
    });
    expect(r, text).toMatchObject({ state: "stopped", removed: [] });
    expect(text).toContain("wardensec-trail");
    expect(eu.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });

  it("stops naming the stack and Region without blaming the install service when a regional audit stack is unreadable", async () => {
    const { e, world } = await hubWithAuditRegions("ap-northeast-1,eu-west-1");
    const eu = regionalEstate("eu-west-1");
    const unreadableAp: StoppedDeps["aws"] = {
      call(service, action) {
        return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
      },
    };
    const { r, text } = await run(e, world, install, {
      region,
      regionalAws: (reg) => (reg === "ap-northeast-1" ? unreadableAp : reg === "eu-west-1" ? eu.aws : null),
    });
    expect(r, text).toMatchObject({
      state: "unconfirmed",
      detail: expect.stringContaining("wardensec-member-audit-ap-northeast-1"),
    });
    if (r.state !== "unconfirmed") throw new Error("expected unconfirmed");
    expect(r.detail).toContain("ap-northeast-1");
    expect(text).toContain("wardensec-member-audit-ap-northeast-1");
    expect(text).toContain("ap-northeast-1");
    expect(text).not.toContain("..");
    expect(text).not.toContain("When the install service can answer again");
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });

  it("stops naming the stack and Region when no Regional caller is available for a regional audit stack", async () => {
    const { e, world } = await hubWithAuditRegions("ap-northeast-1");
    const { r, text } = await run(e, world, install, {
      region,
      regionalAws: () => null,
    });
    expect(r, text).toMatchObject({
      state: "unconfirmed",
      detail: expect.stringContaining("wardensec-member-audit-ap-northeast-1"),
    });
    if (r.state !== "unconfirmed") throw new Error("expected unconfirmed");
    expect(r.detail).toContain("ap-northeast-1");
    expect(text).toContain("wardensec-member-audit-ap-northeast-1");
    expect(text).toContain("ap-northeast-1");
    expect(text).not.toContain("..");
    expect(text).not.toContain("When the install service can answer again");
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });

  it("never doubles a trailing period and never blames the install service on a local check failure", async () => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.set(STACK_NAMES.hub, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
    });
    let foldReads = 0;
    const dotted = await run(e, world, install, {
      fold: () => {
        foldReads += 1;
        return Promise.resolve({ unread: foldReads === 1 ? NO_GENESIS : "Could not verify that the ledger stopped." });
      },
      gateStatus: () => Promise.resolve(null),
    });
    expect(dotted.r, dotted.text).toMatchObject({
      state: "unconfirmed",
      detail: "Could not verify that the ledger stopped.",
    });
    expect(dotted.text).toContain("Could not verify that the ledger stopped. No stack deletion was started");
    expect(dotted.text).not.toContain("..");
    // Local check failure: ListStackResources denied during readKept must name that cause, not blame the install service.
    const localAws: StoppedDeps["aws"] = {
      call(service, action, input, schema, opts) {
        if (service === "cloudformation" && action === "ListStackResources")
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        return e.aws.call(service, action, input, schema, opts);
      },
    };
    const local = await run(e, world, install, { aws: localAws });
    expect(local.r, local.text).toMatchObject({
      state: "unconfirmed",
      detail: "the exact retained resources could not be read",
    });
    expect(local.text).toContain("Once the cause is resolved (the exact retained resources could not be read)");
    expect(local.text).not.toContain("When the install service can answer again");
    expect(local.text).not.toContain("..");
  });

  it("carries each cross-Region stack's Region through named() in stuck() review lines", async () => {
    const { e, world } = await hubWithAuditRegions("eu-west-1");
    const eu = regionalEstate("eu-west-1");
    const auditStack = "wardensec-member-audit-eu-west-1";
    eu.stacks.set(auditStack, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
      resources: {},
    });
    const brokenNames = memoryNamesIo();
    brokenNames.writeNew = undefined;
    const { r, text } = await run(e, world, install, {
      region,
      names: brokenNames,
      regionalAws: (reg) => (reg === "eu-west-1" ? eu.aws : null),
    });
    expect(r, text).toMatchObject({ state: "unconfirmed" });
    const review = text.split("\n").filter((l) => l.includes("Stacks requiring review"));
    expect(review).toHaveLength(1);
    expect(review[0]).toMatch(
      new RegExp(`Stacks requiring review \\(install Region us-east-1\\): ${auditStack} \\(in eu-west-1\\), `),
    );
  });

  it("wires regionalAws through uninstallEntry (stoppedDepsOf) so member-audit stacks are read, frozen and deleted in their own Regions", async () => {
    const { e, world } = await hubWithAuditRegions("ap-northeast-1,eu-west-1");
    // Remove release stack so stoppedEntry needs no local release directory.
    e.stacks.delete("wardensec-release");
    const ap = regionalEstate("ap-northeast-1");
    const eu = regionalEstate("eu-west-1");
    const auditStack = "wardensec-member-audit-eu-west-1";
    eu.stacks.set(auditStack, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: install },
      outputs: {},
      role: DEPLOY,
      resources: { TrailForwarder: { type: "AWS::Events::Rule", physical: "wardensec-trail" } },
    });
    const estates = new Map([
      [region, e],
      ["ap-northeast-1", ap],
      ["eu-west-1", eu],
    ]);
    const iamHandlers = world.sdk();
    const byPkg = new Map<string, { service: AwsService; spec: { pkg: string; client: string } }>(
      Object.entries(AWS_SDK_CLIENTS).map(([svc, spec]) => [spec.pkg, { service: svc as AwsService, spec }]),
    );
    const regionalCalls: { region: string; service: string; action: string; stackName?: string }[] = [];
    const loader: SdkLoader = (pkg) => {
      if (pkg === CREDENTIALS_PKG) {
        return Promise.resolve({
          fromNodeProviderChain: () => () => Promise.resolve(CREDS),
        });
      }
      const hit = byPkg.get(pkg);
      if (!hit) return Promise.reject(new Error(`unexpected package ${pkg}`));
      const { service, spec } = hit;
      class Client {
        readonly targetRegion: string;
        constructor(config?: { region?: string }) {
          this.targetRegion = config?.region ?? "";
        }
        async send(cmd: { action: string; input: Record<string, unknown> }): Promise<unknown> {
          regionalCalls.push({
            region: this.targetRegion,
            service,
            action: cmd.action,
            ...(typeof cmd.input.StackName === "string" ? { stackName: cmd.input.StackName } : {}),
          });
          const iam = iamHandlers[`${service}:${cmd.action}`];
          if (iam && service === "iam") return iam(cmd.input);
          if (service === "eks" && cmd.action === "DescribeCluster")
            throw new SdkError("ResourceNotFoundException", 404);
          const targetEstate = estates.get(this.targetRegion);
          if (!targetEstate) throw new SdkError("InvalidRegion", 400);
          try {
            return await targetEstate.aws.call(service, cmd.action, cmd.input, z.unknown(), {
              region: this.targetRegion,
            });
          } catch (err) {
            throw sdkFailure(err, cmd.input.StackName);
          }
        }
      }
      return Promise.resolve(
        new Proxy({} as Record<string, unknown>, {
          get(_t, name) {
            if (name === spec.client) return Client;
            if (typeof name === "string" && name.endsWith("Command")) {
              const action = name.slice(0, -"Command".length);
              return class {
                readonly action = action;
                constructor(readonly input: Record<string, unknown>) {}
              };
            }
            return undefined;
          },
        }),
      );
    };
    const transport: NonNullable<StoppedDeps["transport"]> = (req) => {
      if (req.host.startsWith("sts.")) {
        return Promise.resolve(assumeUninstallInstaller(ESTATE_ACCOUNT, new URLSearchParams(String(req.body ?? ""))));
      }
      if (req.host.startsWith("lambda.") && req.path.includes("wardensec-gate-retire")) {
        const body = JSON.parse(String(req.body ?? "{}")) as { op?: string };
        if (body.op === "uninstall.stop") return Promise.resolve(jsonAnswer({ ok: true, data: "stopped" }));
        if (body.op === "uninstall.spool-lock") return Promise.resolve(jsonAnswer({ ok: true, data: false }));
      }
      const target = String(req.headers["x-amz-target"] ?? "");
      if (target === "secretsmanager.DescribeSecret")
        return Promise.resolve(
          jsonAnswer({ Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } }),
        );
      if (req.host === "events.eu-west-1.amazonaws.com" && target === "AWSEvents.DescribeRule") {
        return Promise.resolve(
          jsonAnswer({
            Name: "wardensec-trail",
            Arn: `arn:aws:events:eu-west-1:${ESTATE_ACCOUNT}:rule/wardensec-trail`,
            State: "DISABLED",
          }),
        );
      }
      if (req.host === "events.eu-west-1.amazonaws.com" && target === "AWSEvents.ListTargetsByRule") {
        return Promise.resolve(jsonAnswer({ Targets: [] }));
      }
      throw new Error(`unexpected transport call ${req.host} ${req.path} ${target}`);
    };
    const printed: string[] = [];
    let now = Date.parse("2026-10-23T10:00:00Z");
    const r = await uninstallEntry({
      aws: setupAws({ region, loader }),
      readOnly: readOnlyAws({ region, loader }),
      loader,
      credentials: CREDS,
      transport,
      region,
      account: ESTATE_ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${ESTATE_ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(install),
      print: (lines) => printed.push(...lines),
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
      fold: async () => ({ unread: NO_GENESIS }),
      stopped: { release: null },
      journalDir: JOURNAL,
      namesIo: memoryNamesIo(),
    });
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(
      regionalCalls.some(
        (c) =>
          c.region === "ap-northeast-1" &&
          c.action === "DescribeStacks" &&
          c.stackName === "wardensec-member-audit-ap-northeast-1",
      ),
    ).toBe(true);
    expect(
      regionalCalls.some(
        (c) => c.region === "eu-west-1" && c.action === "DeleteStack" && c.stackName?.includes(auditStack),
      ),
    ).toBe(true);
    expect(regionalCalls.some((c) => c.region === region && c.stackName?.startsWith("wardensec-member-audit-"))).toBe(
      false,
    );
    expect(eu.stacks.size).toBe(0);
    expect(e.stacks.size).toBe(0);
  });
});

it("declining removal preserves the terminal installer marker and performs no recovery writes", async () => {
  const { e, world } = await stoppedAfterA02(true, true);
  const journal = callerWindowJournal(e.aws, ESTATE_ACCOUNT, "abcd2345", REGION);
  await journal.initialize();
  const opened = await openHeldWindow(world.port());
  if (!opened.ok) throw new Error("expected an open installer lease");
  const ref = { region: REGION, stack: STACK_NAMES.cluster, token: "c".repeat(64) };
  await opened.held.mark(ref);
  world.stack(ref.region, ref.stack, "CREATE_COMPLETE");
  world.op(ref.region, ref.stack, ref.token);
  world.nowMs = (opened.held.lease.expires + 301) * 1000;
  const names = memoryNamesIo();
  const before = new Map(world.tags);
  const attached = new Set(world.attached);
  const calls = world.calls.length;
  await expect(
    run(e, world, "cancel", {
      recoveringSession: "administrator",
      names,
      atPrompt: () => {
        expect(world.tags).toEqual(before);
        expect(world.attached).toEqual(attached);
        expect(JSON.parse(Buffer.from(e.objects.get("deploy-window.json")?.bytes ?? []).toString()).frozen).toBeNull();
      },
    }),
  ).resolves.toMatchObject({ r: { state: "not_executed" } });
  expect(
    world.calls.slice(calls).filter((call) => /^(?:TagRole|UntagRole|AttachRolePolicy|DetachRolePolicy)/.test(call)),
  ).toEqual([]);
});

// Live: the early window recovery read a role the install never had and stopped before the approval was recorded, so
// after the stacks were removed by hand the tag search fell back to every install's resources in the Region.
describe("a stopped removal whose early window recovery stops", () => {
  const refused = new AwsCallError("iam", "ListRoleTags", "NoSuchEntity", 404);
  const legacyReads: string[] = [];
  const refuseRoleTags = (port: StoppedDeps["window"]): StoppedDeps["window"] => ({
    ...port,
    roleTags: () => {
      legacyReads.push("ListRoleTags");
      return Promise.reject(refused);
    },
  });
  const noTags = (request: { headers: Readonly<Record<string, string>> }) => {
    const action = request.headers["x-amz-target"]?.split(".").at(-1);
    if (action === "GetResources") return Promise.resolve(jsonAnswer({ ResourceTagMappingList: [] }));
    throw new Error(`unexpected ${action}`);
  };

  it("names the refused read and its role, and never sends the person to recover --window", async () => {
    const { e, world } = await stoppedAfterA02(true, true);
    const { r, text } = await run(e, world, ID, { recoveringSession: "administrator", window: refuseRoleTags });
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(text).toContain("iam:ListRoleTags answered NoSuchEntity for role/Wardensec-Deploy.");
    expect(text).toContain("Restore that read and run warden uninstall.");
    expect(text).not.toContain("setup recover --window");
  });

  it("records the approval first, so once the stacks are gone a rerun finishes from it without a retype", async () => {
    const { e, world } = await stoppedAfterA02(true, true);
    const names = memoryNamesIo();
    const first = await run(e, world, ID, { recoveringSession: "administrator", names, window: refuseRoleTags });
    expect(first.r).toMatchObject({ state: "unconfirmed" });
    expect(names.read(`${JOURNAL}/${ID}/uninstall-stopped-approval`)).not.toBeNull();
    expect(names.read(`${JOURNAL}/${ID}/uninstall-stopped-targets`)).not.toBeNull();
    expect(installsWithNames(names, JOURNAL)).toContain(ID);

    e.stacks.clear();
    const asks: string[] = [];
    const again = await run(e, world, ID, { names, asks, transport: noTags });
    expect(again.text).toContain(`Removal journal for install ${ID}`);
    expect(again.text).not.toContain("The local removal approval is unavailable");
    expect(asks).toEqual([]);
  });

  it("on a fresh deploy role, takes the serial recovery and never reads Wardensec-Deploy", async () => {
    const { e, world } = await stoppedAfterA02(true, true);
    freshDeployRole(e);
    legacyReads.length = 0;
    const roles: string[] = [];
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, options) {
        if (service === "iam" && input.RoleName !== undefined) roles.push(String(input.RoleName));
        return e.aws.call(service, action, input, output, options);
      },
    };
    const names = memoryNamesIo();
    const { r, text } = await run(e, world, ID, {
      recoveringSession: "administrator",
      names,
      aws,
      window: refuseRoleTags,
    });
    expect(legacyReads).toEqual([]);
    expect(roles.filter((role) => role !== "Wardensec-DeployV2")).toEqual([]);
    expect(text).not.toContain("iam:ListRoleTags");
    expect(names.read(`${JOURNAL}/${ID}/uninstall-stopped-approval`)).not.toBeNull();
    // This fixture's bucket holds no protocol-3 journal: the serial recovery's own hold, verbatim and alone.
    const hold = "The serial removal could not verify its deployment journal.";
    expect(r).toEqual({ state: "unconfirmed", detail: hold });
    expect(text.split("\n").at(-1)).toBe(hold);
    expect(text).not.toContain("setup recover --window");
  });
});

describe("a removal with every stack gone and no approval recorded on this machine", () => {
  const OTHER = "bbbb2345";
  const OTHER_EDGE_LOGS = `wardensec-edge-logs-${ESTATE_ACCOUNT}-${OTHER}`;
  const row = (arn: string, install: string) => ({
    ResourceARN: arn,
    Tags: [{ Key: "wardensec:install", Value: install }],
  });
  const tagSearch = [
    row(`arn:aws:s3:::${OTHER_EDGE_LOGS}`, OTHER),
    row(`arn:aws:s3:::wardensec-authority-${ESTATE_ACCOUNT}-${OTHER}-g01`, OTHER),
    row(`arn:aws:s3:::${SIGNED}`, ID),
  ];
  const go = async (homeInstall: string | null) => {
    const { e, world } = await stoppedAfterA02();
    e.stacks.clear();
    const names = homeInstall === null ? memoryNamesIo() : homeOf(homeInstall);
    const actions: string[] = [];
    const start = e.aws.calls.length;
    const result = await run(e, world, ID, {
      names,
      transport: (request) => {
        const action = request.headers["x-amz-target"]?.split(".").at(-1) ?? request.method;
        actions.push(action);
        if (action === "GetResources") return Promise.resolve(jsonAnswer({ ResourceTagMappingList: tagSearch }));
        throw new Error(`unexpected ${action}`);
      },
    });
    const sent = [...actions, ...e.aws.calls.slice(start).map((c) => c.action)];
    expect(sent.filter((action) => /^(Delete|Put)/.test(action))).toEqual([]);
    return result;
  };

  it("lists only this home's install, names the other install once and keeps none of its buckets", async () => {
    const { r, text } = await go(ID);
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(text).not.toContain(OTHER_EDGE_LOGS);
    expect(text).not.toContain("What stays");
    expect(text).toContain(
      `No removal approval for install ${ID} was recorded on this machine: an earlier removal stopped before recording one. Its stacks are gone, so Warden cannot prove which tagged resources are ${ID}'s, and removes nothing.`,
    );
    expect(text).toContain(`The tag search found 1 resource tagged for install ${ID}:`);
    expect(text).toContain(`  arn:aws:s3:::${SIGNED}`);
    expect(text).not.toContain(`wardensec-authority-${ESTATE_ACCOUNT}-${OTHER}-g01`);
    expect(text).toContain(`Left as they are (another install's): ${OTHER}.`);
    expect(text).toContain(ADMINISTRATOR_REMOVAL_GUIDE);
    expect(text).not.toContain(ORIGINAL_MACHINE);
  });

  it("without an install id in this home counts each install and keeps no bucket", async () => {
    const { r, text } = await go(null);
    expect(r).toMatchObject({ state: "unconfirmed" });
    expect(text).not.toContain(OTHER_EDGE_LOGS);
    expect(text).not.toContain("What stays");
    expect(text).toContain(`The tag search found 2 resources: 1 of install ${ID}, 1 of install ${OTHER}.`);
    expect(text).toContain(ORIGINAL_MACHINE);
  });
});

it.each(["abcd2345", "other234"])(
  "reports only this stopped install's local baseline and never claims restoration for %s",
  async (install) => {
    const { e, world } = await stoppedAfterA02();
    const sha256 = "b".repeat(64);
    const { r, text } = await run(e, world, "abcd2345", { stoppedBaseline: { install, sha256 } });
    expect(r.state, text).toBe("removed");
    expect(text.includes(`Shared settings baseline SHA-256 ${sha256}`)).toBe(install === "abcd2345");
    expect(text).toContain("no shared setting is reported as restored");
    if (install === "abcd2345") expect(text).not.toContain("Not captured before install");
  },
);

describe("a stopped install whose hub still holds the decoy registry", () => {
  const PATH = `wardensec/${ID}/embers`;
  const recorded = { VersionIdsToStages: { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } };
  const initial = { Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } };
  const reset = { VersionIdsToStages: { v1: ["AWSPREVIOUS"], [resetToken(PATH, "v1")]: ["AWSCURRENT"] } };
  const deleting = { DeletedDate: 1793000000 };
  const clear = `aws secretsmanager put-secret-value --region ${REGION} --secret-id ${PATH} --secret-string '{"v":1,"embers":[]}' --client-request-token ${resetToken(PATH, "v1")}`;
  const restore = `aws secretsmanager restore-secret --region ${REGION} --secret-id ${PATH}`;
  const cases = [
    ["EKS", "recorded", recorded, "DecoysRecorded", clear],
    ["ECS", "recorded", recorded, "DecoysRecorded", clear],
    ["EKS", "scheduled for deletion with a set", { ...recorded, ...deleting }, "DecoysDeleting", restore],
    ["ECS", "scheduled for deletion with a set", { ...recorded, ...deleting }, "DecoysDeleting", restore],
    ["EKS", "scheduled for deletion and empty", { ...initial, ...deleting }, "DecoysDeleting", restore],
    ["EKS", "unreadable", "denied", "DecoysUnread", "secretsmanager:DescribeSecret answered AccessDeniedException"],
    ["ECS", "unreadable", "denied", "DecoysUnread", "secretsmanager:DescribeSecret answered AccessDeniedException"],
  ] as const;
  type Registry = Readonly<Record<string, unknown>> | "denied" | "missing";

  async function stopped(hosting: string, status = "CREATE_COMPLETE") {
    const { e, world } = await stoppedAfterA02();
    const stack = { status: "CREATE_COMPLETE", parameters: { InstallId: ID }, outputs: {}, role: DEPLOY };
    if (hosting === "ECS") {
      e.stacks.delete("wardensec-cluster");
      e.stacks.set("wardensec-ecs", stack);
    }
    e.stacks.set(hub, { ...stack, status });
    const names = memoryNamesIo();
    const asks: string[] = [];
    const go = (decoyRegistry: () => Registry, o: Partial<NonNullable<Parameters<typeof run>[3]>> = {}) =>
      run(e, world, ID, { names, asks, decoyRegistry, ...o });
    const deletes = () => e.aws.calls.filter((c) => c.action === "DeleteStack").map((c) => String(c.input.StackName));
    return { e, world, go, asks, deletes };
  }

  it.each(cases)("stops the %s removal before the question while it is %s", async (hosting, _, answer, code, said) => {
    const w = await stopped(hosting);
    const before = [...w.e.stacks.keys()];
    let claims = 0;
    const { r, text } = await w.go(() => answer, {
      stopUnsigned: () => {
        claims++;
        return Promise.resolve("stopped");
      },
    });
    expect(r.state, text).toBe("unconfirmed");
    if (code !== "DecoysUnread") expect(r).toEqual({ state: "unconfirmed", detail: code });
    expect(text).toContain(said);
    expect(w.asks).toEqual([]);
    expect(claims).toBe(0);
    expect(w.deletes()).toEqual([]);
    expect([...w.e.stacks.keys()]).toEqual(before);
  });

  it.each(cases)(
    "removes nothing on %s when the registry is %s by the time the question is answered",
    async (hosting, _, answer, _code, said) => {
      const w = await stopped(hosting);
      const before = [...w.e.stacks.keys()];
      let now: Registry = initial;
      const { r, text } = await w.go(() => now, {
        atPrompt: () => {
          now = answer;
        },
      });
      expect(r.state, text).toBe("unconfirmed");
      expect(text).toContain(said);
      expect(w.asks).toHaveLength(1);
      expect(w.deletes()).toEqual([]);
      expect([...w.e.stacks.keys()]).toEqual(before);
    },
  );

  it.each(cases)(
    "keeps the %s hub when the registry is %s just before the hub's delete, and finishes once it is cleared",
    async (hosting, _, answer, code, said) => {
      const w = await stopped(hosting);
      let now: Registry = initial;
      const first = await w.go(() => now, {
        onLine: (line) => {
          if (line === `Waiting for AWS to finish deletion of ${hub}.`) now = answer;
        },
      });
      expect(first.r, first.text).toMatchObject({ state: "stopped", at: hub });
      expect(first.text).toContain(code);
      expect(first.text).toContain(said);
      expect(w.e.stacks.has(hub)).toBe(true);
      expect(w.deletes().filter((id) => id.includes(`/${hub}/`))).toEqual([]);
      // The refused delete left its deploy window to expire.
      w.world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
      const second = await w.go(() => reset);
      expect(second.r.state, second.text).toBe("removed");
      expect(w.asks).toHaveLength(1);
      expect(w.e.stacks.size).toBe(0);
    },
  );

  it.each(["initial", "reset", "missing"])("goes on and says nothing when the registry is %s", async (is) => {
    const w = await stopped("EKS");
    const { r, text } = await w.go(() => ({ initial, reset })[is as "initial"] ?? "missing");
    expect(r.state, text).toBe("removed");
    expect(text).not.toContain("DECOYS");
  });

  it("goes on when the hub's failed creation rolled its unwritten registry back, and stops if a set was written", async () => {
    const unwritten = await stopped("EKS", "ROLLBACK_COMPLETE");
    const { r, text } = await unwritten.go(() => ({ ...initial, ...deleting }));
    expect(r.state, text).toBe("removed");
    const written = await stopped("EKS", "ROLLBACK_COMPLETE");
    const held = await written.go(() => ({ ...recorded, ...deleting }));
    expect(held.r, held.text).toEqual({ state: "unconfirmed", detail: "DecoysDeleting" });
    expect(written.deletes()).toEqual([]);
  });

  it.each(["CREATE_FAILED", "ROLLBACK_FAILED", "ROLLBACK_COMPLETE"])(
    "stops when a hub in %s has a cleared registry scheduled for deletion",
    async (status) => {
      const w = await stopped("EKS", status);
      const cleared = { ...reset, Description: INITIAL_EMBERS_DESCRIPTION };
      const { r, text } = await w.go(() => ({ ...cleared, ...deleting }));
      expect(r, text).toEqual({ state: "unconfirmed", detail: "DecoysDeleting" });
      expect(text).toContain(restore);
      expect(w.asks).toEqual([]);
      expect(w.deletes()).toEqual([]);
    },
  );

  it("stops when an unexecuted hub creation stands beside a registry scheduled for deletion", async () => {
    const w = await stopped("EKS", "REVIEW_IN_PROGRESS");
    const held = await w.go(() => ({ ...initial, ...deleting }));
    expect(held.r, held.text).toEqual({ state: "unconfirmed", detail: "DecoysDeleting" });
    expect(held.text).toContain(restore);
    expect(w.asks).toEqual([]);
    expect(w.deletes()).toEqual([]);
    const { r, text } = await w.go(() => "missing");
    expect(r.state, text).toBe("removed");
  });

  it("keeps an unexecuted hub creation when the registry is written just before its delete", async () => {
    const w = await stopped("EKS", "REVIEW_IN_PROGRESS");
    let now: Registry = "missing";
    const { r, text } = await w.go(() => now, {
      onLine: (line) => {
        if (line === `Starting removal of ${hub}.`) now = recorded;
      },
    });
    expect(r, text).toMatchObject({ state: "stopped", at: hub });
    expect(text).toContain("DecoysRecorded");
    expect(w.deletes().filter((id) => id.includes(`/${hub}/`))).toEqual([]);
    expect(w.e.stacks.has(hub)).toBe(true);
  });

  it.each(cases)(
    "sends no new delete on %s when the hub's running delete fails with the registry %s, and finishes once it is cleared",
    async (hosting, _, answer, code, said) => {
      const w = await stopped(hosting);
      const live = w.e.stacks.get(hub);
      assert(live);
      const names = memoryNamesIo();
      const sent: unknown[] = [];
      const event = (ResourceStatus: string) =>
        w.e.events.set(hub, [
          ...(w.e.events.get(hub) ?? []),
          {
            LogicalResourceId: hub,
            ResourceType: "AWS::CloudFormation::Stack",
            ResourceStatus,
            ClientRequestToken: String(sent[0]),
          },
        ]);
      const aws: StoppedDeps["aws"] = {
        call(service, action, input, output, opts) {
          if (action === "DeleteStack" && String(input.StackName).includes(`/${hub}/`)) {
            sent.push(input.ClientRequestToken);
            if (sent.length === 1) {
              live.status = "DELETE_IN_PROGRESS";
              live.deleting = 1000;
              event("DELETE_IN_PROGRESS");
              return Promise.reject(new AwsCallError(service, action, "Timeout", null));
            }
          }
          return w.e.aws.call(service, action, input, output, opts);
        },
      };
      const first = await w.go(() => initial, { aws, names });
      expect(first.r, first.text).toMatchObject({ state: "stopped", at: hub });
      expect(live.status).toBe("DELETE_IN_PROGRESS");
      expect(sent).toHaveLength(1);

      w.world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
      let now: Registry = initial;
      const second = await w.go(() => now, {
        aws,
        names,
        onLine: (line) => {
          if (line !== `Starting removal of ${hub}.`) return;
          expect(live.status).toBe("DELETE_IN_PROGRESS");
          live.status = "DELETE_FAILED";
          event("DELETE_FAILED");
          now = answer;
        },
      });
      expect(live.status).toBe("DELETE_FAILED");
      expect(sent, second.text).toHaveLength(1);
      expect(second.r, second.text).toMatchObject({ state: "stopped", at: hub });
      expect(second.text).toContain(code);
      expect(second.text).toContain(said);
      expect(second.text).toContain("The hub was not removed.");
      expect(w.e.stacks.has(hub)).toBe(true);

      w.world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
      const third = await w.go(() => reset, { aws, names });
      expect(third.r.state, third.text).toBe("removed");
      expect(sent).toHaveLength(2);
      expect(w.e.stacks.size).toBe(0);
    },
  );

  it("waits for the hub's running delete whatever the registry holds", async () => {
    const w = await stopped("EKS");
    const live = w.e.stacks.get(hub);
    assert(live);
    const names = memoryNamesIo();
    let sent = 0;
    const aws: StoppedDeps["aws"] = {
      call(service, action, input, output, opts) {
        if (action !== "DeleteStack" || !String(input.StackName).includes(`/${hub}/`))
          return w.e.aws.call(service, action, input, output, opts);
        sent++;
        live.status = "DELETE_IN_PROGRESS";
        live.deleting = 1000;
        w.e.events.set(hub, [
          {
            LogicalResourceId: hub,
            ResourceType: "AWS::CloudFormation::Stack",
            ResourceStatus: "DELETE_IN_PROGRESS",
            ClientRequestToken: String(input.ClientRequestToken),
          },
        ]);
        return Promise.reject(new AwsCallError(service, action, "Timeout", null));
      },
    };
    const first = await w.go(() => initial, { aws, names });
    expect(first.r, first.text).toMatchObject({ state: "stopped", at: hub });
    w.world.nowMs += LEASE_TTL_SECONDS * 1000 + 1000;
    const token = w.e.events.get(hub)?.[0]?.ClientRequestToken;
    const second = await w.go(() => recorded, {
      aws,
      names,
      onLine: (line) => {
        if (line !== `Waiting for AWS to finish deletion of ${hub}.`) return;
        void w.e.aws.call(
          "cloudformation",
          "DeleteStack",
          { StackName: w.e.stackIdOf(hub), ClientRequestToken: token },
          z.unknown(),
        );
      },
    });
    expect(second.r.state, second.text).toBe("removed");
    expect(second.text).not.toContain("DECOYS");
    expect(sent).toBe(1);
  });

  it("does not read the registry when no hub stack is left", async () => {
    const w = await stopped("EKS");
    w.e.stacks.delete(hub);
    let reads = 0;
    const { r, text } = await w.go(() => {
      reads++;
      return recorded;
    });
    expect(r.state, text).toBe("removed");
    expect(reads).toBe(0);
  });
});
