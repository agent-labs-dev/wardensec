import { readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "../../../tools/cfn.js";
import { evaluate, type Policy } from "../../../tools/policy-eval.js";
import { shippedTemplate } from "../../../tools/release/shipped.js";
import { STACK_ROWS } from "../../footprint/where.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { networkInputs } from "../../install/approved-network.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { releaseObjectKey } from "../../install/contract.js";
import { markerKey, markerValue, WindowJournalHold } from "../../install/deploy-window.js";
import { signedClientOf } from "../../install/retained.js";
import { lazyCallerFuseLock } from "../../install/window-journal-caller.js";
import { parseTemplateStrict } from "../../release/canon.js";
import { CREDS, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { bootstrapEstate, ESTATE_ACCOUNT, ESTATE_BUCKET, type FakeStack } from "../__fixtures__/bootstrap-estate.js";
import { observeCreate } from "../__fixtures__/observe-update.js";
import { sha256, verifiedWith } from "../__fixtures__/verified.js";
import { a02Lines, a02Plan, ledgerAliasExists } from "../a02.js";
import { bootstrapIdInput, keptInstallId } from "../eks-access.js";
import { a02Commits } from "../go-commits.js";
import { readApplierReservation } from "../lambda-quota.js";
import { describeOneStack } from "../stack-reads.js";
import { stockObjects } from "../stock.js";
import {
  bootstrapChangeSetReceipts,
  memoryChangeSetReceipts,
  reservedBootstrapInstall,
} from "./change-set-receipts.js";
import { BOOTSTRAP_STACKS } from "./door.js";
import {
  type A02Input,
  BASE_DEPLOY_PARAMETERS,
  bootstrapBlocker,
  bootstrapChangeSetName,
  bootstrapCreateToken,
  bootstrapSettled,
  bootstrapStack,
  continueRollback,
  gateHostingOf,
  gateTemplateHostings,
  gateZipKey,
  RELEASE_PARAMETERS,
  runA02,
  SEAL_CHANGES,
  STORE_FOLLOW_CHANGES,
  templateRefusal,
} from "./index.js";

// Act A02 against a fake estate: the base, the deploy policies, the release store, the gate zip and the gate template at
// their keys, the gate, the store's seal. The zip key is `sha256/<gate zip hex>` with GateZipKey "stock", which is what
// the gate template runs on its first create; the template's is `sha256/<gate template hex>`, A03's key for it; the
// release store's bucket policy lets the bootstrap admin put those two keys alone (tools/gate-template.test.ts,
// tools/base-template.test.ts).

const enc = (s: string) => new TextEncoder().encode(s);
const BASE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {}\n");
const GATE = readFileSync("infra/cloudformation/wardensec-gate.yaml");
const DEPLOY = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\nResources: {}\n");
const STORE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: release store\nResources: {}\n");
const ZIP = enc("PK gate zip bytes");
const release = verifiedWith({
  "wardensec-base.yaml": { bytes: BASE, delivery: ["inline"] },
  "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
  "wardensec-base-deploy.yaml": { bytes: DEPLOY, delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
  "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
  "wardensec-gate.zip": { bytes: ZIP },
});
const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": BASE,
  "wardensec-base-sign-in.yaml": enc("Resources: {}\n"),
  "wardensec-boundaries.yaml": enc("Resources: {}\n"),
  "wardensec-base-deploy.yaml": DEPLOY,
  "wardensec-release.yaml": STORE,
  "wardensec-gate.yaml": GATE,
  "wardensec-gate.zip": ZIP,
};
const ADMIN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`;
const NODE = `arn:aws:iam::${ESTATE_ACCOUNT}:role/platform-nodes`;
const DEPLOY_ARN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;

const input = (o: Partial<A02Input> & { files?: Record<string, Uint8Array> } = {}): A02Input => ({
  release,
  read: (name) => (o.files ?? FILES)[name] ?? null,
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
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    VpcId: "vpc-0123456789abcdef0",
    PrivateSubnetIds: "subnet-0123456789abcdef0",
    S3PrefixListId: "pl-6ea54007",
    OwnerEmail: "owner@example.com",
  },
  drawInstallId: () => "abcd2345",
  ...o,
});
const deps = (
  aws: ReturnType<typeof bootstrapEstate>["aws"],
  answer: (stack: string) => boolean = () => true,
  world = new WindowWorld(),
) => ({
  aws,
  window: world.port(),
  region: "us-east-1",
  confirm: vi.fn(async (c: { stack: string; remove?: { status: string } }) => answer(c.stack)),
  sleep: () => Promise.resolve(),
});
const writes = (aws: ReturnType<typeof bootstrapEstate>["aws"]) =>
  aws.calls
    .filter((c) => ["CreateChangeSet", "ExecuteChangeSet", "PutObject"].includes(c.action))
    .map((c) => `${c.action}${c.input.StackName === undefined ? "" : ` ${String(c.input.StackName)}`}`);

// A03 as the installer over the same bucket: the release narrowed to the files held here, the rest registry-only.
it("refuses an oversize shared network before consulting AWS or creating a change set", async () => {
  const shipped = readFileSync("infra/cloudformation/wardensec-base-deploy.yaml");
  const files = { ...FILES, "wardensec-base-deploy.yaml": shipped };
  const release = verifiedWith(
    Object.fromEntries(
      Object.entries(files).map(([name, bytes]) => [
        name,
        {
          bytes,
          delivery: name === "wardensec-gate.zip" ? [] : name === "wardensec-gate.yaml" ? ["bucket"] : ["inline"],
        },
      ]),
    ),
  );
  const base = input();
  const selected = Array.from({ length: 120 }, (_, i) => i.toString(16).padStart(17, "0"));
  const raw = JSON.stringify({
    vpcId: "vpc-0123456789abcdef0",
    securityGroupId: "sg-0123456789abcdef0",
    subnets: selected.map((n) => "subnet-" + n),
    routes: selected.map((n) => "rtb-" + n),
  });
  const e = bootstrapEstate();
  const out = await runA02(
    { ...deps(e.aws), confirm: () => Promise.reject(new Error("Approval was requested")) },
    input({
      files,
      release,
      base: { ...base.base, ApprovedEksNetwork: raw },
      gate: { ...base.gate, VpcId: "vpc-0123456789abcdef0", ClusterSecurityGroupId: "sg-0123456789abcdef0" },
    }),
  );
  expect(out).toMatchObject({
    state: "refused",
    detail: expect.stringMatching(
      /of 120 selected subnets.*of 120 selected route tables.*select fewer or use the default Fargate hosting/,
    ),
  });
  expect(e.aws.calls).toEqual([]);
});
const stockAws = (e: ReturnType<typeof bootstrapEstate>) => e.installer;
const RELEASE_TXT = enc("release text bytes");
const stockInput = () => ({
  release: {
    ...release,
    release_sha256: sha256(RELEASE_TXT),
    manifest: {
      ...release.manifest,
      files: Object.fromEntries(
        Object.entries(release.manifest.files).map(([n, f]) => [
          n,
          FILES[n] !== undefined ? f : { ...f, delivery: ["registry" as const] },
        ]),
      ),
    },
  },
  releaseText: RELEASE_TXT,
  releaseJson: enc('{"v":2}'),
  sigs: [],
  roots: [],
  indexes: [],
});

// A release as every build ships it (src/release/files.ts): the deployment applier, its templates and archives.
function applierRelease(extra: Record<string, Uint8Array> = {}) {
  const applier = enc("PK applier zip bytes");
  const files = {
    ...FILES,
    "wardensec-base.yaml": shippedTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml")),
    "wardensec-applier.yaml": shippedTemplate(readFileSync("infra/cloudformation/wardensec-applier.yaml")),
    "wardensec-applier.zip": applier,
    "wardensec-hub.yaml": readFileSync("infra/cloudformation/wardensec-hub.yaml"),
    "wardensec-cluster.yaml": readFileSync("infra/cloudformation/wardensec-cluster.yaml"),
    "wardensec-ecs.yaml": readFileSync("infra/cloudformation/wardensec-ecs.yaml"),
    "wardensec-edge.yaml": readFileSync("infra/cloudformation/wardensec-edge.yaml"),
    "wardensec-defend.yaml": readFileSync("infra/cloudformation/wardensec-defend.yaml"),
    "wardensec-address.yaml": readFileSync("infra/cloudformation/wardensec-address.yaml"),
    "wardensec-org.yaml": readFileSync("infra/cloudformation/wardensec-org.yaml"),
    "wardensec-hub-global.yaml": readFileSync("infra/cloudformation/wardensec-hub-global.yaml"),
    "wardensec-defend-cluster.yaml": readFileSync("infra/cloudformation/wardensec-defend-cluster.yaml"),
    "wardensec-member.yaml": readFileSync("infra/cloudformation/wardensec-member.yaml"),
    "wardensec-member-defend.yaml": readFileSync("infra/cloudformation/wardensec-member-defend.yaml"),
    "wardensec-notary.zip": enc("notary archive"),
    "wardensec-checks.zip": enc("checks archive"),
    "wardensec-advisories.zip": enc("advisories archive"),
    ...extra,
  };
  const withApplier = verifiedWith(
    Object.fromEntries(
      Object.entries(files).map(([name, bytes]) => [
        name,
        { bytes, delivery: [name.endsWith(".yaml") && name !== "wardensec-gate.yaml" ? "inline" : "bucket"] },
      ]),
    ),
  );
  return { applier, files, withApplier };
}

describe("fresh foundation admission through A02", () => {
  it.each(["eks", "ecs"] as const)(
    "previews the %s v2 foundation and refuses to downgrade without its session",
    async (hosting) => {
      const source = readFileSync("infra/cloudformation/wardensec-release.yaml");
      const foundation = shippedTemplate(readFileSync("infra/cloudformation/wardensec-release-foundation.yaml"));
      const { files, withApplier } = applierRelease({
        "wardensec-release.yaml": Buffer.concat([
          source,
          Buffer.from(`\nMetadata:\n  WardensecReleaseFoundation: "${foundation.toString("base64")}"\n`),
        ]),
        "wardensec-base-deploy-ecs.yaml": DEPLOY,
      });
      const e = bootstrapEstate();
      const previous = input();
      const args = input({
        files,
        release: withApplier,
        applierReservation: "no",
        gate:
          hosting === "ecs"
            ? {
                ...previous.gate,
                Hosting: hosting,
                ClusterName: "",
                ClusterSecurityGroupId: "",
                VpcId: "",
                PrivateSubnetIds: "",
              }
            : previous.gate,
      });
      const preview = a02Plan(
        withApplier,
        { ...args, ok: true, notes: [] },
        {
          release: { read: args.read, verified: withApplier },
          account: ESTATE_ACCOUNT,
          partition: "aws",
          region: "us-east-1",
        },
      );
      expect(preview).toMatchObject({
        ok: true,
        changes: {
          release_foundation: { template_sha256: sha256(foundation) },
          release_store: { role: "Wardensec-DeployV2" },
        },
        resourceIds: expect.arrayContaining([
          "wardensec-release-foundation/ReleaseBucket",
          "wardensec-release-foundation/ReleaseBucketPolicy",
          "wardensec-release/ImageRepository",
        ]),
      });
      if (preview.ok) expect(preview.resourceIds).not.toContain("wardensec-release/ReleaseBucket");
      const result = await runA02(deps(e.aws), args);
      expect(result).toMatchObject({
        state: "refused",
        detail: "The fresh deployment role requires the verified setup approval and session.",
      });
      expect(writes(e.aws)).toEqual([]);
    },
  );
});

describe("act A02", () => {
  it.each([
    [10, false],
    [10, true],
    [101, false],
    [102, true],
  ] as const)(
    "prepares the protected store and activates its pinned applier before Gate (Lambda quota %i, resume %s)",
    async (quota, resume) => {
      const { applier, files, withApplier } = applierRelease();
      let interrupted = false;
      let quotaUnread = false;
      const e = bootstrapEstate({
        lambdaQuota: quota,
        lambdaQuotaUnread: () => quotaUnread,
        beforeExecute(_stack, call) {
          if (resume && !interrupted && String(call.ChangeSetName).includes("/wd-applier-activate-")) {
            interrupted = true;
            throw new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
          }
        },
      });
      const applierReservation = await readApplierReservation(e.aws);
      expect(applierReservation).toBe(quota >= 102 ? "yes" : "no");
      if (applierReservation === null) throw new Error("expected simulated quota");
      const args = input({ files, release: withApplier, applierReservation });
      const plan = a02Plan(withApplier, { ...args, ok: true, notes: [] });
      expect(plan.ok).toBe(true);
      if (!plan.ok) throw new Error(plan.unread);
      expect(a02Commits(plan.changes)["wardensec-applier ApplierReserveConcurrency"]).toBe(applierReservation);
      if (quota === 10 && !resume) {
        quotaUnread = true;
        expect(await readApplierReservation(e.aws)).toBeNull();
        expect(await runA02(deps(e.aws), args)).toMatchObject({
          state: "refused",
          steps: [],
          detail: expect.stringContaining("The Lambda concurrency quota could not be read"),
        });
        expect(e.aws.calls.some(({ action }) => /^(Create|Execute|Put|Update|Delete)/.test(action))).toBe(false);
        quotaUnread = false;
        const changed = await runA02(deps(e.aws), { ...args, applierReservation: "yes" });
        expect(changed).toMatchObject({
          state: "refused",
          steps: [],
          detail: expect.stringContaining("102 unreserved"),
        });
        expect(e.aws.calls.some(({ action }) => /^(Create|Execute|Put|Update|Delete)/.test(action))).toBe(false);
      }
      if (resume) {
        expect(await runA02(deps(e.aws), args)).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
        expect(e.stacks.get("wardensec-applier")?.parameters.ApplierZipVersion).toBe("");
        expect(e.stacks.has("wardensec-gate")).toBe(false);
      }
      const result = await runA02(deps(e.aws), args);
      expect(result.state, JSON.stringify(result)).toBe("done");
      const hash = sha256(applier);
      expect(e.stacks.get("wardensec-applier")?.parameters).toMatchObject({
        ApplierZipSha256: hash,
        ApplierReserveConcurrency: applierReservation,
        ApplierZipVersion: e.deploymentArtifacts.get(`code/${hash}`)?.version,
      });
      const hubHash = sha256(files["wardensec-hub.yaml"]);
      expect(e.deploymentArtifacts.has(`templates/wardensec-hub/${hubHash}.yaml`)).toBe(true);
      expect(e.deploymentArtifacts.has(`code/${sha256(files["wardensec-notary.zip"])}`)).toBe(true);
      const calls = e.aws.calls;
      const preparation = calls.findIndex(
        ({ action, input }) =>
          action === "ExecuteChangeSet" && String(input.ChangeSetName).includes("/wd-applier-create-"),
      );
      const archive = calls.findIndex(({ action, input }) => action === "PutObject" && input.Key === `code/${hash}`);
      const activation = calls.findIndex(
        ({ action, input }) =>
          action === "ExecuteChangeSet" && String(input.ChangeSetName).includes("/wd-applier-activate-"),
      );
      expect(calls.findIndex(({ action }) => action === "GetAccountSettings")).toBeLessThan(
        calls.findIndex(({ action }) => action === "CreateChangeSet"),
      );
      const quotaReads = e.aws.calls.filter(({ action }) => action === "GetAccountSettings").length;
      expect(await readApplierReservation(e.aws)).toBe(applierReservation);
      expect(e.aws.calls.filter(({ action }) => action === "GetAccountSettings")).toHaveLength(quotaReads);
      quotaUnread = true;
      const writes = () => calls.filter(({ action }) => /^(Create|Execute|Put|Update|Delete)/.test(action)).length;
      const priorWrites = writes();
      expect(await readApplierReservation(e.aws)).toBe(applierReservation);
      expect(await runA02(deps(e.aws), input({ files, release: withApplier }))).toMatchObject({
        state: "refused",
        steps: [],
        detail: expect.stringContaining("must name the applier's concurrency reservation"),
      });
      expect(
        await runA02(deps(e.aws), { ...args, applierReservation: applierReservation === "yes" ? "no" : "yes" }),
      ).toMatchObject({ state: "refused", steps: [], detail: expect.stringContaining("differs from the approved") });
      expect(writes()).toBe(priorWrites);
      expect(await runA02(deps(e.aws), args)).toMatchObject({ state: "done" });
      expect(e.stacks.get("wardensec-applier")?.parameters.ApplierReserveConcurrency).toBe(applierReservation);
      expect(calls.filter(({ action }) => action === "GetAccountSettings")).toHaveLength(quotaReads);
      expect(preparation).toBeGreaterThanOrEqual(0);
      expect(archive).toBeGreaterThan(preparation);
      expect(activation).toBeGreaterThan(archive);
      for (const phase of ["create", "activate"]) {
        expect(
          calls.filter(
            ({ action, input }) =>
              action === "CreateChangeSet" && String(input.ChangeSetName).startsWith(`wd-applier-${phase}-`),
          ),
        ).toHaveLength(1);
      }
      const gate = calls.findIndex(
        ({ action, input }) => action === "CreateChangeSet" && input.StackName === "wardensec-gate",
      );
      expect(activation).toBeGreaterThanOrEqual(0);
      expect(activation).toBeLessThan(gate);
      expect(await runA02(deps(e.aws), args)).toMatchObject({ state: "done" });
    },
  );

  // Wired as production wires A02 (a02.ts bootstrapPortOf): the fuse lock lives in DeploymentArtifacts, which
  // wardensec-applier makes inside A02's first window, so S3 answers NoSuchBucket for it until then.
  it.each(["eks", "ecs"] as const)(
    "on a fresh %s account opens A02's windows before and after DeploymentArtifacts exists",
    async (hosting) => {
      const { files, withApplier } = applierRelease(
        hosting === "ecs" ? { "wardensec-base-deploy-ecs.yaml": DEPLOY } : {},
      );
      const e = bootstrapEstate({ lambdaQuota: 10 });
      const world = new WindowWorld();
      if (hosting === "ecs") world.tags.set("wardensec:hosting", "ecs");
      const port = world.port();
      const lock = lazyCallerFuseLock(e.aws, ESTATE_ACCOUNT, "aws", "us-east-1");
      const window = { ...port, fuse: { ...port.fuse, lock, lockNow: port.now, lockSleep: port.sleep } };
      const gate =
        hosting === "ecs"
          ? {
              ...input().gate,
              Hosting: "ecs",
              ClusterName: "",
              VpcId: "",
              ClusterSecurityGroupId: "",
              PrivateSubnetIds: "",
            }
          : input().gate;
      const args = input({ files, release: withApplier, applierReservation: "no", gate });
      const result = await runA02({ ...deps(e.aws, undefined, world), window }, args);
      expect(result.state, JSON.stringify(result)).toBe("done");
      expect([...e.stacks.keys()]).toEqual(expect.arrayContaining(["wardensec-applier", "wardensec-gate"]));
      const key = `fuse-lock/${hosting}.json`;
      const lockCalls = e.aws.calls.filter((c) => c.service === "s3" && c.input.Key === key);
      const made = e.aws.calls.findIndex(
        (c) => c.action === "ExecuteChangeSet" && String(c.input.ChangeSetName).includes("/wd-applier-create-"),
      );
      // Before the applier: the lock read meets no bucket, and every fuse writer reads back absent.
      const first = e.aws.calls.indexOf(lockCalls[0] as (typeof e.aws.calls)[number]);
      expect(first).toBeGreaterThanOrEqual(0);
      expect(first).toBeLessThan(made);
      expect(e.aws.calls.slice(first + 1, first + 4).map((c) => `${c.action} ${JSON.stringify(c.input)}`)).toEqual([
        'DescribeStacks {"StackName":"wardensec-applier"}',
        'DescribeStacks {"StackName":"wardensec-gate"}',
        'GetRole {"RoleName":"Wardensec-Applier-Fuse"}',
      ]);
      // After it: the lock is taken in the bucket, and held there when A02 is done.
      expect(
        lockCalls.some((c) => c.action === "PutObject" && e.aws.calls.indexOf(c) > made && c.input.IfNoneMatch === "*"),
      ).toBe(true);
      const bucket = `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345`;
      const held = await e.aws.call(
        "s3",
        "GetObject",
        { Bucket: bucket, Key: key, ExpectedBucketOwner: ESTATE_ACCOUNT },
        z.object({ ETag: z.string() }).passthrough(),
      );
      expect(held.ETag).toMatch(/^"lock-/);
      expect(world.attached.size).toBe(0);
      expect(world.leases()).toEqual([]);
    },
  );

  // The applier's bytes match their release line, but its resources cannot be read: A02 refuses before its first write,
  // never after the foundation stacks are made.
  it.each([
    ["malformed YAML", enc("Resources: [\n")],
    [
      "nothing an archive version turns on",
      enc('AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n'),
    ],
  ])("refuses an applier template whose resources cannot be read before any write (%s)", async (_how, bytes) => {
    const { files, withApplier } = applierRelease({ "wardensec-applier.yaml": bytes });
    const e = bootstrapEstate({ lambdaQuota: 10 });
    const out = await runA02(deps(e.aws), input({ files, release: withApplier, applierReservation: "no" }));
    expect(out).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_TEMPLATE_MISMATCH",
      detail: expect.stringContaining("Nothing was submitted."),
    });
    expect(e.aws.calls.filter(({ action }) => /^(Create|Execute|Put|Update|Delete)/.test(action))).toEqual([]);
    expect(e.stacks.size).toBe(0);
  });

  // Live on two fresh accounts: A02 stopped after it made the applier's create change set, and CloudFormation kept an
  // empty REVIEW_IN_PROGRESS record whose description named neither its change set nor any parameter. The printed resume
  // then called that record foreign and looped. Its own change set's InstallId is the proof it is this setup's.
  describe("resumes from its own empty applier review record", () => {
    type Out = { Stacks?: { StackStatus?: string; ChangeSetId?: string; Parameters?: unknown }[] };
    const asLive = (
      aws: ReturnType<typeof bootstrapEstate>["aws"],
      edit?: (action: string, out: Record<string, unknown>) => void,
    ): ReturnType<typeof bootstrapEstate>["aws"] => ({
      calls: aws.calls,
      async call(service, action, request, output, opts) {
        const out = await aws.call(service, action, request, output, opts);
        if (action === "DescribeStacks") {
          for (const stack of (out as Out).Stacks ?? []) {
            if (stack.StackStatus !== "REVIEW_IN_PROGRESS") continue;
            delete stack.ChangeSetId;
            delete stack.Parameters;
          }
        }
        edit?.(action, out as Record<string, unknown>);
        return out;
      },
    });
    const stopped = async () => {
      const { files, withApplier } = applierRelease();
      let stop = true;
      const e = bootstrapEstate({
        reviewShells: true,
        beforeExecute(_stack, call) {
          if (stop && String(call.ChangeSetName).includes("/wd-applier-create-")) {
            stop = false;
            throw new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
          }
        },
      });
      const args = input({ files, release: withApplier, applierReservation: "no" });
      expect(await runA02(deps(asLive(e.aws)), args)).toMatchObject({ state: "refused" });
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
      return { e, args, withApplier };
    };
    const applierWrites = (aws: ReturnType<typeof bootstrapEstate>["aws"], from: number) =>
      aws.calls
        .slice(from)
        .filter(
          ({ action, input }) =>
            /^(Create|Execute|Delete)/.test(action) && String(input.StackName).includes("wardensec-applier"),
        );

    it("sees the record as this setup's and finishes A02", async () => {
      const { e, args, withApplier } = await stopped();
      const live = asLive(e.aws);
      expect(await bootstrapBlocker(live, withApplier, "us-east-1")).toBeNull();
      const result = await runA02(deps(live), args);
      expect(result.state, JSON.stringify(result)).toBe("done");
      expect(e.stacks.get("wardensec-applier")?.status).toMatch(/_COMPLETE$/);
      expect(e.stacks.get("wardensec-applier")?.parameters.InstallId).toBe("abcd2345");
    });

    it("refuses a record whose change set names another install, and writes nothing to it", async () => {
      const { e, args, withApplier } = await stopped();
      const foreign = asLive(e.aws, (action, out) => {
        if (action !== "DescribeChangeSet" || !Array.isArray(out.Parameters)) return;
        for (const p of out.Parameters as { ParameterKey?: string; ParameterValue?: string }[])
          if (p.ParameterKey === "InstallId") p.ParameterValue = "zzzz2345";
      });
      expect(await bootstrapBlocker(foreign, withApplier, "us-east-1")).toMatchObject({
        code: "BOOTSTRAP_STACK_EXISTS",
        detail: "The applier stack does not belong to this administrator setup.",
      });
      const from = e.aws.calls.length;
      expect(await runA02(deps(foreign), args)).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
      expect(applierWrites(e.aws, from)).toEqual([]);
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
    });

    it("refuses a record with no change set left to prove it", async () => {
      const { e, withApplier } = await stopped();
      const empty = asLive(e.aws, (action, out) => {
        if (action === "ListChangeSets") out.Summaries = [];
      });
      expect(await bootstrapBlocker(empty, withApplier, "us-east-1")).toMatchObject({
        code: "BOOTSTRAP_STACK_EXISTS",
      });
    });

    // Every page counts: an own proposal on page one never vouches for another install's on page two, and a later page
    // or a description that cannot be read leaves the record unread, never ours and never foreign.
    const second = `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:changeSet/wd-applier-create-${"c".repeat(32)}/00000000-0000-0000-0000-00000000000f`;
    const paged = (
      e: ReturnType<typeof bootstrapEstate>,
      how: "foreign" | "unlisted" | "undescribed",
    ): ReturnType<typeof bootstrapEstate>["aws"] => {
      const live = asLive(e.aws);
      const stackId = e.stackIdOf("wardensec-applier");
      return {
        calls: live.calls,
        async call(service, action, request, output, opts) {
          if (action === "ListChangeSets" && request.NextToken === "page-2") {
            if (how === "unlisted") throw new AwsCallError("cloudformation", action, "AccessDenied", 403);
            return { Summaries: [{ StackId: stackId, ChangeSetId: second, ExecutionStatus: "AVAILABLE" }] } as never;
          }
          if (action === "DescribeChangeSet" && request.ChangeSetName === second) {
            if (how === "undescribed") throw new AwsCallError("cloudformation", action, "AccessDenied", 403);
            return output.parse({
              ChangeSetId: second,
              ChangeSetName: `wd-applier-create-${"c".repeat(32)}`,
              StackId: stackId,
              Parameters: [{ ParameterKey: "InstallId", ParameterValue: "zzzz2345" }],
            });
          }
          const out = await live.call(service, action, request, output, opts);
          return action === "ListChangeSets" && request.NextToken === undefined
            ? ({ ...(out as object), NextToken: "page-2" } as never)
            : out;
        },
      };
    };
    it.each([
      ["a second page naming another install", "foreign", "BOOTSTRAP_STACK_EXISTS", "does not belong"],
      [
        "a second page that cannot be listed",
        "unlisted",
        "BOOTSTRAP_OUTPUT_UNREAD",
        "ListChangeSets answered AccessDenied",
      ],
      [
        "a second proposal that cannot be described",
        "undescribed",
        "BOOTSTRAP_OUTPUT_UNREAD",
        "DescribeChangeSet answered AccessDenied",
      ],
    ] as const)("reads every proposal page: %s", async (_how, how, code, words) => {
      const { e, args } = await stopped();
      const from = e.aws.calls.length;
      expect(await runA02(deps(paged(e, how)), args)).toMatchObject({
        state: "refused",
        code,
        detail: expect.stringContaining(words),
      });
      expect(applierWrites(e.aws, from)).toEqual([]);
      expect(e.stacks.get("wardensec-applier")?.status).toBe("REVIEW_IN_PROGRESS");
    });

    it("says the change sets were unread when they cannot be listed, never that the record is ours", async () => {
      const { e, withApplier } = await stopped();
      const live = asLive(e.aws);
      const denied: typeof live = {
        calls: live.calls,
        call(service, action, request, output, opts) {
          if (action === "ListChangeSets")
            return Promise.reject(new AwsCallError("cloudformation", "ListChangeSets", "AccessDenied", 403));
          return live.call(service, action, request, output, opts);
        },
      };
      expect(await bootstrapBlocker(denied, withApplier, "us-east-1")).toMatchObject({
        code: "BOOTSTRAP_OUTPUT_UNREAD",
        detail: expect.stringContaining("cloudformation:ListChangeSets answered AccessDenied"),
      });
    });
  });

  it("reads the four published versions from CloudFormation and explains the sequence", async () => {
    const { aws } = bootstrapEstate({
      gateOutputs: {
        GatePublishedVersion: "4",
        HandsPublishedVersion: "2",
        RetirePublishedVersion: "1",
        RetireKubePublishedVersion: "3",
      },
    });
    const lines = a02Lines(await runA02(deps(aws), input()));
    expect(lines).toContain("  wardensec-gate: published version 4.");
    expect(lines).toContain("  wardensec-gate-kube: published version 2.");
    expect(lines).toContain("  wardensec-gate-retire: published version 1.");
    expect(lines).toContain("  wardensec-gate-retire-kube: published version 3.");
    expect(lines).toContain("Lambda continues the version sequence for each fixed function name even after deletion.");
  });

  it("refuses BOOTSTRAP_ACCOUNT_HELD before any write when another Region's install holds the roles", async () => {
    const e = bootstrapEstate({ heldRoles: ["Wardensec-Installer"] });
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_ACCOUNT_HELD" });
    expect(e.aws.calls.filter((c) => !/^(Describe|Get|Simulate|Head|List)/.test(c.action))).toEqual([]);
    expect(e.stacks.size).toBe(0);
  });

  it.each(["wardensec-base", "wardensec-base-deploy", "wardensec-base-sign-in", "wardensec-boundaries"])(
    "refuses a resumed administrator stack with a service role: %s",
    async (name) => {
      const e = bootstrapEstate();
      expect((await runA02(deps(e.aws), input())).state).toBe("done");
      const base = e.stacks.get(name);
      if (!base) throw new Error("missing base fixture");
      base.role = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;
      expect(await bootstrapBlocker(e.aws, release, "eu-central-1")).toMatchObject({
        code: "BOOTSTRAP_STACK_EXISTS",
        detail: expect.stringContaining("service role"),
      });
      expect((await bootstrapSettled(e.aws)).missing).toContain(name);
    },
  );
  it.each(["InventoryRead", "InventoryBoundary", "inventoryREAD"])(
    "refuses a pre-existing administrator policy %s before any write",
    async (name) => {
      const { aws } = bootstrapEstate({ heldPolicies: [name] });
      const result = await bootstrapBlocker(aws, release, "eu-central-1");
      expect(result).toMatchObject({ code: "BOOTSTRAP_ACCOUNT_HELD", detail: expect.stringContaining(name) });
      expect(writes(aws)).toEqual([]);
    },
  );
  it("refuses BOOTSTRAP_OUTPUT_UNREAD when the account-wide roles cannot be read", async () => {
    const e = bootstrapEstate();
    const read = e.aws.call.bind(e.aws);
    e.aws.call = ((service: string, action: string, i: Record<string, unknown>, o: never) => {
      if (action === "GetRole") throw new AwsCallError("iam", "GetRole", "AccessDenied", 403);
      return read(service as never, action, i, o);
    }) as typeof e.aws.call;
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_OUTPUT_UNREAD" });
    expect(e.stacks.size).toBe(0);
  });

  it("reports an unread version rather than assuming a missing bootstrap output means version one", async () => {
    const { aws } = bootstrapEstate({ gateOutputs: { GatePublishedVersion: "invalid" } });
    const lines = a02Lines(await runA02(deps(aws), input()));
    expect(lines).toContain("  wardensec-gate: published version unread. Check the wardensec-gate stack outputs.");
  });

  it("creates the release store and the gate and seals the store inside the administrator's deploy window, closed when each settles; the base and the deploy policies need none", async () => {
    const e = bootstrapEstate();
    const world = new WindowWorld();
    const seen: string[] = [];
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "CreateChangeSet" || action === "ExecuteChangeSet") {
          const on = typeof input.StackName === "string" ? ` ${input.StackName}` : "";
          seen.push(`${action}${on} ${world.open() ? "open" : "closed"}`);
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(
      deps(aws, () => true, world),
      input(),
    );
    expect(out).toMatchObject({ state: "done" });
    expect(seen).toEqual([
      "CreateChangeSet wardensec-base closed",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base/00000000-0000-0000-0000-000000000001 closed",
      "CreateChangeSet wardensec-base-sign-in closed",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-sign-in/00000000-0000-0000-0000-000000000001 closed",
      "CreateChangeSet wardensec-boundaries closed",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-boundaries/00000000-0000-0000-0000-000000000001 closed",
      // The deploy role's policies are created under the administrator's own session, like the base.
      "CreateChangeSet wardensec-base-deploy closed",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-deploy/00000000-0000-0000-0000-000000000001 closed",
      // The release store runs as Wardensec-Deploy from its create on.
      "CreateChangeSet wardensec-release open",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-release/00000000-0000-0000-0000-000000000001 open",
      "CreateChangeSet wardensec-gate open",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-gate/00000000-0000-0000-0000-000000000001 open",
      // The seal, on the store, opens its own window too.
      "CreateChangeSet wardensec-release open",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-release/00000000-0000-0000-0000-000000000001 open",
    ]);
    // The base never runs as the role: every later update and its delete need no window.
    expect(e.stacks.get("wardensec-base")?.role).toBeUndefined();
    expect(e.stacks.get("wardensec-release")?.role).toBe(DEPLOY_ARN);
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  // CloudFormation runs a failed create's rollback as the stack's service role, Wardensec-Deploy: the window holds
  // through every *_IN_PROGRESS status and closes only at the terminal one.
  it("holds the gate's window through a rolled-back create until ROLLBACK_COMPLETE, then closes it", async () => {
    const e = bootstrapEstate();
    const world = new WindowWorld();
    const walk = ["CREATE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS", "ROLLBACK_IN_PROGRESS", "ROLLBACK_COMPLETE"];
    let executed = false;
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "ExecuteChangeSet" && world.open()) executed = true;
        const gate = e.stacks.get("wardensec-gate");
        if (action === "DescribeStacks" && input.StackName === "wardensec-gate" && executed && gate !== undefined) {
          gate.status = walk.length > 1 ? (walk.shift() ?? "") : (walk[0] ?? "");
          world.stack("us-east-1", "wardensec-gate", gate.status);
          world.calls.push(`read ${gate.status} ${world.open() ? "open" : "closed"}`);
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(
      deps(aws, () => true, world),
      input(),
    );
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
    expect(out.state === "refused" ? out.detail : "").toContain("ROLLBACK_COMPLETE");
    const reads = world.calls.filter((c) => c.startsWith("read "));
    expect(reads).toEqual([
      "read CREATE_IN_PROGRESS open",
      "read ROLLBACK_IN_PROGRESS open",
      "read ROLLBACK_IN_PROGRESS open",
      "read ROLLBACK_COMPLETE open",
    ]);
    // The change set's create window closed before the execute opened this one.
    const from = world.calls.indexOf("read CREATE_IN_PROGRESS open");
    const detach = world.calls.findIndex((c, i) => i > from && c.startsWith("DetachRolePolicy"));
    expect(detach).toBeGreaterThan(world.calls.indexOf("read ROLLBACK_COMPLETE open"));
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  it("refuses the gate's create when the window is busy, submitting nothing for the gate", async () => {
    const e = bootstrapEstate();
    const world = new WindowWorld();
    const live = Math.floor(world.nowMs / 1000) + 600;
    for (let i = 0; i < 10; i++) world.tags.set(`wardensec:window:gate:${i.toString(16).padStart(16, "0")}`, `${live}`);
    const out = await runA02(
      deps(e.aws, () => true, world),
      input(),
    );
    expect(out).toMatchObject({ state: "refused", code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect(writes(e.aws)).not.toContain("CreateChangeSet wardensec-gate");
    expect(world.attached.size).toBe(0);
  });

  it("prints the window's own reason when the gate's window stopped and its close found another marker", async () => {
    const e = bootstrapEstate();
    const world = new WindowWorld();
    const other = { region: "us-east-1", stack: "wardensec-address", token: "other-operation" };
    const hold = "The serial window advanced during its read.";
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "CreateChangeSet" && input.StackName === "wardensec-gate" && world.open()) {
          world.tags.set(markerKey(other), markerValue(other));
          world.stack(other.region, other.stack, "UPDATE_IN_PROGRESS");
          throw new WindowJournalHold(hold);
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(
      deps(aws, () => true, world),
      input(),
    );
    expect(out).toMatchObject({ state: "refused", code: "GATE_DEPLOY_WINDOW_REFUSED" });
    const detail = out.state === "refused" ? out.detail : "";
    expect(detail.startsWith(`${hold} Deploy-window cleanup on role/`), detail).toBe(true);
    expect(detail.split(hold)).toHaveLength(2);
  });

  it("creates the scanner's and the console's Pod Identity associations in the sign-in stack, untagged, and reads both back", async () => {
    const e = bootstrapEstate();
    const out = await runA02(deps(e.aws), input());
    expect(out.state).toBe("done");
    const signIn = e.aws.calls.find(
      (c) =>
        c.action === "CreateChangeSet" && (c.input as { StackName?: string }).StackName === "wardensec-base-sign-in",
    )?.input as { Parameters: { ParameterKey: string; ParameterValue: string }[] };
    expect(signIn.Parameters).toEqual(
      expect.arrayContaining([
        { ParameterKey: "Hosting", ParameterValue: "eks" },
        { ParameterKey: "ClusterName", ParameterValue: input().gate.ClusterName },
      ]),
    );
    const reads = e.aws.calls.filter((c) => c.service === "eks").map((c) => c.action);
    expect(reads.filter((a) => a === "DescribePodIdentityAssociation")).toHaveLength(2);
    expect(reads.filter((a) => a === "ListPodIdentityAssociations")).toHaveLength(2);
  });

  it("refuses a sign-in stack whose association EKS no longer holds as recorded, naming the association and the field", async () => {
    const e = bootstrapEstate({
      podIdentity: (made) =>
        made.map((a, i) => (i === 0 ? { ...a, roleArn: a.roleArn.replace("wardensec-pod-scanner", "Admin") } : a)),
    });
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_OUTPUT_UNREAD" });
    if (out.state === "refused")
      expect(out.detail).toMatch(/^The scanner's Pod Identity association arn:aws:eks:.* differs in role: /);
    // Nothing after the sign-in stack was made.
    expect(writes(e.aws)).not.toContain("CreateChangeSet wardensec-boundaries");
  });

  it("refuses to treat an ECS-defaulted, misnamed or output-missing sign-in stack as settled on an EKS install", async () => {
    const e = bootstrapEstate();
    expect((await runA02(deps(e.aws), input())).state).toBe("done");
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });

    const signIn = e.stacks.get("wardensec-base-sign-in");
    if (signIn === undefined) throw new Error("no sign-in stack");
    const savedParams = { ...signIn.parameters };

    // An ECS-defaulted sign-in stack on an EKS install (explicit ecs or omitted Hosting) is not settled.
    signIn.parameters = { ...savedParams, Hosting: "ecs", ClusterName: "" };
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-base-sign-in"] });

    const { Hosting: _h, ClusterName: _c, ...withoutHosting } = savedParams;
    signIn.parameters = withoutHosting;
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-base-sign-in"] });

    // A sign-in stack naming another cluster is not settled.
    signIn.parameters = { ...savedParams, ClusterName: "other-cluster" };
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-base-sign-in"] });

    // Missing or malformed association outputs are not settled even when Hosting and ClusterName match.
    signIn.parameters = savedParams;
    for (const drop of ["ScannerAssociationArn", "ConsoleAssociationArn"]) {
      const stripped: AwsCaller = {
        call: async (service, action, req, output, opts) => {
          const raw = await e.aws.call(service, action, req, z.unknown(), opts);
          if (
            service === "cloudformation" &&
            action === "DescribeStacks" &&
            req.StackName === "wardensec-base-sign-in"
          ) {
            const stack = (raw as { Stacks: { Outputs?: { OutputKey?: string; OutputValue?: string }[] }[] }).Stacks[0];
            if (stack?.Outputs) stack.Outputs = stack.Outputs.filter((o) => o.OutputKey !== drop);
          }
          return output.parse(raw);
        },
      };
      expect(await bootstrapSettled(stripped), drop).toEqual({
        settled: false,
        missing: ["wardensec-base-sign-in"],
      });
    }
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });
  });

  it("creates the base and the release store, puts the gate zip and template at their keys, then creates the gate by TemplateURL", async () => {
    const e = bootstrapEstate();
    const d = deps(e.aws);
    const out = await runA02(d, input());
    expect(out).toMatchObject({ state: "done", installId: "abcd2345", releaseBucket: ESTATE_BUCKET });
    // The last two writes: the bootstrap is removed from the release store before genesis.
    expect(writes(e.aws)).toEqual([
      "CreateChangeSet wardensec-base",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-base-sign-in",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-sign-in/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-boundaries",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-boundaries/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-base-deploy",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-deploy/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-release",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-release/00000000-0000-0000-0000-000000000001",
      "PutObject",
      "PutObject",
      "CreateChangeSet wardensec-gate",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-gate/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-release",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-release/00000000-0000-0000-0000-000000000001",
    ]);
    // Every call is CloudFormation, one of the two S3 puts, IAM's simulation of passing Wardensec-Deploy, or the
    // read of the base's account-wide roles before any write; the change list was shown before each execute.
    expect(
      e.aws.calls.every(
        (c) =>
          c.service === "cloudformation" ||
          c.service === "s3" ||
          c.action === "DescribeResourcePolicies" ||
          (c.service === "cognito-idp" && ["DescribeUserPool", "UpdateUserPool"].includes(c.action)) ||
          c.action === "SimulatePrincipalPolicy" ||
          c.action === "GetRole" ||
          c.action === "ListPolicies" ||
          // The administrator's two Pod Identity associations, read back after the sign-in stack makes them.
          (c.service === "eks" && ["DescribePodIdentityAssociation", "ListPodIdentityAssociations"].includes(c.action)),
      ),
    ).toBe(true);
    expect(d.confirm).toHaveBeenCalledTimes(7);

    const key = gateZipKey(sha256(ZIP));
    expect(key).toBe(`sha256/${sha256(ZIP)}`);
    // The template's key is the one A03's stock gives it: its content address.
    const tkey = releaseObjectKey(sha256(GATE));
    expect([...e.objects.keys()]).toEqual([key, tkey]);
    expect([...e.deploymentArtifacts.keys()]).toEqual([]);
    for (const put of e.aws.calls.filter((c) => c.action === "PutObject")) {
      expect(put.input).toMatchObject({ IfNoneMatch: "*", ExpectedBucketOwner: ESTATE_ACCOUNT });
      expect([ESTATE_BUCKET, `wardensec-templates-${ESTATE_ACCOUNT}-us-east-1-abcd2345`]).toContain(put.input.Bucket);
      // The bucket's own encryption: no per-object encryption asked for.
      expect(Object.keys(put.input).filter((k) => /^(ServerSideEncryption|SSE)/.test(k))).toEqual([]);
    }

    // The base: the administrator's IAM, and nothing of the bootstrap.
    expect(e.stacks.get("wardensec-base")?.parameters).toEqual({
      ConsoleHostname: "console.example.com",
      Hosting: "eks",
      InstallId: "abcd2345",
      InstallerTrust: "iam-role",
      InstallerPrincipals: ADMIN,
      NodeRoleArn: "",
    });
    // The release store: created with the administrator as the bootstrap, then emptied.
    const storeCreated = [...e.changeSets.values()].find((c) => c.stack === "wardensec-release" && c.update !== true);
    expect(storeCreated?.parameters.BootstrapPrincipalArn).toBe(ADMIN);
    expect(storeCreated?.role).toBe(DEPLOY_ARN);
    expect(Object.keys(storeCreated?.parameters ?? {}).sort()).toEqual([...RELEASE_PARAMETERS]);
    expect(e.stacks.get("wardensec-release")?.parameters).toMatchObject({
      InstallId: "abcd2345",
      BootstrapPrincipalArn: "",
      GateZipSha256: sha256(ZIP),
      GateTemplateSha256: sha256(GATE),
      NodeRoleArn: "",
    });
    const gate = e.stacks.get("wardensec-gate");
    expect(gate?.parameters).toMatchObject({
      InstallId: "abcd2345",
      GateBootstrap: "yes",
      GateZipKey: "stock",
      GateZipVersion: e.objects.get(key)?.version,
      GateZipSha256: sha256(ZIP),
      ReleaseBucket: ESTATE_BUCKET,
      OwnerEmail: "owner@example.com",
    });
    const gateCreate = e.aws.calls.find(
      (c) => c.action === "CreateChangeSet" && c.input.StackName === "wardensec-gate",
    );
    expect(gateCreate?.input.RoleARN).toBe(`arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`);
    observeCreate("Administrator bootstrap creation", gateCreate?.input);
    // Read from the release bucket, pinned to the version the put returned; never sent inline.
    expect(gateCreate?.input).not.toHaveProperty("TemplateBody");
    expect(gateCreate?.input.TemplateURL).toBe(
      `https://${ESTATE_BUCKET}.s3.us-east-1.amazonaws.com/${tkey}?versionId=${e.objects.get(tkey)?.version}`,
    );
    // What CloudFormation took is read back from the change set, before the operator is asked and before execute.
    const order = e.aws.calls.map((c) => `${c.action}${c.input.ChangeSetName === undefined ? "" : " cs"}`);
    const check = e.aws.calls.findIndex(
      (c) => c.action === "GetTemplate" && c.input.TemplateStage === "Original" && c.input.ChangeSetName !== undefined,
    );
    expect(check).toBeGreaterThan(order.indexOf("CreateChangeSet cs"));
    expect(e.aws.calls[check]?.input.ChangeSetName).toMatch(/:changeSet\/wd-bootstrap-/);
    const gateExecute = e.aws.calls.findIndex((c, i) => i > check && c.action === "ExecuteChangeSet");
    expect(gateExecute).toBeGreaterThan(check);
    expect(d.confirm).toHaveBeenCalledWith(
      expect.objectContaining({
        stack: "wardensec-gate",
        template: { file: "wardensec-gate.yaml", key: tkey, version: e.objects.get(tkey)?.version },
      }),
    );
    expect(out.steps).toContainEqual({ template: tkey, state: "put" });
    const baseCreate = e.aws.calls.find(
      (c) => c.action === "CreateChangeSet" && c.input.StackName === "wardensec-base",
    );
    observeCreate("Administrator bootstrap creation", baseCreate?.input);
    expect(baseCreate?.input).not.toHaveProperty("RoleARN");
  });

  it("continues the approved administrator phase after stopping before sign-in without duplicating the base", async () => {
    const e = bootstrapEstate();
    const stopped = await runA02(
      deps(e.aws, (stack) => stack !== "wardensec-base-sign-in"),
      input(),
    );
    expect(stopped).toMatchObject({ state: "not_executed", stack: "wardensec-base-sign-in" });
    expect([...e.stacks.keys()].filter((name) => e.stacks.get(name)?.status === "CREATE_COMPLETE")).toEqual([
      "wardensec-base",
    ]);
    const resumed = await runA02(deps(e.aws), input());
    expect(resumed.state, JSON.stringify(resumed)).toBe("done");
    expect(writes(e.aws).filter((v) => v === "CreateChangeSet wardensec-base")).toHaveLength(1);
    expect(e.stacks.get("wardensec-base-sign-in")?.parameters.EdgeClientId).toBe(
      e.stacks.get("wardensec-base")?.outputs.EdgeClientId,
    );
    expect(e.stacks.get("wardensec-boundaries")?.parameters.EdgeWebAclArn).toBe(
      e.stacks.get("wardensec-base-sign-in")?.outputs.EdgeWebAclArn,
    );
  });

  it("on a re-run finds what this release created and says already, creating nothing", async () => {
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    e.aws.calls.length = 0;
    const draw = vi.fn(() => "zzzz2222");
    const out = await runA02(deps(e.aws), input({ drawInstallId: draw }));
    expect(out).toMatchObject({
      state: "done",
      installId: "abcd2345",
      steps: [
        { stack: "wardensec-base", state: "already" },
        { stack: "wardensec-base-sign-in", state: "already" },
        { stack: "wardensec-boundaries", state: "already" },
        { stack: "wardensec-base-deploy", state: "already" },
        { stack: "wardensec-release", state: "already" },
        { zip: gateZipKey(sha256(ZIP)), state: "present" },
        { template: releaseObjectKey(sha256(GATE)), state: "present" },
        { stack: "wardensec-gate", state: "already" },
        { seal: "wardensec-release", state: "already" },
      ],
    });
    expect(draw).not.toHaveBeenCalled();
    // The release store names no administrator now, so a re-run reads the zip back and puts nothing.
    expect(writes(e.aws)).toEqual([]);
  });

  it("draws no id beside Warden stacks whose base is gone, and writes nothing", async () => {
    const e = bootstrapEstate();
    e.stacks.set("wardensec-cluster", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: "zdwjx3gv" },
      outputs: {},
    });
    const draw = vi.fn(() => "zzzz2222");
    const out = await runA02(deps(e.aws), input({ drawInstallId: draw }));
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
    expect(out.state === "refused" ? out.detail : "").toMatch(
      /^there is no stack wardensec-base in this Region, yet wardensec-cluster \(install zdwjx3gv\) is here/,
    );
    expect(draw).not.toHaveBeenCalled();
    expect(writes(e.aws)).toEqual([]);
  });

  it("refuses a re-run when a stack beside the base carries another id, naming both", async () => {
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    e.stacks.set("wardensec-hub", { status: "CREATE_COMPLETE", parameters: { InstallId: "yr7s73ms" }, outputs: {} });
    e.aws.calls.length = 0;
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_STACK_EXISTS",
      detail:
        "stack wardensec-base carries install abcd2345, but wardensec-hub carries yr7s73ms: one install's stacks must carry one id, so nothing runs until the stack carrying another id is removed",
    });
    expect(writes(e.aws)).toEqual([]);
  });

  it("rolls back a newly created pool if the administrator base fails, without protecting it or starting another stack", async () => {
    const template = parseTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml", "utf8"));
    const resources = template.Resources as Record<string, CfnObject>;
    const pool = resources.UserPool as CfnObject;
    const physicalPools = new Set<string>();
    const e = bootstrapEstate({
      afterExecute(stack) {
        if (stack !== "wardensec-base") throw new Error("a later stack started");
        const base = e.stacks.get(stack);
        if (!base?.outputs.EdgeUserPoolId) throw new Error("missing new pool");
        const id = base.outputs.EdgeUserPoolId;
        physicalPools.add(id);
        if (
          pool.DeletionPolicy === "RetainExceptOnCreate" &&
          (pool.Properties as CfnObject).DeletionProtection === "INACTIVE"
        )
          physicalPools.delete(id);
        base.status = "ROLLBACK_COMPLETE";
        base.outputs = {};
      },
    });
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
    expect(physicalPools.size).toBe(0);
    expect(pool.UpdateReplacePolicy).toBe("Retain");
    expect(Object.values(resources).filter((r) => r.DeletionPolicy === "Retain")).toEqual([]);
    expect(e.aws.calls.some((c) => c.action === "UpdateUserPool")).toBe(false);
    expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
  });

  it.each([
    ["ecs", "exists"],
    ["eks", "exists"],
    ["ecs", "denied"],
    ["eks", "denied"],
  ] as const)("on %s refuses a signed-code bucket that %s before its first change set", async (hosting, reason) => {
    const e = bootstrapEstate();
    const bucket = `wardensec-signed-${ESTATE_ACCOUNT}-abcd2345`;
    const call = e.aws.call.bind(e.aws);
    const seen: string[] = [];
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "s3" && action === "HeadBucket" && params.Bucket === bucket) {
        seen.push(String(params.ExpectedBucketOwner));
        if (reason === "denied") throw new AwsCallError("s3", "HeadBucket", "AccessDenied", 403);
        return Promise.resolve(schema.parse({}));
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    const files = { ...FILES, "wardensec-base-deploy-ecs.yaml": DEPLOY };
    const verified = verifiedWith(
      Object.fromEntries(
        Object.entries(files).map(([name, bytes]) => [
          name,
          {
            bytes,
            delivery: name === "wardensec-gate.yaml" || name.endsWith(".zip") ? ["bucket"] : ["inline"],
          },
        ]),
      ),
    );
    const defaultGate = input().gate;
    const gate =
      hosting === "ecs"
        ? {
            ...defaultGate,
            Hosting: hosting,
            ClusterName: "",
            VpcId: "",
            ClusterSecurityGroupId: "",
            PrivateSubnetIds: "",
          }
        : defaultGate;
    const out = await runA02(deps(e.aws), input({ files, release: verified, gate }));
    expect(out).toMatchObject({ state: "refused", detail: expect.stringContaining(bucket) });
    expect(seen).toEqual([ESTATE_ACCOUNT]);
    expect(writes(e.aws)).toEqual([]);
  });

  it.each([
    "wardensec-state-" + ESTATE_ACCOUNT + "-abcd2345",
    "wardensec-authority-" + ESTATE_ACCOUNT + "-abcd2345-g01",
    "wardensec-apply-" + ESTATE_ACCOUNT + "-us-east-1-abcd2345",
    "wardensec-templates-" + ESTATE_ACCOUNT + "-us-east-1-abcd2345",
    "wardensec-edge-logs-" + ESTATE_ACCOUNT + "-abcd2345",
  ])("stops before making a change set when a previous installation kept %s", async (bucket) => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    e.aws.call = (service, action, params, schema, opts) => {
      if (action === "HeadBucket" && params.Bucket === bucket) {
        expect(params.ExpectedBucketOwner).toBe(ESTATE_ACCOUNT);
        return Promise.resolve(schema.parse({}));
      }
      return call(service, action, params, schema, opts);
    };
    const result = await runA02(deps(e.aws), input());
    expect(result).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_STACK_EXISTS",
      detail: expect.stringContaining(bucket),
    });
    expect(writes(e.aws)).toEqual([]);
  });

  it.each(["present", "denied", "absent"])(
    "checks a previous ledger alias before creating the base (%s)",
    async (state) => {
      const e = bootstrapEstate();
      const signed = signedClientOf({
        credentials: () => Promise.resolve(CREDS),
        transport: (request) => {
          expect(request.headers["x-amz-target"]).toBe("TrentService.DescribeKey");
          expect(JSON.parse(request.body.toString())).toEqual({ KeyId: "alias/wardensec-ledger-abcd2345" });
          return Promise.resolve(
            state === "present"
              ? jsonAnswer({ KeyMetadata: {} })
              : jsonAnswer({ __type: state === "denied" ? "AccessDeniedException" : "NotFoundException" }, 400),
          );
        },
      });
      const result = await runA02(
        { ...deps(e.aws), ledgerAliasExists: (alias) => ledgerAliasExists(signed, "us-east-1", alias) },
        input(),
      );
      if (state === "absent") expect(result).toMatchObject({ state: "done" });
      else {
        expect(result).toMatchObject({
          state: "refused",
          code: state === "present" ? "BOOTSTRAP_STACK_EXISTS" : "BOOTSTRAP_OUTPUT_UNREAD",
        });
        expect(writes(e.aws)).toEqual([]);
      }
    },
  );

  it("activates deletion protection after the exact base settles, preserving settings, and checks the readback", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    e.aws.call = ((service, action, params, schema, opts) => {
      if (action === "UpdateUserPool") {
        expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
        const base = e.stacks.get("wardensec-base");
        expect(base?.status).toBe("CREATE_COMPLETE");
        expect(params).toMatchObject({
          UserPoolId: base?.outputs.EdgeUserPoolId,
          AutoVerifiedAttributes: ["email"],
          DeletionProtection: "ACTIVE",
        });
        // A successful service response whose readback differs must not allow a later stack.
        return Promise.resolve(schema.parse({}));
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_POOL_PROTECTION" });
    expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
    e.aws.call = call;
    expect((await runA02(deps(e.aws), input())).state).toBe("done");
    const poolCalls = e.aws.calls.filter((c) => c.service === "cognito-idp").map((c) => c.action);
    expect(poolCalls.slice(-3)).toEqual(["DescribeUserPool", "UpdateUserPool", "DescribeUserPool"]);
  });

  it.each(["AutoVerifiedAttributes", "MfaConfiguration", "Policies.PasswordPolicy"] as const)(
    "stops before sign-in provisioning when Cognito activates protection but drops %s",
    async (field) => {
      const e = bootstrapEstate();
      const call = e.aws.call.bind(e.aws);
      let writes = 0;
      e.aws.call = ((service, action, params, schema, opts) => {
        if (service === "cognito-idp" && action === "UpdateUserPool") {
          expect(params).toMatchObject({
            AutoVerifiedAttributes: ["email"],
            MfaConfiguration: "ON",
            Policies: { PasswordPolicy: { MinimumLength: 16 } },
            DeletionProtection: "ACTIVE",
          });
          const stored = { ...params };
          if (field === "Policies.PasswordPolicy") {
            stored.Policies = { SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } };
          } else delete stored[field];
          writes++;
          return call(service, action, stored, schema, opts);
        }
        return call(service, action, params, schema, opts);
      }) as typeof e.aws.call;
      const out = await runA02(deps(e.aws), input());
      expect(writes).toBe(1);
      expect(out).toMatchObject({
        state: "refused",
        code: "BOOTSTRAP_POOL_PROTECTION",
        detail: expect.stringContaining(field),
      });
      expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
    },
  );

  it("resumes after an interrupted first run: the base is this release's, the gate is still to make", async () => {
    const e = bootstrapEstate();
    await runA02(
      deps(e.aws, (s) => s !== "wardensec-gate"),
      input(),
    );
    expect(e.stacks.has("wardensec-gate")).toBe(false);
    const out = await runA02(deps(e.aws), input());
    expect(out.state).toBe("done");
    expect(e.stacks.get("wardensec-gate")?.status).toBe("CREATE_COMPLETE");
  });

  it("refuses a base, deploy-policy, release store or gate stack this release's bootstrap did not create, before any write", async () => {
    for (const [stack, changeSetId] of [
      ["wardensec-base", undefined],
      ["wardensec-base-deploy", undefined],
      ["wardensec-release", undefined],
      ["wardensec-gate", undefined],
      [
        "wardensec-base",
        `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/${bootstrapChangeSetName("f".repeat(64), "wardensec-base")}/1`,
      ],
    ] as const) {
      const e = bootstrapEstate({
        stacks: {
          [stack]: {
            status: "CREATE_COMPLETE",
            ...(changeSetId === undefined ? {} : { changeSetId }),
            parameters: {},
            outputs: {},
          },
        },
      });
      const out = await runA02(deps(e.aws), input());
      expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
      expect(writes(e.aws)).toEqual([]);
    }
  });

  it("refuses a base an intruder created under this release's change set name with its own template", async () => {
    // The change set name is built from public inputs. The intruder's base trusts them: never "already", no zip put,
    // no gate created under their Wardensec-Deploy.
    const ours = `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/${bootstrapChangeSetName(release.release_sha256, "wardensec-base")}/1`;
    const e = bootstrapEstate({
      stacks: {
        "wardensec-base": {
          status: "CREATE_COMPLETE",
          changeSetId: ours,
          template: "AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {Trust: {}}\n",
          parameters: { InstallId: "abcd2345" },
          outputs: {
            InstallId: "abcd2345",
            ReleaseBucketName: ESTATE_BUCKET,
            DeployRoleArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`,
          },
        },
      },
    });
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
    expect(writes(e.aws)).toEqual([]);
    expect(e.aws.calls.some((c) => c.action === "GetTemplate" && c.input.TemplateStage === "Original")).toBe(true);
  });

  it("refuses a release store with the release's template whose decided values are not this act's", async () => {
    const e = bootstrapEstate();
    // Stopped before the seal: the store still names a bootstrap, and here not this session.
    await runA02(
      deps(e.aws, (s) => s !== "wardensec-gate"),
      input(),
    );
    const store = e.stacks.get("wardensec-release");
    if (store === undefined) throw new Error("no store");
    store.parameters = { ...store.parameters, BootstrapPrincipalArn: `arn:aws:iam::${ESTATE_ACCOUNT}:role/Intruder` };
    e.aws.calls.length = 0;
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
    expect(writes(e.aws)).toEqual([]);
  });

  // The tree's one update of its own is the release store's removal of the bootstrap, so the store is settled once that
  // update completed and it names no bootstrap; the gate only when created; the base whenever it has settled.
  it("counts the gate settled only when created, the store only once it names no bootstrap, the base once settled", async () => {
    for (const status of ["UPDATE_ROLLBACK_COMPLETE", "UPDATE_IN_PROGRESS"]) {
      const e = bootstrapEstate();
      await runA02(deps(e.aws), input());
      expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });
      const store = e.stacks.get("wardensec-release");
      const base = e.stacks.get("wardensec-base");
      if (store !== undefined) store.status = status;
      if (base !== undefined) base.status = status;
      expect(await bootstrapSettled(e.aws)).toEqual({
        settled: false,
        missing: ["wardensec-base", "wardensec-release"],
      });
      const gate = e.stacks.get("wardensec-gate");
      if (store !== undefined) store.status = "UPDATE_COMPLETE";
      if (base !== undefined) base.status = "UPDATE_COMPLETE";
      // The gate's own update on the template and zip the release store holds is settled; one on a template the store
      // does not hold is not.
      if (gate !== undefined) gate.status = "UPDATE_COMPLETE";
      expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });
      if (gate !== undefined) gate.template = "AWSTemplateFormatVersion: '2010-09-09'\nDescription: other\n";
      expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-gate"] });
    }
    const e = bootstrapEstate();
    await runA02(
      deps(e.aws, () => true),
      input(),
    );
    const store = e.stacks.get("wardensec-release");
    if (store !== undefined) store.parameters = { ...store.parameters, BootstrapPrincipalArn: ADMIN };
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-release"] });
  });

  // The gate updates its own stack through its own checked plans: A06c's AuthorityBucket, the 72-hour sweep's
  // GateBootstrap, genesis's GenesisHash. Each leaves it UPDATE_COMPLETE under another change set.
  const gateUpdates: [string, Record<string, string>][] = [
    ["A06c", { AuthorityBucket: `wardensec-authority-${ESTATE_ACCOUNT}-abcd2345` }],
    ["sweep", { GateBootstrap: "no" }],
    ["genesis", { GenesisHash: "a".repeat(64) }],
  ];
  const gateUpdate = (
    e: ReturnType<typeof bootstrapEstate>,
    by: string,
    set: Record<string, string>,
    status: string,
  ) => {
    const gate = e.stacks.get("wardensec-gate");
    if (gate === undefined) throw new Error("no gate");
    e.stacks.set("wardensec-gate", {
      ...gate,
      status,
      changeSetId: `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/wd-gate-${by}/9`,
      parameters: { ...gate.parameters, ...set },
    });
  };

  it("keeps A02 verified and a re-run a no-op after each of the gate's own updates, rolled back or not", async () => {
    for (const status of ["UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]) {
      const e = bootstrapEstate();
      expect((await runA02(deps(e.aws), input())).state).toBe("done");
      for (const [by, set] of gateUpdates) {
        gateUpdate(e, by, set, status);
        expect(await bootstrapSettled(e.aws), by).toEqual({ settled: true, missing: [] });
        expect(await bootstrapBlocker(e.aws, release, "eu-central-1"), by).toBeNull();
        const writes = e.aws.calls.length;
        const again = await runA02(deps(e.aws), input());
        expect(again, by).toMatchObject({ state: "done", installId: "abcd2345" });
        expect(again.steps, by).toContainEqual({ stack: "wardensec-gate", state: "already" });
        expect(again.steps, by).toContainEqual({ seal: "wardensec-release", state: "already" });
        expect(
          e.aws.calls
            .slice(writes)
            .filter((c) => ["CreateChangeSet", "ExecuteChangeSet", "PutObject", "DeleteStack"].includes(c.action)),
          by,
        ).toEqual([]);
      }
    }
  });

  it.each(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"])(
    "does not mark a clusterless or hybrid EKS gate done at %s",
    async (status) => {
      const e = bootstrapEstate();
      expect((await runA02(deps(e.aws), input())).state).toBe("done");
      const gate = e.stacks.get("wardensec-gate");
      if (gate === undefined) throw new Error("no gate");
      gateUpdate(e, "clusterless", { ClusterName: "" }, status);
      expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-gate"] });
      expect(await bootstrapBlocker(e.aws, release, "eu-central-1")).toMatchObject({
        detail: expect.stringContaining("holds neither an EKS cluster and its network settings nor ECS hosting"),
      });

      // A hybrid template may still have a live cluster and the network values: it admits an empty cluster without the
      // rule that ties it to ECS hosting. Even stocked, it serves neither hosting.
      const hybrid = Buffer.from(GATE.toString().replace("  NoClusterOnEcs:\n", "  NoClusterRule:\n"));
      expect(hybrid).not.toEqual(GATE);
      const original = e.objects.get(`sha256/${sha256(GATE)}`);
      if (original === undefined) throw new Error("no stocked template");
      e.objects.set(`sha256/${sha256(hybrid)}`, {
        ...original,
        bytes: hybrid,
        checksum: Buffer.from(sha256(hybrid), "hex").toString("base64"),
      });
      e.stacks.set("wardensec-gate", { ...gate, status, template: hybrid.toString() });
      expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-gate"] });
    },
  );

  it("will not submit an EKS CREATE with empty hosting parameters", async () => {
    const e = bootstrapEstate();
    const valid = input();
    const out = await runA02(deps(e.aws), { ...valid, gate: { ...valid.gate, ClusterName: "" } });
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_PARAM_MISMATCH" });
    expect(e.aws.calls).toEqual([]);
  });

  it("does not adopt an updated gate that runs a zip or template the release store does not hold, or another install's", async () => {
    const cases: [string, (e: ReturnType<typeof bootstrapEstate>) => void][] = [
      ["zip", (e) => gateUpdate(e, "zip", { GateZipSha256: "b".repeat(64) }, "UPDATE_COMPLETE")],
      ["install", (e) => gateUpdate(e, "install", { InstallId: "zzzz2345" }, "UPDATE_COMPLETE")],
      [
        "role",
        (e) => {
          gateUpdate(e, "role", {}, "UPDATE_COMPLETE");
          const g = e.stacks.get("wardensec-gate");
          if (g !== undefined) g.role = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Other`;
        },
      ],
    ];
    for (const [what, change] of cases) {
      const e = bootstrapEstate();
      expect((await runA02(deps(e.aws), input())).state).toBe("done");
      change(e);
      expect(await bootstrapSettled(e.aws), what).toEqual({ settled: false, missing: ["wardensec-gate"] });
      const again = await runA02(deps(e.aws), input());
      expect(again, what).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
    }
  });

  // The attended form of the unattended walk's "remove the bootstrap". A launch install keeps no put grant for
  // the administrator past A02, so BootstrapPrincipalArn is empty when genesis is signed.
  it("removes the bootstrap from the release store once the gate exists, on the store's own template, every other value kept", async () => {
    const e = bootstrapEstate();
    const d = deps(e.aws);
    const out = await runA02(d, input());
    expect(out.state).toBe("done");
    expect(out.steps.at(-1)).toEqual({ seal: "wardensec-release", state: "removed" });
    const seal = e.aws.calls.filter((c) => c.action === "CreateChangeSet").at(-1);
    expect(seal?.input).toMatchObject({
      StackName: "wardensec-release",
      ChangeSetType: "UPDATE",
      UsePreviousTemplate: true,
    });
    expect(seal?.input).not.toHaveProperty("TemplateBody");
    expect(seal?.input).toHaveProperty("RoleARN", `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`);
    const params = seal?.input.Parameters as {
      ParameterKey: string;
      ParameterValue?: string;
      UsePreviousValue?: boolean;
    }[];
    for (const p of params) {
      if (p.ParameterKey === "BootstrapPrincipalArn")
        expect(p).toEqual({ ParameterKey: p.ParameterKey, ParameterValue: "" });
      else expect(p).toEqual({ ParameterKey: p.ParameterKey, UsePreviousValue: true });
    }
    // The order: the gate exists before the bootstrap goes, and the operator saw the change list first.
    const order = writes(e.aws);
    expect(order.lastIndexOf("CreateChangeSet wardensec-gate")).toBeLessThan(
      order.lastIndexOf("CreateChangeSet wardensec-release"),
    );
    expect(d.confirm).toHaveBeenLastCalledWith(expect.objectContaining({ stack: "wardensec-release", removal: true }));
    // What genesis will find: the store names no bootstrap, and the administrator can put nothing into the bucket.
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });
  });

  it("stops with the bootstrap kept, and says so, when the operator does not confirm its removal", async () => {
    const e = bootstrapEstate();
    let n = 0;
    const out = await runA02(
      deps(e.aws, () => {
        n += 1;
        return n < 7;
      }),
      input(),
    );
    expect(out).toMatchObject({ state: "not_executed", stack: "wardensec-release" });
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe(ADMIN);
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-release"] });
    // A second run removes it.
    const again = await runA02(deps(e.aws), input());
    expect(again.state).toBe("done");
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
  });

  it("refuses a changed template before any call", async () => {
    const e = bootstrapEstate();
    const changed = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: gate\nResources: {X: {}}\n");
    const out = await runA02(deps(e.aws), input({ files: { ...FILES, "wardensec-gate.yaml": changed } }));
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_TEMPLATE_MISMATCH" });
    expect(e.aws.calls).toEqual([]);
  });

  it("refuses a gate zip whose hash differs from the release's line, before any call", async () => {
    const e = bootstrapEstate();
    const out = await runA02(deps(e.aws), input({ files: { ...FILES, "wardensec-gate.zip": enc("PK other") } }));
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_ZIP_MISMATCH" });
    expect(e.aws.calls).toEqual([]);
  });

  it("stops when the zip key already holds a different object, and creates no gate", async () => {
    const e = bootstrapEstate({
      objects: {
        [gateZipKey(sha256(ZIP))]: { bytes: enc("x"), checksum: "AAAA", version: "v9", sse: "AES256" },
      },
    });
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_ZIP_TAMPERED" });
    expect(e.stacks.has("wardensec-gate")).toBe(false);
  });

  it("refuses to execute the gate when the template CloudFormation took is not the verified file", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    // CloudFormation holds other bytes for the change set than the verified file: whatever happened between the put
    // and the read, it is not what was verified.
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, i, output, opts) =>
        action === "GetTemplate" && i.ChangeSetName !== undefined
          ? call(service, action, i, output, opts).then(() =>
              output.parse({ TemplateBody: "AWSTemplateFormatVersion: '2010-09-09'\nResources: {Other: {}}\n" }),
            )
          : call(service, action, i, output, opts)) as typeof e.aws.call,
    });
    const d = deps(aws);
    const out = await runA02(d, input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_TEMPLATE_URL_MISMATCH" });
    if (out.state !== "refused") return;
    expect(out.detail).toContain("wardensec-gate.yaml");
    expect(out.detail).toMatch(/Nothing was executed/);
    expect(out.detail).toMatch(/Delete change set \S+:changeSet\/wd-bootstrap-\S+ without executing it/);
    expect(out.detail).toMatch(/then run warden setup again$/);
    expect(writes(e.aws)).not.toContain(
      `ExecuteChangeSet ${"arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-gate/00000000-0000-0000-0000-000000000001"}`,
    );
    expect(writes(e.aws).filter((w) => w.startsWith("ExecuteChangeSet arn:"))).toHaveLength(5);
    expect(d.confirm).not.toHaveBeenCalledWith(expect.objectContaining({ stack: "wardensec-gate" }));
    expect(e.stacks.has("wardensec-gate")).toBe(false);
  });

  it("refuses a gate template the release does not deliver from the bucket, or one too large to read, before any call", async () => {
    for (const r of [
      verifiedWith({
        "wardensec-base.yaml": { bytes: BASE, delivery: ["inline"] },
        "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY, delivery: ["inline"] },
        "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["inline"] },
        "wardensec-gate.zip": { bytes: ZIP },
      }),
      verifiedWith({
        "wardensec-base.yaml": { bytes: BASE, delivery: ["inline"] },
        "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
        "wardensec-base-deploy.yaml": { bytes: DEPLOY, delivery: ["bucket"] },
        "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
        "wardensec-gate.yaml": { bytes: GATE, delivery: ["bucket"] },
        "wardensec-gate.zip": { bytes: ZIP },
      }),
    ]) {
      const e = bootstrapEstate();
      const out = await runA02(deps(e.aws), input({ release: r }));
      expect(out).toMatchObject({ state: "refused" });
      expect(["BOOTSTRAP_NOT_IN_BUCKET", "BOOTSTRAP_NOT_INLINE"]).toContain(out.state === "refused" ? out.code : "");
      expect(e.aws.calls).toEqual([]);
    }
    const big = enc(`AWSTemplateFormatVersion: '2010-09-09'\n#${"x".repeat(1_000_000)}\nResources: {}\n`);
    const e = bootstrapEstate();
    const r = verifiedWith({
      "wardensec-base.yaml": { bytes: BASE, delivery: ["inline"] },
      "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-base-deploy.yaml": { bytes: DEPLOY, delivery: ["inline"] },
      "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
      "wardensec-gate.yaml": { bytes: big, delivery: ["bucket"] },
      "wardensec-gate.zip": { bytes: ZIP },
    });
    const out = await runA02(deps(e.aws), input({ release: r, files: { ...FILES, "wardensec-gate.yaml": big } }));
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_NOT_IN_BUCKET" });
    expect(e.aws.calls).toEqual([]);
  });

  it("stops when the template's key already holds a different object, and creates no gate", async () => {
    const e = bootstrapEstate({
      objects: {
        [releaseObjectKey(sha256(GATE))]: { bytes: enc("x"), checksum: "AAAA", version: "v9", sse: "AES256" },
      },
    });
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_TEMPLATE_TAMPERED" });
    expect(writes(e.aws)).not.toContain("CreateChangeSet wardensec-gate");
  });

  it("creates the gate from what A03 later stocks: the same object under the same key", async () => {
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    const tkey = releaseObjectKey(sha256(GATE));
    const before = e.objects.get(tkey);
    expect(before?.bytes).toEqual(GATE);
    // A03's stock puts every bucket file at its content address: here it meets A02's object and keeps it.
    const stocked = await stockObjects(
      {
        aws: stockAws(e),
        account: ESTATE_ACCOUNT,
        bucket: ESTATE_BUCKET,
        read: (n) => FILES[n] ?? null,
      },
      stockInput(),
    );
    expect(stocked.ok).toBe(true);
    if (!stocked.ok) return;
    expect(stocked.stocked.find((o) => o.what === "wardensec-gate.yaml")).toMatchObject({
      key: tkey,
      state: "present",
      version: before?.version,
    });
    expect(e.objects.get(tkey)).toBe(before);
  });

  it("executes nothing it was not told yes to", async () => {
    const e = bootstrapEstate();
    const out = await runA02(
      deps(e.aws, () => false),
      input(),
    );
    expect(out).toMatchObject({ state: "not_executed", stack: "wardensec-base" });
    expect(writes(e.aws)).toEqual(["CreateChangeSet wardensec-base"]);
  });

  it("refuses a value A02 decides itself when a caller supplies it", async () => {
    for (const k of ["GateZipKey", "GateZipVersion", "ReleaseBucket", "InstallId", "BootstrapPrincipalArn"]) {
      const e = bootstrapEstate();
      const i = input();
      const out = await runA02(deps(e.aws), { ...i, gate: { ...i.gate, [k]: "x" } });
      expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_PARAM_MISMATCH" });
      expect(e.aws.calls).toEqual([]);
    }
  });
});

// wardensec-base-deploy holds the deploy role's managed policies, created attached to no role. It lives beside the base
// (created right after it, before the gate that first runs as the role), takes exactly the base's InstallId and
// NodeRoleArn, and holds the base's values whenever A02 has run.
describe("act A02: the deploy role's policies beside the base", () => {
  const params = (c: { input: Record<string, unknown> } | undefined) =>
    c?.input.Parameters as { ParameterKey: string; ParameterValue?: string; UsePreviousValue?: boolean }[];
  const call = (aws: ReturnType<typeof bootstrapEstate>["aws"], stack: string, type: "CREATE" | "UPDATE") =>
    aws.calls.find(
      (c) => c.action === "CreateChangeSet" && c.input.StackName === stack && c.input.ChangeSetType === type,
    );

  it("holds deployment template approval to the install's hosting", () => {
    const ecs = Buffer.from("Resources: {} # Fargate deploy policies\n");
    const local = verifiedWith({
      "wardensec-base-sign-in.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-boundaries.yaml": { bytes: enc("Resources: {}\n"), delivery: ["inline"] },
      "wardensec-base-deploy.yaml": { bytes: DEPLOY, delivery: ["inline"] },
      "wardensec-base-deploy-ecs.yaml": { bytes: ecs, delivery: ["inline"] },
    });
    expect(templateRefusal("wardensec-base-deploy", local, ecs, "ecs")).toBeNull();
    expect(templateRefusal("wardensec-base-deploy", local, DEPLOY, "ecs")).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_TEMPLATE_MISMATCH",
    });
  });

  it("creates wardensec-base-deploy right after the base, before the gate zip and the gate, from the base's values", async () => {
    const e = bootstrapEstate();
    const i = input();
    const out = await runA02(deps(e.aws), {
      ...i,
      base: { ...i.base, NodeRoleArn: NODE, InstallerClusterName: i.gate.ClusterName ?? "" },
    });
    expect(out.state).toBe("done");
    expect(BOOTSTRAP_STACKS).toEqual([
      "wardensec-release-foundation",
      "wardensec-base",
      "wardensec-base-sign-in",
      "wardensec-boundaries",
      "wardensec-base-deploy",
      "wardensec-release",
      "wardensec-gate",
    ]);
    const w = writes(e.aws);
    expect(w.slice(0, 9)).toEqual([
      "CreateChangeSet wardensec-base",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-base-sign-in",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-sign-in/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-boundaries",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-boundaries/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-base-deploy",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-deploy/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-release",
    ]);
    expect(w.indexOf("CreateChangeSet wardensec-base-deploy")).toBeLessThan(
      w.indexOf("CreateChangeSet wardensec-gate"),
    );
    const c = call(e.aws, "wardensec-base-deploy", "CREATE");
    // Inline from the release's own bytes, under the administrator's own session: the role it serves has no grant yet.
    expect(c?.input).toMatchObject({
      TemplateBody: Buffer.from(DEPLOY).toString("utf8"),
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      ChangeSetName: bootstrapChangeSetName(release.release_sha256, "wardensec-base-deploy"),
    });
    expect(c?.input).not.toHaveProperty("RoleARN");
    expect(params(c)).toEqual([
      { ParameterKey: "ApprovedEksAuditLogGroupArn", ParameterValue: "" },
      { ParameterKey: "ApprovedPublicZoneId", ParameterValue: "" },
      { ParameterKey: "ApprovedTrailLogGroupArn", ParameterValue: "" },
      {
        ParameterKey: "EdgeUserPoolArn",
        ParameterValue: `arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Example123`,
      },
      {
        ParameterKey: "EdgeWebAclArn",
        ParameterValue:
          "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000002",
      },
      { ParameterKey: "Hosting", ParameterValue: "eks" },
      { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
      { ParameterKey: "InstallerClusterName", ParameterValue: i.gate.ClusterName },
      { ParameterKey: "NodeRoleArn", ParameterValue: NODE },
      { ParameterKey: "OwnVpcId", ParameterValue: "" },
    ]);
    expect(out.steps.slice(0, 4)).toEqual([
      { stack: "wardensec-base", state: "created" },
      { stack: "wardensec-base-sign-in", state: "created" },
      { stack: "wardensec-boundaries", state: "created" },
      { stack: "wardensec-base-deploy", state: "created" },
    ]);
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });
  });

  it("passes exactly the parameters the released template declares, each as the base declares it", () => {
    const read = (t: string) =>
      parseTemplate(readFileSync(new URL(`../../../infra/cloudformation/${t}`, import.meta.url), "utf8")) as {
        Parameters: Record<string, unknown>;
      };
    const base = read("wardensec-base.yaml").Parameters;
    for (const [file, hosting] of [
      ["wardensec-base-deploy.yaml", "eks"],
      ["wardensec-base-deploy-ecs.yaml", "ecs"],
    ] as const) {
      const deploy = read(file).Parameters;
      expect(
        [...BASE_DEPLOY_PARAMETERS, ...(hosting === "eks" ? ["InstallerClusterName", ...networkInputs] : [])].sort(),
      ).toEqual(Object.keys(deploy).sort());
      expect(deploy.Hosting).toMatchObject({ Default: hosting, AllowedValues: [hosting] });
      for (const k of ["InstallId", "NodeRoleArn"])
        expect(Object.fromEntries(Object.entries(deploy[k] ?? {}).filter(([key]) => key !== "Description")), k).toEqual(
          Object.fromEntries(Object.entries(base[k] ?? {}).filter(([key]) => key !== "Description")),
        );
    }
  });

  it("stops before the gate zip and the gate when the operator does not confirm it", async () => {
    const e = bootstrapEstate();
    const out = await runA02(
      deps(e.aws, (s) => s !== "wardensec-base-deploy"),
      input(),
    );
    expect(out).toMatchObject({ state: "not_executed", stack: "wardensec-base-deploy" });
    expect(writes(e.aws)).toEqual([
      "CreateChangeSet wardensec-base",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-base-sign-in",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-sign-in/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-boundaries",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-boundaries/00000000-0000-0000-0000-000000000001",
      "CreateChangeSet wardensec-base-deploy",
    ]);
    expect(e.stacks.has("wardensec-gate")).toBe(false);
    expect(await bootstrapSettled(e.aws)).toMatchObject({ settled: false });
  });

  it("refuses its template when the bytes differ from the release, before any call", async () => {
    const e = bootstrapEstate();
    const changed = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\nResources: {X: {}}\n");
    const out = await runA02(deps(e.aws), input({ files: { ...FILES, "wardensec-base-deploy.yaml": changed } }));
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_TEMPLATE_MISMATCH" });
    expect(e.aws.calls).toEqual([]);
  });

  it("is updated with the base: a re-run after the base took another node role brings it to the base's values", async () => {
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    // The administrator's own update of the base, keeping its template, names a borrowed node role.
    const base = e.stacks.get("wardensec-base");
    if (base === undefined) throw new Error("no base");
    base.parameters = { ...base.parameters, NodeRoleArn: NODE };
    expect(await bootstrapSettled(e.aws)).toEqual({
      settled: false,
      missing: ["wardensec-base-deploy", "wardensec-release"],
    });

    e.aws.calls.length = 0;
    const d = deps(e.aws);
    const out = await runA02(d, input());
    expect(out.state).toBe("done");
    // The release store follows too (its own test below).
    expect(writes(e.aws).slice(0, 2)).toEqual([
      "CreateChangeSet wardensec-base-deploy",
      "ExecuteChangeSet arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-base-deploy/00000000-0000-0000-0000-000000000001",
    ]);
    const c = call(e.aws, "wardensec-base-deploy", "UPDATE");
    expect(c?.input).toMatchObject({ UsePreviousTemplate: true, Capabilities: ["CAPABILITY_NAMED_IAM"] });
    expect(c?.input).not.toHaveProperty("TemplateBody");
    expect(c?.input).not.toHaveProperty("RoleARN");
    expect(params(c)).toEqual([
      { ParameterKey: "ApprovedEksAuditLogGroupArn", ParameterValue: "" },
      { ParameterKey: "ApprovedPublicZoneId", ParameterValue: "" },
      { ParameterKey: "ApprovedTrailLogGroupArn", ParameterValue: "" },
      {
        ParameterKey: "EdgeUserPoolArn",
        ParameterValue: `arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Example123`,
      },
      {
        ParameterKey: "EdgeWebAclArn",
        ParameterValue:
          "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000002",
      },
      { ParameterKey: "Hosting", ParameterValue: "eks" },
      { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
      { ParameterKey: "InstallerClusterName", ParameterValue: "" },
      { ParameterKey: "NodeRoleArn", ParameterValue: NODE },
      { ParameterKey: "OwnVpcId", ParameterValue: "" },
    ]);
    expect(d.confirm).toHaveBeenCalledWith(expect.objectContaining({ stack: "wardensec-base-deploy", follow: true }));
    expect(out.steps).toContainEqual({ stack: "wardensec-base-deploy", state: "updated" });
    expect(e.stacks.get("wardensec-base-deploy")?.parameters.NodeRoleArn).toBe(NODE);
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });

    // The updates are this tree's own: a further run finds the stacks ours and the base's, and writes nothing.
    e.aws.calls.length = 0;
    const again = await runA02(deps(e.aws), input());
    expect(again).toMatchObject({ state: "done" });
    expect(again.steps).toContainEqual({ stack: "wardensec-base-deploy", state: "already" });
    expect(writes(e.aws)).toEqual([]);
  });

  // The release store holds the base's NodeRoleArn (its repositories' pull grant): when an administrator's base update
  // names another (A05's node role), A02 brings the store to it as Wardensec-Deploy inside a window, and the store's
  // resources that read it may change, in place, and nothing else.
  it("brings the release store to the base's node role, as Wardensec-Deploy inside a window", async () => {
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    const base = e.stacks.get("wardensec-base");
    if (base === undefined) throw new Error("no base");
    base.parameters = { ...base.parameters, NodeRoleArn: NODE };
    expect((await bootstrapSettled(e.aws)).missing).toContain("wardensec-release");
    e.aws.calls.length = 0;
    const world = new WindowWorld();
    const seen: string[] = [];
    const inner = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, i, output, opts) => {
        if ((action === "CreateChangeSet" || action === "ExecuteChangeSet") && world.open()) seen.push(action);
        return inner(service, action, i, output, opts);
      }) as typeof e.aws.call,
    });
    const d = deps(aws, () => true, world);
    const out = await runA02(d, input());
    expect(out.state).toBe("done");
    expect(out.steps).toContainEqual({ stack: "wardensec-release", state: "updated" });
    const c = call(e.aws, "wardensec-release", "UPDATE");
    expect(c?.input).toMatchObject({ UsePreviousTemplate: true, RoleARN: DEPLOY_ARN });
    for (const p of params(c)) {
      if (p.ParameterKey === "NodeRoleArn") expect(p.ParameterValue).toBe(NODE);
      else expect(p).toEqual({ ParameterKey: p.ParameterKey, UsePreviousValue: true });
    }
    // Inside the window: the store's update, and nothing of the base-deploy's (the administrator's own session).
    expect(seen).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(world.attached.size).toBe(0);
    expect(d.confirm).toHaveBeenCalledWith(expect.objectContaining({ stack: "wardensec-release", follow: true }));
    expect(e.stacks.get("wardensec-release")?.parameters).toMatchObject({
      NodeRoleArn: NODE,
      BootstrapPrincipalArn: "",
    });
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: true, missing: [] });
    // The store's change list may touch only the resources that read those values.
    expect([...STORE_FOLLOW_CHANGES].sort()).toEqual(["ChartRepository", "ImageRepository"]);
    e.aws.calls.length = 0;
    const again = await runA02(deps(e.aws), input());
    expect(again.state).toBe("done");
    expect(writes(e.aws)).toEqual([]);
  });

  it("refuses the update when AWS would add, remove or replace anything, and executes nothing", async () => {
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    const base = e.stacks.get("wardensec-base");
    if (base === undefined) throw new Error("no base");
    base.parameters = { ...base.parameters, NodeRoleArn: NODE };
    e.aws.calls.length = 0;
    const replacing = {
      calls: e.aws.calls,
      call: ((service, action, i, output, opts) => {
        if (action !== "DescribeChangeSet") return e.aws.call(service, action, i, output, opts);
        e.aws.calls.push({ service, action, input: { ...i } });
        // An update whose change list replaces a policy.
        return Promise.resolve(
          output.parse({
            Status: "CREATE_COMPLETE",
            ExecutionStatus: "AVAILABLE",
            Changes: [
              {
                ResourceChange: {
                  Action: "Modify",
                  Scope: ["Properties"],
                  Details: [],
                  LogicalResourceId: "DeployPolicy1",
                  ResourceType: "AWS::IAM::ManagedPolicy",
                  Replacement: "True",
                },
              },
            ],
          }),
        );
      }) as typeof e.aws.call,
    };
    const d = deps(replacing as typeof e.aws);
    const out = await runA02(d, input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_FOLLOW_REFUSED" });
    expect(writes(e.aws)).toEqual(["CreateChangeSet wardensec-base-deploy"]);
    expect(d.confirm).not.toHaveBeenCalled();
  });

  it("counts it settled only when it exists, has settled and holds the base's InstallId and NodeRoleArn", async () => {
    for (const change of [
      (s: { status: string }) => {
        s.status = "UPDATE_ROLLBACK_COMPLETE";
      },
      (s: { parameters: Record<string, string> }) => {
        s.parameters = { ...s.parameters, InstallId: "zzzz2222" };
      },
    ]) {
      const e = bootstrapEstate();
      await runA02(deps(e.aws), input());
      const s = e.stacks.get("wardensec-base-deploy");
      if (s === undefined) throw new Error("no base-deploy");
      change(s as never);
      expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-base-deploy"] });
    }
    const e = bootstrapEstate();
    await runA02(deps(e.aws), input());
    e.stacks.delete("wardensec-base-deploy");
    expect(await bootstrapSettled(e.aws)).toEqual({ settled: false, missing: ["wardensec-base-deploy"] });
  });

  it("has a row on Where it lives, like every stack the tree creates", () => {
    for (const stack of BOOTSTRAP_STACKS) {
      const row = STACK_ROWS.find((r) => r.stack === stack);
      expect(row, stack).toBeDefined();
      expect(row?.place, stack).toBe("hub");
    }
    expect(STACK_ROWS.find((r) => r.stack === "wardensec-base-deploy")?.runs_as).toEqual([]);
  });
});

// The seal is the release store's one update. CloudFormation runs a stack's update as its service role, or as the caller
// when it has none, and ECR refuses a repository policy that would lock that caller out (unless forced, which
// CloudFormation cannot do), while S3 applies the bucket policy and then refuses the rollback. So the store
// is its own stack, run as Wardensec-Deploy from its create on, which every one of its policies admits to manage it:
// the seal touches only the bucket policy, and a rollback, run as the role too, can put the old one back. The base
// holds no resource policy at all, so it stays the administrator's own stack.
describe("the seal against the release store's own policies", () => {
  const file = new URL("../../../infra/cloudformation/wardensec-release.yaml", import.meta.url);
  const template = parseTemplate(readFileSync(file, "utf8"));
  const deploy = DEPLOY_ARN;
  const live = (bootstrap: string): Record<string, CfnObject> => {
    const base: Omit<NormaliseMap, "conditions"> = {
      pseudo: { "AWS::Partition": "aws", "AWS::AccountId": ESTATE_ACCOUNT, "AWS::Region": "eu-central-1" },
      refs: {
        InstallId: "abcd2345",
        BootstrapPrincipalArn: bootstrap,
        DeployRoleSuffix: "",
        GateZipSha256: "a".repeat(64),
        GateTemplateSha256: "c".repeat(64),
        NodeRoleArn: "",
        Retiring: "no",
        ReleaseBucket: ESTATE_BUCKET,
      },
      getAtts: {
        "ImageRepository.RepositoryUri": "uri",
        "ChartRepository.RepositoryUri": "uri",
      },
    };
    const map: NormaliseMap = { ...base, conditions: evaluateConditions(template, base) };
    return normalise(template.Resources as CfnValue, map) as Record<string, CfnObject>;
  };
  const policyOf = (r: Record<string, CfnObject>, id: string): Policy => {
    const props = (r[id] as CfnObject).Properties as CfnObject;
    const p = (props.PolicyDocument ?? props.RepositoryPolicyText) as unknown as Policy;
    return { ...p, Statement: p.Statement.map((st) => ({ Resource: "*", ...st })) };
  };
  const ALL: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  // The call each resource's update handler makes that its own policy governs.
  const SET: Record<string, string> = {
    ChartRepository: "ecr:SetRepositoryPolicy",
    ImageRepository: "ecr:SetRepositoryPolicy",
    ReleaseBucketPolicy: "s3:PutBucketPolicy",
  };
  const denied = (policy: Policy, principal: string, action: string) =>
    evaluate(
      policy,
      ALL,
      { principal, action, resource: action.startsWith("s3:") ? `arn:aws:s3:::${ESTATE_BUCKET}` : "*" },
      ESTATE_ACCOUNT,
    ).deniedBy;

  it("changes exactly the bucket policy, the one that names the bootstrap, and its change set may change nothing else", () => {
    const before = live(ADMIN);
    const after = live("");
    const changed = Object.keys(before).filter((id) => JSON.stringify(before[id]) !== JSON.stringify(after[id]));
    expect(changed.sort()).toEqual([...SEAL_CHANGES]);
    expect(SEAL_CHANGES).toEqual(["ReleaseBucketPolicy"]);
  });

  it("is created, sealed and rolled back as Wardensec-Deploy, the one principal each policy lets set it, before and after", async () => {
    const e = bootstrapEstate();
    const out = await runA02(deps(e.aws), input());
    expect(out.state).toBe("done");
    const seal = e.aws.calls.filter((c) => c.action === "CreateChangeSet").at(-1);
    expect(seal?.input).toMatchObject({ StackName: "wardensec-release", RoleARN: deploy });
    const caller = String(seal?.input.RoleARN);
    for (const [id, action] of Object.entries(SET)) {
      // The create's call, the seal's forward call and its rollback's: admitted under either policy.
      expect(denied(policyOf(live(ADMIN), id), caller, action), id).toEqual([]);
      expect(denied(policyOf(live(""), id), caller, action), id).toEqual([]);
      // Never the administrator's own session, before the seal or after: ECR's lockout check would refuse the policy
      // to any caller but the role, and S3 the rollback (the lockout a base holding these would meet).
      expect(denied(policyOf(live(ADMIN), id), ADMIN, action), id).toContain("OnlyDeployManages");
      expect(denied(policyOf(live(""), id), ADMIN, action), id).toContain("OnlyDeployManages");
    }
    // The role is the store's and the gate's; the base keeps none, so every update of it and its delete need no window.
    expect(e.stacks.get("wardensec-release")?.role).toBe(deploy);
    expect(e.stacks.get("wardensec-base")?.role).toBeUndefined();
    // The base declares no resource the store's policies govern, and no bootstrap.
    const baseT = parseTemplate(
      readFileSync(new URL("../../../infra/cloudformation/wardensec-base.yaml", import.meta.url), "utf8"),
    ) as { Parameters: Record<string, unknown>; Resources: Record<string, unknown> };
    for (const id of Object.keys(SET)) expect(baseT.Resources, id).not.toHaveProperty(id);
    expect(baseT.Parameters).not.toHaveProperty("BootstrapPrincipalArn");
  });

  it("passes exactly the parameters the released template declares", () => {
    expect([...RELEASE_PARAMETERS, "DeployRoleSuffix"].sort()).toEqual(
      Object.keys(template.Parameters as CfnObject).sort(),
    );
    expect(template.Parameters).toMatchObject({ DeployRoleSuffix: { Default: "" } });
  });

  it("is refused before any write when the session may not pass Wardensec-Deploy to CloudFormation", async () => {
    const user = `arn:aws:iam::${ESTATE_ACCOUNT}:user/Installer`;
    for (const passRole of ["implicitDeny", "explicitDeny"] as const) {
      const e = bootstrapEstate({ passRole });
      const out = await runA02(deps(e.aws), input({ principalArn: user, sessionAuth: "iam-access-key" }));
      expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_PASS_ROLE_REFUSED" });
      expect(writes(e.aws)).toEqual([]);
      const sim = e.aws.calls.find((c) => c.action === "SimulatePrincipalPolicy");
      expect(sim?.input).toMatchObject({
        PolicySourceArn: user,
        ActionNames: ["iam:PassRole"],
        ResourceArns: [deploy],
        ContextEntries: [
          {
            ContextKeyName: "iam:PassedToService",
            ContextKeyType: "string",
            ContextKeyValues: ["cloudformation.amazonaws.com"],
          },
        ],
      });
    }
  });
});

// An A02 that fails says why, what it left and the next step, and a re-run picks up from there.
describe("act A02 when a step fails", () => {
  const deploy = DEPLOY_ARN;

  it("holds the window through a seal that rolls back, prints the first failure and the next step, and seals on a re-run", async () => {
    const e = bootstrapEstate({ sealRollsBack: 1 });
    const world = new WindowWorld();
    const out = await runA02(
      deps(e.aws, () => true, world),
      input(),
    );
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
    if (out.state !== "refused") throw new Error("not refused");
    expect(out.detail).toContain("wardensec-release is UPDATE_ROLLBACK_COMPLETE");
    expect(out.detail).toContain("ReleaseBucketPolicy (AWS::S3::BucketPolicy) UPDATE_FAILED: Rate exceeded");
    expect(out.next?.join("\n")).toContain("still names your session");
    expect(out.next?.join("\n")).toContain("warden setup");
    // Nothing stayed open, and the store is as it was before the seal.
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe(ADMIN);
    expect(a02Lines(out).join("\n")).toContain("ReleaseBucketPolicy (AWS::S3::BucketPolicy) UPDATE_FAILED");

    // The same release again: everything it made is kept, and the seal runs under a fresh change set name.
    const again = await runA02(
      deps(e.aws, () => true, world),
      input(),
    );
    expect(again.state).toBe("done");
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
    const seals = e.aws.calls
      .filter((c) => c.action === "CreateChangeSet" && c.input.StackName === "wardensec-release")
      .map((c) => String(c.input.ChangeSetName));
    expect(seals).toHaveLength(3);
    expect(new Set(seals).size).toBe(3);
    expect(world.attached.size).toBe(0);
  });

  it("continues a stuck rollback as Wardensec-Deploy inside a window, then seals", async () => {
    const e = bootstrapEstate({ sealRollsBack: 1 });
    await runA02(deps(e.aws), input());
    const store = e.stacks.get("wardensec-release");
    if (store === undefined) throw new Error("no store");
    // A seal whose rollback CloudFormation could not finish.
    store.status = "UPDATE_ROLLBACK_FAILED";
    const world = new WindowWorld();
    const seen: string[] = [];
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, inp, output, opts) => {
        if (action === "ContinueUpdateRollback")
          seen.push(`${action} ${String(inp.RoleARN)} ${world.open() ? "open" : "closed"}`);
        return call(service, action, inp, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(
      deps(aws, () => true, world),
      input(),
    );
    expect(out.state).toBe("done");
    expect(seen).toEqual([`ContinueUpdateRollback ${deploy} open`]);
    expect(e.aws.calls.find((call) => call.action === "ContinueUpdateRollback")?.input.StackName).toBe(
      `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/wardensec-release/00000000-0000-0000-0000-000000000001`,
    );
    expect(e.stacks.get("wardensec-release")?.parameters.BootstrapPrincipalArn).toBe("");
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  describe.each(["ContinueUpdateRollback", "DeleteStack"] as const)("restarting A02 %s", (operation) => {
    it.each(["before send", "after send", "after reply"] as const)("recovers interruption %s", async (cutoff) => {
      const estate = bootstrapEstate();
      await expect(runA02(deps(estate.aws), input())).resolves.toMatchObject({ state: "done" });
      const name = operation === "DeleteStack" ? "wardensec-gate" : "wardensec-release";
      const stack = estate.stacks.get(name);
      if (!stack) throw new Error("Missing bootstrap fixture stack");
      const status = operation === "DeleteStack" ? "ROLLBACK_COMPLETE" : "UPDATE_ROLLBACK_FAILED";
      stack.status = status;
      const approved = await describeOneStack(estate.aws, name, true);
      if (!approved?.StackId) throw new Error("Missing approved stack identity");
      const saved = new Set<string>();
      const interrupted = new Error("Process exited");
      let sends = 0;
      let token: string | null = null;

      const run = (first: boolean) => {
        const world = new WindowWorld();
        world.op("us-east-1", name, token);
        const underlying = estate.aws.call.bind(estate.aws);
        const aws = Object.assign(Object.create(estate.aws) as typeof estate.aws, {
          call: (async (service, action, request, output, options) => {
            const result = await underlying(service, action, request, output, options);
            if (action === operation) {
              sends++;
              token = String(request.ClientRequestToken);
              world.op("us-east-1", name, token);
              if (first && cutoff === "after send") throw interrupted;
            }
            return result;
          }) as typeof estate.aws.call,
        });
        const receipts = {
          ...memoryChangeSetReceipts(),
          recordIntent(request: Readonly<Record<string, unknown>>) {
            const bytes = JSON.stringify(request);
            if (!bytes.includes(`"operation":"${operation}"`)) return true;
            if (request.outcome === "acknowledged") {
              if (first && cutoff === "after reply") throw interrupted;
              return true;
            }
            if (saved.has(bytes)) return false;
            saved.add(bytes);
            if (first && cutoff === "before send") throw interrupted;
            return true;
          },
        };
        return operation === "DeleteStack"
          ? runA02({ ...deps(aws, () => true, world), receipts }, input())
          : continueRollback(
              deps(aws, () => true, world),
              approved,
              ESTATE_ACCOUNT,
              { receipts },
            );
      };

      // The first process loses its result. The provider and the intent receipt survive the restart.
      await run(true).catch(() => undefined);
      expect(saved.size).toBe(1);
      const [intent] = [...saved];
      if (cutoff === "before send") {
        await expect(run(false)).resolves.toMatchObject({
          code: "BOOTSTRAP_STACK_FAILED",
          detail: expect.stringContaining("CFN_OUTCOME_UNKNOWN"),
        });
        expect(sends).toBe(0);
      } else {
        if (operation === "DeleteStack") await expect(run(false)).resolves.toMatchObject({ state: "done" });
        else await expect(run(false)).resolves.toBeNull();
        expect(sends).toBe(1);
      }
      expect([...saved]).toEqual([intent]);
    });
  });

  it("prints the gate's first failure, what A02 left and the next step when the gate's create rolls back", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: (async (service, action, inp, output, opts) => {
        const cs = action === "ExecuteChangeSet" ? e.changeSets.get(String(inp.ChangeSetName)) : undefined;
        const out = await call(service, action, inp, output, opts);
        const gate = e.stacks.get("wardensec-gate");
        if (cs?.stack === "wardensec-gate" && gate !== undefined) {
          gate.status = "ROLLBACK_COMPLETE";
          const t = { ClientRequestToken: String(inp.ClientRequestToken) };
          const stackEvent = (status: string) => ({
            LogicalResourceId: "wardensec-gate",
            ResourceType: "AWS::CloudFormation::Stack",
            ResourceStatus: status,
            ...t,
          });
          e.events.set("wardensec-gate", [
            // An earlier operation's failure, under another token, is not this one's.
            {
              LogicalResourceId: "Old",
              ResourceType: "AWS::SNS::Topic",
              ResourceStatus: "CREATE_FAILED",
              ResourceStatusReason: "old",
            },
            stackEvent("CREATE_IN_PROGRESS"),
            // As CloudFormation reports a resource whose configuration finished before it was created.
            {
              LogicalResourceId: "Alarm",
              ResourceType: "AWS::CloudWatch::Alarm",
              ResourceStatus: "CREATE_IN_PROGRESS",
              DetailedStatus: "CONFIGURATION_COMPLETE",
              ...t,
            },
            {
              LogicalResourceId: "Alarm",
              ResourceType: "AWS::CloudWatch::Alarm",
              ResourceStatus: "CREATE_COMPLETE",
              ...t,
            },
            {
              LogicalResourceId: "ImageCacheRule",
              ResourceType: "AWS::ECR::PullThroughCacheRule",
              ResourceStatus: "CREATE_FAILED",
              ResourceStatusReason:
                "Upstream registry URL and provided credential type do not match AKIA0000000000000000",
              ...t,
            },
            {
              LogicalResourceId: "Alarm",
              ResourceType: "AWS::CloudWatch::Alarm",
              ResourceStatus: "DELETE_FAILED",
              ResourceStatusReason: "later",
              ...t,
            },
            stackEvent("ROLLBACK_COMPLETE"),
          ]);
        }
        return out;
      }) as typeof e.aws.call,
    });
    const out = await runA02(deps(aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
    if (out.state !== "refused") throw new Error("not refused");
    // The page reads as AWS's: one operation id on every event of the execute, a detailed status where AWS gives one.
    const page = await e.aws.call(
      "cloudformation",
      "DescribeStackEvents",
      { StackName: "wardensec-gate" },
      z.object({ StackEvents: z.array(z.record(z.string(), z.unknown())) }),
    );
    const operation = page.StackEvents.filter((ev) => ev.ClientRequestToken !== undefined);
    expect(new Set(operation.map((ev) => ev.OperationId)).size).toBe(1);
    expect(operation[0]?.OperationId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(page.StackEvents.filter((ev) => ev.DetailedStatus === "CONFIGURATION_COMPLETE")).toHaveLength(1);
    expect(out.detail).toContain("wardensec-gate is ROLLBACK_COMPLETE");
    expect(out.detail).toContain(
      "the first failure: ImageCacheRule (AWS::ECR::PullThroughCacheRule) CREATE_FAILED: Upstream registry URL and provided credential type do not match",
    );
    expect(out.detail).toContain("[REDACTED:aws_access_key_id]");
    expect(out.detail).not.toContain("AKIA0000000000000000");
    const next = out.next?.join("\n") ?? "";
    // A delete by hand would run as Wardensec-Deploy, which holds nothing outside a window: A02 deletes it itself.
    expect(next).not.toContain("aws cloudformation delete-stack");
    expect(next).toContain(
      "Run warden setup again: A02 asks you, then deletes it as Wardensec-Deploy inside a deploy window",
    );
    expect(next).toContain("wardensec-release is made and still names your session");
    // Not a blocker: show says A02 can run.
    expect(await bootstrapBlocker(e.aws, release, "us-east-1")).toBeNull();
    // The same release again: A02 deletes the gate it left inside a window, then picks up at the gate.
    const world = new WindowWorld();
    const seen: string[] = [];
    const inner = e.aws.call.bind(e.aws);
    const watched = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, i, o, opts) => {
        if (action === "DeleteStack") seen.push(`${action} ${String(i.StackName)} ${world.open() ? "open" : "closed"}`);
        return inner(service, action, i, o, opts);
      }) as typeof e.aws.call,
    });
    const d = deps(watched, () => true, world);
    const again = await runA02(d, input());
    expect(again.state).toBe("done");
    expect(seen).toEqual([
      expect.stringMatching(
        /^DeleteStack arn:aws:cloudformation:us-east-1:[0-9]{12}:stack\/wardensec-gate\/[0-9a-f-]{36} open$/,
      ),
    ]);
    expect(again.steps).toContainEqual({ deleted: "wardensec-gate" });
    expect(d.confirm).toHaveBeenCalledWith(
      expect.objectContaining({ stack: "wardensec-gate", remove: { status: "ROLLBACK_COMPLETE" } }),
    );
    expect(e.stacks.get("wardensec-gate")?.status).toBe("CREATE_COMPLETE");
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  // The live ECS stop: the gate's create rolled back and DescribeStacks named no change set of A02's, so the very
  // next run said "this release's bootstrap did not create it" although BOOTSTRAP_STACK_FAILED had promised to delete
  // and make it again. This install's CREATE receipt for that exact stack proves it A02's own.
  it.each([
    { receipt: "own", proven: true },
    { receipt: "none", proven: false },
    { receipt: "another stack", proven: false },
    // The receipt matches, but the stack itself names another change set, or one that cannot be read: never ours.
    { receipt: "own, the stack naming previous-release", proven: false },
    { receipt: "own, the stack naming an unreadable change set", proven: false },
  ])(
    "deletes and makes again its own rolled-back gate that names no change set, receipt $receipt",
    async ({ receipt, proven }) => {
      const e = bootstrapEstate();
      const receipts = memoryChangeSetReceipts();
      const call = e.aws.call.bind(e.aws);
      const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
        call: (async (service, action, inp, output, opts) => {
          const cs = action === "ExecuteChangeSet" ? e.changeSets.get(String(inp.ChangeSetName)) : undefined;
          const out = await call(service, action, inp, output, opts);
          const gate = e.stacks.get("wardensec-gate");
          if (cs?.stack === "wardensec-gate" && gate !== undefined) {
            gate.status = "ROLLBACK_COMPLETE";
            delete gate.changeSetId;
          }
          return out;
        }) as typeof e.aws.call,
      });
      const first = await runA02({ ...deps(aws), receipts }, input());
      expect(first).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
      const kept = receipts.forStack?.("wardensec-gate") ?? [];
      expect(kept).toHaveLength(1);
      const gateId = e.stacks.get("wardensec-gate") && kept[0]?.stackId;
      const live = e.stacks.get("wardensec-gate");
      if (live !== undefined && receipt.includes("previous-release"))
        live.changeSetId = `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:changeSet/previous-release/00000000-0000-4000-8000-000000000001`;
      if (live !== undefined && receipt.includes("unreadable")) live.changeSetId = "not-a-change-set-arn";
      const held = receipt.startsWith("own")
        ? receipts
        : receipt === "none"
          ? memoryChangeSetReceipts()
          : {
              ...receipts,
              forStack: (stack: string) =>
                (receipts.forStack?.(stack) ?? []).map((r) => ({ ...r, stackId: r.stackId.replace(/.$/, "0") })),
            };
      const blocker = await bootstrapBlocker(e.aws, release, "us-east-1", undefined, held);
      if (!proven) {
        expect(blocker?.detail).toContain("this release's bootstrap did not create it");
        const again = await runA02({ ...deps(e.aws), receipts: held }, input());
        expect(again).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
        expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
        return;
      }
      expect(blocker).toBeNull();
      const world = new WindowWorld();
      const seen: string[] = [];
      const inner = e.aws.call.bind(e.aws);
      const watched = Object.assign(Object.create(e.aws) as typeof e.aws, {
        call: ((service, action, i, o, opts) => {
          if (action === "DeleteStack")
            seen.push(`${action} ${String(i.StackName)} ${world.open() ? "open" : "closed"}`);
          return inner(service, action, i, o, opts);
        }) as typeof e.aws.call,
      });
      const d = { ...deps(watched, () => true, world), receipts };
      const again = await runA02(d, input());
      expect(again.state, JSON.stringify(again)).toBe("done");
      expect(seen).toEqual([`DeleteStack ${gateId} open`]);
      expect(again.steps).toContainEqual({ deleted: "wardensec-gate" });
      expect(d.confirm).toHaveBeenCalledWith(
        expect.objectContaining({
          stack: "wardensec-gate",
          changeSetId: kept[0]?.changeSetId,
          remove: { status: "ROLLBACK_COMPLETE" },
        }),
      );
      expect(e.stacks.get("wardensec-gate")?.status).toBe("CREATE_COMPLETE");
      expect(world.attached.size).toBe(0);
    },
  );

  // A create of this release's own that CloudFormation could not even roll back is no dead end.
  it("refuses an estate split across two ids before it deletes a failed stack or continues a stuck rollback", async () => {
    for (const [stack, status] of [
      ["wardensec-gate", "ROLLBACK_COMPLETE"],
      ["wardensec-gate", "DELETE_FAILED"],
      ["wardensec-release", "ROLLBACK_FAILED"],
      ["wardensec-release", "UPDATE_ROLLBACK_FAILED"],
    ] as const) {
      const e = bootstrapEstate();
      const inner = e.aws.call.bind(e.aws);
      const failing = Object.assign(Object.create(e.aws) as typeof e.aws, {
        call: (async (service, action, i, o, opts) => {
          const cs = action === "ExecuteChangeSet" ? e.changeSets.get(String(i.ChangeSetName)) : undefined;
          const out = await inner(service, action, i, o, opts);
          const s = e.stacks.get(stack);
          if (cs?.stack === stack && cs.update !== true && s !== undefined && status !== "UPDATE_ROLLBACK_FAILED")
            s.status = status;
          return out;
        }) as typeof e.aws.call,
      });
      await runA02(deps(failing), input());
      const left = e.stacks.get(stack);
      if (left === undefined) throw new Error(`no ${stack}`);
      if (status === "UPDATE_ROLLBACK_FAILED") left.status = status;
      expect(left.status, stack).toBe(status);
      e.stacks.set("wardensec-hub", { status: "CREATE_COMPLETE", parameters: { InstallId: "yr7s73ms" }, outputs: {} });
      e.aws.calls.length = 0;

      const world = new WindowWorld();
      const d = deps(e.aws, () => true, world);
      const out = await runA02(d, input());
      expect(out, `${stack} ${status}`).toMatchObject({
        state: "refused",
        code: "BOOTSTRAP_STACK_EXISTS",
        detail: expect.stringContaining("but wardensec-hub carries yr7s73ms"),
      });
      expect(
        e.aws.calls
          .map((c) => c.action)
          .filter((a) =>
            ["CreateChangeSet", "ExecuteChangeSet", "PutObject", "DeleteStack", "ContinueUpdateRollback"].includes(a),
          ),
        `${stack} ${status}`,
      ).toEqual([]);
      expect(d.confirm).not.toHaveBeenCalled();
      expect(world.calls, `${stack} ${status}`).toEqual([]);
      expect(e.stacks.get(stack)?.status).toBe(status);
    }
  });

  it("deletes this release's own gate or release store left ROLLBACK_FAILED or DELETE_FAILED inside a window, once you say yes, and creates it again", async () => {
    for (const [stack, status] of [
      ["wardensec-gate", "ROLLBACK_FAILED"],
      ["wardensec-gate", "DELETE_FAILED"],
      ["wardensec-release", "ROLLBACK_FAILED"],
    ] as const) {
      const e = bootstrapEstate();
      // A first run whose create of `stack` CloudFormation left in `status`.
      const inner = e.aws.call.bind(e.aws);
      const failing = Object.assign(Object.create(e.aws) as typeof e.aws, {
        call: (async (service, action, i, o, opts) => {
          const cs = action === "ExecuteChangeSet" ? e.changeSets.get(String(i.ChangeSetName)) : undefined;
          const out = await inner(service, action, i, o, opts);
          const s = e.stacks.get(stack);
          if (cs?.stack === stack && cs.update !== true && s !== undefined) s.status = status;
          return out;
        }) as typeof e.aws.call,
      });
      const first = await runA02(deps(failing), input());
      expect(first).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_FAILED" });
      expect(first.state === "refused" ? (first.next ?? []).join("\n") : "").toContain("A02 asks you, then deletes it");
      expect(await bootstrapBlocker(e.aws, release, "us-east-1"), stack).toBeNull();

      // Said no: nothing is deleted.
      const no = await runA02(
        deps(e.aws, (s) => s !== stack),
        input(),
      );
      expect(no).toMatchObject({ state: "not_executed", stack });
      expect(e.stacks.get(stack)?.status).toBe(status);

      const world = new WindowWorld();
      const again = await runA02(
        deps(e.aws, () => true, world),
        input(),
      );
      expect(again.state, `${stack} ${status}`).toBe("done");
      expect(again.steps[0]).toEqual({ deleted: stack });
      expect(e.aws.calls.filter((c) => c.action === "DeleteStack").map((c) => c.input.StackName)).toEqual([
        `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/${stack}/00000000-0000-0000-0000-000000000001`,
      ]);
      expect(world.attached.size).toBe(0);
      expect([...world.tags.keys()]).toEqual([]);
    }
  });

  it("refuses a base another release made with the reason and the person's next step, on show and on do alike", async () => {
    const e = bootstrapEstate({
      stacks: {
        "wardensec-base": {
          status: "CREATE_COMPLETE",
          changeSetId: `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/wd-bootstrap-0123456789abcdef/1`,
          parameters: { InstallId: "abcd2345" },
          outputs: { ReleaseBucketName: ESTATE_BUCKET },
        },
        "wardensec-gate": {
          status: "ROLLBACK_COMPLETE",
          changeSetId: `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/wd-bootstrap-fedcba9876543210/1`,
          parameters: { ...input().gate },
          outputs: {},
          role: deploy,
        },
      },
    });
    const blocked = await bootstrapBlocker(e.aws, release, "us-east-1");
    expect(blocked).not.toBeNull();
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS" });
    if (out.state !== "refused" || blocked === null) throw new Error("not refused");
    expect(out.detail).toBe(blocked.detail);
    expect(out.next).toEqual(blocked.next);
    expect(blocked.detail).toContain(
      "wardensec-base exists (CREATE_COMPLETE) and this release's bootstrap did not create it",
    );
    // The base holds only IAM and runs under the person's own session: a plain delete removes it.
    expect(blocked.next).toEqual([
      "These stacks are yours, left by an A02 that did not finish. This release continues only from stacks its own A02 made and that settled; to run A02 again, remove them, newest first:",
      "  aws cloudformation delete-stack --stack-name wardensec-gate --region us-east-1",
      "  aws cloudformation delete-stack --stack-name wardensec-base --region us-east-1",
      "then run warden setup again.",
    ]);
    expect(writes(e.aws)).toEqual([]);
    // Nothing of another release's: no blocker.
    expect(await bootstrapBlocker(bootstrapEstate().aws, release, "us-east-1")).toBeNull();
  });

  /** An estate where the create of one stack ends in `status`, and the A02 run that met it. */
  const failedCreate = async (stack: string, status: string) => {
    const e = bootstrapEstate();
    const inner = e.aws.call.bind(e.aws);
    const failing = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: (async (service, action, i, o, opts) => {
        const cs = action === "ExecuteChangeSet" ? e.changeSets.get(String(i.ChangeSetName)) : undefined;
        const out = await inner(service, action, i, o, opts);
        const s = e.stacks.get(stack);
        if (cs?.stack === stack && s !== undefined) s.status = status;
        return out;
      }) as typeof e.aws.call,
    });
    expect((await runA02(deps(failing), input())).state).toBe("refused");
    return e;
  };

  it.each(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED"])(
    "names only the stack whose create ended %s, and continues once it is gone",
    async (status) => {
      const stack = "wardensec-base-deploy";
      const e = await failedCreate(stack, status);
      const deletes = (await bootstrapBlocker(e.aws, release, "us-east-1"))?.next.filter((l) => l.includes("delete-"));
      expect(deletes).toEqual([`  aws cloudformation delete-stack --stack-name ${stack} --region us-east-1`]);
      e.stacks.delete(stack);
      expect((await runA02(deps(e.aws), input())).state).toBe("done");
    },
  );

  it("a base whose own create failed: no delete while the foundation stands, and no command that would refuse", async () => {
    const e = await failedCreate("wardensec-base", "ROLLBACK_COMPLETE");
    const next = async () => (await bootstrapBlocker(e.aws, release, "us-east-1"))?.next.join("\n") ?? "";
    expect(await next()).toContain("delete-stack --stack-name wardensec-base --region us-east-1");
    const base = e.stacks.get("wardensec-base");
    if (base === undefined) throw new Error("no base");
    e.stacks.set("wardensec-release-foundation", { ...base, status: "UPDATE_COMPLETE" });
    const said = await next();
    expect(said).not.toContain("delete-stack");
    expect(said).toContain("Do not delete it by hand");
    expect(said).toContain("Neither setup nor `warden uninstall` can continue from this state.");
  });

  it("never prints a delete of the base while the release foundation stands", async () => {
    const made = (hex: string) => `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:changeSet/${hex}/1`;
    const foundation = { status: "UPDATE_COMPLETE", parameters: { InstallId: "abcd2345" }, outputs: {} };
    const base = {
      status: "CREATE_COMPLETE",
      changeSetId: made("somebody-elses"),
      parameters: { InstallId: "abcd2345" },
      outputs: { ReleaseBucketName: ESTATE_BUCKET },
    };
    const estates: Record<string, FakeStack>[] = [
      { "wardensec-base": base, "wardensec-release-foundation": foundation },
      { "wardensec-base": { ...base, parameters: { ...base.parameters, DeployJournalVersion: "j000001EXAMPLE" } } },
      { "wardensec-base": { ...base, status: "UPDATE_ROLLBACK_COMPLETE" } },
      { "wardensec-base": { ...base, status: "UPDATE_ROLLBACK_FAILED" } },
    ];
    for (const stacks of estates) {
      const next = (await bootstrapBlocker(bootstrapEstate({ stacks }).aws, release, "us-east-1"))?.next.join("\n");
      expect(next).not.toContain("delete-stack");
      expect(next).toMatch(
        stacks["wardensec-base"]?.status === "UPDATE_ROLLBACK_FAILED"
          ? /aws cloudformation continue-update-rollback --stack-name arn:\S+wardensec-base\S+ --region us-east-1/
          : /`warden uninstall`/,
      );
    }
  });

  it("says a stack another release made that only Wardensec-Deploy can remove is beyond a delete by hand", async () => {
    for (const stack of ["wardensec-gate", "wardensec-release"]) {
      const e = bootstrapEstate({
        stacks: {
          [stack]: {
            status: "CREATE_COMPLETE",
            changeSetId: `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/wd-bootstrap-fedcba9876543210/1`,
            parameters: stack === "wardensec-gate" ? { ...input().gate } : {},
            outputs: {},
            role: deploy,
          },
        },
      });
      const blocked = await bootstrapBlocker(e.aws, release, "us-east-1");
      expect(blocked?.next).toEqual([
        `${stack} (CREATE_COMPLETE) runs as Wardensec-Deploy and still holds what it made; a delete by hand runs as that role, which holds no grant outside a deploy window, and this release's A02 removes only the stacks it made itself, so it cannot remove this one.`,
        "`warden uninstall` removes one install's stacks: each carries A02's change set and that install's id. These do not all, so Warden removes none of them, and A02 stops at this stack. Whoever made them removes them; then run warden setup go again.",
      ]);
    }
  });

  // an earlier release's A02 left base, base-deploy and release settled and the gate rolled back, all one
  // install's; `warden uninstall` removes exactly those.
  const earlier = (id: (stack: string) => string) => {
    const at = (n: string) => `arn:aws:cloudformation:eu-central-1:${ESTATE_ACCOUNT}:changeSet/${n}/1`;
    return bootstrapEstate({
      stacks: {
        "wardensec-base": {
          status: "CREATE_COMPLETE",
          changeSetId: at("wd-bootstrap-0123456789abcdef"),
          parameters: { InstallId: id("wardensec-base") },
          outputs: { ReleaseBucketName: ESTATE_BUCKET },
        },
        "wardensec-base-deploy": {
          status: "CREATE_COMPLETE",
          changeSetId: at("wd-bootstrap-1123456789abcdef"),
          parameters: { InstallId: id("wardensec-base-deploy") },
          outputs: {},
        },
        "wardensec-release": {
          status: "CREATE_COMPLETE",
          changeSetId: at("wd-bootstrap-2123456789abcdef"),
          parameters: { InstallId: id("wardensec-release") },
          outputs: {},
          role: deploy,
        },
        "wardensec-gate": {
          status: "ROLLBACK_COMPLETE",
          changeSetId: at("wd-bootstrap-3123456789abcdef"),
          parameters: { ...input().gate, InstallId: id("wardensec-gate") },
          outputs: {},
          role: deploy,
        },
      },
    });
  };

  it("names `warden uninstall` for an earlier release's install that stopped before its first signature", async () => {
    const e = earlier(() => "abcd2345");
    const blocked = await bootstrapBlocker(e.aws, release, "us-east-1");
    expect(blocked?.detail).toBe(
      "wardensec-base exists (CREATE_COMPLETE) from install abcd2345, which an earlier Warden release set up and which stopped before its first signature; this release's A02 does not adopt it, and nothing was written",
    );
    expect(blocked?.next).toEqual([
      "These stacks are install abcd2345's. An earlier release made them, and its setup stopped before the first signature.",
      "`warden uninstall` removes them in one command. It prints the install id and asks you to type it. It opens and closes its own deploy window for the stacks that need one.",
      "Then run warden setup go again.",
    ]);
    const out = await runA02(deps(e.aws), input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_EXISTS", next: blocked?.next });
    expect(writes(e.aws)).toEqual([]);
  });

  it("keeps the foreign words when the stacks do not share one install id", async () => {
    const e = earlier((stack) => (stack === "wardensec-gate" ? "zzzz2345" : "abcd2345"));
    const blocked = await bootstrapBlocker(e.aws, release, "us-east-1");
    expect(blocked?.detail).toContain("and this release's bootstrap did not create it");
    expect(blocked?.next.at(-1)).toContain("These do not all, so Warden removes none of them");
  });
});

// CloudFormation's own reason for a change set it would not create is the stop sentence, and the empty
// REVIEW_IN_PROGRESS shell the failed create left is deleted so the next run starts clean.
describe("act A02 when the base's change set fails", () => {
  const REASON = "Resource of type 'AWS::IAM::Role' with identifier 'wardensec-iac-deploy' already exists.";
  const shellOf = (e: ReturnType<typeof bootstrapEstate>) =>
    e.aws.call("cloudformation", "DescribeStacks", { StackName: "wardensec-base" }, z.unknown());

  it("says CloudFormation's reason, deletes the empty shell it made, and says so in one line", async () => {
    const e = bootstrapEstate({ failChangeSets: { "wardensec-base": REASON } });
    const d = deps(e.aws);
    const out = await runA02(d, input());
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_CHANGE_SET_FAILED" });
    if (out.state !== "refused") throw new Error("not refused");
    expect(out.detail).toBe(`the change set failed: ${REASON}`);
    const text = a02Lines(out).join("\n");
    expect(text).toContain(`A02 stopped: the change set failed: ${REASON}`);
    expect(text).not.toContain("..");
    expect(text).not.toContain("change set status FAILED");
    const id = `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/wardensec-base/00000000-0000-0000-0000-000000000001`;
    expect(out.next).toEqual([
      `wardensec-base (${id}) was this install's own empty administrator base stack; Warden deleted that stack alone and CloudFormation no longer lists it.`,
    ]);
    expect(e.aws.calls.filter((c) => c.action === "DeleteStack").map((c) => c.input.StackName)).toEqual([id]);
    await expect(shellOf(e)).rejects.toMatchObject({ code: "ValidationError" });
    // Nothing was confirmed or executed.
    expect(d.confirm).not.toHaveBeenCalled();
    expect(writes(e.aws)).toEqual(["CreateChangeSet wardensec-base"]);
  });

  it("states the cause and the delete to run by hand when the shell cannot be deleted", async () => {
    const e = bootstrapEstate({ failChangeSets: { "wardensec-base": REASON } });
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "DeleteStack") throw new AwsCallError("cloudformation", "DeleteStack", "AccessDenied", 403);
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(deps(aws), input());
    if (out.state !== "refused") throw new Error("not refused");
    expect(a02Lines(out).join("\n")).toContain(`A02 stopped: the change set failed: ${REASON}`);
    // AWS's own refusal of the delete is said as AWS's, with the one stack's scoped delete; never "deleted".
    const id = `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/wardensec-base/00000000-0000-0000-0000-000000000001`;
    expect(out.next?.[0]).toContain(`AWS refused the delete of wardensec-base (${id}) in us-east-1 (AccessDenied`);
    expect(out.next?.join("\n")).toContain(`aws cloudformation delete-stack --stack-name ${id} --region us-east-1`);
    expect(out.next?.join("\n")).not.toContain("deleted that stack");
  });

  it("leaves a stack that is not an empty review shell alone", async () => {
    const e = bootstrapEstate({ failChangeSets: { "wardensec-base": REASON } });
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        // Someone else's stack of the name: it holds resources now.
        if (
          action === "DescribeStacks" &&
          String(input.StackName).includes(":stack/wardensec-base/") &&
          e.aws.calls.some((c) => c.action === "DescribeChangeSet")
        ) {
          return output.parse({
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:us-east-1:${ESTATE_ACCOUNT}:stack/wardensec-base/00000000-0000-0000-0000-000000000009`,
                StackStatus: "CREATE_COMPLETE",
              },
            ],
          });
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(deps(aws), input());
    if (out.state !== "refused") throw new Error("not refused");
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
    expect(out.next?.[0]).toContain("and deleted nothing: it did not read back under its own ARN");
  });
});

// The AWS session ends between a change set's create and its execution: wardensec-gate's CREATE change set made, the
// session over fifteen minutes later inside the window's close, and every resume then stopped on "already exists".
describe("act A02 across an AWS session that ends after a change set is created", () => {
  const RESUME = "warden setup go --plan-sha 10b9c876";
  const expired = () => new AwsCallError("cloudformation", "ExecuteChangeSet", "ExpiredTokenException", 400);
  const gateCreates = (e: ReturnType<typeof bootstrapEstate>) =>
    e.aws.calls.filter((c) => c.action === "CreateChangeSet" && c.input.StackName === "wardensec-gate");

  /** Session 1: the gate's change set is created, and the session ends before it is executed. */
  async function firstSession() {
    const e = bootstrapEstate({ reviewShells: true });
    const world = new WindowWorld();
    const receipts = memoryChangeSetReceipts();
    const first = {
      ...deps(
        e.aws,
        (stack) => {
          if (stack === "wardensec-gate") throw expired();
          return true;
        },
        world,
      ),
      receipts,
      resume: RESUME,
    };
    await expect(runA02(first, input())).rejects.toMatchObject({ code: "ExpiredTokenException" });
    const gate = e.stacks.get("wardensec-gate");
    expect(gate?.status).toBe("REVIEW_IN_PROGRESS");
    expect(gate?.role).toBe(DEPLOY_ARN);
    const stale = gate?.changeSetId ?? "";
    expect(receipts.all.find((r) => r.stack === "wardensec-gate")?.changeSetId).toBe(stale);
    expect(e.aws.calls.filter((c) => c.action === "ExecuteChangeSet" && c.input.ChangeSetName === stale)).toEqual([]);
    return { e, world, receipts, stale };
  }

  it("clears this install's own unexecuted change set on resume, then creates and executes the gate", async () => {
    const { e, world, receipts, stale } = await firstSession();
    const out = await runA02({ ...deps(e.aws, () => true, world), receipts, resume: RESUME }, input());
    expect(out.state).toBe("done");
    // Only that change set, by its exact ARN on its exact stack: no stack delete, no other change set.
    expect(e.aws.calls.filter((c) => c.action === "DeleteChangeSet").map((c) => c.input)).toEqual([
      { ChangeSetName: stale, StackName: e.stackIdOf("wardensec-gate") },
    ]);
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
    const [made, again] = gateCreates(e);
    expect(again?.input.ClientToken).not.toBe(made?.input.ClientToken);
    const gate = e.stacks.get("wardensec-gate");
    expect(gate?.status).toBe("CREATE_COMPLETE");
    expect(gate?.changeSetId).not.toBe(stale);
    expect(receipts.all.find((r) => r.stack === "wardensec-gate")?.changeSetId).toBe(gate?.changeSetId);
  });

  it("leaves a change set no receipt proves this install made, naming its ARN and the resume line", async () => {
    const { e, world, stale, receipts } = await firstSession();
    const own = receipts.all.find((r) => r.stack === "wardensec-gate");
    if (own === undefined) throw new Error("no receipt");
    for (const held of [
      memoryChangeSetReceipts(),
      (() => {
        // A receipt for another change set on the same stack is not this one's.
        const other = memoryChangeSetReceipts();
        other.record({ ...own, changeSetId: own.changeSetId.replace(/\/[0-9]+$/, "/999") });
        return other;
      })(),
    ]) {
      const out = await runA02({ ...deps(e.aws, () => true, world), receipts: held, resume: RESUME }, input());
      if (out.state !== "refused") throw new Error("not refused");
      expect(out.code).toBe("BOOTSTRAP_CHANGE_SET_FAILED");
      expect(out.detail).toContain("already exists on wardensec-gate from an earlier run");
      expect(out.next).toEqual([
        `No receipt of this install proves it made ${stale}, so A02 left it in place.`,
        `An administrator verifies that ${e.stackIdOf("wardensec-gate")} in us-east-1 is REVIEW_IN_PROGRESS and that this change set never executed, then deletes only it: aws cloudformation delete-change-set --change-set-name ${stale} --region us-east-1`,
        `Then resume the approved plan with: ${RESUME}`,
      ]);
    }
    expect(e.aws.calls.some((c) => c.action === "DeleteChangeSet" || c.action === "DeleteStack")).toBe(false);
    expect(e.stacks.get("wardensec-gate")?.changeSetId).toBe(stale);
  });
});

// The whole walk across a session that ends between a deploy-role create and its execute (the live gate stop): the
// resume adopts AWS's own acknowledged reply by its exact ARN, with no DescribeEvents proof and no second create, and
// everything after the create still runs on the adopted change set before its one execute.
describe.each(["named", "exact receipt"] as const)(
  "act A02's whole walk across a session that ends after a deploy-role change set is made (%s execute)",
  (form) => {
    const RESUME = "warden setup go --plan-sha 10b9c876";
    const STORE_PARAMS = {
      BootstrapPrincipalArn: ADMIN,
      GateTemplateSha256: release.text.files.find((f) => f.name === "wardensec-gate.yaml")?.sha256 ?? "",
      GateZipSha256: sha256(ZIP),
      InstallId: "abcd2345",
      NodeRoleArn: "",
      Retiring: "no",
    };
    const storeInput = () => ({
      stack: "wardensec-release",
      release,
      template: STORE,
      parameters: STORE_PARAMS,
      roleArn: DEPLOY_ARN,
      walkSources: { NodeRoleArn: "" },
      ...(form === "exact receipt" ? { eksReceipt: { account: ESTATE_ACCOUNT, baseId: "" } } : {}),
    });
    const walk = {
      installId: "abcd2345",
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
      committed: Object.fromEntries(Object.entries(STORE_PARAMS).map(([k, v]) => [`wardensec-release ${k}`, v])),
    };
    const expired = () => new AwsCallError("cloudformation", "ExecuteChangeSet", "ExpiredTokenException", 400);
    type Estate = ReturnType<typeof bootstrapEstate>;
    const named = bootstrapChangeSetName(release.release_sha256, "wardensec-release");
    const of = (e: Estate, action: string) =>
      e.aws.calls.filter(
        (c) =>
          c.action === action &&
          (String(c.input.StackName).includes("wardensec-release") || String(c.input.ChangeSetName).includes(named)),
      );
    const attaches = (world: WindowWorld) => world.calls.filter((c) => c.startsWith("AttachRolePolicy")).length;

    /** Session 1: the change set is made and acknowledged; the sign-in ends before it is executed. */
    async function firstSession() {
      // eksAudit: the ARNs AWS really answers (a uuid change-set id), which the adoption checks by shape.
      const e = bootstrapEstate({ reviewShells: true, eksAudit: true });
      const world = new WindowWorld();
      const dir = makeTempDir("whole-walk-adopt-");
      const session = (aws: Estate["aws"], answer: (stack: string) => boolean) => ({
        ...deps(aws, answer, world),
        walk,
        receipts: bootstrapChangeSetReceipts(dir),
        resume: RESUME,
      });
      await expect(
        bootstrapStack(
          session(e.aws, () => {
            throw expired();
          }),
          storeInput(),
        ),
      ).rejects.toMatchObject({ code: "ExpiredTokenException" });
      const shell = e.stacks.get("wardensec-release");
      expect(shell?.status).toBe("REVIEW_IN_PROGRESS");
      expect(shell?.role).toBe(DEPLOY_ARN);
      const made = shell?.changeSetId ?? "";
      const files = readdirSync(join(dir, "bootstrap-change-sets"));
      expect(files.filter((f) => f.endsWith(".proposal-intent.json"))).toHaveLength(1);
      expect(files.filter((f) => f.endsWith(".proposal-ack.json"))).toHaveLength(1);
      expect(of(e, "ExecuteChangeSet")).toEqual([]);
      return { e, world, dir, session, made, opened: attaches(world) };
    }
    /** The estate's answers with one change set's description replaced, and where each CloudFormation call ran. */
    const answering = (
      e: Estate,
      world: WindowWorld,
      change?: (out: Record<string, unknown>) => unknown,
      shellRead?: AwsCallError,
    ) => {
      const call = e.aws.call.bind(e.aws);
      const windows: string[] = [];
      const aws = Object.assign(Object.create(e.aws) as Estate["aws"], {
        call: (async (service, action, input, output, opts) => {
          if (service === "cloudformation") windows.push(`${action} ${world.open() ? "open" : "closed"}`);
          // The acknowledged shell is read by its exact ARN.
          if (shellRead && action === "DescribeStacks" && String(input.StackName).startsWith("arn:")) throw shellRead;
          if (
            action === "DescribeChangeSet" &&
            change !== undefined &&
            String(input.ChangeSetName).startsWith("arn:")
          ) {
            const raw = await call(service, action, input, z.record(z.string(), z.unknown()), opts);
            return output.parse(change({ ...raw }));
          }
          return call(service, action, input, output, opts);
        }) as Estate["aws"]["call"],
      });
      return { aws, windows };
    };

    it("adopts the acknowledged change set, executes it once by its ARN, and sends no second create", async () => {
      const { e, world, session, made } = await firstSession();
      const { aws, windows } = answering(e, world);
      const out = await bootstrapStack(
        session(aws, () => true),
        storeInput(),
      );
      expect(out).toMatchObject({ state: "executed", changeSetId: made });
      expect(of(e, "CreateChangeSet")).toHaveLength(1);
      expect(of(e, "ExecuteChangeSet").map((c) => c.input)).toEqual([
        expect.objectContaining({
          ChangeSetName: made,
          ...(form === "exact receipt" ? { StackName: e.stackIdOf("wardensec-release") } : {}),
        }),
      ]);
      expect(e.aws.calls.filter((c) => /^Delete|DescribeEvents/.test(c.action))).toEqual([]);
      expect(e.stacks.get("wardensec-release")?.status).toBe("CREATE_COMPLETE");
      expect(windows.filter((w) => w.startsWith("CreateChangeSet"))).toEqual([]);
      expect(windows).toContain("ExecuteChangeSet open");
    });

    // The live ECS loop: after the administrator removed what a stopped A02 made, the same approved resume found its
    // saved reply naming the deleted stack and stopped on every run. A stack read back deleted spends that request.
    it("makes the stack afresh under the same approval once its administrator deleted the one it made", async () => {
      const { e, world, session, made } = await firstSession();
      const { aws } = answering(e, world);
      expect(
        await bootstrapStack(
          session(aws, () => true),
          storeInput(),
        ),
      ).toMatchObject({ state: "executed" });
      await e.aws.call("cloudformation", "DeleteStack", { StackName: e.stackIdOf("wardensec-release") }, z.unknown());
      expect(e.stacks.has("wardensec-release")).toBe(false);
      const again = await bootstrapStack(
        session(aws, () => true),
        storeInput(),
      );
      expect(again, JSON.stringify(again)).toMatchObject({ state: "executed" });
      expect(of(e, "CreateChangeSet")).toHaveLength(2);
      expect(e.stacks.get("wardensec-release")?.status).toBe("CREATE_COMPLETE");
      expect(of(e, "ExecuteChangeSet").at(-1)?.input.ChangeSetName).not.toBe(made);
    });

    it("keeps the saved request while the stack it made still stands under that name", async () => {
      const { e, world, session } = await firstSession();
      const { aws } = answering(e, world);
      expect(
        await bootstrapStack(
          session(aws, () => true),
          storeInput(),
        ),
      ).toMatchObject({ state: "executed" });
      expect(
        await bootstrapStack(
          session(aws, () => true),
          storeInput(),
        ),
      ).toMatchObject({ state: "already" });
      expect(of(e, "CreateChangeSet")).toHaveLength(1);
    });

    it("adopts it outside any window: the resume opens only the execute's window", async () => {
      const { e, world, session, opened } = await firstSession();
      const { aws, windows } = answering(e, world);
      expect(
        await bootstrapStack(
          session(aws, () => true),
          storeInput(),
        ),
      ).toMatchObject({ state: "executed" });
      expect(attaches(world) - opened).toBe(opened);
      const executed = windows.indexOf("ExecuteChangeSet open");
      expect(executed).toBeGreaterThan(0);
      expect(windows.slice(0, executed).filter((w) => w.endsWith(" open"))).toEqual([]);
    });

    it.each([
      [
        "a changed parameter",
        (o: Record<string, unknown>) => ({ ...o, Parameters: [{ ParameterKey: "Retiring", ParameterValue: "yes" }] }),
        "BOOTSTRAP_CHANGE_SET_FAILED",
      ],
      [
        "a changed description",
        (o: Record<string, unknown>) => ({ ...o, Description: "another" }),
        "CFN_OUTCOME_UNKNOWN",
      ],
      [
        "a notification target",
        (o: Record<string, unknown>) => ({ ...o, NotificationARNs: ["arn:aws:sns:us-east-1:111122223333:t"] }),
        "CFN_OUTCOME_UNKNOWN",
      ],
      ["a tag", (o: Record<string, unknown>) => ({ ...o, Tags: [{ Key: "k", Value: "v" }] }), "CFN_OUTCOME_UNKNOWN"],
      [
        "an execution under way",
        (o: Record<string, unknown>) => ({ ...o, ExecutionStatus: "EXECUTE_IN_PROGRESS" }),
        "CFN_OUTCOME_UNKNOWN",
      ],
      [
        "an obsolete change set",
        (o: Record<string, unknown>) => ({ ...o, ExecutionStatus: "OBSOLETE" }),
        "CFN_OUTCOME_UNKNOWN",
      ],
      [
        "another change set of the name",
        (o: Record<string, unknown>) => ({ ...o, ChangeSetId: String(o.ChangeSetId).replace(/.$/, "9") }),
        "CFN_OUTCOME_UNKNOWN",
      ],
    ] as const)("executes nothing and deletes nothing when the change set holds %s", async (_what, change, code) => {
      const { e, world, session } = await firstSession();
      const { aws } = answering(e, world, change);
      const out = await bootstrapStack(
        session(aws, () => true),
        storeInput(),
      );
      if (out.state !== "refused") throw new Error(`not refused: ${out.state}`);
      expect(`${out.code} ${out.detail}`).toContain(code);
      expect(of(e, "ExecuteChangeSet")).toEqual([]);
      expect(of(e, "CreateChangeSet")).toHaveLength(1);
      expect(e.aws.calls.some((c) => c.action.startsWith("Delete"))).toBe(false);
      expect(e.stacks.get("wardensec-release")?.status).toBe("REVIEW_IN_PROGRESS");
    });

    it("names a failed acknowledged change set with its exact review line, and executes nothing", async () => {
      const { e, world, session, made } = await firstSession();
      const { aws } = answering(e, world, (o) => ({ ...o, Status: "FAILED", ExecutionStatus: "UNAVAILABLE" }));
      const out = await bootstrapStack(
        session(aws, () => true),
        storeInput(),
      );
      if (out.state !== "refused") throw new Error("not refused");
      expect(out.detail).toContain("Why: the acknowledged change set failed.");
      expect(out.next?.[0]).toContain(`delete only change set ${made}`);
      expect(out.next?.at(-1)).toBe(RESUME);
      expect(of(e, "ExecuteChangeSet")).toEqual([]);
      expect(e.aws.calls.some((c) => c.action.startsWith("Delete"))).toBe(false);
    });

    it("waits out a change set still being created, then executes it once", async () => {
      const { e, world, session, made } = await firstSession();
      let reads = 0;
      const { aws } = answering(e, world, (o) =>
        reads++ < 2 ? { ...o, Status: "CREATE_PENDING", ExecutionStatus: "UNAVAILABLE" } : o,
      );
      const out = await bootstrapStack(
        session(aws, () => true),
        storeInput(),
      );
      expect(out).toMatchObject({ state: "executed", changeSetId: made });
      expect(of(e, "ExecuteChangeSet")).toHaveLength(1);
      expect(reads).toBeGreaterThan(2);
    });

    it.each(["the shell recreated", "another role", "the reply removed", "the reply for another token"] as const)(
      "stops unknown with %s, and sends nothing",
      async (fault) => {
        const { e, world, dir, session } = await firstSession();
        const parent = join(dir, "bootstrap-change-sets");
        const ack = readdirSync(parent).find((f) => f.endsWith(".proposal-ack.json")) ?? "";
        if (fault === "the shell recreated")
          e.stackUuids.set("wardensec-release", "00000000-0000-0000-0000-000000000007");
        if (fault === "another role") {
          const shell = e.stacks.get("wardensec-release");
          if (shell) shell.role = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Other`;
        }
        if (fault === "the reply removed") unlinkSync(join(parent, ack));
        if (fault === "the reply for another token") {
          const stored = JSON.parse(readFileSync(join(parent, ack), "utf8"));
          const body = JSON.parse(stored.body);
          body.clientToken = "another-token";
          const bytes = JSON.stringify(body);
          writeFileSync(join(parent, ack), JSON.stringify({ body: bytes, digest: sha256(bytes) }));
        }
        const { aws, windows } = answering(e, world);
        const out = await bootstrapStack(
          session(aws, () => true),
          storeInput(),
        );
        if (out.state !== "refused") throw new Error(`not refused: ${out.state}`);
        expect(out.detail).toContain("CFN_OUTCOME_UNKNOWN");
        expect(of(e, "ExecuteChangeSet")).toEqual([]);
        expect(of(e, "CreateChangeSet")).toHaveLength(1);
        expect(windows.filter((w) => w.startsWith("Create"))).toEqual([]);
        expect(e.aws.calls.some((c) => c.action.startsWith("Delete"))).toBe(false);
      },
    );

    // An acknowledgment that does not read back is refused outside any window: no policy attached, nothing written.
    const faults = [
      [
        "the release shell under another role",
        "the acknowledged stack is not the unexecuted shell under the approved role",
      ],
      ["a truncated acknowledgment", "the saved reply to this request could not be read"],
      ["a throttled shell read", "the acknowledged stack could not be read: AWS answered Throttling"],
      ["a denied shell read", "the acknowledged stack could not be read: AWS answered AccessDenied"],
    ] as const;
    /** Makes one fault on the resume's read-back; the returned callback clears it. */
    const fault = (e: Estate, world: WindowWorld, dir: string, what: (typeof faults)[number][0]) => {
      const parent = join(dir, "bootstrap-change-sets");
      const ack = join(parent, readdirSync(parent).find((f) => f.endsWith(".proposal-ack.json")) ?? "");
      const kept = readFileSync(ack, "utf8");
      const shell = e.stacks.get("wardensec-release");
      if (what === "the release shell under another role" && shell)
        shell.role = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Other`;
      if (what === "a truncated acknowledgment") writeFileSync(ack, "{");
      const read =
        what === "a throttled shell read"
          ? new AwsCallError("cloudformation", "DescribeStacks", "Throttling", 400)
          : what === "a denied shell read"
            ? new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403)
            : undefined;
      return {
        ...answering(e, world, undefined, read),
        clear: () => {
          if (shell) shell.role = DEPLOY_ARN;
          writeFileSync(ack, kept);
        },
      };
    };
    const writes = (e: Estate) => e.aws.calls.filter((c) => !/^(Describe|List|Get)/.test(c.action));

    it.each(faults)("refuses %s before any window opens: no policy attached, nothing written", async (what, why) => {
      const { e, world, dir, session, opened } = await firstSession();
      const before = writes(e).length;
      const { aws, windows } = fault(e, world, dir, what);
      const out = await bootstrapStack(
        session(aws, () => true),
        storeInput(),
      );
      if (out.state !== "refused") throw new Error(`not refused: ${out.state}`);
      expect(out.detail).toContain("CFN_OUTCOME_UNKNOWN");
      expect(out.detail).toContain(`Why: ${why}.`);
      expect(attaches(world)).toBe(opened);
      expect(windows.filter((w) => w.endsWith(" open"))).toEqual([]);
      expect(writes(e)).toHaveLength(before);
    });

    it.each(faults)("adopts the acknowledged change set once %s is cleared, after its refusal", async (what) => {
      const { e, world, dir, session, made, opened } = await firstSession();
      const { aws, clear } = fault(e, world, dir, what);
      expect(
        await bootstrapStack(
          session(aws, () => true),
          storeInput(),
        ),
      ).toMatchObject({ state: "refused" });
      expect(attaches(world)).toBe(opened);
      clear();
      const out = await bootstrapStack(
        session(answering(e, world).aws, () => true),
        storeInput(),
      );
      expect(out).toMatchObject({ state: "executed", changeSetId: made });
      expect(of(e, "CreateChangeSet")).toHaveLength(1);
      expect(of(e, "ExecuteChangeSet").map((c) => c.input)).toEqual([
        expect.objectContaining({
          ChangeSetName: made,
          ...(form === "exact receipt" ? { StackName: e.stackIdOf("wardensec-release") } : {}),
        }),
      ]);
    });

    it("keeps a declined change set declined: never adopted, its exact delete named", async () => {
      const { e, dir, session, made } = await firstSession();
      const receipts = bootstrapChangeSetReceipts(dir);
      const name = bootstrapChangeSetName(release.release_sha256, "wardensec-release");
      const token = bootstrapCreateToken(name, STORE_PARAMS, DEPLOY_ARN);
      const kept = receipts.find("wardensec-release", name, token);
      if (kept === null) throw new Error("no receipt");
      receipts.record({ ...kept, declined: true });
      const out = await bootstrapStack(
        session(e.aws, () => true),
        storeInput(),
      );
      expect(out).toMatchObject({ state: "not_executed", changeSetId: made });
      if (out.state !== "not_executed") throw new Error("executed");
      expect(out.cleanup?.join("\n")).toContain(`delete-change-set --change-set-name ${made} --region us-east-1`);
      expect(of(e, "ExecuteChangeSet")).toEqual([]);
      expect(receipts.find("wardensec-release", name, token)?.declined).toBe(true);
    });
  },
);

describe("act A02 re-run after a failed base change set", () => {
  const REASON = "Resource of type 'AWS::IAM::Role' with identifier 'wardensec-iac-deploy' already exists.";
  /** The empty shell an earlier run's failed create left: no ChangeSetId on the stack, the change set found by name. */
  const shellOf = (
    kept: { name: string; executionStatus?: string } | null = {
      name: bootstrapChangeSetName(release.release_sha256, "wardensec-base"),
    },
  ) => ({
    status: "REVIEW_IN_PROGRESS",
    parameters: {},
    outputs: {},
    ...(kept === null ? {} : { staleChangeSet: kept }),
  });

  it("holds an earlier same-name review shell even when the change-set name also matches", async () => {
    const e = bootstrapEstate({ stacks: { "wardensec-base": shellOf() } });
    const d = deps(e.aws);
    const out = await runA02(d, input());
    expect(out).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_STACK_HELD",
      detail: expect.stringContaining("no receipt of this install records that exact stack ARN"),
    });
    expect(e.aws.calls.filter(({ action }) => action === "DeleteStack" || action === "CreateChangeSet")).toEqual([]);
    expect(d.confirm).not.toHaveBeenCalled();
  });

  it("deletes only a shell that holds this release's change set, and never one that is executing it", async () => {
    const mine = bootstrapChangeSetName(release.release_sha256, "wardensec-base");
    const others: [string, Parameters<typeof shellOf>[0]][] = [
      ["no change set of this release", null],
      ["another release's change set", { name: bootstrapChangeSetName("e".repeat(64), "wardensec-base") }],
      ["this change set, executing", { name: mine, executionStatus: "EXECUTE_IN_PROGRESS" }],
    ];
    for (const [, kept] of others) {
      const e = bootstrapEstate({ stacks: { "wardensec-base": shellOf(kept) } });
      const out = await runA02(deps(e.aws), input());
      if (out.state !== "refused") throw new Error("not refused");
      expect(out.detail).toContain("no receipt of this install records that exact stack ARN");
      expect(out.next?.join("\n")).toContain(
        "aws cloudformation describe-stacks --stack-name arn:aws:cloudformation:us-east-1:",
      );
      expect(e.aws.calls.some((c) => c.action === "DeleteStack" || c.action === "CreateChangeSet")).toBe(false);
    }
  });

  it("says so, never throws, when CloudFormation still holds the change set name", async () => {
    const e = bootstrapEstate({ failChangeSets: { "wardensec-base": REASON } });
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "CreateChangeSet" && input.StackName === "wardensec-base") {
          throw new AwsCallError("cloudformation", "CreateChangeSet", "AlreadyExistsException", 400);
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(deps(aws), input());
    if (out.state !== "refused") throw new Error("not refused");
    expect(out.code).toBe("BOOTSTRAP_CHANGE_SET_FAILED");
    expect(out.detail).toContain("already exists on wardensec-base from an earlier run");
    expect(out.next?.join("\n")).toContain("verify the original stack ARN in us-east-1");
  });

  it("creates the base on the second try when CloudFormation answers AlreadyExistsException once", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    let thrown = false;
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "CreateChangeSet" && input.StackName === "wardensec-base" && !thrown) {
          thrown = true;
          throw new AwsCallError("cloudformation", "CreateChangeSet", "AlreadyExistsException", 400);
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(deps(aws), input());
    expect(thrown).toBe(true);
    expect(out.state).toBe("done");
  });
});

describe("act A02 when CloudFormation's own check refuses a name", () => {
  const EARLY =
    "The following hook(s)/validation failed: [AWS::EarlyValidation::ResourceExistenceCheck]. To troubleshoot Early Validation errors, use the DescribeEvents API for detailed failure information.";
  const idOf = (e: ReturnType<typeof bootstrapEstate>, stack: string) =>
    [...e.changeSets.entries()].find(([, c]) => c.stack === stack)?.[0] ?? "";

  it("keeps the change set the detail lives in and holds the shell on the next run", async () => {
    const e = bootstrapEstate({ failChangeSets: { "wardensec-base": EARLY } });
    const out = await runA02(deps(e.aws), input());
    if (out.state !== "refused") throw new Error("not refused");
    expect(out.detail).toContain("AWS::EarlyValidation::ResourceExistenceCheck");
    const arn = idOf(e, "wardensec-base");
    expect(arn).toMatch(/^arn:aws:cloudformation:eu-central-1:\d{12}:changeSet\/wd-bootstrap-/);
    expect(out.next?.[0]).toBe(
      `The failed check and the resource it names: aws cloudformation describe-events --change-set-name ${arn} --region us-east-1`,
    );
    expect(out.next?.join("\n")).toContain("use its original create receipt");
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
    const again = await runA02(deps(e.aws), input());
    expect(again).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_STACK_HELD",
      detail: expect.stringContaining("no receipt of this install records that exact stack ARN"),
    });
    expect(e.aws.calls.filter((c) => c.action === "DeleteStack")).toEqual([]);
  });

  it("gives the exact unexecuted review change set as the retry target for a deploy-role CREATE", async () => {
    const e = bootstrapEstate({ failChangeSets: { "wardensec-release": EARLY } });
    const out = await runA02(deps(e.aws), input());
    if (out.state !== "refused") throw new Error("not refused");
    expect(out.code).toBe("BOOTSTRAP_CHANGE_SET_FAILED");
    const next = out.next?.join("\n") ?? "";
    expect(next).toContain("describe-events --change-set-name");
    expect(next).toContain("verify the original stack ARN in us-east-1");
    expect(next).toContain("OnlyGateDeletesHubAndGate");
    // The shell is the person's to delete: A02 holds no grant outside a window.
    expect(e.aws.calls.some((c) => c.action === "DeleteStack")).toBe(false);
  });

  it("asks for each set of values with its own token, so a repeat never names an earlier set's change set", async () => {
    const tokens: string[] = [];
    for (const OperatorRoles of ["create", "existing"]) {
      const e = bootstrapEstate();
      const base = { InstallerTrust: "iam-role", InstallerPrincipals: ADMIN, NodeRoleArn: "", OperatorRoles };
      await runA02(deps(e.aws), input({ base }));
      const call = e.aws.calls.find((c) => c.action === "CreateChangeSet" && c.input.StackName === "wardensec-base");
      tokens.push(String(call?.input.ClientToken));
    }
    expect(tokens[0]).toMatch(/^wd-bootstrap-[0-9a-f]{16}-[0-9a-f]{12}$/);
    expect(tokens[1]).toMatch(/^wd-bootstrap-[0-9a-f]{16}-[0-9a-f]{12}$/);
    expect(tokens[0]).not.toBe(tokens[1]);
    expect(tokens[0]?.slice(0, 29)).toBe(tokens[1]?.slice(0, 29));
  });

  it("says, never throws, when CloudFormation answers a change set it cannot then find", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (action === "DescribeChangeSet" && input.StackName === undefined) {
          throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    const out = await runA02(deps(aws), input());
    if (out.state !== "refused") throw new Error("not refused");
    expect(out.code).toBe("BOOTSTRAP_CHANGE_SET_FAILED");
    expect(out.detail).toContain("could not find it; run warden setup again");
  });
});

// the gate's hosting, from its parameters and from its template. A gate made before Hosting existed
// is EKS; one made with Hosting=ecs holds no cluster value at all; the release's template serves both, and a template
// from before Hosting serves EKS alone.
describe("the gate's hosting", () => {
  const eks = {
    ClusterName: "prod-1",
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    VpcId: "vpc-0123456789abcdef0",
    PrivateSubnetIds: "subnet-0123456789abcdef0",
    S3PrefixListId: "pl-63a5400a",
  };
  const ecs = {
    ClusterName: "",
    ClusterSecurityGroupId: "",
    VpcId: "",
    PrivateSubnetIds: "",
    S3PrefixListId: "pl-63a5400a",
  };

  it("reads EKS from a gate with its cluster values, Hosting absent or eks, and ECS from one with none", () => {
    expect(gateHostingOf(eks)).toBe("eks");
    expect(gateHostingOf({ ...eks, Hosting: "eks" })).toBe("eks");
    expect(gateHostingOf({ ...ecs, Hosting: "ecs" })).toBe("ecs");
    // Neither: ECS that names a cluster value, EKS missing one, an unknown hosting, no S3 prefix list.
    for (const k of ["ClusterName", "ClusterSecurityGroupId", "VpcId", "PrivateSubnetIds"] as const) {
      expect(gateHostingOf({ ...ecs, Hosting: "ecs", [k]: eks[k] }), k).toBeNull();
      expect(gateHostingOf({ ...eks, [k]: "" }), k).toBeNull();
    }
    expect(gateHostingOf({ ...ecs, Hosting: "ecs", S3PrefixListId: "" })).toBeNull();
    expect(gateHostingOf({ ...eks, Hosting: "k8s" })).toBeNull();
  });

  it("serves both hostings from the release's template, EKS alone from one made before Hosting, and none from a hybrid", () => {
    expect(gateTemplateHostings(GATE)).toEqual(["eks", "ecs"]);
    const text = GATE.toString();
    // The same template as it stood before Hosting: no Hosting, rule or IsEks, every cluster value required.
    const t = parseTemplateStrict(GATE) as {
      Parameters: Record<string, Record<string, unknown>>;
      Rules: Record<string, unknown>;
      Resources: Record<
        string,
        { Condition?: string; Properties: { Environment?: { Variables: Record<string, unknown> } } }
      >;
    };
    delete t.Parameters.Hosting;
    delete t.Rules.ClusterOnEks;
    delete t.Rules.NoClusterOnEcs;
    for (const [k, v] of Object.entries(t.Parameters))
      if (typeof v.AllowedPattern === "string" && v.AllowedPattern.endsWith(")?$") && k !== "GenesisHash")
        v.AllowedPattern = `^${v.AllowedPattern.slice(2, -3)}$`;
    for (const r of Object.values(t.Resources)) {
      if (r.Condition === "IsEks") delete r.Condition;
      const vars = r.Properties.Environment?.Variables;
      const arn = vars?.CLUSTER_ARN as { "Fn::If"?: unknown[] } | undefined;
      if (vars !== undefined && arn?.["Fn::If"] !== undefined) vars.CLUSTER_ARN = arn["Fn::If"][1];
    }
    const before = Buffer.from(JSON.stringify(t));
    expect(gateTemplateHostings(before)).toEqual(["eks"]);
    expect(gateTemplateHostings(Buffer.from(text.replace("  NoClusterOnEcs:\n", "  NoClusterRule:\n")))).toEqual([]);
  });
});

// A process killed during A02's first write must leave its install id where the next run, recovery and uninstall read it.
describe("act A02's install id before its first write", () => {
  const WRITE = /^(?:Create|Execute|Delete|Update|Continue|Put|Change|Attach|Detach|Tag|Untag)/;

  it("keeps the drawn id and the stack it is for on disk before any write, where resume and uninstall read it", async () => {
    const dir = makeTempDir("a02-install-reserve-");
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const atFirstWrite: (string | undefined)[] = [];
    const killed = new Error("the process ended");
    const aws = Object.assign(Object.create(e.aws) as typeof e.aws, {
      call: ((service, action, input, output, opts) => {
        if (WRITE.test(action)) {
          atFirstWrite.push(keptInstallId(dir));
          // The process ends at its first write, before AWS answers.
          throw killed;
        }
        return call(service, action, input, output, opts);
      }) as typeof e.aws.call,
    });
    await runA02(
      { ...deps(aws), receipts: bootstrapChangeSetReceipts(dir) },
      input({ drawInstallId: () => "wxyz2345" }),
    ).catch(() => null);
    expect(atFirstWrite).toEqual(["wxyz2345"]);
    expect(e.aws.calls.filter((c) => WRITE.test(c.action))).toEqual([]);
    expect(reservedBootstrapInstall(dir)).toEqual({
      installId: "wxyz2345",
      stack: "wardensec-base",
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
      release: release.release_sha256,
    });
    // The next run of the same plan, recovery and uninstall all read the id from the journal.
    expect(keptInstallId(dir)).toBe("wxyz2345");
    expect(bootstrapIdInput(dir)).toEqual({ plannedInstallId: "wxyz2345" });
  });

  it("refuses to draw a second id beside the one the journal keeps, before any write", async () => {
    const dir = makeTempDir("a02-install-reserve-");
    bootstrapChangeSetReceipts(dir).reserveInstall?.({
      installId: "abcd2345",
      stack: "wardensec-base",
      account: ESTATE_ACCOUNT,
      region: "us-east-1",
      release: release.release_sha256,
    });
    const e = bootstrapEstate();
    const out = await runA02(
      { ...deps(e.aws), receipts: bootstrapChangeSetReceipts(dir) },
      input({ drawInstallId: () => "wxyz2345" }),
    );
    expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_PARAM_MISMATCH" });
    expect(writes(e.aws)).toEqual([]);
    expect(keptInstallId(dir)).toBe("abcd2345");
  });
});
