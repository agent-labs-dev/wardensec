import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { shippedTemplate } from "../../../tools/release/shipped.js";
import { templateParameterDefaults } from "../../footprint/plan-inventory.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../../install/__fixtures__/regional-window.js";
import { AwsCallError, type AwsCaller, runtimeAwsCaller } from "../../install/aws-call.js";
import { CloudFormationOutcomeUnknown } from "../../install/cfn-reconciliation.js";
import { deployPolicyArns, fusePolicyArn, WINDOW_CLOSURE_SETTLEMENT_MS } from "../../install/deploy-window.js";
import { callerWindowPort, WindowCleanupError } from "../../install/deploy-window-caller.js";
import { tokenSource } from "../../install/kube/token.js";
import { WATCH_RULES } from "../../install/regional-audit.js";
import { serialAdmissionVersion } from "../../install/serial-window-authority.js";
import { WALK_STACK_PROOFS, type WalkProofClass, type WalkStackOperation } from "../../install/setup-walk-proof.js";
import { closeCredentialDigest } from "../../install/window-close-authority.js";
import { dispatchCloudFormation, serialStackRequest, serialStackRequestBytes } from "../../install/window-context.js";
import { CREDS, Fake, jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { fakeAws, hubAct, memoryJournal, rowSaying } from "../__fixtures__/acts.js";
import { hashOf } from "../__fixtures__/registry-journeys.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import { verifiedWith } from "../__fixtures__/verified.js";
import { type A02Values, a02Blocker, a02Plan, bootstrapPortOf, runEcsA02, serialSetupGrant, walkA02 } from "../a02.js";
import { applyBootstrapStackChange } from "../a06c.js";
import { Answers } from "../answers.js";
import { regionalAuditIntent } from "../audit-regions.js";
import { setupCredentialScope } from "../credentials.js";
import type { SetupDeps } from "../dispatch.js";
import { administratorDoorOf } from "../doors.js";
import { edgeDoorAws } from "../edge-door.js";
import { executeAct, preparePlan } from "../execute.js";
import { type LocalStackOps, lambdaGateInvoke } from "../gate-client.js";
import * as go from "../go.js";
import { type GoPort, runGo, type WholePlan } from "../go.js";
import { a02Commits, ecsA02Commits } from "../go-commits.js";
import { SetupHeldSession } from "../held-session.js";
import { verifyJournal } from "../journal.js";
import { HELD_PLAN } from "../plan.js";
import { reconcileApprovedRegionalAudit } from "../regional-audit-run.js";
import { describeOneStack } from "../stack-reads.js";
import { estimateRunDuration, setupWorkMs } from "../time-estimate.js";
import { STOPPED_ACTIONS, stoppedUninstall } from "../uninstall/stopped.js";
import { checkWalkStack } from "../walk-proof.js";
import { goAccount, requestedStackName } from "./__fixtures__/go-account.js";
import {
  SERIAL_ACCOUNT,
  SERIAL_ADMIN,
  SERIAL_INSTALL,
  SERIAL_REGION,
  SERIAL_SESSION,
  SERIAL_START_MS,
  serialAccount,
} from "./__fixtures__/serial-account.js";
import { initialStackParameters } from "./initial-plan.js";
import { setupHistoryReader, setupSerialWindow, setupStackHistory } from "./serial-window.js";

// A fresh install on the serial deploy role, end to end through A02 as setup runs it: the plan approved, the walk and
// the verified setup approval supplied as setup supplies them, the production bootstrap port (its door, its deploy
// window, its journal) over one in-memory account at the SDK. The foundation is admitted, the base pins the journal,
// protocol 3 is entered and the foundation sealed, the sign-in, boundaries and wardensec-base-deploy stacks follow,
// then wardensec-release and the gate are created under Wardensec-DeployV2 inside the window, the applier between them
// as the administrator under the approved custodian, and the foundation is stocked. Live, the run stopped right after wardensec-base-deploy: the guard's own reads re-entered the
// guard until the lease ran out, ~20 IAM and CloudFormation reads a second and no write.

// The fixture's hard stop, so a loop fails the run instead of hanging it, and the budgets a correct run stays under.
const CALL_CAP = 20_000;
// Measured: about 8,900 calls in all, 1,200 to open the first window and 3,200 for each window's operation and close.
const JOURNEY_CAP = 11_000;
const OPENING_CAP = 1_500;
const WINDOW_CAP = 4_000;
const DEPLOY_V2 = "Wardensec-DeployV2";
const enc = (s: string) => new TextEncoder().encode(s);

function freshRelease(generation: "V2" | "legacy") {
  const foundation = shippedTemplate(readFileSync("infra/cloudformation/wardensec-release-foundation.yaml"));
  const cfn = (name: string) => readFileSync(`infra/cloudformation/${name}`);
  const files: Record<string, Uint8Array> = {
    "wardensec-base.yaml": shippedTemplate(cfn("wardensec-base.yaml")),
    "wardensec-base-sign-in.yaml": shippedTemplate(cfn("wardensec-base-sign-in.yaml")),
    "wardensec-boundaries.yaml": shippedTemplate(cfn("wardensec-boundaries.yaml")),
    "wardensec-base-deploy.yaml": cfn("wardensec-base-deploy.yaml"),
    "wardensec-base-deploy-ecs.yaml": cfn("wardensec-base-deploy-ecs.yaml"),
    // The release carries the signed foundation in the store template's metadata; an earlier release does not.
    "wardensec-release.yaml":
      generation === "V2"
        ? Buffer.concat([
            cfn("wardensec-release.yaml"),
            Buffer.from(`\nMetadata:\n  WardensecReleaseFoundation: "${foundation.toString("base64")}"\n`),
          ])
        : cfn("wardensec-release.yaml"),
    "wardensec-gate.yaml": cfn("wardensec-gate.yaml"),
    "wardensec-gate.zip": enc("PK gate zip bytes"),
    "wardensec-applier.yaml": shippedTemplate(cfn("wardensec-applier.yaml")),
    "wardensec-applier.zip": enc("PK applier zip bytes"),
    ...Object.fromEntries(
      [
        "hub",
        "cluster",
        "ecs",
        "edge",
        "defend",
        "address",
        "org",
        "hub-global",
        "defend-cluster",
        "member",
        "member-defend",
      ].map((name) => [`wardensec-${name}.yaml`, cfn(`wardensec-${name}.yaml`)]),
    ),
    "wardensec-notary.zip": enc("notary archive"),
    "wardensec-checks.zip": enc("checks archive"),
    "wardensec-advisories.zip": enc("advisories archive"),
  };
  const verified = verifiedWith(
    Object.fromEntries(
      Object.entries(files).map(([name, bytes]) => [
        name,
        { bytes, delivery: [name.endsWith(".yaml") && name !== "wardensec-gate.yaml" ? "inline" : "bucket"] },
      ]),
    ),
  );
  return { verified, read: (name: string) => files[name] ?? null };
}

function approvedValues(hosting: "ecs" | "eks"): Extract<A02Values, { ok: true }> {
  const eks = {
    ClusterName: "demo",
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    VpcId: "vpc-0123456789abcdef0",
    PrivateSubnetIds: "subnet-0123456789abcdef0",
  };
  return {
    ok: true,
    // The values readA02Values reads for a this-account install with no public zone and the operator roles made.
    base: {
      ConsoleHostname: "console.example.com",
      SigningHostname: "signing.example.com",
      ApprovedTrailLogGroupArn: "",
      ApprovedEksAuditLogGroupArn: "",
      PublicZoneName: "",
      ExistingPublicZoneId: "",
      InstallerTrust: "iam-role",
      InstallerPrincipals: SERIAL_ADMIN,
      DefendProduct: "watch",
      SbomSourceAccount: SERIAL_ACCOUNT,
      OrgId: "",
      NodeRoleArn: "",
      ...(hosting === "eks"
        ? {
            InstallerClusterName: "demo",
            ApprovedEksNetwork: JSON.stringify({
              vpcId: eks.VpcId,
              securityGroupId: eks.ClusterSecurityGroupId,
              subnets: [eks.PrivateSubnetIds],
              routes: ["rtb-0123456789abcdef0"],
            }),
          }
        : {}),
      OperatorRoles: "create",
      OperatorPermissionSets: "",
      PolicyCheckSubjects: "",
      GitHubOidcProviderArn: "",
    },
    gate: {
      ...(hosting === "ecs"
        ? { Hosting: "ecs", ClusterName: "", ClusterSecurityGroupId: "", VpcId: "", PrivateSubnetIds: "" }
        : eks),
      S3PrefixListId: "pl-6ea54007",
      OwnerEmail: "owner@example.com",
      PagerEmail: "owner@example.com",
      NodeRoleArn: "",
    },
    applierReservation: "no",
    principalArn: SERIAL_ADMIN,
    notes: [],
  };
}

/** A02 as setup runs it on a fresh account: approved plan, walk, grant and port as dispatch.ts a02Run supplies them. */
async function freshA02(
  hosting: "ecs" | "eks",
  generation: "V2" | "legacy" = "V2",
  before?: (world: ReturnType<typeof serialAccount>) => void,
  continuous = false,
  approvalSha = "d".repeat(64),
) {
  const world = serialAccount(hosting, continuous ? 120_000 : CALL_CAP, generation);
  before?.(world);
  const release = freshRelease(generation);
  const values = approvedValues(hosting);
  const plan = a02Plan(release.verified, values, {
    release,
    region: SERIAL_REGION,
    account: SERIAL_ACCOUNT,
    partition: "aws",
    generation,
  });
  if (!plan.ok) throw new Error(plan.unread);
  expect(plan.changes).toMatchObject({ release_store: { role: generation === "V2" ? DEPLOY_V2 : "Wardensec-Deploy" } });
  const walk = {
    approval: "c".repeat(64),
    approvalSha,
    installId: SERIAL_INSTALL,
    account: SERIAL_ACCOUNT,
    region: SERIAL_REGION,
    committed: hosting === "ecs" ? ecsA02Commits(plan.changes) : a02Commits(plan.changes),
  };
  const credentials = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", sessionToken: "session-token" };
  const serialGrant = serialSetupGrant({
    walk,
    credentials,
    sessionExpires: SERIAL_START_MS + 8 * 3_600_000,
    approvalExpires: SERIAL_START_MS + 24 * 3_600_000,
    account: SERIAL_ACCOUNT,
    arn: SERIAL_SESSION,
    source: () => ({
      credentialDigest: closeCredentialDigest(credentials.accessKeyId, credentials.sessionToken),
      issuedAt: SERIAL_START_MS - 1000,
    }),
  });
  if (serialGrant === undefined) throw new Error("the fixture session gave no setup grant");
  const settles: number[] = [];
  const port = bootstrapPortOf({
    region: SERIAL_REGION,
    account: SERIAL_ACCOUNT,
    partition: "aws",
    releaseDir: { release },
    journalDir: makeTempDir("serial-journey-"),
    loader: world.loader,
    now: world.now,
    sleep: world.sleep,
    settling: (until) => void settles.push(until),
  });
  if (port === null) throw new Error("no bootstrap port");
  // Setup's own door, which reads the session back for the grant.
  const read = runtimeAwsCaller({ region: SERIAL_REGION, allow: [["sts", "GetCallerIdentity"]], loader: world.loader });
  const said: string[] = [];
  const heldSession = continuous
    ? new SetupHeldSession(walk.approvalSha, SERIAL_INSTALL, world.now, SERIAL_START_MS + 3_600_000)
    : undefined;
  const io = {
    heldSession,
    plannedInstallId: SERIAL_INSTALL,
    walk,
    ask: async () => "A02",
    say: (lines: readonly string[]) => void said.push(...lines),
    drawBytes: (n: number) => new Uint8Array(n),
    sleep: world.sleep,
  };
  let resume: (() => ReturnType<typeof walkA02>) | undefined;
  let result: Awaited<ReturnType<typeof walkA02>> | Error;
  try {
    if (hosting === "ecs") {
      const answers = Answers.parse({
        v: 2,
        region: SERIAL_REGION,
        zone: "wardensec.example.com",
        cluster: "demo",
        whereDnsLives: "elsewhere",
        firstOperatorEmail: "owner@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
      });
      result = await runEcsA02(
        { port, read, answers, account: SERIAL_ACCOUNT, callerArn: SERIAL_SESSION },
        { ok: true, values, sha: walk.approvalSha, changes: plan.changes, lines: [] },
        { ...io, serialGrant },
      );
    } else {
      // dispatch.ts a02Run: the grant's approval, verified by reading the session back with setup's own door.
      const serialApproval = {
        ...serialGrant.approval,
        async verify() {
          return serialGrant.check(
            await read.call("sts", "GetCallerIdentity", {}, z.object({ Account: z.string(), Arn: z.string() })),
          );
        },
      };
      resume = () => walkA02({ port, values, account: SERIAL_ACCOUNT, read, serialApproval, ...io });
      result = await resume();
    }
  } catch (error) {
    result = error instanceof Error ? error : new Error(String(error));
  }
  return { world, result, said, settles, heldSession, port, serialGrant, resume };
}

function tally(calls: readonly string[]) {
  return Object.fromEntries([...new Set(calls)].map((name) => [name, calls.filter((c) => c === name).length]));
}

/** The SDK calls from one CloudFormation write to the next one named, both by the stack they name. */
function between(world: ReturnType<typeof serialAccount>, from: string, to: string): string[] {
  const start = world.writes.find((w) => `${w.action} ${w.stack}` === from);
  const end = world.writes.find((w) => `${w.action} ${w.stack}` === to && w.at > (start?.at ?? -1));
  if (start === undefined || end === undefined) return [`missing ${start === undefined ? from : to}`];
  return world.calls.slice(start.at + 1, end.at);
}

describe("fresh serial A02, end to end, past wardensec-base-deploy", () => {
  for (const hosting of ["ecs", "eks"] as const) {
    it(`${hosting}: creates the release store and the gate under ${DEPLOY_V2}, the applier, stocks the foundation, closes the window`, async () => {
      const { world, result, said, settles } = await freshA02(hosting);
      const { calls, estate } = world;
      const why = JSON.stringify({
        result: result instanceof Error ? result.message : result,
        calls: calls.length,
        tally: tally(calls),
        writes: world.writes.map((w) => `${w.at} ${w.action} ${w.stack}`),
        said: said.slice(-6),
      });
      // No spin: the whole act, nine stacks and one deploy window, stays inside a fixed budget of AWS calls.
      expect(calls.length, why).toBeLessThan(JOURNEY_CAP);
      expect(result, why).toMatchObject({
        state: "done",
        installId: SERIAL_INSTALL,
        releaseBucket: `wardensec-release-${SERIAL_ACCOUNT}-${SERIAL_INSTALL}`,
        steps: [
          { stack: "wardensec-release-foundation", state: "created" },
          { stack: "wardensec-base", state: "created" },
          { stack: "wardensec-base", state: "already" },
          { stack: "wardensec-base-sign-in", state: "created" },
          { stack: "wardensec-boundaries", state: "created" },
          { stack: "wardensec-base-deploy", state: "created" },
          { stack: "wardensec-release", state: "created" },
          { zip: expect.stringMatching(/^sha256\/[0-9a-f]{64}$/), state: "put" },
          { template: expect.stringMatching(/^sha256\/[0-9a-f]{64}$/), state: "put" },
          { stack: "wardensec-gate", state: "created" },
          { seal: "wardensec-release", state: "removed" },
        ],
      });
      // Every CloudFormation write in order, and the role each runs under: the administrator's own stacks none, the
      // release store and the gate Wardensec-DeployV2; the foundation sealed after the base and stocked at the end.
      const v2 = `arn:aws:iam::${SERIAL_ACCOUNT}:role/${DEPLOY_V2}`;
      expect(
        world.writes.filter((w) => w.action === "CreateChangeSet").map((w) => [w.stack, w.role ?? "caller"]),
      ).toEqual([
        ["wardensec-release-foundation", "caller"],
        ["wardensec-base", "caller"],
        ["wardensec-release-foundation", "caller"],
        ["wardensec-base-sign-in", "caller"],
        ["wardensec-boundaries", "caller"],
        ["wardensec-base-deploy", "caller"],
        ["wardensec-release", v2],
        ["wardensec-applier", "caller"],
        ["wardensec-applier", "caller"],
        ["wardensec-gate", v2],
        ["wardensec-release-foundation", "caller"],
      ]);
      expect(world.writes.filter((w) => w.action === "ExecuteChangeSet")).toHaveLength(11);
      // R14'': the shared Wardensec-DeployV2 lease closes once after the last operation.
      expect(settles, why).toHaveLength(1);
      // The live stop: from wardensec-base-deploy settled to wardensec-release's proposal, the window opens with a
      // bounded number of reads (the grants, the fuse, the journal) and the proposal is sent; no read loop.
      const opening = between(world, "ExecuteChangeSet wardensec-base-deploy", "CreateChangeSet wardensec-release");
      expect(opening.length, JSON.stringify(tally(opening))).toBeLessThan(OPENING_CAP);
      expect(
        opening.filter((c) => c === "iam:AttachRolePolicy"),
        JSON.stringify(tally(opening)),
      ).toHaveLength(7);
      expect(opening.filter((c) => c === "sts:GetCallerIdentity").length).toBeLessThan(100);
      // And at the session's clock: seconds, not the twenty-minute lease the stopped install spent.
      const at = (write: string) => world.writes.find((w) => `${w.action} ${w.stack}` === write)?.ms ?? Number.NaN;
      expect(at("CreateChangeSet wardensec-release") - at("ExecuteChangeSet wardensec-base-deploy")).toBeLessThan(
        60_000,
      );
      expect(world.now() - SERIAL_START_MS).toBeLessThan(2 * 3_600_000);
      const storeWindow = between(world, "CreateChangeSet wardensec-release", "CreateChangeSet wardensec-applier");
      expect(storeWindow.length, JSON.stringify(tally(storeWindow))).toBeLessThan(WINDOW_CAP);
      const gateWindow = between(
        world,
        "CreateChangeSet wardensec-gate",
        "CreateChangeSet wardensec-release-foundation",
      );
      expect(gateWindow.length, JSON.stringify(tally(gateWindow))).toBeLessThan(WINDOW_CAP);
      // The foundation holds its final custody stage, and the release store names no bootstrap.
      expect(estate.stacks.get("wardensec-release-foundation")?.parameters.ReleaseCustodyStage).toBe("stocked");
      expect(estate.stacks.get("wardensec-release")?.parameters).toMatchObject({
        BootstrapPrincipalArn: "",
        DeployRoleSuffix: "V2",
      });
      expect(estate.stacks.get("wardensec-applier")?.parameters.ApplierZipVersion).toMatch(/^g\d{6}EXAMPLE$|^v\d+$/);
      // Every window closed by its protocol: the grants detached, the fuse alone at rest, no lease or record tag left,
      // and the protocol-3 journal released with nothing pending or frozen.
      expect([...world.attached]).toEqual([fusePolicyArn(deployPolicyArns("aws", SERIAL_ACCOUNT), hosting)]);
      expect([...world.tags().keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
      expect(world.journal()).toMatchObject({
        protocol: 3,
        phase: "released",
        pending: null,
        frozen: null,
        lease: null,
      });
    });
  }

  it("removes a lone fresh foundation through the real admission freeze and drain", async () => {
    const world = serialAccount("ecs", CALL_CAP);
    const { loader, now, sleep, estate } = world;
    const foundation = "wardensec-release-foundation";
    const bucket = "wardensec-release-" + SERIAL_ACCOUNT + "-" + SERIAL_INSTALL;
    estate.stacks.set(foundation, {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: SERIAL_INSTALL, ReleaseCustodyStage: "admit", SetupCustodianArn: SERIAL_ADMIN },
      outputs: { ReleaseBucketName: bucket, DeployWindowProtocol: "3" },
      resources: { ReleaseBucket: { type: "AWS::S3::Bucket", physical: bucket } },
    });
    const aws = runtimeAwsCaller({ region: SERIAL_REGION, loader, now, sleep, allow: STOPPED_ACTIONS });
    const lines: string[] = [];
    const out = await stoppedUninstall({
      account: SERIAL_ACCOUNT,
      region: SERIAL_REGION,
      aws,
      now,
      sleep,
      window: callerWindowPort({ account: SERIAL_ACCOUNT, partition: "aws", aws, now, sleep }),
      regionalAws: () => null,
      serialSession: { expires: now() + 3_600_000 },
      names: { dir: "/j", files: memoryNamesIo() },
      release: freshRelease("V2"),
      fold: () => Promise.resolve({ unread: "no hub" }),
      credentials: () => Promise.resolve(CREDS),
      ask: () => Promise.resolve(SERIAL_INSTALL),
      print: (rows) => void lines.push(...rows),
    });
    expect(out, lines.slice(-6).join("\n")).toMatchObject({ state: "removed", removed: [foundation] });
    expect(world.journal()).toBeNull();
    expect(world.writes.map((w) => [w.stack, w.action])).toEqual([
      [foundation, "CreateChangeSet"],
      [foundation, "ExecuteChangeSet"],
    ]);
    expect(estate.stacks.size).toBe(0);
  });

  it.each(["eks", "ecs"] as const)(
    "allows only the expired approved %s window through the bootstrap resume check",
    async (hosting) => {
      const { port, world, result, serialGrant } = await freshA02(hosting, "V2", undefined, true);
      expect(result).toMatchObject({ state: "done" });
      const { plan } = serialGrant.approval;
      const before = world.journal();
      expect(before).toMatchObject({ phase: "active", plan });
      expect(await a02Blocker(port, plan)).toMatchObject({
        code: "GATE_DEPLOY_WINDOW_BUSY",
        detail: expect.stringContaining("Resume setup at or after"),
      });
      await world.sleep(21 * 60_000);
      expect(await a02Blocker(port, "b".repeat(64))).toMatchObject({ code: "GATE_DEPLOY_WINDOW_BUSY" });
      expect(await a02Blocker(port)).toMatchObject({ code: "GATE_DEPLOY_WINDOW_BUSY" });
      expect(await a02Blocker(port, plan)).toBeNull();
      expect(world.journal()).toEqual(before);
      const scope = { account: SERIAL_ACCOUNT, install: SERIAL_INSTALL, region: SERIAL_REGION, partition: "aws" };
      const resumed = await setupSerialWindow(port.aws, scope, port.window, {
        ...serialGrant.approval,
        verify: async () => serialGrant.check({ Account: scope.account, Arn: SERIAL_SESSION }),
      });
      const writer = await resumed.openingPort();
      await writer.serialWindow.now();
      expect(world.journal()).toMatchObject({ phase: "released", lease: null, claims: [], pending: null });
    },
  );

  it("selects the admitted serial window for both administrator doors and refuses a legacy opening", async () => {
    const { world, serialGrant, result } = await freshA02("ecs");
    expect(result).toMatchObject({ state: "done" });
    const opts = {
      account: SERIAL_ACCOUNT,
      region: SERIAL_REGION,
      partition: "aws",
      loader: world.loader,
      now: world.now,
      sleep: world.sleep,
    };
    const serialApproval = {
      ...serialGrant.approval,
      verify: async () => serialGrant.check({ Account: SERIAL_ACCOUNT, Arn: SERIAL_SESSION }),
    };
    for (const make of [edgeDoorAws, administratorDoorOf]) {
      await expect(make(opts).window.openingPort?.()).rejects.toThrow("Wardensec-DeployV2");
      const window = await make({ ...opts, serialApproval }).window.openingPort?.();
      expect(window?.roleGeneration).toBe("2");
      expect(window?.serialWindow).toBeDefined();
      await expect(window?.roleTags()).resolves.toMatchObject({ "wardensec:hosting": "ecs" });
    }
  });

  it.each(["sealed", "stocked"])(
    "uses the next journaled proposal after rolling back the %s foundation update",
    async (target) => {
      const foundation = "wardensec-release-foundation";
      const names: string[] = [];
      let rolledBack = false;
      const { world, result, resume } = await freshA02("eks", "V2", ({ estate }) => {
        const call = estate.aws.call.bind(estate.aws);
        estate.aws.call = (async (service, action, input, output, opts) => {
          const change = action === "ExecuteChangeSet" ? estate.changeSets.get(String(input.ChangeSetName)) : undefined;
          const out = await call(service, action, input, output, opts);
          const live = estate.stacks.get(foundation);
          if (change?.stack === foundation && change.update && live) {
            names.push(change.name);
            if (!rolledBack && live.parameters.ReleaseCustodyStage === target) {
              rolledBack = true;
              live.status = "UPDATE_ROLLBACK_COMPLETE";
              live.parameters.ReleaseCustodyStage = target === "sealed" ? "admit" : "sealed";
            }
          }
          return out;
        }) as typeof estate.aws.call;
      });
      expect(rolledBack).toBe(true);
      expect(result).toMatchObject({ state: "refused" });
      const retried = await resume?.();
      expect(retried, JSON.stringify(retried)).toMatchObject({ state: "done" });
      expect(names).toEqual([names[0], names[0] + "-2", names[0] + "-3"]);
      expect(world.estate.stacks.get(foundation)?.parameters.ReleaseCustodyStage).toBe("stocked");
    },
  );

  // The live ECS stop after an administrator removal: the release store's stage stopped with A02's own refusal, and
  // the admission turned it into "The release store's verified journal-only stage did not settle", an unexpected error.
  it.each(["ecs", "eks"] as const)(
    "%s: a release store stage that stops returns A02's own refusal, never an unexpected error",
    async (hosting) => {
      const { result } = await freshA02(hosting, "V2", (world) => {
        const call = world.estate.aws.call.bind(world.estate.aws);
        world.estate.aws.call = (async (service, action, input, output, opts) => {
          const made =
            action === "ExecuteChangeSet" ? world.estate.changeSets.get(String(input.ChangeSetName)) : undefined;
          const out = await call(service, action, input, output, opts);
          const store = world.estate.stacks.get("wardensec-release-foundation");
          if (made?.stack === "wardensec-release-foundation" && store !== undefined) store.status = "ROLLBACK_COMPLETE";
          return out;
        }) as typeof world.estate.aws.call;
      });
      expect(result, String(result)).not.toBeInstanceOf(Error);
      expect(result).toMatchObject({ state: "refused" });
      expect(JSON.stringify(result)).not.toContain("journal-only stage did not settle");
    },
  );

  it("legacy Wardensec-Deploy (a release without the foundation): the same act runs to the end on the earlier window", async () => {
    const { world, result } = await freshA02("eks", "legacy");
    const why = JSON.stringify({
      result: result instanceof Error ? result.message : result,
      tally: tally(world.calls),
    });
    expect(world.calls.length, why).toBeLessThan(JOURNEY_CAP);
    expect(result, why).toMatchObject({ state: "done", installId: SERIAL_INSTALL });
    const legacy = `arn:aws:iam::${SERIAL_ACCOUNT}:role/Wardensec-Deploy`;
    expect(
      world.writes.filter((w) => w.action === "CreateChangeSet").map((w) => [w.stack, w.role ?? "caller"]),
    ).toEqual([
      ["wardensec-base", "caller"],
      ["wardensec-base-sign-in", "caller"],
      ["wardensec-boundaries", "caller"],
      ["wardensec-base-deploy", "caller"],
      ["wardensec-release", legacy],
      ["wardensec-applier", "caller"],
      ["wardensec-applier", "caller"],
      ["wardensec-gate", legacy],
      ["wardensec-release", legacy],
    ]);
    expect(world.journal()).toBeNull();
    expect([...world.attached]).toEqual([]);
    expect([...world.tags().keys()].filter((key) => key.startsWith("wardensec:window:"))).toEqual([]);
  });
});

for (const hosting of ["ecs", "eks"] as const)
  for (const generation of ["V2", "legacy"] as const) {
    it(`${hosting} ${generation} proves the actual deployment suffix on every walk request from A02 through close`, async () => {
      const { world, result } = await freshA02(hosting, generation);
      expect(result).toMatchObject({ state: "done" });
      const base = world.estate.stacks.get("wardensec-base");
      if (!base) throw new Error("missing base");
      const scope = { install: SERIAL_INSTALL, account: SERIAL_ACCOUNT, partition: "aws", region: SERIAL_REGION };
      const suffix = serialAdmissionVersion(
        {
          ...base,
          id: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-base/00000000-0000-4000-8000-000000000001`,
          name: "wardensec-base",
          createdAt: new Date(SERIAL_START_MS),
          lastUpdatedAt: null,
        },
        scope,
      )
        ? "V2"
        : undefined;
      expect(suffix ?? "legacy").toBe(generation);
      for (const name of ["boundaries", "release", "gate", "applier"]) {
        expect(world.estate.stacks.get("wardensec-" + name)?.parameters.DeployRoleSuffix ?? "", name).toBe(
          suffix ?? "",
        );
      }
      const files = {
        A05: "cluster",
        A05e: "ecs",
        A06: "hub",
        "A06:regional": "member",
        "A06c:gate": "gate",
        A07: "hub-global",
        A08: "address",
        A10: "edge",
        A10b: "edge",
        A11e: "ecs",
        "A11:close": "gate",
        "A11e:close": "gate",
      } satisfies Record<Exclude<WalkStackOperation, `A02:${string}`>, string>;
      for (const operation of Object.keys(files) as (keyof typeof files)[]) {
        const file = files[operation];
        const defaults = templateParameterDefaults(readFileSync(`infra/cloudformation/wardensec-${file}.yaml`));
        const registry = WALK_STACK_PROOFS[operation];
        const proven: Partial<Record<WalkProofClass, Record<string, string>>> = {};
        const supplied: Record<string, string> = {};
        for (const [key, kind] of Object.entries(registry)) {
          const value = key === "DeployRoleSuffix" ? (suffix ?? "") : (defaults[key] ?? key);
          proven[kind] ??= {};
          proven[kind][key] = value;
          if (key !== "DeployRoleSuffix") supplied[key] = value;
        }
        const params =
          file === "gate"
            ? {
                ...supplied,
                DeployRoleSuffix: world.estate.stacks.get("wardensec-gate")?.parameters.DeployRoleSuffix ?? "",
              }
            : initialStackParameters(supplied, defaults, suffix);
        const proof = checkWalkStack(operation, { ...defaults, ...params }, proven, defaults);
        const wire = Object.entries(params).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }));
        proof({ Parameters: wire });
        if (Object.hasOwn(defaults, "DeployRoleSuffix")) {
          expect(params.DeployRoleSuffix ?? "", operation).toBe(suffix ?? "");
          expect(() =>
            proof({
              Parameters: [
                ...wire.filter((p) => p.ParameterKey !== "DeployRoleSuffix"),
                { ParameterKey: "DeployRoleSuffix", ParameterValue: suffix ? "" : "V2" },
              ],
            }),
          ).toThrow("DeployRoleSuffix");
        } else expect(params).not.toHaveProperty("DeployRoleSuffix");
      }
    });
  }

function exposeSerialFoundation(h: ReturnType<typeof goAccount>) {
  // The catalogue fixture creates the classic store. At the administrator handoff, expose the
  // stocked V2 foundation and the role recorded by a serial bootstrap, before setup records its
  // first source receipts. The installer reads them independently and submits its own requests.
  h.wrapRead("cloudformation:DescribeStacks", (read) => (input, region) => {
    const base = h.estate.stacks.get("wardensec-base");
    const gate = h.estate.stacks.get("wardensec-gate");
    const store = h.estate.stacks.get("wardensec-release");
    if (base && gate && store?.parameters.BootstrapPrincipalArn === "" && !base.parameters.DeployJournalVersion) {
      base.parameters.DeployJournalVersion = "j000001EXAMPLE";
      h.estate.stacks.set("wardensec-release-foundation", {
        status: "UPDATE_COMPLETE",
        parameters: { InstallId: SERIAL_INSTALL, ReleaseCustodyStage: "stocked" },
        outputs: { ReleaseBucketName: store.outputs.ReleaseBucketName ?? "", DeployWindowProtocol: "3" },
      });
      base.outputs.DeployRoleArn = h.deployRole + "V2";
      for (const name of ["wardensec-applier", "wardensec-boundaries"]) {
        const owned = h.estate.stacks.get(name);
        if (!owned) throw new Error("Missing " + name);
        owned.parameters.DeployRoleSuffix = "V2";
      }
      for (const stack of [gate, store]) {
        stack.role = base.outputs.DeployRoleArn;
        stack.parameters.DeployRoleSuffix = "V2";
        stack.outputs.DeployWindowProtocol = "3";
      }
    }
    return read?.(input, region);
  });
}
it("dispatch applies the verified V2 role and suffix through the entire ECS walk", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
  });
  try {
    exposeSerialFoundation(h);
    const sha = hashOf((await h.run({ tty: true })).text);
    const begin = await h.run({ sha });
    expect(begin.code, begin.errors).toBe(75);
    const result = await h.run({ sha, installer: true, approvedBootstrap: true, serialDeployment: true });
    expect(result.code, result.errors + " " + result.text.slice(-450)).toBe(0);
    expect(h.appliedProtected.map(([step]) => step)).toEqual([
      "a05e",
      "a06",
      "a06c",
      "a07",
      "a08",
      "a10",
      "a10b",
      "a11e",
      "a11e",
    ]);
    for (const [step, request] of h.appliedProtected) {
      const name = requestedStackName(request);
      const declares = Object.hasOwn(
        templateParameterDefaults(readFileSync(`infra/cloudformation/${name}.yaml`)),
        "DeployRoleSuffix",
      );
      const sent = z
        .array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() }))
        .parse(request.Parameters)
        .filter((p) => p.ParameterKey === "DeployRoleSuffix");
      expect(request.RoleARN, step).toBe(h.deployRole + "V2");
      expect(sent, step).toEqual(declares ? [{ ParameterKey: "DeployRoleSuffix", ParameterValue: "V2" }] : []);
      expect(h.estate.stacks.get(name)?.parameters.DeployRoleSuffix, step).toBe(declares ? "V2" : undefined);
    }
  } finally {
    h.restore();
  }
});

it.each(["eks", "ecs", "wrong update"] as const)(
  "stoppedUninstall parks and batches retirement on the serial estate (%s)",
  async (mode) => {
    const hosting = mode === "ecs" ? "ecs" : "eks";
    const { world, result } = await freshA02(hosting);
    expect(result).toMatchObject({ state: "done" });
    const { loader, now, sleep, estate } = world;
    const release = estate.stacks.get("wardensec-release");
    if (!release) throw new Error("Missing store");
    release.parameters.Retiring = "no";
    const aws = runtimeAwsCaller({ region: SERIAL_REGION, loader, now, sleep, allow: STOPPED_ACTIONS });
    if (mode === "wrong update") {
      const call = aws.call.bind(aws);
      aws.call = async (service, action, input, output, options) => {
        const answer = await call(service, action, input, output, options);
        if (
          action === "DescribeStackEvents" &&
          String(input.StackName).includes("/wardensec-release/") &&
          estate.stacks.get("wardensec-release")?.parameters.Retiring === "yes"
        )
          return output.parse({ StackEvents: [] });
        return answer;
      };
    }
    const settles: number[] = [];
    const window = callerWindowPort({
      account: SERIAL_ACCOUNT,
      partition: "aws",
      aws,
      now,
      sleep,
      settling: (until) => settles.push(until),
    });
    const lines: string[] = [];

    const started = world.writes.length;
    // Earlier steps have used 35 minutes of the sign-in. The remaining steps share one final settlement.
    const expires = now() + 25 * 60_000;
    const out = await stoppedUninstall({
      account: SERIAL_ACCOUNT,
      region: SERIAL_REGION,
      aws,
      window,
      now,
      sleep,
      regionalAws: () => null,
      serialSession: { expires },
      names: { dir: "/j", files: memoryNamesIo() },
      release: freshRelease("V2"),
      fold: async () => ({ unread: "the hub's install identity was not read" }),
      stopUnsigned: async () => "stopped",
      verifyFrozenCluster: () => Promise.resolve(),
      credentials: async () => CREDS,
      ask: async () => SERIAL_INSTALL,
      print: (rows) => void lines.push(...rows),
    });
    expect(lines.join("\n")).toContain("including 1 minute for deploy window settlement");
    if (mode === "wrong update") {
      expect(out.state).not.toBe("removed");
      expect(lines.join("\n")).toContain("could not be matched to the approved request");
      expect(world.deletions.some(({ stack }) => stack === "wardensec-release")).toBe(false);
      return;
    }
    expect(out, lines.slice(-9).join("\n") + " " + world.calls.slice(-8).join(",")).toMatchObject({ state: "removed" });
    expect(world.deletions.find((row) => row.stack === "wardensec-applier")).toEqual({
      stack: "wardensec-applier",
      phase: "parked",
      policies: [fusePolicyArn(deployPolicyArns("aws", SERIAL_ACCOUNT), hosting)],
    });
    expect(world.deletions.at(-1)?.stack).toBe("wardensec-release-foundation");
    expect(world.writes.slice(started).map(({ action, stack }) => [action, stack])).toEqual([
      ["CreateChangeSet", "wardensec-release"],
      ["ExecuteChangeSet", "wardensec-release"],
      ["CreateChangeSet", "wardensec-release-foundation"],
      ["ExecuteChangeSet", "wardensec-release-foundation"],
    ]);
    expect([...estate.stacks.keys()]).toEqual([]);
    expect(estate.objects.size).toBe(0);
    expect(world.journal()).toBeNull();
    expect(settles).toHaveLength(1);
    expect(now()).toBeGreaterThanOrEqual(settles[0] ?? Infinity);
    expect(now()).toBeLessThan(expires);
  },
);

const regions = [
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "sa-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];

it.each(["ecs", "eks"] as const)(
  "continuous %s install settles once with sixteen Regions",
  async (hosting) => {
    const ecs = hosting === "ecs";
    const minute = 60_000;
    const { world, result, settles, port, heldSession, serialGrant } = await freshA02(
      hosting,
      "V2",
      (world) => void world.sleep(14 * minute),
      true,
    );
    expect(result).toMatchObject({ state: "done" });
    if (!heldSession) throw new Error("missing approved window");
    expect(settles).toHaveLength(0);
    const { now, sleep, estate } = world;
    const scope = { account: SERIAL_ACCOUNT, install: SERIAL_INSTALL, region: SERIAL_REGION, partition: "aws" };
    const window = await setupSerialWindow(port.aws, scope, port.window, {
      ...serialGrant.approval,
      verify: async () => serialGrant.check({ Account: scope.account, Arn: SERIAL_SESSION }),
    });
    const audit = regionalAuditIntent({
      enabled: regions,
      home: SERIAL_REGION,
      partition: "aws",
      account: SERIAL_ACCOUNT,
      optedOut: [],
      templateSha256: "b".repeat(64),
    });
    const stacks: Record<string, string> = {
      A05: "cluster",
      A05e: "ecs",
      A06: "hub",
      A07: "hub-global",
      A08: "address",
      A10: "edge",
      A10b: "edge",
      A11e: "ecs",
    };
    const ids = [
      "A02",
      "A03",
      ecs ? "A05e" : "A05",
      "A06",
      "A06c",
      "A07",
      "A08",
      "A09",
      "A10",
      "A10b",
      ecs ? "A11e" : "A11",
      ecs ? "A11e close" : "A11 close",
    ];
    const plan: WholePlan = {
      v: 1,
      account: SERIAL_ACCOUNT,
      region: SERIAL_REGION,
      watch_scope: "this-account",
      organization_id: "",
      release: "v0.0.0-test",
      release_sha256: "a".repeat(64),
      acts_sha256: "b".repeat(64),
      usd_per_month: 0,
      regional_audit: audit,
      acts: ids.map((id) => ({
        id,
        title: id,
        usd_per_month: 0,
        irreversible: [],
        derived: [],
        does: id === "A09" ? "delegation" : id.endsWith(" close") ? "close" : stacks[id] ? "stack" : "performed",
        committed: { whereDnsLives: "route53-here" },
        ...(["A03", "A09", "A11"].includes(id) ? {} : { deploy_window: HELD_PLAN }),
      })),
    };
    const estimate = estimateRunDuration(plan, hosting, plan.watch_scope);
    expect(estimate.totalMs).toBeLessThan(60 * minute);
    expect(estimate.settleCount).toBe(1);
    const work = (id: string) => setupWorkMs(hosting, "this-account", id, 0);
    const tags = () => [...world.tags().keys()].filter((key) => key.startsWith("wardensec:window:"));
    const grants = () => [...world.attached].filter((arn) => !arn.endsWith("-Fuse"));
    const send = <T>(region: string, action: string, input: Record<string, unknown>, run: () => Promise<T>) =>
      serialStackRequest.run(serialStackRequestBytes(region, action, input), () =>
        dispatchCloudFormation(run, () => false),
      );
    const role = `arn:aws:iam::${SERIAL_ACCOUNT}:role/Wardensec-DeployV2`;
    let high = 0;
    const steps: string[] = ["A02"];
    let parameters: Record<string, string> = {};
    const opsFor = async (region: string, stack: string): Promise<LocalStackOps> => {
      const existing = await describeOneStack(estate.aws, stack);
      const stackId =
        existing?.StackId ??
        `arn:aws:cloudformation:${region}:${SERIAL_ACCOUNT}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
      return {
        residual: "approved installation",
        window,
        createChangeSet: (input) =>
          send(region, "CreateChangeSet", { ...input, RoleARN: role }, () => {
            expect(grants()).toHaveLength(6);
            parameters = Object.fromEntries(
              z
                .array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() }))
                .parse(input.Parameters)
                .map((entry) => [entry.ParameterKey, entry.ParameterValue]),
            );
            return Promise.resolve({
              stackId,
              id: `arn:aws:cloudformation:${region}:${SERIAL_ACCOUNT}:changeSet/${input.ChangeSetName}/00000000-0000-0000-0000-000000000002`,
            });
          }),
        executeChangeSet: ({ changeSetId, clientToken }) =>
          send(
            region,
            "ExecuteChangeSet",
            { StackName: stackId, ChangeSetName: changeSetId, ClientRequestToken: clientToken },
            () => {
              high = Math.max(high, tags().length);
              expect(tags().length).toBeLessThanOrEqual(30);
              expect([...world.tags().values()]).toContain(
                `${region} ${stack} ${clientToken} ${SERIAL_INSTALL} ${stackId}`,
              );
              expect(world.journal()).toMatchObject({ phase: "active", claims: [{ state: "submitting" }] });
              const status = existing ? "UPDATE_COMPLETE" : "CREATE_COMPLETE";
              estate.stacks.set(stack, { status, parameters, outputs: {}, role });
              estate.events.set(stack, [
                ...(estate.events.get(stack) ?? []),
                {
                  LogicalResourceId: stack,
                  ResourceType: "AWS::CloudFormation::Stack",
                  ResourceStatus: status,
                  ClientRequestToken: clientToken,
                },
              ]);
              return Promise.resolve();
            },
          ),
        deleteChangeSet: () => Promise.reject(new Error("unexpected deletion")),
      };
    };
    const aws: AwsCaller = {
      call(service, action, input, schema, opts) {
        if (action !== "DescribeChangeSet") return estate.aws.call(service, action, input, schema, opts);
        const regional = String(input.ChangeSetName).includes("/wardensec-a06-");
        return Promise.resolve(
          schema.parse({
            Status: "CREATE_COMPLETE",
            ExecutionStatus: "AVAILABLE",
            Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
            Changes: regional
              ? Object.keys(WATCH_RULES).map((LogicalResourceId) => ({
                  ResourceChange: { Action: "Add", LogicalResourceId, ResourceType: "AWS::Events::Rule" },
                }))
              : [
                  {
                    Type: "Resource",
                    ResourceChange: {
                      Action: "Modify",
                      LogicalResourceId: "GateRole",
                      ResourceType: "AWS::IAM::Role",
                      Replacement: "False",
                      Scope: ["Properties"],
                      Details: [],
                    },
                  },
                ],
          }),
        );
      },
    };
    const states = new Map<string, "done">(["A00", "A01", "A02"].map((id) => [id, "done"]));
    const runner: GoPort = {
      heldSession,
      catalogue: {
        acts: [],
        templates: new Map(),
        notes: new Map(),
        defaults: new Map(),
        fixed: new Map(),
        typed: new Map(),
        parameters: new Map(),
        release: plan.release,
        sha256: plan.acts_sha256 as never,
      },
      states: async () => states,
      boundSession: "installer",
      say: () => undefined,
      fail: (lines) => {
        throw new Error(lines.join(" "));
      },
      sleep,
      remainingMs: () => SERIAL_START_MS + 60 * minute - now(),
      freshLine: async () => "resume",
      delegate: () => {
        steps.push("A09");
        return Promise.resolve(true);
      },
      async apply({ id }) {
        steps.push(id);
        if (id === "A03" || id === "A11") {
          expect(grants(), id).toHaveLength(0);
          expect(world.journal()?.phase, id).toBe("parked");
        } else if (id === "A06c" || id.endsWith(" close")) {
          const gate = "wardensec-gate";
          const previous = estate.stacks.get(gate);
          const stackId = (await describeOneStack(estate.aws, gate))?.StackId;
          if (!previous || !stackId) throw new Error("missing gate");
          const set: Record<string, string> =
            id === "A06c"
              ? { AuthorityBucket: `wardensec-authority-${SERIAL_ACCOUNT}-${SERIAL_INSTALL}-g01` }
              : { GateBootstrap: "no" };
          const applied = await applyBootstrapStackChange(
            { aws, sleep },
            {
              heldSession,
              heldWorkMs: work(id),
              url: "https://example.invalid/gate",
              region: SERIAL_REGION,
              issue: () => opsFor(SERIAL_REGION, gate),
              verifyInputs: async () => ({ stackId }),
            },
            id === "A06c" ? "a06c" : ecs ? "a11e" : "a11",
            previous.parameters,
            set,
            async (rows) => rows.length === 1 && rows[0]?.logicalId === "GateRole",
          );
          expect(applied, id).toBe("done");
        } else {
          const stack = `wardensec-${stacks[id]}`;
          const ops = await opsFor(SERIAL_REGION, stack);
          const act = hubAct({
            id,
            needs: [],
            stack: {
              name: stack,
              region: SERIAL_REGION,
              account: SERIAL_ACCOUNT,
              templateFile: "wardensec-hub.yaml",
              capabilities: ["CAPABILITY_IAM"],
            },
          });
          let first = true;
          let proposed: { id: string | null; stackId: string | null } | undefined;
          const reader = fakeAws((action, input) => {
            if (action === "GetTemplateSummary")
              return {
                Parameters: [{ ParameterKey: "InstallId" }],
                ResourceTypes: ["AWS::Lambda::Function"],
                Capabilities: ["CAPABILITY_IAM"],
                DeclaredTransforms: [],
              };
            if (action === "DescribeStacks") {
              if (first) {
                first = false;
                throw Object.assign(new Error("not found"), { name: "ValidationError" });
              }
              return {
                Stacks: [
                  {
                    StackId: proposed?.stackId,
                    StackStatus: "CREATE_COMPLETE",
                    CreationTime: new Date(now()),
                    Parameters: [{ ParameterKey: "InstallId", ParameterValue: SERIAL_INSTALL }],
                    Tags: [],
                  },
                ],
              };
            }
            if (action === "DescribeStackEvents") return { StackEvents: [] };
            if (action === "DescribeChangeSet")
              return {
                ChangeSetName: input.ChangeSetName,
                ChangeSetId: proposed?.id,
                StackId: proposed?.stackId,
                StackName: stack,
                Status: "CREATE_COMPLETE",
                ExecutionStatus: "AVAILABLE",
                Changes: act.disclosure.changes.map((row) => ({
                  Type: "Resource",
                  ResourceChange: {
                    LogicalResourceId: row.logicalId,
                    Action: row.action,
                    ResourceType: row.type,
                    Replacement: "False",
                  },
                })),
              };
            throw new Error(action);
          });
          const common = {
            aws: reader.aws,
            sleep,
            now: () => new Date(now()),
            journal: memoryJournal().journal,
            out: () => undefined,
            verify: rowSaying("done"),
            installId: SERIAL_INSTALL,
          };
          const prepared = await preparePlan(common, {
            act,
            parameters: { InstallId: SERIAL_INSTALL },
            templateUrl: "https://wardensec-release.s3.us-east-1.amazonaws.com/sha256/t.yaml",
            templateSha256: "b".repeat(64) as never,
            deployWindow: HELD_PLAN,
            installId: SERIAL_INSTALL,
          });
          if (!("prepared" in prepared)) throw new Error(JSON.stringify(prepared));
          const applied = await executeAct(
            {
              ...common,
              heldSession,
              heldWorkMs: work(id),
              sessionEndMs: SERIAL_START_MS + 60 * minute,
              stackOps: {
                ...ops,
                async createChangeSet(input, region) {
                  proposed = await ops.createChangeSet(input, region);
                  return proposed;
                },
              },
            },
            prepared.prepared,
            { approvedBy: "flags", approvedPlanSha256: prepared.prepared.planSha256 },
          );
          expect(applied, id).toMatchObject({ state: "done" });
          if (id === "A10") expect(grants()).toHaveLength(0);
        }
        await sleep(work(id));
        if (id === "A06") {
          const outcomes = await reconcileApprovedRegionalAudit({
            heldSession,
            aws,
            account: scope.account,
            installId: SERIAL_INSTALL,
            deployRoleSuffix: "V2",
            intent: audit,
            parameters: { InstallId: SERIAL_INSTALL },
            expectedCanon: undefined,
            templateUrl: async () => "https://example.invalid/member",
            issueOps: opsFor,
            now,
            sleep,
            deadline: SERIAL_START_MS + 60 * minute,
          });
          expect(outcomes.map(({ state }) => state)).toEqual(Array(16).fill("completed"));
          await sleep(2 * minute);
        }
        states.set(id, "done");
        return { code: 0 };
      },
    };
    try {
      await heldSession.run(async () => {
        const end = await runGo(runner, plan, (act) => work(act.id));
        expect(end.state).toBe("finished");
      });
    } finally {
      expect(settles).toHaveLength(1);
    }
    expect(steps).toEqual(ids);
    expect(high).toBe(ecs ? 29 : 28);
    expect(now()).toBeGreaterThanOrEqual(settles[0] ?? Infinity);
    expect(now() - SERIAL_START_MS).toBeLessThan(60 * minute);
    expect(tags()).toHaveLength(0);
    expect(grants()).toHaveLength(0);
    expect(world.journal()).toMatchObject({ phase: "released", claims: [], lease: null });
  },
  60_000,
);

it.each(["intact", "foreign", "reordered", "wrong ARN", "unfinished", "missing page"])(
  "requires all root terminal events in order for a repeated exact stack (%s)",
  async (condition) => {
    const name = "wardensec-gate";
    const id = `arn:aws:cloudformation:${SERIAL_REGION}:${SERIAL_ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`;
    const token = (ClientRequestToken: string) => ({
      StackId: id,
      PhysicalResourceId: id,
      LogicalResourceId: name,
      ResourceType: "AWS::CloudFormation::Stack",
      ResourceStatus: "UPDATE_COMPLETE",
      ClientRequestToken,
    });
    const aws: AwsCaller = {
      call(_service, _action, input, schema) {
        if (!input.NextToken) return Promise.resolve(schema.parse({ StackEvents: [token("third")], NextToken: "2" }));
        if (condition === "missing page") return Promise.reject(new Error(condition));
        const second = token("second");
        if (condition === "wrong ARN") second.PhysicalResourceId += "-other";
        if (condition === "unfinished") second.ResourceStatus = "UPDATE_IN_PROGRESS";
        const events = [second, token("first")];
        if (condition === "reordered") events.reverse();
        if (condition === "foreign") events.unshift(token("foreign"));
        return Promise.resolve(schema.parse({ StackEvents: events }));
      },
    };
    const proof = setupStackHistory(aws, SERIAL_REGION, name, id, ["third", "second", "first"]);
    if (condition === "missing page") await expect(proof).rejects.toThrow(condition);
    else expect(await proof).toBe(condition === "intact");
  },
);

it.each(["UPDATE_ROLLBACK_COMPLETE", "ROLLBACK_COMPLETE"])(
  "closes the gate after a11e ends in %s above a06c",
  async (status) => {
    const world = new WindowWorld(SERIAL_ACCOUNT);
    const stack = "wardensec-gate";
    const stackId = `arn:aws:cloudformation:${SERIAL_REGION}:${SERIAL_ACCOUNT}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
    const events = ["a11e", "a06c"].map((token, i) => ({
      StackId: stackId,
      PhysicalResourceId: stackId,
      LogicalResourceId: stack,
      ResourceType: "AWS::CloudFormation::Stack",
      ClientRequestToken: token,
      ResourceStatus: i === 0 ? status : "UPDATE_COMPLETE",
    }));
    const aws: AwsCaller = {
      call: (_service, _action, _input, output) => Promise.resolve(output.parse({ StackEvents: events })),
    };
    const base = world.port();
    const history = vi.fn((tokens: readonly string[]) => setupStackHistory(aws, SERIAL_REGION, stack, stackId, tokens));
    vi.spyOn(world, "port").mockReturnValue({ ...base, stackHistory: (_, tokens) => history(tokens) });
    const { window, send, journal } = await regionalWindow(world, SERIAL_INSTALL, SERIAL_REGION);
    const held = new SetupHeldSession("a".repeat(64), SERIAL_INSTALL, base.now, world.nowMs + 3_600_000);
    for (const token of ["a06c", "a11e"]) {
      const ref = { region: SERIAL_REGION, stack, token, exact: { owner: SERIAL_INSTALL, stackId } };
      const result = await held.operate(
        window,
        60_000,
        ref,
        () =>
          send(
            SERIAL_REGION,
            "ExecuteChangeSet",
            {
              StackName: stackId,
              ChangeSetName: `wardensec-${token}`,
              ClientRequestToken: token,
            },
            () => {
              world.stack(SERIAL_REGION, stack, token === "a11e" ? status : "UPDATE_COMPLETE");
              world.op(SERIAL_REGION, stack, token);
              return Promise.resolve();
            },
          ),
        async () => ({ settled: true, value: token }),
        base.sleep,
      );
      expect(result.state).toBe("settled");
    }
    await held.finish();
    expect(history).toHaveBeenCalledWith(["a11e", "a06c"]);
    expect((await journal.read())?.state.phase).toBe("released");
    expect(world.markers()).toEqual([]);
    expect(world.leases()).toEqual([]);
  },
);

it.each(["verified", "wrong caller", "wrong issuance", "denied", "expired"] as const)(
  "in-process installer handoff through approved setup go (%s)",
  async (fault) => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      auditRegions: ["ap-northeast-1"],
    });
    try {
      exposeSerialFoundation(h);
      const run = "ab".repeat(12);
      const expires = new Date(h.now() + 3_600_000).toISOString();
      const plan = await h.run({ tty: true, view: "compact", approve: true, runId: `${run}:plan`, expires });
      expect(plan.code, plan.errors).toBe(74);
      const sha = readFileSync(join(h.root, `go-${run}.sha`), "utf8").split(" ")[0];
      if (!sha) throw new Error("missing approval");
      const world = new WindowWorld(SERIAL_ACCOUNT);
      world.nowMs = h.now();
      const raw = world.port();
      const waits: number[] = [];
      const stacks = callerWindowPort({
        aws: h.estate.aws,
        account: SERIAL_ACCOUNT,
        partition: "aws",
        roleGeneration: "2",
      });
      vi.spyOn(world, "port").mockReturnValue({
        ...raw,
        stackStatus: stacks.stackStatus,
        stackOperation: stacks.stackOperation,
        stackHistory: setupHistoryReader(h.estate.aws, SERIAL_INSTALL),
        sleep: async (ms) => {
          if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) waits.push(ms);
          await raw.sleep(ms);
        },
      });
      const serial = await regionalWindow(world, SERIAL_INSTALL, SERIAL_REGION);
      const held = new SetupHeldSession(sha, SERIAL_INSTALL, raw.now, world.nowMs + 3_600_000);
      const scope = setupCredentialScope(async () => ({ accessKeyId: "administrator", secretAccessKey: "example" }));
      const gate = new Fake(() => jsonAnswer({ ok: true, op: "deploy" }));
      const invoke = lambdaGateInvoke({
        region: SERIAL_REGION,
        credentials: scope.credentials,
        transport: gate.transport,
      });
      const kubeToken = tokenSource(
        scope.credentials,
        { partition: "aws", region: SERIAL_REGION, account: SERIAL_ACCOUNT, name: "demo" },
        () => new Date(h.now()),
      );
      let issuedArn = "";
      let entered = 0;
      let assumes = 0;
      let opened = false;
      const reopens: string[] = [];
      const phases: string[] = [];
      const result = await h.run({
        sha,
        expires,
        runId: `${run}:0`,
        approvedBootstrap: true,
        serialDeployment: true,
        renewedSource: {
          expires: Date.parse(expires),
          actor: `arn:aws:sts::${SERIAL_ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`,
        },
        configure: (deps) => ({
          ...deps,
          heldSession: held,
          bootstrap(ctx) {
            const port = deps.bootstrap?.(ctx);
            if (!port) return null;
            return {
              ...port,
              aws: {
                async call(service, action, request, output, options) {
                  const value = await port.aws.call(service, action, request, output, options);
                  // The catalogue fixture models A02's stacks. Supply its protected segment
                  // at the gate execution using the real serial writer and clock.
                  if (!opened && action === "ExecuteChangeSet" && h.estate.stacks.has("wardensec-gate")) {
                    opened = true;
                    const acquired = await held.acquire(serial.window, 60_000);
                    if (!acquired.ok) throw new Error(acquired.detail);
                    const reopen = acquired.value.reopen.bind(acquired.value);
                    vi.spyOn(acquired.value, "reopen").mockImplementation(async () => {
                      reopens.push((await scope.credentials()).accessKeyId);
                      return reopen();
                    });
                  }
                  return value;
                },
              },
            };
          },
          bootstrapSource(ctx) {
            const source = deps.bootstrapSource?.(ctx);
            if (!source) return null;
            return {
              ...source,
              serialReadback: serial.window,
              serialWindow: async () => serial.window,
              expiresAt: fault === "expired" ? h.now() : source.expiresAt,
              aws: {
                async call(service, action, input, output, options) {
                  if (action !== "AssumeRole" || !String(input.RoleArn).endsWith("/Wardensec-Installer"))
                    return source.aws.call(service, action, input, output, options);
                  assumes++;
                  phases.push((await serial.journal.read())?.state.phase ?? "absent");
                  if (fault === "denied") throw new AwsCallError("sts", "AssumeRole", "AccessDenied", 403);
                  issuedArn = `arn:aws:sts::${ctx.account}:assumed-role/Wardensec-Installer/${input.RoleSessionName}`;
                  h.executionIdentity(() => ({
                    Account: ctx.account,
                    Arn: fault === "wrong caller" ? issuedArn + "-other" : issuedArn,
                  }));
                  const issued = await source.aws.call(service, action, input, output, options);
                  return fault === "wrong issuance"
                    ? output.parse({ ...issued, AssumedRoleUser: { Arn: issuedArn + "-other" } })
                    : issued;
                },
              },
            };
          },
          withInstaller(snapshot, resume) {
            entered++;
            return scope.withInstaller(snapshot, async () => {
              expect((await serial.journal.read())?.state.phase).toBe("parked");
              expect(await scope.credentials()).toBe(snapshot);
              await invoke({ op: "deploy" });
              expect(gate.requests[0]?.headers.authorization?.includes(`Credential=${snapshot.accessKeyId}/`)).toBe(
                true,
              );
              const token = await kubeToken();
              const url = new URL(Buffer.from(token.slice("k8s-aws-v1.".length), "base64url").toString());
              expect(url.searchParams.get("X-Amz-Credential")?.split("/")[0]).toBe(snapshot.accessKeyId);
              return resume();
            });
          },
        }),
      });
      const details = result.errors + result.text.slice(-600);
      expect(opened, details).toBe(true);
      expect(assumes, details).toBe(fault === "denied" ? 2 : fault === "expired" ? 0 : 1);
      expect(phases.every((p) => p === "parked")).toBe(true);
      if (fault === "verified") {
        expect(entered, details).toBe(1);
        expect(result.code, details).toBe(0);
        expect(reopens).toContain("WDSTINSTALLEREXAMPLE");
        expect(result.text).toContain("1 of 1 Regions covered");
        expect(h.auditReads.length).toBeGreaterThan(0);
        expect(h.auditReads.every((read) => read.marker === "yes")).toBe(true);
        expect(h.estate.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("no");
        const journal = verifyJournal(h.journal());
        expect(journal.ok && journal.lines.some((line) => line.actor === issuedArn && line.act_id === "A03")).toBe(
          true,
        );
      } else {
        expect(entered).toBe(0);
        expect(result.code, details).toBe(65);
        expect(result.errors).toContain("INSTALLER_ASSUME");
        expect(result.errors).toContain("--plan-sha");
        expect(result.errors).not.toContain("unexpected error");
      }
      expect((await scope.credentials()).accessKeyId).toBe("administrator");
      expect(waits).toHaveLength(1);
      expect((await serial.journal.read())?.state.phase).toBe("released");
      expect(world.leases()).toEqual([]);
    } finally {
      h.restore();
    }
  },
  90_000,
);

const cleanupFault = () =>
  new WindowCleanupError(
    "Deploy window cleanup remains unverified.",
    "Wardensec-DeployV2",
    new CloudFormationOutcomeUnknown("ExecuteChangeSet", "wardensec-gate"),
  );

it("runA02 renders the unknown operation before its cleanup failure", async () => {
  const run = vi.spyOn(SetupHeldSession.prototype, "run").mockRejectedValueOnce(cleanupFault());
  try {
    const { result } = await freshA02("eks");
    expect(result).toMatchObject({
      state: "refused",
      detail: expect.stringMatching(/CFN_OUTCOME_UNKNOWN[\s\S]*Deploy window cleanup remains unverified/),
    });
  } finally {
    run.mockRestore();
  }
});

it("executeGo prints the unknown operation before its cleanup failure and resume command", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  const run = vi.spyOn(go, "runGo");
  try {
    const sha = hashOf((await h.run({ tty: true })).text);
    run.mockRejectedValueOnce(cleanupFault());
    const result = await h.run({ sha });
    expect(result.code).not.toBe(0);
    expect(result.errors).toMatch(
      /CFN_OUTCOME_UNKNOWN[\s\S]*Deploy window cleanup remains unverified[\s\S]*--plan-sha/,
    );
  } finally {
    run.mockRestore();
    h.restore();
  }
});

// Capture the actual entry point's approved-session reader without invoking the terminal or loading a profile.
async function approvedReadback(aws: AwsCaller) {
  const dispatch = vi.fn(async (_argv: readonly string[], _deps: SetupDeps) => 0);
  vi.stubGlobal(
    "process",
    Object.create(process, {
      argv: { value: ["node", "main.js", "setup", "go"] },
      once: { value: vi.fn() },
      on: { value: vi.fn() },
    }),
  );
  vi.doMock("../../obs/boot.js", () => ({}));
  vi.doMock("../exit.js", () => ({ exitWhenWritten: vi.fn() }));
  vi.doMock("../dispatch.js", () => ({ releaseSetupCommand: dispatch, reportCrash: vi.fn() }));
  vi.doMock("../a02.js", async (original) => ({
    ...(await original<typeof import("../a02.js")>()),
    bootstrapAws: () => aws,
  }));
  vi.doMock("../credentials.js", async (original) => ({
    ...(await original<typeof import("../credentials.js")>()),
    APPROVED_SETUP_SESSION: "package.json",
    approvedSetupCredentials: () => CREDS,
  }));
  try {
    await import("../main.js");
    const source = dispatch.mock.calls[0]?.[1].bootstrapSource?.({
      account: SERIAL_ACCOUNT,
      partition: "aws",
      region: SERIAL_REGION,
    });
    if (!source?.serialReadback) throw new Error("Missing approved session readback");
    return source.serialReadback;
  } finally {
    vi.unstubAllGlobals();
    vi.doUnmock("../../obs/boot.js");
    vi.doUnmock("../exit.js");
    vi.doUnmock("../dispatch.js");
    vi.doUnmock("../a02.js");
    vi.doUnmock("../credentials.js");
  }
}

it.each(["administrator", "resumed installer", "active lease"] as const)(
  "dispatch waits for pending SNS on the V2 role only (%s)",
  async (path) => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    const run = vi.spyOn(go, "runGo");
    try {
      exposeSerialFoundation(h);
      const sha = hashOf((await h.run({ tty: true })).text);
      const begin = await h.run({ sha });
      expect(begin.code, begin.errors).toBe(75);
      const { world, heldSession, port } = await freshA02("ecs", "V2", undefined, path === "active lease", sha);
      const serialReadback = path === "resumed installer" ? await approvedReadback(port.aws) : undefined;
      const base = h.estate.stacks.get("wardensec-base");
      expect(base?.parameters.DeployJournalVersion).toBeTruthy();
      expect(base?.outputs.DeployRoleArn).toBe(`${h.deployRole}V2`);
      h.awaitConfirmation("wardensec-pager");
      let waits = 0;
      let checkpoint: unknown;
      // Jump to the workload checkpoint with the callbacks built by executeGo.
      run.mockImplementationOnce(async (dispatch, plan) => {
        const workload = plan.acts.find(({ id }) => id === "A11e");
        if (!workload || !dispatch.before) throw new Error("missing workload checkpoint");
        world.attachmentReads.length = 0;
        if (heldSession) expect(heldSession.active).toBe(true);
        checkpoint = await dispatch.before(workload);
        return { state: "stopped", code: 1 };
      });
      const result = await h.run({
        sha,
        installer: path !== "administrator",
        approvedBootstrap: true,
        serialDeployment: true,
        configure: (deps) => ({
          ...deps,
          heldSession,
          bootstrap(ctx) {
            const door = deps.bootstrap?.(ctx);
            return door ? { ...door, aws: port.aws, window: port.window } : null;
          },
          bootstrapSource(ctx) {
            const source = deps.bootstrapSource?.(ctx);
            return source ? { ...source, serialReadback, window: port.window } : null;
          },
          sleep: (ms) => {
            if (ms !== 5000) return Promise.resolve();
            waits++;
            expect(heldSession?.active ?? false).toBe(false);
            expect(world.attachmentReads.length).toBeGreaterThan(0);
            h.awaitConfirmation(null);
            return Promise.resolve();
          },
        }),
      });
      const why = result.errors + result.text.slice(-500);
      expect(checkpoint, why).toBe(true);
      expect(waits, why).toBe(1);
      expect(new Set(world.attachmentReads)).toEqual(new Set(["Wardensec-DeployV2"]));
      expect(result.text).toContain("Alert delivery confirmed");
    } finally {
      run.mockRestore();
      h.restore();
    }
  },
  60_000,
);
