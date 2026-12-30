import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import type {
  ChangeSetDescription,
  ChangeSetRequest,
  CloudFormationClient,
  Stack,
} from "../awslite/svc/cloudformation.js";
import type { lambdaCloseWindow } from "../gate/window-close-authority.js";
import * as windowPorts from "../gate/window-port.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { DEPLOY_ROLE_NAME, type WindowLease, WindowSettling } from "../install/deploy-window.js";
import { memberAuditName, REGIONAL_AUDIT_TEMPLATE } from "../install/regional-audit.js";
import { serialDigest, serialRunId } from "../install/serial-window-authority.js";
import { serialStackRequest } from "../install/window-context.js";
import { lineStdout } from "../obs/line.js";
import { canonTemplate } from "../release/canon.js";
import { CREDS, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { handler } from "./handler.js";
import { attemptProof, rollbackAttemptKey, signedConfiguration, signedConfigurationKey } from "./rollback.js";
import * as startingState from "./starting-state.js";

const HOME = "us-east-1";
const TARGET = "eu-west-1";
const STACK_NAME = memberAuditName(TARGET) as string;
const DEPLOY_ROLE = `arn:aws:iam::${ACCOUNT}:role/${DEPLOY_ROLE_NAME}`;
const RELEASE_SHA = "a".repeat(64);
const TEMPLATE_BYTES = Buffer.from(
  JSON.stringify({
    Parameters: {
      InstallId: { Type: "String" },
      HubAccountId: { Type: "String" },
      HubRegion: { Type: "String" },
      GlobalRegion: { Type: "String" },
      HubClusterName: { Type: "String" },
      TrailLogGroupName: { Type: "String" },
      StateBucketName: { Type: "String" },
      VpceIds: { Type: "String" },
      NatEgressCidrs: { Type: "String" },
      ReconEnabled: { Type: "String" },
      RegionalAuditOnly: { Type: "String" },
    },
    Resources: {
      TrailForwarder: { Type: "AWS::Events::Rule" },
      TrailForwarderEcr: { Type: "AWS::Events::Rule" },
      TrailIntegrity: { Type: "AWS::Events::Rule" },
    },
  }),
);
const TEMPLATE_SHA = createHash("sha256").update(TEMPLATE_BYTES).digest("hex");
const TEMPLATE_CANON_SHA = createHash("sha256").update(canonTemplate(TEMPLATE_BYTES)).digest("hex");
const sha256 = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");

interface FakeChangeRow {
  readonly action: "Add" | "Modify" | "Remove";
  readonly logicalId: string;
  readonly resourceType: string;
  readonly replacement?: "True" | "False" | "Conditional" | null;
}

interface Scenario {
  readonly serial?: boolean;
  readonly baseRole?: string;
  readonly output?: string | null;
  readonly targetRole?: string;
  readonly current?: boolean;
  readonly changeRows: readonly FakeChangeRow[];
  readonly emptyChangeSet?: boolean;
  readonly flipStackIdAfterInspect?: boolean;
  readonly driftBeforeExecute?: boolean;
  readonly dropFirstCreateReply?: boolean;
  readonly busyWindow?: boolean;
}

const mocks = vi.hoisted(() => ({
  windowObject: { value: Buffer.alloc(0), revision: 0, modified: 0 },
  readAuthority: vi.fn(),
  identity: vi.fn(),
  verifyStocked: vi.fn(),
  describeStacks: vi.fn(),
  getTemplate: vi.fn(),
  getStackPolicy: vi.fn(),
  createChangeSet: vi.fn(),
  describeChangeSet: vi.fn(),
  deleteChangeSet: vi.fn(),
  executeChangeSet: vi.fn(),
  describeStackEvents: vi.fn(),
  continueRollback: vi.fn(),
  closeWindow: vi.fn(),
  describeRule: vi.fn(),
  s3Objects: new Map<string, Buffer>(),
}));

vi.mock("../gate/window-close-authority.js", async (load) => ({
  ...(await load<typeof import("../gate/window-close-authority.js")>()),
  lambdaCloseWindow: mocks.closeWindow,
}));
vi.mock("../authority/kernel/read.js", () => ({ readAuthority: mocks.readAuthority }));
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);
vi.mock("../awslite/svc/sts.js", () => ({ stsClient: () => ({ getCallerIdentity: mocks.identity }) }));
vi.mock("../release/builtin-root.js", () => ({ builtInRootBytes: () => new Uint8Array([42]) }));
vi.mock("../gate/release-load.js", () => ({ verifyStocked: mocks.verifyStocked }));
vi.mock("../awslite/svc/events.js", () => ({
  eventsClient: () => ({ describeRule: mocks.describeRule }),
}));
vi.mock("../awslite/s3.js", () => ({
  s3Client: () => ({
    listObjects: () => Promise.resolve({ entries: [], truncated: false }),
    getObject: (_bucket: string, key: string) => {
      if (key === "deploy-window.json") {
        const body = mocks.windowObject.value.length
          ? mocks.windowObject.value
          : Buffer.from(
              JSON.stringify({
                protocol: 1,
                revision: "f4874fc1-a937-4e1e-8718-7ef847f98fa4",
                frozen: null,
                pending: null,
                lastWrite: 0,
                emptyAt: null,
              }),
            );
        return Promise.resolve({
          body,
          lastModified: new Date(mocks.windowObject.modified),
          etag: `"${mocks.windowObject.revision}"`,
          versionId: `v${mocks.windowObject.revision}`,
        });
      }
      if (key.endsWith(`/${TEMPLATE_SHA}.yaml`)) {
        return Promise.resolve({ body: TEMPLATE_BYTES, versionId: "ver-regional-1", lastModified: new Date() });
      }
      const existing = mocks.s3Objects.get(key);
      if (existing === undefined) {
        return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
      }
      return Promise.resolve({ body: existing, lastModified: new Date(), versionId: "v1" });
    },
    putObjectIfMatch: (_bucket: string, key: string, body: Uint8Array, etag: string) => {
      if (key !== "deploy-window.json" || etag !== `"${mocks.windowObject.revision}"`) {
        return Promise.resolve({ ok: false, reason: "changed" });
      }
      mocks.windowObject.value = Buffer.from(body);
      mocks.windowObject.revision++;
      mocks.windowObject.modified = Date.now();
      return Promise.resolve({
        ok: true,
        etag: `"${mocks.windowObject.revision}"`,
        versionId: `v${mocks.windowObject.revision}`,
      });
    },
    putObjectIfAbsent: (_bucket: string, key: string, body: Uint8Array) => {
      if (mocks.s3Objects.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
      mocks.s3Objects.set(key, Buffer.from(body));
      return Promise.resolve({ ok: true, date: null, versionId: null, etag: null });
    },
  }),
}));

vi.mock("../awslite/svc/cloudformation.js", async (original) => {
  const actual = await original<typeof import("../awslite/svc/cloudformation.js")>();
  return {
    ...actual,
    cloudFormationClient: (cfg: Parameters<typeof actual.cloudFormationClient>[0]): Partial<CloudFormationClient> => ({
      describeStacks: (name, token) => mocks.describeStacks(cfg.region, name, token),
      getTemplate: (name, opts) => mocks.getTemplate(cfg.region, name, opts),
      getStackPolicy: (name) => mocks.getStackPolicy(cfg.region, name),
      createChangeSet: (input) => mocks.createChangeSet(cfg.region, input),
      describeChangeSet: (name, token, stackName) => mocks.describeChangeSet(cfg.region, name, token, stackName),
      deleteChangeSet: (id, stackName) => mocks.deleteChangeSet(cfg.region, id, stackName),
      executeChangeSet: (id, token, stackName) => mocks.executeChangeSet(cfg.region, id, token, stackName),
      describeStackEvents: (name, token) => mocks.describeStackEvents(cfg.region, name, token),
      continueUpdateRollback: actual.cloudFormationClient({
        ...cfg,
        credentials: () => CREDS,
        transport: (req) => {
          const form = new URLSearchParams(req.body.toString());
          mocks.continueRollback(form.get("StackName"), form.get("ClientRequestToken"), form.get("RoleARN"));
          return Promise.resolve(
            xmlAnswer(
              "<ContinueUpdateRollbackResponse><ContinueUpdateRollbackResult/></ContinueUpdateRollbackResponse>",
            ),
          );
        },
      }).continueUpdateRollback,
    }),
  };
});

afterEach(() => {
  mocks.windowObject.value = Buffer.alloc(0);
  mocks.windowObject.revision = 0;
  mocks.windowObject.modified = Date.now();
  mocks.s3Objects.clear();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.resetAllMocks();
});

const APPROVED_PARAMS: Readonly<Record<string, string>> = {
  InstallId: INSTANCE,
  HubAccountId: ACCOUNT,
  HubRegion: HOME,
  GlobalRegion: "us-east-1",
  HubClusterName: "",
  TrailLogGroupName: "/wardensec/trail",
  StateBucketName: `wardensec-state-${ACCOUNT}-${INSTANCE}`,
  VpceIds: "",
  NatEgressCidrs: "",
  ReconEnabled: "no",
  RegionalAuditOnly: "yes",
};

function makeStack(
  name: string,
  stackId: string,
  params: Readonly<Record<string, string>>,
  status = "CREATE_COMPLETE",
): Stack {
  return {
    stackId,
    stackName: name,
    stackStatus: status,
    roleArn: DEPLOY_ROLE,
    parameters: Object.entries(params).map(([key, value]) => ({ key, value })),
    outputs: [],
    tags: [{ key: "wardensec:install", value: INSTANCE }],
    creationTime: new Date("2026-10-05T12:00:00Z"),
    lastUpdatedTime: null,
    changeSetId: null,
    enableTerminationProtection: false,
    driftStatus: null,
    capabilities: [],
  };
}

function setupScenario(scenario: Scenario) {
  vi.stubEnv("AWS_REGION", HOME);
  const ledger = new Ledger();
  ledger.genesis([newKey(keeperId(1))], undefined, {}, [
    { stack: "hub", name: "RegionalAuditRegions", value_sha256: sha256(TARGET), shown: TARGET },
    { stack: "hub", name: "RegionalAuditOptOut", value_sha256: sha256(""), shown: "" },
    { stack: "hub", name: "TrailLogGroupName", value_sha256: sha256("/wardensec/trail"), shown: "/wardensec/trail" },
  ]);
  mocks.readAuthority.mockResolvedValue({
    input: ledger.input({
      trust: { models: [], release: { release_sha256: RELEASE_SHA, kernel_sha256: "b".repeat(64) } },
    }),
  });
  mocks.identity.mockImplementation(() => Promise.resolve({ account: ACCOUNT, date: new Date(ledger.t + 60_000) }));
  mocks.verifyStocked.mockResolvedValue({
    ok: true,
    release: {
      text: {
        files: [{ name: REGIONAL_AUDIT_TEMPLATE, bytes: TEMPLATE_BYTES.length, sha256: TEMPLATE_SHA }],
        canon: [{ name: REGIONAL_AUDIT_TEMPLATE, sha256: TEMPLATE_CANON_SHA }],
      },
      manifest: { params_sha256: "c".repeat(64) },
    },
  });
  mocks.describeRule.mockResolvedValue(null);

  const world = new WindowWorld(ACCOUNT);
  world.tags.set("wardensec:hosting", "eks");
  if (scenario.busyWindow) {
    const future = String(Math.floor(Date.now() / 1000) + 3600);
    world.tags.set("wardensec:window:admin:1111111111111111", future);
    world.tags.set("wardensec:window:admin:2222222222222222", future);
  }
  world.stack(TARGET, STACK_NAME, "CREATE_COMPLETE");
  vi.spyOn(windowPorts, "gateWindowPort").mockImplementation((deps) => ({
    ...world.port(),
    ...(deps.roleGeneration ? { roleGeneration: deps.roleGeneration } : {}),
    policyScope: deps.policyScope,
  }));

  const initialStackId = `arn:aws:cloudformation:${TARGET}:${ACCOUNT}:stack/${STACK_NAME}/11111111-1111-1111-1111-111111111111`;
  const swappedStackId = `arn:aws:cloudformation:${TARGET}:${ACCOUNT}:stack/${STACK_NAME}/22222222-2222-2222-2222-222222222222`;
  const driftedParams = { ...APPROVED_PARAMS, RegionalAuditOnly: "no" };
  let targetDescribeCount = 0;
  let currentStackId = initialStackId;
  let currentParams: Readonly<Record<string, string>> = scenario.current ? APPROVED_PARAMS : driftedParams;
  let changeSetCreated = false;
  let changeSetDeleted = false;
  let createdRequest: ChangeSetRequest | null = null;
  let createdArn = "";
  let createdToken: string | null = null;
  let executedCount = 0;
  let createCalls = 0;
  let deleteCalls = 0;

  mocks.describeStacks.mockImplementation((region: string, name: string) => {
    if (name === "wardensec-base") {
      if (region !== HOME) return Promise.resolve({ next: null, items: [] });
      const base = makeStack(name, `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/wardensec-base/base`, {
        InstallId: INSTANCE,
        Hosting: "eks",
        ...(scenario.serial ? { DeployJournalVersion: "version-1" } : {}),
      });
      return Promise.resolve({
        next: null,
        items: [
          {
            ...base,
            roleArn: scenario.baseRole ?? null,
            outputs:
              scenario.output === null
                ? []
                : [
                    {
                      key: "DeployRoleArn",
                      value: scenario.output ?? (scenario.serial ? `${DEPLOY_ROLE}V2` : DEPLOY_ROLE),
                      exportName: null,
                    },
                  ],
          },
        ],
      });
    }
    if (name === "wardensec-hub") {
      return Promise.resolve({
        next: null,
        items: [
          {
            ...makeStack("wardensec-hub", `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/wardensec-hub/hub`, {
              InstallId: INSTANCE,
              AuthorityGeneration: "01",
              RegionalAuditRegions: TARGET,
              RegionalAuditOptOut: "",
              TrailLogGroupName: "/wardensec/trail",
            }),
            outputs: [{ key: "StateBucketName", value: `wardensec-state-${ACCOUNT}-${INSTANCE}`, exportName: null }],
          },
        ],
      });
    }
    if (region === TARGET && (name === STACK_NAME || name === currentStackId || name === initialStackId)) {
      targetDescribeCount += 1;
      if (scenario.flipStackIdAfterInspect && targetDescribeCount >= 2) {
        currentStackId = swappedStackId;
      }
      if (scenario.driftBeforeExecute && changeSetCreated) {
        currentParams = { ...APPROVED_PARAMS, TrailLogGroupName: "/wardensec/other" };
      }
      return Promise.resolve({
        next: null,
        items: [
          {
            ...makeStack(STACK_NAME, currentStackId, currentParams),
            roleArn: scenario.targetRole ?? (scenario.serial ? `${DEPLOY_ROLE}V2` : DEPLOY_ROLE),
          },
        ],
      });
    }
    return Promise.resolve({ next: null, items: [] });
  });

  mocks.getTemplate.mockImplementation(() =>
    Promise.resolve({
      templateBody: TEMPLATE_BYTES.toString("utf8"),
      stagesAvailable: ["Original"],
    }),
  );
  mocks.getStackPolicy.mockResolvedValue("{}");

  mocks.createChangeSet.mockImplementation((_region: string, input: ChangeSetRequest) => {
    createCalls += 1;
    createdRequest = input;
    createdArn = `arn:aws:cloudformation:${TARGET}:${ACCOUNT}:changeSet/${input.ChangeSetName}/22222222-2222-2222-2222-222222222222`;
    changeSetCreated = true;
    if (scenario.dropFirstCreateReply && createCalls === 1) {
      return Promise.reject(new TransportError("network", "connection reset"));
    }
    return Promise.resolve({ id: createdArn, stackId: currentStackId });
  });

  mocks.describeChangeSet.mockImplementation((_region: string, nameOrArn: string): Promise<ChangeSetDescription> => {
    if (
      !changeSetCreated ||
      changeSetDeleted ||
      createdRequest === null ||
      (nameOrArn !== createdRequest.ChangeSetName && nameOrArn !== createdArn)
    ) {
      return Promise.reject(
        new AwsError("cloudformation", "DescribeChangeSet", "not_found", 404, "ChangeSetNotFound", null),
      );
    }
    if (scenario.emptyChangeSet) {
      return Promise.resolve({
        changeSetId: createdArn,
        changeSetName: createdRequest.ChangeSetName,
        stackId: currentStackId,
        stackName: STACK_NAME,
        description: createdRequest.Description,
        status: "FAILED",
        statusReason:
          "The submitted information didn't contain changes. Submit different information to create a change set.",
        executionStatus: "UNAVAILABLE",
        capabilities: createdRequest.Capabilities,
        notificationArns: [],
        includeNestedStacks: false,
        parameters: createdRequest.Parameters,
        changes: [],
        next: null,
      });
    }
    return Promise.resolve({
      changeSetId: createdArn,
      changeSetName: createdRequest.ChangeSetName,
      stackId: currentStackId,
      stackName: STACK_NAME,
      description: createdRequest.Description,
      status: "CREATE_COMPLETE",
      statusReason: null,
      executionStatus: "AVAILABLE",
      capabilities: createdRequest.Capabilities,
      notificationArns: [],
      includeNestedStacks: false,
      parameters: createdRequest.Parameters,
      changes: scenario.changeRows.map((row) => ({
        action: row.action,
        logicalId: row.logicalId,
        resourceType: row.resourceType,
        replacement: row.replacement ?? "False",
        scope: [],
        details: [],
      })),
      next: null,
    });
  });

  mocks.deleteChangeSet.mockImplementation(() => {
    deleteCalls += 1;
    changeSetDeleted = true;
    return Promise.resolve();
  });

  mocks.executeChangeSet.mockImplementation((_region: string, _id: string, token: string) => {
    executedCount += 1;
    createdToken = token;
    currentParams = APPROVED_PARAMS;
    return Promise.resolve();
  });

  mocks.describeStackEvents.mockImplementation(() =>
    Promise.resolve({
      next: null,
      items:
        createdToken === null
          ? []
          : [
              {
                stackId: currentStackId,
                eventId: "ev-1",
                stackName: STACK_NAME,
                logicalResourceId: STACK_NAME,
                resourceType: "AWS::CloudFormation::Stack",
                resourceStatus: "UPDATE_IN_PROGRESS",
                resourceStatusReason: null,
                timestamp: new Date(),
                clientRequestToken: createdToken,
              },
            ],
    }),
  );

  return {
    world,
    initialStackId,
    counts: () => ({ createCalls, deleteCalls, executedCount }),
  };
}

// The operation itself is in ./continue-rollback.js.
describe("continue-rollback through the installed deploy window", () => {
  function rollback(evidence: "stable" | "missing" | "changed" = "stable") {
    const { world, initialStackId: stackId } = setupScenario({ serial: true, changeRows: [] });
    const token = "wd-window-failed";
    const before = "b".repeat(64);
    const plan = serialDigest(["continue-rollback", stackId, token, before]);
    const roleArn = `${DEPLOY_ROLE}V2`;
    const live = { status: "UPDATE_ROLLBACK_FAILED" };
    const attempt = rollbackAttemptKey(stackId, token);
    const config = signedConfigurationKey(stackId, before);
    mocks.s3Objects.set(attempt, attemptProof(stackId, before));
    if (evidence !== "missing") mocks.s3Objects.set(config, signedConfiguration(stackId, before));
    const describe = mocks.describeStacks.getMockImplementation();
    mocks.describeStacks.mockImplementation((region: string, name: string) =>
      name === STACK_NAME
        ? Promise.resolve({
            next: null,
            items: [{ ...makeStack(name, stackId, APPROVED_PARAMS, live.status), roleArn }],
          })
        : describe?.(region, name),
    );
    mocks.describeStackEvents.mockResolvedValue({
      next: null,
      items: [
        {
          stackId,
          resourceType: "AWS::CloudFormation::Stack",
          resourceStatus: "UPDATE_ROLLBACK_FAILED",
          clientRequestToken: token,
        },
      ],
    });
    const dispatched: unknown[] = [];
    const noop = () => Promise.resolve();
    const finish = vi.fn(() => Promise.reject(new WindowSettling(world.nowMs + 60_000)));
    mocks.closeWindow.mockImplementation(async (deps: Parameters<typeof lambdaCloseWindow>[0]) => ({
      settle: noop,
      async writer() {
        if (evidence === "changed") mocks.s3Objects.delete(config);
        await deps.verifyApproval({ run: serialRunId(plan), plan, sealed: false });
        return {
          ...deps.raw,
          serialWindow: {
            now: async () => world.nowMs,
            begin: noop,
            activate: noop,
            claim: noop,
            park: noop,
            reopen: noop,
            finish,
            reconcile: noop,
            terminal: noop,
            dispatch(lease: WindowLease) {
              const bytes = serialStackRequest.getStore();
              if (bytes === undefined) throw new Error("Missing serial dispatch context");
              if (bytes) dispatched.push({ request: JSON.parse(Buffer.from(bytes).toString()), marker: lease.marker });
              return Promise.resolve();
            },
          },
        };
      },
    }));
    const run = () => handler({ op: "continue-rollback", region: TARGET, stack: STACK_NAME });
    return { run, world, stackId, plan, before, roleArn, finish, dispatched, live };
  }

  it.each(["stable", "missing", "changed"] as const)(
    "binds the serial send to the failed operation (%s evidence)",
    async (evidence) => {
      const { run, stackId, plan, before, roleArn, finish, dispatched } = rollback(evidence);
      const result = await run();
      if (evidence !== "stable") {
        expect(result).toMatchObject({ ok: false });
        expect(mocks.continueRollback).not.toHaveBeenCalled();
        expect(dispatched).toEqual([]);
        if (evidence === "missing") expect(mocks.closeWindow).not.toHaveBeenCalled();
        return;
      }
      expect(result).toEqual({ ok: true });
      expect(mocks.closeWindow).toHaveBeenCalledWith(
        expect.objectContaining({
          raw: expect.objectContaining({ roleGeneration: "2" }),
          nextRun: { plan, run: serialRunId(plan) },
        }),
      );
      expect(finish).toHaveBeenCalledOnce();
      expect(mocks.continueRollback).toHaveBeenCalledExactlyOnceWith(stackId, expect.any(String), roleArn);
      const sentToken = mocks.continueRollback.mock.calls[0]?.[1];
      expect(mocks.s3Objects.get(rollbackAttemptKey(stackId, sentToken))).toEqual(attemptProof(stackId, before));
      expect(dispatched).toEqual([
        {
          request: {
            region: TARGET,
            action: "ContinueUpdateRollback",
            input: { StackName: stackId, ClientRequestToken: sentToken, RoleARN: roleArn },
          },
          marker: { region: TARGET, stack: STACK_NAME, token: sentToken, exact: { stackId, owner: INSTANCE } },
        },
      ]);
    },
  );
  it("settles a lost reply by reading the stack, with one send", async () => {
    const { run, world, live } = rollback();
    mocks.continueRollback.mockImplementation(() => {
      live.status = "UPDATE_ROLLBACK_IN_PROGRESS";
      world.stack(TARGET, STACK_NAME, live.status);
      return Promise.reject(new TransportError("network", "connection reset"));
    });
    expect(await run()).toEqual({ ok: true });
    expect(mocks.continueRollback).toHaveBeenCalledOnce();
  });
  it.each(["UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS", null])(
    "retains the deploy grant and exact marker while rollback is unresolved (%s)",
    async (status) => {
      const { run, world, finish } = rollback();
      mocks.continueRollback.mockImplementation(() => world.stack(TARGET, STACK_NAME, status));
      expect(await run()).toEqual({ ok: true });
      expect(mocks.continueRollback).toHaveBeenCalledOnce();
      expect(finish).not.toHaveBeenCalled();
      expect(world.open()).toBe(true);
      expect(world.markers()).toHaveLength(1);
    },
  );

  it.each(["status", "finish"] as const)(
    "reports a failed %s read or close separately from the accepted rollback",
    async (failure) => {
      const { run, world, finish } = rollback();
      mocks.continueRollback.mockImplementation(() =>
        world.stack(TARGET, STACK_NAME, failure === "status" ? "refused" : "UPDATE_ROLLBACK_COMPLETE"),
      );
      finish.mockRejectedValue(new Error("private failure detail"));
      const lines: string[] = [];
      const original = lineStdout.write;
      try {
        lineStdout.write = (line) => lines.push(line);
        expect(await run()).toEqual({ ok: true });
      } finally {
        lineStdout.write = original;
      }
      expect(mocks.continueRollback).toHaveBeenCalledOnce();
      expect(finish).toHaveBeenCalledTimes(failure === "status" ? 0 : 1);
      expect(lines.map((line) => JSON.parse(line))).toContainEqual(
        expect.objectContaining({
          level: "warn",
          msg: "install_gate.deploy_window_stale",
          fn: "applier",
          op: "continue-rollback",
          cause: "close_unverified",
        }),
      );
      expect(lines.join("")).not.toContain("private failure detail");
    },
  );
});

describe("applier handler regional-audit repair wiring", () => {
  const validRuleModify: readonly FakeChangeRow[] = [
    { action: "Modify", logicalId: "TrailForwarder", resourceType: "AWS::Events::Rule" },
  ];

  const reconcile = () => handler({ op: "reconcile-regional-audit", region: TARGET });
  it.each([
    { serial: true, output: DEPLOY_ROLE },
    { serial: true, output: null },
    { serial: true, baseRole: `${DEPLOY_ROLE}V2` },
    { serial: false, output: null },
    { serial: false, baseRole: DEPLOY_ROLE },
  ])("refuses an unverified base before regional reads %j", async (scenario) => {
    setupScenario({ ...scenario, changeRows: validRuleModify });
    expect(await reconcile()).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
    expect(mocks.describeStacks.mock.calls.map(([region, name]) => [region, name])).toEqual([[HOME, "wardensec-base"]]);
  });

  it("recognizes a current regional audit stack under the installed V2 role", async () => {
    setupScenario({ changeRows: [], serial: true, current: true });
    mocks.describeRule.mockImplementation((name: string) =>
      Promise.resolve({ name, state: "ENABLED", arn: `arn:aws:events:${TARGET}:${ACCOUNT}:rule/${name}` }),
    );
    expect(await reconcile()).toEqual({ ok: true, state: "already-current" });
    expect(mocks.describeRule).toHaveBeenCalledTimes(3);
    expect(mocks.createChangeSet).not.toHaveBeenCalled();
  });

  it("refuses a legacy target on a V2 home base before regional repair", async () => {
    setupScenario({ changeRows: validRuleModify, serial: true, targetRole: DEPLOY_ROLE });
    expect(await reconcile()).toEqual({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" });
    expect(mocks.getTemplate).not.toHaveBeenCalled();
    expect(mocks.createChangeSet).not.toHaveBeenCalled();
  });

  it("binds regional starting state to the V2 home installation before repair", async () => {
    setupScenario({ changeRows: validRuleModify, serial: true });
    const reads = vi.spyOn(startingState, "readStartingState");
    await reconcile();
    const first = reads.mock.calls[0];
    if (!first) throw new Error("regional capture was skipped");
    const [client, scope, install] = first;
    expect(client.deployment).toEqual({ installId: INSTANCE, roleArn: `${DEPLOY_ROLE}V2` });
    expect(install).toBe(INSTANCE);
    expect(await reads.mock.results[0]?.value).toMatchObject({ stack_id: expect.stringContaining(TARGET) });
    expect(mocks.describeStacks).not.toHaveBeenCalledWith(TARGET, "wardensec-base", null);
    const other = { ...client, deployment: { installId: "zzzz2345", roleArn: `${DEPLOY_ROLE}V2` } };
    expect(await startingState.readStartingState(other, scope, install, true)).toBeNull();
    expect(mocks.executeChangeSet).not.toHaveBeenCalled();
  });

  it("repairs a drifted regional stack once through the verified change-set path", async () => {
    const spy = setupScenario({ changeRows: validRuleModify });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({ ok: true, state: "applied" });
    expect(spy.counts()).toEqual({ createCalls: 1, deleteCalls: 0, executedCount: 1 });
  });

  it("refuses when the stack id changes between inspect and starting-state capture with zero writes", async () => {
    const spy = setupScenario({ changeRows: validRuleModify, flipStackIdAfterInspect: true });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" });
    expect(spy.counts()).toEqual({ createCalls: 0, deleteCalls: 0, executedCount: 0 });
  });

  it("refuses and discards the change set when the starting state changes before execute", async () => {
    const spy = setupScenario({ changeRows: validRuleModify, driftBeforeExecute: true });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" });
    expect(spy.counts()).toEqual({ createCalls: 1, deleteCalls: 1, executedCount: 0 });
  });

  it("returns APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED with stack identity when a repair change set contains a Remove row", async () => {
    const spy = setupScenario({
      changeRows: [
        { action: "Modify", logicalId: "TrailForwarder", resourceType: "AWS::Events::Rule" },
        { action: "Remove", logicalId: "TrailStackSetAdmin", resourceType: "AWS::IAM::Role" },
      ],
    });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({
      ok: false,
      code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
      stackId: `arn:aws:cloudformation:${TARGET}:${ACCOUNT}:stack/${STACK_NAME}/11111111-1111-1111-1111-111111111111`,
    });
    expect(spy.counts()).toEqual({ createCalls: 1, deleteCalls: 1, executedCount: 0 });
  });

  it("returns APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED with stack identity for an empty repair change set", async () => {
    const spy = setupScenario({ changeRows: [], emptyChangeSet: true });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({
      ok: false,
      code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED",
      stackId: `arn:aws:cloudformation:${TARGET}:${ACCOUNT}:stack/${STACK_NAME}/11111111-1111-1111-1111-111111111111`,
    });
    expect(spy.counts()).toEqual({ createCalls: 1, deleteCalls: 1, executedCount: 0 });
  });

  it("returns generic APPLIER_REGIONAL_AUDIT_REFUSED (never rebuild-required) when the deploy window is busy", async () => {
    const spy = setupScenario({ changeRows: validRuleModify, busyWindow: true });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({ ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" });
    expect(spy.counts()).toEqual({ createCalls: 0, deleteCalls: 0, executedCount: 0 });
  });

  it("settles a lost CreateChangeSet reply by readback with a single CreateChangeSet send", async () => {
    const spy = setupScenario({ changeRows: validRuleModify, dropFirstCreateReply: true });
    const out = await handler({ op: "reconcile-regional-audit", region: TARGET });
    expect(out).toEqual({ ok: true, state: "applied" });
    expect(spy.counts()).toEqual({ createCalls: 1, deleteCalls: 0, executedCount: 1 });
  });
});
