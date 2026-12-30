import { createHash, randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { journalSdk } from "../install/__fixtures__/window-journal-sdk.js";
import { type AwsActionPair, AwsCallError, runtimeAwsCaller } from "../install/aws-call.js";
import type { CheckResult } from "../install/checks/types.js";
import {
  attachmentRecord,
  closeWindow,
  WindowJournalHold,
  type WindowPort,
  windowPolicySets,
} from "../install/deploy-window.js";
import { deploymentTemplateLocation } from "../install/deployment-intent.js";
import { callerWindowJournal } from "../install/window-journal-caller.js";
import {
  ACCOUNT,
  awsError,
  checkResult,
  fakeAws,
  type Handler,
  hubAct,
  JOURNAL_CONTEXT,
  memoryJournal,
  REGION,
  STACK_ID,
} from "./__fixtures__/acts.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { listStackSummaries } from "./a02.js";
import type { Act, Verifier } from "./act.js";
import { AWS_FAILURE_CODES, awsFailureClass, awsFailureLines } from "./aws-failure-words.js";
import { bootstrapStackOps } from "./bootstrap/deployment.js";
import { initialDeploymentPlan } from "./bootstrap/initial-plan.js";
import type { ChangeRow } from "./changeset.js";
import { doorStackOps } from "./doors.js";
import { type ActOutcome, executeAct, existenceHint, isExpiredSession, preparePlan } from "./execute.js";
import type { LocalStackOps } from "./gate-client.js";
import { SetupHeldSession } from "./held-session.js";
import { verifyJournal } from "./journal.js";
import { outcomeLines } from "./outcome-lines.js";
import { HELD_PLAN, planFor, planSha256 } from "./plan.js";
import { recoverInstallerWindow } from "./recover-window.js";
import { classifyExpiry } from "./session.js";
import { creationDifferences, resourceDifferences } from "./template-intent.js";

// The stack writes executeAct runs on in production: the administrator door's, for A18 on wardensec-hub. retired the
// workstation's own executor these tests used before; the engine under test is unchanged.
const pre = (aws: Parameters<typeof doorStackOps>[0]["aws"], world = new WindowWorld()) =>
  doorStackOps({ aws, read: aws, window: world.port() }, "A18");

const TEMPLATE_URL = "https://wardensec-release.s3.eu-central-1.amazonaws.com/releases/v0.4.1/wardensec-hub.yaml";
const TEMPLATE_SHA = "a".repeat(64);
const TEMPLATE = { url: TEMPLATE_URL, sha256: TEMPLATE_SHA };
const PARAMETERS = { ClusterName: "wardensec-dev", OrgId: "o-abcdefghij", ExternalId: "s3cr3t-external-id" };
const CHANGE_SET_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/wardensec-a11-1-abc/0000`;

// DeleteStack is inside the door this test opens, so "Warden never deletes" is proven by Warden not calling it rather
// than by an allowlist making it impossible.
const WITH_DELETE = [
  ["cloudformation", "GetTemplateSummary"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DeleteChangeSet"],
  ["cloudformation", "DescribeStackResources"],
  ["cloudformation", "DeleteStack"],
  ["cloudformation", "UpdateTerminationProtection"],
] as const satisfies readonly AwsActionPair[];

const TEMPLATE_SUMMARY = {
  Parameters: [
    { ParameterKey: "ClusterName" },
    { ParameterKey: "OrgId" },
    { ParameterKey: "ExternalId", NoEcho: true },
    { ParameterKey: "GlobalRegion", DefaultValue: "us-east-1" },
  ],
  Capabilities: ["CAPABILITY_NAMED_IAM"],
};

const declaredChanges = hubAct().disclosure.changes.map((c) => ({
  Type: "Resource",
  ResourceChange: { Action: c.action, LogicalResourceId: c.logicalId, ResourceType: c.type, Scope: [], Details: [] },
}));

const PARAMETERS_REPORTED = [
  ...Object.entries(PARAMETERS).map(([ParameterKey, ParameterValue]) => ({
    ParameterKey,
    ParameterValue: ParameterKey === "ExternalId" ? "****" : ParameterValue,
  })),
  { ParameterKey: "GlobalRegion", ParameterValue: "us-east-1" },
];

// What DescribeStacks reports: the three parameters the act submits, plus GlobalRegion — which the template declares
// with a DefaultValue, which the act supplies no value for, and which CloudFormation therefore fills in and reports
// back. It is in the estate and not in the plan, which is exactly the shape that must not be counted as `extra` and
// turn a successful act into DIVERGED.
const stackAt = (status: string) => ({
  Stacks: [
    {
      StackId: STACK_ID,
      StackName: "wardensec-hub",
      StackStatus: status,
      Parameters: [
        ...Object.entries(PARAMETERS).map(([ParameterKey, ParameterValue]) => ({
          ParameterKey,
          ParameterValue: ParameterKey === "ExternalId" ? "****" : ParameterValue,
        })),
        { ParameterKey: "GlobalRegion", ParameterValue: "us-east-1" },
      ],
    },
  ],
});

// A clock that moves. Every bound in the engine is measured in time, so a fixed clock would make the watch and the
// change-set poll run forever — which is itself worth knowing about a bound.
function ticking(stepMs = 1000): () => Date {
  let at = Date.parse("2026-09-12T14:50:00.000Z");
  return () => {
    const now = new Date(at);
    at += stepMs;
    return now;
  };
}

function queue<T>(items: readonly T[]): () => T {
  let at = 0;
  return () => {
    const item = items[Math.min(at, items.length - 1)];
    at += 1;
    if (item === undefined) throw new Error("empty queue");
    return item;
  };
}

interface Script {
  summary?: unknown;
  stacks?: readonly unknown[];
  stackResources?: unknown;
  changeSets?: readonly unknown[];
  events?: readonly unknown[];
  createChangeSet?: unknown;
  /** DescribeChangeSet answers carry the asked name and the stack id, as AWS's do. */
  echoChangeSetName?: boolean;
  executeChangeSet?: unknown;
  deleteChangeSet?: unknown;
  terminationProtection?: unknown;
}

function script(over: Script = {}): Handler {
  const stacks = queue(over.stacks ?? [awsError("ValidationError", 400), stackAt("CREATE_COMPLETE")]);
  const changeSets = queue(
    over.changeSets ?? [{ Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: declaredChanges }],
  );
  const events = queue(over.events ?? [{ StackEvents: [] }]);
  return (action, input?) => {
    switch (action) {
      case "GetTemplateSummary":
        return over.summary ?? TEMPLATE_SUMMARY;
      case "DescribeStacks":
        return stacks();
      case "CreateChangeSet":
        return over.createChangeSet ?? { Id: CHANGE_SET_ID, StackId: STACK_ID };
      case "DescribeChangeSet": {
        const described = changeSets();
        return over.echoChangeSetName && typeof described === "object" && described !== null
          ? { ChangeSetName: input?.ChangeSetName, StackId: STACK_ID, ...described }
          : described;
      }
      case "ExecuteChangeSet":
        return over.executeChangeSet ?? {};
      case "DeleteChangeSet":
        return over.deleteChangeSet ?? {};
      case "DescribeStackResources":
        return over.stackResources ?? { StackResources: [{ LogicalResourceId: "PagerTopic" }] };
      case "DescribeStackEvents":
        return events();
      case "UpdateTerminationProtection":
        return over.terminationProtection ?? { StackId: STACK_ID };
      default:
        return {};
    }
  };
}

interface Driven {
  outcome: ActOutcome;
  out: string[];
  // `region` is the region the client that made the call was built with: the only way to see which region a call
  // site asked for, since runtimeAwsCaller resolves it as `callOpts.region ?? opts.region`.
  calls: { action: string; input: Record<string, unknown>; region: string }[];
  journal: string;
}

async function drive(
  over: Script = {},
  options: {
    act?: Act;
    journalFixture?: ReturnType<typeof memoryJournal>;
    fixtureToken?: string;
    row?: CheckResult["status"];
    parameters?: Record<string, string>;
    watchBudgetMs?: number;
    perStep?: boolean;
    hasFollowingAct?: boolean;
    sessionEndMs?: number;
    releaseCreate?: true | "retry";
    // What the approval carried, when a test wants it to differ from the plan about to run.
    approvedPlanSha256?: string;
    // role/Wardensec-Deploy's window as the door opens it.
    world?: WindowWorld;
    heldSession?: SetupHeldSession;
    // The engine's waits; absent, none.
    sleep?: (ms: number) => Promise<void>;
    onExecuted?: (stackId: string) => void;
    inventoryDifferences?: (rows: readonly ChangeRow[]) => readonly string[];
    retryInitialChangeSet?: LocalStackOps["retryInitialChangeSet"];
    confirmExecute?: (change: { act: Act; changeSetId: string; rows: readonly ChangeRow[] }) => Promise<boolean>;
    onVerify?: () => void;
    windowWrap?: (port: WindowPort) => WindowPort;
    executeChangeSet?: LocalStackOps["executeChangeSet"];
  } = {},
): Promise<Driven> {
  const act = options.act ?? hubAct();
  const out: string[] = [];
  const { journal, text } = options.journalFixture ?? memoryJournal();
  const responses = script(over);
  const uuid = "01234567-89ab-4def-8abc-0123456789ab";
  const fixtureScope = {
    account: ACCOUNT,
    homeRegion: REGION,
    region: REGION,
    installId: "abcd2345",
    stack: "wardensec-cluster",
    hosting: "eks" as const,
    templateVersion: "v1",
    templateSha256: TEMPLATE_SHA,
    windowSeconds: 900,
    session: { issuedAt: 1900000000000, deadline: 1900000900000 },
  };
  const { aws, calls } = fakeAws(
    (action, input) =>
      options.releaseCreate && action === "CreateChangeSet"
        ? {
            Id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/${input.ChangeSetName}/${String(input.ClientToken).endsWith("-retry") ? uuid.replace(/b$/, "c") : uuid}`,
            StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-cluster/${uuid}`,
          }
        : responses(action, input),
    WITH_DELETE,
  );
  const deps = {
    aws,
    journal,
    verify: (row: Verifier) => {
      options.onVerify?.();
      return Promise.resolve(checkResult(row, options.row ?? "done"));
    },
    now: ticking(),
    sleep: options.sleep ?? (() => Promise.resolve()),
    out: (line: string) => void out.push(line),
    ...(options.inventoryDifferences && { inventoryDifferences: options.inventoryDifferences }),
    ...(options.onExecuted === undefined ? {} : { onExecuted: options.onExecuted }),
    ...(options.confirmExecute === undefined ? {} : { confirmExecute: options.confirmExecute }),
  };
  const prepared = await preparePlan(deps, {
    act,
    ...(options.perStep ? {} : { deployWindow: HELD_PLAN }),
    parameters: options.parameters ?? PARAMETERS,
    templateUrl: options.releaseCreate
      ? deploymentTemplateLocation({ ...fixtureScope, storeRegion: REGION, version: "v1", sha256: TEMPLATE_SHA }).url
      : TEMPLATE_URL,
    templateSha256: TEMPLATE_SHA,
  });
  if (!prepared.ok) throw new Error(prepared.lines.join(" "));
  const door = pre(deps.aws, options.world);
  const stackOps = {
    ...door,
    ...(options.windowWrap === undefined ? {} : { window: options.windowWrap(door.window) }),
    ...(options.retryInitialChangeSet === undefined ? {} : { retryInitialChangeSet: options.retryInitialChangeSet }),
    ...(options.executeChangeSet === undefined ? {} : { executeChangeSet: options.executeChangeSet }),
  };
  const initial = options.releaseCreate
    ? await initialDeploymentPlan(prepared.prepared, {}, async () => null)
    : prepared.prepared;
  const ready =
    initial && options.releaseCreate ? { ...initial, clientToken: options.fixtureToken ?? randomUUID() } : initial;
  if (!ready) throw new Error("fixture could not prepare initial deployment");
  const clusterId = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-cluster/${uuid}`;
  const retryReads = {
    describeStacks: vi
      .fn()
      .mockResolvedValue({ next: null, items: [{ stackId: clusterId, stackStatus: "REVIEW_IN_PROGRESS" }] }),
    describeStackOperations: vi.fn().mockResolvedValue({
      next: null,
      items: [
        {
          stackId: clusterId,
          operationId: "original",
          time: new Date(fixtureScope.session.issuedAt),
          clientRequestToken: ready.clientToken,
          operationType: "CREATE_CHANGESET",
        },
      ],
    }),
    describeChangeSet: vi.fn().mockImplementation((changeSetId: string) =>
      Promise.resolve({
        changeSetId,
        changeSetName: ready.changeSetName,
        stackId: clusterId,
        stackName: fixtureScope.stack,
        status: changeSetId.endsWith("c") ? "CREATE_COMPLETE" : "FAILED",
        executionStatus: changeSetId.endsWith("c") ? "AVAILABLE" : "UNAVAILABLE",
      }),
    ),
  };
  const executor = options.releaseCreate
    ? bootstrapStackOps(
        { aws, window: stackOps.window },
        { ...fixtureScope, name: ready.changeSetName },
        async () => "pre_genesis",
        () => fixtureScope.session.issuedAt,
        options.releaseCreate === "retry"
          ? retryReads
          : {
              ...retryReads,
              describeChangeSet: vi.fn().mockImplementation((changeSetId: string) =>
                Promise.resolve({
                  changeSetId,
                  changeSetName: ready.changeSetName,
                  stackId: clusterId,
                  stackName: fixtureScope.stack,
                  executionStatus: "AVAILABLE",
                }),
              ),
            },
      )
    : stackOps;
  const outcome = await executeAct(
    {
      ...deps,
      ...(options.heldSession && { heldSession: options.heldSession, installId: options.heldSession.install }),
      stackOps: executor,
      sessionEndMs: options.sessionEndMs ?? Number.MAX_SAFE_INTEGER,
    },
    ready,
    {
      approvedBy: "typed",
      approvedPlanSha256: options.approvedPlanSha256 ?? ready.planSha256,
      watchBudgetMs: options.watchBudgetMs ?? 1000,
      hasFollowingAct: options.hasFollowingAct ?? false,
    },
  );
  return { outcome, out, calls, journal: text() };
}

const actions = (d: Driven): string[] => d.calls.map((c) => c.action);

describe("a change set AWS refuses because something is already there", () => {
  it("names what this step keeps, because that is what it can no longer create", () => {
    // CloudFormation's ResourceExistenceCheck says neither which resource nor why. The reason is nearly always that
    // an earlier attempt of this same act ran, rolled back, and left behind the things it keeps on purpose — which
    // are then the things it cannot create again. The card already lists them; the error did not point at them, and
    // a real install spent six attempts on that sentence.
    const act = hubAct();
    const hint = existenceHint(
      act,
      "The following hook(s)/validation failed: [AWS::EarlyValidation::ResourceExistenceCheck].",
    );
    expect(hint).toContain("what it kept is what it can no longer create");
    for (const r of act.disclosure.retains) expect(hint).toContain(r.logicalId);
    expect(hint).toContain("Warden deletes nothing");

    // Every other failure keeps its own sentence and gains nothing.
    expect(existenceHint(act, "the change set is FAILED: No updates are to be performed.")).toBe("");
  });
});

it("uses the same vetted setup plan and executes only the replacement proposal after its retry", async () => {
  const replacement = CHANGE_SET_ID.replace(/.$/, "2");
  const retryInitialChangeSet = vi
    .fn()
    .mockResolvedValue({ changeSetId: replacement, clientToken: "same-approval-retry" });
  const driven = await drive(
    {
      changeSets: [
        { Status: "FAILED", ChangeSetId: CHANGE_SET_ID, StatusReason: "the original service request was throttled" },
        { Status: "CREATE_COMPLETE", ChangeSetId: replacement, Changes: declaredChanges },
      ],
    },
    { retryInitialChangeSet },
  );
  expect(retryInitialChangeSet).toHaveBeenCalledExactlyOnceWith({
    changeSetId: CHANGE_SET_ID,
    stackId: STACK_ID,
    region: REGION,
  });
  expect(driven.outcome).toMatchObject({ state: "done", changeSetId: replacement });
  expect(driven.out.join("\n")).toContain("AWS reported the original service request was throttled.");
  const executed = driven.calls.filter(({ action }) => action === "ExecuteChangeSet");
  expect(executed).toHaveLength(1);
  expect(executed[0]?.input).toMatchObject({ ChangeSetName: replacement, ClientRequestToken: "same-approval-retry" });
  expect(driven.calls.some(({ action }) => action === "DeleteStack")).toBe(false);
});

describe("before the operator can be shown a step summary", () => {
  const deps = (handler: Handler) => {
    const { journal } = memoryJournal();
    const { aws, calls } = fakeAws(handler, WITH_DELETE);
    return {
      calls,
      deps: {
        aws,
        journal,
        verify: (row: Verifier) => Promise.resolve(checkResult(row, "done")),
        now: ticking(),
        sleep: () => Promise.resolve(),
        out: () => undefined,
      },
    };
  };
  const prepare = (handler: Handler, act = hubAct(), parameters: Record<string, string> = PARAMETERS) => {
    const built = deps(handler);
    return {
      calls: built.calls,
      result: preparePlan(built.deps, { act, parameters, templateUrl: TEMPLATE_URL, templateSha256: TEMPLATE_SHA }),
    };
  };

  it("refuses to plan over a stuck update rollback and prints the command that finishes it", async () => {
    const next = await prepare(script({ stacks: [stackAt("UPDATE_ROLLBACK_FAILED")] })).result;
    expect(next.ok === false && next.lines.join("\n")).toContain(
      `aws cloudformation continue-update-rollback --stack-name ${STACK_ID} --region ${REGION}`,
    );
  });

  it("before the first signature, hands a rolled-back first create to the install service, its stack bound into the plan hash", async () => {
    const rolled = (failedCreate?: "gate") => {
      const built = deps(script({ stacks: [stackAt("ROLLBACK_COMPLETE")] }));
      return preparePlan(built.deps, {
        act: hubAct(),
        parameters: PARAMETERS,
        templateUrl: TEMPLATE_URL,
        templateSha256: TEMPLATE_SHA,
        ...(failedCreate === undefined ? {} : { failedCreate }),
      });
    };
    const refused = await rolled();
    expect(refused.ok === false && refused.lines.join(" ")).toContain("the stack has to be deleted first");
    const handed = await rolled("gate");
    if (!handed.ok) throw new Error(handed.lines.join(" "));
    expect(handed.prepared.failedCreate).toEqual({ stackId: STACK_ID, status: "ROLLBACK_COMPLETE" });
    expect(handed.prepared.planSha256).toBe(
      planSha256({ ...planFor(hubAct(), PARAMETERS, TEMPLATE), recover_stack_id: STACK_ID }),
    );
    expect(handed.prepared.planSha256).not.toBe(planSha256(planFor(hubAct(), PARAMETERS, TEMPLATE)));
  });

  it("makes no mutating call, whatever it finds", async () => {
    const { calls, result } = prepare(script());
    await result;
    expect(actions({ calls } as Driven)).toEqual(["GetTemplateSummary", "DescribeStacks"]);
  });

  it("journals the plan, with a NoEcho parameter as its digest, before anything is submitted", async () => {
    const { journal, text } = memoryJournal();
    const { aws } = fakeAws(script(), WITH_DELETE);
    const result = await preparePlan(
      {
        aws,
        journal,
        verify: (row: Verifier) => Promise.resolve(checkResult(row, "done")),
        now: ticking(),
        sleep: () => Promise.resolve(),
        out: () => undefined,
      },
      { act: hubAct(), parameters: PARAMETERS, templateUrl: TEMPLATE_URL, templateSha256: TEMPLATE_SHA },
    );
    expect(result.ok).toBe(true);
    const bytes = text();
    expect(bytes).toContain('"event":"planned"');
    expect(bytes).not.toContain("s3cr3t-external-id");
    expect(result.ok === true && result.prepared.planSha256).toBe(planSha256(planFor(hubAct(), PARAMETERS, TEMPLATE)));
  });

  it("refuses a step whose disclosure disagrees with its own change list", async () => {
    const act = hubAct();
    const broken: Act = {
      ...act,
      disclosure: {
        ...act.disclosure,
        changes: [...act.disclosure.changes, { logicalId: "PagerTopic", type: "AWS::SNS::Topic", action: "Add" }],
      },
    };
    const { result } = prepare(script(), broken);
    const answer = await result;
    expect(answer.ok).toBe(false);
    expect(answer.ok === false && answer.lines.join(" ")).toContain("PagerTopic (Add) has no sentence");
  });

  it("refuses a parameter AWS says the template does not take, and a blank AWS says it needs", async () => {
    const unknownParam = await prepare(script(), hubAct(), { ...PARAMETERS, Nonsense: "1" }).result;
    expect(unknownParam.ok === false && unknownParam.lines.join(" ")).toContain("does not take Nonsense");
    const missing = await prepare(script(), hubAct(), { ClusterName: "wardensec-dev" }).result;
    expect(missing.ok === false && missing.lines.join(" ")).toContain("needs values for OrgId, ExternalId");
  });

  // Acknowledging CAPABILITY_NAMED_IAM on the operator's behalf would let a template create a named IAM role the card
  // never mentioned.
  it("refuses to acknowledge a capability the step summary did not name", async () => {
    const answer = await prepare(
      script({ summary: { ...TEMPLATE_SUMMARY, Capabilities: ["CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"] } }),
    ).result;
    expect(answer.ok).toBe(false);
    expect(answer.ok === false && answer.lines.join(" ")).toContain("CAPABILITY_AUTO_EXPAND");
    expect(answer.ok === false && answer.lines.join(" ")).toContain("will not acknowledge a capability on your behalf");
  });

  it.each(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED", "DELETE_FAILED"])(
    "sends the approved setup's failed initial stack in %s to administrator removal",
    async (status) => {
      const built = deps(
        script({
          stacks: [stackAt(status)],
          events: [
            {
              StackEvents: [
                {
                  EventId: "failed",
                  Timestamp: "2026-11-01T00:00:00.000Z",
                  LogicalResourceId: "PagerTopic",
                  ResourceType: "AWS::SNS::Topic",
                  ResourceStatus: "CREATE_FAILED",
                  ResourceStatusReason: "the SNS topic quota was exceeded",
                },
              ],
            },
          ],
        }),
      );
      const answer = await preparePlan(built.deps, {
        act: hubAct(),
        parameters: PARAMETERS,
        templateUrl: TEMPLATE_URL,
        templateSha256: TEMPLATE_SHA,
        failedCreate: "stopped-install",
      });
      expect(answer.ok).toBe(false);
      const message = answer.ok ? "" : answer.lines.join(" ");
      expect(message).toContain("Run `warden uninstall` in the account administrator’s session.");
      expect(message).toContain("Then run `warden setup go`.");
      expect(message).toContain("wardensec-hub failed. AWS reported the SNS topic quota was exceeded.");
      expect(message).not.toContain("cloudformation delete-stack");
      expect(built.calls.every(({ action }) => !/^(Create|Update|Execute|Delete)/.test(action))).toBe(true);
    },
  );

  // CloudFormation cannot update or re-create a stack in ROLLBACK_COMPLETE. The delete is the operator's.
  it("refuses a stack that has to be deleted first, prints the command, and names what a delete keeps", async () => {
    const answer = await prepare(script({ stacks: [stackAt("ROLLBACK_COMPLETE")] })).result;
    expect(answer.ok).toBe(false);
    const said = answer.ok === false ? answer.lines.join("\n") : "";
    expect(said).toContain("has to be deleted first, and that delete is yours to run, not Warden's");
    expect(said).toContain(`aws cloudformation delete-stack --stack-name ${STACK_ID} --region ${REGION}`);
    expect(said).toContain("the state bucket");
  });

  it("refuses to interrupt a stack CloudFormation is already working on", async () => {
    const answer = await prepare(script({ stacks: [stackAt("UPDATE_IN_PROGRESS")] })).result;
    expect(answer.ok === false && answer.lines.join(" ")).toContain("will not interrupt a stack operation");
  });

  it("plans a CREATE when there is no stack and an UPDATE when there is one", async () => {
    const fresh = await prepare(script({ stacks: [awsError("ValidationError", 400)] })).result;
    expect(fresh.ok === true && fresh.prepared.changeSetType).toBe("CREATE");
    const settled = await prepare(script({ stacks: [stackAt("CREATE_COMPLETE")] })).result;
    expect(settled.ok === true && settled.prepared.changeSetType).toBe("UPDATE");
    // A stack the change set itself created and nobody executed is still a create.
    const review = await prepare(script({ stacks: [stackAt("REVIEW_IN_PROGRESS")] })).result;
    expect(review.ok === true && review.prepared.changeSetType).toBe("CREATE");
  });

  // An empty set is a claim — "this stack carries nothing" — and only a read that answered can make it. A denied or
  // timed-out DescribeStackResources that returned one made the change-set gate reject AWS's own Modify rows as
  // undeclared action changes, so the operator was told the card disagrees with CloudFormation when in truth nothing
  // could be read.
  it("says a stack it could not read was not read, rather than calling it empty", async () => {
    const denied = await prepare(
      script({ stacks: [stackAt("CREATE_COMPLETE")], stackResources: awsError("AccessDeniedException", 403) }),
    ).result;
    expect(denied.ok).toBe(false);
    expect(denied.ok === false && denied.lines.join(" ")).toContain("may not cloudformation:DescribeStackResources");
    const late = await prepare(
      script({ stacks: [stackAt("CREATE_COMPLETE")], stackResources: awsError("TimeoutError", null) }),
    ).result;
    expect(late.ok).toBe(false);
    expect(late.ok === false && late.lines.join(" ")).toContain("cloudformation:DescribeStackResources failed");
  });

  it("checks declared ids against all pages of the same hub without individual reads", async () => {
    const act = hubAct();
    const built = deps(script({ stacks: [stackAt("CREATE_COMPLETE")] }));
    const declared = act.disclosure.changes.map((c) => c.logicalId);
    const ids = [...Array.from({ length: 100 }, (_, i) => `Other${i}`), ...declared.slice(0, -1)];
    const rows = ids.map((LogicalResourceId) => ({
      LogicalResourceId,
      ResourceType: "AWS::S3::Bucket",
      ResourceStatus: "CREATE_COMPLETE",
    }));
    const list = fakeAws(
      (_action, { NextToken }) =>
        NextToken === undefined
          ? { StackResourceSummaries: rows.slice(0, 100), NextToken: "more" }
          : { StackResourceSummaries: rows.slice(100) },
      [["cloudformation", "ListStackResources"]],
    );
    const result = await preparePlan(
      {
        ...built.deps,
        resourceReader: (region, stack) => {
          expect(region).toBe(REGION);
          return listStackSummaries(list.aws, stack);
        },
      },
      { act, parameters: PARAMETERS, templateUrl: TEMPLATE_URL, templateSha256: TEMPLATE_SHA },
    );
    if (!result.ok) throw new Error(result.lines.join(" "));
    expect([...result.prepared.existingResources]).toEqual(declared.slice(0, -1));
    expect(list.calls.map((c) => c.input)).toEqual([
      { StackName: STACK_ID },
      { StackName: STACK_ID, NextToken: "more" },
    ]);
    expect(built.calls.some((c) => c.action === "DescribeStackResources")).toBe(false);
  });

  // The hub carries 208 resources and DescribeStackResources answers the first 100 of a stack and no more: the stack's
  // resources are never read whole from it. Each declared logical id is asked for by name, so a resource past the
  // hundredth is found, and one the stack lacks is not.
  it("finds a declared resource wherever it sits among the stack's resources, by asking for each by name", async () => {
    const act = hubAct();
    const declared = act.disclosure.changes.map((c) => c.logicalId);
    const filler = Array.from({ length: 200 }, (_, i) => ({ LogicalResourceId: `Filler${i}` }));
    // The stack holds 200 other resources first, then all but the last declared one.
    const held = [...filler, ...declared.slice(0, -1).map((LogicalResourceId) => ({ LogicalResourceId }))];
    const world = script({ stacks: [stackAt("CREATE_COMPLETE")] });
    const { aws, calls: made } = fakeAws((action, input) => {
      if (action !== "DescribeStackResources") return world(action, input);
      // CloudFormation answers a stack's first hundred, or the one resource named.
      if (input.LogicalResourceId === undefined) return { StackResources: held.slice(0, 100) };
      const named = held.filter((r) => r.LogicalResourceId === input.LogicalResourceId);
      if (named.length === 0)
        throw Object.assign(awsError("ValidationError", 400), {
          message: `Resource ${String(input.LogicalResourceId)} does not exist for stack ${String(input.StackName)}`,
        });
      return { StackResources: named };
    }, WITH_DELETE);
    const { journal } = memoryJournal();
    const prepared = await preparePlan(
      {
        aws,
        journal,
        verify: () => Promise.reject(new Error("unused")),
        now: ticking(),
        sleep: () => Promise.resolve(),
        out: () => undefined,
      },
      { act, parameters: PARAMETERS, templateUrl: TEMPLATE_URL, templateSha256: TEMPLATE_SHA },
    );
    if (!prepared.ok) throw new Error(prepared.lines.join(" "));
    expect([...prepared.prepared.existingResources].sort()).toEqual(declared.slice(0, -1).sort());
    const asked = made.filter((c) => c.action === "DescribeStackResources");
    expect(asked.length).toBe(declared.length);
    expect(asked.every((c) => typeof c.input.LogicalResourceId === "string")).toBe(true);
  });

  // The one failure that IS an empty stack: CloudFormation answers ValidationError for a stack that is not there,
  // which is ordinary on a first install and must not stop a card from being rendered.
  it("reads a stack that does not exist as carrying nothing", async () => {
    const gone = await prepare((action, input) =>
      action === "DescribeStackResources"
        ? Object.assign(awsError("ValidationError", 400), {
            message: `Stack with id ${String(input.StackName)} does not exist`,
          })
        : script({ stacks: [stackAt("CREATE_COMPLETE")] })(action, input),
    ).result;
    expect(gone.ok).toBe(true);
    expect(gone.ok === true && [...gone.prepared.existingResources]).toEqual([]);
    // A stack that carries one of the declared resources: the answer names it, and only the id asked for counts.
    const first = hubAct().disclosure.changes[0]?.logicalId as string;
    const there = await prepare(
      script({
        stacks: [stackAt("CREATE_COMPLETE")],
        stackResources: { StackResources: [{ LogicalResourceId: first }] },
      }),
    ).result;
    expect(there.ok === true && [...there.prepared.existingResources]).toEqual([first]);
  });
});

describe("the step, end to end", () => {
  it("tells the caller the stack id once AWS has accepted the execute, and not before", async () => {
    const seen: string[] = [];
    const driven = await drive({}, { onExecuted: (id) => void seen.push(id) });
    expect(driven.outcome.state).toBe("done");
    const at = driven.calls.findIndex((c) => c.action === "ExecuteChangeSet");
    expect(at).toBeGreaterThan(-1);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatch(/^arn:aws:cloudformation:/);
    const none: string[] = [];
    await drive(
      {},
      { act: hubAct(), approvedPlanSha256: "0".repeat(64), onExecuted: (id) => void none.push(id) },
    ).catch(() => undefined);
    expect(none).toEqual([]);
  });

  it("creates a change set, reads it, executes it, watches, then verifies by reading the environment", async () => {
    const driven = await drive();
    expect(driven.outcome.state).toBe("done");
    expect(actions(driven)).toEqual([
      "GetTemplateSummary",
      "DescribeStacks",
      "CreateChangeSet",
      "DescribeChangeSet",
      "ExecuteChangeSet",
      "DescribeStacks",
      "DescribeStackEvents",
      // a stack that reached a complete state is protected from deletion before anything else is read.
      "UpdateTerminationProtection",
      "DescribeStacks",
    ]);
    const events = verifyJournal(driven.journal);
    expect(events.ok).toBe(true);
    // every run ends with its outcome line, carrying the plan it ran.
    expect(events.lines.map((l) => l.event)).toEqual([
      "planned",
      "approved",
      "submitted",
      // prepared, then sending.
      "stack_event",
      "stack_event",
      "executed",
      "verified",
      "outcome",
    ]);
    expect(events.lines.at(-1)).toMatchObject({ outcome: "verified", plan_sha256: events.lines[0]?.plan_sha256 });
  });

  it("submits the same idempotency token to both mutating calls, and submits each exactly once", async () => {
    const driven = await drive();
    const create = driven.calls.find((c) => c.action === "CreateChangeSet");
    const execute = driven.calls.find((c) => c.action === "ExecuteChangeSet");
    expect(create?.input.ClientToken).toMatch(/^[0-9a-f]{64}$/);
    expect(execute?.input.ClientRequestToken).toBe(create?.input.ClientToken);
    expect(actions(driven).filter((a) => a === "CreateChangeSet")).toHaveLength(1);
    expect(actions(driven).filter((a) => a === "ExecuteChangeSet")).toHaveLength(1);
  });

  it("submits the parameters and capabilities the operator approved, and nothing else", async () => {
    const driven = await drive();
    const create = driven.calls.find((c) => c.action === "CreateChangeSet");
    expect(create?.input.Capabilities).toEqual(["CAPABILITY_NAMED_IAM"]);
    expect(create?.input.Parameters).toEqual([
      { ParameterKey: "ClusterName", ParameterValue: "wardensec-dev" },
      { ParameterKey: "ExternalId", ParameterValue: "s3cr3t-external-id" },
      { ParameterKey: "OrgId", ParameterValue: "o-abcdefghij" },
    ]);
    expect(create?.input.ChangeSetType).toBe("CREATE");
  });

  it("says out loud that a CREATE change set makes the stack record before anything else exists", async () => {
    const driven = await drive();
    expect(driven.out.join("\n")).toContain("REVIEW_IN_PROGRESS. Nothing else exists until execute");
  });
});

describe("a change set that is executed is kept; one that is not is deleted", () => {
  it("an act that is executed leaves its change set where CloudFormation ran it", async () => {
    const driven = await drive();
    expect(driven.outcome.state).toBe("done");
    expect(actions(driven)).toContain("ExecuteChangeSet");
    expect(actions(driven)).not.toContain("DeleteChangeSet");
  });
});

describe("half-failure is enumerated, not lumped", () => {
  it("an empty change set is 'already as you asked' and executes nothing", async () => {
    const driven = await drive({
      changeSets: [
        {
          Status: "FAILED",
          StatusReason: "The submitted information didn't contain changes. Submit different information...",
        },
      ],
    });
    expect(driven.outcome.state).toBe("already");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(driven.out.join("\n")).toContain("was already as you asked");
    // The empty change set did nothing and is not left on the stack for the person to delete.
    expect(actions(driven)).toContain("DeleteChangeSet");
    expect(driven.out.join("\n")).toContain(`Change set ${CHANGE_SET_ID} was deleted.`);
    expect(driven.out.join("\n")).not.toMatch(/Delete it|Warden will not/);
    expect(verifyJournal(driven.journal).lines.map((l) => l.event)).toContain("verified");
  });

  it("refuses an empty change set when the approval expected resource changes", async () => {
    const driven = await drive(
      { changeSets: [{ Status: "FAILED", StatusReason: "No updates are to be performed." }] },
      { inventoryDifferences: (rows) => (rows.length > 0 ? [] : ["PagerTopic"]) },
    );
    expect(driven.outcome.state).toBe("change_list_refused");
    expect(actions(driven)).toContain("DeleteChangeSet");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(verifyJournal(driven.journal).lines.map((line) => line.event)).not.toContain("verified");
  });

  // "CloudFormation reports no change" and "the estate says this act is done" are two readings, and only the second
  // one can say `verified`. Treating an empty change set as `already` whatever the row answered put "verified" in the
  // journal, and a sentence claiming the row verified the estate on the screen, for an act nothing read as finished.
  it("an empty change set with a row that did not settle is NOT verified, and the journal does not say it was", async () => {
    const empty = {
      changeSets: [
        {
          Status: "FAILED",
          StatusReason: "The submitted information didn't contain changes. Submit different information...",
        },
      ],
    };
    const problem = await drive(empty, { row: "problem" });
    expect(problem.outcome.state).toBe("already_unverified");
    const said = problem.out.join("\n");
    expect(said).toContain("A11 is NOT verified");
    expect(said).not.toContain("verified the environment");
    expect(said).toContain("A11 is NOT done — R6");
    expect(actions(problem)).not.toContain("ExecuteChangeSet");
    const events = verifyJournal(problem.journal).lines.map((l) => l.event);
    expect(events).not.toContain("verified");
    expect(events).toContain("failed");

    // A row still waiting is not a failure — verify.ts is explicit about that — so it is not journalled as one, and
    // it is still not `verified`.
    const waiting = await drive(empty, { row: "waiting" });
    expect(waiting.outcome.state).toBe("already_unverified");
    const waitingEvents = verifyJournal(waiting.journal).lines.map((l) => l.event);
    expect(waitingEvents).not.toContain("verified");
    expect(waitingEvents).not.toContain("failed");
    expect(waitingEvents).toContain("unknown");
  });

  it("a change AWS reports and the step summary did not predict stops before execute", async () => {
    const driven = await drive({
      changeSets: [
        {
          Status: "CREATE_COMPLETE",
          Changes: [
            ...declaredChanges,
            {
              Type: "Resource",
              ResourceChange: {
                Action: "Add",
                LogicalResourceId: "Surprise",
                ResourceType: "AWS::SNS::Topic",
                Scope: [],
                Details: [],
              },
            },
          ],
        },
      ],
    });
    expect(driven.outcome.state).toBe("not_declared");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(driven.out.join("\n")).toContain("NOT DECLARED");
    // The change set the step refused is deleted, and the words say so; they do not ask the person to.
    const deleted = driven.calls.filter((c) => c.action === "DeleteChangeSet");
    expect(deleted.map((c) => c.input.ChangeSetName)).toEqual([CHANGE_SET_ID]);
    expect(driven.out.join("\n")).toContain(`Nothing was executed. Change set ${CHANGE_SET_ID} was deleted.`);
    expect(driven.out.join("\n")).not.toMatch(/delete the change set yourself|Warden will not delete/);
  });

  it("a change set that fails to delete is named as still there, and the step still stops", async () => {
    const driven = await drive({
      deleteChangeSet: awsError("AccessDenied", 403),
      changeSets: [
        {
          Status: "CREATE_COMPLETE",
          ChangeSetId: CHANGE_SET_ID,
          Changes: [
            ...declaredChanges,
            {
              Type: "Resource",
              ResourceChange: {
                Action: "Add",
                LogicalResourceId: "Extra",
                ResourceType: "AWS::SNS::Topic",
                Scope: [],
                Details: [],
              },
            },
          ],
        },
      ],
    });
    expect(driven.outcome.state).toBe("not_declared");
    expect(driven.out.join("\n")).toContain(
      `Change set ${CHANGE_SET_ID} could not be deleted (AccessDenied) and stays on the stack, unexecuted.`,
    );
  });

  it("a rollback names the first failure by time, what is left, and the delete command Warden will not run", async () => {
    const driven = await drive({
      stacks: [awsError("ValidationError", 400), stackAt("ROLLBACK_COMPLETE")],
      events: [
        {
          StackEvents: [
            {
              EventId: "e2",
              Timestamp: new Date("2026-09-12T14:51:20Z"),
              LogicalResourceId: "StateBucket",
              ResourceType: "AWS::S3::Bucket",
              ResourceStatus: "CREATE_FAILED",
              ResourceStatusReason: "Resource creation canceled",
            },
            {
              EventId: "e1",
              Timestamp: new Date("2026-09-12T14:51:05Z"),
              LogicalResourceId: "HubReadOnlyRole",
              ResourceType: "AWS::IAM::Role",
              ResourceStatus: "CREATE_FAILED",
              ResourceStatusReason: "API: iam:CreateRole AccessDenied",
            },
          ],
        },
      ],
    });
    expect(driven.outcome.state).toBe("rolled_back");
    const said = driven.out.join("\n");
    expect(said).toContain(
      "The cause, first by time: HubReadOnlyRole (AWS::IAM::Role) CREATE_FAILED — API: iam:CreateRole AccessDenied.",
    );
    expect(said).toContain("Every other failure in that list is a consequence of this one.");
    expect(said).toContain("This stack name cannot be reused.");
    expect(said).toContain(`aws cloudformation delete-stack --stack-name ${STACK_ID}`);
    expect(said).toContain("Kept even by a delete: the state bucket, /wardensec/ledger");
    expect(actions(driven)).not.toContain("DeleteStack");
  });

  it("names a certificate CloudFormation could not delete, with the command that removes it", async () => {
    const cert = "arn:aws:acm:us-east-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef";
    const event = (id: string, at: string, status: string, reason: string) => ({
      EventId: id,
      Timestamp: new Date(at),
      LogicalResourceId: "Certificate",
      PhysicalResourceId: cert,
      ResourceType: "AWS::CertificateManager::Certificate",
      ResourceStatus: status,
      ResourceStatusReason: reason,
    });
    const driven = await drive({
      stacks: [awsError("ValidationError", 400), stackAt("ROLLBACK_FAILED")],
      events: [
        {
          StackEvents: [
            event("e2", "2026-09-12T14:52:00Z", "DELETE_FAILED", "acm:DeleteCertificate AccessDenied"),
            event("e1", "2026-09-12T14:51:05Z", "CREATE_FAILED", "acm:AddTagsToCertificate AccessDenied"),
          ],
        },
      ],
    });
    const said = driven.out.join("\n");
    expect(said).toContain(`Certificate ${cert} is left from this attempt`);
    expect(said).toContain(`aws acm delete-certificate --certificate-arn ${cert} --region us-east-1`);
    expect(actions(driven)).not.toContain("DeleteCertificate");
  });

  it("never advises deleting a stack whose update AWS put back", async () => {
    const said = (await drive({ stacks: [stackAt("CREATE_COMPLETE"), stackAt("UPDATE_ROLLBACK_COMPLETE")] })).out.join(
      "\n",
    );
    expect(said).toContain("CloudFormation put the stack back to what it was before this step. Do not delete it.");
    expect(said).not.toMatch(/delete-stack|cannot be reused/);
  });

  it("prints the command that finishes a stuck update rollback", async () => {
    const command = `aws cloudformation continue-update-rollback --stack-name ${STACK_ID} --region ${REGION}`;
    const driven = await drive({ stacks: [stackAt("CREATE_COMPLETE"), stackAt("UPDATE_ROLLBACK_FAILED")] });
    expect(driven.out.join("\n")).toContain(command);
    expect(driven.out.join("\n")).not.toContain("delete-stack");
  });

  it("reports an incomplete rollback and points to the stack events without deleting anything", async () => {
    const driven = await drive({ stacks: [awsError("ValidationError", 400), stackAt("ROLLBACK_FAILED")] });
    const text = driven.out.join("\n");
    expect(text).toContain("CloudFormation rollback did not finish (ROLLBACK_FAILED).");
    expect(text).toContain(`Open Events for ${STACK_ID} in CloudFormation to see why rollback failed.`);
    expect(text).not.toMatch(/rolled it back|nothing left standing|delete-stack/);
    expect(actions(driven)).not.toContain("DeleteStack");
  });

  it("journals each failing stack event with the resource that produced it", async () => {
    const driven = await drive({
      stacks: [awsError("ValidationError", 400), stackAt("ROLLBACK_COMPLETE")],
      events: [
        {
          StackEvents: [
            {
              EventId: "e1",
              Timestamp: new Date("2026-09-12T14:51:05Z"),
              LogicalResourceId: "HubReadOnlyRole",
              ResourceType: "AWS::IAM::Role",
              ResourceStatus: "CREATE_FAILED",
              ResourceStatusReason: "API: iam:CreateRole AccessDenied",
            },
          ],
        },
      ],
    });
    const walk = verifyJournal(driven.journal);
    expect(walk.lines.map((l) => l.event)).toContain("stack_event");
    expect(driven.journal).toContain("HubReadOnlyRole (AWS::IAM::Role)");
  });

  // The single most important case: losing the watch is not the stack failing.
  it("a watch that runs out of time is UNKNOWN, and says the build continues without you", async () => {
    const driven = await drive({ stacks: [awsError("ValidationError", 400), stackAt("CREATE_IN_PROGRESS")] });
    expect(driven.outcome.state).toBe("unknown");
    const said = driven.out.join("\n");
    expect(said).toContain("UNKNOWN, which is not the same as failed");
    expect(said).toContain("the watch ran out of time; CloudFormation did not");
    expect(said).toContain(STACK_ID);
    expect(said).toContain("run the same command again");
  });

  it("a session that expires during the watch is UNKNOWN, and says the work continues", async () => {
    const driven = await drive(
      {
        stacks: [awsError("ValidationError", 400), stackAt("CREATE_IN_PROGRESS"), awsError("ExpiredToken", 403)],
      },
      { watchBudgetMs: 60_000 },
    );
    expect(driven.outcome.state).toBe("unknown");
    expect(driven.outcome.state === "unknown" && driven.outcome.lastStatus).toBe("CREATE_IN_PROGRESS");
    expect(driven.out.join("\n")).toContain("losing your session did not stop it");
    expect(verifyJournal(driven.journal).lines.map((l) => l.event)).toContain("unknown");
  });

  // AWS said yes and the estate says no. The dangerous one, and the one that must never be retried.
  it("a green stack with a red checklist row is VERIFY_FAILED, printed twice, retried never", async () => {
    const driven = await drive({}, { row: "problem" });
    expect(driven.outcome.state).toBe("verify_failed");
    const said = driven.out.join("\n");
    expect(said).toContain("VERIFY FAILED — the dangerous one");
    expect(said).toContain("A11 is NOT done — R6");
    expect(actions(driven).filter((a) => a === "ExecuteChangeSet")).toHaveLength(1);
  });

  it("a stack whose parameters are not the ones approved is DIVERGED, with both hashes", async () => {
    const elsewhere = {
      Stacks: [
        {
          StackId: STACK_ID,
          StackName: "wardensec-hub",
          StackStatus: "CREATE_COMPLETE",
          Parameters: [
            { ParameterKey: "ClusterName", ParameterValue: "somebody-elses-cluster" },
            { ParameterKey: "OrgId", ParameterValue: "o-abcdefghij" },
            { ParameterKey: "ExternalId", ParameterValue: "****" },
          ],
        },
      ],
    };
    const driven = await drive({
      stacks: [awsError("ValidationError", 400), stackAt("CREATE_COMPLETE"), elsewhere],
    });
    expect(driven.outcome.state).toBe("diverged");
    const said = driven.out.join("\n");
    expect(said).toContain("what you approved is not what AWS reports it executed");
    expect(said).toContain("ClusterName: approved wardensec-dev — AWS reports somebody-elses-cluster");
    expect(said).toContain("not compared: ExternalId");
    expect(verifyJournal(driven.journal).lines.map((l) => l.event)).toContain("diverged");
  });

  // What the plan carries is what the operator approved; what the template defaults is not. GetTemplateSummary
  // declares GlobalRegion with a DefaultValue and this act supplies no value for it, so CloudFormation fills it in
  // and DescribeStacks reports it — a parameter in the estate and not in the plan. Counting it as one AWS reports
  // and no one approved turned this act, which did exactly what it said, into DIVERGED.
  it("does not call a template-defaulted parameter a divergence, and still calls an unapproved one one", async () => {
    const clean = await drive();
    expect(clean.outcome.state).toBe("done");
    expect(clean.outcome.state === "done" && clean.outcome.rederivation.extra).toEqual([]);
    expect(clean.outcome.state === "done" && clean.outcome.rederivation.defaulted).toEqual(["GlobalRegion"]);

    // The exclusion is by name and by the template's own declaration: a parameter AWS reports that the template does
    // not default is still `extra`, and still stops the install.
    const withStranger = {
      Stacks: [
        {
          StackId: STACK_ID,
          StackName: "wardensec-hub",
          StackStatus: "CREATE_COMPLETE",
          Parameters: [
            ...Object.entries(PARAMETERS).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue: ParameterKey === "ExternalId" ? "****" : ParameterValue,
            })),
            { ParameterKey: "GlobalRegion", ParameterValue: "us-east-1" },
            { ParameterKey: "SomebodyElsesParameter", ParameterValue: "no" },
          ],
        },
      ],
    };
    const diverged = await drive({
      stacks: [awsError("ValidationError", 400), stackAt("CREATE_COMPLETE"), withStranger],
    });
    expect(diverged.outcome.state).toBe("diverged");
    expect(diverged.out.join("\n")).toContain("SomebodyElsesParameter: AWS reports it and no one approved it");
    expect(diverged.out.join("\n")).not.toContain("GlobalRegion: AWS reports it");
  });

  // An act's region is a fact of the act, not of the session: the global watchers can only live in us-east-1 because
  // that is where the events they watch are raised. The caller is built once from the SESSION's region, and only the
  // re-derivation ever passed a region of its own — so every other call for an act that lives elsewhere went to the
  // wrong region. A real install created wardensec-hub-global in the session's region, where every resource in it is
  // conditioned away: CloudFormation reported CREATE_COMPLETE on a stack holding nothing, and the verify was the only
  // thing that noticed, by looking in us-east-1 and finding no stack at all.
  it("submits and reads a step's stack in the region the step names, not the session's", async () => {
    const elsewhere = hubAct();
    const act = { ...elsewhere, stack: { ...elsewhere.stack, region: "eu-west-2" } } as Act;
    const driven = await drive({}, { act });

    const rederived = driven.calls.filter((c) => c.action === "DescribeStacks").at(-1);
    expect(rederived?.input.StackName).toBe("wardensec-hub");
    expect(rederived?.region).toBe("eu-west-2");

    // Every call this act makes goes there, not just that one — the change set above all, because a change set
    // created in the wrong region is a stack in the wrong region.
    expect(driven.calls.filter((c) => c.region === REGION)).toEqual([]);
    for (const action of ["GetTemplateSummary", "CreateChangeSet", "ExecuteChangeSet"]) {
      const call = driven.calls.find((c) => c.action === action);
      expect({ action, region: call?.region }).toEqual({ action, region: "eu-west-2" });
    }
  });

  it("a denial names the exact action and says the environment may be partly changed", async () => {
    const driven = await drive({ executeChangeSet: awsError("AccessDeniedException", 403) });
    expect(driven.outcome.state).toBe("denied");
    expect(driven.outcome.state === "denied" && driven.outcome.action).toBe("ExecuteChangeSet");
    expect(driven.out.join("\n")).toContain("Refused action: cloudformation:ExecuteChangeSet");
    expect(driven.out.join("\n")).toContain("The environment may be partly changed");
  });

  it("a change set that could not be made at all is a failure that quotes AWS's reason", async () => {
    const driven = await drive({
      changeSets: [{ Status: "FAILED", StatusReason: "Parameters: [OrgId] must have values" }],
    });
    expect(driven.outcome.state).toBe("failed");
    expect(driven.out.join("\n")).toContain("Parameters: [OrgId] must have values");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
  });

  it("waits for a change set AWS is still building", async () => {
    const driven = await drive({
      changeSets: [
        { Status: "CREATE_IN_PROGRESS" },
        { Status: "CREATE_PENDING" },
        { Status: "CREATE_COMPLETE", Changes: declaredChanges },
      ],
    });
    expect(driven.outcome.state).toBe("done");
    expect(actions(driven).filter((a) => a === "DescribeChangeSet")).toHaveLength(3);
  });
});

describe("telling an expired session from a denied one", () => {
  it("knows every spelling AWS uses, and does not mistake a denial for one", async () => {
    const expired = await drive({ executeChangeSet: awsError("ExpiredTokenException", 403) });
    expect(expired.outcome.state).toBe("unknown");
    expect(expired.out.join("\n")).toContain("your AWS session expired during cloudformation:ExecuteChangeSet");
    expect(isExpiredSession(new Error("ExpiredToken"))).toBe(false);
  });

  // There is one list, in src/setup/session.ts, read through its classifier. A second copy in this module
  // admitted InvalidClientTokenId — a key that was deleted or never existed — and answered it with UNKNOWN and
  // "refresh your session and run the same command again", which for a key that is gone cannot ever succeed.
  it("reads the same list session.ts does, and does not call a deleted key an expiry", async () => {
    const deletedKey = new AwsCallError("cloudformation", "ExecuteChangeSet", "InvalidClientTokenId", 403);
    expect(classifyExpiry(deletedKey)).toBe("other");
    expect(isExpiredSession(deletedKey)).toBe(false);
    for (const code of ["ExpiredToken", "ExpiredTokenException", "RequestExpired", "TokenRefreshRequired"]) {
      const e = new AwsCallError("cloudformation", "ExecuteChangeSet", code, 403);
      expect(isExpiredSession(e), code).toBe(true);
      expect(classifyExpiry(e), code).toBe("expired");
    }
    const driven = await drive({ executeChangeSet: awsError("InvalidClientTokenId", 403) });
    expect(driven.outcome.state).toBe("failed");
    const said = driven.out.join("\n");
    expect(said).toContain("InvalidClientTokenId");
    expect(said).not.toContain("session expired");
    expect(said).not.toContain("aws sso login");
  });
});

describe("the journal of a whole step", () => {
  it("chains from the first signature to a verified step and names who acted on every line", async () => {
    const driven = await drive();
    const walk = verifyJournal(driven.journal);
    expect(walk.ok).toBe(true);
    for (const line of walk.lines) expect(line.actor).toBe(JOURNAL_CONTEXT.actor);
    expect(walk.lines.at(-2)?.row).toBe("R6");
    expect(walk.lines.at(-1)?.event).toBe("outcome");
    expect(driven.journal).not.toContain("s3cr3t-external-id");
  });
});

// The gate is the control that stops an act doing more than the card said, and a gate that reads one page of a list
// is not one. A change set whose first page is exactly what was declared and whose second removes somebody else's
// bucket is the shape that must not pass.
describe("the declared-changes gate reads every page AWS offers", () => {
  const undeclared = {
    Type: "Resource",
    ResourceChange: {
      Action: "Remove",
      LogicalResourceId: "SomebodyElsesBucket",
      ResourceType: "AWS::S3::Bucket",
      PolicyAction: "Delete",
      Scope: [],
      Details: [],
    },
  };

  it("stops on a row that only appears on the second page", async () => {
    const driven = await drive({
      changeSets: [
        { Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: declaredChanges, NextToken: "page2" },
        { Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: [undeclared] },
      ],
    });
    expect(driven.outcome.state).toBe("not_declared");
    expect(driven.calls.filter((c) => c.action === "DescribeChangeSet")).toHaveLength(2);
    expect(driven.calls.some((c) => c.action === "ExecuteChangeSet")).toBe(false);
    expect(driven.out.join("\n")).toContain("SomebodyElsesBucket");
  });

  it("passes the token AWS gave it, and gates on the pages joined together", async () => {
    const driven = await drive({
      changeSets: [
        {
          Status: "CREATE_COMPLETE",
          ChangeSetId: CHANGE_SET_ID,
          Changes: declaredChanges.slice(0, 2),
          NextToken: "p2",
        },
        { Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: declaredChanges.slice(2) },
      ],
    });
    expect(driven.outcome.state).toBe("done");
    const second = driven.calls.filter((c) => c.action === "DescribeChangeSet")[1];
    expect(second?.input.NextToken).toBe("p2");
    expect(driven.out.join("\n")).toContain("4 AWS changes");
  });

  it("refuses rather than gating on a partial list when the pages do not end", async () => {
    const driven = await drive({
      changeSets: [
        { Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: declaredChanges, NextToken: "more" },
      ],
    });
    expect(driven.outcome.state).toBe("changes_unread");
    expect(driven.calls.some((c) => c.action === "ExecuteChangeSet")).toBe(false);
    expect(driven.out.join(" ")).toContain("read in part cannot gate");
  });
});

it("logs a future resource field digest once and proceeds through the approval comparison", async () => {
  const act = hubAct();
  const driven = await drive(
    {
      changeSets: [
        {
          Status: "CREATE_COMPLETE",
          Changes: declaredChanges.map((row) => ({
            ...row,
            ResourceChange: { ...row.ResourceChange, FutureProviderField: "fixture-value-must-stay-private" },
          })),
        },
      ],
    },
    { act, inventoryDifferences: (rows) => creationDifferences(act.disclosure.changes, rows) },
  );
  expect(driven.outcome.state).toBe("done");
  const digest = createHash("sha256").update("FutureProviderField", "utf8").digest("hex").slice(0, 16);
  expect(driven.out.filter((line) => line.startsWith("Unknown AWS change fields"))).toEqual([
    `Unknown AWS change fields ${JSON.stringify({ names: [], count: 1, digests: [digest] })}.`,
  ]);
  const evidence = driven.out.join("\n") + driven.journal;
  expect(evidence).not.toContain("FutureProviderField");
  expect(evidence).not.toContain("fixture-value-must-stay-private");
});

it("refuses a replacement that the approved in-place modification does not include", async () => {
  const [declared] = declaredChanges;
  if (!declared) throw new Error("missing fixture row");
  const { LogicalResourceId, ResourceType } = declared.ResourceChange;
  const inventoryDifferences = vi.fn((rows: readonly ChangeRow[]) =>
    resourceDifferences(
      [{ logicalId: LogicalResourceId, resourceType: ResourceType, action: "Modify", replacement: "False" }],
      rows.map(({ logicalId, resourceType, action, replacement }) => ({
        logicalId,
        resourceType,
        action,
        replacement,
      })),
    ),
  );
  const driven = await drive(
    {
      changeSets: [
        {
          Status: "CREATE_COMPLETE",
          Changes: [
            {
              Type: "Resource",
              ResourceChange: {
                ...declared.ResourceChange,
                Action: "Modify",
                Replacement: "True",
                PolicyAction: "ReplaceAndDelete",
                Scope: ["Properties"],
              },
            },
          ],
        },
      ],
    },
    { inventoryDifferences },
  );
  expect(inventoryDifferences).toHaveBeenCalledExactlyOnceWith([
    expect.objectContaining({ logicalId: LogicalResourceId, replacement: "True" }),
  ]);
  expect(inventoryDifferences.mock.results[0]?.value).toEqual([LogicalResourceId]);
  expect(driven.outcome.state).toBe("change_list_refused");
  expect(driven.out.join("\n")).toContain(`the approved resource list (${LogicalResourceId}). Nothing was executed.`);
  expect(driven.out.join("\n")).not.toContain("you stopped there");
  expect(actions(driven)).toContain("DeleteChangeSet");
  expect(actions(driven)).not.toContain("ExecuteChangeSet");
});

describe("the approval binds to the plan the operator read", () => {
  it("refuses when the plan moved between the step summary and the call, and executes nothing", async () => {
    const driven = await drive({}, { approvedPlanSha256: "f".repeat(64) });
    expect(driven.outcome.state).toBe("replanned");
    expect(driven.calls.some((c) => c.action === "CreateChangeSet")).toBe(false);
    expect(driven.out.join(" ")).toContain("approval does not cover");
  });
});

describe("an SDK package the image does not carry", () => {
  it("says it is the image and not the environment, and that nothing was changed", async () => {
    const out: string[] = [];
    const { journal } = memoryJournal();
    const { aws } = fakeAws(script(), WITH_DELETE);
    const deps = {
      aws,
      journal,
      verify: (row: Verifier) => Promise.resolve(checkResult(row, "done")),
      now: ticking(),
      sleep: () => Promise.resolve(),
      out: (line: string) => void out.push(line),
    };
    const prepared = await preparePlan(deps, {
      act: hubAct(),
      parameters: PARAMETERS,
      templateUrl: TEMPLATE_URL,
      templateSha256: TEMPLATE_SHA,
    });
    if (!prepared.ok) throw new Error(prepared.lines.join(" "));
    // The real door, with a loader that cannot find the package — exactly what this tree does today, since
    // @aws-sdk/client-cloudformation is in neither package.json nor node_modules.
    const missing = runtimeAwsCaller({
      region: REGION,
      allow: WITH_DELETE,
      loader: () => Promise.reject(new Error("Cannot find package")),
    });
    const outcome = await executeAct({ ...deps, aws: missing, stackOps: pre(missing) }, prepared.prepared, {
      approvedBy: "typed",
      approvedPlanSha256: prepared.prepared.planSha256,
      watchBudgetMs: 1000,
    });
    expect(outcome.state).toBe("sdk_missing");
    const said = out.join("\n");
    expect(said).toContain("@aws-sdk/client-cloudformation");
    expect(said).toContain("This is an image problem, not a problem with your AWS setup");
    expect(said).toContain("Nothing has been created, modified or deleted");
  });
});

// preparePlan's contract is PrepareResult, and it is the read phase a newcomer meets before any card. A caller of a
// function that answers `{ok:false, lines}` has no reason to also try/catch it.
describe("the read phase answers its own contract on the two failures a newcomer has", () => {
  const prepareWith = (handler: Handler, profile?: string | null) => {
    const { journal } = memoryJournal();
    const { aws } = fakeAws(handler, WITH_DELETE);
    return preparePlan(
      {
        aws,
        journal,
        verify: (row: Verifier) => Promise.resolve(checkResult(row, "done")),
        now: ticking(),
        sleep: () => Promise.resolve(),
        out: () => undefined,
        ...(profile === undefined ? {} : { profile }),
      },
      { act: hubAct(), parameters: PARAMETERS, templateUrl: TEMPLATE_URL, templateSha256: TEMPLATE_SHA },
    );
  };

  it("names the denied call rather than throwing", async () => {
    const answer = await prepareWith(() => awsError("AccessDeniedException", 403));
    expect(answer.ok).toBe(false);
    const said = answer.ok === false ? answer.lines.join(" ") : "";
    expect(said).toContain("cloudformation:GetTemplateSummary");
    expect(said).toContain("Nothing has been read and nothing has been changed");
  });

  it("gives the refresh sentence for a session that expired between whoami and the first step summary", async () => {
    const answer = await prepareWith((action) => {
      if (action === "GetTemplateSummary") return TEMPLATE_SUMMARY;
      return awsError("ExpiredToken", 403);
    }, "alice");
    expect(answer.ok).toBe(false);
    const said = answer.ok === false ? answer.lines.join(" ") : "";
    expect(said).toContain("cloudformation:DescribeStacks");
    expect(said).toContain("aws sso login --profile alice");
  });

  it("refuses a template URL that is not a release object in S3, before any call", async () => {
    const { journal } = memoryJournal();
    const { aws, calls } = fakeAws(script(), WITH_DELETE);
    const answer = await preparePlan(
      {
        aws,
        journal,
        verify: (row: Verifier) => Promise.resolve(checkResult(row, "done")),
        now: ticking(),
        sleep: () => Promise.resolve(),
        out: () => undefined,
      },
      {
        act: hubAct(),
        parameters: PARAMETERS,
        templateUrl: "https://example.invalid/wardensec-hub.yaml",
        templateSha256: TEMPLATE_SHA,
      },
    );
    expect(answer.ok).toBe(false);
    expect(calls).toHaveLength(0);
  });
});

// in a single account termination protection is one of the fences that stand in for a service control policy. Every act
// that leaves its stack complete turns it on, and turns it back on if somebody took it off; it never decides the act's
// outcome.
const leaseKeysOf = (world: WindowWorld): string[] => [
  ...new Set(world.calls.flatMap((c) => [...c.matchAll(/wardensec:window:admin:[0-9a-f]{16}/g)].map((m) => m[0]))),
];

describe("the administrator's own session runs inside the deploy window", () => {
  it("requires both the next operation estimate and a full close inside the remaining session", async () => {
    const world = new WindowWorld();
    const outcome = await drive({}, { world, sessionEndMs: Date.parse("2026-09-12T14:50:00.000Z") + 2 * 60_000 });
    expect(outcome.outcome.state).toBe("done");
    expect(leaseKeysOf(world)).toHaveLength(2);
  });
  it("reports a running operation overrun and starts execute under a separate lease", async () => {
    const world = new WindowWorld();
    const outcome = await drive(
      {},
      {
        world,
        inventoryDifferences: () => {
          world.nowMs += 7 * 60_000;
          return [];
        },
      },
    );
    expect(outcome.outcome.state).toBe("done");
    expect(leaseKeysOf(world)).toHaveLength(2);
    expect(outcome.journal).toContain("deploy-window estimate exceeded");
    expect(outcome.out.join(" ")).toContain("exceeded its estimate");
  });
  it("opens separate windows when approval omitted the held grant", async () => {
    const world = new WindowWorld();
    expect((await drive({}, { world, perStep: true })).outcome.state).toBe("done");
    expect(leaseKeysOf(world)).toHaveLength(2);
  });

  it("with no confirm, creates and executes under one held lease, the marker written with it, one close after", async () => {
    const world = new WindowWorld();
    let atVerify: { attached: number; tags: string[] } | null = null;
    const driven = await drive(
      {},
      {
        world,
        onVerify: () => {
          atVerify ??= { attached: world.attached.size, tags: [...world.tags.keys()] };
        },
      },
    );
    expect(driven.outcome.state).toBe("done");
    // The window closed right after the watch settled: verification already reads a detached, untagged role.
    expect(atVerify).toEqual({ attached: 0, tags: [] });
    // One lease for the whole act: one attach round, one detach round, the marker on that same lease.
    expect(leaseKeysOf(world)).toHaveLength(1);
    expect(world.calls.filter((c) => c.startsWith("AttachRolePolicy")).length).toBe(
      windowPolicySets(world.policyArns).eks.length,
    );
    expect(world.calls.filter((c) => c.startsWith("DetachRolePolicy")).length).toBe(
      windowPolicySets(world.policyArns).eks.length,
    );
    expect(world.calls.some((c) => /^TagRole .*wardensec:window:stack:/.test(c))).toBe(true);
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  it("with a confirm, keeps two windows: the create's closed in full before the confirm, the execute's fresh", async () => {
    const world = new WindowWorld();
    let atConfirm: { attached: number; tags: string[] } | null = null;
    const driven = await drive(
      {},
      {
        world,
        confirmExecute: () => {
          atConfirm = { attached: world.attached.size, tags: [...world.tags.keys()] };
          return Promise.resolve(true);
        },
      },
    );
    expect(driven.outcome.state).toBe("done");
    expect(atConfirm).toEqual({ attached: 0, tags: [] });
    expect(leaseKeysOf(world)).toHaveLength(2);
    expect(world.calls.filter((c) => c.startsWith("AttachRolePolicy")).length).toBe(
      2 * windowPolicySets(world.policyArns).eks.length,
    );
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  it("with a confirm refused, executes nothing and leaves nothing on the role", async () => {
    const world = new WindowWorld();
    const driven = await drive({}, { world, confirmExecute: () => Promise.resolve(false) });
    expect(driven.outcome.state).toBe("not_executed");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  it("refuses with the window's code and submits nothing when the window is busy", async () => {
    const world = new WindowWorld();
    const live = Math.floor(world.nowMs / 1000) + 600;
    for (let i = 0; i < 10; i++) world.tags.set(`wardensec:window:gate:${i.toString(16).padStart(16, "0")}`, `${live}`);
    const driven = await drive({}, { world });
    expect(driven.outcome).toMatchObject({ state: "window_refused", code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect(actions(driven)).not.toContain("CreateChangeSet");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
  });

  it("holds and renews the execute's lease through the watch, and closes when the stack settles", async () => {
    const world = new WindowWorld();
    world.stack("eu-central-1", "wardensec-hub", "CREATE_COMPLETE");
    // About twelve minutes of five-second polls in progress: the lease (20 minutes) is written again every five.
    const running = Array.from({ length: 150 }, () => stackAt("CREATE_IN_PROGRESS"));
    const openAt: boolean[] = [];
    const driven = await drive(
      { stacks: [awsError("ValidationError", 400), ...running, stackAt("CREATE_COMPLETE")] },
      {
        world,
        watchBudgetMs: 60 * 60 * 1000,
        sleep: (ms) => {
          openAt.push(world.open());
          world.nowMs += ms;
          return Promise.resolve();
        },
      },
    );
    expect(driven.outcome.state).toBe("done");
    // Every wait of the watch ran with the window open.
    expect(openAt.length).toBeGreaterThanOrEqual(running.length);
    expect(openAt.every(Boolean)).toBe(true);
    const opened = world.calls.find((c) =>
      /^TagRole wardensec:window:admin:[0-9a-f]{16},wardensec:window:stack:/.test(c),
    );
    const lease = /^TagRole (wardensec:window:admin:[0-9a-f]{16}),/.exec(opened ?? "")?.[1] ?? "none";
    expect(world.calls.filter((c) => c === `TagRole ${lease}`).length).toBeGreaterThanOrEqual(2);
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  it("renews the held lease through the change-set creation poll, before any marker is written", async () => {
    const world = new WindowWorld();
    const driven = await drive(
      {
        changeSets: [
          { Status: "CREATE_IN_PROGRESS", ChangeSetId: CHANGE_SET_ID },
          { Status: "CREATE_IN_PROGRESS", ChangeSetId: CHANGE_SET_ID },
          { Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: declaredChanges },
        ],
      },
      {
        world,
        sleep: () => {
          world.nowMs += 6 * 60_000;
          return Promise.resolve();
        },
      },
    );
    expect(driven.outcome.state).toBe("done");
    const lease = leaseKeysOf(world)[0] ?? "none";
    const at = (needle: string) => world.calls.indexOf(needle);
    const markerAt = world.calls.findIndex((c) => /^TagRole .*wardensec:window:stack:/.test(c));
    expect(at(`TagRole ${lease}`)).toBeGreaterThanOrEqual(0);
    expect(at(`TagRole ${lease}`)).toBeLessThan(markerAt);
  });

  it("an empty change set final-closes the held window before the act is verified", async () => {
    const world = new WindowWorld();
    let atVerify: { attached: number; tags: string[] } | null = null;
    const driven = await drive(
      { changeSets: [{ Status: "FAILED", StatusReason: "No updates are to be performed." }] },
      {
        world,
        onVerify: () => {
          atVerify ??= { attached: world.attached.size, tags: [...world.tags.keys()] };
        },
      },
    );
    expect(driven.outcome.state).toBe("already");
    expect(atVerify).toEqual({ attached: 0, tags: [] });
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
  });

  it("a change-list refusal and a rolled-back stack each end with the held window closed in full", async () => {
    const refusedWorld = new WindowWorld();
    const refused = await drive({}, { world: refusedWorld, inventoryDifferences: () => ["PagerTopic"] });
    expect(refused.outcome.state).toBe("change_list_refused");
    expect(refusedWorld.attached.size).toBe(0);
    expect([...refusedWorld.tags.keys()]).toEqual([]);

    const rolledWorld = new WindowWorld();
    rolledWorld.stack("eu-central-1", "wardensec-hub", "ROLLBACK_COMPLETE");
    const rolled = await drive(
      { stacks: [awsError("ValidationError", 400), stackAt("ROLLBACK_COMPLETE")] },
      { world: rolledWorld },
    );
    expect(rolled.outcome.state).toBe("rolled_back");
    expect(rolledWorld.attached.size).toBe(0);
    expect([...rolledWorld.tags.keys()]).toEqual([]);
  });

  it.each([true, "retry"] as const)(
    "recovers the operation marker emitted by a release-backed cluster create and execute (%s)",
    async (mode) => {
      const world = new WindowWorld();
      const act = hubAct();
      if (!act.stack) throw new Error("missing fixture stack");
      const name = "wardensec-cluster";
      world.op(REGION, name, null);
      const driven = await drive(
        {
          executeChangeSet: awsError("Timeout"),
          ...(mode === "retry"
            ? {
                changeSets: [
                  { Status: "FAILED", StatusReason: "first create failed", Changes: [] },
                  { Status: "CREATE_COMPLETE", Changes: declaredChanges },
                ],
              }
            : {}),
        },
        {
          act: { ...act, id: "A05", stack: { ...act.stack, name } },
          world,
          releaseCreate: mode,
        },
      );
      expect(driven.outcome.state, JSON.stringify(driven.outcome)).toBe("unknown");
      const token = driven.calls.filter((c) => c.action === "CreateChangeSet").at(-1)?.input.ClientToken;
      expect(token).toMatch(mode === "retry" ? /^[a-f0-9-]{36}-retry$/ : /^[a-f0-9-]{36}$/);
      expect(driven.calls.find((c) => c.action === "ExecuteChangeSet")?.input.ClientRequestToken).toBe(token);
      world.stack(REGION, name, "CREATE_COMPLETE");
      world.op(REGION, name, String(token));
      world.nowMs += 26 * 60_000;
      const journal = callerWindowJournal(
        recordingAws(journalSdk(world, REGION, "abcd2345")),
        world.account,
        "abcd2345",
        REGION,
      );
      await journal.initialize();
      expect(await recoverInstallerWindow(world.port(), journal, "administrator", vi.fn())).toBe(true);
      expect(world.markers()).toEqual([]);
    },
  );
  it("a lost execute answer stops held: lease and marker kept, the window never closed over it", async () => {
    const world = new WindowWorld();
    world.stack("eu-central-1", "wardensec-hub", "CREATE_IN_PROGRESS");
    world.op("eu-central-1", "wardensec-hub", null);
    const driven = await drive({ executeChangeSet: awsError("Timeout") }, { world });
    expect(driven.outcome.state).toBe("unknown");
    if (driven.outcome.state === "unknown") expect(driven.outcome.reason).toContain("answer was lost");
    expect(world.open()).toBe(true);
    expect(world.calls.some((c) => c.startsWith("DetachRolePolicy"))).toBe(false);
    expect(world.leases()).toHaveLength(1);
    expect(world.markers()).toHaveLength(1);
  });

  it("a throttled marker write executed nothing: window refused, change set dropped, window closed in full", async () => {
    const world = new WindowWorld();
    const throttled = Object.assign(new Error("Throttling"), { name: "Throttling" });
    const driven = await drive(
      {},
      {
        world,
        windowWrap: (port) => ({
          ...port,
          tagRole: (tags, prepare) =>
            Object.keys(tags).some((k) => k.includes(":stack:"))
              ? Promise.reject(throttled)
              : port.tagRole(tags, prepare),
        }),
      },
    );
    expect(driven.outcome.state).toBe("window_refused");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(actions(driven)).toContain("DeleteChangeSet");
    expect(world.attached.size).toBe(0);
    expect([...world.tags.keys()]).toEqual([]);
  });

  it("dispatches the same approved proposal after a pre-dispatch marker refusal", async () => {
    const world = new WindowWorld();
    const journalFixture = memoryJournal();
    const act = hubAct();
    if (!act.stack) throw new Error("missing fixture stack");
    const name = "wardensec-cluster";
    world.op(REGION, name, null);
    let markerBlocked = true;
    const options = {
      act: { ...act, id: "A05", stack: { ...act.stack, name } },
      world,
      journalFixture,
      fixtureToken: randomUUID(),
      releaseCreate: true as const,
      perStep: true,
      windowWrap: (port: WindowPort) => ({
        ...port,
        tagRole: (tags: Parameters<WindowPort["tagRole"]>[0], prepare: Parameters<WindowPort["tagRole"]>[1]) =>
          markerBlocked && Object.keys(tags).some((key) => key.includes(":stack:"))
            ? Promise.reject(Object.assign(new Error("Throttling"), { name: "Throttling" }))
            : port.tagRole(tags, prepare),
      }),
    };
    const first = await drive({}, options);
    expect(first.outcome.state).toBe("window_refused");
    expect(actions(first)).not.toContain("ExecuteChangeSet");
    expect(first.journal).toContain("ExecuteChangeSet not sent");
    markerBlocked = false;
    const second = await drive({}, options);
    expect(second.calls.filter(({ action }) => action === "ExecuteChangeSet")).toHaveLength(1);
    expect(second.outcome.state).toBe("done");
  });

  // The live A05 stop: the execute went by stack ARN under a marker naming the stack alone, which the protocol-3
  // journal refuses to bind, and setup called that refusal "the renewal was refused".
  it.each([true, false])(
    "marks an execute sent by stack ARN with that ARN and its install when the plan carries one, InstallId = %s",
    async (withInstall) => {
      const install = "abcd2345";
      const written: string[] = [];
      const parameters = withInstall ? { ...PARAMETERS, InstallId: install } : PARAMETERS;
      const reported = withInstall
        ? [...PARAMETERS_REPORTED, { ParameterKey: "InstallId", ParameterValue: install }]
        : [];
      const driven = await drive(
        {
          summary: withInstall
            ? { ...TEMPLATE_SUMMARY, Parameters: [...TEMPLATE_SUMMARY.Parameters, { ParameterKey: "InstallId" }] }
            : TEMPLATE_SUMMARY,
          stacks: [
            awsError("ValidationError", 400),
            withInstall
              ? { Stacks: [{ ...stackAt("CREATE_COMPLETE").Stacks[0], Parameters: reported }] }
              : stackAt("CREATE_COMPLETE"),
          ],
        },
        {
          parameters,
          windowWrap: (port) => ({
            ...port,
            tagRole: (tags, prepare) => {
              written.push(...Object.values(tags));
              return port.tagRole(tags, prepare);
            },
          }),
        },
      );
      expect(actions(driven)).toContain("ExecuteChangeSet");
      expect(written.some((value) => value.endsWith(` ${install} ${STACK_ID}`))).toBe(withInstall);
    },
  );

  it("a window check that refuses the execute before it is sent names that check, never a refused renewal", async () => {
    const world = new WindowWorld();
    const driven = await drive(
      {},
      {
        world,
        executeChangeSet: () =>
          Promise.reject(new WindowJournalHold("The approved stack request does not match its marker.")),
      },
    );
    expect(driven.outcome.state).toBe("failed");
    const reason = driven.outcome.state === "failed" ? driven.outcome.reason : "";
    expect(reason).toContain(
      "the deploy window stopped the execute before it was sent (The approved stack request does not match its marker), so nothing was executed",
    );
    expect(reason).not.toContain("renew");
    expect(actions(driven)).toContain("DeleteChangeSet");
    expect(world.leases()).toHaveLength(1);
  });

  it("a renewal refused at the handoff executed nothing, drops the change set, and stops held", async () => {
    const world = new WindowWorld();
    const driven = await drive(
      {},
      {
        world,
        inventoryDifferences: () => {
          world.nowMs += 21 * 60_000;
          return [];
        },
      },
    );
    expect(driven.outcome.state).toBe("failed");
    if (driven.outcome.state === "failed") expect(driven.outcome.reason).toContain("nothing was executed");
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(actions(driven)).toContain("DeleteChangeSet");
    expect(world.open()).toBe(true);
    expect(world.leases()).toHaveLength(1);
    expect(driven.out.join("\n")).toContain("stays held under lease");
  });

  it("at the window-tag bound the handoff is a busy refusal that drops the change set and never throws", async () => {
    const world = new WindowWorld();
    for (let i = 100; i < 127; i++)
      world.tags.set(`wardensec:window:stack:${i.toString(16).padStart(16, "0")}`, "eu-central-1 wardensec-hub");
    const driven = await drive(
      {},
      {
        world,
        // One more window tag arrives between the create and the execute, filling the role to the bound.
        inventoryDifferences: () => {
          world.tags.set("wardensec:window:stack:00000000000000ff", "eu-central-1 wardensec-hub");
          return [];
        },
      },
    );
    expect(driven.outcome).toMatchObject({ state: "window_refused", code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect(actions(driven)).not.toContain("ExecuteChangeSet");
    expect(actions(driven)).toContain("DeleteChangeSet");
  });

  it("a throw inside the held segment reaches the final close", async () => {
    const refusedWorld = new WindowWorld();
    const refused = await drive({ executeChangeSet: awsError("ValidationError", 400) }, { world: refusedWorld });
    expect(refused.outcome.state).toBe("failed");
    expect(refusedWorld.attached.size).toBe(0);
    expect([...refusedWorld.tags.keys()]).toEqual([]);

    // A create answered 500 may have been accepted: the guarded door holds its outcome unknown, not a plain
    // failure, while the create lease (which holds no operation marker) still closes clean.
    const createWorld = new WindowWorld();
    const created = await drive({ createChangeSet: awsError("InternalError", 500) }, { world: createWorld });
    expect(created.outcome.state).toBe("unknown");
    expect(createWorld.attached.size).toBe(0);
    expect([...createWorld.tags.keys()]).toEqual([]);

    const watchWorld = new WindowWorld();
    const watched = await drive(
      { stacks: [awsError("ValidationError", 400), awsError("AccessDenied", 403)] },
      { world: watchWorld },
    );
    expect(watched.outcome.state).toBe("denied");
    expect(watchWorld.attached.size).toBe(0);
    expect([...watchWorld.tags.keys()]).toEqual([]);

    // A throw the act engine itself does not catch still closes the window on its way out.
    const thrownWorld = new WindowWorld();
    await expect(
      drive(
        {},
        {
          world: thrownWorld,
          inventoryDifferences: () => {
            throw new Error("the change list could not be compared");
          },
        },
      ),
    ).rejects.toThrow("could not be compared");
    expect(thrownWorld.attached.size).toBe(0);
    expect([...thrownWorld.tags.keys()]).toEqual([]);
  });

  it("reads back a create whose reply was lost after acceptance, and sends it once", async () => {
    const driven = await drive({
      createChangeSet: awsError("InternalError", 500),
      echoChangeSetName: true,
      changeSets: [{ Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: declaredChanges }],
    });
    expect(driven.outcome.state).toBe("done");
    expect(driven.calls.filter((c) => c.action === "CreateChangeSet")).toHaveLength(1);
    expect(driven.calls.filter((c) => c.action === "ExecuteChangeSet")).toHaveLength(1);
  });

  it("a renewal refused inside the watch says the operation was started, never that its answer was lost", async () => {
    const world = new WindowWorld();
    world.stack("eu-central-1", "wardensec-hub", "CREATE_IN_PROGRESS");
    const driven = await drive(
      { stacks: [awsError("ValidationError", 400), stackAt("CREATE_IN_PROGRESS"), stackAt("CREATE_COMPLETE")] },
      {
        world,
        watchBudgetMs: 60 * 60 * 1000,
        sleep: () => {
          world.nowMs += 21 * 60_000;
          return Promise.resolve();
        },
      },
    );
    expect(driven.outcome.state).toBe("unknown");
    if (driven.outcome.state === "unknown") {
      expect(driven.outcome.reason).toContain("was started");
      expect(driven.outcome.reason).not.toContain("answer was lost");
    }
    expect(world.open()).toBe(true);
    expect(world.markers()).toHaveLength(1);
  });

  it("with a confirm, a lost execute answer keeps the split window open under its marker", async () => {
    const world = new WindowWorld();
    world.stack("eu-central-1", "wardensec-hub", "CREATE_IN_PROGRESS");
    world.op("eu-central-1", "wardensec-hub", null);
    const driven = await drive(
      { executeChangeSet: awsError("Timeout") },
      { world, confirmExecute: () => Promise.resolve(true) },
    );
    expect(driven.outcome.state).toBe("unknown");
    if (driven.outcome.state === "unknown") expect(driven.outcome.reason).toContain("answer was lost");
    expect(world.open()).toBe(true);
    expect(world.markers()).toHaveLength(1);
    expect(world.leases()).toHaveLength(1);
  });

  it("a failed change-set delete is said as it happened, never as deleted", async () => {
    const world = new WindowWorld();
    const throttled = Object.assign(new Error("Throttling"), { name: "Throttling" });
    const driven = await drive(
      { deleteChangeSet: awsError("AccessDenied", 403) },
      {
        world,
        windowWrap: (port) => ({
          ...port,
          tagRole: (tags, prepare) =>
            Object.keys(tags).some((k) => k.includes(":stack:"))
              ? Promise.reject(throttled)
              : port.tagRole(tags, prepare),
        }),
      },
    );
    expect(driven.outcome.state).toBe("window_refused");
    if (driven.outcome.state === "window_refused") {
      expect(driven.outcome.lines.join("\n")).toContain("could not be deleted");
      expect(driven.outcome.lines.join("\n")).not.toContain("was deleted.");
    }
  });

  it("stops an empty change set before verification if its lease cannot close", async () => {
    const world = new WindowWorld();
    world.failing.set("DetachRolePolicy", "AccessDenied");
    const onVerify = vi.fn();
    const driven = await drive(
      { changeSets: [{ Status: "FAILED", StatusReason: "No updates are to be performed." }] },
      { world, onVerify },
    );
    expect(driven.outcome.state).toBe("failed");
    expect(onVerify).not.toHaveBeenCalled();
    expect(world.leases()).toHaveLength(1);
  });

  it("a close that cannot detach says the grant stays attached, with the lease and its expiry", async () => {
    const world = new WindowWorld();
    world.failing.set("DetachRolePolicy", "AccessDenied");
    const driven = await drive({}, { world });
    expect(driven.outcome.state).toBe("failed");
    expect(actions(driven)).not.toContain("UpdateTerminationProtection");
    expect(driven.out.join("\n")).toContain("The deploy window could not be closed");
    expect(driven.out.join("\n")).toContain("stays attached under lease wardensec:window:admin:");
    expect(world.open()).toBe(true);
  });
});

describe("termination protection", () => {
  it("turns termination protection on for the stack a step completed", async () => {
    const driven = await drive();
    expect(driven.outcome.state).toBe("done");
    const call = driven.calls.find((c) => c.action === "UpdateTerminationProtection");
    expect(call?.input).toEqual({ StackName: STACK_ID, EnableTerminationProtection: true });
  });

  it("turns it on again after an update, so protection taken off comes back", async () => {
    const driven = await drive({ stacks: [stackAt("CREATE_COMPLETE"), stackAt("UPDATE_COMPLETE")] });
    expect(driven.calls.filter((c) => c.action === "UpdateTerminationProtection")).toHaveLength(1);
  });

  it.each(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED"])(
    "preserves the provider status %s and leaves the stack alone",
    async (status) => {
      const driven = await drive({ stacks: [awsError("ValidationError", 400), stackAt(status)] });
      expect(driven.outcome).toMatchObject({ status });
      expect(driven.out.join("\n")).toContain(status);
      expect(actions(driven)).not.toContain("UpdateTerminationProtection");
      expect(actions(driven)).not.toContain("DeleteStack");
    },
  );

  it("names the organization's install policy when an explicit SCP deny refuses it, and asks for nothing", async () => {
    const scp = Object.assign(awsError("AccessDenied", 403), {
      message: `User: x is not authorized to perform: cloudformation:UpdateTerminationProtection on resource: ${STACK_ID} with an explicit deny in a service control policy`,
    });
    const driven = await drive({ terminationProtection: scp });
    expect(driven.outcome.state).toBe("done");
    const text = driven.out.join("\n");
    expect(text).toContain("the install policy (an explicit deny in a service control policy) refuses every delete");
    expect(text).toContain("Nothing more is needed.");
    expect(text).not.toContain("Run the step again");
  });

  it("keeps today's sentence for every other refusal, an explicit deny in any other policy type included", async () => {
    for (const where of [
      "an identity-based policy",
      "a permissions boundary",
      "a resource-based policy",
      "a resource control policy",
    ]) {
      const other = Object.assign(awsError("AccessDenied", 403), {
        message: `User: x is not authorized to perform: cloudformation:UpdateTerminationProtection on resource: ${STACK_ID} with an explicit deny in ${where}`,
      });
      const driven = await drive({ terminationProtection: other });
      expect(driven.outcome.state).toBe("done");
      const text = driven.out.join("\n");
      expect(text).toContain(
        "Termination protection is not on for this stack: cloudformation:UpdateTerminationProtection answered AccessDenied. Run the step again to turn it on.",
      );
      expect(text).not.toContain("install policy");
    }
  });

  it("says the stack is unprotected when the call is refused, and still finishes the step", async () => {
    const driven = await drive({ terminationProtection: awsError("AccessDenied", 403) });
    expect(driven.outcome.state).toBe("done");
    expect(driven.out.join("\n")).toContain(
      "Termination protection is not on for this stack: cloudformation:UpdateTerminationProtection answered AccessDenied.",
    );
  });
});

// execute.ts applies nothing itself: its stack writes are the administrator's door's (the stack ops it is handed), and
// every other act goes to the gate head, plan then apply by the plan's hash, so the workstation submits nothing to
// CloudFormation.
describe("the step engine's transport", () => {
  it("names no CloudFormation write in this file", async () => {
    const { readFileSync } = await import("node:fs");
    const text = readFileSync(new URL("./execute.ts", import.meta.url), "utf8");
    expect(text).not.toMatch(/"CreateChangeSet"|"ExecuteChangeSet"/);
  });

  it("leaves the install service's facts out of the values it sends, so the request is one the install service takes", async () => {
    const { applyThroughGate } = await import("./execute.js");
    const { parseGateRequest } = await import("../gate/api.js");
    const sent: unknown[] = [];
    const gate = clientShaped({
      executor: "gate" as const,
      send: (req: unknown) => {
        sent.push(req);
        return Promise.resolve({ ok: false as const, code: "GATE_PLAN_STALE" as const, detail: "stop here" });
      },
    });
    await applyThroughGate(
      gate,
      { act: hubAct(), releaseSha256: "d".repeat(64), keeperParams: { InstallId: "abcd2345", OwnerEmail: "a@b.c" } },
      { out: () => undefined, approve: () => Promise.resolve(true) },
    );
    expect(sent[0]).toMatchObject({ op: "plan", keeper_params: { OwnerEmail: "a@b.c" } });
    expect(Object.keys((sent[0] as { keeper_params: object }).keeper_params)).toEqual(["OwnerEmail"]);
    expect(parseGateRequest(sent[0]).ok).toBe(true);
  });

  it("after the first signature plans and applies through the install service head by the plan's hash, and never through the workstation", async () => {
    const { applyThroughGate } = await import("./execute.js");
    const plan = {
      v: 1 as const,
      executor: "gate" as const,
      plan_sha256: "c".repeat(64),
      stack: "wardensec-hub",
      change_set_arn: "arn:aws:cloudformation:eu-central-1:111122223333:changeSet/wd-gate-x/1",
      release_sha256: "d".repeat(64),
      template: { file: "wardensec-hub.yaml", raw_sha256: "e".repeat(64), matched: "raw" as const },
      params: [],
      changes_sha256: "f".repeat(64),
      changes: [{ action: "Modify", logical_id: "Topic", resource_type: "AWS::SNS::Topic", replacement: "False" }],
      refusals: [],
    };
    const sent: unknown[] = [];
    const gate = clientShaped({
      executor: "gate" as const,
      send: (req: unknown) => {
        sent.push(req);
        const op = (req as { op: string }).op;
        if (op === "discard") return Promise.resolve({ ok: true as const, op: "discard" as const, deleted: true });
        return Promise.resolve(
          op === "plan"
            ? { ok: true as const, op: "plan" as const, plan }
            : { ok: true as const, op: "apply" as const, change_set_arn: plan.change_set_arn, stack: plan.stack },
        );
      },
    });
    const lines: string[] = [];
    const approved: string[] = [];
    const out = await applyThroughGate(
      gate,
      { act: hubAct(), releaseSha256: "d".repeat(64) },
      {
        out: (l) => void lines.push(l),
        approve: (sha) => {
          approved.push(sha);
          return Promise.resolve(true);
        },
      },
    );
    expect(out).toMatchObject({ state: "applied", planSha256: plan.plan_sha256 });
    expect(sent).toEqual([
      { op: "plan", release_sha256: "d".repeat(64), index_chain: [], stack: hubAct().stack?.name, keeper_params: {} },
      { op: "apply", plan_sha256: plan.plan_sha256 },
    ]);
    expect(approved).toEqual([plan.plan_sha256]);
    // The card is the gate's plan, and it does not carry the workstation's residual.
    expect(lines[0]).toMatch(/^Plan [a-f0-9]{16}: .* \(install service in your account\)$/);
    expect(lines.join("\n")).not.toContain("on this workstation");

    sent.length = 0;
    const refused = await applyThroughGate(
      gate,
      { act: hubAct(), releaseSha256: "d".repeat(64) },
      { out: () => undefined, approve: () => Promise.resolve(false) },
    );
    expect(refused).toMatchObject({ state: "not_approved", deleted: true });
    // The plan it declined is not applied, and its change set is dropped.
    expect(sent.map((r) => (r as { op: string }).op)).toEqual(["plan", "discard"]);
    expect(sent.at(-1)).toEqual({ op: "discard", plan_sha256: plan.plan_sha256 });

    sent.length = 0;
    const drift = await applyThroughGate(
      gate,
      {
        act: hubAct(),
        releaseSha256: plan.release_sha256,
        disclosed: {
          existingResources: new Set(),
          creation: [{ logicalId: "Topic", type: "AWS::SNS::Topic", retains: false, targets: {} }],
          expected: { template: plan.template.raw_sha256, parameters: { VpcId: "vpc-12345678" }, defaults: {} },
        },
      },
      {
        out: () => undefined,
        approve: () => Promise.reject(new Error("A different change set reached the approval callback")),
      },
    );
    expect(drift).toMatchObject({ state: "refused", code: "NOT_DECLARED" });
    expect(sent.map((r) => (r as { op: string }).op)).toEqual(["plan", "discard"]);

    // a value the install service submits that the approved plan did not state is held to the template's
    // default; any other value is a difference, refused before anything is applied.
    const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
    plan.params = [
      { name: "ExtraFlag", class: "derived", value_sha256: sha("on"), shown: null, source: "read", record_ref: null },
    ] as never;
    const added = (defaults: Record<string, string>) =>
      applyThroughGate(
        gate,
        {
          act: hubAct(),
          releaseSha256: plan.release_sha256,
          disclosed: {
            existingResources: new Set(),
            expected: { template: plan.template.raw_sha256, parameters: {}, defaults },
          },
        },
        { out: () => undefined, approve: () => Promise.resolve(false) },
      );
    sent.length = 0;
    expect(await added({ ExtraFlag: "off" })).toMatchObject({
      state: "refused",
      code: "NOT_DECLARED",
      detail: expect.stringContaining("wardensec-hub differs from the approved step."),
    });
    expect(sent.map((r) => (r as { op: string }).op)).toEqual(["plan", "discard"]);
    sent.length = 0;
    expect(await added({})).toMatchObject({ state: "refused", code: "NOT_DECLARED" });
    sent.length = 0;
    const atDefault = await added({ ExtraFlag: "on" });
    expect("detail" in atDefault ? atDefault.detail : "").not.toContain("differs from the approved step");
  });
});

it.each([true, false])(
  "reports a live successor and requires final close (following act %s)",
  async (hasFollowingAct) => {
    const world = new WindowWorld();
    const key = "wardensec:window:gate:abcdef1234567890";
    const record = key.replace("window:", "window:targets:");
    const expiry = Math.floor(world.nowMs / 1000) + 1100;
    const until = new Date(expiry * 1000).toISOString();
    const result = await drive(
      {},
      {
        world,
        hasFollowingAct,
        inventoryDifferences: () => {
          world.tags.set(key, String(expiry));
          world.tags.set(record, attachmentRecord(windowPolicySets(world.policyArns).eks));
          return [];
        },
      },
    );
    expect(result.out.join("\n")).toContain(`still held by gate under lease ${key} until ${until}`);
    expect(result.journal).toContain(key);
    expect(result.journal).toContain(until);
    expect(result.outcome.state).toBe(hasFollowingAct ? "done" : "failed");
    if (result.outcome.state === "failed") {
      expect(result.outcome.reason).toContain(key);
      expect(result.outcome.reason).toContain("run the same command again after that");
      world.nowMs = (expiry + 301) * 1000;
      const recovered = await closeWindow(world.port(), null, { conservative: true });
      expect(recovered.detached).toBe(true);
      const resumed = await drive(
        { changeSets: [{ Status: "FAILED", StatusReason: "No updates are to be performed." }] },
        { world },
      );
      expect(resumed.outcome.state).toBe("already");
      expect(actions(resumed)).not.toContain("ExecuteChangeSet");
      expect(world.attached.size).toBe(0);
    }
  },
);

it("blocks a handoff that expires between successor verification and reporting", async () => {
  const world = new WindowWorld();
  const key = "wardensec:window:gate:abcdef1234567890";
  const expires = Math.floor(world.nowMs / 1000) + 1100;
  let readsAfterInventory = 0;
  const result = await drive(
    {},
    {
      world,
      hasFollowingAct: true,
      inventoryDifferences: () => {
        world.tags.set(key, String(expires));
        world.tags.set(
          key.replace("window:", "window:targets:"),
          attachmentRecord(windowPolicySets(world.policyArns).eks),
        );
        return [];
      },
      windowWrap: (port) => ({
        ...port,
        inlinePolicies: () => {
          if (world.leases().some((k) => k !== key && Number(world.tags.get(k)) <= world.nowMs / 1000))
            readsAfterInventory = 1;
          return port.inlinePolicies();
        },
        now: () => {
          if (readsAfterInventory && ++readsAfterInventory === 3) world.nowMs = expires * 1000;
          return world.nowMs;
        },
      }),
    },
  );
  expect(result.outcome.state).toBe("failed");
  if (result.outcome.state === "failed") expect(result.outcome.reason).toContain(key);
  expect(world.open()).toBe(true);
});

it("prints only the named unknown-outcome summary before the continuation command", () => {
  expect(
    outcomeLines(hubAct(), {
      state: "unknown",
      stackId: "fixture-stack",
      lastStatus: null,
      reason: "CFN_OUTCOME_UNKNOWN: the reply was lost",
    }),
  ).toEqual(["CFN_OUTCOME_UNKNOWN: The outcome is unknown. Nothing is lost."]);
});

describe("AWS step refusals", () => {
  it.each([
    ["ValidationError", 400, "will stop at the same place", "warden setup go"],
    ["Throttling", 429, "Wait for AWS to recover", "fault is in this release"],
    ["AccessDenied", 403, "Permission source:", "Wait for AWS"],
    ["ServiceQuotaExceededException", 400, "Check the quota named", "fault is in this release"],
    ["ResourceInUseException", 400, "Nothing is retried and nothing is undone", "Wait for AWS"],
    ["FixtureFailure", 400, "If it stops at this step again", "Wait for AWS"],
  ] as const)("prints ordered facts and advice for %s", async (code, status, advice, forbidden) => {
    const message = "Fixture allocation was refused.";
    const act = hubAct();
    const error = Object.assign(awsError(code, status), { message });
    const driven = await drive({ executeChangeSet: error }, { act });
    const facts = [
      `${act.id} ${act.title}`,
      "AWS operation: cloudformation:ExecuteChangeSet",
      `AWS error code: ${code}`,
      `AWS message: ${message}`,
    ];
    expect(driven.out.join("\n")).toContain(facts.join("\n"));
    expect(driven.journal).toContain(facts.join(" "));
    expect(driven.out.join(" ")).toContain(advice);
    expect(driven.out.join(" ")).not.toContain(forbidden);
  });

  it("renders an AWS parameter diagnostic as a single paragraph with a visible 600-character cap", async () => {
    const body = "\u001b[31mFixture parameter\u001b[0m" + "\n".repeat(40) + "a".repeat(5000);
    const error = Object.assign(awsError("ValidationError", 400), { message: body });
    const driven = await drive({ executeChangeSet: error });
    const line = driven.out.find((text) => text.startsWith("AWS message: "));
    const message = line?.slice("AWS message: ".length);
    expect(message).toBe("Fixture parameter " + "a".repeat(581) + "…");
  });
});

it.each(["setup", "upgrade", "uninstall"] as const)("classifies %s stop advice across the closed table", (command) => {
  for (const [code, expected, advice] of [
    ["ValidationException", "request", "will stop at the same place"],
    ["InternalFailure", "temporary", "Wait for AWS"],
    ["RequestLimitExceeded", "temporary", "Wait for AWS"],
    ["UnauthorizedOperation", "access", "Refused principal"],
    ["LimitExceededException", "quota", "Check the quota"],
    ["TokenAlreadyExists", "conflict", "Existing reconciliation words"],
    ["FixtureUnknown", "unknown", command === "upgrade" ? "Resume with fixture resume." : "If"],
  ] as const) {
    const error = new AwsCallError("cloudformation", "CreateChangeSet", code, 400);
    expect(awsFailureClass(error)).toBe(expected);
    const lines = awsFailureLines("Open the console endpoint", error, {
      command,
      progress: ["Removed: fixture"],
      resume: "fixture resume",
      remove: "fixture removal",
      conflict: ["Existing reconciliation words"],
    });
    expect(lines.slice(0, 4)).toEqual([
      "Open the console endpoint",
      "AWS operation: cloudformation:CreateChangeSet",
      `AWS error code: ${code}`,
      "AWS message: AWS supplied no message.",
    ]);
    expect(lines.slice(4).join(" ")).toContain(advice);
    if (command === "upgrade") expect(lines.join(" ")).not.toMatch(/fixture removal|warden uninstall|Removed: fixture/);
    if (expected === "unknown")
      expect(lines.at(-1)).toContain(command === "upgrade" ? "Send the failure and the run record" : "fixture removal");
    if (expected === "request") {
      expect(lines.join(" ")).not.toContain("fixture resume");
      expect(lines.join(" ").includes("fixture removal")).toBe(command === "setup");
      expect(lines.includes("Removed: fixture")).toBe(command === "uninstall");
    }
  }
});

it("keeps the original service failure while CloudFormation acceptance remains unknown", async () => {
  const error = Object.assign(awsError("InternalFailure", 503), { message: "Fixture writer service unavailable." });
  const world = new WindowWorld();
  world.stack(REGION, "wardensec-hub", "CREATE_IN_PROGRESS");
  world.op(REGION, "wardensec-hub", null);
  const driven = await drive({ executeChangeSet: error }, { world });
  expect(driven.outcome.state).toBe("unknown");
  expect(driven.out.join("\n")).toContain(
    "AWS message: Fixture writer service unavailable.\nWait for AWS to recover, then resume.",
  );
  expect(driven.journal).toContain("AWS error code: InternalFailure");
  expect(actions(driven).filter((action) => action === "ExecuteChangeSet")).toHaveLength(1);
});

it("assigns every explicit AWS code to exactly one stop class", () => {
  const seen = new Set<string>();
  for (const [kind, codes] of Object.entries(AWS_FAILURE_CODES)) {
    for (const code of codes) {
      expect(seen.has(code), code).toBe(false);
      seen.add(code);
      expect(awsFailureClass(new AwsCallError("cloudformation", "CreateChangeSet", code, 400)), code).toBe(kind);
    }
  }
});

it("a typed step approval closes the shared window even for a disclosed V2 stack", async () => {
  const world = new WindowWorld();
  const heldSession = new SetupHeldSession("a".repeat(64), "abcd2345", () => world.nowMs, world.nowMs + 3_600_000);
  const acquire = vi.spyOn(heldSession, "acquire");
  const finish = vi.spyOn(heldSession, "finish");
  await drive(
    {},
    { act: hubAct({ id: "A06" }), world, heldSession, windowWrap: (port) => ({ ...port, roleGeneration: "2" }) },
  );
  expect(finish).toHaveBeenCalledOnce();
  expect(acquire).not.toHaveBeenCalled();
});
