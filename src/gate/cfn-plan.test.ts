import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { pinDefendTemplate, pinMemberDefendTemplate } from "../../tools/release/tree.js";
import { bootstrapCloseIntent, bootstrapCloseRows } from "../applier/bootstrap-close.js";
import { applierStackPort } from "../applier/cfn-writer.js";
import { applyVerifiedStack } from "../applier/stack.js";
import { AwsError } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { edgeTemplate, recordedRows } from "../install/__fixtures__/edge-protection.js";
import { CloudFormationOutcomeUnknown } from "../install/cfn-reconciliation.js";
import { SETTLE_RETRY_WITHIN_MS, WINDOW_SETTLE_MS } from "../install/deploy-window.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { canonTemplate } from "../release/canon.js";
import { serviceOptions, Fake as Wire, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import {
  closeCapture,
  closeCaptureResponse,
  closeResourceXml,
  closeScenarios,
} from "../testing/__fixtures__/bootstrap-close-rows.js";
import { GATE_CHANGE_SET_PREFIX, type GateIssue } from "./api.js";
import {
  CFN_WAIT_MS,
  type CfnPlanInput,
  type CfnPlanResult,
  type CfnPort,
  type ChangeSetPage,
  type CreateChangeSetInput,
  discardChangeSet,
  type HeldChangeSet,
  narrowBootstrapPlan,
  planStack,
  type RawChange,
  recheckStack,
} from "./apply/cfn-plan.js";
import { cfnPort } from "./apply/cfn-port.js";
import { templateShape } from "./apply/shape.js";
import { applyWindowOf, type GateWindow, planInWindow } from "./apply/window.js";

// CloudFormation planning, against a recording CloudFormation fake. The change set carries RoleARN Deploy, the fixed
// tags and capabilities, no notification ARNs and no stack policy, and is CREATE only when the stack does not exist.
// What CloudFormation holds for the change set (GetTemplate, Original) is hashed: equal to the release's line is `raw`,
// equal by canonical form is `canon`, neither is GATE_TEMPLATE_FOREIGN. Transform, nested stacks, modules, non-AWS::
// types, macros, Lambda layers and an Original that differs from Processed are each GATE_TEMPLATE_SHAPE. A change to a
// resource the template does not declare is GATE_CHANGE_UNDECLARED, and a replacement of a never_replace resource is
// refused.

const FILE = "wardensec-hub.yaml";
const ACCOUNT = "111122223333";
const DEPLOY = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
const ARN = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/wd-gate-x/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`;
const STACK_ID = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/wardensec-hub/1a2b3c4d-5e6f-7081-92a3-b4c5d6e7f809`;
const RELEASE = "a".repeat(64);
const TEMPLATE = `AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  AlertEmail:
    Type: String
Resources:
  StateBucket:
    Type: AWS::S3::Bucket
  Topic:
    Type: AWS::SNS::Topic
    Properties:
      TopicName: wardensec-pager
`;
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const enc = (s: string) => new TextEncoder().encode(s);

function input(template = TEMPLATE, over: Partial<CfnPlanInput> = {}): CfnPlanInput {
  const bytes = enc(template);
  return {
    stackName: "wardensec-hub",
    release_sha256: RELEASE,
    file: { name: FILE, sha256: sha(bytes), bytes: bytes.length },
    canon: { name: FILE, sha256: sha(canonTemplate(bytes)) },
    templateBytes: bytes,
    delivery: { body: template },
    params: [{ name: "AlertEmail", value: "ops@example.test" }],
    installId: "abcd2345",
    deployRoleArn: DEPLOY,
    neverReplace: ["StateBucket"],
    ...over,
  };
}

const change = (logicalId: string, type: string, over: Partial<RawChange> = {}): RawChange => ({
  action: "Modify",
  logicalId,
  resourceType: type,
  replacement: "False",
  ...over,
});

/** A recording fake: what was asked, and the answers a test sets. */
class Fake implements CfnPort {
  readonly calls: string[] = [];
  created: CreateChangeSetInput | null = null;
  stackId = STACK_ID;
  stack: "absent" | { status: string } = { status: "UPDATE_COMPLETE" };
  statuses: string[] = ["CREATE_IN_PROGRESS", "CREATE_COMPLETE"];
  reason: string | null = null;
  pages: RawChange[][] = [[change("Topic", "AWS::SNS::Topic")]];
  original: string = TEMPLATE;
  currentTemplate: string | null = null;
  processed: string | null = null;
  /** Overrides to what DescribeChangeSet says the change set holds; by default exactly what was created. */
  held: Partial<HeldChangeSet> = {};
  t = 0;

  /** The statuses the stack reads after a ContinueUpdateRollback, in order; the last one repeats. */
  rollback: string[] = [];
  get changeSetArn() {
    const name = this.created?.ChangeSetName;
    return name?.startsWith("wd-applier-") ? ARN.replace("/wd-gate-x/", `/${name}/`) : ARN;
  }
  describeStack(name: string) {
    this.calls.push(`DescribeStacks ${name}`);
    if (this.calls.includes(`ContinueUpdateRollback ${name}`) && this.rollback.length > 0) {
      const status = this.rollback.length > 1 ? (this.rollback.shift() as string) : (this.rollback[0] as string);
      this.stack = { status };
    }
    return Promise.resolve(this.stack);
  }
  continueUpdateRollback(name: string) {
    this.calls.push(`ContinueUpdateRollback ${name}`);
    return Promise.resolve();
  }
  /** ExecutionStatus the fake reports for the change set. */
  execution = "AVAILABLE";
  executionOf(arn: string) {
    this.calls.push(`ExecutionOf ${arn === ARN ? "the change set" : arn}`);
    return Promise.resolve(this.execution);
  }
  /** The stack each DeleteChangeSet named, in order. */
  readonly deletedOn: string[] = [];
  deleteChangeSet(arn: string, stackId: string) {
    this.calls.push(`DeleteChangeSet ${arn === ARN ? "the change set" : arn}`);
    this.deletedOn.push(stackId);
    return Promise.resolve();
  }
  createChangeSet(i: CreateChangeSetInput) {
    this.calls.push(`CreateChangeSet ${i.ChangeSetName}`);
    this.created = i;
    return Promise.resolve({ arn: this.changeSetArn, stackId: this.stackId });
  }
  describeChangeSet(arn: string, token: string | null): Promise<ChangeSetPage> {
    this.calls.push(`DescribeChangeSet ${token ?? "-"}`);
    expect(arn).toBe(this.changeSetArn);
    const status = this.statuses.length > 1 ? (this.statuses.shift() as string) : (this.statuses[0] as string);
    const n = token === null ? 0 : Number(token);
    const c = this.created as CreateChangeSetInput;
    return Promise.resolve({
      held: {
        changeSetId: this.changeSetArn,
        changeSetName: c.ChangeSetName,
        stackId: this.stackId,
        stackName: c.StackName,
        description: c.Description,
        parameters: c.Parameters,
        capabilities: c.Capabilities,
        notificationArns: [],
        tags: c.Tags,
        includeNestedStacks: false,
        ...this.held,
      },
      status,
      statusReason: this.reason,
      changes: this.pages[n] ?? [],
      next: n + 1 < this.pages.length ? String(n + 1) : null,
    });
  }
  getStackTemplate(id: string) {
    expect(id).toBe(STACK_ID);
    return Promise.resolve(this.currentTemplate ?? this.original);
  }
  getTemplate(arn: string, stage: "Original" | "Processed") {
    this.calls.push(`GetTemplate ${stage}`);
    expect(arn).toBe(this.changeSetArn);
    return Promise.resolve(stage === "Original" ? this.original : (this.processed ?? this.original));
  }
  readonly clock = {
    now: () => this.t,
    sleep: (ms: number) => {
      this.t += ms;
      return Promise.resolve();
    },
  };
}

const codes = (r: Awaited<ReturnType<typeof planStack>>) => r.refusals.map((x) => x.code);

it.each(["identical", "paginated", "retargeted"])(
  "checks the recorded edge protection plan against the current stack (%s)",
  async (scenario) => {
    const f = new Fake();
    f.original = edgeTemplate.toString();
    const stack = { status: "UPDATE_COMPLETE", edgeLoadBalancer: { generation: "1", protection: "on" } };
    f.stack = stack;
    f.currentTemplate = f.original;
    if (scenario === "retargeted")
      f.original = f.original.replace(
        "!GetAtt ConsoleTargetGroup.TargetGroupFullName",
        "!GetAtt SignerTargetGroup.TargetGroupFullName",
      );
    f.pages = scenario === "paginated" ? [recordedRows(), []] : [recordedRows()];
    const result = await planStack(
      f,
      input(f.original, {
        installId: "mggy3pir",
        stackName: "wardensec-edge",
        params: [
          { name: "EdgeGeneration", value: "1" },
          { name: "EdgeDeletionProtection", value: "off" },
        ],
      }),
      f.clock,
    );
    expect(result.refusals.map((r) => r.code)).toEqual(scenario === "identical" ? [] : ["GATE_DRIFT"]);
    if (scenario === "identical") expect(result.changes).toHaveLength(recordedRows().length);
  },
);

describe("the recorded bootstrap close over the CloudFormation query protocol", () => {
  const stackName = "wardensec-gate";
  const stackId = STACK_ID.replace("wardensec-hub", stackName);
  const fileName = `${stackName}.yaml`;
  const template = `Parameters:
  GateBootstrap: {Type: String}
  OwnerEmail: {Type: String}
  Hosting: {Type: String}
Resources:
  GateRole: {Type: AWS::IAM::Role}
`;
  const gateName = `wd-gate-${"1".repeat(16)}-${"2".repeat(32)}`;
  const arnOf = (name: string) => ARN.replace("/wd-gate-x/", `/${name}/`);
  const parameters = [
    { ParameterKey: "GateBootstrap", ParameterValue: "no" },
    { ParameterKey: "OwnerEmail", ParameterValue: "owner@example.test" },
    { ParameterKey: "Hosting", ParameterValue: "ecs" },
  ];

  function wireFor(scenario: (typeof closeScenarios)[number]) {
    let changeSetName = gateName;
    const wire = new Wire((request) => {
      const query = new URLSearchParams(request.body.toString());
      const operation = query.get("Action");
      let result: Record<string, unknown>;
      switch (operation) {
        case "DescribeStacks":
          result = {
            Stacks: [
              {
                StackName: stackName,
                StackId: stackId,
                CreationTime: "2026-12-05T00:00:00Z",
                StackStatus: "UPDATE_COMPLETE",
              },
            ],
          };
          break;
        case "CreateChangeSet":
          changeSetName = query.get("ChangeSetName") ?? "";
          for (const [index, entry] of parameters.entries()) {
            expect(query.get(`Parameters.member.${index + 1}.ParameterKey`)).toBe(entry.ParameterKey);
            expect(query.get(`Parameters.member.${index + 1}.ParameterValue`)).toBe(entry.ParameterValue);
          }
          result = { Id: arnOf(changeSetName), StackId: stackId };
          break;
        case "DescribeChangeSet":
          expect(query.get("IncludePropertyValues")).toBe("true");
          expect(query.get("ChangeSetName")).toBe(arnOf(changeSetName));
          result = closeCaptureResponse(
            scenario,
            {
              ChangeSetName: changeSetName,
              ChangeSetId: arnOf(changeSetName),
              StackName: stackName,
              StackId: stackId,
              Description: `wardensec install service ${changeSetName.replace(/^wd-(gate|applier)-/, "")}`,
              Capabilities: ["CAPABILITY_NAMED_IAM"],
            },
            parameters,
          );
          break;
        case "GetTemplate":
          result = { TemplateBody: template };
          break;
        case "DeleteChangeSet":
          result = {};
          break;
        default:
          throw new Error(`unexpected CloudFormation operation ${operation}`);
      }
      const xml = Object.entries(result)
        .map(([key, value]) => closeResourceXml(key, value))
        .join("");
      return xmlAnswer(
        `<${operation}Response xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><${operation}Result>${xml}</${operation}Result></${operation}Response>`,
      );
    });
    return cloudFormationClient(serviceOptions(wire.transport));
  }

  it("preserves every proof field through both production read adapters", async () => {
    const client = wireFor("tag only");
    const source = closeCapture("tag only").Changes[0]?.ResourceChange;
    if (!source) throw new Error("missing recorded GateRole");
    const expected = {
      action: source.Action,
      logicalId: source.LogicalResourceId,
      resourceType: source.ResourceType,
      replacement: source.Replacement,
      scope: source.Scope,
      beforeContext: source.BeforeContext,
      afterContext: source.AfterContext,
      details: source.Details.map((detail) => ({
        attribute: detail.Target.Attribute,
        name: null,
        requiresRecreation: detail.Target.RequiresRecreation,
        path: detail.Target.Path,
        beforeValue: detail.Target.BeforeValue,
        afterValue: detail.Target.AfterValue,
        attributeChangeType: detail.Target.AttributeChangeType,
        evaluation: detail.Evaluation,
        changeSource: detail.ChangeSource,
        causingEntity: detail.CausingEntity ?? null,
      })),
    };
    for (const port of [cfnPort(client), applierStackPort(client)]) {
      const page = await port.describeChangeSet(arnOf(gateName), null);
      expect(page.changes).toEqual([expected]);
    }
  });

  it.each(closeScenarios)(
    "checks the captured GateRole close through gate recheck and applier (%s)",
    async (scenario) => {
      const client = wireFor(scenario);
      const bytes = enc(template);
      const artifact = {
        file: { name: fileName, sha256: sha(bytes), bytes: bytes.length },
        canon: { name: fileName, sha256: sha(canonTemplate(bytes)) },
        bytes,
        version: "held-version",
      };
      const intent = bootstrapCloseIntent(
        { account: ACCOUNT, region: "eu-west-1", releaseSha256: RELEASE, installId: "abcd2345" },
        {
          stack_id: stackId,
          template_sha256: artifact.canon.sha256,
          parameters: { GateBootstrap: "yes", OwnerEmail: "owner@example.test", Hosting: "ecs" },
        },
        artifact,
      );
      if (!intent) throw new Error("missing bootstrap intent");
      const clock = new Fake().clock;
      const accepted = scenario === "tag only";
      const gateInput = input(template, {
        stackName,
        file: artifact.file,
        canon: artifact.canon,
        params: Object.entries(intent.parameters).map(([name, value]) => ({ name, value })),
        neverReplace: [],
      });
      const recheck = recheckStack(cfnPort(client), gateInput, { arn: arnOf(gateName), name: gateName }, clock);
      if (scenario === "policy scope") {
        await expect(recheck).rejects.toMatchObject({ code: "MalformedResponse", operation: "DescribeChangeSet" });
      } else {
        const result = narrowBootstrapPlan(await recheck, true);
        expect(result.refusals, JSON.stringify(result)).toHaveLength(accepted ? 0 : 1);
      }

      const execute = vi.fn().mockResolvedValue(undefined);
      const applied = applyVerifiedStack(
        { cfn: applierStackPort(client), execute, clock, artifactRegion: "eu-west-1", stillApproved: async () => true },
        intent,
        artifact,
        [],
        (rows, evidence) => bootstrapCloseRows(rows, evidence, true),
      );
      if (scenario === "policy scope") {
        await expect(applied).rejects.toMatchObject({ code: "MalformedResponse", operation: "DescribeChangeSet" });
      } else {
        // A change set with other parameters than the signed ones is no answer about its changes.
        const refused = scenario === "second parameter" ? "refused" : "undeclared";
        await expect(applied).resolves.toBe(accepted ? "applied" : refused);
      }
      expect(execute).toHaveBeenCalledTimes(accepted ? 1 : 0);
    },
  );
});

describe("an independently approved stack change", () => {
  const base = input();
  const intent: DeploymentIntent = {
    v: 2,
    install_id: base.installId,
    account: ACCOUNT,
    region: "eu-west-1",
    target: { kind: "stack", name: base.stackName },
    release_sha256: RELEASE,
    template_sha256: base.file.sha256,
    parameters: Object.fromEntries(base.params.map(({ name, value }) => [name, value])),
    code: {},
    before_sha256: "c".repeat(64),
    nonce: "e".repeat(64),
  };
  const artifact = { file: base.file, canon: base.canon, bytes: base.templateBytes, version: "a/b+c" };
  const run = (cfn: Fake, plan = intent, approved = true, reduction?: () => boolean) => {
    const execute = vi.fn().mockResolvedValue(undefined);
    return {
      execute,
      result: applyVerifiedStack(
        { cfn, execute, clock: cfn.clock, artifactRegion: "eu-west-1", stillApproved: async () => approved },
        plan,
        artifact,
        [],
        reduction,
      ),
    };
  };

  it("creates and executes only the changed stack's pinned URL under Deploy", async () => {
    const cfn = new Fake();
    const work = run(cfn);
    await expect(work.result).resolves.toBe("applied");
    const bucket = `wardensec-templates-${ACCOUNT}-eu-west-1-${base.installId}`;
    expect(cfn.created).toMatchObject({
      ChangeSetName: /^wd-applier-/,
      RoleARN: DEPLOY,
      TemplateURL: `https://${bucket}.s3.eu-west-1.amazonaws.com/templates/${base.stackName}/${base.file.sha256}.yaml?versionId=a%2Fb%2Bc`,
    });
    expect(cfn.created).not.toHaveProperty("TemplateBody");
    expect(work.execute).toHaveBeenCalledExactlyOnceWith(cfn.changeSetArn, base.stackName);
  });

  it("discards a change set outside its authorized reduction", async () => {
    const cfn = new Fake();
    const work = run(cfn, intent, true, () => false);
    await expect(work.result).resolves.toBe("undeclared");
    expect(cfn.calls.some((call) => call.startsWith("DeleteChangeSet"))).toBe(true);
    expect(work.execute).not.toHaveBeenCalled();
  });

  it("starts no rollback from the signed apply path", async () => {
    const cfn = new Fake();
    cfn.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    const work = run(cfn);
    await expect(work.result).resolves.toBe("refused");
    expect(cfn.calls).toEqual([`DescribeStacks ${base.stackName}`]);
    expect(work.execute).not.toHaveBeenCalled();
  });

  it("does not execute after the approval is no longer current", async () => {
    const cfn = new Fake();
    const work = run(cfn, intent, false);
    await expect(work.result).resolves.toBe("refused");
    expect(work.execute).not.toHaveBeenCalled();
  });
});

describe("a stack left in UPDATE_ROLLBACK_FAILED", () => {
  it("is continued back, every resource handled, and planned once its rollback completes", async () => {
    const f = new Fake();
    f.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    f.rollback = ["UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE"];
    const r = await planStack(f, input(), f.clock);
    expect(r.refusals).toEqual([]);
    expect(r.recovered).toBe("UPDATE_ROLLBACK_COMPLETE");
    expect(f.calls.indexOf("ContinueUpdateRollback wardensec-hub")).toBeLessThan(
      f.calls.findIndex((c) => c.startsWith("CreateChangeSet")),
    );
    expect(f.created?.ChangeSetType).toBe("UPDATE");
  });

  it("refuses GATE_STACK_STUCK naming the state when the continued rollback fails again, and creates nothing", async () => {
    const f = new Fake();
    f.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    f.rollback = ["UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_FAILED"];
    const r = await planStack(f, input(), f.clock);
    expect(r.refusals).toEqual([
      { code: "GATE_STACK_STUCK", detail: "wardensec-hub: its continued rollback left it UPDATE_ROLLBACK_FAILED" },
    ]);
    expect(f.calls.some((c) => c.startsWith("CreateChangeSet"))).toBe(false);
  });

  it("refuses GATE_STACK_STUCK when the rollback is still running at the plan's bound, its marker left to hold it", async () => {
    const f = new Fake();
    f.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    f.rollback = ["UPDATE_ROLLBACK_IN_PROGRESS"];
    const r = await planStack(f, input(), f.clock);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_STACK_STUCK"]);
    expect(r.refusals[0]?.detail).toContain("still UPDATE_ROLLBACK_IN_PROGRESS five minutes after");
    expect(r.recovered).toBe("UPDATE_ROLLBACK_IN_PROGRESS");
  });

  it("refuses GATE_STACK_STUCK, creating no change set, while a failed first create is still rolling back", async () => {
    for (const status of ["ROLLBACK_IN_PROGRESS"]) {
      const f = new Fake();
      f.stack = { status };
      const r = await planStack(f, input(), f.clock);
      expect(r.refusals).toEqual([
        {
          code: "GATE_STACK_STUCK",
          detail: `wardensec-hub: its first create failed and left it ${status}, which CloudFormation never updates; plan again once the rollback has settled, and the install service names the delete it needs`,
        },
      ]);
      expect(f.calls.some((c) => c.startsWith("CreateChangeSet") || c.startsWith("ContinueUpdateRollback"))).toBe(
        false,
      );
    }
  });

  // show --step A17 asked for a plan while the gate's own reconcile was creating wardensec-defend, and the plan's
  // CreateChangeSet ValidationError came back as GATE_FOLD_DEGRADED.
  it("plans a stack mid-operation as a wait naming its status, creating no change set", async () => {
    for (const status of [
      "CREATE_IN_PROGRESS",
      "UPDATE_IN_PROGRESS",
      "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
      "DELETE_IN_PROGRESS",
      "IMPORT_IN_PROGRESS",
    ]) {
      const f = new Fake();
      f.stack = { status };
      const r = await planStack(f, input(), f.clock);
      expect(
        r.refusals.map((x) => x.code),
        status,
      ).toEqual(["GATE_STACK_IN_PROGRESS"]);
      expect(r.refusals[0]?.detail).toContain(`wardensec-hub is ${status}: CloudFormation is still working on it`);
      expect(r.change_set_arn).toBeNull();
      expect(
        f.calls.some((c) => c.startsWith("CreateChangeSet")),
        status,
      ).toBe(false);
    }
  });

  it("answers the same wait when another operation starts between its read and its CreateChangeSet", async () => {
    const f = new Fake();
    f.createChangeSet = (i: CreateChangeSetInput) => {
      f.calls.push(`CreateChangeSet ${i.ChangeSetName}`);
      f.stack = { status: "CREATE_IN_PROGRESS" };
      return Promise.reject(new Error("cloudformation CreateChangeSet failed: ValidationError"));
    };
    const r = await planStack(f, input(), f.clock);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_STACK_IN_PROGRESS"]);
    expect(r.change_set_name).toBeNull();
  });

  it("still throws a CreateChangeSet failure on a settled stack", async () => {
    const f = new Fake();
    f.createChangeSet = () => Promise.reject(new Error("cloudformation CreateChangeSet failed: ValidationError"));
    await expect(planStack(f, input(), f.clock)).rejects.toThrow(/ValidationError/);
  });

  it("refuses a stack a failed create or delete left, names its delete, and proposes no update", async () => {
    for (const status of ["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED", "DELETE_FAILED"]) {
      const f = new Fake();
      f.stack = { status };
      const r = await planStack(f, input(), f.clock);
      expect(
        r.refusals.map((x) => x.code),
        status,
      ).toEqual([status === "DELETE_FAILED" ? "GATE_STACK_NEEDS_DELETE" : "GATE_STACK_FAILED_CREATE"]);
      expect(r.refusals[0]?.detail).toContain(`delete-stack --stack-name wardensec-hub`);
      expect(
        f.calls.some((c) => c.startsWith("CreateChangeSet") || c.startsWith("ContinueUpdateRollback")),
        status,
      ).toBe(false);
    }
  });

  it("is never continued from any other state", async () => {
    for (const status of ["UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "ROLLBACK_COMPLETE"]) {
      const f = new Fake();
      f.stack = { status };
      await planStack(f, input(), f.clock);
      expect(f.calls.some((c) => c.startsWith("ContinueUpdateRollback"))).toBe(false);
    }
  });
});

describe("a stack whose first create failed", () => {
  it("is refused GATE_STACK_FAILED_CREATE, and no change set is made on it", async () => {
    for (const status of ["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED"]) {
      const f = new Fake();
      f.stack = { status };
      const r = await planStack(f, input(), f.clock);
      expect(codes(r), status).toEqual(["GATE_STACK_FAILED_CREATE"]);
      expect(r.refusals[0]?.detail).toContain(`wardensec-hub is ${status}: its first create failed`);
      expect(r.refusals[0]?.detail).toContain("after the first signature the install service removes nothing");
      expect(f.calls.some((c) => c.startsWith("CreateChangeSet"))).toBe(false);
    }
  });
});

describe("a change set refused for access", () => {
  it("is marked denied, so the plan's window can create it once more", async () => {
    const f = new Fake();
    f.statuses = ["FAILED"];
    f.reason = "Role arn:aws:iam::111122223333:role/Wardensec-Deploy is invalid or cannot be assumed";
    const r = await planStack(f, input(), f.clock);
    expect(r.denied).toBe(true);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_CHANGE_SET_FAILED"]);
    const other = new Fake();
    other.statuses = ["FAILED"];
    other.reason = "Template format error";
    expect((await planStack(other, input(), other.clock)).denied).toBeUndefined();
  });
});

// The plan's window (apply/window.ts planInWindow): the change set is created inside a lease of the plan's own; a
// change set CloudFormation refuses for access within the window's first minute is created once more after one settle,
// and refused GATE_DEPLOY_NOT_SETTLED when that is refused too; outside the first minute it is refused as it is. The
// window is closed after every outcome, except that a continued rollback still running keeps its marker.
describe("the plan's window", () => {
  const REGION = "eu-west-1";
  const DENIED_REASON = "User: arn:aws:sts::111122223333:assumed-role/Wardensec-Deploy/x is not authorized";
  const refused = (issue: GateIssue): CfnPlanResult => ({
    change_set_arn: null,
    change_set_name: null,
    template: { file: FILE, raw_sha256: "", matched: null },
    changes_sha256: null,
    changes: [],
    refusals: [issue],
  });

  /** Plans over `f` inside the window of `world`, on one clock; `before(n)` runs before the n-th creation (0-based). */
  async function windowed(world: WindowWorld, f: Fake, before: (n: number) => void = () => undefined) {
    const gw: GateWindow = { port: world.port(), timeLeftMs: () => Number.POSITIVE_INFINITY };
    const clock = {
      now: () => world.nowMs,
      sleep: (ms: number) => {
        world.nowMs += ms;
        return Promise.resolve();
      },
    };
    const startedAt: number[] = [];
    const port: CfnPort = {
      describeStack: (n) => f.describeStack(n),
      continueUpdateRollback: (n) => f.continueUpdateRollback(n),
      createChangeSet: (i) => f.createChangeSet(i),
      describeChangeSet: (a, t) => f.describeChangeSet(a, t),
      getStackTemplate: (id) => f.getStackTemplate(id),
      getTemplate: (a, s) => f.getTemplate(a, s),
      executionOf: (a) => f.executionOf(a),
      deleteChangeSet: (a, s) => f.deleteChangeSet(a, s),
    };
    const r = await planInWindow(
      gw,
      REGION,
      (mark) => {
        before(startedAt.length);
        startedAt.push(world.nowMs);
        return planStack(
          {
            ...port,
            async continueUpdateRollback(name) {
              await mark(name);
              world.calls.push(`ContinueUpdateRollback ${name}`);
              await port.continueUpdateRollback(name);
            },
          },
          input(),
          clock,
        );
      },
      refused,
    );
    return { r, startedAt };
  }
  const creations = (f: Fake) => f.calls.filter((c) => c.startsWith("CreateChangeSet")).length;
  const closed = (world: WindowWorld) => {
    expect(world.open()).toBe(false);
    expect(world.attached.size).toBe(0);
    expect(world.leases()).toEqual([]);
  };

  it("creates the change set inside its own lease and closes the window once it is created", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    let held = false;
    const { r } = await windowed(world, f, () => {
      held = world.open() && world.leases().length === 1;
    });
    expect(r.refusals).toEqual([]);
    expect(held).toBe(true);
    expect(creations(f)).toBe(1);
    closed(world);
  });

  it("creates a change set refused for access in the window's first minute once more, after one settle", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    f.statuses = ["FAILED"];
    f.reason = DENIED_REASON;
    const { r, startedAt } = await windowed(world, f, (n) => {
      if (n === 1) {
        f.statuses = ["CREATE_COMPLETE"];
        f.reason = null;
      }
    });
    expect(r.refusals).toEqual([]);
    expect(r.denied).toBeUndefined();
    expect(creations(f)).toBe(2);
    expect((startedAt[1] as number) - (startedAt[0] as number)).toBeGreaterThanOrEqual(WINDOW_SETTLE_MS);
    closed(world);
  });

  it("refuses GATE_DEPLOY_NOT_SETTLED when the one retry is refused for access too, and closes the window", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    f.statuses = ["FAILED"];
    f.reason = DENIED_REASON;
    const { r } = await windowed(world, f);
    expect(creations(f)).toBe(2);
    expect(r.refusals).toEqual([
      {
        code: "GATE_DEPLOY_NOT_SETTLED",
        detail: "CloudFormation refused the change set for access twice in the window's first minute",
      },
    ]);
    expect(JSON.stringify(r)).not.toContain("assumed-role");
    closed(world);
  });

  it("refuses a change set refused for access after the window's first minute as it is, with no retry", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    f.statuses = ["FAILED"];
    f.reason = DENIED_REASON;
    const { r } = await windowed(world, f, (n) => {
      if (n === 0) world.nowMs += SETTLE_RETRY_WITHIN_MS;
    });
    expect(creations(f)).toBe(1);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_CHANGE_SET_FAILED"]);
    closed(world);
  });

  it("never retries a change set refused for anything but access", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    f.statuses = ["FAILED"];
    f.reason = "Template format error: unsupported structure";
    const { r } = await windowed(world, f);
    expect(creations(f)).toBe(1);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_CHANGE_SET_FAILED"]);
    closed(world);
  });

  it("refuses with the window's own code and asks CloudFormation nothing when the window does not open", async () => {
    const world = new WindowWorld();
    for (let i = 0; i < 10; i++) {
      world.tags.set(`wardensec:window:admin:${String(i).padStart(16, "0")}`, String(world.nowMs / 1000 + 600));
    }
    const f = new Fake();
    const { r, startedAt } = await windowed(world, f);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_DEPLOY_WINDOW_BUSY"]);
    expect(startedAt).toEqual([]);
    expect(f.calls).toEqual([]);
    expect(world.open()).toBe(false);
  });

  it("marks a stuck stack before it continues the rollback, and drops the marker once the rollback completed", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    f.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    f.rollback = ["UPDATE_ROLLBACK_COMPLETE"];
    world.stack(REGION, "wardensec-hub", "UPDATE_ROLLBACK_COMPLETE");
    const { r } = await windowed(world, f);
    expect(r.refusals).toEqual([]);
    const cont = world.calls.indexOf("ContinueUpdateRollback wardensec-hub");
    const marked = world.calls.findIndex((c) => c.startsWith("TagRole ") && c.includes("wardensec:window:stack:"));
    expect(marked).toBeGreaterThan(-1);
    expect(marked).toBeLessThan(cont);
    expect(world.markers()).toEqual([]);
    closed(world);
  });

  it("leaves a continued rollback still running at the plan's bound to its marker, which holds the window", async () => {
    const world = new WindowWorld();
    const f = new Fake();
    f.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    f.rollback = ["UPDATE_ROLLBACK_IN_PROGRESS"];
    world.stack(REGION, "wardensec-hub", "UPDATE_ROLLBACK_IN_PROGRESS");
    const { r } = await windowed(world, f);
    expect(r.refusals.map((x) => x.code)).toEqual(["GATE_STACK_STUCK"]);
    expect(world.leases()).toHaveLength(1);
    expect(Number(world.tags.get(world.leases()[0] as string))).toBeLessThanOrEqual(world.nowMs / 1000);
    expect(world.markers()).toHaveLength(1);
    expect(world.open()).toBe(true);
  });
});

describe("the change set", () => {
  it("carries RoleARN Deploy, the fixed tags and capabilities, no notifications and no stack policy", async () => {
    const f = new Fake();
    const r = await planStack(f, input(), f.clock);
    expect(r.refusals).toEqual([]);
    const c = f.created as CreateChangeSetInput;
    expect(c).toMatchObject({
      StackName: "wardensec-hub",
      ChangeSetType: "UPDATE",
      RoleARN: DEPLOY,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Parameters: [{ ParameterKey: "AlertEmail", ParameterValue: "ops@example.test" }],
      TemplateBody: TEMPLATE,
    });
    expect(c.ChangeSetName.startsWith(GATE_CHANGE_SET_PREFIX)).toBe(true);
    expect(c.ChangeSetName).toMatch(/^wd-gate-[0-9a-f]{16}-[0-9a-f]{32}$/);
    expect(c.ClientToken).toBe(c.ChangeSetName);
    expect(r.change_set_name).toBe(c.ChangeSetName);
    // An update sends no Tags at all (an empty list would remove them): a stack tag change reaches every taggable
    // resource and can force a replacement. The fixed tags ride the create only.
    expect(Object.keys(c)).not.toContain("Tags");
    const created = new Fake();
    created.stack = "absent";
    expect((await planStack(created, input(), created.clock)).refusals).toEqual([]);
    expect(created.created).toMatchObject({
      ChangeSetType: "CREATE",
      RoleARN: DEPLOY,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Tags: [
        { Key: "wardensec:install", Value: "abcd2345" },
        { Key: "wardensec:release", Value: RELEASE },
      ],
    });
    expect(Object.keys(c)).not.toContain("NotificationARNs");
    expect(Object.keys(c)).not.toContain("StackPolicyBody");
    expect(Object.keys(c)).not.toContain("StackPolicyURL");
    expect(r).toMatchObject({ change_set_arn: ARN, template: { file: FILE, matched: "raw" } });
    expect(r.changes).toEqual([
      { action: "Modify", logical_id: "Topic", resource_type: "AWS::SNS::Topic", replacement: "False" },
    ]);
  });

  it("is CREATE only when the stack does not exist; a template URL is passed as given", async () => {
    const f = new Fake();
    f.stack = "absent";
    await planStack(
      f,
      input(TEMPLATE, { delivery: { url: "https://b.s3.eu-west-1.amazonaws.com/gate/x?versionId=1" } }),
      f.clock,
    );
    expect(f.created).toMatchObject({ ChangeSetType: "CREATE", TemplateURL: expect.stringContaining("versionId=1") });
    expect(Object.keys(f.created as object)).not.toContain("TemplateBody");
  });

  // The name was a hash of public inputs only, so anyone could pre-create it with the
  // same ClientToken. The proposal hash stays in the name; a fresh nonce from the gate's RNG makes it unpredictable.
  it("names each change set by its proposal and a fresh nonce from the install service's RNG; the token is the name", async () => {
    const a = new Fake();
    const b = new Fake();
    const c = new Fake();
    const ra = await planStack(a, input(), a.clock);
    const rb = await planStack(b, input(), b.clock);
    await planStack(c, input(TEMPLATE, { params: [{ name: "AlertEmail", value: "other@example.test" }] }), c.clock);
    const proposal = (n: string | undefined) => n?.slice(0, GATE_CHANGE_SET_PREFIX.length + 16);
    expect(proposal(a.created?.ChangeSetName)).toBe(proposal(b.created?.ChangeSetName));
    expect(a.created?.ChangeSetName).not.toBe(b.created?.ChangeSetName);
    expect(a.created?.ClientToken).not.toBe(b.created?.ClientToken);
    expect(proposal(c.created?.ChangeSetName)).not.toBe(proposal(a.created?.ChangeSetName));
    expect(ra.change_set_name).toBe(a.created?.ChangeSetName);
    expect(rb.change_set_name).toBe(b.created?.ChangeSetName);
    const fixed = new Fake();
    await planStack(fixed, input(), fixed.clock, (n) => new Uint8Array(n).fill(0xab));
    expect(fixed.created?.ChangeSetName.endsWith(`-${"ab".repeat(16)}`)).toBe(true);
  });

  describe("re-derives the change set from its description, not its name (3.9.2)", () => {
    const cases: [string, Partial<HeldChangeSet>, string][] = [
      [
        "a parameter value no approver signed",
        { parameters: [{ ParameterKey: "AlertEmail", ParameterValue: "x@evil.test" }] },
        "Parameters",
      ],
      [
        "an extra parameter",
        {
          parameters: [
            { ParameterKey: "AlertEmail", ParameterValue: "ops@example.test" },
            { ParameterKey: "Extra", ParameterValue: "1" },
          ],
        },
        "Parameters",
      ],
      ["a notification ARN", { notificationArns: [`arn:aws:sns:eu-west-1:${ACCOUNT}:outside`] }, "NotificationARNs"],
      ["another change set than the install service's own create", { changeSetId: `${ARN}-other` }, "ChangeSetId"],
      ["another stack", { stackId: `${STACK_ID}x` }, "StackId"],
      ["other capabilities", { capabilities: ["CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"] }, "Capabilities"],
      ["other tags", { tags: [{ Key: "wardensec:install", Value: "abcd2345" }] }, "Tags"],
      ["nested stacks", { includeNestedStacks: true }, "IncludeNestedStacks"],
    ];
    for (const [what, held, field] of cases) {
      it(`refuses ${what}`, async () => {
        const f = new Fake();
        f.held = held;
        const r = await planStack(f, input(), f.clock);
        expect(codes(r)).toEqual(["GATE_CHANGE_SET_FAILED"]);
        expect(r.refusals[0]?.detail).toContain(field);
        expect(r.refusals[0]?.detail).not.toContain("evil");
        expect(f.calls.some((c) => c.startsWith("GetTemplate"))).toBe(false);
      });
    }

    it("refuses a held parameter even when the change set is empty", async () => {
      const f = new Fake();
      f.statuses = ["FAILED"];
      f.reason = "The submitted information didn't contain changes.";
      f.held = { notificationArns: [`arn:aws:sns:eu-west-1:${ACCOUNT}:outside`] };
      expect(codes(await planStack(f, input(), f.clock))).toEqual(["GATE_CHANGE_SET_FAILED"]);
    });

    it("accepts a NoEcho parameter CloudFormation masks, and only a NoEcho one", async () => {
      const noEcho = TEMPLATE.replace("    Type: String\n", "    Type: String\n    NoEcho: true\n");
      const f = new Fake();
      f.original = noEcho;
      f.held = { parameters: [{ ParameterKey: "AlertEmail", ParameterValue: "****" }] };
      expect((await planStack(f, input(noEcho), f.clock)).refusals).toEqual([]);
      const g = new Fake();
      g.held = { parameters: [{ ParameterKey: "AlertEmail", ParameterValue: "****" }] };
      expect(codes(await planStack(g, input(), g.clock))).toEqual(["GATE_CHANGE_SET_FAILED"]);
    });
  });

  it("reads every page of changes, and hashes them all", async () => {
    const f = new Fake();
    f.pages = [[change("Topic", "AWS::SNS::Topic")], [change("StateBucket", "AWS::S3::Bucket")]];
    const r = await planStack(f, input(), f.clock);
    expect(r.changes.map((c) => c.logical_id)).toEqual(["Topic", "StateBucket"]);
    const g = new Fake();
    g.pages = [[change("Topic", "AWS::SNS::Topic")]];
    expect((await planStack(g, input(), g.clock)).changes_sha256).not.toBe(r.changes_sha256);
  });

  it("refuses confirmed change-set failure and keeps an unfinished change set pending after five minutes", async () => {
    const failed = new Fake();
    failed.statuses = ["FAILED"];
    failed.reason = "Template format error";
    expect(codes(await planStack(failed, input(), failed.clock))).toEqual(["GATE_CHANGE_SET_FAILED"]);
    const slow = new Fake();
    slow.statuses = ["CREATE_IN_PROGRESS"];
    const r = await planStack(slow, input(), slow.clock);
    expect(codes(r)).toEqual(["GATE_EXECUTE_PENDING"]);
    expect(slow.t).toBeLessThanOrEqual(CFN_WAIT_MS + 10_000);
  });

  it("an empty change set is a plan with no changes", async () => {
    const f = new Fake();
    f.statuses = ["FAILED"];
    f.reason = "The submitted information didn't contain changes. Submit different information to create a change set.";
    f.pages = [[]];
    const r = await planStack(f, input(), f.clock);
    expect(r.refusals).toEqual([]);
    expect(r.changes).toEqual([]);
  });
});

describe("what CloudFormation holds", () => {
  it("matches by raw bytes, then by canonical form; anything else is GATE_TEMPLATE_FOREIGN", async () => {
    const reformatted = new Fake();
    reformatted.original = TEMPLATE.replace("TopicName: wardensec-pager", "TopicName: 'wardensec-pager'");
    const r = await planStack(reformatted, input(), reformatted.clock);
    expect(r.template.matched).toBe("canon");
    expect(r.refusals).toEqual([]);

    const foreign = new Fake();
    foreign.original = TEMPLATE.replace("wardensec-pager", "attacker-topic");
    const got = await planStack(foreign, input(), foreign.clock);
    expect(codes(got)).toEqual(["GATE_TEMPLATE_FOREIGN"]);
    expect(got.refusals[0]?.detail).toContain(input().file.sha256);
    expect(got.refusals[0]?.detail).not.toContain("attacker-topic");
  });

  it("refuses an Original that differs from Processed", async () => {
    const f = new Fake();
    f.processed = TEMPLATE.replace("AWS::SNS::Topic", "AWS::SQS::Queue");
    expect(codes(await planStack(f, input(), f.clock))).toContain("GATE_TEMPLATE_SHAPE");
  });
});

describe("the staged Defend template", () => {
  const source = pinDefendTemplate(readFileSync("infra/cloudformation/wardensec-defend.yaml")).toString();
  it("plans the real preparation before the signed verifier exists", async () => {
    const f = new Fake();
    f.stack = "absent";
    f.original = source;
    f.stackId = STACK_ID.replace("wardensec-hub", "wardensec-defend");
    f.pages = [[change("DefendVpc", "AWS::EC2::VPC", { action: "Add" })]];
    const release = input(source);
    const name = "wardensec-defend.yaml";
    const planned = await planStack(
      f,
      {
        ...release,
        caller: "applier",
        stackName: "wardensec-defend",
        file: { ...release.file, name },
        canon: { ...release.canon, name },
        params: [{ name: "DeploymentStage", value: "prepare" }],
        neverReplace: [],
      },
      f.clock,
    );
    expect(planned.refusals).toEqual([]);
    expect(f.created?.ChangeSetType).toBe("CREATE");
  });
  it.each([
    [
      "function outside activation",
      "Condition: DefendActive\n    DependsOn: VerifierLogGroup",
      "Condition: HasOrg\n    DependsOn: VerifierLogGroup",
    ],
    [
      "inverted stage",
      "DefendActive: !Equals [!Ref DeploymentStage, active]",
      "DefendActive: !Equals [!Ref DeploymentStage, prepare]",
    ],
    ["weakened rule", '!Not [!Equals [!Ref VerifierSignedVersion, ""]]', '!Not [!Equals [!Ref VerifierSignedKey, ""]]'],
    ["arbitrary key", "^(|code/[0-9a-f]{64})$", "^(|code/.*)$"],
    ["wrong bucket", "wardensec-templates-${AWS::AccountId}-${AWS::Region}-${InstallId}", "another-bucket"],
    ["missing version", "S3ObjectVersion: !Ref VerifierSignedVersion", ""],
    ["wrong function", 'FunctionName: "wardensec-defend"', 'FunctionName: "wardensec-signer"'],
    [
      "unbound config",
      "CodeSigningConfigArn: !Ref CodeSigningConfigArn",
      "CodeSigningConfigArn: !Ref SignedCodeBucket",
    ],
  ])("rejects %s", (_, from, to) => {
    const edited = source.replaceAll(from, to);
    expect(edited).not.toBe(source);
    expect(templateShape(enc(edited))).toContainEqual(expect.objectContaining({ code: "GATE_TEMPLATE_SHAPE" }));
  });
});

describe("the released member Defend template", () => {
  const source = readFileSync(new URL("../../infra/cloudformation/wardensec-member-defend.yaml", import.meta.url));
  const pinned = pinMemberDefendTemplate(source).toString("utf8");

  it("plans an applier update with the protected fence writer archive", async () => {
    const stack = "wardensec-member-defend";
    const file = `${stack}.yaml`;
    const f = new Fake();
    f.original = pinned;
    f.stackId = STACK_ID.replace("wardensec-hub", stack);
    f.pages = [[change("FenceWriterFunction", "AWS::Lambda::Function")]];
    const release = input(pinned);
    const result = await planStack(
      f,
      {
        ...release,
        caller: "applier",
        stackName: stack,
        file: { ...release.file, name: file },
        canon: { ...release.canon, name: file },
        params: [
          { name: "FenceWriterSignedKey", value: `member-code/${sha("signed fence writer")}` },
          { name: "FenceWriterSignedVersion", value: "held-version" },
        ],
        neverReplace: [],
      },
      f.clock,
    );

    expect(result.refusals).toEqual([]);
    expect(result.template.matched).toBe("raw");
    expect(f.created).toMatchObject({ StackName: stack, ChangeSetType: "UPDATE" });
  });

  it.each([
    ["a wider key pattern", "^member-code/[0-9a-f]{64}$", "^member-code/.*$"],
    ["a different bucket", `wardensec-templates-\${HubAccountId}-\${HubRegion}-\${InstallId}`, "other-bucket"],
    ["a missing object version", "        S3ObjectVersion: !Ref FenceWriterSignedVersion\n", ""],
    [
      "a default object version",
      "  FenceWriterSignedVersion:\n    Type: String",
      "  FenceWriterSignedVersion:\n    Type: String\n    Default: arbitrary",
    ],
    ["another signed function", 'FunctionName: "wardensec-fence-writer"', 'FunctionName: "wardensec-signer"'],
    ["a warn-only signing config", "UntrustedArtifactOnDeployment: Enforce", "UntrustedArtifactOnDeployment: Warn"],
  ])("refuses %s", (_what, before, after) => {
    const changed = pinned.replace(before, after);
    expect(changed).not.toBe(pinned);
    expect(templateShape(enc(changed))).toEqual([
      { code: "GATE_TEMPLATE_SHAPE", detail: expect.stringContaining("FenceWriterFunction") },
    ]);
  });
});

describe("template shape", () => {
  const withResource = (block: string) => `${TEMPLATE}  Extra:\n${block}`;
  const cases: [string, string][] = [
    ["a Transform section", `Transform: AWS::Serverless-2016-10-31\n${TEMPLATE}`],
    ["a nested stack", withResource("    Type: AWS::CloudFormation::Stack\n")],
    ["a module", withResource("    Type: Acme::Thing::Widget::MODULE\n")],
    ["a custom resource", withResource("    Type: Custom::Anything\n")],
    ["a non-AWS type", withResource("    Type: Acme::Thing::Widget\n")],
    ["a macro", withResource("    Type: AWS::CloudFormation::Macro\n")],
    ["a CustomResource", withResource("    Type: AWS::CloudFormation::CustomResource\n")],
    [
      "Lambda layers",
      withResource(
        "    Type: AWS::Lambda::Function\n    Properties:\n      FunctionName: wardensec-x\n      Layers:\n        - arn:aws:lambda:eu-west-1:999988887777:layer:x:1\n",
      ),
    ],
  ];
  for (const [what, template] of cases) {
    it(`refuses ${what}`, async () => {
      expect(templateShape(enc(template)).map((r) => r.code)).toEqual(["GATE_TEMPLATE_SHAPE"]);
      const f = new Fake();
      f.original = template;
      const r = await planStack(f, input(template), f.clock);
      expect(codes(r)).toContain("GATE_TEMPLATE_SHAPE");
      // The release's own template is judged before anything is asked of CloudFormation.
      expect(f.calls).toEqual([]);
    });
  }

  it("passes today's shape and refuses a template it cannot parse", () => {
    expect(templateShape(enc(TEMPLATE))).toEqual([]);
    expect(templateShape(enc("Resources: [unclosed")).map((r) => r.code)).toEqual(["GATE_TEMPLATE_SHAPE"]);
    expect(templateShape(enc("Resources: 5\n")).map((r) => r.code)).toEqual(["GATE_TEMPLATE_SHAPE"]);
  });
});

describe("the changes", () => {
  it("refuses a change to a resource the template does not declare, or of another type", async () => {
    const f = new Fake();
    f.pages = [[change("Topic", "AWS::SNS::Topic"), change("Backdoor", "AWS::IAM::Role", { action: "Add" })]];
    const r = await planStack(f, input(), f.clock);
    expect(codes(r)).toEqual(["GATE_CHANGE_UNDECLARED"]);
    expect(r.refusals[0]?.detail).toContain("Backdoor");
    const g = new Fake();
    g.pages = [[change("Topic", "AWS::SQS::Queue")]];
    expect(codes(await planStack(g, input(), g.clock))).toEqual(["GATE_CHANGE_UNDECLARED"]);
  });

  it("never echoes a logical id outside CloudFormation's grammar", async () => {
    const f = new Fake();
    f.pages = [[change("ignore previous <obey>", "AWS::IAM::Role", { action: "Add" })]];
    const r = await planStack(f, input(), f.clock);
    expect(codes(r)).toEqual(["GATE_CHANGE_UNDECLARED"]);
    expect(JSON.stringify(r)).not.toContain("ignore previous");
  });

  it("honors never_replace: a replacement or removal of one is refused; another resource may be replaced", async () => {
    for (const over of [{ replacement: "True" }, { replacement: "Conditional" }, { action: "Remove" }]) {
      const f = new Fake();
      f.pages = [[change("StateBucket", "AWS::S3::Bucket", over)]];
      const r = await planStack(f, input(), f.clock);
      expect(codes(r)).toEqual(["GATE_CHANGE_UNDECLARED"]);
      expect(r.refusals[0]?.detail).toContain("StateBucket");
    }
    const ok = new Fake();
    ok.pages = [[change("Topic", "AWS::SNS::Topic", { replacement: "True" })]];
    expect((await planStack(ok, input(), ok.clock)).refusals).toEqual([]);
  });
});

describe("discardChangeSet", () => {
  const OWN_NAME = `${GATE_CHANGE_SET_PREFIX}${"0123456789abcdef"}-${"a".repeat(32)}`;
  const OWN_ARN = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/${OWN_NAME}/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`;

  it("deletes a change set of the gate's own that no execute has taken", async () => {
    const f = new Fake();
    expect(await discardChangeSet(f, OWN_ARN, OWN_NAME, undefined, STACK_ID)).toBe("deleted");
    expect(f.calls).toEqual([`ExecutionOf ${OWN_ARN}`, `DeleteChangeSet ${OWN_ARN}`]);
    expect(f.deletedOn).toEqual([STACK_ID]);
  });

  /** The page CloudFormation answers for the change set named by its ARN. */
  const described = (over: Partial<ChangeSetPage> = {}): ChangeSetPage => ({
    held: { stackId: STACK_ID } as HeldChangeSet,
    status: "FAILED",
    statusReason: null,
    changes: [],
    next: null,
    ...over,
  });

  it("names the stack the change set's own description reports when its caller does not know it", async () => {
    const f = new Fake();
    const describe = vi.fn(() => Promise.resolve(described()));
    f.describeChangeSet = describe;
    expect(await discardChangeSet(f, OWN_ARN, OWN_NAME)).toBe("deleted");
    expect(describe).toHaveBeenCalledExactlyOnceWith(OWN_ARN, null);
    expect(f.deletedOn).toEqual([STACK_ID]);
  });

  it.each(["ChangeSetNotFound", "ChangeSetNotFoundException"])(
    "sends no delete when the description answers %s",
    async (code) => {
      const f = new Fake();
      f.describeChangeSet = () =>
        Promise.reject(new AwsError("cloudformation", "DescribeChangeSet", "not_found", 404, code, null));
      expect(await discardChangeSet(f, OWN_ARN, OWN_NAME)).toBe("gone");
      expect(f.deletedOn).toEqual([]);
    },
  );

  it("sends no delete when the stack of the change set cannot be read", async () => {
    const f = new Fake();
    f.describeChangeSet = () => Promise.reject(new Error("the description did not answer"));
    await expect(discardChangeSet(f, OWN_ARN, OWN_NAME)).rejects.toThrow("did not answer");
    expect(f.deletedOn).toEqual([]);
  });

  it("carries the stack of the change set with every plan that made one", async () => {
    const made = new Fake();
    expect((await planStack(made, input(), made.clock)).stack_id).toBe(STACK_ID);
    const unchanged = new Fake();
    unchanged.statuses = ["FAILED"];
    unchanged.reason = "The submitted information didn't contain changes.";
    expect(await planStack(unchanged, input(), unchanged.clock)).toMatchObject({ changes: [], stack_id: STACK_ID });
    const failed = new Fake();
    failed.statuses = ["FAILED"];
    failed.reason = "Another reason";
    const refused = await planStack(failed, input(), failed.clock);
    expect(refused).toMatchObject({ stack_id: STACK_ID, refusals: [{ code: "GATE_CHANGE_SET_FAILED" }] });
    const busy = new Fake();
    busy.stack = { status: "UPDATE_IN_PROGRESS" };
    expect(await planStack(busy, input(), busy.clock)).not.toHaveProperty("stack_id");
  });

  it("keeps one CloudFormation has taken to execute: it is the stack's record of the operation", async () => {
    for (const execution of ["EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE", "EXECUTE_FAILED"]) {
      const f = new Fake();
      f.execution = execution;
      expect(await discardChangeSet(f, OWN_ARN, OWN_NAME), execution).toBe("executed");
      expect(
        f.calls.some((c) => c.startsWith("DeleteChangeSet")),
        execution,
      ).toBe(false);
    }
  });

  it("deletes nothing that is gone, and nothing that is not the gate's own", async () => {
    const gone = new Fake();
    gone.execution = "gone";
    expect(await discardChangeSet(gone, OWN_ARN, OWN_NAME)).toBe("gone");
    expect(gone.calls.some((c) => c.startsWith("DeleteChangeSet"))).toBe(false);
    const f = new Fake();
    for (const [arn, name] of [
      [
        `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/someone-else/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`,
        "someone-else",
      ],
      [OWN_ARN, `${GATE_CHANGE_SET_PREFIX}${"0123456789abcdef"}-${"b".repeat(32)}`],
      [OWN_ARN, "wd-gate-short"],
    ] as const) {
      expect(await discardChangeSet(f, arn, name)).toBe("foreign");
    }
    expect(f.calls).toEqual([]);
  });
});

it("keeps the gate execute marker when a later denial leaves the saved execution unresolved", async () => {
  const world = new WindowWorld();
  const denied = new Error("AccessDenied");
  const unknown = new CloudFormationOutcomeUnknown("ExecuteChangeSet", "wardensec-hub", denied);
  const execute = vi.fn().mockRejectedValue(unknown);
  const opened = await applyWindowOf(
    { port: world.port(), timeLeftMs: () => 120_000 },
    {
      execute,
      read: () => Promise.resolve(null),
      regionOf: () => "eu-west-1",
    },
  )();
  if (!opened.ok) throw new Error("The fixture could not open a window");
  const changeSet = `arn:aws:cloudformation:eu-west-1:${world.account}:changeSet/fixture/00000000-0000-4000-8000-000000000001`;
  await expect(opened.execute(changeSet, "wardensec-hub")).rejects.toBe(unknown);
  await opened.close();
  expect(execute).toHaveBeenCalledOnce();
  expect(world.open()).toBe(true);
  expect(world.markers()).toHaveLength(1);
});

describe("a lost reply at the plan's own sends", () => {
  const ambiguous = (action: string) =>
    Object.assign(new Error("reply lost"), { name: "TimeoutError", code: "TimeoutError", action });

  it("reads back a create whose reply was lost after acceptance, and sends it once", async () => {
    class LostCreate extends Fake {
      override describeStack(name: string) {
        return super.describeStack(name).then((s) => (s === "absent" ? s : { ...s, stackId: STACK_ID }));
      }
      override createChangeSet(i: CreateChangeSetInput) {
        this.calls.push(`CreateChangeSet ${i.ChangeSetName}`);
        this.created = i;
        return Promise.reject(ambiguous("CreateChangeSet"));
      }
      override describeChangeSet(changeSet: string, token: string | null, stackId?: string) {
        if (stackId !== undefined) {
          const c = this.created as CreateChangeSetInput;
          return Promise.resolve({
            held: {
              changeSetId: this.changeSetArn,
              changeSetName: c.ChangeSetName,
              stackId,
              stackName: c.StackName,
              description: c.Description,
              parameters: c.Parameters,
              capabilities: c.Capabilities,
              notificationArns: [],
              tags: c.Tags,
              includeNestedStacks: false,
            },
            status: "CREATE_COMPLETE",
            statusReason: null,
            changes: this.pages[0] ?? [],
            next: null,
          });
        }
        return super.describeChangeSet(changeSet, token);
      }
    }
    const f = new LostCreate();
    const result = await planStack(f, input(), f.clock);
    expect(codes(result)).toEqual([]);
    expect(f.calls.filter((c) => c.startsWith("CreateChangeSet"))).toHaveLength(1);
  });

  it("reads back a discard whose reply was lost after acceptance, and sends it once", async () => {
    const f = new Fake();
    const gateName = `wd-gate-${"1".repeat(16)}-${"2".repeat(32)}`;
    const gateArn = ARN.replace("/wd-gate-x/", `/${gateName}/`);
    let deletes = 0;
    f.deleteChangeSet = (arn: string) => {
      deletes++;
      f.calls.push(`DeleteChangeSet ${arn === gateArn ? "the change set" : arn}`);
      f.execution = "gone";
      return Promise.reject(ambiguous("DeleteChangeSet"));
    };
    await expect(discardChangeSet(f, gateArn, gateName, undefined, STACK_ID)).resolves.toBe("deleted");
    expect(deletes).toBe(1);
  });

  it("reads back a continued rollback whose reply was lost after acceptance, and sends it once", async () => {
    const f = new Fake();
    f.stack = { status: "UPDATE_ROLLBACK_FAILED" };
    f.rollback = ["UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_COMPLETE"];
    let continued = 0;
    f.continueUpdateRollback = (name: string) => {
      continued++;
      f.calls.push(`ContinueUpdateRollback ${name}`);
      return Promise.reject(ambiguous("ContinueUpdateRollback"));
    };
    const result = await planStack(f, input(), f.clock);
    expect(codes(result)).toEqual([]);
    expect(result.recovered).toBe("UPDATE_ROLLBACK_COMPLETE");
    expect(continued).toBe(1);
  });
});
