// The applier's stack writer behind the real sealed serial window and the real CloudFormation client. The window claims
// each write from its exact bytes, so a change set that will not run is deleted under its stack's ARN or not at all.
import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import type { HttpRequest, Transport } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { applyWindowOf } from "../gate/apply/window.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { closeWindow, fusePolicyArn, openWindow } from "../install/deploy-window.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { serialRoleArn } from "../install/serial-window-authority.js";
import { windowStackOptions, withWindowDispatch } from "../install/window-dispatch.js";
import { canonTemplate } from "../release/canon.js";
import { serviceOptions, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { applierStackPort } from "./cfn-writer.js";
import { applyVerifiedStack, executeApprovedChangeSet, type FailedProposal, type StackWriter } from "./stack.js";

const REGION = "eu-west-1";
const INSTALL = "abcd2345";
const NAME = "wardensec-gate";
const NO_CHANGES =
  "The submitted information didn't contain changes. Submit different information to create a change set.";
const TEMPLATE = Buffer.from("Resources:\n  Topic:\n    Type: AWS::SNS::Topic\n");
const sha = (value: Uint8Array) => createHash("sha256").update(value).digest("hex");
const text = (value: string) => value.replace(/&/g, "&amp;").replace(/</g, "&lt;");

interface Case {
  /** The stack's status before the proposal. */
  readonly status?: string;
  /** Why CloudFormation could not make the change set; absent when it made one. */
  readonly failed?: string;
  /** CloudFormation is still making the change set when the applier stops waiting. */
  readonly pending?: boolean;
  /** The signed plan creates the stack, so its CREATE is sent once. */
  readonly vacant?: boolean;
  /** The journal does not take the record that the CREATE of a vacant stack failed. */
  readonly unrecorded?: boolean;
  /** The resource the change set would change. */
  readonly changes?: string;
  /** The approval's own check of the changed resources. */
  readonly accepted?: boolean;
  /** Something else starts the change set while the applier reads it. */
  readonly executed?: boolean;
  readonly approved?: boolean;
  /** The approval holds when the change set is accepted and is withdrawn before dispatch. */
  readonly revokedAtSend?: boolean;
}

async function proposal(c: Case) {
  const world = new WindowWorld();
  const { account } = world;
  const serial = await regionalWindow(world, INSTALL, REGION);
  world.attached.add(fusePolicyArn(world.policyArns, "ecs"));
  world.stack(REGION, NAME, c.status ?? "UPDATE_COMPLETE");
  const stackId = `arn:aws:cloudformation:${REGION}:${account}:stack/${NAME}/00000000-0000-4000-8000-000000000001`;
  const changeSetId = (name: string) =>
    `arn:aws:cloudformation:${REGION}:${account}:changeSet/${name}/00000000-0000-4000-8000-000000000002`;
  const writes: Record<string, string>[] = [];
  let held: Record<string, string> | null = null;
  const answer = (request: HttpRequest) => {
    const form = Object.fromEntries(new URLSearchParams(request.body.toString("utf8")));
    const { Action = "", ChangeSetName: change = "", StackName: on } = form;
    const reply = (body: string) =>
      xmlAnswer(`<${Action}Response><${Action}Result>${body}</${Action}Result></${Action}Response>`);
    const refuse = (code: string) =>
      xmlAnswer(`<ErrorResponse><Error><Code>${code}</Code><Message>${code}</Message></Error></ErrorResponse>`, 400);
    const identity = `<StackId>${stackId}</StackId><StackName>${NAME}</StackName>`;
    if (Action === "DescribeStacks")
      return reply(
        `<Stacks><member>${identity}<StackStatus>${c.status ?? "UPDATE_COMPLETE"}</StackStatus>
         <CreationTime>2026-01-01T00:00:00Z</CreationTime></member></Stacks>`,
      );
    if (!/^(?:Describe|Get)/.test(Action)) writes.push(form);
    if (Action === "CreateChangeSet") {
      held = form;
      return reply(`<Id>${changeSetId(change)}</Id><StackId>${stackId}</StackId>`);
    }
    // CloudFormation takes the bare name of a change set only with its stack.
    if (!change.startsWith("arn:") && on !== NAME && on !== stackId) return refuse("ValidationError");
    const name = held?.ChangeSetName;
    if (!held || !name || (change !== name && change !== changeSetId(name))) return refuse("ChangeSetNotFound");
    if (Action === "GetTemplate") return reply(`<TemplateBody>${text(TEMPLATE.toString())}</TemplateBody>`);
    if (Action === "DescribeChangeSet") {
      const members = (list: string, keys: readonly string[]) =>
        Object.keys(held ?? {})
          .filter((key) => key.startsWith(`${list}.member.`) && key.endsWith(keys[0] ?? ""))
          .map((key) => {
            const at = key.slice(0, key.length - (keys[0] ?? "").length);
            return `<member>${keys.map((k) => `<${k}>${text(held?.[at + k] ?? "")}</${k}>`).join("")}</member>`;
          })
          .join("");
      const capabilities = Object.keys(held)
        .filter((key) => key.startsWith("Capabilities.member."))
        .map((key) => `<member>${held?.[key]}</member>`);
      const change = c.changes
        ? `<Changes><member><Type>Resource</Type><ResourceChange><Action>Modify</Action><Replacement>False</Replacement>
           <LogicalResourceId>${c.changes}</LogicalResourceId><ResourceType>AWS::SNS::Topic</ResourceType>
           </ResourceChange></member></Changes>`
        : "";
      return reply(
        `<ChangeSetId>${changeSetId(name)}</ChangeSetId><ChangeSetName>${name}</ChangeSetName>${identity}
         <Description>${text(held.Description ?? "")}</Description>
         <Status>${c.pending ? "CREATE_IN_PROGRESS" : c.failed ? "FAILED" : "CREATE_COMPLETE"}</Status>
         ${c.failed ? `<StatusReason>${c.failed}</StatusReason>` : ""}
         <ExecutionStatus>${c.executed ? "EXECUTE_IN_PROGRESS" : c.failed || c.pending ? "UNAVAILABLE" : "AVAILABLE"}</ExecutionStatus>
         <Parameters>${members("Parameters", ["ParameterKey", "ParameterValue"])}</Parameters>
         <Tags>${members("Tags", ["Key", "Value"])}</Tags>
         <Capabilities>${capabilities.join("")}</Capabilities><IncludeNestedStacks>false</IncludeNestedStacks>${change}`,
      );
    }
    if (Action === "DeleteChangeSet") held = null;
    return reply("");
  };
  const transport: Transport = (request) => Promise.resolve(answer(request));
  const cfn = cloudFormationClient(windowStackOptions(serviceOptions(transport, { region: REGION })));
  const opened = await openWindow(serial.window, "gate");
  if (!opened.ok) throw new Error(opened.detail);
  const { lease } = opened;
  const file = { name: `${NAME}.yaml`, bytes: TEMPLATE.length, sha256: sha(TEMPLATE) };
  const intent: DeploymentIntent = {
    v: 2,
    account,
    region: REGION,
    install_id: INSTALL,
    target: { kind: "stack", name: NAME },
    release_sha256: "a".repeat(64),
    template_sha256: file.sha256,
    parameters: {},
    code: {},
    before_sha256: "b".repeat(64),
    nonce: "c".repeat(64),
  };
  const writer: StackWriter = {
    cfn: applierStackPort(cfn),
    clock: { now: () => world.nowMs, sleep: serial.window.sleep },
    artifactRegion: REGION,
    deployRoleArn: serialRoleArn(account, "aws"),
    releaseDeployment: true,
    stillApproved: () => Promise.resolve(c.approved ?? true),
    ...(c.vacant
      ? {
          vacantCreate: {
            reconcile: () => Promise.reject(new Error("no reply was lost")),
            recordFailure(failed) {
              if (c.unrecorded) return Promise.reject(new Error("the journal did not answer"));
              records.push({ ...failed, held: held !== null });
              return Promise.resolve();
            },
          },
        }
      : {}),
    async execute(arn, name) {
      const window = await applyWindowOf(
        { port: serial.window, timeLeftMs: () => 900_000 },
        {
          execute: (id, token, on) =>
            executeApprovedChangeSet(
              () => cfn.executeChangeSet(id, token, on),
              () => Promise.resolve(!c.revokedAtSend),
            ),
          read: () => Promise.resolve(null),
          regionOf: () => REGION,
        },
        lease,
      )();
      if (!window.ok) throw new Error("the window did not open");
      await window.execute(arn, name, { stackId, owner: INSTALL, token: "wardensec-0123456789abcdef" });
    },
  };
  const records: (FailedProposal & { held: boolean })[] = [];
  const result = await withWindowDispatch(serial.window, lease, () =>
    applyVerifiedStack(
      writer,
      intent,
      { file, canon: { name: file.name, sha256: sha(canonTemplate(TEMPLATE)) }, bytes: TEMPLATE, version: "version-1" },
      [],
      () => c.accepted ?? true,
    ),
  ).catch((error: unknown) => {
    if (c.unrecorded && error instanceof Error) return error.message;
    throw error;
  });
  const claims = (await serial.journal.read())?.state.claims;
  await closeWindow(serial.window, lease, { settled: true });
  return { result, writes, records, changeSetId, stackId, claims, serial, held: () => held };
}

it.each<[string, Case, string]>([
  ["the stack already is as signed", { failed: NO_CHANGES }, "unchanged"],
  ["CloudFormation could not make it", { failed: "Another reason" }, "refused"],
  ["a first create of the stack failed", { status: "REVIEW_IN_PROGRESS", failed: "Another reason" }, "refused"],
  ["it would change what the template does not declare", { changes: "SomethingElse" }, "undeclared"],
  ["it would change what the approval does not accept", { changes: "Topic", accepted: false }, "undeclared"],
  ["the approval ended before it was accepted", { changes: "Topic", approved: false }, "refused"],
  ["the approval ended before it was sent", { changes: "Topic", revokedAtSend: true }, "refused"],
])("deletes a change set on its own stack inside the sealed window when %s", async (_why, c, result) => {
  const f = await proposal(c);
  expect(f.result).toBe(result);
  expect(f.writes).toMatchObject([
    { Action: "CreateChangeSet", StackName: NAME, ChangeSetType: c.status ? "CREATE" : "UPDATE" },
    { Action: "DeleteChangeSet", StackName: f.stackId, ChangeSetName: f.writes[0]?.ChangeSetName },
  ]);
  expect(f.writes[0]?.ChangeSetName).toMatch(/^wd-applier-/);
  expect(f.held()).toBeNull();
  expect(f.claims).toMatchObject([{ state: "reconciled" }]);
  expect((await f.serial.journal.read())?.state).toMatchObject({ phase: "released", claims: [], pending: null });
  expect(f.serial.markers()).toEqual([]);
});

it.each<[string, Case, string, string]>([
  ["CloudFormation could not make it", { failed: "Another reason" }, "failed", "APPLIER_CHANGE_SET_FAILED"],
  ["the template does not declare a change", { changes: "SomethingElse" }, "undeclared", "APPLIER_CHANGE_SET_REFUSED"],
  [
    "the approval does not accept a change",
    { changes: "Topic", accepted: false },
    "undeclared",
    "APPLIER_CHANGE_SET_REFUSED",
  ],
])("records the CREATE of a vacant stack, then deletes it, when %s", async (_why, c, result, code) => {
  const f = await proposal({ ...c, vacant: true, status: "REVIEW_IN_PROGRESS" });
  expect(f.result).toBe(result);
  expect(f.writes.map(({ Action }) => Action)).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
  expect(f.writes[1]).toMatchObject({ StackName: f.stackId, ChangeSetName: f.writes[0]?.ChangeSetName });
  expect(f.held()).toBeNull();
  const changeSetName = f.writes[0]?.ChangeSetName ?? "";
  expect(f.records).toEqual([
    { arn: f.changeSetId(changeSetName), changeSetName, stackId: f.stackId, code, held: true },
  ]);
});

it.each([false, true])("ends no approval while an undeclared change set runs (vacant: %s)", async (vacant) => {
  const f = await proposal({
    changes: "SomethingElse",
    executed: true,
    vacant,
    ...(vacant ? { status: "REVIEW_IN_PROGRESS" } : {}),
  });
  expect(f.result).toBe("refused");
  expect(f.writes.map(({ Action }) => Action)).toEqual(["CreateChangeSet"]);
});

it("keeps the failed CREATE of a vacant stack when its failure could not be recorded", async () => {
  const f = await proposal({ vacant: true, unrecorded: true, status: "REVIEW_IN_PROGRESS", failed: "Another reason" });
  expect(f.result).toBe("the journal did not answer");
  expect(f.writes.map(({ Action }) => Action)).toEqual(["CreateChangeSet"]);
  expect(f.held()).toMatchObject({ ChangeSetName: f.writes[0]?.ChangeSetName });
});

it.each<[string, Case]>([
  ["CloudFormation is still making it", { pending: true }],
  ["the approval did not hold before it was accepted", { changes: "Topic", approved: false }],
  ["the approval did not hold before it was sent", { changes: "Topic", revokedAtSend: true }],
])("keeps the one CREATE proposal of a vacant stack for the next call when %s", async (_why, c) => {
  const f = await proposal({ ...c, vacant: true, status: "REVIEW_IN_PROGRESS" });
  expect(f.result).toBe("refused");
  expect(f.records).toEqual([]);
  expect(f.writes.map(({ Action }) => Action)).toEqual(["CreateChangeSet"]);
  expect(f.held()).toMatchObject({ ChangeSetName: f.writes[0]?.ChangeSetName });
});
