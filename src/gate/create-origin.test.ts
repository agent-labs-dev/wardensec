import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { HttpRequest, Transport } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { firstChangeSetToken, observedProposal } from "./create-origin.js";

// The create receipt's reader over CloudFormation's DescribeEvents, through the real awslite client and parser.
//
// describe-events.create-stack.xml is a recorded AWS response for a stack made by CreateStack, with
// the account, names, ids and resource properties replaced and nothing else changed: element order, the empty
// PhysicalResourceId and which events carry what are AWS's own. It shows the shape no fake had: the STACK_EVENT lines
// carry OperationType and no ClientRequestToken, the PROGRESS lines carry ClientRequestToken and no OperationType.
// The change-set answer below is that recording with the operation a change-set creation, as CreateChangeSet makes
// one: same elements, same split.

const RECORDED = readFileSync(new URL("./__fixtures__/describe-events.create-stack.xml", import.meta.url), "utf8");
const STACK_ID = /<StackId>([^<]+)<\/StackId>/.exec(RECORDED)?.[1] ?? "";
const TOKEN = /<ClientRequestToken>([^<]+)<\/ClientRequestToken>/.exec(RECORDED)?.[1] ?? "";

const CHANGE_SET = RECORDED.replaceAll(
  "<OperationType>CREATE_STACK</OperationType>",
  "<OperationType>CREATE_CHANGESET</OperationType>",
)
  .replace(/<member>(?:(?!<\/member>)[\s\S])*?<ResourceType>AWS::IAM::Role<\/ResourceType>\s*<\/member>\s*/g, "")
  .replaceAll("<ResourceStatus>CREATE_COMPLETE</ResourceStatus>", "<ResourceStatus>REVIEW_IN_PROGRESS</ResourceStatus>")
  .replaceAll(
    "<ResourceStatus>CREATE_IN_PROGRESS</ResourceStatus>",
    "<ResourceStatus>REVIEW_IN_PROGRESS</ResourceStatus>",
  );

function served(body: string): { transport: Transport; sent: HttpRequest[] } {
  const sent: HttpRequest[] = [];
  return {
    sent,
    transport: (req) => {
      sent.push(req);
      return Promise.resolve({ status: 200, headers: { "content-type": "text/xml" }, body: Buffer.from(body, "utf8") });
    },
  };
}

const cfn = (t: Transport) =>
  cloudFormationClient({
    region: "us-east-1",
    credentials: () => ({ accessKeyId: "ASIAEXAMPLEEVENTS", secretAccessKey: "example", sessionToken: "t" }),
    transport: t,
  });

describe("DescribeEvents as AWS answers it", () => {
  it("parses the recorded answer: every event, its operation, and the split of type and token", async () => {
    expect(STACK_ID).toMatch(/^arn:aws:cloudformation:us-east-1:123456789012:stack\/wardensec-example\//);
    const { transport, sent } = served(RECORDED);
    const page = await cfn(transport).describeStackOperations(STACK_ID, null);
    expect(sent[0]?.body.toString()).toContain("Action=DescribeEvents");
    expect(page.next).toBeNull();
    expect(page.items).toHaveLength(7);
    const typed = page.items.filter((e) => e.operationType !== null);
    const tokened = page.items.filter((e) => e.clientRequestToken !== null);
    expect(typed.map((e) => e.operationType)).toEqual(["CREATE_STACK", "CREATE_STACK"]);
    expect(typed.every((e) => e.clientRequestToken === null)).toBe(true);
    expect(tokened).toHaveLength(5);
    expect(tokened.every((e) => e.operationType === null)).toBe(true);
    expect(new Set(page.items.map((e) => e.operationId)).size).toBe(1);
    expect(page.items.every((e) => e.stackId === STACK_ID && e.time instanceof Date)).toBe(true);
  });

  it("attributes nothing to a stack whose first operation was not a change-set creation", async () => {
    expect(await firstChangeSetToken(cfn(served(RECORDED).transport), STACK_ID)).toBeNull();
  });

  it("joins a change-set creation's type and token by operation, as AWS splits them", async () => {
    expect(TOKEN).toMatch(/^[0-9a-f-]{36}$/);
    expect(await firstChangeSetToken(cfn(served(CHANGE_SET).transport), STACK_ID)).toBe(TOKEN);
  });

  it("attributes nothing when an operation's events disagree on its type, or one names a second token", async () => {
    const twoTypes = CHANGE_SET.replace(
      "<OperationType>CREATE_CHANGESET</OperationType>",
      "<OperationType>UPDATE_STACK</OperationType>",
    );
    expect(await firstChangeSetToken(cfn(served(twoTypes).transport), STACK_ID)).toBeNull();
    const twoTokens = CHANGE_SET.replace(
      `<ClientRequestToken>${TOKEN}</ClientRequestToken>`,
      "<ClientRequestToken>another-token</ClientRequestToken>",
    );
    expect(await firstChangeSetToken(cfn(served(twoTokens).transport), STACK_ID)).toBeNull();
  });
});

it("binds proposal evidence to an ARN-filtered event query and a recorded request time", async () => {
  const proposal = STACK_ID.replace(":stack/", ":changeSet/");
  const { transport, sent } = served(CHANGE_SET);
  await expect(observedProposal(cfn(transport), STACK_ID, proposal, TOKEN, 0)).resolves.toBe(true);
  const request = new URLSearchParams(sent[0]?.body.toString());
  expect(request.get("ChangeSetName")).toBe(proposal);
  expect(request.get("StackName")).toBe(STACK_ID);
  await expect(observedProposal(cfn(transport), STACK_ID, proposal, TOKEN, Date.now())).resolves.toBe(false);
});
