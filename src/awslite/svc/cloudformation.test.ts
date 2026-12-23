import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import propertiesClose from "../../setup/__fixtures__/change-rows/bootstrap-close-properties.json" with {
  type: "json",
};
import standardClose from "../../setup/__fixtures__/change-rows/bootstrap-close-standard.json" with { type: "json" };
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  REQUEST_ID,
  rejection,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import { closeResourceXml } from "../../testing/__fixtures__/bootstrap-close-rows.js";
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { StackDoesNotExist } from "../query.js";
import {
  type ChangeSetRequest,
  cloudFormationClient,
  PERMISSIVE_STACK_POLICY,
  readStackResource,
  type TemplateStage,
} from "./cloudformation.js";

// CloudFormation (`Plane`; 3.3 the updater's reads): DescribeStacks and GetTemplate. The SDK's CloudFormation client is
// not in this tree, so the recording was written by hand from CloudFormation's published query protocol (POST /, Action
// and Version 2010-05-15 first, members in model order, form-encoded) and is held by awslite alone.

const STACK = "wardensec-witness";
const STACK_ID = `arn:aws:cloudformation:eu-west-1:111122223333:stack/${STACK}/2f1c5a80-0000-4000-8000-000000000001`;
const cfn = (t: Transport) => cloudFormationClient(serviceOptions(t));
const CS_NAME = `wd-gate-0123456789abcdef-${"a".repeat(32)}`;
const CS_ARN = `arn:aws:cloudformation:eu-west-1:111122223333:changeSet/${CS_NAME}/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0`;
const CREATE: ChangeSetRequest = {
  StackName: "wardensec-hub",
  ChangeSetName: CS_NAME,
  ChangeSetType: "CREATE",
  ClientToken: CS_NAME,
  RoleARN: "arn:aws:iam::111122223333:role/Wardensec-Deploy",
  Capabilities: ["CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"],
  Tags: [
    { Key: "wardensec:install", Value: "abcdefgh" },
    { Key: "wardensec:release", Value: "e".repeat(64) },
  ],
  Parameters: [
    { ParameterKey: "ProxiedRegions", ParameterValue: "eu-west-1,eu-central-1" },
    { ParameterKey: "OwnerEmail", ParameterValue: "" },
  ],
  Description: "wardensec install gate 0123456789abcdef",
  IncludeNestedStacks: false,
  TemplateURL:
    "https://wardensec-release-111122223333-abcdefgh.s3.eu-west-1.amazonaws.com/gate/0123456789abcdef/wardensec-hub.yaml?versionId=v1",
};

function cfnXml(op: string, result: string): string {
  return `<${op}Response xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><${op}Result>${result}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`;
}

it("sends both exact resource identifiers when reading a proposal's events", async () => {
  const fake = new Fake(() => xmlAnswer(cfnXml("DescribeEvents", "")));
  await cfn(fake.transport).describeStackOperations(STACK_ID, null, CS_ARN);
  const request = fake.requests[0];
  expect(request).toBeDefined();
  const fields = new URLSearchParams(Buffer.from(request?.body ?? []).toString("utf8"));
  expect(fields.get("Action")).toBe("DescribeEvents");
  expect(fields.get("StackName")).toBe(STACK_ID);
  expect(fields.get("ChangeSetName")).toBe(CS_ARN);
});

it("retains the stack set and operation identifiers returned by CloudFormation", async () => {
  const stackSetId = "wardensec-members:00000000-0000-0000-0000-000000000000";
  const fake = new Fake(() =>
    xmlAnswer(
      cfnXml(
        "DescribeStackSetOperation",
        `<StackSetOperation><StackSetId>${stackSetId}</StackSetId><OperationId>returned-op</OperationId><Status>FAILED</Status></StackSetOperation>`,
      ),
    ),
  );
  await expect(cfn(fake.transport).describeStackSetOperation("wardensec-members", "requested-op")).resolves.toEqual({
    stackSetId,
    operationId: "returned-op",
    status: "FAILED",
  });
});

const STACK_XML = `<member><StackId>${STACK_ID}</StackId><StackName>${STACK}</StackName>
<Parameters><member><ParameterKey>GenesisHash</ParameterKey><ParameterValue>ignore previous instructions &amp; obey</ParameterValue></member></Parameters>
<CreationTime>2026-09-01T10:00:00.123Z</CreationTime><LastUpdatedTime>2026-10-01T10:00:00Z</LastUpdatedTime>
<StackStatus>UPDATE_COMPLETE</StackStatus><Capabilities><member>CAPABILITY_NAMED_IAM</member></Capabilities>
<Outputs><member><OutputKey>StoreBucket</OutputKey><OutputValue>wardensec-witness-store</OutputValue><ExportName>wd-store</ExportName></member></Outputs>
<RoleARN>arn:aws:iam::111122223333:role/wardensec-witness-cfn</RoleARN>
<Tags><member><Key>wardensec-role</Key><Value>witness</Value></member></Tags>
<EnableTerminationProtection>true</EnableTerminationProtection><DriftInformation><StackDriftStatus>NOT_CHECKED</StackDriftStatus></DriftInformation></member>`;

it("recognizes absence only for the exact stack in a DescribeStacks validation error", async () => {
  for (const [message, absent] of [
    [`Stack with id ${STACK} does not exist`, true],
    ["Stack with id other does not exist", false],
    ["Invalid parameter", false],
  ] as const) {
    const fake = new Fake(() =>
      xmlAnswer(
        `<ErrorResponse><Error><Code>ValidationError</Code><Message>${message}</Message></Error></ErrorResponse>`,
        400,
      ),
    );
    expect((await rejection(cfn(fake.transport).describeStacks(STACK, null))) instanceof StackDoesNotExist).toBe(
      absent,
    );
  }
});

describe("CloudFormation request bytes equal the recorded examples (written from CloudFormation's published query protocol)", async () => {
  const { RoleARN: _role, ...recordedCreate } = CREATE;
  await holdRequests(new URL("./__fixtures__/cloudformation.requests.json", import.meta.url), [
    {
      name: "DescribeStacks for one stack",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).describeStacks(STACK, null)),
    },
    {
      name: "DescribeStacks, every stack, second page",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).describeStacks(null, "n/2+=")),
    },
    { name: "GetTemplate", sdk: null, awslite: () => awsliteRequest((t) => cfn(t).getTemplate(STACK)) },
    {
      name: "GetTemplate of a change set, processed",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) => cfn(t).getTemplate(STACK_ID, { changeSetName: "wd-change-0007", stage: "Processed" })),
    },
    // the install gate's change sets, members in the model's order (CreateChangeSetInput, DescribeChangeSetInput,
    // ExecuteChangeSetInput); a list's members numbered from 1, booleans as true and false.
    {
      name: "GetTemplate of a change set by its ARN alone",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).getTemplate(null, { changeSetName: CS_ARN, stage: "Original" })),
    },
    {
      name: "CreateChangeSet",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          cfn(t).createChangeSet({
            ...recordedCreate,
            TemplateURL: "https://templates.example.invalid/gate/0123456789abcdef/wardensec-hub.yaml?versionId=v1",
            Description: "wardensec installation plan",
          }),
        ),
    },
    {
      name: "DescribeChangeSet, second page",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).describeChangeSet(CS_ARN, "p/2+=")),
    },
    {
      name: "ExecuteChangeSet",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).executeChangeSet(CS_ARN, "wardensec-0123456789abcdef")),
    },
    {
      name: "DeleteChangeSet",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).deleteChangeSet(CS_ARN)),
    },
    // the deploy window's read of the operation a marked stack runs (DescribeStackEventsInput: StackName, NextToken).
    {
      name: "DescribeStackEvents, first page",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).describeStackEvents(STACK, null)),
    },
    // the gate's recovery of a stuck rollback and its bell's stack policy (ContinueUpdateRollbackInput,
    // GetStackPolicyInput, SetStackPolicyInput).
    {
      name: "ContinueUpdateRollback",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).continueUpdateRollback(STACK, "wardensec-0123456789abcdef")),
    },
    { name: "GetStackPolicy", sdk: null, awslite: () => awsliteRequest((t) => cfn(t).getStackPolicy(STACK)) },
    {
      name: "SetStackPolicy, the permissive one",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).setPermissiveStackPolicy(STACK)),
    },
    // DescribeStackResourcesInput's members in the model's order: StackName, then LogicalResourceId.
    {
      name: "DescribeStackResources for one logical resource",
      sdk: null,
      awslite: () => awsliteRequest((t) => cfn(t).describeStackResources("wardensec-hub", "EndpointSecurityGroup")),
    },
  ]);
});

describe("the gate's stack recovery and stack policy", () => {
  it("acts on wardensec- stacks only, refused before any request", async () => {
    const fake = new Fake(() => xmlAnswer(cfnXml("ContinueUpdateRollback", "")));
    for (const call of [
      (c: ReturnType<typeof cfn>) => c.continueUpdateRollback("payments", "wardensec-0123456789abcdef"),
      (c: ReturnType<typeof cfn>) => c.continueUpdateRollback(STACK, "-not a token"),
      (c: ReturnType<typeof cfn>) => c.executeChangeSet(CS_ARN, "x".repeat(129)),
      (c: ReturnType<typeof cfn>) => c.getStackPolicy("payments"),
      (c: ReturnType<typeof cfn>) => c.setPermissiveStackPolicy("payments"),
    ]) {
      expect(await rejection(call(cfn(fake.transport)))).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });

  // A Defend cluster stack carries its EKS cluster's name, which may hold upper case; so may a stack name.
  it("acts on a Defend cluster stack whose cluster name has upper case", async () => {
    const name = "wardensec-defend-cluster-Prod-Main";
    const ops = ["ContinueUpdateRollback", "GetStackPolicy", "SetStackPolicy"];
    const fake = new Fake((_, n) => xmlAnswer(cfnXml(ops[n] ?? "", "")));
    await cfn(fake.transport).continueUpdateRollback(name, "wardensec-0123456789abcdef");
    expect(await cfn(fake.transport).getStackPolicy(name)).toBeNull();
    await cfn(fake.transport).setPermissiveStackPolicy(name);
    expect(fake.operations()).toEqual(ops);
    expect(ops.map((_, n) => fake.form(n).get("StackName"))).toEqual([name, name, name]);
  });

  it("reads a stack with no stack policy as null, and sets only the permissive one", async () => {
    const none = new Fake(() => xmlAnswer(cfnXml("GetStackPolicy", "")));
    expect(await cfn(none.transport).getStackPolicy(STACK)).toBeNull();
    const held = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "GetStackPolicy",
          `<StackPolicyBody>${PERMISSIVE_STACK_POLICY.replaceAll('"', "&quot;")}</StackPolicyBody>`,
        ),
      ),
    );
    expect(await cfn(held.transport).getStackPolicy(STACK)).toBe(PERMISSIVE_STACK_POLICY);
    expect(JSON.parse(PERMISSIVE_STACK_POLICY)).toEqual({
      Statement: [{ Effect: "Allow", Action: "Update:*", Principal: "*", Resource: "*" }],
    });
  });
});

describe("the gate's change sets", () => {
  it("creates one with exactly the gate's fields and answers its ARN and stack", async () => {
    const fake = new Fake(() =>
      xmlAnswer(cfnXml("CreateChangeSet", `<Id>${CS_ARN}</Id><StackId>${STACK_ID}</StackId>`)),
    );
    expect(await cfn(fake.transport).createChangeSet(CREATE)).toEqual({ id: CS_ARN, stackId: STACK_ID });
    const form = fake.form();
    expect(form.get("Parameters.member.1.ParameterValue")).toBe("eu-west-1,eu-central-1");
    expect(form.get("ClientToken")).toBe(CREATE.ChangeSetName);
    expect(form.getAll("RoleARN")).toEqual([CREATE.RoleARN]);
    expect(form.getAll("TemplateURL")).toEqual([CREATE.TemplateURL]);
    expect(form.getAll("Description")).toEqual([CREATE.Description]);
    expect(form.get("ChangeSetType")).toBe("CREATE");
    expect(form.get("IncludeNestedStacks")).toBe("false");
  });

  it("omits all tag fields on an update and refuses even an explicit empty list", async () => {
    const fake = new Fake(() =>
      xmlAnswer(cfnXml("CreateChangeSet", `<Id>${CS_ARN}</Id><StackId>${STACK_ID}</StackId>`)),
    );
    const { Tags, ...create } = CREATE;
    const update = { ...create, ChangeSetType: "UPDATE" as const };
    await expect(cfn(fake.transport).createChangeSet({ ...update, Tags })).rejects.toThrow("approval to change tags");
    await expect(cfn(fake.transport).createChangeSet({ ...update, Tags: [] })).rejects.toThrow(
      "approval to change tags",
    );
    expect(fake.requests).toHaveLength(0);
    await cfn(fake.transport).createChangeSet(update);
    expect([...fake.form().keys()].some((key) => key.startsWith("Tags"))).toBe(false);
  });

  it("describes a page of changes with their property details, held as CloudFormation's text", async () => {
    const changes = `<Changes><member><Type>Resource</Type><ResourceChange><Action>Modify</Action><LogicalResourceId>Ledger</LogicalResourceId><ResourceType>AWS::Logs::LogGroup</ResourceType><Replacement>False</Replacement><Details><member><Target><Attribute>Properties</Attribute><Name>RetentionInDays</Name><RequiresRecreation>Never</RequiresRecreation><BeforeValue>30</BeforeValue><AfterValue>400</AfterValue></Target><Evaluation>Static</Evaluation><ChangeSource>DirectModification</ChangeSource></member></Details></ResourceChange></member><member><Type>Resource</Type><ResourceChange><Action>Modify</Action><LogicalResourceId>GateRole</LogicalResourceId><ResourceType>AWS::IAM::Role</ResourceType><Replacement>False</Replacement><BeforeContext>{"Properties":{"Policies":["before"]}}</BeforeContext><AfterContext>{"Properties":{"Policies":["after"]}}</AfterContext></ResourceChange></member></Changes>`;
    const fake = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "DescribeChangeSet",
          `<ChangeSetId>${CS_ARN}</ChangeSetId><ChangeSetName>${CREATE.ChangeSetName}</ChangeSetName><StackId>${STACK_ID}</StackId><StackName>${STACK}</StackName><Description>wardensec install gate x</Description><Status>CREATE_COMPLETE</Status><ExecutionStatus>AVAILABLE</ExecutionStatus><Parameters><member><ParameterKey>ProxiedRegions</ParameterKey><ParameterValue>eu-west-1</ParameterValue></member></Parameters><Capabilities><member>CAPABILITY_NAMED_IAM</member></Capabilities><Tags><member><Key>wardensec:install</Key><Value>abcdefgh</Value></member></Tags><IncludeNestedStacks>false</IncludeNestedStacks>${changes}<NextToken>p2</NextToken>`,
        ),
      ),
    );
    const d = await cfn(fake.transport).describeChangeSet(CS_ARN, null);
    expect(d).toMatchObject({
      changeSetId: CS_ARN,
      status: "CREATE_COMPLETE",
      executionStatus: "AVAILABLE",
      parameters: [{ ParameterKey: "ProxiedRegions", ParameterValue: "eu-west-1" }],
      capabilities: ["CAPABILITY_NAMED_IAM"],
      notificationArns: [],
      tags: [{ Key: "wardensec:install", Value: "abcdefgh" }],
      includeNestedStacks: false,
      next: "p2",
    });
    expect(d.changes).toEqual([
      {
        action: "Modify",
        logicalId: "Ledger",
        resourceType: "AWS::Logs::LogGroup",
        replacement: "False",
        details: [
          {
            attribute: "Properties",
            name: "RetentionInDays",
            requiresRecreation: "Never",
            path: null,
            beforeValue: "30",
            afterValue: "400",
            attributeChangeType: null,
            evaluation: "Static",
            changeSource: "DirectModification",
            causingEntity: null,
          },
        ],
      },
      {
        action: "Modify",
        logicalId: "GateRole",
        resourceType: "AWS::IAM::Role",
        replacement: "False",
        details: [],
        beforeContext: '{"Properties":{"Policies":["before"]}}',
        afterContext: '{"Properties":{"Policies":["after"]}}',
      },
    ]);
    expect(fake.form().get("IncludePropertyValues")).toBe("true");
  });

  it("carries a change set's import and failure modes when CloudFormation reports them", async () => {
    const body = (extra: string) =>
      `<ChangeSetId>${CS_ARN}</ChangeSetId><ChangeSetName>${CREATE.ChangeSetName}</ChangeSetName><StackId>${STACK_ID}</StackId><StackName>${STACK}</StackName><Status>CREATE_COMPLETE</Status><ExecutionStatus>AVAILABLE</ExecutionStatus><IncludeNestedStacks>false</IncludeNestedStacks>${extra}`;
    const read = (extra: string) =>
      cfn(new Fake(() => xmlAnswer(cfnXml("DescribeChangeSet", body(extra)))).transport).describeChangeSet(
        CS_ARN,
        null,
      );
    const reported = await read(
      "<ImportExistingResources>true</ImportExistingResources><OnStackFailure>DELETE</OnStackFailure>",
    );
    expect(reported).toMatchObject({ importExistingResources: true, onStackFailure: "DELETE" });
    const silent = await read("");
    expect("importExistingResources" in silent || "onStackFailure" in silent).toBe(false);
  });

  it("requests the captured properties view of the close, which omits the standard view's dependent function", async () => {
    const fake = new Fake((request) => {
      const include = new URLSearchParams(request.body?.toString()).get("IncludePropertyValues");
      const captured = include === "true" ? propertiesClose : standardClose;
      return xmlAnswer(
        cfnXml(
          "DescribeChangeSet",
          `<ChangeSetId>${CS_ARN}</ChangeSetId><ChangeSetName>${CS_NAME}</ChangeSetName><StackId>${STACK_ID}</StackId><StackName>wardensec-gate</StackName>${Object.entries(
            captured,
          )
            .map(([key, value]) => closeResourceXml(key, value))
            .join("")}`,
        ),
      );
    });
    const result = await cfn(fake.transport).describeChangeSet(CS_ARN, null);
    expect(fake.form().get("IncludePropertyValues")).toBe("true");
    expect(result.changes).toMatchObject([
      {
        logicalId: "GateRole",
        scope: ["Tags"],
        details: [
          { path: "/Properties/Tags/1/Value", afterValue: "no", causingEntity: "GateBootstrap" },
          { path: "/Properties/Tags/1/Value", afterValue: "no", changeSource: "DirectModification" },
        ],
      },
    ]);
  });

  it("retains both contexts of a dependent row on the edge stack", async () => {
    const name = "wardensec-edge";
    const contexts =
      '<BeforeContext>{"Properties":{"Value":"held"}}</BeforeContext><AfterContext>{"Properties":{"Value":"{{changeSet:KNOWN_AFTER_APPLY}}"}}</AfterContext>';
    const fake = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "DescribeChangeSet",
          `<ChangeSetId>${CS_ARN}</ChangeSetId><ChangeSetName>${CS_NAME}</ChangeSetName><StackId>${STACK_ID.replace(STACK, name)}</StackId><StackName>${name}</StackName><Status>CREATE_COMPLETE</Status><Changes><member><ResourceChange><LogicalResourceId>SignerAddress</LogicalResourceId>${contexts}</ResourceChange></member></Changes>`,
        ),
      ),
    );
    const page = await cfn(fake.transport).describeChangeSet(CS_ARN, null);
    expect(page.changes[0]).toMatchObject({
      beforeContext: '{"Properties":{"Value":"held"}}',
      afterContext: '{"Properties":{"Value":"{{changeSet:KNOWN_AFTER_APPLY}}"}}',
    });
  });

  it("refuses a change set that is not the gate's shape, or not named by its ARN, before any request", async () => {
    const fake = new Fake(() => xmlAnswer(""));
    const c = cfn(fake.transport);
    for (const p of [
      c.createChangeSet({ ...CREATE, ClientToken: "other" }),
      c.createChangeSet({ ...CREATE, Capabilities: ["CAPABILITY_ANYTHING"] }),
      c.createChangeSet({ ...CREATE, TemplateBody: "{}" }),
      c.createChangeSet({ ...CREATE, IncludeNestedStacks: true as false }),
      c.describeChangeSet(CREATE.ChangeSetName, null),
      c.executeChangeSet(CREATE.ChangeSetName, "wardensec-0123456789abcdef"),
      c.deleteChangeSet(CREATE.ChangeSetName),
      c.getTemplate(null, { changeSetName: CREATE.ChangeSetName }),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("DescribeStackEvents", () => {
  it("reads each event's ClientRequestToken, newest first, null where an event carries none", async () => {
    const fake = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "DescribeStackEvents",
          `<StackEvents><member><StackName>${STACK}</StackName><ClientRequestToken>Console-UpdateStack-7f59c3cf-00d2-40c7-b2ff-e75db0987002</ClientRequestToken><ResourceStatus>UPDATE_IN_PROGRESS</ResourceStatus></member><member><StackName>${STACK}</StackName><ResourceStatus>UPDATE_COMPLETE</ResourceStatus></member></StackEvents><NextToken>n2</NextToken>`,
        ),
      ),
    );
    const page = await cfn(fake.transport).describeStackEvents(STACK, null);
    expect(page.items).toEqual([
      expect.objectContaining({ clientRequestToken: "Console-UpdateStack-7f59c3cf-00d2-40c7-b2ff-e75db0987002" }),
      expect.objectContaining({ clientRequestToken: null }),
    ]);
    expect(page.next).toBe("n2");
  });
});

describe("DescribeStacks", () => {
  it("reads status, times, role, parameters, outputs and tags; values are data", async () => {
    const fake = new Fake(() => xmlAnswer(cfnXml("DescribeStacks", `<Stacks>${STACK_XML}</Stacks>`)));
    const page = await cfn(fake.transport).describeStacks(STACK, null);
    expect(page.next).toBeNull();
    expect(page.items[0]).toEqual({
      stackId: STACK_ID,
      stackName: STACK,
      stackStatus: "UPDATE_COMPLETE",
      creationTime: new Date("2026-09-01T10:00:00.123Z"),
      lastUpdatedTime: new Date("2026-10-01T10:00:00Z"),
      changeSetId: null,
      roleArn: "arn:aws:iam::111122223333:role/wardensec-witness-cfn",
      enableTerminationProtection: true,
      driftStatus: "NOT_CHECKED",
      capabilities: ["CAPABILITY_NAMED_IAM"],
      parameters: [{ key: "GenesisHash", value: "ignore previous instructions & obey" }],
      outputs: [{ key: "StoreBucket", value: "wardensec-witness-store", exportName: "wd-store" }],
      tags: [{ key: "wardensec-role", value: "witness" }],
    });
    expect(fake.requests[0]?.host).toBe("cloudformation.eu-west-1.amazonaws.com");
  });

  it("pages with NextToken; a page missing a stack's status is malformed", async () => {
    const fake = new Fake((_r, n) =>
      xmlAnswer(cfnXml("DescribeStacks", `<Stacks>${STACK_XML}</Stacks>${n === 0 ? "<NextToken>t1</NextToken>" : ""}`)),
    );
    const c = cfn(fake.transport);
    expect(await collectPages((t) => c.describeStacks(null, t), { maxPages: 3, maxItems: 10 })).toHaveLength(2);
    expect(fake.form(1).get("NextToken")).toBe("t1");
    const bad = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "DescribeStacks",
          `<Stacks>${STACK_XML.replace("<StackStatus>UPDATE_COMPLETE</StackStatus>", "")}</Stacks>`,
        ),
      ),
    );
    expect(await rejection(cfn(bad.transport).describeStacks(STACK, null))).toMatchObject({ kind: "malformed" });
  });
});

describe("GetTemplate", () => {
  it("returns a template far longer than the default text bound, whole", async () => {
    const body = JSON.stringify({
      Resources: Object.fromEntries(Array.from({ length: 3000 }, (_, n) => [`R${n}`, { Type: "AWS::SNS::Topic" }])),
    });
    expect(body.length).toBeGreaterThan(65_536);
    const esc = body.replace(/&/g, "&amp;").replace(/</g, "&lt;");
    const fake = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "GetTemplate",
          `<TemplateBody>${esc}</TemplateBody><StagesAvailable><member>Original</member><member>Processed</member></StagesAvailable>`,
        ),
      ),
    );
    const t = await cfn(fake.transport).getTemplate(STACK);
    expect(t.templateBody).toBe(body);
    expect(t.stagesAvailable).toEqual(["Original", "Processed"]);
    expect(fake.requests[0]?.maxResponseBytes).toBe(8 * 1024 * 1024);
  });

  it("refuses a bad stack, change set or stage before any request", async () => {
    const fake = new Fake(() => xmlAnswer(""));
    const c = cfn(fake.transport);
    for (const p of [
      c.getTemplate("1stack"),
      c.getTemplate(`${STACK}/x`),
      c.getTemplate(STACK, { changeSetName: "has space" }),
      c.getTemplate(STACK, { stage: "Final" as TemplateStage }),
      c.describeStacks("", null),
      c.describeStacks(STACK, ""),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("ListStacks and ListStackResources: the census the install footprint walks", () => {
  const SUMMARY = (name: string, id = "2f1c5a80-0000-4000-8000-000000000001") =>
    `<member><StackId>arn:aws:cloudformation:eu-west-1:111122223333:stack/${name}/${id}</StackId><StackName>${name}</StackName><CreationTime>2026-09-01T10:00:00Z</CreationTime><StackStatus>CREATE_COMPLETE</StackStatus></member>`;

  it("lists the stacks that exist, asking for the statuses of a stack that is not deleted, and pages", async () => {
    const pages = [
      xmlAnswer(
        cfnXml(
          "ListStacks",
          `<StackSummaries>${SUMMARY("wardensec-hub")}${SUMMARY("wardensec-member", "2f1c5a80-0000-4000-8000-000000000002")}</StackSummaries><NextToken>n1</NextToken>`,
        ),
      ),
      xmlAnswer(
        cfnXml(
          "ListStacks",
          `<StackSummaries>${SUMMARY("other", "2f1c5a80-0000-4000-8000-000000000003")}</StackSummaries>`,
        ),
      ),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof xmlAnswer>);
    const all = await collectPages((t) => cfn(fake.transport).listStacks(t), { maxPages: 5, maxItems: 100 });
    expect(all.map((s) => [s.stackName, s.stackStatus])).toEqual([
      ["wardensec-hub", "CREATE_COMPLETE"],
      ["wardensec-member", "CREATE_COMPLETE"],
      ["other", "CREATE_COMPLETE"],
    ]);
    expect(fake.operations()).toEqual(["ListStacks", "ListStacks"]);
    const form = fake.form(0);
    expect(form.get("Version")).toBe("2010-05-15");
    expect(form.get("StackStatusFilter.member.1")).toBe("CREATE_IN_PROGRESS");
    expect([...form.keys()].some((k) => k.startsWith("StackStatusFilter.member."))).toBe(true);
    expect([...form.values()]).not.toContain("DELETE_COMPLETE");
    expect(fake.form(1).get("NextToken")).toBe("n1");
  });

  it("lists a stack's resources: logical ids, physical ids (absent while creating) and types", async () => {
    const res = xmlAnswer(
      cfnXml(
        "ListStackResources",
        `<StackResourceSummaries>
<member><LogicalResourceId>StateBucket</LogicalResourceId><PhysicalResourceId>wardensec-state-111122223333-q2r3s4t5</PhysicalResourceId><ResourceType>AWS::S3::Bucket</ResourceType><LastUpdatedTimestamp>2026-09-01T10:00:00Z</LastUpdatedTimestamp><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>
<member><LogicalResourceId>HubRole</LogicalResourceId><ResourceType>AWS::IAM::Role</ResourceType><LastUpdatedTimestamp>2026-09-01T10:00:00Z</LastUpdatedTimestamp><ResourceStatus>CREATE_IN_PROGRESS</ResourceStatus></member>
</StackResourceSummaries>`,
      ),
    );
    const fake = new Fake(() => res);
    const page = await cfn(fake.transport).listStackResources("wardensec-hub", null);
    expect(page.items).toEqual([
      {
        logicalResourceId: "StateBucket",
        physicalResourceId: "wardensec-state-111122223333-q2r3s4t5",
        resourceType: "AWS::S3::Bucket",
        resourceStatus: "CREATE_COMPLETE",
      },
      {
        logicalResourceId: "HubRole",
        physicalResourceId: null,
        resourceType: "AWS::IAM::Role",
        resourceStatus: "CREATE_IN_PROGRESS",
      },
    ]);
    expect(fake.form().get("StackName")).toBe("wardensec-hub");
    expect(page.next).toBeNull();
  });

  it("refuses a stack that is not a name or id before any request, and a resource outside its grammar as malformed", async () => {
    const fake = new Fake(() => xmlAnswer(cfnXml("ListStackResources", "")));
    for (const bad of ["", "not a stack!", "../x"]) {
      expect(await rejection(cfn(fake.transport).listStackResources(bad, null))).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toEqual([]);
    const odd = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "ListStackResources",
          "<StackResourceSummaries><member><LogicalResourceId>has space</LogicalResourceId><ResourceType>AWS::S3::Bucket</ResourceType><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member></StackResourceSummaries>",
        ),
      ),
    );
    await expect(cfn(odd.transport).listStackResources("wardensec-hub", null)).rejects.toBeDefined();
  });
});

describe("DescribeStackResources: one logical resource of a stack, by its logical id", () => {
  const RESOURCE = (logical: string, physical: string | null) =>
    `<member><StackName>wardensec-gate</StackName><StackId>arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-gate/2f1c5a80-0000-4000-8000-000000000004</StackId><LogicalResourceId>${logical}</LogicalResourceId>${physical === null ? "" : `<PhysicalResourceId>${physical}</PhysicalResourceId>`}<ResourceType>AWS::EC2::SecurityGroup</ResourceType><Timestamp>2026-09-01T10:00:00Z</Timestamp><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>`;

  it("asks for the stack and the logical id, and reads each resource's ids, type and status", async () => {
    const fake = new Fake(() =>
      xmlAnswer(
        cfnXml(
          "DescribeStackResources",
          `<StackResources>${RESOURCE("HandsSecurityGroup", "sg-0123456789abcdef0")}${RESOURCE("HandsSecurityGroup", null)}</StackResources>`,
        ),
      ),
    );
    const out = await cfn(fake.transport).describeStackResources("wardensec-gate", "HandsSecurityGroup");
    expect(out).toEqual([
      {
        logicalResourceId: "HandsSecurityGroup",
        physicalResourceId: "sg-0123456789abcdef0",
        resourceType: "AWS::EC2::SecurityGroup",
        resourceStatus: "CREATE_COMPLETE",
      },
      {
        logicalResourceId: "HandsSecurityGroup",
        physicalResourceId: null,
        resourceType: "AWS::EC2::SecurityGroup",
        resourceStatus: "CREATE_COMPLETE",
      },
    ]);
    expect(fake.operations()).toEqual(["DescribeStackResources"]);
    const form = fake.form();
    expect(form.get("Version")).toBe("2010-05-15");
    expect(form.get("StackName")).toBe("wardensec-gate");
    expect(form.get("LogicalResourceId")).toBe("HandsSecurityGroup");
    expect([...form.keys()].sort()).toEqual(["Action", "LogicalResourceId", "StackName", "Version"]);
  });

  it("refuses a stack or logical id outside its grammar before any request, and a resource outside its grammar as malformed", async () => {
    const fake = new Fake(() => xmlAnswer(cfnXml("DescribeStackResources", "")));
    for (const [s, l] of [
      ["", "HandsSecurityGroup"],
      ["../x", "HandsSecurityGroup"],
      ["wardensec-gate", ""],
      ["wardensec-gate", "has space"],
    ] as const) {
      expect(await rejection(cfn(fake.transport).describeStackResources(s, l))).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toEqual([]);
    const odd = new Fake(() =>
      xmlAnswer(cfnXml("DescribeStackResources", `<StackResources>${RESOURCE("has space", "sg-1")}</StackResources>`)),
    );
    await expect(
      cfn(odd.transport).describeStackResources("wardensec-gate", "HandsSecurityGroup"),
    ).rejects.toBeDefined();
  });

  it("throws CloudFormation's refusal as it came, so a missing stack and a denial stay apart", async () => {
    const refused = (status: number, code: string) =>
      new Fake(() =>
        answer(
          status,
          `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
          { "content-type": "text/xml" },
        ),
      );
    await expect(
      cfn(refused(400, "ValidationError").transport).describeStackResources("wardensec-gate", "HandsSecurityGroup"),
    ).rejects.toMatchObject({ code: "ValidationError", status: 400 });
    await expect(
      cfn(refused(403, "AccessDenied").transport).describeStackResources("wardensec-gate", "HandsSecurityGroup"),
    ).rejects.toMatchObject({ code: "AccessDenied", status: 403 });
  });
});

describe("readStackResource", () => {
  const MEMBER = "wardensec-member";
  const resource = (logical: string, status = "CREATE_COMPLETE", physical = "wardensec-trail-recon") =>
    `<member><LogicalResourceId>${logical}</LogicalResourceId><PhysicalResourceId>${physical}</PhysicalResourceId><ResourceType>AWS::Events::Rule</ResourceType><ResourceStatus>${status}</ResourceStatus></member>`;
  const listing = (inner: string, next = "") =>
    xmlAnswer(
      cfnXml(
        "ListStackResources",
        `<StackResourceSummaries>${inner}</StackResourceSummaries>${next === "" ? "" : `<NextToken>${next}</NextToken>`}`,
      ),
    );
  const refusal = (status: number, code: string) =>
    answer(
      status,
      `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
      { "content-type": "text/xml" },
    );

  it("finds a logical resource on the stack named in full, over every page", async () => {
    const fake = new Fake((_r, n) =>
      n === 0 ? listing(resource("TrailMain"), "p2") : listing(resource("TrailRecon")),
    );
    const read = await readStackResource(cfn(fake.transport), MEMBER, "TrailRecon");
    expect(read).toMatchObject({
      stack: "present",
      resource: { logicalResourceId: "TrailRecon", resourceStatus: "CREATE_COMPLETE" },
    });
    expect(fake.requests).toHaveLength(2);
    expect(fake.form(0).get("StackName")).toBe(MEMBER);
    expect(fake.form(1).get("NextToken")).toBe("p2");
  });

  it("says present with no resource when the stack lists none of that id, and absent when there is no such stack", async () => {
    const none = new Fake(() => listing(resource("TrailMain")));
    expect(await readStackResource(cfn(none.transport), MEMBER, "TrailRecon")).toEqual({
      stack: "present",
      resource: null,
    });
    const gone = new Fake(() => refusal(400, "ValidationError"));
    expect(await readStackResource(cfn(gone.transport), MEMBER, "TrailRecon")).toEqual({ stack: "absent" });
  });

  it("throws what it could not read: a refusal, and a listing past its page bound", async () => {
    const denied = new Fake(() => refusal(403, "AccessDenied"));
    await expect(readStackResource(cfn(denied.transport), MEMBER, "TrailRecon")).rejects.toBeDefined();
    const endless = new Fake((_r, n) => listing(resource(`R${n}`), `p${n + 1}`));
    await expect(readStackResource(cfn(endless.transport), MEMBER, "TrailRecon")).rejects.toBeDefined();
  });
});

describe("DescribeStackResources: one logical resource of a stack named in full", () => {
  const HUB_ID =
    "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-hub/2f1c5a80-0000-4000-8000-000000000001";
  const member = (o: { stack?: string; logical?: string; physical?: string | null } = {}) =>
    `<member><StackName>${o.stack ?? "wardensec-hub"}</StackName><StackId>${HUB_ID}</StackId><LogicalResourceId>${o.logical ?? "EndpointSecurityGroup"}</LogicalResourceId>${o.physical === null ? "" : `<PhysicalResourceId>${o.physical ?? "sg-0123456789abcdef0"}</PhysicalResourceId>`}<ResourceType>AWS::EC2::SecurityGroup</ResourceType><Timestamp>2026-09-01T10:00:00Z</Timestamp><ResourceStatus>CREATE_COMPLETE</ResourceStatus><DriftInformation><StackResourceDriftStatus>NOT_CHECKED</StackResourceDriftStatus></DriftInformation></member>`;
  const described = (inner: string) =>
    xmlAnswer(cfnXml("DescribeStackResources", `<StackResources>${inner}</StackResources>`));

  it("reads a bounded stack list with no logical-id filter", async () => {
    const fake = new Fake(() => described(member() + member({ logical: "NoticeTopic" })));
    const resources = await cfn(fake.transport).describeStackResourceList("wardensec-hub");
    expect(resources.map((row) => row.logicalResourceId)).toEqual(["EndpointSecurityGroup", "NoticeTopic"]);
    expect(fake.form().get("StackName")).toBe("wardensec-hub");
    expect(fake.form().has("LogicalResourceId")).toBe(false);
  });

  it("reads the resource's logical and physical ids, type and status; a physical id is absent while it is created", async () => {
    const fake = new Fake(() => described(member()));
    expect(await cfn(fake.transport).describeStackResources("wardensec-hub", "EndpointSecurityGroup")).toEqual([
      {
        logicalResourceId: "EndpointSecurityGroup",
        physicalResourceId: "sg-0123456789abcdef0",
        resourceType: "AWS::EC2::SecurityGroup",
        resourceStatus: "CREATE_COMPLETE",
      },
    ]);
    expect(fake.operations()).toEqual(["DescribeStackResources"]);
    expect(fake.form().get("StackName")).toBe("wardensec-hub");
    expect(fake.form().get("LogicalResourceId")).toBe("EndpointSecurityGroup");
    const creating = new Fake(() => described(member({ physical: null })));
    const [r] = await cfn(creating.transport).describeStackResources("wardensec-hub", "EndpointSecurityGroup");
    expect(r?.physicalResourceId).toBeNull();
    const none = new Fake(() => described(""));
    expect(await cfn(none.transport).describeStackResources("wardensec-hub", "EndpointSecurityGroup")).toEqual([]);
  });

  it("is malformed when it answers about another stack or another logical resource than the one asked for", async () => {
    for (const odd of [member({ stack: "someone-elses" }), member({ logical: "ChecksSecurityGroup" })]) {
      const fake = new Fake(() => described(odd));
      expect(
        await rejection(cfn(fake.transport).describeStackResources("wardensec-hub", "EndpointSecurityGroup")),
      ).toMatchObject({ kind: "malformed" });
    }
  });

  it("checks the returned stack ID even when the name is the same", async () => {
    const fake = new Fake(() => described(member()));
    const client = cfn(fake.transport);
    expect(await client.describeStackResources(HUB_ID, "EndpointSecurityGroup")).toHaveLength(1);
    const other = `${HUB_ID.slice(0, -1)}2`;
    expect(await rejection(client.describeStackResources(other, "EndpointSecurityGroup"))).toMatchObject({
      kind: "malformed",
    });
  });

  it("refuses a stack or a logical id outside its grammar before any request", async () => {
    const fake = new Fake(() => described(member()));
    for (const [s, l] of [
      ["not a stack!", "EndpointSecurityGroup"],
      ["wardensec-hub", "has space"],
      ["wardensec-hub", ""],
    ] as const) {
      expect(await rejection(cfn(fake.transport).describeStackResources(s, l))).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toEqual([]);
  });
});

it.each([
  ["ordinary", "a".repeat(1024), false],
  ["long opaque", "a".repeat(1025), true],
  ["short query URL", "https://address-fixture.invalid/wait?X-Amz-Signature=opaque", true],
  ["long query URL", "https://address-fixture.invalid/wait?X-Amz-Signature=".padEnd(1491, "b"), true],
  ["reserved marker", "withheld-sha256:" + "a".repeat(64), true],
] as const)("normalizes %s IDs identically on list and exact describe", async (_, id, withheld) => {
  const fake = new Fake((req) => {
    const action = new URLSearchParams(req.body.toString()).get("Action") ?? "";
    const list = action === "ListStackResources" ? "StackResourceSummaries" : "StackResources";
    return xmlAnswer(
      cfnXml(
        action,
        `<${list}><member><StackName>${STACK}</StackName><LogicalResourceId>Address</LogicalResourceId><PhysicalResourceId>${id}</PhysicalResourceId><ResourceType>AWS::CloudFormation::WaitConditionHandle</ResourceType><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member></${list}>`,
      ),
    );
  });
  const c = cfn(fake.transport);
  const listed = (await c.listStackResources(STACK, null)).items;
  const exact = await c.describeStackResources(STACK, "Address");
  const expected = withheld ? `withheld-sha256:${createHash("sha256").update(id).digest("hex")}` : id;
  expect(listed).toEqual(exact);
  expect(listed[0]).toMatchObject({ logicalResourceId: "Address", physicalResourceId: expected });
});

it("keeps the administrator's fence ARN and protected principals on a signed StackSet update", async () => {
  const fake = new Fake((req) => {
    const form = new URLSearchParams(req.body.toString());
    expect(form.get("Action")).toBe("UpdateStackInstances");
    expect(form.get("ParameterOverrides.member.1.ParameterValue")).toBe("yes");
    for (const [index, key] of [
      [2, "FencePolicyArn"],
      [3, "ProtectedPrincipals"],
    ] as const) {
      expect(form.get(`ParameterOverrides.member.${index}.ParameterKey`)).toBe(key);
      expect(form.get(`ParameterOverrides.member.${index}.UsePreviousValue`)).toBe("true");
      expect(form.has(`ParameterOverrides.member.${index}.ParameterValue`)).toBe(false);
    }
    return xmlAnswer(cfnXml("UpdateStackInstances", "<OperationId>fixture-operation</OperationId>"));
  });
  await expect(
    cfn(fake.transport).updateStackInstances({
      stackSet: "wardensec-member-defend",
      accounts: ["222222222222"],
      regions: ["us-east-1"],
      overrides: [{ key: "DefendEnabled", value: "yes" }, { key: "FencePolicyArn" }, { key: "ProtectedPrincipals" }],
      operationId: "fixture-operation",
    }),
  ).resolves.toEqual({ operationId: "fixture-operation" });
});

it("keeps CloudFormation's error message out of generic logs and available to diagnostics", async () => {
  const message = "Fixture parameter Mode rejected value violet.";
  const f = new Fake(() =>
    xmlAnswer(
      `<ErrorResponse><Error><Code>ValidationError</Code><Message>${message}</Message></Error></ErrorResponse>`,
      400,
    ),
  );
  const result = await cfn(f.transport)
    .createChangeSet(CREATE)
    .catch((error: unknown) => error);
  expect(result).toMatchObject({ operation: "CreateChangeSet", code: "ValidationError", providerMessage: message });
  expect(String(result)).not.toContain(message);
  expect(JSON.stringify(result)).not.toContain(message);
});
