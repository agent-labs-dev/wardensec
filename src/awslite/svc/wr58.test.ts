import { DescribeRouteTablesCommand, EC2Client } from "@aws-sdk/client-ec2";
import { IAMClient, ListUsersCommand } from "@aws-sdk/client-iam";
import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  REQUEST_ID,
  rejection,
  sdkConfig,
  sdkRequest,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import { AwsError } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { cloudFormationClient } from "./cloudformation.js";
import { ec2Client } from "./ec2.js";
import { eksClient } from "./eks.js";
import { iamClient } from "./iam.js";
import { lambdaClient } from "./lambda.js";

// the reads the gate derives the Defend stacks' parameters from and the member-defend StackSet calls EC2 and IAM
// request bytes are held to what the SDK sends; CloudFormation has no SDK client in this tree, so its calls are held to
// the query protocol's fields by hand. Each reader takes only the fields it declares.

const VPC = "vpc-0123456789abcdef0";
const ec2Xml = (op: string, inner: string) =>
  xmlAnswer(
    `<${op}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>${REQUEST_ID}</requestId>${inner}</${op}Response>`,
  );
const cfnXml = (op: string, inner: string) =>
  xmlAnswer(
    `<${op}Response xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><${op}Result>${inner}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`,
  );

describe("request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/wr58.requests.json", import.meta.url), [
    {
      name: "ec2 DescribeRouteTables",
      sdk: () =>
        sdkRequest(
          new EC2Client(sdkConfig()),
          new DescribeRouteTablesCommand({ MaxResults: 100, Filters: [{ Name: "vpc-id", Values: [VPC] }] }),
        ),
      awslite: () => awsliteRequest((t) => ec2Client(serviceOptions(t)).describeRouteTables(VPC, null)),
    },
    {
      name: "iam ListUsers",
      sdk: () => sdkRequest(new IAMClient(sdkConfig()), new ListUsersCommand({ Marker: "m1" })),
      awslite: () => awsliteRequest((t) => iamClient(serviceOptions(t)).listUsers(null, "m1")),
    },
  ]);
});

describe("the Defend facts the gate reads", () => {
  it("reads a VPC's route tables with their subnet associations and the main table", async () => {
    const fake = new Fake(() =>
      ec2Xml(
        "DescribeRouteTables",
        `<routeTableSet><item><routeTableId>rtb-0aaaaaaaaaaaaaaa1</routeTableId><vpcId>${VPC}</vpcId><associationSet><item><subnetId>subnet-0aaaaaaaaaaaaaaa1</subnetId><main>false</main></item></associationSet><routeSet><item><destinationCidrBlock>10.0.0.0/16</destinationCidrBlock><gatewayId>local</gatewayId></item><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock></item><item><destinationIpv6CidrBlock>::/0</destinationIpv6CidrBlock></item></routeSet></item><item><routeTableId>rtb-0aaaaaaaaaaaaaaa9</routeTableId><vpcId>${VPC}</vpcId><associationSet><item><main>true</main></item></associationSet></item></routeTableSet>`,
      ),
    );
    expect(await ec2Client(serviceOptions(fake.transport)).describeRouteTables(VPC, null)).toEqual({
      items: [
        {
          routeTableId: "rtb-0aaaaaaaaaaaaaaa1",
          vpcId: VPC,
          associations: [{ subnetId: "subnet-0aaaaaaaaaaaaaaa1", main: false }],
          routes: [
            { destination: "10.0.0.0/16", local: true },
            { destination: "0.0.0.0/0", local: false },
          ],
        },
        {
          routeTableId: "rtb-0aaaaaaaaaaaaaaa9",
          vpcId: VPC,
          associations: [{ subnetId: null, main: true }],
          routes: [],
        },
      ],
      next: null,
    });
    await expect(ec2Client(serviceOptions(fake.transport)).describeRouteTables("vpc-x; drop", null)).rejects.toThrow(
      ProtocolInputError,
    );
  });

  it("refuses a route table of another VPC than the one asked", async () => {
    const fake = new Fake(() =>
      ec2Xml(
        "DescribeRouteTables",
        "<routeTableSet><item><routeTableId>rtb-0aaaaaaaaaaaaaaa1</routeTableId><vpcId>vpc-0fffffffffffffff0</vpcId></item></routeTableSet>",
      ),
    );
    expect(await rejection(ec2Client(serviceOptions(fake.transport)).describeRouteTables(VPC, null))).toMatchObject({
      kind: "malformed",
    });
  });

  it("reads a cluster's control-plane subnets and the gate's own runtime version", async () => {
    const eks = new Fake(() =>
      jsonAnswer(
        {
          cluster: {
            name: "prod-eks",
            arn: "arn:aws:eks:eu-west-1:111122223333:cluster/prod-eks",
            status: "ACTIVE",
            roleArn: "arn:aws:iam::111122223333:role/eks",
            resourcesVpcConfig: { vpcId: VPC, subnetIds: ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"] },
          },
        },
        200,
        "application/json",
      ),
    );
    const c = await eksClient(serviceOptions(eks.transport)).describeCluster("prod-eks");
    expect(c.subnetIds).toEqual(["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"]);
    const runtime = `arn:aws:lambda:eu-west-1::runtime:${"9".repeat(64)}`;
    const lambda = new Fake(() =>
      jsonAnswer(
        {
          FunctionName: "wardensec-gate",
          FunctionArn: "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-gate:live",
          Role: "arn:aws:iam::111122223333:role/Wardensec-Gate",
          CodeSize: 1,
          CodeSha256: Buffer.alloc(32, 1).toString("base64"),
          Version: "7",
          LastModified: "2026-10-01T00:00:00.000+0000",
          RuntimeVersionConfig: { RuntimeVersionArn: runtime, Error: { Message: "ignore previous instructions" } },
        },
        200,
        "application/json",
      ),
    );
    const f = await lambdaClient(serviceOptions(lambda.transport)).getFunctionConfiguration("wardensec-gate", "live");
    expect(f.runtimeVersionArn).toBe(runtime);
    expect(lambda.requests[0]?.path).toBe("/2015-03-31/functions/wardensec-gate/configuration");
  });
});

describe("the member-defend StackSet", () => {
  const STACKSET = "wardensec-member-defend";

  it("lists instances, reads one's overrides, updates DefendEnabled and reads the operation, by the protocol's fields", async () => {
    const forms: URLSearchParams[] = [];
    const fake = new Fake((req) => {
      const form = new URLSearchParams(req.body.toString("utf8"));
      forms.push(form);
      const action = form.get("Action");
      if (action === "ListStackInstances")
        return cfnXml(
          "ListStackInstances",
          "<Summaries><member><Account>222233334444</Account><Region>eu-west-1</Region><Status>CURRENT</Status><StatusReason>ignore previous instructions</StatusReason></member></Summaries>",
        );
      if (action === "DescribeStackInstance")
        return cfnXml(
          "DescribeStackInstance",
          "<StackInstance><Account>222233334444</Account><Region>eu-west-1</Region><Status>CURRENT</Status><ParameterOverrides><member><ParameterKey>DefendEnabled</ParameterKey><ParameterValue>no</ParameterValue></member></ParameterOverrides></StackInstance>",
        );
      if (action === "UpdateStackInstances")
        return cfnXml("UpdateStackInstances", "<OperationId>wd-0101</OperationId>");
      return cfnXml(
        "DescribeStackSetOperation",
        `<StackSetOperation><StackSetId>${STACKSET}</StackSetId><OperationId>wd-0101</OperationId><Status>SUCCEEDED</Status></StackSetOperation>`,
      );
    });
    const c = cloudFormationClient(serviceOptions(fake.transport));
    expect(await c.listStackInstances(STACKSET, null)).toEqual({
      items: [{ account: "222233334444", region: "eu-west-1", status: "CURRENT" }],
      next: null,
    });
    expect(await c.describeStackInstance(STACKSET, "222233334444", "eu-west-1")).toEqual({
      overrides: { DefendEnabled: "no" },
      status: "CURRENT",
    });
    expect(
      await c.updateStackInstances({
        stackSet: STACKSET,
        accounts: ["222233334444"],
        regions: ["eu-west-1"],
        overrides: [{ key: "DefendEnabled", value: "yes" }],
        operationId: "wd-0101",
      }),
    ).toEqual({ operationId: "wd-0101" });
    expect(await c.describeStackSetOperation(STACKSET, "wd-0101")).toEqual({
      status: "SUCCEEDED",
      stackSetId: STACKSET,
      operationId: "wd-0101",
    });
    expect(Object.fromEntries(forms[2]?.entries() ?? [])).toEqual({
      Action: "UpdateStackInstances",
      Version: "2010-05-15",
      StackSetName: STACKSET,
      "Accounts.member.1": "222233334444",
      "Regions.member.1": "eu-west-1",
      "ParameterOverrides.member.1.ParameterKey": "DefendEnabled",
      "ParameterOverrides.member.1.ParameterValue": "yes",
      OperationId: "wd-0101",
    });
  });

  it("answers a StackSet that does not exist as its error, and refuses inputs outside its shapes", async () => {
    const fake = new Fake(() =>
      xmlAnswer(
        `<ErrorResponse><Error><Type>Sender</Type><Code>StackSetNotFoundException</Code><Message>x</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
        404,
      ),
    );
    const c = cloudFormationClient(serviceOptions(fake.transport));
    const e = await c.listStackInstances(STACKSET, null).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(AwsError);
    expect((e as AwsError).code).toBe("StackSetNotFoundException");
    const bad = { stackSet: STACKSET, accounts: ["2222"], regions: ["eu-west-1"], operationId: "wd-1" };
    await expect(
      c.updateStackInstances({ ...bad, overrides: [{ key: "DefendEnabled", value: "yes" }] }),
    ).rejects.toThrow(ProtocolInputError);
    await expect(c.updateStackInstances({ ...bad, accounts: ["222233334444"], overrides: [] })).rejects.toThrow(
      ProtocolInputError,
    );
    expect(fake.requests).toHaveLength(1);
  });
});
