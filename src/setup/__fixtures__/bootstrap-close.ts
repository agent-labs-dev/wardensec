import { createRequire } from "node:module";
import { expect } from "vitest";
import { ACCOUNT, REGION } from "../../gate/__fixtures__/head-world.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { AwsCallError, runtimeAwsCaller } from "../../install/aws-call.js";
import { sdkConfig, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import {
  closeCaptureResponse,
  closeResourceXml,
  type closeScenarios,
} from "../../testing/__fixtures__/bootstrap-close-rows.js";
import type { BootstrapEstate } from "../../testing/__fixtures__/fake-estate.js";
import type { closeBootstrap } from "../a11.js";
import { sdkLoader } from "./sdk.js";
export function approvedBootstrapClose(
  e: BootstrapEstate,
  current = true,
  scenario: (typeof closeScenarios)[number] = "tag only",
  window = new WindowWorld(ACCOUNT),
): Pick<Parameters<typeof closeBootstrap>[0], "aws" | "initial"> {
  const url = "https://protected.example.test/templates/gate?versionId=approved-version";
  const { aws: installer } = e;
  let deleted = false;
  const capture = (changeSetId: unknown, includePropertyValues: unknown) => {
    expect(includePropertyValues).toBe(true);
    const parameters = Object.entries({ ...e.world.live("gate"), GateBootstrap: "no" }).map(
      ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
    );
    return closeCaptureResponse(scenario, { ChangeSetId: changeSetId }, parameters);
  };
  const sdkBoundary = sdkLoader({
    "cloudformation:DescribeChangeSet": (input) => {
      if (deleted) throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
      const bytes = Buffer.from(JSON.stringify(capture(input.ChangeSetName, input.IncludePropertyValues)));
      return JSON.parse(bytes.toString("utf8"));
    },
  }).loader;
  // The setup SDK is installed separately from the root test dependencies. An installed setup tree can exercise
  // its real Query deserializer in this same matrix. The JSON capture is the SDK output boundary in root-only tests.
  const setupManifest = process.env.WD_BOOTSTRAP_CLOSE_SETUP_MANIFEST;
  const describe = runtimeAwsCaller({
    region: REGION,
    allow: [["cloudformation", "DescribeChangeSet"]],
    loader: setupManifest
      ? (pkg) => {
          const sdk = createRequire(setupManifest)(pkg) as {
            CloudFormationClient: new (options: object) => object;
            DescribeChangeSetCommand: unknown;
          };
          return Promise.resolve({
            ...sdk,
            CloudFormationClient: class extends sdk.CloudFormationClient {
              constructor(options: object) {
                super({
                  ...options,
                  ...sdkConfig(),
                  requestHandler: {
                    handle: (request: Parameters<ReturnType<typeof sdkConfig>["requestHandler"]["handle"]>[0]) => {
                      if (deleted) {
                        return sdkConfig(
                          xmlAnswer(
                            "<ErrorResponse><Error><Code>ChangeSetNotFound</Code><Message>Change set was deleted</Message></Error></ErrorResponse>",
                            404,
                          ),
                        ).requestHandler.handle(request);
                      }
                      if (typeof request.body !== "string") throw new Error("expected a CloudFormation Query body");
                      const query = new URLSearchParams(request.body);
                      expect(query.get("Action")).toBe("DescribeChangeSet");
                      const data = capture(query.get("ChangeSetName"), query.get("IncludePropertyValues") === "true");
                      const xml = Object.entries(data)
                        .map(([key, value]) => closeResourceXml(key, value))
                        .join("");
                      return sdkConfig(
                        xmlAnswer(
                          `<DescribeChangeSetResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><DescribeChangeSetResult>${xml}</DescribeChangeSetResult></DescribeChangeSetResponse>`,
                        ),
                      ).requestHandler.handle(request);
                    },
                  },
                });
              }
            },
          });
        }
      : sdkBoundary,
  });
  return {
    aws: {
      call: (service, action, input, output, opts) =>
        action === "DescribeChangeSet"
          ? describe.call(service, action, input, output, opts)
          : installer.call(service, action, input, output, opts),
    },
    initial: {
      region: REGION,
      url,
      verifyInputs: () => Promise.resolve({ stackId: "gate-id" }),
      issue: (name) =>
        Promise.resolve(
          !current
            ? null
            : {
                window: window.port(),
                residual: "approved setup session",
                createChangeSet: (input) => {
                  expect(input.TemplateURL).toBe(url);
                  expect(input.Parameters).toContainEqual({ ParameterKey: "GateBootstrap", ParameterValue: "no" });
                  return Promise.resolve({ id: name, stackId: "gate-id" });
                },
                executeChangeSet: () => {
                  e.world.live("gate").GateBootstrap = "no";
                  return Promise.resolve();
                },
                deleteChangeSet: () => {
                  deleted = true;
                  return Promise.resolve();
                },
              },
        ),
    },
  };
}

export function bootstrapRoleClose() {
  const closed = (open: boolean) =>
    JSON.stringify({
      Properties: {
        RoleName: "Wardensec-Gate",
        PermissionsBoundary: `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Boundary-Gate`,
        AssumeRolePolicyDocument: {
          Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }],
        },
        Tags: [{ Key: "wardensec:gate-bootstrap", Value: open ? "yes" : "no" }],
        Policies: [
          {
            PolicyName: "gate",
            PolicyDocument: {
              Version: "2012-10-17",
              Statement: [
                { Effect: "Allow", Action: "iam:GetRole", Resource: "*" },
                ...(open
                  ? ["RecoverBuckets", "RecoverFailedCreateNames", "RecoverFailedCreateStack"].map((Sid) => ({
                      Sid,
                      Effect: "Allow",
                      Action: "cloudformation:DescribeStacks",
                      Resource: "*",
                    }))
                  : []),
              ],
            },
          },
        ],
      },
    });
  return {
    action: "Modify",
    id: "GateRole",
    type: "AWS::IAM::Role",
    replacement: "False",
    before: closed(true),
    after: closed(false),
  };
}
