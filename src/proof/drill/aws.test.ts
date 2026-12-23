import { GetRoleCommand, IAMClient, ListAccessKeysCommand, ListAttachedRolePoliciesCommand } from "@aws-sdk/client-iam";
import { mockClient } from "aws-sdk-client-mock";
import { expect, it, vi } from "vitest";
import { observeCreate } from "../../setup/__fixtures__/observe-update.js";
import { CREDS, REGION, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { awsRunPorts } from "./aws.js";
import { drillNames } from "./names.js";

const seen = vi.hoisted(() => [] as URLSearchParams[]);
vi.mock("../../awslite/svc/cloudformation.js", async (original) => {
  const cfn = await original<typeof import("../../awslite/svc/cloudformation.js")>();
  return {
    ...cfn,
    cloudFormationClient: (opts: Parameters<typeof cfn.cloudFormationClient>[0]) =>
      cfn.cloudFormationClient({
        ...opts,
        transport: (request) => {
          const body = new URLSearchParams(Buffer.from(request.body).toString("utf8"));
          seen.push(body);
          const arn = "arn:aws:cloudformation:" + REGION + ":" + "1".repeat(12);
          const change = arn + ":changeSet/" + body.get("ChangeSetName") + "/00000000-0000-4000-8000-000000000001";
          const stack = arn + ":stack/" + body.get("StackName") + "/00000000-0000-4000-8000-000000000001";
          return Promise.resolve(
            xmlAnswer(
              '<CreateChangeSetResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/">' +
                "<CreateChangeSetResult><Id>" +
                change +
                "</Id><StackId>" +
                stack +
                "</StackId></CreateChangeSetResult><ResponseMetadata><RequestId>fixture</RequestId></ResponseMetadata></CreateChangeSetResponse>",
            ),
          );
        },
      }),
  };
});

it("the proof drill submits only an initial CREATE through CloudFormation", async () => {
  vi.stubEnv("AWS_PROFILE", undefined);
  vi.stubEnv("AWS_ACCESS_KEY_ID", CREDS.accessKeyId);
  vi.stubEnv("AWS_SECRET_ACCESS_KEY", CREDS.secretAccessKey);
  vi.stubEnv("AWS_SESSION_TOKEN", CREDS.sessionToken);
  try {
    const names = drillNames("zz11yy22", { region: REGION, account: "1".repeat(12), partition: "aws" });
    const { stack } = awsRunPorts({ region: REGION, names });
    await stack.createChangeSet(names.stack, "{}", names.stack + "-create");
    expect(seen).toHaveLength(1);
    expect(seen[0]?.get("Action")).toBe("CreateChangeSet");
    observeCreate("Proof drill outside installation", seen[0]);
  } finally {
    vi.unstubAllEnvs();
  }
});

it.each(["NoSuchEntity", "NoSuchEntityException"])(
  "reads %s as already removed, and no other refusal",
  async (name) => {
    const iam = mockClient(IAMClient);
    try {
      const names = drillNames("zz11yy22", { region: REGION, account: "1".repeat(12), partition: "aws" });
      const { observer } = awsRunPorts({ region: REGION, names, env: {} });
      iam.on(ListAccessKeysCommand).rejects({ name });
      iam.on(ListAttachedRolePoliciesCommand).rejects({ name });
      expect(await observer.keys("drill-user")).toBe("gone");
      expect(await observer.policies("role", "drill-role")).toBe("gone");
      iam.on(ListAttachedRolePoliciesCommand).resolves({ AttachedPolicies: [] });
      iam.on(GetRoleCommand).rejects({ name });
      expect(await observer.policies("role", "drill-role")).toBe("gone");
      iam.on(ListAccessKeysCommand).rejects({ name: "AccessDenied" });
      await expect(observer.keys("drill-user")).rejects.toThrow("AccessDenied");
    } finally {
      iam.restore();
    }
  },
);
