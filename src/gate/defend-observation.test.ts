import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { Stack } from "../awslite/svc/cloudformation.js";
import type { FunctionConfiguration } from "../awslite/svc/lambda.js";
import { observeDefendDeployment } from "./defend-observation.js";

const scope = { partition: "aws", account: "111122223333", region: "us-west-2", install: "abcd2345" };
const genesis = "a".repeat(64);
const authority = "wardensec-authority-111122223333-abcd2345-g01";
const created = new Date("2026-01-01T00:00:00Z");
const updated = new Date("2026-01-02T00:00:00Z");

function stack(name: string) {
  const parameters = {
    InstallId: scope.install,
    DefendEnabled: "yes",
    Release: "v0.1.0",
    HubRegion: scope.region,
    GlobalRegion: scope.region,
    HubAccountId: scope.account,
  };
  return {
    stackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/11111111-1111-4111-8111-111111111111`,
    stackName: name,
    stackStatus: "CREATE_COMPLETE",
    creationTime: created,
    lastUpdatedTime: null,
    changeSetId: null,
    roleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`,
    enableTerminationProtection: true,
    driftStatus: null,
    capabilities: [],
    parameters: Object.entries(parameters).map(([key, value]) => ({ key, value })),
    outputs: [],
    tags: [{ key: "wardensec:install", value: scope.install }],
  } satisfies Stack;
}

const resources = new Map([
  ["VerifierRole", "Wardensec-Defend-Verifier"],
  ["VerifierFunction", "wardensec-defend"],
  ["IntakeFunction", "wardensec-defend-intake"],
  ["PlanFunction", "wardensec-defend-plan"],
  ["OrdersFunction", "wardensec-defend-orders"],
  ["ActRole", "Wardensec-Defend-Act"],
  ["FenceWriterRole", "Wardensec-Defend-FenceWriter"],
  ["K8sRole", "Wardensec-Defend-K8s"],
  ["FenceWriterFunction", "wardensec-fence-writer"],
]);

function world(hosting: "ecs" | "eks") {
  const hub = stack("wardensec-hub");
  const defend = { ...stack("wardensec-defend"), lastUpdatedTime: updated };
  const member = stack("wardensec-member-defend");
  const stacks = new Map<string, Stack>([hub, defend, member].map((s) => [s.stackName, s]));
  const previousStackId = vi.fn(async (_name: string): Promise<string | null> => null);
  const describeStackResources = vi.fn((_id: string, logical: string) => {
    const physicalResourceId = resources.get(logical);
    return Promise.resolve(
      physicalResourceId === undefined
        ? []
        : [
            {
              logicalResourceId: logical,
              physicalResourceId,
              resourceType: logical.endsWith("Role") ? "AWS::IAM::Role" : "AWS::Lambda::Function",
              resourceStatus: "CREATE_COMPLETE",
            },
          ],
    );
  });
  const getFunctionConfiguration = vi.fn(
    async () =>
      ({
        functionName: "wardensec-defend",
        state: "Active",
        lastUpdateStatus: "Successful",
        runtime: "nodejs22.x",
        handler: "index.handler",
        codeSize: 1024,
        codeSha256: "fixture-digest",
        version: "$LATEST",
        lastModified: updated.toISOString(),
        timeout: 120,
        memorySize: 512,
        packageType: "Zip",
        architectures: ["arm64"],
        revisionId: null,
        kmsKeyArn: null,
        deadLetterTargetArn: null,
        layers: [],
        runtimeVersionArn: null,
        functionArn: `arn:aws:lambda:${scope.region}:${scope.account}:function:wardensec-defend`,
        role: `arn:aws:iam::${scope.account}:role/Wardensec-Defend-Verifier`,
        environment: {
          WD_INSTALL_ID: scope.install,
          WD_GENESIS_SHA256: genesis,
          WD_STATE_BUCKET: `wardensec-state-${scope.account}-${scope.install}`,
          WD_AUTHORITY_BUCKET: authority,
          WD_RELEASE: "v0.1.0",
          ...(hosting === "ecs" ? { WD_HOSTING: "ecs" } : {}),
        },
      }) satisfies FunctionConfiguration,
  );
  const observe = () =>
    observeDefendDeployment(
      {
        describeStacks: (name) => {
          const row = name === null ? undefined : stacks.get(name);
          return Promise.resolve({ items: row === undefined ? [] : [row], next: null });
        },
        describeStackResources,
      },
      { getFunctionConfiguration },
      scope,
      hosting,
      authority,
      genesis,
      previousStackId,
    );
  return { hub, defend, member, stacks, observe, describeStackResources, getFunctionConfiguration, previousStackId };
}

describe.each(["ecs", "eks"] as const)("Defend deployment on %s", (hosting) => {
  it("binds the dated confirmation to the exact stacks, resource IDs and live verifier", async () => {
    const w = world(hosting);
    expect(await w.observe()).toEqual({
      stacks: "confirmed",
      stack_ids: [w.hub.stackId, w.defend.stackId, w.member.stackId],
      since_ms: updated.getTime(),
      release: "v0.1.0",
    });
    expect(w.describeStackResources).toHaveBeenCalledWith(w.defend.stackId, "VerifierRole");
    expect(w.describeStackResources).toHaveBeenCalledWith(w.defend.stackId, "VerifierFunction");
    expect(w.describeStackResources).toHaveBeenCalledWith(w.member.stackId, "ActRole");
    const kubeReads = w.describeStackResources.mock.calls.filter(([, logical]) => logical === "K8sRole");
    expect(kubeReads).toEqual(hosting === "eks" ? [[w.member.stackId, "K8sRole"]] : []);
  });

  it("refuses a failed stack, a different install and a replaced stack with an existing execution record", async () => {
    const w = world(hosting);
    w.stacks.set(w.defend.stackName, { ...w.defend, stackStatus: "UPDATE_ROLLBACK_COMPLETE" });
    expect((await w.observe()).stacks).toBe("partial");
    w.stacks.set(w.defend.stackName, { ...w.defend, tags: [{ key: "wardensec:install", value: "qrst2345" }] });
    await expect(w.observe()).rejects.toThrow(/expected install/);
    w.stacks.set(w.defend.stackName, w.defend);
    w.previousStackId.mockResolvedValueOnce(null).mockResolvedValueOnce(`${w.defend.stackId.slice(0, -1)}2`);
    expect((await w.observe()).stacks).toBe("partial");
    expect(w.getFunctionConfiguration).not.toHaveBeenCalled();
  });

  it("will not confirm a role without its function, including a function deleted outside CloudFormation", async () => {
    const w = world(hosting);
    w.describeStackResources.mockResolvedValueOnce([]);
    expect((await w.observe()).stacks).toBe("partial");
    w.getFunctionConfiguration.mockRejectedValueOnce(
      new AwsError("lambda", "GetFunctionConfiguration", "not_found", 404, "ResourceNotFoundException", null),
    );
    expect((await w.observe()).stacks).toBe("partial");
  });
});
