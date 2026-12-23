import { AwsError } from "../../../awslite/http.js";
import { type QueryInput, queryClient } from "../../../awslite/query.js";
import { req, str, struct } from "../../../awslite/shape.js";
import type { Credentials } from "../../../awslite/sigv4.js";
import { cloudFormationClient } from "../../../awslite/svc/cloudformation.js";
import type { HeadWorld } from "../../../gate/__fixtures__/head-world.js";
import { ACCOUNT } from "../../../gate/__fixtures__/head-world.js";
import { WindowWorld } from "../../../install/__fixtures__/deploy-window.js";
import { AwsCallError, type AwsCaller } from "../../../install/aws-call.js";
import { parseTemplateStrict } from "../../../release/canon.js";
import type { BootstrapEstate } from "../../../testing/__fixtures__/fake-estate.js";

const APPROVED_SETUP: Credentials = {
  accessKeyId: "ASIAAPPROVEDSETUP001",
  secretAccessKey: "setup-only-test-fixture",
  sessionToken: "setup-only-test-session",
};

const pairs = (object: Readonly<Record<string, string>>, key: string, value: string) =>
  Object.entries(object).map(([name, content]) => ({ [key]: name, [value]: content }));

export function approvedEstate(
  estate: BootstrapEstate,
  region: string,
  declarations: ReadonlyMap<string, string | null>,
) {
  const world: HeadWorld = estate.world;
  const config = { region, credentials: () => APPROVED_SETUP, transport: world.transport };
  const cfn = cloudFormationClient(config);
  const query = queryClient({
    ...config,
    endpoint: { host: `cloudformation.${region}.amazonaws.com`, signingRegion: region, signingName: "cloudformation" },
    flavor: "query",
    version: "2010-05-15",
  });
  const find = (name: unknown) =>
    world.stacks.get(String(name)) ?? [...world.stacks.values()].find(({ id }) => id === name);
  const reads: AwsCaller = {
    async call(service, action, input, schema) {
      if (service !== "cloudformation") throw new Error(`unexpected test read ${service}:${action}`);
      switch (action) {
        case "GetTemplateSummary":
          return schema.parse({
            Parameters: [...declarations].map(([ParameterKey, value]) => ({
              ParameterKey,
              ...(value === null ? {} : { DefaultValue: value }),
            })),
          });
        case "DescribeStacks": {
          const stack = find(input.StackName);
          if (!stack) throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
          return schema.parse({
            Stacks: [
              {
                StackId: stack.id,
                StackName: stack.id.split("/")[1],
                StackStatus: stack.status,
                Parameters: pairs(stack.params, "ParameterKey", "ParameterValue"),
                Outputs: pairs(stack.outputs, "OutputKey", "OutputValue"),
              },
            ],
          });
        }
        case "DescribeStackEvents":
          return schema.parse({ StackEvents: [] });
        case "DescribeStackResources": {
          const stack = find(input.StackName);
          const name = stack?.id.split("/")[1];
          const template = name ? world.rel.contents.get(`${name}.yaml`) : undefined;
          const json = template ? (parseTemplateStrict(template) as { Resources?: Record<string, unknown> }) : {};
          const LogicalResourceId = input.LogicalResourceId;
          const held =
            stack &&
            stack.status !== "REVIEW_IN_PROGRESS" &&
            typeof LogicalResourceId === "string" &&
            Object.hasOwn(json.Resources ?? {}, LogicalResourceId);
          return schema.parse({ StackResources: held ? [{ LogicalResourceId }] : [] });
        }
        case "DescribeChangeSet": {
          const out = await cfn.describeChangeSet(String(input.ChangeSetName), null);
          return schema.parse({
            Status: out.status,
            StatusReason: out.statusReason ?? undefined,
            ChangeSetId: out.changeSetId,
            Changes: out.changes.map((change) => ({
              Type: "Resource",
              ResourceChange: {
                Action: change.action,
                LogicalResourceId: change.logicalId,
                ResourceType: change.resourceType,
                Replacement: change.action === "Modify" ? (change.replacement ?? "False") : undefined,
                Scope: change.action === "Modify" ? ["Properties"] : [],
                Details: [],
              },
            })),
          });
        }
        default:
          throw new AwsCallError(
            service,
            action,
            "AccessDenied",
            403,
            "The standing installer cannot write the stack.",
          );
      }
    },
  };
  const writes: AwsCaller = {
    async call(service, action, input, schema) {
      try {
        switch (action) {
          case "CreateChangeSet": {
            const answer = await query.call(
              "CreateChangeSet",
              input as QueryInput,
              struct({ Id: req(str()), StackId: req(str()) }),
            );
            return schema.parse(answer.value);
          }
          case "ExecuteChangeSet":
            await cfn.executeChangeSet(
              String(input.ChangeSetName),
              String(input.ClientRequestToken),
              String(input.StackName),
            );
            return schema.parse({});
          case "DeleteChangeSet":
            await cfn.deleteChangeSet(String(input.ChangeSetName), String(input.StackName));
            return schema.parse({});
          case "GetStackPolicy":
            return schema.parse({ StackPolicyBody: world.stackPolicies.get(String(input.StackName)) });
          case "SetStackPolicy":
            world.stackPolicies.set(String(input.StackName), String(input.StackPolicyBody));
            return schema.parse({});
          case "UpdateTerminationProtection":
            if (!find(input.StackName)) throw new Error("stack missing");
            expectProtection(input);
            return schema.parse({});
          default:
            throw new Error(`unexpected test write ${service}:${action}`);
        }
      } catch (error) {
        if (error instanceof AwsError) throw new AwsCallError(service, action, error.code, error.status);
        if (error instanceof Error && error.message.startsWith("the fixture lost"))
          throw new AwsCallError(service, action, "Timeout", null);
        throw error;
      }
    },
  };
  const window = new WindowWorld(ACCOUNT).port();
  return {
    reads,
    cfn,
    door: {
      aws: writes,
      window: {
        ...window,
        async stackOperation(ref: Parameters<typeof window.stackOperation>[0]) {
          const events = await cfn.describeStackEvents(ref.exact?.stackId ?? ref.stack, null);
          const newest = events.items[0];
          if (ref.exact && newest?.stackId !== ref.exact.stackId) return null;
          return newest?.clientRequestToken ?? null;
        },
      },
    },
  };
}

function expectProtection(input: Readonly<Record<string, unknown>>) {
  if (input.EnableTerminationProtection !== true) throw new Error("setup removed termination protection");
}
