import { AwsError, type Transport } from "../awslite/http.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";

/** The deployed head can read stack evidence. The independent applier owns every deployment mutation. */
export function readOnlyCloudFormation(
  client: CloudFormationClient,
  rollback: (stack: string) => Promise<void>,
): CloudFormationClient {
  const refuse = (operation: string) => () =>
    Promise.reject(new AwsError("cloudformation", operation, "client", 403, "MutationRequiresApplier", null));
  return {
    ...client,
    createChangeSet: refuse("CreateChangeSet"),
    executeChangeSet: refuse("ExecuteChangeSet"),
    deleteChangeSet: refuse("DeleteChangeSet"),
    continueUpdateRollback: rollback,
    setPermissiveStackPolicy: refuse("SetStackPolicy"),
    updateStackInstances: refuse("UpdateStackInstances"),
  };
}

const STACK_READ_ACTIONS = new Set([
  "DescribeChangeSet",
  "DescribeEvents",
  "DescribeStackEvents",
  "DescribeStackInstance",
  "DescribeStackResources",
  "DescribeStackSet",
  "DescribeStackSetOperation",
  "DescribeStacks",
  "GetTemplate",
  "ListChangeSets",
  "ListStackInstances",
  "ListStackResources",
  "ListStacks",
]);

/** The head's actual AWS transport admits only CloudFormation evidence reads. */
export function stackEvidenceTransport(send: Transport): Transport {
  return (request) => {
    if (/^cloudformation[.]/.test(request.host)) {
      const actions = new URLSearchParams(request.body.toString("utf8")).getAll("Action");
      const action = actions[0] ?? "";
      if (
        request.method !== "POST" ||
        request.queryString !== "" ||
        actions.length !== 1 ||
        !STACK_READ_ACTIONS.has(action)
      )
        return Promise.reject(
          new AwsError("cloudformation", "Request", "client", 403, "MutationRequiresApplier", null),
        );
    }
    return send(request);
  };
}
