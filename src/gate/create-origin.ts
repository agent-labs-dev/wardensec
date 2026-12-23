import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";

/**
 * An exact review shell belongs to the first CREATE change-set operation CloudFormation attributes.
 *
 * DescribeEvents splits one operation across its events, as AWS answers it (src/gate/create-origin.test.ts holds a
 * recorded answer): the STACK_EVENT lines name the operation's type and carry no client request token, and the PROGRESS
 * lines carry the token and no type. They are joined by OperationId. An event outside the stack, with no operation or
 * no time, an operation that names two types or none, or any operation that is not a change-set creation attributes
 * nothing, and neither do two first operations at one instant or a first operation with other than one token.
 */
export async function firstChangeSetToken(cfn: Pick<CloudFormationClient, "describeStackOperations">, id: string) {
  const events = await collectPages((next) => cfn.describeStackOperations(id, next), { maxPages: 10, maxItems: 1000 });
  const operations = new Map<string, { at: number; type: string | null; tokens: Set<string> }>();
  for (const event of events) {
    if (event.stackId !== id || !event.operationId || event.time === null) return null;
    const at = event.time.getTime();
    const op = operations.get(event.operationId) ?? { at, type: null, tokens: new Set<string>() };
    if (event.operationType !== null) {
      if (op.type !== null && op.type !== event.operationType) return null;
      op.type = event.operationType;
    }
    op.at = Math.min(op.at, at);
    if (event.clientRequestToken !== null) op.tokens.add(event.clientRequestToken);
    operations.set(event.operationId, op);
  }
  for (const op of operations.values()) if (op.type !== "CREATE_CHANGESET") return null;
  const [first, next] = [...operations.values()].sort((a, b) => a.at - b.at);
  return first !== undefined && first.at !== next?.at && first.tokens.size === 1
    ? ([...first.tokens][0] ?? null)
    : null;
}

/** An ARN-filtered operation read binds the request token to the exact proposal. */
export async function observedProposal(
  cfn: Pick<CloudFormationClient, "describeStackOperations">,
  stackId: string,
  proposalArn: string,
  token: string,
  started: number,
): Promise<boolean> {
  if (!Number.isFinite(started)) return false;
  const events = await collectPages((cursor) => cfn.describeStackOperations(stackId, cursor, proposalArn), {
    maxPages: 10,
    maxItems: 1000,
  });
  const requests = new Map<string, { types: Set<string>; tokens: Set<string> }>();
  for (const event of events) {
    if (event.stackId !== stackId || !event.operationId || !event.time) return false;
    if (event.time.getTime() < started) continue;
    const operation = requests.get(event.operationId) ?? { types: new Set<string>(), tokens: new Set<string>() };
    if (event.operationType !== null) operation.types.add(event.operationType);
    if (event.clientRequestToken !== null) operation.tokens.add(event.clientRequestToken);
    requests.set(event.operationId, operation);
  }
  const matching = [...requests.values()].filter(({ tokens }) => tokens.has(token));
  return (
    matching.length === 1 &&
    matching[0]?.types.size === 1 &&
    matching[0].types.has("CREATE_CHANGESET") &&
    matching[0].tokens.size === 1
  );
}
