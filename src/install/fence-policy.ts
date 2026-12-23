import { FENCE_POLICY_PATH } from "../verifier/actions/fence.js";

export { FENCE_POLICY_KIND, FENCE_POLICY_LOGICAL_ID, FENCE_POLICY_NAME } from "../verifier/actions/fence.js";

export function fenceArn(scope: {
  readonly partition?: string;
  readonly account: string;
  readonly install: string;
}): string {
  return `arn:${scope.partition ?? "aws"}:iam::${scope.account}:policy/${FENCE_POLICY_PATH}-${scope.install}`;
}
