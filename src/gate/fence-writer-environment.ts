// wardensec-member-defend.yaml's fence writer. Account and install IDs have fixed widths in this template.
const FENCE_POLICY_ARN = "arn:aws:iam::000000000000:policy/wardensec/Wardensec-Defend-Fence-aaaaaaaa";
const LAMBDA_ENVIRONMENT_LIMIT = 4096;

export function fenceWriterEnvironmentIssue(protectedPrincipals: string, member: boolean): string | null {
  const variables = {
    WD_INSTALL_ID: "aaaaaaaa",
    WD_FENCE_POLICY_ARN: FENCE_POLICY_ARN,
    ...(member ? { WD_FENCE_ENROLLED_ARN: FENCE_POLICY_ARN } : {}),
    WD_PROTECTED_PRINCIPALS: protectedPrincipals,
  };
  const bytes = Object.entries(variables).reduce((total, [key, value]) => total + Buffer.byteLength(key + value), 0);
  return bytes > LAMBDA_ENVIRONMENT_LIMIT
    ? `The protected principal list puts the Defend fence writer's Lambda environment at ${bytes.toLocaleString("en-US")} bytes (limit 4,096). Shorten the list before enabling Defend.`
    : null;
}
