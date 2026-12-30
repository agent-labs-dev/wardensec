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

/** The ProtectedPrincipals list wardensec-member-defend.yaml accepts (src/install/values.ts). */
export const MAX_PROTECTED = 64;

/** The shortest ARN IAM gives a role or user: what an identity known only by its unique id takes at the least. */
const SHORTEST_ARN = "arn:aws:iam::000000000000:role/x";

/** The signed identities a protected list is built from, in the order they are kept. */
export interface ProtectedIdentities {
  readonly named: readonly { readonly arn: string; readonly unique_id: string }[];
  /** Unique ids, or ARNs. */
  readonly ids: readonly string[];
}

/**
 * The identities the fence writer's list has no room for, named by unique id (or ARN); empty when all fit. An identity
 * signed by unique id alone counts at the ARN `read` holds for it, else at the shortest one it could have: a list named
 * here never fits, and one that passes without a reading can still be too long once the install service resolves it.
 */
export function protectedWithoutRoom(
  list: ProtectedIdentities,
  member: boolean,
  read: ReadonlyMap<string, string> = new Map(),
): readonly string[] {
  const arnOf = new Map([...read, ...list.named.map(({ arn, unique_id }) => [unique_id, arn] as const)]);
  const kept = new Map<string, string>();
  const over: string[] = [];
  for (const [name, arn] of [
    ...list.named.map(({ arn, unique_id }) => [unique_id, arn] as const),
    ...list.ids.map((id) => [id, id.startsWith("arn:") ? id : (arnOf.get(id) ?? null)] as const),
  ]) {
    const key = arn ?? name;
    if (kept.has(key)) continue;
    const next = [...kept.values(), arn ?? SHORTEST_ARN];
    if (next.length > MAX_PROTECTED || fenceWriterEnvironmentIssue(next.join(","), member) !== null) over.push(name);
    else kept.set(key, arn ?? SHORTEST_ARN);
  }
  return over;
}
