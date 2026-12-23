import { createHash } from "node:crypto";
import { RELEASE_STACK } from "./contract.js";

export const EKS_CREATE_RECEIPT = "wardensec EKS A02 v1 ";

/** The AWS ExecuteChangeSet audit request records this commitment, and CloudFormation uses it on the CREATE events. */
export function eksCreateExecutionToken(input: {
  readonly stackId: string;
  readonly changeSetId: string;
  readonly baseId: string;
  readonly release: string;
  readonly template: string;
  readonly role: string | undefined;
  readonly parameters: Readonly<Record<string, string>>;
}): string {
  const claims = [
    input.stackId,
    input.changeSetId,
    input.baseId,
    input.release,
    input.template,
    input.role ?? null,
    Object.entries(input.parameters).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  ];
  return `wardensec-eks-create-${createHash("sha256").update(JSON.stringify(claims)).digest("hex")}`;
}

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

export function bootstrapChangeSetName(releaseSha256: string, stack: string, ecs?: true): string {
  const prefix = ecs === true ? "wd-ecs-foundation" : "wd-bootstrap";
  return `${prefix}-${sha256(`${releaseSha256}\n${stack}`).slice(0, 16)}`;
}

export function bootstrapCreateToken(
  name: string,
  parameters: Readonly<Record<string, string>>,
  role?: string,
): string {
  return `${name}-${sha256(
    [
      role ?? "",
      ...Object.keys(parameters)
        .sort()
        .map((k) => `${k}=${parameters[k] ?? ""}`),
    ].join("\n"),
  ).slice(0, 12)}`;
}

/**
 * The change set name of A02's updates to the release store under this release (the seal, and bringing it to the base's
 * values): attempt 1 bare, every later one `-<n>`, the attempt after the stack's own (an executed change set's name
 * stays taken on its stack).
 */
export function bootstrapSealName(releaseSha256: string, attempt = 1): string {
  const name = `wd-bootstrap-seal-${sha256(`${releaseSha256}\n${RELEASE_STACK}`).slice(0, 16)}`;
  return attempt === 1 ? name : `${name}-${attempt}`;
}

/** Which of this release's release-store updates a change set name is; null when it is none of them. */
export function sealAttemptOf(releaseSha256: string, name: string | null): number | null {
  if (name === null) return null;
  const bare = bootstrapSealName(releaseSha256);
  if (name === bare) return 1;
  const m = new RegExp(`^${bare}-([0-9]{1,3})$`).exec(name);
  const n = m === null ? 0 : Number(m[1]);
  return n >= 2 ? n : null;
}
