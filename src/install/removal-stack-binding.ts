import { type RemovalStack, removalStackDigest } from "../authority/kernel/kinds/removal-stacks.js";
import { STACK_NAMES } from "./contract.js";
import { memberAuditRegion } from "./regional-audit.js";
import {
  isDefendClusterStack,
  RETIRE_STACK_ORDER,
  type RemovalScope,
  type RemovalTargets,
  readRemovalTargets,
  removalRegion,
  UNINSTALL_STACKS,
  withRemovalStacks,
} from "./removal-target.js";

export const REMOVAL_STACK_MISMATCH = "RETIRE_STACK_DIGEST_MISMATCH";

export class RemovalStackMismatch extends Error {
  constructor(difference: string) {
    super(`${difference}, so run \`warden uninstall --wait\` to preview again.`);
  }
}

/** Bind the provider's root event to the full inventory and window that the verified fold authorized. */
export function removalRunRef(ref: string, digest: string, from: number, until: number): string {
  return JSON.stringify(["wardensec/removal-run", 1, ref, digest, from, until]);
}

export function signedRunRef(
  record:
    | { body_sha256: string; stack_digest?: string; from_ms: number | null; until_ms: number | null }
    | null
    | undefined,
): string {
  if (!record?.stack_digest || record.from_ms == null || record.until_ms == null)
    throw new RemovalStackMismatch("The signed removal has no bound stack inventory and window");
  return removalRunRef(record.body_sha256, record.stack_digest, record.from_ms, record.until_ms);
}

export function stackPhase(name: string): RemovalStack[2] {
  return (RETIRE_STACK_ORDER.includes(name) && name !== STACK_NAMES.runtime) ||
    memberAuditRegion(name) !== null ||
    isDefendClusterStack(name)
    ? "gate"
    : "administrator";
}

export function stackRows(targets: RemovalTargets, home: string): RemovalStack[] {
  return Object.keys(targets)
    .sort()
    .map((name) => [name, removalRegion(name, home, targets[name]), stackPhase(name), targets[name] ?? null]);
}

export function stackBindingLine(rows: readonly RemovalStack[], digest: string): string {
  return `${rows.filter((row) => row[3] !== null).length} stacks · SHA-256 ${digest.slice(0, 12)}.`;
}

export function signedStackTargets(
  approval: { stack_targets?: readonly RemovalStack[] | undefined; stack_digest?: string },
  scope: RemovalScope,
): RemovalTargets {
  if (approval.stack_targets === undefined) throw new RemovalStackMismatch("The signature has no stack inventory");
  if (removalStackDigest(approval.stack_targets) !== approval.stack_digest)
    throw new RemovalStackMismatch("The signed stack rows differ from their digest");
  const raw = Object.fromEntries(approval.stack_targets.map(([name, , , id]) => [name, id]));
  const targets = readRemovalTargets(JSON.stringify(raw), scope, withRemovalStacks(UNINSTALL_STACKS, raw));
  if (targets === null || removalStackDigest(stackRows(targets, scope.region)) !== approval.stack_digest)
    throw new RemovalStackMismatch("The signed stack scope, Region or removal step differs from this install");
  return targets;
}

export async function verifyStackBinding(
  approved: RemovalTargets,
  live: RemovalTargets,
  scope: RemovalScope,
  digest: string | undefined,
  removed: (name: string, id: string) => Promise<boolean>,
): Promise<void> {
  const reconciled = { ...live };
  for (const name of Object.keys({ ...approved, ...live }).sort()) {
    const expected = approved[name];
    const actual = live[name];
    if (expected === actual) continue;
    if (expected === undefined || (expected === null && actual != null))
      throw new RemovalStackMismatch(`${name} is extra in ${removalRegion(name, scope.region, expected ?? actual)}`);
    if (actual === undefined)
      throw new RemovalStackMismatch(
        `${name} in ${removalRegion(name, scope.region, expected ?? actual)} is outside the live Regional scope`,
      );
    if (actual === null && expected != null && (await removed(name, expected))) {
      reconciled[name] = expected;
      continue;
    }
    throw new RemovalStackMismatch(
      actual === null
        ? `${name} is missing in ${removalRegion(name, scope.region, expected ?? actual)}`
        : `${name} has a different stack ID in ${removalRegion(name, scope.region, expected ?? actual)}`,
    );
  }
  if (removalStackDigest(stackRows(reconciled, scope.region)) !== digest)
    throw new RemovalStackMismatch("The live stack digest differs from the signed digest");
}
