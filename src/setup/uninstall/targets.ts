import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { canon } from "../../authority/kernel/canon.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import {
  type RemovalScope,
  type RemovalTargets,
  readRemovalTargets,
  removalToken,
  UNINSTALL_STACKS,
  withRemovalStacks,
} from "../../install/removal-target.js";
import type { NamesIo } from "./names.js";
import type { ReviewDeletionAudit } from "./review-removal.js";

export { UNINSTALL_STACKS };

/**
 * Whether a completion receipt is this approval's: the same install, account, Region, partition, stack id and removal
 * token, and no other field. The deploy role's generation says which role asked, not which stack is gone, and a removal
 * resumed after wardensec-hub was deleted wrote receipts without it, so it alone may be absent.
 */
function sameReceipt(stored: unknown, expected: { scope: RemovalScope; id: string; token: string }): boolean {
  const { deployRoleSuffix: _generation, ...scope } = expected.scope;
  return [expected.scope, scope].some((known) => canon(stored) === canon({ ...expected, scope: known }));
}

/** This file is an immutable approval snapshot. A restart can only reuse it. */
export function targetsJournal(io: NamesIo, dir: string, scope: RemovalScope, mode: "signed" | "stopped" = "signed") {
  const parent = join(dir, scope.install);
  const prefix = mode === "stopped" ? "uninstall-stopped" : "uninstall";
  const path = join(parent, `${prefix}-targets`);
  const decode = (text: string) => {
    const snapshot = JSON.parse(text) as { scope?: RemovalScope; targets?: RemovalTargets };
    if (
      snapshot.scope?.install !== scope.install ||
      snapshot.scope?.account !== scope.account ||
      snapshot.scope?.region !== scope.region ||
      snapshot.scope?.partition !== scope.partition
    )
      throw new Error("uninstall journal scope changed");
    const targets = readRemovalTargets(
      JSON.stringify(snapshot.targets),
      scope,
      withRemovalStacks(UNINSTALL_STACKS, snapshot.targets),
    );
    if (targets === null) throw new Error("uninstall stack journal is malformed");
    return targets;
  };
  const read = (): RemovalTargets | null => {
    const text = io.read(path);
    return text === null ? null : decode(text);
  };
  /** The scope the snapshot was approved under, with its deploy-role generation; null when there is no snapshot. */
  const recordedScope = (): RemovalScope | null => {
    const text = io.read(path);
    if (text === null) return null;
    decode(text);
    const stored = (JSON.parse(text) as { scope: RemovalScope }).scope;
    return { ...scope, ...(stored.deployRoleSuffix === "V2" ? { deployRoleSuffix: "V2" as const } : {}) };
  };
  const approve = (targets: RemovalTargets) => {
    const text = JSON.stringify({ scope, targets });
    decode(text);
    const old = read();
    if (old === null) {
      if (io.writeNew === undefined) throw new Error("uninstall journal cannot write an exclusive snapshot");
      io.mkdir(parent);
      io.writeNew(path, text);
    } else if (
      withRemovalStacks(UNINSTALL_STACKS, { ...old, ...targets }).some((name) => old[name] !== targets[name])
    ) {
      throw new Error("uninstall stack approvals changed");
    }
  };
  const receipt = (name: string, id: string) => {
    if (read()?.[name] !== id) throw new Error("stack removal was not approved");
    const token = removalToken(id, scope.install);
    return { path: join(parent, `${prefix}-complete-${name}`), fields: { scope, id, token } };
  };
  const completed = (name: string, id: string): boolean => {
    const expected = receipt(name, id);
    const value = io.read(expected.path);
    if (value === null) return false;
    const stored = parseStrict(value);
    if (!stored.ok || !sameReceipt(stored.value, expected.fields))
      throw new Error("stack completion receipt does not match the approval");
    return true;
  };
  const record = (name: string, id: string) => {
    const expected = receipt(name, id);
    if (completed(name, id)) return;
    if (io.writeNew === undefined) throw new Error("the stack completion receipt could not be written");
    try {
      io.writeNew(expected.path, JSON.stringify(expected.fields));
    } catch (e) {
      if (!completed(name, id)) throw e;
    }
  };
  const submitPath = (name: string, id: string, token: string) => {
    if (read()?.[name] !== id || !/^wardensec-remove-[0-9a-f]{24}$/.test(token))
      throw new Error("unapproved stack submission");
    return join(parent, `${prefix}-submit-${token}`);
  };
  const submitted = (name: string, id: string, token: string) => io.read(submitPath(name, id, token)) === id;
  const submit = (name: string, id: string, token: string) => {
    const path = submitPath(name, id, token);
    if (submitted(name, id, token)) return;
    if (!io.writeNew) throw new Error("cannot record stack submission");
    try {
      io.writeNew(path, id);
    } catch (error) {
      if (!submitted(name, id, token)) throw error;
    }
  };
  const activeAttempt = (name: string, id: string, next?: string) => {
    if (mode !== "stopped" || read()?.[name] !== id) throw new Error("unapproved stopped stack deletion");
    const current = join(parent, `${prefix}-attempt-${name}`);
    if (next !== undefined) {
      submit(name, id, next);
      const temporary = `${current}.${randomUUID()}.tmp`;
      io.write(temporary, next);
      io.rename(temporary, current);
    }
    const token = io.read(current);
    if (token === null) return removalToken(id, scope.install);
    if (!submitted(name, id, token)) throw new Error("stopped stack attempt was not recorded");
    return token;
  };
  const reviewFaultPath = (name: string, id: string) => `${receipt(name, id).path}-review-fault`;
  const reviewFault = (name: string, id: string) => {
    const detail = io.read(reviewFaultPath(name, id));
    if (detail !== null && !/^[ -~]+$/.test(detail)) throw new Error("the review deletion outcome is invalid");
    return detail;
  };
  const recordReviewAudit = (name: string, id: string, audit: ReviewDeletionAudit) => {
    const path = audit.touched ? reviewFaultPath(name, id) : `${receipt(name, id).path}-review-observation`;
    if (io.read(path) !== null) return;
    if (!io.writeNew) throw new Error("the review deletion outcome could not be recorded");
    io.writeNew(path, audit.detail);
  };
  return {
    read,
    recordedScope,
    approve,
    completed,
    record,
    submit,
    submitted,
    activeAttempt,
    reviewFault,
    recordReviewAudit,
  };
}
