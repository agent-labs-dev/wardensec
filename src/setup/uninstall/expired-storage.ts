import { createHash } from "node:crypto";
import type { AwsCaller } from "../../install/aws-call.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { reportStoppedStorage } from "../../install/retained.js";
import type { Version } from "../../install/version-delete.js";
import { readUninstallApproval } from "./execute.js";
import { stoppedStorageReads } from "./leftovers.js";
import type { NamesIo } from "./names.js";

// After a signed removal, the state and signed-records buckets stay under Object Lock. Once every version in both is
// past its retention date, the administrator's uninstall offers exactly those versions and deletes them, and then the
// empty buckets, only after the person types the install id again. It reuses the stopped removal's expiry cleanup.

const SHOWN = 50;
const printable = (s: string): string => s.replace(/[^ -~]/g, "?").slice(0, 300);

export const versionsDigest = (versions: readonly Version[]): string =>
  createHash("sha256")
    .update(JSON.stringify(versions.map((v) => [v.Key, v.VersionId])))
    .digest("hex");

export function expiredStorageList(ready: readonly { name: string; versions: readonly Version[] }[]): string[] {
  const lines = [
    "Every version in these buckets is past its retention date. Uninstall can delete exactly these versions, then the empty buckets:",
  ];
  for (const { name, versions } of ready) {
    lines.push(
      `  ${printable(name)}: ${versions.length} ${versions.length === 1 ? "version" : "versions"} (SHA-256 ${versionsDigest(versions)})`,
    );
    for (const v of versions.slice(0, SHOWN)) lines.push(`    ${printable(v.Key)} ${printable(v.VersionId)}`);
    if (versions.length > SHOWN) lines.push(`    and ${versions.length - SHOWN} more, bound by the digest above`);
  }
  lines.push("Nothing else is deleted. A version that appears after this list stops the removal.");
  return lines;
}

export async function removeExpiredSignedStorage(o: {
  readonly aws: AwsCaller;
  readonly scope: RemovalScope;
  readonly authority: string;
  readonly state: string | undefined;
  readonly io: Pick<NamesIo, "read" | "writeNew">;
  readonly dir: string;
  readonly now: number;
  readonly print: (lines: string[]) => void;
  readonly ask: (question: string) => Promise<string>;
}): Promise<"removed" | "kept" | "unread"> {
  const { scope } = o;
  const names = [o.authority, ...(o.state === undefined ? [] : [o.state])];
  const confirm = async (ready: readonly { name: string; versions: readonly Version[] }[]) => {
    o.print(expiredStorageList(ready));
    return readUninstallApproval(
      await o.ask(`To delete exactly these, type the install id: ${scope.install}`),
      scope.install,
    );
  };
  let r: Awaited<ReturnType<typeof reportStoppedStorage>>;
  try {
    r = await reportStoppedStorage(
      o.aws,
      scope,
      { authority: o.authority, ...(o.state === undefined ? {} : { state: o.state }) },
      o.io,
      o.dir,
      o.now,
      "initial",
      stoppedStorageReads(o.aws),
      { signed: true, confirm },
    );
  } catch {
    o.print([
      `The kept buckets ${names.join(" and ")} could not be bound to install ${scope.install}. Nothing was deleted.`,
    ]);
    return "unread";
  }
  o.print([...r.lines, ...r.failures]);
  if (o.state === undefined)
    o.print([
      "The removal's inventory names no state bucket, so none was offered. Check with warden footprint --after-uninstall.",
    ]);
  if (r.unread) return "unread";
  return o.state !== undefined && names.every((n) => r.gone.includes(n)) ? "removed" : "kept";
}
