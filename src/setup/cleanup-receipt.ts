import { createHash } from "node:crypto";
import { join } from "node:path";
import type { JournalIo } from "./journal.js";
import type { NamesIo } from "./names-io.js";

/** Only the final removal result seals the local journals. A preview or a deferred wait cannot seal them. */
export function cleanupReceipt(dir: string, io: Pick<NamesIo, "read">): string {
  const install = io.read(join(dir, "install-id"))?.trim();
  if (!install || !/^[a-z2-7]{8}$/.test(install)) throw new Error("Missing install id");
  const digest = createHash("sha256");
  for (const file of ["journal.ndjson", "uninstall-signed-receipts.ndjson", "uninstall-stopped-receipts.ndjson"]) {
    const text = io.read(file === "journal.ndjson" ? join(dir, file) : join(dir, install, file));
    digest.update(JSON.stringify([file, text]));
  }
  return `wardensec-removal-complete 1\ninstall ${install}\njournals ${digest.digest("hex")}\nend\n`;
}

// A setup invocation can remove the launcher's cleanup seal before the image runs.
// Keep a final uninstall log for this install so an unchanged journal can recover the seal.
function finalLog(dir: string, install: string) {
  const suffix = createHash("sha256").update(`removed:${install}`).digest("hex").slice(0, 24);
  return join(dir, `uninstall-${suffix}.log`);
}

export const REMOVED_INSTALL =
  "This data directory belongs to a removed Warden install. Move the entire estate directory to a private archive before starting setup again. Keep the CLI, trust directory and cached releases in place.";

/** Never rotate just the ID. The old admission, approval journal and adopted release
 * must stay together, including for cluster cleanup after removal. */
export function removedInstall(dir: string, io: Pick<JournalIo, "exists" | "read" | "claim">): boolean {
  const sealFile = join(dir, "removal-complete");
  if (io.exists(sealFile)) return true;
  const read = (path: string) => (io.exists(path) ? io.read(path) : null);
  const id = read(join(dir, "install-id"))?.trim();
  if (!id || !/^[a-z2-7]{8}$/.test(id)) return false;
  const recorded = read(finalLog(dir, id));
  if (recorded !== null) {
    if (recorded === cleanupReceipt(dir, { read })) io.claim?.(sealFile, recorded);
    return true;
  }
  // Older uninstalls also keep the original approved targets and per-stack receipts.
  return ["uninstall", "uninstall-stopped"].some((prefix) =>
    ["wardensec-base", "wardensec-release-foundation"].some((stack) =>
      io.exists(join(dir, id, `${prefix}-complete-${stack}`)),
    ),
  );
}

export function recordCleanup(d: { journalDir?: string; preview?: boolean; namesIo?: NamesIo }, io: NamesIo): void {
  if (!d.journalDir || d.preview) return;
  try {
    if (!io.writeNew) throw new Error("Cannot create receipt");
    const seal = cleanupReceipt(d.journalDir, io);
    io.writeNew(join(d.journalDir, "removal-complete"), seal);
    const install = io.read(join(d.journalDir, "install-id"))?.trim();
    if (install) io.writeNew(finalLog(d.journalDir, install), seal);
  } catch {
    // A missing receipt blocks local cleanup. It cannot undo a finished removal.
  }
}
