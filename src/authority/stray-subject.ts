import { createHash } from "node:crypto";
import type { Stray } from "./kernel/walk.js";

/** The saved finding identifies a version without copying a writer's key into the scan record. */
export function straySubject(s: Stray): string {
  const digest = createHash("sha256").update(`${s.source}\n${s.key}\n${s.version_id}`).digest("hex");
  return `stray-${digest.slice(0, 16)}`;
}
