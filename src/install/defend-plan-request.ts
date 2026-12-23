import type { FoldState } from "../authority/kernel/fold.js";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import { isPinnedS3Version } from "./contract.js";

export const defendEvidenceUnavailable =
  "Could not verify Defend deployment now. If the deployment evidence is permanently lost, an administrator can choose signed removal in the console.";

export interface DefendArchivePin {
  readonly digest: string;
  readonly version: string;
}

export interface DefendPlanRequest {
  readonly verifier?: DefendArchivePin;
  readonly writer?: DefendArchivePin;
  readonly members?: string;
}

export function readDefendPlanRequest(value: unknown): DefendPlanRequest | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const fields = Object.entries(value);
  if (fields.length > 3) return null;
  const read: { verifier?: DefendArchivePin; writer?: DefendArchivePin; members?: string } = {};
  for (const [key, item] of fields) {
    if (key === "members") {
      if (typeof item !== "string" || item.length > 256 * 1024) return null;
      read.members = item;
      continue;
    }
    if ((key !== "verifier" && key !== "writer") || item === null || typeof item !== "object") return null;
    const { digest, version } = item as Record<string, unknown>;
    if (Object.keys(item).length !== 2 || !isSha256(digest) || !isPinnedS3Version(version)) return null;
    read[key] = { digest, version };
  }
  return read;
}

export { fenceWriterEnvironmentIssue } from "../gate/fence-writer-environment.js";

export function retainedPlanAnchor(state: FoldState) {
  if (
    state.status !== "folded" ||
    state.degraded ||
    !state.decisions.some((d) => d.defend_preparation_expires_ms !== undefined)
  )
    return null;
  const d = state.decisions
    .filter((d) => d.status === "applied" && (d.kind === "defend.enable" || d.kind === "defend.disable"))
    .at(-1);
  return d?.body_sha256 ?? null;
}
export function retainedPlanKey(approval: string, release: string, now: number) {
  if (!isSha256(approval) || !isSha256(release) || !Number.isSafeInteger(now)) throw new Error("invalid review anchor");
  return `gate/derived/defend-review/${release}/${approval}/${Math.floor(now / 3600000)}.json`;
}
