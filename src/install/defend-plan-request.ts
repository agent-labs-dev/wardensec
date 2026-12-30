import { canon } from "../authority/kernel/canon.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { isObject, isSha256 } from "../authority/kernel/kinds/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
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

/**
 * The published draft with the install service's reading of the identities it protects, by unique id: the console has
 * no IAM read of its own. It is never signed, and the install service checks the reviewed values against a new reading.
 */
export function retainedPlanBytes(fields: string, principals: ReadonlyMap<string, string>): Buffer {
  return Buffer.from(canon({ ...JSON.parse(fields), principals: Object.fromEntries(principals) }));
}

export function readRetainedPrincipals(draft: Readonly<Record<string, Json>> | null): Readonly<Record<string, string>> {
  const value = draft?.principals;
  if (!isObject(value) || !Object.values(value).every((arn) => typeof arn === "string"))
    throw new Error("The published draft carries no reading of the protected identities");
  return value as Record<string, string>;
}

/** Whether the draft carries that reading: an install service from before it was added published none. */
export function hasRetainedPrincipals(draft: Readonly<Record<string, Json>>): boolean {
  try {
    readRetainedPrincipals(draft);
    return true;
  } catch {
    return false;
  }
}

/** What a Turn on leaves out of every account's session cutoff, said before anyone signs it. */
export function omittedProtectionWords(ids: readonly string[]): string {
  return `Not found in this install's AWS account: ${ids.join(", ")}. After this change no session cutoff names them, including the one in a member account that holds them. Defend itself still does not act on them. If one was deleted, stop protecting it.`;
}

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
