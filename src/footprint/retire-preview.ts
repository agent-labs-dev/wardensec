import { STACK_NAMES } from "../install/contract.js";
import {
  isDefendClusterStack,
  type RemovalScope,
  type RemovalTargets,
  readRemovalTargets,
  UNINSTALL_STACKS,
  withRemovalStacks,
} from "../install/removal-target.js";

export const RETIRE_PREVIEW_MAX_BYTES = 16 * 1024;
/** How long a verified stack preview receipt stays usable for signing, from its recorded issuance. */
export const RETIRE_PREVIEW_MAX_AGE_MS = 10 * 60_000;
const MAX_AGE_MS = RETIRE_PREVIEW_MAX_AGE_MS;
/** A waiting `warden uninstall --wait` publishes the preview again this often, inside its age limit. */
export const RETIRE_PREVIEW_REFRESH_MS = 5 * 60_000;
const HEX64 = /^[0-9a-f]{64}$/;

export interface RetirePreview {
  readonly region: string;
  readonly targets: RemovalTargets;
  readonly statuses: Readonly<Record<string, string>>;
  readonly singleAccount: boolean;
  /** Only the retire service can observe this parameter on the owned stack. */
  readonly defendStage?: "prepare";
  /** When the receipt was issued (its recorded `at`), and the last moment it can be signed against. */
  readonly issued_ms: number;
  readonly expires_ms: number;
}

// The preview has a closed set of fields and an open vocabulary of status strings.
// Qualify only the two settled statuses. Older consoles still read the five-field
// receipt and require a ledger count. Plain CloudFormation status never proves the stage.
export function previewStackStatus(status: string, prepared: boolean): string {
  if (status.startsWith("PREPARE_")) throw new Error("invalid CloudFormation stack status");
  return prepared ? `PREPARE_${status}` : status;
}

export const retirePreviewKey = (install: string) => `wardensec/${install}/uninstall/preview.json`;

/**
 * The stack identities the install service verified for the first removal signature, or null. The gate bundle reads
 * this too, so it is checked by hand: fresh, for the adopted release.
 */
export function readRetirePreview(
  bytes: Uint8Array,
  scope: RemovalScope,
  release: string,
  now: number,
  maxAge = MAX_AGE_MS,
): RetirePreview | null {
  if (bytes.byteLength > RETIRE_PREVIEW_MAX_BYTES) return null;
  try {
    const raw: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
    const proof = raw as Record<string, unknown>;
    if (Object.keys(proof).length !== 5 || typeof proof.singleAccount !== "boolean") return null;
    const { at, targets } = proof;
    if (typeof at !== "number" || !Number.isSafeInteger(at) || at < 0 || at > now || now - at > maxAge) return null;
    if (typeof proof.release !== "string" || !HEX64.test(proof.release) || proof.release !== release) return null;
    if (targets === null || typeof targets !== "object" || Array.isArray(targets)) return null;
    const read = readRemovalTargets(JSON.stringify(targets), scope, withRemovalStacks(UNINSTALL_STACKS, targets));
    const statuses = proof.statuses;
    if (!read?.[STACK_NAMES.hub] || statuses === null || typeof statuses !== "object" || Array.isArray(statuses))
      return null;
    const entries = Object.entries(statuses);
    if (
      entries.length !== Object.values(read).filter((id) => id !== null).length ||
      entries.some(([name, status]) => !read[name] || typeof status !== "string" || !/^[A-Z_]{1,40}$/.test(status))
    )
      return null;
    const stackStatuses = statuses as Record<string, string>;
    const prepared = /^PREPARE_((?:CREATE|UPDATE)_COMPLETE)$/.exec(stackStatuses[STACK_NAMES.defend] ?? "");
    if (prepared) {
      if (
        read[STACK_NAMES.memberDefend] !== null ||
        Object.keys(read).some(isDefendClusterStack) ||
        ![STACK_NAMES.hub, STACK_NAMES.cluster].every(
          (name) => read[name] === null || /^(CREATE|UPDATE)_COMPLETE$/.test(stackStatuses[name] ?? ""),
        )
      )
        return null;
      stackStatuses[STACK_NAMES.defend] = prepared[1] as string;
    }
    return {
      ...(prepared ? { defendStage: "prepare" as const } : {}),
      region: scope.region,
      targets: read,
      statuses: stackStatuses,
      singleAccount: proof.singleAccount,
      issued_ms: at,
      expires_ms: at + MAX_AGE_MS,
    };
  } catch {
    return null;
  }
}
