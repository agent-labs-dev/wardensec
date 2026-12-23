import { countSignatures, type RootState, sha256Hex, thresholdMet } from "../release/root.js";
import {
  CLOCK_AHEAD_MS,
  DELEGATION_MAX_MS,
  HYBRID_DELEGATION_MAX_MS,
  parseDelegation,
  type Rejected,
  reject,
} from "./format.js";

// The feed delegation: a small file signed by the release threshold that names which of the root's feed keys are
// active, and until when, up to 180 days for hybrid roots or 30 days for classical roots.

export const DELEGATION_NAMESPACE = "wardensec-feed-delegation-v1";

export function delegationLimit(root: RootState): number {
  return root.current.pqSigning ? HYBRID_DELEGATION_MAX_MS : DELEGATION_MAX_MS;
}

export type VerifiedDelegation = {
  serial: number;
  issued: string;
  notAfter: string;
  active: ReadonlySet<string>;
  /** Tells installs to discard their chain state and re-anchor on this head (chain.ts). */
  reset: { seq: number; head_sha256: string } | null;
  sha256: string;
};

/**
 * Verifies a delegation against the verified root chain: the release threshold under the delegation namespace (with the
 * root's distinct-custody rule), a bounded lifetime, and an active list of root-listed, undistrusted feed keys
 * that spans two custodies, so a head can meet it.
 */
export function verifyDelegation(
  bytes: Uint8Array,
  root: RootState,
  now: Date | null,
): { ok: true; delegation: VerifiedDelegation } | Rejected {
  const parsed = parseDelegation(bytes);
  if (!parsed.ok) return parsed;
  const { body, sigs, canonical } = parsed.file;
  const record = root.current;
  const counted = countSignatures({
    message: canonical,
    sigs,
    record,
    role: "release",
    namespace: DELEGATION_NAMESPACE,
    distrusted: root.distrusted,
    retired: root.retired,
    // A retired software key never counts here: its bounds name index serials and release seqs only.
    retiredSoftware: root.retiredSoftware,
  });
  const met = thresholdMet(counted, record, "release");
  if (met !== "met") return reject("delegation", met === "short" ? "delegation_signatures" : "signatures_custody");
  const span = Date.parse(body.not_after) - Date.parse(body.issued);
  if (!(span > 0 && span <= delegationLimit(root))) return reject("delegation", "delegation_span");
  if (now !== null && Date.parse(body.issued) > now.getTime() + CLOCK_AHEAD_MS) {
    return reject("delegation", "issued_future");
  }
  const listed = new Map(record.feed.map((k) => [k.kid, k]));
  for (const kid of body.active) {
    if (!listed.has(kid) || root.distrusted.has(kid) || record.distrust.has(kid)) {
      return reject("delegation", "delegation_key");
    }
  }
  if (new Set(body.active.map((kid) => listed.get(kid)?.custody)).size < 2) {
    return reject("delegation", "delegation_custody");
  }
  return {
    ok: true,
    delegation: {
      serial: body.serial,
      issued: body.issued,
      notAfter: body.not_after,
      active: new Set(body.active),
      reset: body.reset ?? null,
      sha256: sha256Hex(canonical),
    },
  };
}

/**
 * The newest of the delegation held and one just verified, by serial. An older serial never replaces a newer one; a
 * second, different delegation under the serial held keeps the one held (a vendor signs each serial once).
 */
export function newestDelegation(
  held: VerifiedDelegation | null,
  next: VerifiedDelegation,
): { delegation: VerifiedDelegation; changed: boolean; conflict: boolean } {
  if (held === null || next.serial > held.serial) return { delegation: next, changed: true, conflict: false };
  return { delegation: held, changed: false, conflict: next.serial === held.serial && next.sha256 !== held.sha256 };
}

/** Kids active in `before` and not active in `after`: chain state they signed is discarded (chain.ts). */
export function leftDelegation(before: VerifiedDelegation | null, after: VerifiedDelegation): Set<string> {
  return new Set([...(before?.active ?? [])].filter((kid) => !after.active.has(kid)));
}
