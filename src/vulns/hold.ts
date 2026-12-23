// Surge holds and case corroboration. A match an estate-side source corroborates (Inspector or ECR scanning reports the
// same id on that resource) is never held. Feed facts alone never make a case Under attack, feed a standing order or
// feed night watch, held or not, released or not.

import type { Surge } from "../advisories/surge.js";
import { mayOpenCase } from "./case-seed.js";
import type { VulnMatch } from "./match/index.js";
import type { Band } from "./rank.js";

export interface Hold {
  head: string;
  seq: number;
  released?: { keeper: string; record: string; at: string };
}

/** The holds after a head was measured: a surge adds one; a head is never held twice. */
export function holdState(prior: readonly Hold[], surge: Surge): Hold[] {
  if (!surge.surge || prior.some((h) => h.head === surge.head.sha256)) return [...prior];
  return [...prior, { head: surge.head.sha256, seq: surge.head.seq }];
}

/** A keeper's release of one held head, by its recorded disposition. A head that is not held is left as it is. */
export function releaseHold(
  holds: readonly Hold[],
  head: string,
  disposition: { keeper: string; record: string; at: string },
): Hold[] {
  return holds.map((h) => (h.head === head && h.released === undefined ? { ...h, released: { ...disposition } } : h));
}

export function isHeadHeld(holds: readonly Hold[], head: string): boolean {
  return holds.some((h) => h.head === head && h.released === undefined);
}

/**
 * The corroboration V-047 needs before MALICIOUS_PACKAGE seeds a case, and that keeps any match out of a hold: the
 * scanner reports the same id on that resource, or (artefact evidence from an SBOM hash) the hash equals a listed
 * artefact in a head that is not held.
 */
export function corroborated(
  m: Pick<VulnMatch, "resource" | "advisory" | "basis" | "source">,
  ctx: { scannerReports: (resource: string, advisory: string) => boolean; headHeld: boolean },
): boolean {
  if (ctx.scannerReports(m.resource, m.advisory)) return true;
  return m.basis === "malicious_artefact_hash" && m.source === "sbom" && !ctx.headHeld;
}

export interface HeldItem {
  match: VulnMatch;
  band: Band;
  /** The head whose records introduced or last changed the match. */
  head: string;
  corroborated: boolean;
}

export interface Effects {
  /** Always: held matches stay on the page in their band. */
  shown: true;
  held: boolean;
  notify: boolean;
  case_seed: boolean;
  fix_now_card: boolean;
  /** Feed facts never reach these, whatever the hold. */
  under_attack: false;
  standing_order: false;
  night_watch: false;
}

export function effectsOf(item: HeldItem, holds: readonly Hold[]): Effects {
  const held = !item.corroborated && isHeadHeld(holds, item.head);
  return {
    shown: true,
    held,
    notify: !held,
    case_seed: !held && mayOpenCase(item.match, { corroborated: item.corroborated, held }) === "suspected",
    fix_now_card: !held && item.band === "fix_now",
    under_attack: false,
    standing_order: false,
    night_watch: false,
  };
}

export { mayOpenCase };
