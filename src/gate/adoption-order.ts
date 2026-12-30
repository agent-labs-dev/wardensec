import type { AdoptionView } from "../authority/kernel/fold.js";

/** Distribution's form, genesis's own, or the authority form once effective. */
export function countable(a: AdoptionView): boolean {
  return a.release_seq !== null || (a.body_sha256 === null && a.seq === 0) || a.lane === "effective";
}

/** As the fold lists them, the last in force. Never sort them again: no time or position gives that order. */
export const inEffectOrder = (adoptions: readonly AdoptionView[]): AdoptionView[] =>
  adoptions.filter((a) => a.lane === "effective" && countable(a));
