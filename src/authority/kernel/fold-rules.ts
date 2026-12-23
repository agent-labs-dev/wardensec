// Fold rules a release may declare. A rule a later kernel adds must never re-judge records already in a ledger, and
// must hold from the point it starts under every later kernel. Neither follows from the running kernel, so the set
// is declared by the adopted release, in what approvers sign (both `release.adopt` forms and genesis's release
// facts), and the fold judges each record by the set adopted at its own position. Once on, a rule stays on: an
// adoption that drops one is refused (`rules_dropped`), and a kernel that does not know a declared name refuses the
// record that declares it (`rules_unknown`). A release that declares nothing turns none on.
/**
 * Every rule this kernel knows, and whether it only restricts. A rule only restricts when, for every record after
 * the position that turns it on, turning it on can only refuse the record or reclassify it towards less trust (a
 * lower key class, a stricter floor); judged on the record in front of it, it never makes a record applicable, or
 * counted at a higher class, that would have been refused or counted lower without it. What follows from a refusal
 * is the state before the refused record (last_credential keeps the last approving credential live by refusing its
 * revocation): the standing state, not a widening. Mark a new rule restraining only when that holds for every
 * record kind it touches, in both directions of every comparison it changes; when in doubt, it does not.
 * Only an adoption that adds nothing but restraining rules may take the restraint class with no lock (fold.ts);
 * any other added rule waits the ordinary adoption lock, so approvers get the veto window.
 */
export const FOLD_RULE_TABLE = Object.freeze({
  cap_unattested: Object.freeze({ restraining: true }),
  last_credential: Object.freeze({ restraining: true }),
  model_target_v1: Object.freeze({ restraining: false }),
});
export type FoldRule = keyof typeof FOLD_RULE_TABLE;
/** The rule names this kernel knows, sorted: derived from the table, written nowhere else. */
export const FOLD_RULES: readonly FoldRule[] = Object.freeze((Object.keys(FOLD_RULE_TABLE) as FoldRule[]).sort());

/** The rules this release declares at genesis and adoption. */
export const OWN_FOLD_RULES = FOLD_RULES;

/** Whether this kernel knows every declared name. */
export const foldRulesKnown = (rules: readonly string[]): boolean =>
  rules.every((r) => (FOLD_RULES as readonly string[]).includes(r));
