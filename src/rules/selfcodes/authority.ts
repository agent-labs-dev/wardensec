import type { SelfCodeSpec } from "./index.js";

// The authority area: who may sign a decision, a passkey or a run request, and whether the records they signed still
// verify.
export const AUTHORITY_CODES = {
  // The console's credential ledger did not verify, so the passkeys that can sign this run are the
  // ones the roster lists and nothing else.
  ENROLMENTS_CHAIN_BROKEN: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Console credential ledger failed verification",
  },
  // A person's FIRST passkey, which is the one enrolment no other key authorised.
  CREDENTIAL_FIRST_ENROLMENT: {
    band: ["high", "high"],
    degrades: true,
    title: "First passkey enrolled for an operator",
  },
  ENROLMENT_REFUSED: {
    band: ["high", "high"],
    degrades: true,
    title: "Console passkey record refused: its signature or its authority did not verify",
  },
  // Signed run requests the tick gate refused because their signature, their signer or their shape did not verify
  // (src/policy/run-requests.ts).
  RUN_REQUEST_REFUSED: {
    band: ["high", "high"],
    degrades: true,
    title: "Run requests refused: their signatures did not verify",
  },
  // The clock where Warden runs and the `Date` header of AWS answers differ by more than 120 seconds
  // (src/time/trusted.ts `reading.skewed`).
  CLOCK_SKEW: {
    band: ["high", "high"],
    degrades: true,
    title: "Local clock and AWS time differ by more than 120 seconds",
    runbook: "R-01",
    channel: "notice",
  },
  // ----: the authority fold. The scanner raises each from its own
  //
  // fold (src/run/authority.ts authoritySignals).
  AUTHORITY_UNREAD: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The ledger could not be read",
    runbook: "R-01",
    channel: "pager",
  },
  // More than 100,000 versions, 2,000 mailbox objects or 128 MiB: the reader stopped before fetching anything. Degraded, as above.
  AUTHORITY_FLOOD: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The ledger is flooded past what a fold reads",
    runbook: "R-01",
    channel: "pager",
  },
  // A record at a conforming key, or a mailbox record, could not be fetched whole (a cold storage class, a customer
  // key, a size that disagrees).
  AUTHORITY_UNFETCHABLE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A signed record in the chain could not be fetched",
    runbook: "R-01",
    channel: "pager",
  },
  // The record at position 0 is missing or does not match the commitment tag, the account or the bucket. Degraded, as above.
  AUTHORITY_GENESIS_MISMATCH: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The signed records the first signature does not verify",
    runbook: "R-01",
    channel: "pager",
  },
  // A key holds a second version or a delete marker, or a record's visible retention is short of ten years COMPLIANCE. Only a party that controls the hub can do any of these.
  AUTHORITY_TAMPERED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A signed record was overwritten, deleted or kept too briefly",
    runbook: "R-01",
    channel: "pager",
  },
  // A key outside the record pattern, a multipart upload, another storage class, an oversize object or bytes that are no record. Listed, never walked; one finding per object.
  AUTHORITY_STRAY: {
    band: ["critical", "critical"],
    degrades: true,
    title: "An object sits in the ledger bucket where no record belongs",
    runbook: "R-01",
    channel: "pager",
  },
  // An empty ledger: setup has not run its genesis. Detection runs on its defaults until it does.
  AUTHORITY_AWAITING_GENESIS: {
    band: ["medium", "medium"],
    degrades: false,
    title: "The ledger has no first signature yet",
    runbook: "R-01",
    channel: "page",
  },
  // The counter and backup flags of an assertion contradict the class stored at enrolment.
  KEEPER_KEY_CLASS_CHANGED: {
    band: ["high", "high"],
    degrades: true,
    title: "An approver's passkey reported another key class than it enrolled with",
    runbook: "R-01",
    channel: "notice",
  },
  // An assertion's counter went backwards for a key that keeps one: two copies of one key are signing.
  KEEPER_KEY_CLONED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "An approver's passkey shows signs of a clone",
    runbook: "R-01",
    channel: "pager",
  },
  // The early and late readings of now answer an authority question differently. The fold took the safe answer; a person must find which clock is wrong.
  CLOCK_SKEW_DECISIVE: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A wrong clock would change a signed-record answer",
    runbook: "R-01",
    channel: "pager",
  },
  // Someone presented the recovery code. Any keeper can veto it, from the mailbox if the hub will not take the veto.
  AUTHORITY_RECOVERY_PENDING: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Starting approvals over claim is waiting out its lock",
    runbook: "R-01",
    channel: "pager",
  },
  // The recovery code is known to whoever made the claim. Rotate it.
  AUTHORITY_RECOVERY_VETOED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Starting approvals over claim carrying the real recovery code was vetoed",
    runbook: "R-01",
    channel: "pager",
  },
  // Someone who can write the hub chain tried to recover; keepers should know while such a claim could still have been waiting.
  AUTHORITY_RECOVERY_REFUSED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Starting approvals over claim was refused",
    runbook: "R-01",
    channel: "pager",
  },
  // A new epoch with one keeper began. Every keeper should confirm it was meant.
  AUTHORITY_RECOVERED: {
    band: ["high", "high"],
    degrades: true,
    title: "The ledger was recovered by starting approvals over (a start-over claim)",
    runbook: "R-01",
    channel: "notice",
  },
  // The running release would widen or change trust that no `release.adopt` record adopted.
  RELEASE_NOT_ADOPTED: {
    band: ["high", "high"],
    degrades: true,
    title: "This release's trust files are not the adopted ones",
    runbook: "R-01",
    channel: "notice",
  },
  // Adoption of this release will distrust it; until then the adopted trust applies.
  KEEPER_KEY_DISTRUST_PENDING: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A key model this release distrusts is still trusted by the adopted release",
    runbook: "R-01",
    channel: "page",
  },
  // The hub ledger and the Witness's own fold have come apart.
  WITNESS_DISAGREES: {
    band: ["critical", "critical"],
    degrades: true,
    title: "The Watchdog's checkpoint names another record for a position this fold accepted",
    runbook: "R-01",
    channel: "pager",
  },
  // The bound Witness is not reporting; records it would have mailed may not have reached keepers.
  WITNESS_SILENT: {
    band: ["high", "high"],
    degrades: true,
    title: "No verified Watchdog checkpoint is newer than thirty minutes",
    runbook: "R-01",
    channel: "notice",
  },
  // One keeper signed five unlocked actions inside ten minutes: standard Defend acts, stand-downs and authority records
  // other than narrow suppressions.
  KEEPER_SIGNING_BURST: {
    band: ["high", "high"],
    degrades: true,
    title: "An approver signed five actions in ten minutes",
    runbook: "R-01",
    channel: "pager",
  },
  // The only keeper signed away mode: every solo lock is held until 12 hours after they are back. Posture, not a fault:
  // shown so the hold is never silent.
  AUTHORITY_AWAY: {
    band: ["info", "info"],
    degrades: false,
    title: "An approver is away: changes signed alone wait until they are back",
    runbook: "R-01",
    channel: "page",
  },
  // One keeper's record is waiting out its solo lock, counted from the Witness's notice. Posture with one keeper, not a
  // fault: shown so the waiting is never silent.
  AUTHORITY_SOLO_PENDING: {
    band: ["info", "info"],
    degrades: false,
    title: "A change signed by the only approver is waiting out its solo lock",
    runbook: "R-01",
    channel: "page",
  },
  // The account owner started a new generation carrying the old effective policy by its head hash.
  AUTHORITY_NEW_GENERATION: {
    band: ["high", "high"],
    degrades: true,
    title: "A new approver set started, carrying the old policy",
    runbook: "R-01",
    channel: "notice",
  },
  // Position 0 verified: names the install seal's genesis and every install-day choice it carried (5).
  AUTHORITY_GENESIS: {
    band: ["info", "info"],
    degrades: false,
    title: "The first signature verified, with the choices it carried",
    runbook: "R-01",
    channel: "page",
  },
  // The census fell below the signed posture: a configured quorum above the keepers left, or no key at the signed
  // authority floor. One keeper under a posture of one is the chosen posture and never raises this.
  AUTHORITY_BELOW_QUORUM: {
    band: ["high", "high"],
    degrades: true,
    title: "Fewer approvers can sign than the signed quorum needs",
    runbook: "R-01",
    channel: "notice",
  },
  // Any keeper may veto it before it takes effect; every keeper was told.
  AUTHORITY_PENDING_LOCKED: {
    band: ["high", "high"],
    degrades: true,
    title: "An access, root, defend or quiet record is waiting out its lock",
    runbook: "R-01",
    channel: "notice",
  },
  // A freeze stands in force: the key cannot sign until it lapses or is lifted.
  KEEPER_KEY_FROZEN: {
    band: ["high", "high"],
    degrades: true,
    title: "An approver's passkey is frozen",
    runbook: "R-01",
    channel: "notice",
  },
  // A record the fold refused, with its reason word. One finding per refused record, new when it first appears.
  AUTHORITY_REFUSED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A signed record was refused",
    runbook: "R-01",
    channel: "page",
  },
  // a policy key whose ledger value the scanner's schemas refused, held at its default for the run (louder).
  AUTHORITY_POLICY_REFUSED: {
    band: ["high", "high"],
    degrades: true,
    title: "A signed policy value could not be applied and its default holds",
    runbook: "R-01",
    channel: "notice",
  },
  // the shadow engine measures precision and never demotes.
  RULE_PRECISION_LOW: {
    band: ["medium", "medium"],
    degrades: false,
    title: "A rule's measured precision is under the bar",
    runbook: "R-01",
    channel: "page",
  },
  // a quiet decision that would quiet more than its signed ceiling this run is held for the run and its findings stay
  // loud.
  DECISION_BLAST_EXCEEDED: {
    band: ["high", "high"],
    degrades: true,
    title: "A quiet decision would quiet more findings than it was signed for, and is held this run",
    runbook: "R-01",
    channel: "notice",
  },
  // a pass quieted findings its basis did not list; they are named in the report's "Newly quieted".
  PASS_GREW: {
    band: ["low", "low"],
    degrades: true,
    title: "A quiet decision quieted findings it was not signed against",
    runbook: "R-01",
    channel: "page",
  },
  // in a degraded fold detection runs on the defaults; a finding the last known good quieted is shown and counted, not
  // paged as new.
  UNVERIFIED_QUIET: {
    band: ["info", "info"],
    degrades: true,
    title: "A finding the last known good policy quieted is loud while the ledger cannot be read",
    runbook: "R-01",
    channel: "page",
  },
} as const satisfies Record<string, SelfCodeSpec>;

/**
 * AUTHORITY_BELOW_QUORUM's condition: the keepers who qualify now are fewer than at the last signed posture change. One
 * keeper under a posture of one is the chosen posture and never raises it.
 */
export function authorityBelowQuorum(c: { qualifying: number; at_last_signed_posture: number }): boolean {
  return c.qualifying < c.at_last_signed_posture;
}
