// The kind index.
//
// One line per kind. A line says what the quorum rule needs to know about the kind beyond its class: whether its floor
// is one keeper whatever its class (`keeper.confirm`), whether it acts on one keeper (then that keeper is excluded
// from its quorum and its census), and which lock row of data/floors.json it waits. Kinds that later designs add live
// one per file in this directory and are registered here by one line each.
//
// The lock row can depend on facts the fold computes from the body and the state before it: that a `quorum.set`
// lowers a value, that a release widens trust, that a confirm raises the census from one to two. Those facts arrive
// as booleans; this file only maps them to rows. It reads no text from a record.
//
// This file imports only sibling kernel files.

import { AUTHORITY_KINDS, type AuthorityClass, type AuthorityKind, KIND_CLASSES } from "../body.js";
import type { LockRowId } from "../classes.js";

/** What the fold has worked out about one record that changes which lock row it waits. */
export interface LockFacts {
  /** A root record of the widening kind (root.long): lowering a quorum, adding egress, the model on, a trust-widening release,
   * a looser assurance row. */
  readonly long?: boolean;
  /** A `keeper.confirm` that raises the census from one to two. */
  readonly census_raise?: boolean;
  /** A record that drops the census from two or more to one: removing a keeper, revoking another's last key. */
  readonly census_drop?: boolean;
  /** A `defend.resume` after the verifier paused Defend (deviation, contradicted firing, tamper). */
  readonly after_verifier_pause?: boolean;
  /** A `defend.resume` after a recovery. */
  readonly after_recovery?: boolean;
  /** A `release.adopt` with `below_floor: true`. */
  readonly below_floor?: boolean;
  /** A `policy.change` that ends away mode early. */
  readonly away_end?: boolean;
}

export interface KindSpec {
  /** The floor is one keeper whatever the class's floor. */
  readonly floor_one: boolean;
  /** The kind acts on one keeper: that keeper never counts toward its quorum or its census. */
  readonly acts_on_keeper: boolean;
  /**
   * The class of this kind's own-key form, when it has one (`credential.revoke`, `credential.freeze`: restraint). In
   * that form the subject is the author, acting on their own key, and is not excluded; in every other class of the
   * kind the subject is another keeper and is excluded (3.7: "restraint if own key; root (subject excluded) otherwise").
   */
  readonly own_key_class?: AuthorityClass;
  /** The lock row this kind waits, given the class the fold computed and the facts. */
  readonly lock: (cls: AuthorityClass, facts: LockFacts) => LockRowId;
}

/** The row a class waits when its kind has no rule of its own. */
export function classLockRow(cls: AuthorityClass, facts: LockFacts): LockRowId {
  switch (cls) {
    case "quiet":
      return "quiet";
    case "access":
      return "access";
    case "root":
      return facts.long === true ? "root.long" : "root";
    case "defend":
      return "defend.order";
    default:
      return "none";
  }
}

// A kind that acts on no keeper and waits the row its rule picks.
function byRule(lock: KindSpec["lock"]): KindSpec {
  return Object.freeze({ floor_one: false, acts_on_keeper: false, lock });
}

function byClass(): KindSpec {
  return byRule(classLockRow);
}

// Removing a keeper or revoking another keeper's key: the subject is excluded, and dropping the census to one waits
// the census-drop row. A kind with an own-key form names that form's class; there the subject is the author.
function onKeeper(ownKeyClass?: AuthorityClass): KindSpec {
  return Object.freeze({
    floor_one: false,
    acts_on_keeper: true,
    ...(ownKeyClass === undefined ? {} : { own_key_class: ownKeyClass }),
    lock: (cls: AuthorityClass, facts: LockFacts): LockRowId =>
      cls === "root" && facts.census_drop === true ? "census.drop" : classLockRow(cls, facts),
  });
}

function fixed(row: LockRowId): KindSpec {
  return byRule((): LockRowId => row);
}

const SPECS: Readonly<Record<AuthorityKind, KindSpec>> = Object.freeze({
  genesis: byClass(),
  "keeper.invite": byClass(),
  "keeper.accept": byClass(),
  "keeper.confirm": Object.freeze({
    floor_one: true,
    acts_on_keeper: true,
    lock: (_cls: AuthorityClass, facts: LockFacts): LockRowId =>
      facts.census_raise === true ? "keeper.confirm.census_raise" : "keeper.confirm",
  }),
  "keeper.remove": onKeeper(),
  "credential.add": fixed("credential.add"),
  "credential.revoke": onKeeper("restraint"),
  "credential.freeze": onKeeper("restraint"),
  "quorum.set": byClass(),
  "trust.restrict": byClass(),
  "recovery.set": byClass(),
  "witness.bind": fixed("root.long"),
  // A below-floor adoption (the recovery lever) waits its own row (at once with two, 1 hour solo), unless it is already of the widening kind.
  "release.adopt": byRule((cls, facts) =>
    facts.below_floor === true && facts.long !== true ? "release.adopt.below_floor" : classLockRow(cls, facts),
  ),
  // A viewer reads and signs nothing: they wait the hold a Defend act waits, not the access lock; removing one, nothing.
  "people.set": byRule((cls, facts) => (cls === "access" ? "access.viewer" : classLockRow(cls, facts))),
  // Ending away mode early waits its own 12-hour row.
  "policy.change": byRule((cls, facts) =>
    cls === "root" && facts.away_end === true ? "assurance.away_end" : classLockRow(cls, facts),
  ),
  suppress: byClass(),
  accept_class: byClass(),
  "pass.extend": byClass(),
  "secret.stage": byClass(),
  "defend.enable": fixed("defend.enable"),
  "defend.disable": fixed("defend.disable"),
  "defend.pause": byClass(),
  "defend.resume": byRule((_cls, facts) =>
    facts.after_verifier_pause === true
      ? "defend.resume.after_verifier_pause"
      : facts.after_recovery === true
        ? "defend.resume.after_recovery"
        : "defend.resume",
  ),
  "defend.settings": fixed("defend.settings"),
  "defend.order": fixed("defend.order"),
  "defend.order_end": byClass(),
  "defend.order_review": byClass(),
  "license.install": byClass(),
  approve: byClass(),
  withdraw: byClass(),
  veto: byClass(),
  countermand: byClass(),
  revoke: byClass(),
  regenesis: byClass(),
  // Resilience: one line each; the readers and rules live in their own files in this directory.
  "witness.change": fixed("root.long"),
  // Root here is always the widening row: removing, changing or adding a notice channel.
  "witness.channels": byRule((cls, facts) => (cls === "root" ? "root.long" : classLockRow(cls, facts))),
  "witness.ack": byClass(),
  "witness.test": byClass(),
  "ember.drill": byClass(),
  "ember.except": byClass(),
  "cluster.enrol": byClass(),
  "cluster.rekey": byClass(),
  "cluster.unenrol": byClass(),
  "chain.acknowledge": byClass(),
  // Distribution: install.params waits its class's row (root.long for a new principal who may change Warden,
  // `long`); install.decommission waits its own `install.decommission` floor row.
  "install.params": byClass(),
  "install.decommission": fixed("install.decommission"),
  "baseline.accept": byClass(),
  // Cases: quiet, the quiet row.
  "case.close": byClass(),
  "case.downgrade": byClass(),
  // Proof (kinds/proof.ts): an order waits the standing-order row, as a night watch order does; the rest their class's.
  "proof.order": fixed("defend.order"),
  "proof.seal": byClass(),
  "proof.publish": byClass(),
  "proof.end": byClass(),
  "proof.withdraw": byClass(),
});

export function kindSpec(kind: AuthorityKind): KindSpec {
  if (typeof kind !== "string" || !Object.hasOwn(SPECS, kind)) throw new RangeError("not a signed-record kind");
  return SPECS[kind];
}

/**
 * The lock row a record waits: the kind's rule for the class the fold computed. A class the kind cannot take is a
 * caller's mistake and throws.
 */
export function lockRowFor(kind: AuthorityKind, cls: AuthorityClass, facts: LockFacts = {}): LockRowId {
  const spec = kindSpec(kind);
  if (!KIND_CLASSES[kind].includes(cls)) throw new RangeError("this kind cannot take that class");
  return spec.lock(cls, facts);
}

/** Every kind has exactly one line. */
export const INDEXED_KINDS: readonly AuthorityKind[] = Object.freeze(
  AUTHORITY_KINDS.filter((k) => Object.hasOwn(SPECS, k)),
);
