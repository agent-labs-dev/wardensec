// Quorum and distinct keepers.
//
// The census `K` is the number of confirmed keepers holding at least one credential that is live or frozen. A frozen
// credential counts: freezing the other keeper never turns a two-keeper estate into one keeper and a lock (the
// two-keeper classes wait until the freeze lapses or the frozen keeper acts). Revoked and distrusted credentials do
// not count, and a keeper who has accepted but is not yet confirmed holds no power and does not count. For a kind
// that acts on another keeper, that keeper is left out of the census and of the quorum.
//
// The quorum a record needs is `max(floor, min(configured, K))`. A floor is one keeper, or for a class that wanted
// two keepers `min(2, K)`. With `K = 1` such a class is met by one keeper and waits the row's solo lock; with `K = 0`
// it cannot be met at all. Configured quorums only raise floors and are refused above `K`.
//
// Counting is by keeper, never by key: each keeper counts once however many of their keys signed, an approval by the
// record's own author is refused, and the subject of a kind that acts on another keeper never counts. A keeper acting
// on their own key (the restraint form of `credential.revoke` and `credential.freeze`) is not excluded. A credential must
// belong to the keeper it is presented for and be live; a frozen one counts only where the caller says this kind is
// one a frozen key may sign (kernel/freeze.ts). Every refusal is a fixed word.
//
// This file imports only sibling kernel files.

import { meetsFloor } from "./assurance.js";
import type { AuthorityClass, AuthorityKind } from "./body.js";
import { classRule } from "./classes.js";
import { kindSpec } from "./kinds/index.js";
import type { KeyClass } from "./webauthn.js";

export type CredentialState = "live" | "frozen" | "revoked" | "distrusted";
export type KeeperState = "pending_confirm" | "confirmed" | "removed";

export interface CredentialView {
  readonly credential_id: string;
  readonly state: CredentialState;
  /** The credential's derived class; absent counts as the lowest. */
  readonly key_class?: KeyClass;
}

export interface KeeperView {
  readonly keeper_id: string;
  readonly state: KeeperState;
  readonly credentials: readonly CredentialView[];
}

/** The four classes a `quorum.set` configures. */
export const CONFIGURED_CLASSES = Object.freeze(["quiet", "access", "root", "defend"] as const);
export type ConfiguredClass = (typeof CONFIGURED_CLASSES)[number];
export type ConfiguredQuorums = Readonly<Record<ConfiguredClass, number>>;

/** Genesis proposes no quorum table: every configured value starts at one and only raises. */
export const DEFAULT_QUORUMS: ConfiguredQuorums = Object.freeze({ quiet: 1, access: 1, root: 1, defend: 1 });

function counts(k: KeeperView, floor: KeyClass): boolean {
  return (
    k.state === "confirmed" &&
    k.credentials.some((c) => (c.state === "live" || c.state === "frozen") && meetsFloor(c.key_class, floor))
  );
}

/**
 * The census: confirmed keepers with a live or frozen credential at or above the class's effective floor (`synced`,
 * the default, admits every passkey), less the subject when there is one.
 */
export function census(
  keepers: readonly KeeperView[],
  subject: string | null = null,
  floor: KeyClass = "synced",
): number {
  const seen = new Set<string>();
  for (const k of keepers) {
    if (k.keeper_id === subject || seen.has(k.keeper_id)) continue;
    if (counts(k, floor)) seen.add(k.keeper_id);
  }
  return seen.size;
}

function isConfigured(cls: AuthorityClass): cls is ConfiguredClass {
  return (CONFIGURED_CLASSES as readonly string[]).includes(cls);
}

export type QuorumNeed =
  | {
      readonly available: true;
      /** Distinct keepers the record needs. */
      readonly need: number;
      /** The class wanted two keepers and the census is one: the row's solo lock applies. */
      readonly solo: boolean;
      readonly census: number;
    }
  | { readonly available: false; readonly reason: "no_keepers"; readonly census: 0 };

/**
 * How many distinct keepers a record of this kind and class needs, given the census (subject already excluded) and
 * the configured quorums. A `keeper.confirm` is one keeper other than the invitee, whatever the census; its own wait
 * when it raises the census is a lock, not a quorum.
 */
export function quorumNeed(
  kind: AuthorityKind,
  cls: AuthorityClass,
  k: number,
  configured: ConfiguredQuorums = DEFAULT_QUORUMS,
): QuorumNeed {
  if (!Number.isSafeInteger(k) || k < 0) throw new RangeError("a census is a whole number from 0");
  const spec = kindSpec(kind);
  const rule = classRule(cls);
  const pair = rule.floor === "pair" && !spec.floor_one;
  if (k === 0) return { available: false, reason: "no_keepers", census: 0 };
  const floor = pair ? Math.min(2, k) : 1;
  const conf = isConfigured(cls) && !spec.floor_one ? configured[cls] : 1;
  if (!Number.isSafeInteger(conf) || conf < 1) throw new RangeError("a configured quorum is a whole number from 1");
  const need = Math.max(floor, Math.min(conf, k));
  return { available: true, need, solo: pair && k === 1, census: k };
}

/** One signature offered toward a record: the keeper it claims and the credential that made it. */
export interface Signer {
  readonly keeper_id: string;
  readonly credential_id: string;
}

export type SignerRefusal =
  | "not_a_keeper"
  | "keeper_not_confirmed"
  | "unknown_credential"
  | "credential_revoked"
  | "credential_distrusted"
  | "credential_frozen"
  | "subject_excluded"
  | "self_approval"
  | "same_keeper"
  | "below_floor";

export interface CountInput {
  readonly kind: AuthorityKind;
  readonly cls: AuthorityClass;
  /** The keeper who signed the record itself. Its signature is `signers[0]`. */
  readonly author: string;
  /** The keeper a kind that acts on one keeper acts on, else null. */
  readonly subject: string | null;
  /** The record's own signature first, then each approval in fold order. */
  readonly signers: readonly Signer[];
  readonly keepers: readonly KeeperView[];
  /** The kind and body are ones a frozen credential may sign (kernel/freeze.ts decides). */
  readonly frozen_may_sign: boolean;
  readonly configured?: ConfiguredQuorums;
  /**
   * The decision's effective key floor (kernel/assurance.ts); absent is `synced`, no floor. A signature from a
   * credential below it does not count (`below_floor`), and the census counts only keepers who meet it.
   */
  readonly floor?: KeyClass;
}

export interface QuorumCount {
  /** Distinct keepers counted, in the order they first counted. */
  readonly counted: readonly string[];
  /** Signatures that did not count, by their index in `signers`, each with one fixed word. */
  readonly refused: readonly { readonly index: number; readonly reason: SignerRefusal }[];
  readonly need: QuorumNeed;
  /** The record has every approval it needs. */
  readonly met: boolean;
}

function judgeSigner(
  s: Signer,
  index: number,
  input: CountInput,
  byId: ReadonlyMap<string, KeeperView>,
  counted: ReadonlySet<string>,
  excluded: string | null,
): SignerRefusal | null {
  const keeper = byId.get(s.keeper_id);
  if (keeper === undefined || keeper.state === "removed") return "not_a_keeper";
  if (keeper.state !== "confirmed") return "keeper_not_confirmed";
  if (excluded !== null && s.keeper_id === excluded) return "subject_excluded";
  // An approval by the record's own author is self-approval, whichever of their keys made it.
  if (index > 0 && s.keeper_id === input.author) return "self_approval";
  if (counted.has(s.keeper_id)) return "same_keeper";
  const cred = keeper.credentials.find((c) => c.credential_id === s.credential_id);
  if (cred === undefined) return "unknown_credential";
  if (cred.state === "revoked") return "credential_revoked";
  if (cred.state === "distrusted") return "credential_distrusted";
  if (cred.state === "frozen" && !input.frozen_may_sign) return "credential_frozen";
  if (!meetsFloor(cred.key_class, input.floor ?? "synced")) return "below_floor";
  return null;
}

/**
 * Counts the distinct keepers behind a record and says whether it has its quorum. The census and the quorum are
 * judged at the record's own position: the caller passes the keepers as they stood there.
 */
export function countQuorum(input: CountInput): QuorumCount {
  if (input.signers.length === 0) throw new RangeError("a record has at least its own signature");
  if (input.signers[0]?.keeper_id !== input.author) throw new RangeError("the first signature is the author's");
  const spec = kindSpec(input.kind);
  if (spec.acts_on_keeper !== (input.subject !== null)) {
    throw new RangeError("a subject is given exactly for kinds that act on one approver");
  }
  // The keeper left out of the quorum and the census. A kind with an own-key form (a keeper revoking or freezing their
  // own key, restraint) excludes nobody: the subject is the author. Its other forms act on another keeper, who is
  // excluded. A class that does not match whose key it is, is the caller's mistake.
  let excluded = input.subject;
  if (spec.own_key_class !== undefined) {
    const own = input.cls === spec.own_key_class;
    if (own !== (input.subject === input.author)) {
      throw new RangeError("the own-key form is exactly the one whose subject is the author");
    }
    if (own) excluded = null;
  }
  const byId = new Map<string, KeeperView>();
  const owner = new Map<string, string>();
  for (const k of input.keepers) {
    if (byId.has(k.keeper_id)) throw new RangeError("an approver appears once");
    byId.set(k.keeper_id, k);
    // One passkey under two keepers would let one person count twice: an inconsistent view, never a count.
    for (const c of k.credentials) {
      const prev = owner.get(c.credential_id);
      if (prev !== undefined && prev !== k.keeper_id) throw new RangeError("a credential belongs to one approver");
      owner.set(c.credential_id, k.keeper_id);
    }
  }
  const counted: string[] = [];
  const countedSet = new Set<string>();
  const refused: { index: number; reason: SignerRefusal }[] = [];
  input.signers.forEach((s, index) => {
    const reason = judgeSigner(s, index, input, byId, countedSet, excluded);
    if (reason === null) {
      counted.push(s.keeper_id);
      countedSet.add(s.keeper_id);
    } else {
      refused.push({ index, reason });
    }
  });
  const need = quorumNeed(input.kind, input.cls, census(input.keepers, excluded, input.floor), input.configured);
  // The author's own signature must count: a record nobody valid signed is not a record.
  const authorCounts = countedSet.has(input.author);
  const met = need.available && authorCounts && counted.length >= need.need;
  return { counted, refused, need, met };
}

// `lowers`: some value falls, so the record waits the widening-row root lock (`root.long`).
export type QuorumSetResult =
  | { readonly ok: true; readonly lowers: boolean }
  | { readonly ok: false; readonly reason: "quorum_exceeds_keepers" | "bad_quorum" };

/**
 * Checks a `quorum.set` against the current configured values and the census. Each value is a whole number from 1;
 * one above the census is refused, so a quorum can never be set that the keepers could not meet.
 */
export function checkQuorumSet(proposed: ConfiguredQuorums, current: ConfiguredQuorums, k: number): QuorumSetResult {
  if (!Number.isSafeInteger(k) || k < 0) throw new RangeError("a census is a whole number from 0");
  let lowers = false;
  for (const cls of CONFIGURED_CLASSES) {
    const v = proposed[cls];
    if (!Number.isSafeInteger(v) || v < 1) return { ok: false, reason: "bad_quorum" };
    if (v > k) return { ok: false, reason: "quorum_exceeds_keepers" };
    if (v < current[cls]) lowers = true;
  }
  if (Object.keys(proposed).length !== CONFIGURED_CLASSES.length) return { ok: false, reason: "bad_quorum" };
  return { ok: true, lowers };
}
