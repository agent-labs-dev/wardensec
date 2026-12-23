import type { CommitmentPrints } from "../authority/commitment-prints.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { Invite, Keeper } from "../authority/kernel/keepers.js";
import { emailHmac, sameHmac } from "../authority/people-hmac.js";
import { viewersWaiting } from "../authority/viewers-waiting.js";
import type { Identity } from "./identity.js";
import type { ConsoleRole, PeopleSource } from "./types.js";

// ---------------------------------------------------------------------------------------------------------------
//
// who a signed-in person is in the ledger.

export { emailHmac, PERSON_CONTEXT } from "../authority/people-hmac.js";

/** Who the person is in this ledger: a keeper (confirmed or waiting for confirmation), invited, or nobody. */
export type LedgerPerson =
  | { readonly as: "keeper"; readonly keeper: Keeper }
  | { readonly as: "pending_confirm"; readonly keeper: Keeper }
  | { readonly as: "invited"; readonly invite: Invite };

/**
 * Whether the roster can be read from this fold: folded, and not degraded. Every degradation counts, the
 * read-side ones (unread, flood) too: a roster that may be partial opens no door but the founder's, by design.
 */
export function rosterFolded(state: FoldState): boolean {
  return state.status === "folded" && (state.degraded ?? null) === null;
}

/** The person whose `email_hmac` is `mine`. A removed keeper is nobody. */
export function personOf(state: FoldState, mine: string, nowMs: number): LedgerPerson | null {
  if (!rosterFolded(state)) return null;
  for (const k of state.roster.keepers) {
    if (!sameHmac(k.email_hmac, mine)) continue;
    if (k.state === "confirmed") return { as: "keeper", keeper: k };
    if (k.state === "pending_confirm") return { as: "pending_confirm", keeper: k };
  }
  const held = new Set(state.roster.keepers.map((k) => k.keeper_id));
  const invite = state.roster.invites.find(
    (i) => !i.used && i.expires_ms > nowMs && !held.has(i.keeper_id) && sameHmac(i.email_hmac, mine),
  );
  return invite === undefined ? null : { as: "invited", invite };
}

/** The `keeperOf` the authority routes take: the confirmed keeper this person is, or null. */
export function keeperOfWith(
  peopleKey: Uint8Array,
  now: () => number,
): (identity: Identity, state: FoldState) => string | null {
  return (identity, state) => {
    const p = personOf(state, emailHmac(peopleKey, identity.email), now());
    return p?.as === "keeper" ? p.keeper.keeper_id : null;
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Who may open the console, from the kernel fold and nothing else.

/** The console role of the person whose `email_hmac` is `mine`, or null for "Ask a keeper to invite you". */
export function roleFor(
  state: FoldState,
  mine: string,
  email: string,
  nowMs: number,
  founderEmail?: string,
): ConsoleRole | null {
  if (!rosterFolded(state)) {
    const founder = founderEmail?.toLowerCase() ?? "";
    return founder !== "" && founder === email.toLowerCase() ? "keeper" : null;
  }
  const person = personOf(state, mine, nowMs);
  if (person?.as === "keeper") return "keeper";
  if (person !== null) return "viewer";
  return state.people.some((p) => p.role === "viewer" && sameHmac(p.email_hmac, mine)) ? "viewer" : null;
}

/** What the door answers: a role, or why there is none. */
export type DoorAnswer =
  | ({ readonly role: ConsoleRole; readonly narrativeOff?: true } & Partial<Degraded>)
  | ({ readonly role: null; readonly why: "not_invited" | "unreadable" } & Partial<Degraded>)
  | ({ readonly role: null; readonly why: "waiting"; readonly from_ms: number } & Partial<Degraded>);

/** A degraded fold's closed cause and commitment prints, for the request line. */
export interface Degraded extends CommitmentPrints {
  readonly degraded_cause: string;
}

/**
 * The door's question for one request. An absent source, a fold that throws, or a people key that cannot hash the
 * address is `unreadable`: the console lets nobody in rather than guess.
 */
export async function doorFor(
  people: PeopleSource | undefined,
  identity: Identity,
  nowMs: number,
): Promise<DoorAnswer> {
  if (people === undefined) return { role: null, why: "unreadable" };
  let state: FoldState;
  let mine: string;
  try {
    state = await people.fold();
    mine = people.emailHmac(identity.email);
  } catch {
    return { role: null, why: "unreadable" };
  }
  const role = roleFor(state, mine, identity.email, nowMs, people.founderEmail);
  if ((state.degraded ?? null) === null) {
    if (role !== null) return state.policy?.["llm.enabled"] === false ? { role, narrativeOff: true } : { role };
    const held = viewersWaiting(state).find(
      (w) => w.status === "locked" && w.apply_at !== null && sameHmac(w.email_hmac, mine),
    );
    return held?.apply_at == null
      ? { role: null, why: "not_invited" }
      : { role: null, why: "waiting", from_ms: held.apply_at };
  }
  // A degraded fold has no roster: the founder's address is the keeper, anyone else is unreadable, never unlisted.
  const prints = (await people.prints?.().catch(() => null)) ?? { live: null, genesis: null, snapshot: null };
  const degraded = { degraded_cause: state.degraded_cause ?? (state.degraded as string), ...prints };
  return role === null ? { role: null, why: "unreadable", ...degraded } : { role, ...degraded };
}

/** How long the door keeps one fold of the roster: a removed keeper keeps the door, never a signature, this long. */
export const DOOR_FOLD_TTL_MS = 5_000;

/**
 * The door's source with its fold kept for `ttlMs`: one ledger walk serves every request in that window, and requests
 * that arrive while a fold is running wait for that one.
 */
export function cachedPeople(source: PeopleSource, nowMs: () => number, ttlMs = DOOR_FOLD_TTL_MS): PeopleSource {
  let kept: { readonly at: number; readonly state: Promise<FoldState> } | null = null;
  const fold = (): Promise<FoldState> => {
    const now = nowMs();
    if (kept !== null && now - kept.at < ttlMs && now >= kept.at) return kept.state;
    const state = source.fold();
    const entry = { at: now, state };
    kept = entry;
    state.catch(() => {
      if (kept === entry) kept = null;
    });
    return state;
  };
  return {
    fold,
    emailHmac: (email) => source.emailHmac(email),
    ...(source.founderEmail === undefined ? {} : { founderEmail: source.founderEmail }),
    ...(source.prints === undefined ? {} : { prints: source.prints }),
  };
}
