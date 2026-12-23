// Recovery setup at launch. What the launch release does not have, and this file therefore never offers:
// the 7-day regenesis that keeps the keys' history, and the Witness recovery commitment.

import { DRAW_NEW_CODE, GENESIS_COMMITMENT, type PositionZero } from "./genesis.js";

export const GENERATION = /^(0[1-9]|[1-9][0-9])$/;
export const MAX_GENERATION = 99;

import { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST, REINSTALL_RETENTION } from "../model/recovery-words.js";

/** The next generation, two digits; null at the last one or for anything that is not a generation. */
export function nextGeneration(carried: string): string | null {
  if (!GENERATION.test(carried)) return null;
  const n = Number(carried) + 1;
  return n > MAX_GENERATION ? null : String(n).padStart(2, "0");
}

export type GenerationDecision =
  | { readonly kind: "next"; readonly value: string; readonly why: string }
  | { readonly kind: "refuse"; readonly why: string };

/** A18's AuthorityGeneration: exactly one past what the hub carries, and only from a generation that was founded. */
export function newGenerationDecision(i: {
  readonly carried: string | null | "unread";
  readonly typed: string | undefined;
  readonly positionZero: PositionZero | null;
}): GenerationDecision {
  if (i.carried === "unread") {
    return {
      kind: "refuse",
      why: "nothing could read the hub stack, so nothing here can say which generation is current",
    };
  }
  if (i.carried === null) {
    return { kind: "refuse", why: "there is no hub here to recover. Install it with step A06" };
  }
  const next = nextGeneration(i.carried);
  if (next === null) {
    return {
      kind: "refuse",
      why: `the hub is at generation ${i.carried}, the last one its bucket name can carry. A new install is the way on`,
    };
  }
  const p = i.positionZero;
  if (p === null || typeof p === "object") {
    return {
      kind: "refuse",
      why: `nothing could read whether generation ${i.carried} was founded (${p === null ? "its bucket was not read" : p.unread}), and a new approver set is only for one that was`,
    };
  }
  if (p === "absent") {
    return {
      kind: "refuse",
      why: `generation ${i.carried} has no first signature yet, so there is nothing to recover: found it on the first-signature page with its setup words. If the words are lost, step A06b issues new ones`,
    };
  }
  if (i.typed !== undefined && i.typed !== next) {
    return { kind: "refuse", why: `this step moves exactly one generation, from ${i.carried} to ${next}` };
  }
  return {
    kind: "next",
    value: next,
    why: `read from the hub stack: generation ${i.carried} was founded, so this step starts generation ${next} in a new ledger bucket. The old bucket is kept, locked and readable`,
  };
}

export type NewCodeDecision =
  | { readonly kind: "typed"; readonly why: string }
  | { readonly kind: "refuse"; readonly why: string };

/** A18's GenesisCommitment: a new setup code for the new genesis, typed, never the spent one. */
export function newGenerationCommitment(i: {
  readonly carried: string | null | "unread";
  readonly typed: string | undefined;
}): NewCodeDecision {
  if (i.carried === "unread") return { kind: "refuse", why: "nothing could read the hub stack" };
  if (i.typed === undefined)
    return { kind: "refuse", why: `a new approver set is founded with new setup words. ${DRAW_NEW_CODE}` };
  if (!GENESIS_COMMITMENT.test(i.typed)) {
    return { kind: "refuse", why: `the typed value is not a commitment (64 lower-case hex). ${DRAW_NEW_CODE}` };
  }
  if (i.typed === i.carried) {
    return { kind: "refuse", why: `that is the spent setup code of the generation being left. ${DRAW_NEW_CODE}` };
  }
  return { kind: "typed", why: "you typed it: the setup code of the a new approver set's the first signature" };
}

export { type Carry, carryOf } from "../authority/genesis-words.js";

/** The replacement instruction when the retired recovery command is requested. */
export function recoverLines(): string[] {
  return [ALL_KEEPER_KEYS_LOST, REINSTALL_RETENTION, ADD_SPARE_PASSKEY];
}
