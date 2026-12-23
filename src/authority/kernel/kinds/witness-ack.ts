// The `witness.ack` kind: a keeper acknowledges the Witness's letter for one date by typing its seal. It is `loud`: it
// takes nothing away. The Witness checks the six words against its own letter for that date; the kernel checks only
// that they are six words of the seal list.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { civilUtcMs } from "../clock.js";
import { SEAL_WORD_COUNT, SEAL_WORDS } from "../seal.js";
import { type JsonObject, ownFields } from "./read.js";

export interface WitnessAck {
  readonly letter_date: string;
  readonly seal: string;
}

const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

function isDate(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const m = DATE.exec(v);
  if (m === null) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  return civilUtcMs(y, mo, d, 0, 0, 0) !== null;
}

/** A `witness.ack` body's own fields, `{letter_date, seal}`, or null. */
export function readWitnessAck(body: JsonObject): WitnessAck | null {
  if (!ownFields(body, ["letter_date", "seal"])) return null;
  const { letter_date, seal } = body;
  if (!isDate(letter_date) || typeof seal !== "string") return null;
  const words = seal.split(" ");
  if (words.length !== SEAL_WORD_COUNT || !words.every((w) => SEAL_WORDS.includes(w))) return null;
  return Object.freeze({ letter_date, seal });
}
