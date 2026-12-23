import { randomBytes } from "node:crypto";
import type { RunId } from "./primitives.js";

// Crockford base32 ULID: 48 bits of time, 80 of randomness (RunId). It identifies a run, and it identifies a setup
// install in the journal — two callers in two trees that must produce the same shape, so it lives here rather than in
// either of them.

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function ulid(nowMs: number, random: Uint8Array = randomBytes(10)): RunId {
  let time = nowMs;
  const t = new Array<string>(10);
  for (let i = 9; i >= 0; i--) {
    t[i] = CROCKFORD[time % 32] ?? "0";
    time = Math.floor(time / 32);
  }
  let bits = 0;
  let acc = 0;
  let out = "";
  for (const byte of random.subarray(0, 10)) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(acc >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return `${t.join("")}${out.slice(0, 16)}`;
}

/**
 * The UTC month of a ULID's time, `yyyy-mm`: where a run's agent memory is filed (agent/memory/<yyyy-mm>/). An id that
 * is not a ULID files under `0000-00`, so a bad id can never land beside a real month's objects.
 */
export function ulidMonth(id: string): string {
  if (id.length !== 26) return "0000-00";
  let ms = 0;
  for (const ch of id.slice(0, 10)) {
    const digit = CROCKFORD.indexOf(ch);
    if (digit < 0) return "0000-00";
    ms = ms * 32 + digit;
  }
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "0000-00" : d.toISOString().slice(0, 7);
}
