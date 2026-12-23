import { MAX_SEQ } from "../../authority/kernel/body.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import type { IntentSigner } from "../intent.js";
import type { RenewSkipReason } from "../words/exceptions.js";
import { authorityFormId } from "./draft.js";

// Server-trusted renewal queue state carried across signer round-trips via the opaque `door` field.
//
// Why a MAC-authenticated token instead of an in-memory map:
// - The console is stateless across restarts and multiple tasks; the IntentSigner HMAC key is shared by the install.
// - Each token is MAC'd under the console's IntentSigner key over (identityKey, currentBodySha256, note, payload) and
//   ALSO bound into the step's `intent` form id (`renewQueueFormId`), so altering a single character, swapping users,
//   replaying on a different record, or changing the note fails both verification layers before anything reaches the
//   notary.
// - The note itself already lives inside the signed record body (`body.note`), so the token stays compact and always
//   fits inside the signer's fixed `DOOR` shape (/^[A-Za-z0-9_-]{40,800}$/) without changing the signer.

export const RENEW_QUEUE_MAX_ITEMS = 20;
export const RENEW_QUEUE_TTL_MS = 1_800_000;
const MAX_TTL_MS = 3_600_000;
const DOOR_SHAPE = /^[A-Za-z0-9_-]{40,800}$/;
const DOMAIN = "wardensec.renew_queue.v1";
const MAC_BYTES = 32;

const SKIP_TO_CODE: Readonly<Record<RenewSkipReason, string>> = Object.freeze({
  expired: "e",
  withdrawn: "w",
  already_renewed: "r",
  never_quiet: "n",
  not_renew_due: "d",
  not_draftable: "x",
});

const CODE_TO_SKIP: Readonly<Record<string, RenewSkipReason>> = Object.freeze({
  e: "expired",
  w: "withdrawn",
  r: "already_renewed",
  n: "never_quiet",
  d: "not_renew_due",
  x: "not_draftable",
});

export interface RenewQueueSkipped {
  readonly seq: number;
  readonly reason: RenewSkipReason;
}

export interface RenewQueueState {
  readonly total: number;
  readonly done: number;
  readonly currentSeq: number;
  readonly remaining: readonly number[];
  readonly skipped: readonly RenewQueueSkipped[];
  readonly days: number;
  readonly exp: number;
}

/** Form id that binds the step's intent token to both the drafted record body and its MAC-protected renewal queue. */
export function renewQueueFormId(bodySha256: string, door: string): string {
  return `${authorityFormId(bodySha256)}:rq:${door}`;
}

function isSeq(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 1 && v <= MAX_SEQ;
}

function validState(state: RenewQueueState): boolean {
  if (!Number.isSafeInteger(state.total) || state.total < 1 || state.total > RENEW_QUEUE_MAX_ITEMS) return false;
  if (!Number.isSafeInteger(state.done) || state.done < 0 || state.done >= state.total) return false;
  if (!isSeq(state.currentSeq)) return false;
  if (!Number.isSafeInteger(state.days) || state.days < 1 || state.days > 90) return false;
  if (!Number.isSafeInteger(state.exp) || state.exp <= 0) return false;
  if (state.done + 1 + state.remaining.length + state.skipped.length !== state.total) return false;
  const seen = new Set<number>([state.currentSeq]);
  for (const seq of state.remaining) {
    if (!isSeq(seq) || seen.has(seq)) return false;
    seen.add(seq);
  }
  for (const s of state.skipped) {
    if (!isSeq(s.seq) || seen.has(s.seq) || !(s.reason in SKIP_TO_CODE)) return false;
    seen.add(s.seq);
  }
  return true;
}

/**
 * Seal one renewal queue step into an opaque base64url token that fits the signer's `door` shape.
 * Returns null if the state is invalid or the encoded token exceeds the signer's 800-char `door` bound.
 */
export function sealRenewQueue(
  intents: IntentSigner,
  identityKey: string,
  bodySha256: string,
  note: string,
  state: RenewQueueState,
): string | null {
  if (!validState(state)) return null;
  const wire = {
    v: 1,
    t: state.total,
    k: state.done,
    c: state.currentSeq,
    r: [...state.remaining],
    s: state.skipped.map((x) => [x.seq, SKIP_TO_CODE[x.reason]]),
    d: state.days,
    e: state.exp,
  };
  const payload = Buffer.from(JSON.stringify(wire), "utf8");
  const mac = intents.sealMac(DOMAIN, [identityKey, bodySha256, note, payload]);
  const token = Buffer.concat([mac, payload]).toString("base64url");
  return DOOR_SHAPE.test(token) ? token : null;
}

/**
 * Verify and decode a renewal queue token returned by the signer.
 * Refuses any tampering, wrong session, wrong record body, altered note, or expired timestamp.
 */
export function openRenewQueue(
  intents: IntentSigner,
  token: string,
  identityKey: string,
  bodySha256: string,
  note: string,
  nowMs: number,
): RenewQueueState | null {
  if (typeof token !== "string" || !DOOR_SHAPE.test(token)) return null;
  const raw = Buffer.from(token, "base64url");
  // Reject non-canonical base64url encodings (e.g. modified trailing bits).
  if (raw.toString("base64url") !== token || raw.length <= MAC_BYTES) return null;
  const mac = raw.subarray(0, MAC_BYTES);
  const payload = raw.subarray(MAC_BYTES);
  if (!intents.verifyMac(DOMAIN, [identityKey, bodySha256, note, payload], mac)) return null;
  const parsed = parseStrict(payload.toString("utf8"));
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value)) {
    return null;
  }
  const o = parsed.value as Record<string, unknown>;
  if (o.v !== 1) return null;
  if (!Array.isArray(o.r) || !Array.isArray(o.s)) return null;
  const remaining: number[] = [];
  for (const item of o.r) {
    if (!isSeq(item)) return null;
    remaining.push(item);
  }
  const skipped: RenewQueueSkipped[] = [];
  for (const entry of o.s) {
    if (!Array.isArray(entry) || entry.length !== 2) return null;
    const [seq, code] = entry;
    const reason = typeof code === "string" ? CODE_TO_SKIP[code] : undefined;
    if (!isSeq(seq) || reason === undefined) return null;
    skipped.push(Object.freeze({ seq, reason }));
  }
  const exp = o.e;
  if (typeof exp !== "number" || !Number.isSafeInteger(exp) || exp <= nowMs || exp - nowMs > MAX_TTL_MS) return null;
  const state: RenewQueueState = Object.freeze({
    total: o.t as number,
    done: o.k as number,
    currentSeq: o.c as number,
    remaining: Object.freeze(remaining),
    skipped: Object.freeze(skipped),
    days: o.d as number,
    exp,
  });
  return validState(state) ? state : null;
}
