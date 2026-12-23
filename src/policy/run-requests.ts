import { type Sha256Hex, sha256Hex } from "../model/primitives.js";
import {
  PREVIEW_MAX_QUEUED_PER_KEEPER,
  type PreviewRequest,
  type RunRequest,
  type RunRequestBody,
  type RunRequestRefusal,
} from "../model/run-request.js";
import { canonical, type SignatureContext } from "./canonical.js";
import { challengeFor, type StoredCredential, verifyAssertion } from "./webauthn.js";

// A signed "run a scan now" request, verified exactly as a console decision is (the decision checks): the
// same canonical JSON, the same WebAuthn assertion over its hash, the same operators file, the same signer hostname.
// The console can write one of these and nothing else about it is believed.

// A body dated further ahead than this is refused, and the refusal is recorded: waiting does not make it valid. The
// same skew the decision reader allows, for the same reason.
export const FUTURE_SKEW_MS = 5 * 60_000;

// The WebAuthn challenge's preimage: sha256 over the RFC 8785 form of the body without its signature.
export function runRequestBodyHash(request: RunRequest | RunRequestBody): Sha256Hex {
  const { sig: _sig, ...body } = request as RunRequest;
  return sha256Hex(canonical(body));
}

// Why one signed request does not count, or null when it does. `now` is the scanner's clock: a request whose window
// has already closed is not refused here — it has expired, which is a different thing the gate records differently.
export function runRequestRefusal(
  request: RunRequest,
  bodyHash: Sha256Hex,
  c: SignatureContext & { readonly keeperKeys?: readonly StoredCredential[] },
): RunRequestRefusal | null {
  if (request.instance_id !== c.instanceId) return "foreign_instance";
  if (Date.parse(request.created) > c.now.getTime() + FUTURE_SKEW_MS) return "future";
  const id = request.sig.credential_id;
  const operator = c.operators.operators.find((o) => o.email === request.actor);
  const credential = operator?.credentials.find((k) => k.id === id) ?? c.keeperKeys?.find((k) => k.id === id);
  if (credential === undefined) return operator === undefined ? "not_operator" : "unknown_credential";
  if (c.rpId === undefined) return "no_rp_id";
  const result = verifyAssertion(request.sig, credential, {
    challenge: challengeFor(bodyHash),
    rpId: c.rpId,
    origin: `https://${c.rpId}`,
  });
  return result.ok ? null : "signature";
}

// The window has closed: the body said so itself, and the gate reached it after.
export function runRequestExpired(request: Pick<RunRequest, "not_after">, now: Date): boolean {
  return Date.parse(request.not_after) <= now.getTime();
}

// Refusals that mean the console could not produce an operator's signature. A console that is merely out of date
// produces none of these; a compromised one produces nothing else, so a handful in a day is worth the channel.
export const SIGNATURE_REFUSALS: readonly RunRequestRefusal[] = [
  "not_operator",
  "unknown_credential",
  "signature",
  "malformed",
];

// More than this many signature refusals inside one UTC day raises RUN_REQUEST_REFUSED: it turns a console compromise
// from a nuisance nobody reads into a finding on the board.
export const REFUSAL_ALERT_THRESHOLD = 3;

export function signatureRefusals(records: readonly { verdict: string; why?: string }[]): number {
  return records.filter((r) => r.verdict === "refused" && SIGNATURE_REFUSALS.includes(r.why as RunRequestRefusal))
    .length;
}

// ---- preview requests ------------------------------------------------------------------------------------------
//
// A preview request is not signed (model/run-request.ts PreviewRequest): it asks for a bounded, read-only computation
// and nothing else. What the reader holds it to is the instance, the clock, and the queue.

export type PreviewRequestRefusal = "foreign_instance" | "future" | "expired";

/** Why one preview request does not count, or null when it does. */
export function previewRequestRefusal(
  request: PreviewRequest,
  c: { readonly instanceId: string; readonly now: Date },
): PreviewRequestRefusal | null {
  if (request.instance_id !== c.instanceId) return "foreign_instance";
  if (Date.parse(request.created) > c.now.getTime() + FUTURE_SKEW_MS) return "future";
  if (runRequestExpired(request, c.now)) return "expired";
  return null;
}

export interface QueuedPreview {
  readonly id: string;
  readonly request: PreviewRequest;
}

/**
 * The preview requests that are waiting, oldest first: valid for this instance and clock, with no preview written for
 * their key yet, and at most three per keeper (the keeper's oldest three; a fourth is not queued, and is never served).
 * One request per key is kept (the oldest): two asks for the same conditions are one preview.
 */
export function previewQueue(
  all: readonly QueuedPreview[],
  c: { readonly instanceId: string; readonly now: Date; readonly written: (key: string) => boolean },
): QueuedPreview[] {
  const live = all
    .filter((q) => previewRequestRefusal(q.request, c) === null && !c.written(q.request.key))
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const seen = new Set<string>();
  const perKeeper = new Map<string, number>();
  const out: QueuedPreview[] = [];
  for (const q of live) {
    if (seen.has(q.request.key)) continue;
    const n = perKeeper.get(q.request.actor) ?? 0;
    if (n >= PREVIEW_MAX_QUEUED_PER_KEEPER) continue;
    seen.add(q.request.key);
    perKeeper.set(q.request.actor, n + 1);
    out.push(q);
  }
  return out;
}
