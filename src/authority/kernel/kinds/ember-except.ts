// The `ember.except` kind: a standing exception for one principal (its ARN's sha256) on some Embers or on all of them,
// for at most 90 days. It is quiet. It covers only `value_read` touches: a use, an assume or a mutation of an Ember can
// never be excepted, and the Witness labels nothing else `excepted`.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { MAX_EMBERS_PER_RECORD } from "./ember-drill.js";
import { hashList, instantOf, isSha256, type JsonObject, ownFields } from "./read.js";

export const MAX_EXCEPT_MS = 90 * 86_400_000;

export interface EmberExcept {
  readonly principal_arn_sha256: string;
  readonly h: readonly string[] | "all";
  readonly expires: string;
  readonly expires_ms: number;
}

/** An `ember.except` body's own fields, or null. `createdMs` is the header's `created`. */
export function readEmberExcept(body: JsonObject, createdMs: number): EmberExcept | null {
  if (!ownFields(body, ["principal_arn_sha256", "h", "expires"])) return null;
  const { principal_arn_sha256, expires } = body;
  const h = body.h === "all" ? "all" : hashList(body.h, 1, MAX_EMBERS_PER_RECORD);
  const at = instantOf(expires);
  if (h === null || !isSha256(principal_arn_sha256) || at === null) return null;
  if (at <= createdMs || at - createdMs > MAX_EXCEPT_MS) return null;
  return Object.freeze({ principal_arn_sha256, h, expires: expires as string, expires_ms: at });
}
