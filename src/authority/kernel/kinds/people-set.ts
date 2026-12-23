// The `people.set` kind: who may read the console without signing. A person is their `email_hmac` under the install's
// people key, never an address. `role: viewer` lets them read (class access); `role: none` takes that away (class
// restraint, so removing a reader never waits). A viewer signs nothing: only a confirmed keeper does.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { isText, type JsonObject, ownFields, SHA256_HEX } from "./read.js";

/** The longest display name genesis takes for a person, and so the longest one here. */
export const MAX_DISPLAY_CHARS = 64;
export const PEOPLE_ROLES = Object.freeze(["viewer", "none"] as const);

export interface PeopleSet {
  readonly email_hmac: string;
  readonly display: string;
  readonly role: (typeof PEOPLE_ROLES)[number];
}

/** A `people.set` body's own fields, `{email_hmac, display, role}`, or null. */
export function readPeopleSet(body: JsonObject): PeopleSet | null {
  if (!ownFields(body, ["email_hmac", "display", "role"])) return null;
  const { email_hmac, display, role } = body;
  if (typeof email_hmac !== "string" || !SHA256_HEX.test(email_hmac)) return null;
  if (!isText(display, MAX_DISPLAY_CHARS)) return null;
  if (role !== "viewer" && role !== "none") return null;
  return Object.freeze({ email_hmac, display, role });
}
