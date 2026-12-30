import type { AuthorityKind } from "../../authority/kernel/body.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import { parseEnvelope } from "../../authority/kernel/record.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { DOOR_KINDS, doorAddress } from "../../notary/door-address.js";
import { formValue } from "../http.js";
import type { AuthorityConsoleDeps, RequestContext } from "../types.js";
import { PEOPLE_WORDS } from "../words/settings.js";
import { signsInAs } from "./signs-in.js";

// the address as the door will hold it, lower-cased and trimmed, or null when the gate could not hand it to Cognito. An
// address the form cannot hash or the door cannot hold is no person: the draft then refuses the empty fields as
// bad_fields.
export function typedAddress(form: URLSearchParams): string | null {
  return doorAddress((formValue(form, "email", 320) ?? "").trim().toLowerCase());
}

/** Why a typed person cannot be drafted: their address already signs in under another door; else null. */
export function addressSignsIn(
  ctx: RequestContext,
  kind: AuthorityKind,
  state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  form: URLSearchParams | null,
  authority: AuthorityConsoleDeps,
): string | null {
  if (kind !== "people.set" && kind !== "keeper.invite") return null;
  const email = form?.has("email") === true ? typedAddress(form) : null;
  if (email === null || authority.emailHmac === undefined) return null;
  const founder = ctx.deps.people?.founderEmail ?? authority.genesis?.founderEmail;
  const role = signsInAs(state, kind, authority.emailHmac(email), email, founder, ctx.now.getTime());
  if (role === null) return null;
  return role === PEOPLE_WORDS.sign_in_roles.viewer || role === PEOPLE_WORDS.sign_in_roles.waiting
    ? PEOPLE_WORDS.viewer_to_approver(role)
    : PEOPLE_WORDS.address_signs_in(role);
}

/** the typed address sealed to the drafted body, for the signer link; undefined when there is none to carry. */
export function doorToken(
  kind: string,
  form: URLSearchParams | null,
  authority: AuthorityConsoleDeps,
  body_sha256: string,
): string | undefined {
  if (!DOOR_KINDS.includes(kind) || form?.has("email") !== true || authority.sealDoor === undefined) return undefined;
  const email = typedAddress(form);
  return email === null ? undefined : authority.sealDoor(email, body_sha256);
}

/** The `email_hmac` a door may be made for: an invite's person, or a reader a `people.set` makes; else null. */
export function doorHmacOf(record: string): string | null {
  const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
  if (!env.ok) return null;
  const p = parseStrict(env.record.body_c14n);
  if (!p.ok || !isObject(p.value)) return null;
  const b = p.value;
  if (b.kind === "keeper.invite" && isObject(b.person ?? null)) {
    const h = (b.person as { readonly email_hmac?: Json }).email_hmac;
    return typeof h === "string" ? h : null;
  }
  if (b.kind === "people.set" && b.role === "viewer" && typeof b.email_hmac === "string") return b.email_hmac;
  return null;
}
