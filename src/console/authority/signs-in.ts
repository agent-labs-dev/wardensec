import type { FoldState } from "../../authority/kernel/fold.js";
import { sameHmac } from "../../authority/people-hmac.js";
import { viewersWaiting } from "../../authority/viewers-waiting.js";
import { PEOPLE_WORDS } from "../words/settings.js";

// The sign-in pool holds one sign-in per address. A person drafted at an address another door already holds would be
// approved and never get one, so the draft is refused first, naming the role that address has. A viewer's door is
// named by their address, so a viewer drafted again (renamed, or invited again) keeps their own door.

/** The role an address already signs in with under another door than `kind` would make, or null. */
export function signsInAs(
  state: Pick<FoldState, "roster" | "people" | "decisions">,
  kind: "people.set" | "keeper.invite",
  email_hmac: string,
  address: string,
  founderEmail: string | undefined,
  now_ms: number,
): string | null {
  const roles = PEOPLE_WORDS.sign_in_roles;
  const same = (h: string): boolean => sameHmac(h, email_hmac);
  if (
    founderEmail !== undefined &&
    founderEmail.toLowerCase() === address &&
    state.roster.keepers.some((k) => k.accept === null && k.confirmed_seq === 0 && k.state !== "removed")
  )
    return roles.owner;
  if (state.roster.keepers.some((k) => k.state !== "removed" && same(k.email_hmac))) return roles.approver;
  if (state.roster.invites.some((i) => !i.used && i.expires_ms > now_ms && same(i.email_hmac))) return roles.invited;
  if (kind === "people.set") return null;
  if (state.people.some((p) => same(p.email_hmac))) return roles.viewer;
  if (viewersWaiting(state).some((w) => w.status === "locked" && same(w.email_hmac))) return roles.waiting;
  return null;
}
