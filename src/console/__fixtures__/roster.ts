import type { FoldState } from "../../authority/kernel/fold.js";
import { emailHmac } from "../roles.js";
import type { PeopleSource } from "../types.js";

// the roster a page test's door reads. A folded state with these people as confirmed keepers and these as readers,
// shaped as roles.ts reads it and nothing more: the door's own tests (roles.test.ts, access.test.ts) fold real ledgers,
// and page tests only need someone at the door.

export const PEOPLE_KEY = new Uint8Array(32).fill(9);

export function rosterState(keepers: readonly string[], viewers: readonly string[] = []): FoldState {
  return {
    status: "folded",
    roster: {
      keepers: keepers.map((email, i) => ({
        keeper_id: `k_fixture_${i}`,
        email_hmac: emailHmac(PEOPLE_KEY, email),
        display: email.split("@")[0] ?? email,
        state: "confirmed",
      })),
      invites: [],
    },
    people: viewers.map((email) => ({
      email_hmac: emailHmac(PEOPLE_KEY, email),
      display: email.split("@")[0] ?? email,
      role: "viewer",
    })),
  } as unknown as FoldState;
}

export function rosterSource(keepers: readonly string[], viewers: readonly string[] = []): PeopleSource {
  const state = rosterState(keepers, viewers);
  return { fold: () => Promise.resolve(state), emailHmac: (email) => emailHmac(PEOPLE_KEY, email) };
}
