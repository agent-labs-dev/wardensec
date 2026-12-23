import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { PEOPLE_WORDS } from "../words/settings.js";
import { signsInAs } from "./signs-in.js";

// An address another door already holds cannot be a new person's: each role it may hold is named, and an address
// whose sign-in is gone (a removed approver, a lapsed invitation) is free again. A viewer drafted again keeps their door.

const T = Date.parse("2027-04-04T00:00:00Z");
const h = (c: string) => c.repeat(64);
const R = PEOPLE_WORDS.sign_in_roles;

const state = {
  roster: {
    keepers: [
      { keeper_id: "k_OWNER", email_hmac: h("0"), accept: null, confirmed_seq: 0, state: "confirmed" },
      { keeper_id: "k_A", email_hmac: h("a"), state: "confirmed" },
      { keeper_id: "k_GONE", email_hmac: h("9"), state: "removed" },
    ],
    invites: [
      { keeper_id: "k_B", email_hmac: h("b"), used: false, expires_ms: T + 1 },
      { keeper_id: "k_OLD", email_hmac: h("8"), used: false, expires_ms: T },
      { keeper_id: "k_USED", email_hmac: h("7"), used: true, expires_ms: T + 1 },
    ],
  },
  people: [{ email_hmac: h("c"), display: "Cam", role: "viewer" }],
  decisions: [
    { body_sha256: h("1"), status: "locked", reader: { email_hmac: h("d"), display: "Dee" }, counted: [], need: 1 },
    { body_sha256: h("2"), status: "pending", reader: { email_hmac: h("e"), display: "Eve" }, counted: [], need: 2 },
  ],
} as unknown as FoldState;

const as = (kind: "people.set" | "keeper.invite", hmac: string, address = "new@example.com") =>
  signsInAs(state, kind, hmac, address, "owner@example.com", T);

describe("an address that already signs in to this console", () => {
  it("is named by the role it signs in with, for a viewer and for an approver", () => {
    for (const kind of ["people.set", "keeper.invite"] as const) {
      expect(as(kind, h("f"), "owner@example.com")).toBe(R.owner);
      expect(as(kind, h("a"))).toBe(R.approver);
      expect(as(kind, h("b"))).toBe(R.invited);
    }
    expect(as("keeper.invite", h("c"))).toBe(R.viewer);
    expect(as("keeper.invite", h("d"))).toBe(R.waiting);
  });

  it("releases the original founder's address after removal while still checking the current roster", () => {
    const keepers = state.roster.keepers.map((k) =>
      k.keeper_id === "k_OWNER" ? { ...k, state: "removed" as const } : k,
    );
    const removed = { ...state, roster: { ...state.roster, keepers } };
    for (const kind of ["keeper.invite", "people.set"] as const) {
      const check = (email: string) => signsInAs(removed, kind, email, "owner@example.com", "Owner@example.com", T);
      expect(check(h("f"))).toBeNull();
      expect(check(h("b"))).toBe(R.invited);
      expect(check(h("a"))).toBe(R.approver);
    }
  });

  it("lets a viewer be drafted again at their own address: their door is named by it", () => {
    expect(as("people.set", h("c"))).toBeNull();
    expect(as("people.set", h("d"))).toBeNull();
  });

  it("is free once its sign-in is gone, and a viewer still short of approvals holds none", () => {
    for (const c of ["9", "8", "7", "e", "f"]) {
      expect(signsInAs(state, "keeper.invite", h(c), "new@example.com", undefined, T)).toBeNull();
    }
  });
});
