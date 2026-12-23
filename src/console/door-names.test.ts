import { describe, expect, it } from "vitest";
import { doorNames, sessionHoursOf, sessionHoursSentence } from "./door-names.js";
import { invite, K1, Ledger, newKey, run } from "./pages/__fixtures__/authority.js";
import { doorsHtml } from "./pages/install.js";
import { DOOR_WORDS } from "./words/install.js";
import { witnessViolations } from "./words/plain.js";

describe("doorNames", () => {
  it("does not seed a hardcoded wd-owner entry when no legacy wd-owner row is present", () => {
    const names = doorNames(null);
    expect(names.has("wd-owner")).toBe(false);
  });

  it("displays keeper and invite names for current and older spellings of pool usernames", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const id = "k_01MAB63Q4E3W5HST0GK2N3BPXB";
    invite(L, a, id, "Bea");
    L.wait(2 * 86_400_000);
    const names = doorNames(run(L));
    for (const [keeper, display] of [
      [K1, "AB"],
      [id, "Bea"],
    ] as const) {
      const username = `wd-${keeper}`;
      expect(names.get(username.toLowerCase())).toBe(display);
      for (const name of [username, username.toLowerCase()]) {
        const html = doorsHtml({
          at: "2026-11-01T12:00:00Z",
          names,
          rows: [{ username: name, record_sha256: null, state: "invited" }],
        });
        expect(html).toContain(`<th scope="row">${display}</th>`);
      }
    }
  });

  it("maps an email-keyed or Cognito UUID owner row to the chosen display name without exposing raw email", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const state = run(L);
    const expected = state.roster.keepers[0]?.display;
    expect(expected).toBe("AB");
    const uuid = "12345678-1234-4123-8123-1234567890ab";
    const names = doorNames(state, {
      ownerEmail: "alice@example.com",
      rows: [
        { username: "alice@example.com", record_sha256: null, state: "open" },
        { username: uuid, record_sha256: null, state: "open" },
      ],
    });
    expect(names.get("alice@example.com")).toBe(expected);
    expect(names.get(uuid)).toBe(expected);
    expect(names.has("wd-owner")).toBe(false);
  });

  it("keeps read-only compatibility for a legacy wd-owner row on an upgraded install", () => {
    const preGenesis = doorNames(null, {
      rows: [{ username: "wd-owner", record_sha256: null, state: "open" }],
    });
    expect(preGenesis.get("wd-owner")).toBe(DOOR_WORDS.owner);

    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const postGenesis = doorNames(run(L), {
      rows: [{ username: "wd-owner", record_sha256: null, state: "open" }],
    });
    expect(postGenesis.get("wd-owner")).toBe("AB");
  });

  it("renders held_day door state without leaking unshipped Witness terminology", () => {
    expect(DOOR_WORDS.states.held_day).toBe(
      "No confirmed pager mail could tell you first, so their sign-in waits a day.",
    );
    expect(witnessViolations(DOOR_WORDS.states.held_day)).toEqual([]);
    const rendered = doorsHtml({
      at: "2026-11-01T12:00:00Z",
      names: new Map([["viewer-1", "Alex"]]),
      rows: [{ username: "viewer-1", record_sha256: null, state: "held_day" }],
    });
    expect(rendered).toContain("No confirmed pager mail could tell you first, so their sign-in waits a day.");
    expect(rendered).not.toContain("Witness");
    expect(witnessViolations(rendered)).toEqual([]);
  });
});

describe("sessionHoursOf and sessionHoursSentence", () => {
  it("prefers signed edge.SessionHours over genesis and config fallback", () => {
    expect(sessionHoursOf(null, 8)).toBe(8);
    expect(sessionHoursSentence(8)).toBe("You stay signed in for 8 hours.");
    expect(sessionHoursSentence(1)).toBe("You stay signed in for 1 hour.");

    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const folded = run(L);
    const withSigned = {
      ...folded,
      install_records: {
        ...folded.install_records,
        params: [
          {
            stack: "edge" as const,
            name: "SessionHours",
            value_sha256: "0".repeat(64),
            by: "r1",
            until_ms: null,
            shown: "12",
          },
        ],
      },
    };
    expect(sessionHoursOf(withSigned, 8)).toBe(12);
  });
});
