import { describe, expect, it } from "vitest";
import { CHECK_COPY } from "../../render/check-copy.js";
import { DIRECTED_TITLES } from "./V-002.js";
import { TITLES } from "./V-024.js";

// The words on a tamper or alert-cut row told by its direction. The finding page shows no caller (only resources and
// short event ids), so these words never say the page names one: they send the reader to the cited event, whose full
// id `warden show` prints and which finds the call and its caller in the account's CloudTrail event history.
const ON = [
  ...Object.values(DIRECTED_TITLES).flatMap((t) => (t.on === undefined ? [] : [`V-002::${t.on}`])),
  `V-024::${TITLES.ALERT_CUT_ON}`,
];
const OPEN = [...Object.values(DIRECTED_TITLES).map((t) => `V-002::${t.open}`), `V-024::${TITLES.ALERT_CUT_OPEN}`];
const NAMES_A_PERSON = /names who|person named|beside who|identity's owner|ask the person/i;

describe("the words on a row told by its direction", () => {
  it("covers every switched-on and not-read-in-full title of both rules", () => {
    expect(ON).toHaveLength(5);
    expect(OPEN).toHaveLength(6);
    for (const key of [...ON, ...OPEN]) expect({ key, has: CHECK_COPY[key] !== undefined }).toEqual({ key, has: true });
  });

  it("never says the page names who made the call, and says where to find them", () => {
    for (const key of [...ON, ...OPEN]) {
      const c = CHECK_COPY[key];
      const words = [c?.what, c?.why, c?.fix].filter((w) => w !== undefined).join(" ");
      expect({ key, claims: NAMES_A_PERSON.exec(words)?.[0] ?? null }).toEqual({ key, claims: null });
      expect({ key, fix: c?.fix }).toMatchObject({
        key,
        fix: expect.stringMatching(/warden show.*CloudTrail event history/),
      });
    }
  });

  it("tells a switch-on as nothing to restore, in plain words", () => {
    for (const key of ON)
      expect({ key, fix: CHECK_COPY[key]?.fix }).toMatchObject({
        key,
        fix: expect.stringMatching(/^Nothing to restore\./),
      });
    expect(CHECK_COPY["V-002::GuardDuty protection switched on"]?.what).toMatch(/every fifteen minutes/);
  });
});
