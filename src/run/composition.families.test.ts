import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, type EventFamilyCoverage } from "../model/index.js";
import { eventFamiliesOf } from "./composition.js";

const tamper: EventFamilyCoverage = {
  family: "tamper",
  status: "OK",
  names: EVENT_FAMILIES.tamper.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
};
const window = { from: "2026-10-20T08:00:00.000Z", to: "2026-10-20T09:00:00.000Z" } as const;

describe("the sweep's per-name event reads, as the rules' input", () => {
  it("lists every account-region that read its families, and nothing when none did", () => {
    expect(
      eventFamiliesOf([
        { account: "111122223333", region: "eu-west-1", ...window, families: [tamper] },
        { account: "111122223333", region: "us-east-1", ...window },
      ]),
    ).toEqual([{ account: "111122223333", region: "eu-west-1", families: [tamper] }]);
    expect(eventFamiliesOf([{ account: "111122223333", region: "eu-west-1", ...window }])).toBeUndefined();
    expect(eventFamiliesOf([])).toBeUndefined();
  });
});
