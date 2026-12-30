import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { estate, foldNow, offAfterSettings, PROTECTED, SIGNED_LATER } from "../testing/defend-authority.js";
import { carryForward, signedBodiesIn, standingDefend } from "./defend-standing.js";
import { canon } from "./kernel/canon.js";
import { defendConfig } from "./kernel/defend-on.js";
import { readDefendChoice } from "./kernel/genesiscarry.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("./kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

describe("the Defend settings that stood before Defend was turned off", () => {
  it("are the ones the kernel held just before the disable, not the first signature's", async () => {
    const e = offAfterSettings();
    const off = foldNow(e.L);
    expect(defendConfig(off)).toBeNull();
    const standing = await standingDefend(off, e.body);
    expect(standing).toEqual(defendConfig(e.standing));
    expect(standing).toMatchObject({ protected: [...PROTECTED, ...SIGNED_LATER.protected_add] });
    expect(await standingDefend(off, signedBodiesIn(e.L.input()))).toEqual(standing);
  });

  it("are the ones in force while Defend is on, and none when it never was", async () => {
    const { L } = estate(true);
    expect(await standingDefend(foldNow(L), async () => null)).toEqual(defendConfig(foldNow(L)));
    const never = {
      ...foldNow(L),
      genesis: null,
      genesis_defend: null,
      defend: { on: null, pending: [], off_by: null },
    };
    expect(await standingDefend(never as never, async () => null)).toBeNull();
  });

  it("are unread when the fold is degraded, or disagrees on whether the first signature's choice is on", async () => {
    const on = foldNow(estate(true).L);
    expect(on.defend.on).toMatchObject({ by: null });
    const off = { ...on.defend, on: null };
    const read = (state: unknown) => standingDefend(state as typeof on, async () => null);
    expect(await read({ ...on, defend: off })).toBe("unread");
    expect(await read({ ...on, genesis_defend: { ...on.genesis_defend, effective: false } })).toBe("unread");
    expect(await read({ ...on, degraded: "gap" })).toBe("unread");
  });

  it("follow a second turn on and off, whose settings replace the first ones", async () => {
    const e = offAfterSettings();
    const standing = await standingDefend(foldNow(e.L), e.body);
    if (standing === null || standing === "unread") throw new Error("not read");
    const { settings, ...choice } = carryForward(standing);
    const next = { ...choice, settings: { ...settings.other, protected_add: ["AROAEXAMPLESECONDON1"] } };
    e.put("defend.enable", JSON.parse(JSON.stringify(next)));
    const again = defendConfig(foldNow(e.L));
    expect(again?.protected).toEqual(["AROAEXAMPLESECONDON1"]);
    e.put("defend.disable", {});
    expect(await standingDefend(foldNow(e.L), e.body)).toEqual(again);
  });

  it("replay changes that took effect in the same second in ledger order", async () => {
    const e = offAfterSettings();
    const off = foldNow(e.L);
    const at = off.decisions.findIndex((d) => d.kind === "defend.settings");
    const row = off.decisions[at];
    if (row === undefined) throw new Error("no signed settings");
    const id = "AROAEXAMPLESAMESECND";
    const signed = [{ protected_add: [id] }, { protected_remove: [id] }].map((fields) => {
      const { protected_add: _, ...body } = JSON.parse(e.bodies.get(row.body_sha256) ?? "");
      const text = canon({ ...body, ...fields });
      return { text, sha: createHash("sha256").update(text).digest("hex") };
    });
    const texts = new Map(signed.map((s) => [s.sha, s.text]));
    const body = async (sha: string) => texts.get(sha) ?? (await e.body(sha));
    for (const order of [signed, [...signed].reverse()]) {
      const same = order.map((s) => ({ ...row, body_sha256: s.sha }));
      const decisions = [...off.decisions.slice(0, at), ...same, ...off.decisions.slice(at + 1)];
      const standing = await standingDefend({ ...off, decisions } as typeof off, body);
      if (standing === null || standing === "unread") throw new Error("not read");
      expect(standing.protected.includes(id)).toBe(order !== signed);
    }
  });

  it("are unread when a signed body is missing, altered or fails to load", async () => {
    const e = offAfterSettings();
    const off = foldNow(e.L);
    const altered = (e.bodies.get(e.changed.body_sha256) ?? "").replace("AROAEXAMPLESIGNLATER", "AROAEXAMPLEATTACKER1");
    expect(altered).toContain("AROAEXAMPLEATTACKER1");
    expect(await standingDefend(off, async () => null)).toBe("unread");
    expect(await standingDefend(off, async () => altered)).toBe("unread");
    expect(await standingDefend(off, () => Promise.reject(new Error("AccessDenied")))).toBe("unread");
  });

  it("carry into a body the kernel reads back to the same choice", () => {
    const cfg = defendConfig(offAfterSettings().standing);
    if (cfg === null) throw new Error("Defend was not on");
    const { settings, ...choice } = carryForward(cfg);
    const body = { ...choice, settings: { ...settings.other, breakglass: settings.breakglass } };
    expect(readDefendChoice(JSON.parse(JSON.stringify(body)))).toEqual(carryForward(cfg));
  });
});
