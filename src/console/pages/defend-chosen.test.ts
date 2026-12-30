import { describe, expect, it, vi } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import { escHtml } from "../../render/html-escape.js";
import { estate } from "../../testing/defend-authority.js";
import { everySection } from "../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { DEFEND_CHOSEN_WORDS as CW } from "../words/defend-setup.js";
import { DEFEND_WORDS } from "../words/settings.js";
import { SOLO_DEFEND_APPROVAL } from "./__fixtures__/console.js";
import { DEFEND_OFF_WORDS, type DefendStatus, defendNotOnBody, defendTile, renderDefendStatus } from "./defend.js";
import { defendChosenNotRun, defendSection } from "./settings/defend.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Defend chosen in the first signature and not set up yet: the fold holds the choice waiting for its A17 readback.
// The Defend page and Settings › Defend say it alike, and neither says Defend is off or on.

const NOW = Date.parse("2026-11-14T10:08:02Z");
const OFF: DefendStatus = {
  on: false,
  approval: SOLO_DEFEND_APPROVAL,
  paused: null,
  tick_ms: null,
  probed: false,
  live: [],
  pending: [],
  pending_complete: true,
  budget: null,
};
const CHOSEN: DefendStatus = { ...OFF, chosen: true };
const ON: DefendStatus = { ...OFF, on: true, probed: true, budget: { cap: 24, used: 0 } };
const name = (a: string) => a;

function expectChosen(html: string): void {
  // The page's neutral tone, as for Off: no failure mark.
  expect(html).toContain('<p class="sub tile " data-tile-state="chosen">');
  expect(html).toContain(`<b class="tile-state">${escHtml(CW.head)}</b>`);
  for (const s of [CW.chosen, CW.not_set_up, CW.next]) expect(html).toContain(escHtml(s));
  // No time: the signed body's `created` is when it was drafted, not when it was signed.
  expect(html).not.toMatch(/first signature at|\d\d:\d\d UTC/);
  expect(html).not.toContain(">Off<");
  expect(html).not.toMatch(/<b class="tile-state">On\b/);
  expect(html).not.toContain(escHtml(DEFEND_OFF_WORDS));
  expect(html).not.toContain("Defend is off");
}

describe("the Defend page while a Defend choice waits for its set-up step", () => {
  it("says Defend was chosen in the first signature, is not set up, and names the step that sets it up", () => {
    expectChosen(renderDefendStatus(CHOSEN, NOW, name));
    expect(defendTile(CHOSEN, NOW)).toEqual({ state: "chosen", words: CW.head });
    expect(CW.chosen).toBe("Defend was chosen at setup, in your first signature.");
  });

  it("every Defend page that is drawn while Defend is not on says it in the same words", () => {
    expectChosen(defendNotOnBody(false, true));
  });

  it("with no choice waiting reads exactly as before: Off, and that Defend is off", () => {
    for (const html of [renderDefendStatus(OFF, NOW, name), defendNotOnBody(false)]) {
      expect(html).toContain('data-tile-state="off"');
      expect(html).toContain('<b class="tile-state">Off</b>');
      expect(html).toContain(`<section class="card"><p>${escHtml(DEFEND_OFF_WORDS)}</p></section>`);
      expect(html).not.toContain(escHtml(CW.head));
      expect(html).not.toContain(escHtml(CW.next));
    }
    expect(defendTile(OFF, NOW)).toEqual({ state: "off", words: "Off" });
  });

  it("with Defend on reads exactly as before, whatever choice is held", () => {
    for (const s of [ON, { ...ON, chosen: true }]) {
      const html = renderDefendStatus(s, NOW, name);
      expect(html).toContain('data-tile-state="on"');
      expect(html).toContain("On. Defend&#39;s self-check reported this hour; 0 blocks in force.");
      expect(html).not.toContain(escHtml(CW.head));
      expect(html).not.toContain(escHtml(CW.not_set_up));
    }
  });

  it("without a Defend licence the lock stands, chosen or not", () => {
    for (const html of [
      renderDefendStatus(CHOSEN, NOW, name, false, null, { previews: [] }),
      defendNotOnBody(true, true),
    ]) {
      expect(html).toContain('data-tile-state="off"');
      expect(html).not.toContain(escHtml(CW.head));
      expect(html).not.toContain(escHtml(CW.not_set_up));
    }
  });
});

describe("Settings › Defend and the Defend page tell one state", () => {
  const at = (e: ReturnType<typeof estate>) => e.L.t + 60_000;

  it("while the choice waits for its readback, both say it was chosen at setup and name the one step", () => {
    const e = estate(false, {}, [], { witness: false });
    const state = fold(e.L.input(), { early: at(e), late: at(e) });
    expect(defendChosenNotRun(state)).toBe(true);
    const settings = defendSection(state, at(e));
    expect(settings).toContain(escHtml(CW.setup));
    expect(settings).toContain(escHtml(CW.next));
    expect(settings).toContain(escHtml(DEFEND_WORDS.not_yet));
    expect(DEFEND_WORDS.not_yet.startsWith(`${CW.setup} ${CW.next} `)).toBe(true);
    // The Defend page in the same state names the same step in the same words.
    const page = renderDefendStatus({ ...OFF, chosen: defendChosenNotRun(state) }, at(e), name);
    expect(page).toContain(escHtml(CW.next));
    for (const body of [page, settings])
      expect(body).toContain('<code class="mono">warden defend on</code> <button type="button" data-copy');
    expect(settings).not.toContain(escHtml(DEFEND_WORDS.off));
    expect(settings).not.toContain(escHtml(DEFEND_WORDS.on));
  });

  it("once the readback is recorded neither says chosen: the choice is on", () => {
    const e = estate(false, {}, [], { witness: false });
    const g = e.L.input();
    const genesis = fold(g, { early: at(e), late: at(e) }).install?.genesis_hash ?? "";
    const read = e.L.input({ commitments: { ...g.commitments, a17_readback: a17ReadbackRecord(genesis) } });
    const state = fold(read, { early: at(e), late: at(e) });
    expect(defendChosenNotRun(state)).toBe(false);
    const settings = defendSection(state, at(e));
    expect(settings).toContain(escHtml(DEFEND_WORDS.on));
    expect(settings).not.toContain(escHtml(CW.next));
  });
});

// A link never sets the deploy-role list a person signs: the server renders the field from signed state alone,
// whatever the query string says, and no script the page serves names the field, so a fragment (which never reaches
// the server) has nothing that could read it into the field.
it("renders the deploy-role field from signed state only, never from a link", async () => {
  const { L } = estate(true);
  const state = fold(L.input(), L.now());
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  const keeper = state.roster.keepers[0];
  h.deps.authority = {
    fold: async () => state,
    keeperOf: () => keeper?.keeper_id ?? null,
    invoke: () => Promise.reject(new Error("Settings must not submit a signature")),
    outcomes: new SignOutcomes(),
  };
  const supplied = encodeURIComponent("arn:aws:iam::123456789012:role/SuppliedByLink AROAEXAMPLEDEPLOYR01");
  const results = await Promise.all([
    everySection(h, ALICE),
    h.get(ALICE, `/settings?tab=defend&deploy_assumers=${supplied}`),
    h.get(ALICE, `/settings?tab=defend&defend-assumers=${supplied}&deploy_assumers=${supplied}`),
  ]);
  const field = /<textarea id="defend-assumers"[^>]*>(.*?)<\/textarea>/s;
  const expected = field.exec(results[0]?.body ?? "")?.[1];
  expect(expected).toBeDefined();
  for (const response of results) {
    expect(response.status).toBe(200);
    expect(field.exec(response.body)?.[1]).toBe(expected);
    expect(response.body).not.toContain("SuppliedByLink");
    const scripts = [...response.body.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1] ?? "");
    expect(scripts.length).toBeGreaterThan(0);
    for (const script of scripts) expect(script).not.toMatch(/defend-assumers|deploy_assumers/);
  }
});
