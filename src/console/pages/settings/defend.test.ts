import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { Ledger, newKey } from "../../../testing/authority-ledger.js";
import {
  estate,
  foldNow,
  K1,
  PROTECTED,
  removalInForceFold,
  SIGNED_LIMITS,
} from "../../../testing/defend-authority.js";
import { CAP_IDS } from "../../../verifier/judge/limits.js";
import { DEFEND_FORM_FIELD } from "../../authority/defend-forms.js";
import { DEFEND_WORDS, DEFEND_CONTROL_WORDS as W } from "../../words/settings.js";
import { type DefendControls, defendSection, type HeldRow } from "./defend.js";
import { defendExclusions } from "./exceptions.js";
import { timeWords } from "./row.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (4.8; 5.2 section 3): Settings › Defend. A keeper gets the controls the state allows, each one record through the one
// authority draft route: Turn on with its kinds of action, Turn off, Pause now or Resume, Limits; Holding now with Undo
// and Undo all; Standing orders listed with their page. Without a Defend licence, one sentence and the plan link in
// place of the controls.

const LICENCE = { state: "valid", features: ["watch", "defend"] };
const licensed = (s: FoldState): FoldState => ({ ...s, license: LICENCE }) as unknown as FoldState;
const INTENT = "i".repeat(43);
const keeper = (holds: readonly HeldRow[] | null = []): DefendControls => ({
  access: { kind: "keeper", intent: INTENT },
  holds,
  intentFor: (id) => `intent-for:${id}`,
});
const viewer = (holds: readonly HeldRow[] | null = []): DefendControls => ({ access: { kind: "read" }, holds });

const offState = () => {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  return licensed(foldNow(L));
};
const onState = () => licensed(foldNow(estate(true).L));
const forms = (html: string) => [...html.matchAll(/action="([^"]+)"/g)].map((m) => m[1]);
const AT = Date.UTC(2027, 3, 4, 9, 30);
const HOLD: HeldRow = { act12: "0123456789ab", action_words: "Stop a role from acting", expires_ms: AT + 3_600_000 };

describe("Settings › Defend while Defend is off", () => {
  it("offers an approver Turn on with the three kinds of action, through the authority draft route", () => {
    const html = defendSection(offState(), AT, keeper());
    expect(html).toContain(DEFEND_WORDS.off);
    expect(forms(html)).toEqual(["/authority/defend.enable/draft"]);
    expect(html).toContain(`name="${DEFEND_FORM_FIELD}"`);
    expect(html).toContain(`name="intent" value="${INTENT}"`);
    for (const c of ["identity", "contain", "exposure"]) expect(html).toContain(`name="defend_class" value="${c}"`);
    expect(html).not.toContain(W.turn_off);
    expect(html).not.toContain(W.limits);
  });

  it("offers a viewer nothing to change", () => {
    const html = defendSection(offState(), AT, viewer());
    expect(html).not.toContain("<form");
    expect(html).toContain(DEFEND_WORDS.off);
  });
});

describe("Settings › Defend on an install with no Defend licence", () => {
  it("says Defend is locked, the word every other page uses, never that it is off", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const html = defendSection(foldNow(L), AT, keeper());
    expect(html).toContain(DEFEND_WORDS.locked);
    expect(html).not.toContain(DEFEND_WORDS.off);
    expect(html).toContain(DEFEND_WORDS.no_licence);
  });
});

describe("Settings › Defend while Defend is on", () => {
  // While Defend is on, Standing orders offers New standing order.
  it("offers Pause now, Limits, Turn off and New standing order, never Turn on", () => {
    const html = defendSection(onState(), AT, keeper());
    expect(html).toContain(DEFEND_WORDS.on);
    // One name for the feature: its button says New standing order, as the Defend page's does.
    expect(html).toContain('<summary class="button">New standing order</summary>');
    // One plain sentence; who is held, the rehearsal and the signed order's name follow it quieter, never as a
    // disclosure inside the form's own.
    expect(html).toContain("<p>This order targets only keys, users and roles created by its trigger events.</p>");
    expect(html).not.toContain('name="order_may_contain"');
    expect(html).toMatch(
      /<p class="muted">Turning off a key puts [^<]*hold tag on its user until undo removes it\.[^<]*A protected identity or a key belonging to one waits for an approver\. The order rehearses for 7 days[^<]*Your signing page names this order night watch\.<\/p>/,
    );
    expect(html).not.toContain('class="fold why"');
    expect(html).not.toContain("Start night watch");
    expect(forms(html)).toEqual([
      "/authority/defend.pause/draft",
      "/authority/defend.settings/draft",
      "/authority/defend.disable/draft",
      "/authority/defend.order/draft",
    ]);
    expect(html).not.toContain('name="defend_class"');
  });

  it("offers Resume in place of Pause now while a pause stands", () => {
    const paused = { ...onState(), defend_paused_by_recovery: true } as FoldState;
    const html = defendSection(paused, AT, keeper());
    expect(html).toContain(DEFEND_WORDS.paused);
    expect(forms(html)[0]).toBe("/authority/defend.resume/draft");
    expect(forms(html)).not.toContain("/authority/defend.pause/draft");
  });

  // The verifier holds every new act while a signed removal is in force (verifier/authority.ts), and does not raise it
  // as a pause: this page is where an approver reads it, with when it runs out.
  it("says Defend takes no new action while a signed removal is in force, until when", () => {
    const { state, until_ms } = removalInForceFold();
    const html = defendSection(licensed(state), AT, keeper());
    expect(html).toContain(DEFEND_WORDS.on);
    expect(html).toContain(`<p>${DEFEND_WORDS.removal(timeWords(until_ms))}</p>`);
    expect(html).not.toContain(DEFEND_WORDS.paused);
    expect(defendSection(onState(), AT, keeper())).not.toContain("signed removal");
  });

  it("gives every limit in effect and its default", () => {
    const html = defendSection(onState(), AT, keeper());
    for (const id of CAP_IDS) {
      expect(html).toContain(`name="cap_${id}"`);
      expect(html).toMatch(
        new RegExp(`for="defend-cap-${id}">[^<]+default [0-9]+\\)</label><input[^>]+value="[0-9]+"`),
      );
    }
    expect(html).toContain(`name="cap_live_acts" min="1" max="25" step="1" value="${SIGNED_LIMITS.live_acts}"`);
    expect(html).toContain(`name="protect_remove" value="${PROTECTED[0]}"`);
    expect(html).toContain('name="breakglass"');
    // Defend limits stay on defend.settings and cross-link to detection limits and exceptions.
    expect(html).not.toContain('action="/authority/policy.change/draft"');
    expect(html).toContain('href="#w-budgets"');
    expect(html).toContain('href="#exceptions"');
  });

  it("offers 60 shared activations by default and keeps a previous signed limit", () => {
    const field = 'name="cap_all_firings_per_hour" min="1" max="100" step="1"';
    const fresh = defendSection(onState(), AT, keeper());
    expect(fresh).toContain(`${field} value="60"`);
    expect(fresh).toContain("Matches past the shared limit are held for a person.");
    const earlier = licensed(foldNow(estate(true, { limits: { all_firings_per_hour: 20 } }).L));
    expect(defendSection(earlier, AT, keeper())).toContain(`${field} value="20"`);
  });

  it("lists the standing orders' page", () => {
    const html = defendSection(onState(), AT, keeper());
    expect(html).toContain(W.orders);
    expect(html).toContain('href="/defend/orders"');
  });
});

it("shows Defend exclusions with the owning controls", () => {
  const state = onState();
  const config = state.defend.on;
  if (config === null) throw new Error("Defend is off in the fixture");
  const arn = "arn:aws:iam::111122223333:role/emergency";
  const unique_id = "AROABCDEFGHIJKLMNOPQR";
  const html = defendExclusions({
    ...state,
    defend: { ...state.defend, on: { ...config, breakglass: [{ arn, unique_id }] } },
  });
  expect(html).toContain(`<code>${arn} ${unique_id}</code>`);
  expect(html).toContain('href="#s-defend"');
  // Signed, not observed: whether Defend runs comes from the deployment readback in the Defend section alone.
  expect(html).toContain("signed for Defend");
  expect(html).not.toContain("in effect");
  expect(defendExclusions(offState())).toBe("");
});

describe("Holding now", () => {
  it("lists each hold with its end and an Undo, and Undo all, for an approver", () => {
    const html = defendSection(onState(), AT, keeper([HOLD]));
    expect(html).toContain(W.holding);
    expect(html).toContain('href="/defend/a/0123456789ab"');
    expect(html).toContain("Stop a role from acting");
    expect(html).toContain(W.ends_at(timeWords(HOLD.expires_ms)));
    expect(timeWords(HOLD.expires_ms)).toMatch(/^\d{1,2} [A-Z][a-z]{2} \d{4}, 10:30 UTC$/);
    expect(forms(html)).toContain("/defend/a/0123456789ab/undo");
    expect(forms(html)).toContain("/defend/undo-all");
    expect(html).toContain('value="intent-for:defend:undo:0123456789ab"');
    expect(html).toContain('value="intent-for:defend:undo-all"');
  });

  it("shows a viewer the holds without Undo, and says when nothing is held or the holds could not be read", () => {
    const seen = defendSection(onState(), AT, viewer([HOLD]));
    expect(seen).toContain('href="/defend/a/0123456789ab"');
    expect(seen).not.toContain("/undo");
    expect(defendSection(onState(), AT, keeper([]))).toContain(W.holding_none);
    expect(defendSection(onState(), AT, keeper(null))).toContain(W.holding_unread);
  });

  it("keeps Undo while Defend is off, so what it still holds can end early", () => {
    expect(forms(defendSection(offState(), AT, keeper([HOLD])))).toContain("/defend/a/0123456789ab/undo");
  });
});

describe("without a Defend license", () => {
  it("says so in one sentence with the plan link, and offers no control grayed out or otherwise", () => {
    const unlicensed = { ...onState(), license: { state: "valid", features: ["watch"] } } as unknown as FoldState;
    const html = defendSection(unlicensed, AT, keeper());
    expect(html).toContain(DEFEND_WORDS.no_licence);
    expect(html).toContain('href="#licence"');
    expect(forms(html)).toEqual([]);
    expect(html).not.toContain("disabled");
    expect(html).not.toContain(W.orders);
  });
});
