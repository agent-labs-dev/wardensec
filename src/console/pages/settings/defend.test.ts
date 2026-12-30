import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { omittedProtectionWords } from "../../../install/defend-plan-request.js";
import { escHtml } from "../../../render/html-escape.js";
import { type Key, Ledger, MIN, newKey } from "../../../testing/authority-ledger.js";
import {
  estate,
  foldNow,
  K1,
  K2,
  offAfterSettings,
  PROTECTED,
  removalInForceFold,
  SIGNED_LATER,
  SIGNED_LIMITS,
} from "../../../testing/defend-authority.js";
import { CAP_IDS } from "../../../verifier/judge/limits.js";
import { DEFEND_FORM_FIELD } from "../../authority/defend-forms.js";
import { DEFEND_OFF_WORDS as OFF } from "../../words/defend-off.js";
import { DEFEND_FORM_WORDS, DEFEND_WORDS, DEFEND_CONTROL_WORDS as W } from "../../words/settings.js";
import { type DefendControls, defendSection, type HeldRow, pauseOutlastsOff } from "./defend.js";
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

  it("lists what stays protected after Turn off, each with a box to stop, and ticks the kinds signed last", () => {
    const e = offAfterSettings();
    const off = licensed(foldNow(e.L));
    const standing = e.standing.defend.on;
    const html = defendSection(off, AT, { ...keeper(), standing });
    expect(forms(html)).toEqual(["/authority/defend.enable/draft"]);
    expect(html).toContain(W.protected_carried);
    for (const id of [...PROTECTED, ...SIGNED_LATER.protected_add])
      expect(html).toContain(`name="protect_remove" value="${id}"`);
    expect(html).toContain("role/release-operator AROAEXAMPLEDEPLOYR02");
    expect(html).toMatch(/value="contain" checked/);
    expect(html).not.toMatch(/value="exposure" checked/);
  });

  it("names the protected identities the published review leaves out of the session cutoff", () => {
    const e = offAfterSettings();
    const page = (omitted?: readonly string[]) =>
      defendSection(licensed(foldNow(e.L)), AT, { ...keeper(), standing: e.standing.defend.on, omitted });
    const left = escHtml(omittedProtectionWords(SIGNED_LATER.protected_add));
    expect(page(SIGNED_LATER.protected_add)).toContain(left);
    expect(page([])).not.toContain("no session cutoff names them");
    expect(page()).not.toContain("no session cutoff names them");
  });

  it("says so in place of Turn on when what was signed before Turn off could not be read", () => {
    const html = defendSection(licensed(foldNow(offAfterSettings().L)), AT, { ...keeper(), standing: "unread" });
    expect(html).not.toContain("<form");
    expect(html).toContain(escHtml(DEFEND_FORM_WORDS.prior_unread as string));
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
      "/authority/defend.order/draft",
    ]);
    // Turn off is there, and leads to the pause it needs first: the draft route refuses it before then.
    expect(html).toContain(
      '<details class="setting-change" id="defend-off"><summary class="button">Turn off</summary>',
    );
    expect(html).toContain('<a href="#defend-pause-note">Pause Defend</a>');
    expect(html).toContain('id="defend-pause-note"');
    expect(html).not.toContain('name="defend_class"');
  });

  it("offers Resume in place of Pause now while a pause stands", () => {
    const paused = { ...onState(), defend_paused_by_recovery: true } as FoldState;
    const html = defendSection(paused, AT, keeper());
    expect(html).toContain(DEFEND_WORDS.paused);
    expect(forms(html)[0]).toBe("/authority/defend.resume/draft");
    expect(forms(html)).not.toContain("/authority/defend.pause/draft");
  });

  describe("under the verifier's own pause, with no pause an approver signed", () => {
    /** The page with the pause in the verifier's ledger alone; `resumed_ms` signs a Resume that long after it. */
    const paused = (o: { solo?: boolean; resumed_ms?: number; wrong_ms?: number; later?: number } = {}) => {
      const { L, a, b } = estate(o.solo === true);
      const at = L.t;
      if (o.resumed_ms !== undefined) {
        L.wait(o.resumed_ms);
        const r = L.put("defend.resume", K1, {}, { key: a, lm: at + o.resumed_ms });
        const ref = { ref: { seq: r.seq, body_sha256: r.body_sha256 }, ref_body_c14n: r.body_c14n };
        if (b !== null) L.put("approve", K2, ref, { key: b, lm: at + o.resumed_ms + 1000 });
        L.wait(5 * MIN);
      }
      const state = licensed(foldNow(L));
      const verifierPause = { paused_ms: at, wrong_ms: at + (o.wrong_ms ?? 0) };
      const show = (who: DefendControls) => defendSection(state, L.t + (o.later ?? 0), { ...who, verifierPause });
      return { at, html: show(keeper()), read: show(viewer()) };
    };
    const resume = "/authority/defend.resume/draft";

    it("says Warden paused Defend and offers Resume, never Pause now", () => {
      const { html, read } = paused();
      expect(html).toContain(DEFEND_WORDS.verifier_paused);
      expect(forms(html)[0]).toBe(resume);
      expect(html).toContain('<summary class="button">Resume</summary>');
      // The state's own word is Paused, and nothing on the section says Defend is ready.
      expect(html).toMatch(/<p data-defend-canonical-state="[a-z_]+"><b>Paused<\/b><\/p><div data-defend-paused>/);
      expect(html).not.toContain(DEFEND_WORDS.on);
      expect(html).not.toContain(`<summary class="button">${W.pause}</summary>`);
      expect(html).toContain(W.resume_review);
      // Turn off still asks for a pause approvers sign, since a Resume could end this one.
      expect(html).toContain(`<summary class="button">${OFF.pause_again}</summary>`);
      // The rollback runbook names this button.
      const runbook = new URL("../../../../runbooks/R-release-transition.md", import.meta.url);
      expect(readFileSync(runbook, "utf8")).toContain(`**${OFF.pause_again}**`);
      expect(forms(html)).not.toContain("/authority/defend.disable/draft");
      expect(read).toContain(DEFEND_WORDS.verifier_paused);
      expect(read).not.toContain("<form");
    });

    it("says how long a sole approver's Resume waits, before it is signed", () => {
      expect(paused({ solo: true }).html).toContain(W.resume_wait("4 hours"));
    });

    it("says when a signed Resume takes effect and offers no second one", () => {
      const { at, html } = paused({ solo: true, resumed_ms: 10 * MIN });
      expect(html).toContain(DEFEND_WORDS.resume_at(timeWords(at + 10 * MIN + 240 * MIN)));
      expect(forms(html)).not.toContain(resume);
      const due = paused({ resumed_ms: 10 * MIN, later: MIN }).html;
      expect(due).toContain(DEFEND_WORDS.resume_due);
      expect(forms(due)).not.toContain(resume);
    });

    it("asks for Resume again once a wrong write found later has voided the signed one", () => {
      const { html } = paused({ solo: true, resumed_ms: 10 * MIN, wrong_ms: 12 * MIN });
      expect(html).toContain("A new wrong write was found. Sign Resume again.");
      expect(forms(html)[0]).toBe(resume);
      expect(paused({ wrong_ms: 12 * MIN }).html).not.toContain(DEFEND_WORDS.resume_again);
    });

    it("still offers Resume when the pause's own entry is too old to have been read", () => {
      const verifierPause = { paused_ms: null, wrong_ms: null };
      const html = defendSection(onState(), AT, { ...keeper(), verifierPause });
      expect(html).toContain(DEFEND_WORDS.verifier_paused);
      expect(forms(html)[0]).toBe(resume);
    });
  });

  it("offers the Turn off form only while Defend is paused and holds nothing, and Undo all, then turn off until then", () => {
    const paused = { ...onState(), defend_paused_by_recovery: true } as FoldState;
    const disable = "/authority/defend.disable/draft";
    expect(forms(defendSection(paused, AT, keeper([])))).toContain(disable);
    for (const [state, holds] of [
      [onState(), []],
      [onState(), [HOLD]],
      [paused, [HOLD]],
      [paused, null],
    ] as const)
      expect(forms(defendSection(state, AT, keeper(holds)))).not.toContain(disable);

    const held = defendSection(paused, AT, keeper([HOLD]));
    expect(held).toContain('<summary class="button">Undo all, then turn off</summary>');
    expect(held).toContain(OFF.step_paused);
    // The step leads to the one Undo all on the page.
    expect(held).toContain('<a href="#defend-undo-all-note">Undo all</a>');
    expect(held.match(/id="defend-undo-all-note"/g)).toHaveLength(1);
    expect(held).toContain("Turn off is available once Defend is paused and holds nothing.");
    const undoing = defendSection(paused, AT, keeper([{ ...HOLD, undo: "Undo signed." }]));
    expect(undoing).toContain(OFF.step_undoing);
    expect(undoing).not.toContain("#defend-undo-all-note");
    expect(defendSection(paused, AT, keeper(null))).toContain(OFF.step_unread);
    expect(defendSection(paused, AT, viewer([HOLD]))).not.toContain('id="defend-off"');
  });

  it("offers Pause again in place of Turn off once the pause could end before Turn off takes effect", () => {
    const paused = (cosigned: boolean) => {
      const { L, a, b } = estate();
      const at = L.t;
      const cosig = cosigned ? { cosig: b as Key } : {};
      L.put("defend.pause", K1, { reason: "Before turning it off." }, { key: a, link: "anchor", lm: at, ...cosig });
      L.wait(5 * MIN);
      return { at, state: licensed(foldNow(L)) };
    };
    const one = paused(false);
    // The hour, less the five minutes a change settles and ten to sign it: 45 minutes in, there is no time left.
    for (const [min, outlasts] of [
      [5, true],
      [44, true],
      [45, false],
      [59, false],
      [61, false],
    ] as const)
      expect(pauseOutlastsOff(one.state, one.at + min * MIN), `${min} minutes`).toBe(outlasts);
    const disable = "/authority/defend.disable/draft";
    const pause = "/authority/defend.pause/draft";
    const early = forms(defendSection(one.state, one.at + 44 * MIN, keeper()));
    expect([early.includes(disable), early.includes(pause)]).toEqual([true, false]);
    const late = defendSection(one.state, one.at + 50 * MIN, keeper());
    expect([forms(late).includes(disable), forms(late).includes(pause)]).toEqual([false, true]);
    expect(late).toContain(`<summary class="button">${OFF.pause_again}</summary>`);

    // Signed by both approvers it never lapses.
    const both = paused(true);
    for (const min of [5, 59, 600]) expect(pauseOutlastsOff(both.state, both.at + min * MIN)).toBe(true);
    // With one approver left, Turn off waits the hour a sole approver waits: longer than the pause has.
    const { keepers } = one.state.roster;
    const alone = { ...one.state, roster: { ...one.state.roster, keepers: keepers.slice(0, 1) } };
    expect(pauseOutlastsOff(alone, one.at + 5 * MIN)).toBe(false);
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
