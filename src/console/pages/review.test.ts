import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { describeWarrant } from "../../authority/kernel/describe.js";
import { fold } from "../../authority/kernel/fold.js";
import { emailHmac } from "../../authority/people-hmac.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import { escHtml } from "../../render/html-escape.js";
import { assertion, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import type { AuthorityConsoleDeps, RequestContext } from "../types.js";
import { claimViolations, plainViolations, remnantViolations, screenText } from "../words/plain.js";
import { REVIEW_WORDS } from "../words/review.js";
import { type RecordedInput, renderRecorded } from "./review.js";

// The review page leads with the change in plain words, and the check words and the exact record sit under "Show the
// exact record". The Recorded page says only what this release does, links back to the setting it changed and shows
// that row's new state as Settings shows it.

const K1 = keeperId(1);
const PEOPLE_KEY = new Uint8Array(32).fill(9);

async function setup() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const clock = new Clock(L.t);
  const notary = createNotary(notaryDeps(L, clock).deps);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  const authority: AuthorityConsoleDeps = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: (p) => notary(p),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  h.deps.authority = authority;
  return { L, a, h, clock };
}

type Link = { body: string; facts: Parameters<typeof describeWarrant>[1]; intent: string; return: string };

function linkOf(html: string): Link {
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

const mainOf = (html: string) => /<main[\s\S]*?<\/main>/.exec(html)?.[0] ?? "";
const EXACT = '<details class="exact-record"';

// Settings › Watching › Extra check packs: add one. Louder, so it takes effect once signed with one keeper.
const packs = { key: "rules.packs", op: "add", v: '"cognito"', note: "More rules for the demo.", class: "loud" };
// Settings › Agents: turn them off. Only takes power away, so it needs no licence and lands once signed.
const agentsOff = { key: "llm.enabled", op: "set", v: "false", note: "Agents off for the demo.", class: "restraint" };

describe("the review page leads with the change in plain words", () => {
  it("says what changes, from what to what, what kind of change it is, who must sign and why", async () => {
    const t = await setup();
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", packs, AUTHORITY_DRAFT_FORM);
    expect(res.status, res.body.slice(0, 400)).toBe(200);
    const main = mainOf(res.body);
    const at = main.indexOf(EXACT);
    expect(at).toBeGreaterThan(0);
    const lead = main.slice(0, at);
    expect(lead).toContain("Extra check packs");
    // Before and after, formatted as the Settings row formats a value.
    // pack names come from the kernel's setting words, where Cognito is a name.
    expect(lead).toContain(escHtml(REVIEW_WORDS.from_to("Core", "Core and Cognito")));
    expect(lead).toContain("Makes Warden louder. Takes effect once signed.");
    expect(lead).toContain(escHtml(REVIEW_WORDS.keepers(1)));
    expect(lead).toContain("More rules for the demo.");
    // Nothing of the record's machinery leads: no check words, no canonical text.
    expect(lead).not.toContain(REVIEW_WORDS.decision_words);
    expect(lead).not.toContain("&quot;kind&quot;");
    // Under "Show the exact record": the check words and the exact text the signer link carries, byte for byte.
    const exact = main.slice(at);
    expect(exact).toContain(`<summary>${REVIEW_WORDS.exact}</summary>`);
    expect(exact).toContain(REVIEW_WORDS.decision_words);
    expect(exact).toContain(escHtml(linkOf(res.body).body));
  });

  // Fix v1-15th: the before and after values read as the Settings row reads them, never as the stored number.
  it("shows money in dollars and a run interval in words, as Settings does", async () => {
    const t = await setup();
    // The form's field is in the unit its row is read in: dollars for a budget, hours for the interval.
    const budget = { key: "agents.budget.day_usd", op: "set", v: "10", note: "Cap the agents.", class: "restraint" };
    const money = await t.h.post(ALICE, "/authority/policy.change/draft", budget, AUTHORITY_DRAFT_FORM);
    expect(money.status, money.body.slice(0, 400)).toBe(200);
    const moneyLead = mainOf(money.body).slice(0, mainOf(money.body).indexOf(EXACT));
    expect(moneyLead).toContain(escHtml(REVIEW_WORDS.from_to("$15.00 a day", "$10.00 a day")));
    expect(moneyLead).not.toContain("1,500");
    const every = { key: "scan.interval_seconds", op: "set", v: "12", note: "Run twice a day.", class: "loud" };
    const interval = await t.h.post(ALICE, "/authority/policy.change/draft", every, AUTHORITY_DRAFT_FORM);
    expect(interval.status, interval.body.slice(0, 400)).toBe(200);
    const lead = mainOf(interval.body).slice(0, mainOf(interval.body).indexOf(EXACT));
    expect(lead).toContain(escHtml(REVIEW_WORDS.from_to("Every day at 06:00 UTC", "Every 12 hours from 06:00 UTC")));
    expect(lead).not.toContain("86,400");
    expect(lead).not.toContain("43,200");
  });

  it("leads any other decision with the kernel's own sentence for the body it drafted", async () => {
    const t = await setup();
    // Settings › People's invite form: the typed address, hashed under the people key into the body.
    t.h.deps.authority = {
      ...(t.h.deps.authority as AuthorityConsoleDeps),
      emailHmac: (e) => emailHmac(PEOPLE_KEY, e),
    };
    const res = await t.h.post(
      ALICE,
      "/authority/keeper.invite/draft",
      { class: "root", email: "dee@example.com", display: "CD", note: "Invite an approver." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    const d = describeWarrant(link.body, link.facts);
    if (!d.ok) throw new Error(d.reason);
    const main = mainOf(res.body);
    const lead = main.slice(0, main.indexOf(EXACT));
    expect(lead).toContain(escHtml(d.warrant.sentence));
    expect(lead).toContain(escHtml(d.warrant.class_words));
    expect(lead).toContain("Invite an approver.");
  });

  it("passes the plain-words gate and claims nothing this release does not do", async () => {
    const t = await setup();
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", packs, AUTHORITY_DRAFT_FORM);
    const text = screenText(res.body);
    expect(plainViolations(text, { keepers: 1 })).toEqual([]);
    expect(remnantViolations(text)).toEqual([]);
    expect(claimViolations(text)).toEqual([]);
  });
});

describe("the Recorded page", () => {
  async function recorded() {
    const t = await setup();
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", agentsOff, AUTHORITY_DRAFT_FORM);
    const link = linkOf(res.body);
    t.clock.t = t.L.t + MIN;
    const record = canon({ v: 2, body_c14n: link.body, sig: assertion(t.a, link.body) });
    const out = await t.h.post(ALICE, link.return, { intent: link.intent, record });
    return { t, out };
  }

  it("links back to the setting it changed and shows the row's new state as Settings shows it", async () => {
    const { t, out } = await recorded();
    expect(out.status, screenText(mainOf(out.body))).toBe(200);
    const main = mainOf(out.body);
    expect(main).toContain('href="/settings#s-llm-enabled"');
    expect(main).toContain("Agents may read findings");
    expect(main).toContain('<p class="setting-value">Off</p>');
    // The row's states are the Settings page's own: what is proven, never more.
    const settings = await t.h.get(ALICE, "/settings?tab=agents");
    // A signed row opens in full on Settings, its states under its value.
    const row =
      /<tr class="setting" id="s-llm-enabled"[\s\S]*?<span class="setting-note setting-states">([\s\S]*?)<\/span><\/td>/.exec(
        settings.body,
      );
    expect(row, "the Settings row shows a state once signed").not.toBeNull();
    expect(main).toContain(row?.[1] ?? "-");
    expect(main).toMatch(/Signed by [^<]+ on /);
  });

  it("says only what this release does: no mail, no Witness, in plain words", async () => {
    const { out } = await recorded();
    const text = screenText(out.body);
    expect(text).not.toMatch(/\bmail/i);
    expect(text).not.toMatch(/\bWitness\b/);
    expect(plainViolations(text, { keepers: 1 })).toEqual([]);
    expect(remnantViolations(text)).toEqual([]);
    expect(claimViolations(text)).toEqual([]);
  });
});

describe("the page after the first signature", () => {
  const SIX = "amber brick cloud delta ember fjord";
  const PASSKEY = { fingerprint: "ab".repeat(32), model: null };

  async function drawn(over: Partial<RecordedInput>) {
    const h = await consoleHarness();
    const ctx = { nonce: "n", role: "keeper", deps: h.deps } as unknown as RequestContext;
    const back = { href: "/genesis", label: REVIEW_WORDS.read_back };
    return mainOf(renderRecorded(ctx, { seq: 0, words: SIX, back, row: null, ...over }).body);
  }
  const parts = (main: string) => {
    const folds = main.match(/<details\b[\s\S]*?<\/details>/g) ?? [];
    return { open: folds.reduce((left, fold) => left.replace(fold, ""), main), folds };
  };

  it("says it is done and leads on, with the record in a closed fold, for the first signature alone", async () => {
    const main = await drawn({ firstSignature: true, firstPasskeys: [PASSKEY] });
    const { open, folds } = parts(main);
    expect(open.match(/<h1[^>]*>[\s\S]*?<\/h1>/g)).toEqual(["<h1>Done. You are the approver.</h1>"]);
    // The first scan can still be running, so the page makes no claim about what is watched.
    expect(screenText(open)).not.toMatch(/watch|protect/i);
    expect(main.match(/class="button primary"[^>]*>[^<]*/g)).toEqual([
      'class="button primary" href="/">See what Warden found',
    ]);
    // Two things worth a minute today: a second passkey, and how to tell a real mail.
    expect(open).toContain("<h2>Do this today: add a second passkey</h2>");
    expect(open).toContain('<a href="/settings#your-passkeys">Add a second passkey</a>');
    expect(open).toContain("<h2>How to spot a fake Warden mail</h2>");
    for (const word of SIX.split(" ")) expect(open).toContain(`>${word}</li>`);
    // Everything about the record is one click away, and nowhere else.
    expect(folds).toHaveLength(1);
    expect(folds[0]).toMatch(/^<details class="fold"><summary>Details of your signature<\/summary>/);
    for (const detail of [
      "Recorded at position 0.",
      "This passkey now belongs to",
      "abababababababab",
      "Read it back",
    ]) {
      expect(folds[0], detail).toContain(detail);
      expect(open, detail).not.toContain(detail);
    }
    const text = screenText(main);
    expect(plainViolations(text, { keepers: 1 })).toEqual([]);
    expect(remnantViolations(text)).toEqual([]);
    expect(claimViolations(text)).toEqual([]);

    // Any other signature keeps the page of today.
    const other = await drawn({ seq: 7, back: { href: "/settings#s-llm-enabled", label: "Back" } });
    expect(other).toContain(
      `<div class="card"><h1>Recorded</h1><p>${REVIEW_WORDS.recorded(7)} ${REVIEW_WORDS.recorded_words_label} <span class="mono">${SIX}</span>.</p><p><a class="button primary" href="/settings#s-llm-enabled">Back</a></p></div>`,
    );
    expect(other).not.toContain("See what Warden found");
  });

  it("leaves the card about mails out when there are no words to show", async () => {
    const main = await drawn({ firstSignature: true, words: "" });
    expect(main).toContain("<h1>Done. You are the approver.</h1>");
    expect(main).not.toContain("How to spot a fake Warden mail");
    expect(main).not.toContain("<ol");
  });
});
