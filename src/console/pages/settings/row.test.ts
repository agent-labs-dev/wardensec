import { describe, expect, it } from "vitest";
import { type PolicyRow, policyRow } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { escHtml } from "../../../render/escape.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { WAIT_WORDS } from "../../words/settings.js";
import { bodiesOf, K1, Ledger, newKey, run, twoKeepers } from "../__fixtures__/authority.js";
import { changeWaits, renderRow, renderSettingRow, rowId, valueWords } from "./row.js";
import type { RowState } from "./state.js";

// The row anatomy. Headline, value, provenance, one action, the rest behind Details.

const row = (key: string): PolicyRow => {
  const r = policyRow(key);
  if (r === null) throw new Error(key);
  return r;
};

const state = (o: Partial<RowState> = {}): RowState => ({
  key: "rules.shadow_days",
  value: 7,
  provenance: { kind: "default" },
  status: { kind: "none" },
  pending: [],
  expires_ms: null,
  degraded: false,
  ...o,
});

const keeper = { kind: "keeper", intent: "tok" } as const;

describe("one Settings row", () => {
  it("ends a folded Watching row's unavailable provenance with one stop", () => {
    const html = renderSettingRow(
      row("llm.enabled"),
      state({
        value: false,
        provenance: { kind: "signed", by: "", on_ms: null, body_sha256: null },
      }),
      keeper,
    );
    expect(html).toContain(
      "signer and signing time unavailable. The result is incomplete. Check the original signature in the signed record.</span>",
    );
  });

  it("names unavailable provenance without changing the signed value or applying state", () => {
    const html = renderRow(
      row("llm.enabled"),
      state({
        value: false,
        provenance: { kind: "signed", by: "", on_ms: null, body_sha256: null },
        status: { kind: "applying" },
      }),
      keeper,
    );
    expect(html).toContain("Signed value; signer and signing time unavailable.");
    expect(html).toContain("Signed, applying");
    expect(html).toContain('href="/ledger"');
    expect(html).not.toContain("1970");
  });

  it("ERR-X22: links unread signing provenance to the value's signing record", () => {
    const html = renderSettingRow(
      row("rules.shadow_days"),
      state({ provenance: { kind: "signed", by: "", on_ms: null, body_sha256: "a".repeat(64) } }),
      keeper,
    );
    expect(html).toContain('<a href="/ledger/value/rules.shadow_days">Read the signing record</a>');
    expect(html).not.toContain("unavailable..");
  });

  it("shows the headline, the value, Default, and a Change that opens the generated form in place", () => {
    const html = renderRow(row("rules.shadow_days"), state(), keeper);
    expect(html).toContain(`id="${rowId("rules.shadow_days")}"`);
    expect(html).toContain("<h3>Days a new rule stays silent</h3>");
    // The value is a sentence formatted from the row spec, and the default's why sits under it.
    expect(html).toContain('<p class="setting-value">7 days</p>');
    expect(html).toContain('<span class="setting-prov">Default</span>');
    expect(html).toContain('<summary class="button">Change</summary>');
    expect(html).toContain('action="/authority/policy.change/draft"');
    expect(html).toContain('name="intent" value="tok"');
    // The key is detail, never the headline.
    expect(html.indexOf("rules.shadow_days</dd>")).toBeGreaterThan(html.indexOf("<summary>Details</summary>"));
  });

  it("shows who signed and when, and only the states it is given", () => {
    const on = Date.UTC(2026, 9, 18);
    const html = renderRow(
      row("llm.enabled"),
      state({
        value: false,
        provenance: { kind: "signed", by: "Ada", on_ms: on, body_sha256: "a".repeat(64) },
        status: { kind: "applying" },
      }),
      keeper,
    );
    expect(html).toContain("Signed by Ada on 18 Oct 2026");
    expect(html).toContain("Signed, applying");
    expect(html).not.toContain("In effect");
    expect(html).not.toContain("Applied");
    const gate = renderRow(row("llm.enabled"), state({ status: { kind: "waits_gate" } }), keeper);
    expect(gate).toContain("Signed; waiting for the install service");
  });

  it("says what is waiting, what ends, and offers Cancel and Renew", () => {
    const html = renderRow(
      row("observe.slo"),
      state({
        value: { freshness: 900 },
        pending: [
          { kind: "waiting", until_ms: Date.UTC(2026, 9, 20, 18, 5), body_sha256: "b".repeat(64) },
          { kind: "approvals", more: 1, body_sha256: "c".repeat(64) },
        ],
        expires_ms: Date.UTC(2027, 0, 18),
      }),
      keeper,
    );
    expect(html).toContain("Waiting until 20 Oct 2026, 18:05 UTC");
    expect(html).toContain('<a href="/pending">Cancel</a>');
    expect(html).toContain("Needs one more approval");
    expect(html).toContain("Expires 18 Jan 2027");
    expect(html).toContain(`<a href="#${rowId("observe.slo")}-change">Renew</a>`);
  });

  it("gives a viewer the value and provenance and no control", () => {
    const html = renderRow(row("rules.shadow_days"), state(), { kind: "read" });
    expect(html).not.toContain("<form");
    expect(html).not.toContain("Change</summary>");
    expect(html).toContain("Default");
  });

  it("on a degraded ledger shows the last folded value, says changes wait, and offers no change", () => {
    const html = renderRow(
      row("rules.shadow_days"),
      state({ degraded: true, expires_ms: Date.UTC(2027, 0, 1) }),
      keeper,
    );
    expect(html).toContain("Cannot read the signed record: changes wait.");
    expect(html).not.toContain("<form");
    expect(html).not.toContain("Renew");
  });

  it("escapes a signed value and a signer's name", () => {
    const hostile: Json = ['<img src=x onerror="alert(1)">'];
    const html = renderRow(
      row("agent.standing_rules"),
      state({ value: hostile, provenance: { kind: "signed", by: "<b>x</b>", on_ms: 0, body_sha256: null } }),
      keeper,
    );
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b>x</b>");
  });

  it("labels past provenance separately from the new change reason", () => {
    const defHtml = renderRow(row("rules.shadow_days"), state(), keeper, { formOpen: true });
    expect(defHtml).toContain("<summary>Why this is the default</summary>");
    expect(defHtml).toContain(">Reason for this change</label>");
    expect(defHtml).not.toContain("<summary>Why?</summary>");
    expect(defHtml).not.toContain(">Why</label>");

    const signedHtml = renderRow(
      row("llm.enabled"),
      state({
        key: "llm.enabled",
        value: false,
        provenance: { kind: "signed", by: "Ada", on_ms: Date.UTC(2026, 9, 18), body_sha256: "a".repeat(64) },
      }),
      keeper,
      { formOpen: true, note: "Rules only during trial." },
    );
    expect(signedHtml).toContain("<summary>Reason this value was set</summary><p>Rules only during trial.</p>");
    expect(signedHtml).toContain(">Reason for this change</label>");
    expect(signedHtml).not.toContain("<summary>Why?</summary>");
  });

  it("says a value in one sentence", () => {
    expect(valueWords([])).toBe("None");
    expect(valueWords(true)).toBe("Yes");
    // Lists read as a phrase and an object never as a "key: value" dump.
    expect(valueWords(["core", "edge"])).toBe("core and edge");
    expect(valueWords({ freshness: 900 })).toBe("Freshness is 900");
    expect(valueWords(["a", "b", "c", "d", "e", "f", "g", "h"])).toBe("a, b, c, d, e, f and 2 more");
  });
});

describe("a setting's change form says what the change waits before Review", () => {
  const solo = (): Ledger => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    return L;
  };
  const shadowSolo = `${WAIT_WORDS.before_review_prefix}${WAIT_WORDS.clause_at_once(WAIT_WORDS.wait_kind.loud)}; ${WAIT_WORDS.clause_waits(WAIT_WORDS.wait_kind.quiet, "1 hour")}.${WAIT_WORDS.past_cap_loud("1 hour")}`;
  const shadowTwo = `${WAIT_WORDS.before_review_prefix}${WAIT_WORDS.clause_at_once(WAIT_WORDS.wait_kind.loud)}; ${WAIT_WORDS.clause_at_once(WAIT_WORDS.wait_kind.quiet, 2)}.${WAIT_WORDS.past_cap_loud("1 hour")}`;

  it("names the fold's waits for a single approver, and a second approval before waiting once two approvers sign", () => {
    expect(changeWaits(run(solo()), keeper, "rules.shadow_days")).toBe(shadowSolo);
    const two = run(twoKeepers().L);
    expect(changeWaits(two, keeper, "rules.shadow_days")).toBe(shadowTwo);
    expect(changeWaits(two, keeper, "observe.log_level")).toContain(
      "letting Warden reach or spend more takes effect after both approvers sign",
    );
    expect(changeWaits(two, keeper, "agent.standing_rules")).toContain(
      "changing how Warden itself is controlled takes effect after both approvers sign",
    );
    expect(changeWaits(two, keeper, "agents.allow_global_profile")).toContain(
      "changing how Warden itself is controlled needs a second approval, then waits 1 hour",
    );
    expect(changeWaits(two, keeper, "digest.timezone")).not.toContain("second approval");
    expect(changeWaits(two, keeper, "llm.enabled")).not.toContain("second approval");
  });

  it("shows the waits with every Change form, on Settings and on the setting's own page, and never to a reader", async () => {
    const L = solo();
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
    const line = `<p class="hint setting-waits">${escHtml(shadowSolo)}</p>`;
    const page = (await everySection(h, ALICE)).body;
    const pop = /<div class="setting-change setting-pop" id="s-rules-shadow_days-change" popover>[\s\S]*?<\/div>/.exec(
      page,
    )?.[0];
    expect(pop).toContain(line);
    const own = (await h.get(ALICE, "/settings/change/rules.shadow_days")).body;
    expect(own.indexOf(line)).toBeGreaterThan(own.indexOf('action="/authority/policy.change/draft"'));
    expect((await h.get(VIEWER, "/settings/change/rules.shadow_days")).body).not.toContain("setting-waits");
  });
});
