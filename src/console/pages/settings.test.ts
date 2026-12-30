import { describe, expect, it, vi } from "vitest";
import { SETTING_WORDS, settingValueText } from "../../authority/kernel/describe.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { fold } from "../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import {
  NEVER_QUIET,
  POLICY_DEFAULT_WHY,
  POLICY_DEFAULTS,
  POLICY_KEY_TABLE,
} from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { escHtml } from "../../render/html-escape.js";
import { estate } from "../../testing/defend-authority.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { everySection } from "../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { policyForm, renderPolicyForm } from "../authority/policy-form.js";
import { claimViolations, witnessViolations } from "../words/plain.js";
import {
  DEFEND_WORDS,
  featureListWords,
  MORE_SETTINGS,
  NEVER_QUIET_NAMES,
  SETTING_HEADLINES,
  SETTINGS_PAGE,
  settingValueWords,
} from "../words/settings.js";
import { bodiesOf, K1, K2, Ledger, MIN, newKey, restraint, run } from "./__fixtures__/authority.js";
import { defendNow, defendSection } from "./settings/defend.js";
import { neverSilenced } from "./settings/exceptions.js";
import { renderRow, timeWords } from "./settings/row.js";
import { rowState } from "./settings/state.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every Settings row in the one pattern. The value is one plain sentence formatted from the row spec, the why is
// visible under it, provenance on the right, one Change; rows in the 5.2 order with the tuning rows folded under "More
// settings"; the never-silenced list by rule name; Settings › Defend says what the ledger holds.

const row = (key: string) => {
  const r = POLICY_KEY_TABLE[key];
  if (r === undefined) throw new Error(key);
  return r;
};
const say = (key: string, v: Json, policy: Record<string, Json> = {}) =>
  settingValueWords(row(key), v, { ...POLICY_DEFAULTS, ...policy });

async function page(L: Ledger) {
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    body: bodiesOf(L),
  };
  return h;
}

function founded() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return { L, a };
}

const sectionOf = (html: string, id: string): string => {
  const m = new RegExp(`<section class="settings-section card" id="${id}">([\\s\\S]*?)</section>`).exec(html);
  return m?.[1] ?? "";
};

describe("Settings values in plain words", () => {
  it("formats durations in words, money in dollars, thousandths as percentages and sizes in GB", () => {
    expect(say("scan.interval_seconds", 86_400)).toBe("Every day at 06:00 UTC");
    expect(say("scan.interval_seconds", 21_600, { "scan.anchor_utc": "02:30" })).toBe("Every 6 hours from 02:30 UTC");
    expect(say("scan.manual_min_gap_seconds", 1800)).toBe("30 minutes");
    expect(say("assurance.critical_hold", 900)).toBe("15 minutes");
    expect(say("agents.budget.day_usd", 1500)).toBe("$15.00 a day");
    expect(say("agents.budget.chat_day_usd", 305)).toBe("$3.05 a day");
    expect(say("rules.precision_bar", 950)).toBe("95%");
    expect(say("budget.insights_gb_per_run", 20)).toBe("20 GB a run");
    expect(say("budget.api_calls_per_account", 25_000)).toBe("25,000 calls");
    expect(say("rules.shadow_days", 7)).toBe("7 days");
  });

  it("says lists and maps as readable phrases", () => {
    expect(say("scope.accounts", { mode: "all", accounts: [] })).toBe("All accounts");
    expect(say("scope.accounts", { mode: "only", accounts: ["111122223333", "444455556666"] })).toBe(
      "Only 111122223333 and 444455556666",
    );
    expect(say("scope.regions", { mode: "only", regions: ["eu-west-1"] })).toBe("Only eu-west-1");
    expect(
      say("scope.clusters", { mode: "except", clusters: ["arn:aws:eks:eu-west-1:111122223333:cluster/build"] }),
    ).toBe("All clusters except build");
    expect(say("sensors.flowlogs", { on: false, regions: [], max_gb_per_run: 20 })).toBe("Off");
    expect(say("observe.endpoint", { families: [], health_json: false })).toBe("Off");
    expect(say("agents.proposals", ["suppress", "harden", "lead"])).toBe(
      "Quieting a finding, hardening and leads to follow",
    );
    expect(say("assurance.key_floor.authority", "synced")).toBe("Any passkey");
    expect(say("digest.board_weekday", "mon")).toBe("Monday");
    expect(say("agent.standing_rules", [])).toBe("None");
    expect(say("agent.standing_rules", ["Page me for root."])).toBe("1 instruction");
  });

  it("never shows raw JSON, a bare count of seconds or a key: value dump for any row's default", () => {
    for (const r of Object.values(POLICY_KEY_TABLE)) {
      const said = settingValueWords(r, POLICY_DEFAULTS[r.key] ?? null, POLICY_DEFAULTS);
      expect(said, r.key).not.toMatch(/[{}[\]"]/);
      expect(said, r.key).not.toMatch(/\b[a-z_]+: /);
      expect(said, r.key).not.toMatch(/\bseconds?\b/);
      expect(said, r.key).not.toMatch(/_/);
      expect(said.length, r.key).toBeGreaterThan(0);
    }
  });
});

describe("the Settings rows and sections", () => {
  it("shows the why under the value: the default's why, or the signer's note", async () => {
    const { L, a } = founded();
    const state = run(L);
    const input = { state, pendingKeys: new Map(), journal: null, now_ms: L.t };
    const plain = renderRow(row("scan.interval_seconds"), rowState(row("scan.interval_seconds"), input), {
      kind: "keeper",
      intent: "tok",
    });
    expect(plain).toContain('<p class="setting-value">Every day at 06:00 UTC</p>');
    expect(plain).toContain(
      `<details class="fold why"><summary>Why this is the default</summary><p>${escHtml(POLICY_DEFAULT_WHY["scan.interval_seconds"] as string)}</p></details>`,
    );
    // Change is a button, not a disclosure triangle; one per row.
    expect(plain.match(/<summary class="button">Change<\/summary>/g)?.length).toBe(1);

    restraint(L, a, "llm.enabled", true, false);
    L.wait(MIN);
    const res = await everySection(await page(L), ALICE);
    // A signed row opens in full: who signed it and why, under its value.
    expect(res.body).toContain(
      '<details class="fold why"><summary>Reason this value was set</summary><p>Test record.</p></details>',
    );
  });

  it("puts each section's rows in the 5.2 order and folds the tuning rows under More settings", async () => {
    const { L } = founded();
    const html = (await everySection(await page(L), ALICE)).body;
    const at = (s: string, key: string) => sectionOf(html, s).indexOf(`id="s-${key.replaceAll(".", "-")}"`);
    const order = (s: string, keys: string[]) => {
      const idx = keys.map((k) => at(s, k));
      for (const i of idx) expect(i, `${s}: ${keys.join(" ")}`).toBeGreaterThanOrEqual(0);
      expect([...idx].sort((x, y) => x - y)).toEqual(idx);
    };
    // 5.2 puts the network sensor before the schedule, and the budgets (4.5: Schedule › Budgets) in a group.
    order("watching", [
      "scope.accounts",
      "scope.regions",
      "scope.clusters",
      "sensors.flowlogs",
      "scan.interval_seconds",
      "budget.insights_gb_per_run",
      "budget.api_calls_per_account",
      "rules.packs",
    ]);
    order("agents", [
      "llm.enabled",
      "agents.models",
      "agents.budget.day_usd",
      "agents.proposals",
      "agent.standing_rules",
    ]);
    order("alerts", ["digest.min_severity", "digest.dashboard"]);
    for (const s of ["watching", "agents"]) {
      const body = sectionOf(html, s);
      // The rarely-touched rows behind one disclosure; each row's own Change is a link, so nothing nests.
      const more = body.indexOf(`<details class="settings-more fold"><summary>${MORE_SETTINGS}</summary>`);
      expect(more, s).toBeGreaterThan(0);
    }
    const watching = sectionOf(html, "watching");
    const more = watching.indexOf('<details class="settings-more fold">');
    expect(at("watching", "rules.vendor_pack")).toBeGreaterThan(more);
    expect(at("watching", "assets.embers")).toBeGreaterThanOrEqual(0);
    expect(at("watching", "assets.embers")).toBeLessThan(more);
    expect(at("watching", "scope.accounts")).toBeLessThan(more);
  });

  it("names the never-silenced rules, not their ids", () => {
    const html = neverSilenced();
    for (const r of NEVER_QUIET.rules) {
      expect(NEVER_QUIET_NAMES[r], r).toBeDefined();
      expect(html).toContain(escHtml(NEVER_QUIET_NAMES[r] as string));
      expect(html).not.toContain(`<code>${r}</code>`);
    }
  });

  it("says Defend's state from the ledger and links to Defend, with no control and no empty-section line", async () => {
    const { L } = founded();
    const html = (await everySection(await page(L), ALICE)).body;
    const defend = sectionOf(html, "defend");
    // This ledger holds no Defend licence: the state's word is locked, as on the Defend page.
    expect(defend).toContain(DEFEND_WORDS.locked);
    expect(defend).toContain('href="/defend"');
    expect(defend).not.toContain(SETTINGS_PAGE.empty_section);
    expect(defend).not.toContain("<form");
    // The fixture ledger carries no licence: one sentence and the plan link.
    expect(defend).toContain(DEFEND_WORDS.no_licence);
    // The license stands on its own section page.
    expect(defend).toContain('href="/settings?tab=licence"');
  });

  // the section reads the fold's one Defend reading (`defend`), not genesis_defend or a count of decisions.
  it("reads Defend on, its classes and a pause from the fold", () => {
    const base = {
      genesis_defend: { classes: ["identity", "contain"], effective: true },
      defend: { on: { source: "genesis", classes: ["identity", "contain"] }, off_by: null, pending: [] },
      decisions: [],
      standdowns: [],
      // the fold lists applied standing orders; Standing orders reads them.
      defend_orders: [],
      defend_paused_by_recovery: false,
      install_records: { decommissions: [] },
      license: { state: "valid", features: ["watch", "defend"] },
    } as unknown as FoldState;
    expect(defendNow(base, 0)).toEqual({
      on: true,
      starting: false,
      classes: ["identity", "contain"],
      paused: false,
      pause_lines: [],
      waiting: false,
    });
    const out = defendSection(base, 0);
    expect(out).toContain(DEFEND_WORDS.on);
    expect(out).toContain(DEFEND_WORDS.classes("identities and containment"));
    expect(out).not.toContain(DEFEND_WORDS.no_licence);
    const paused = { ...base, defend_paused_by_recovery: true } as FoldState;
    expect(defendSection(paused, 0)).toContain(DEFEND_WORDS.paused);
    const notYet = {
      ...base,
      genesis_defend: { classes: ["identity"], effective: false },
      defend: { on: null, off_by: null, pending: [{ path: "readback" }] },
    } as unknown as FoldState;
    expect(defendSection(notYet, 0)).toContain(escHtml(DEFEND_WORDS.not_yet));
    const off = { ...base, defend: { on: null, off_by: "d".repeat(64), pending: [] } } as unknown as FoldState;
    expect(defendNow(off, 0).on).toBe(false);
    // A defend.enable in its wait: when it takes effect, or that it waits for approval.
    const at = Date.UTC(2026, 9, 23, 9, 30);
    const waiting = (apply_at_ms: number | null) =>
      ({
        ...base,
        defend: {
          on: null,
          off_by: null,
          pending: [{ path: "enable", body_sha256: "e".repeat(64), seq: 3, apply_at_ms }],
        },
      }) as unknown as FoldState;
    expect(defendNow(waiting(at), 0)).toMatchObject({ on: false, starting: false, enable_at: at });
    expect(defendSection(waiting(at), 0)).toContain(escHtml(DEFEND_WORDS.enable_at(timeWords(at))));
    expect(timeWords(at)).toMatch(/^\d{1,2} [A-Z][a-z]{2} \d{4}, 09:30 UTC$/);
    expect(defendSection(waiting(null), 0)).toContain(escHtml(DEFEND_WORDS.enable_approvals));
  });

  // Fix v1-15th: a pause is read the way the verifier reads it (the kernel's stand-down state), not from the
  // decision's status, which stays "applied" after a countermand or a lapse.
  describe("an approver's pause, as the verifier honors it", () => {
    function pausedAt(o: { cosig?: boolean; countermand?: boolean; after: number }) {
      const e = estate();
      const pause = e.L.put(
        "defend.pause",
        K1,
        { reason: "Hold." },
        { key: e.a, link: "anchor", ...(o.cosig && e.b !== null ? { cosig: e.b } : {}) },
      );
      if (o.countermand && e.b !== null) {
        e.L.put("countermand", K2, Ledger.ref(pause), { key: e.b, link: "anchor" });
      }
      const at = pause.lm + o.after;
      const state = fold(e.L.input(), { early: at, late: at });
      return { now: defendNow(state, at), html: defendSection(state, at) };
    }

    it("is paused while an uncosigned pause stands", () => {
      const r = pausedAt({ after: 5 * MIN });
      expect(r.now.paused).toBe(true);
      expect(r.html).toContain(DEFEND_WORDS.paused_signed);
    });

    it("is no longer paused once a second approver countermands it", () => {
      const r = pausedAt({ countermand: true, after: 5 * MIN });
      expect(r.now.paused).toBe(false);
      expect(r.html).not.toContain(DEFEND_WORDS.paused_signed);
    });

    it("is no longer paused once an uncosigned pause lapses after the hour", () => {
      const r = pausedAt({ after: 61 * MIN });
      expect(r.now.paused).toBe(false);
      expect(r.html).not.toContain(DEFEND_WORDS.paused_signed);
    });

    it("stays paused past the hour when a second approver cosigned it", () => {
      expect(pausedAt({ cosig: true, after: 5 * 60 * MIN }).now.paused).toBe(true);
    });

    it("sends the reader to the Defend page for a pause Warden set itself", () => {
      expect(pausedAt({ after: 61 * MIN }).html).toContain(DEFEND_WORDS.on);
      expect(DEFEND_WORDS.on).toContain("Defend page");
    });
  });
});

// The Settings page and the signer word a setting from one table, Change is a button, and the form's choices and the
// licence's features read as words.
describe("Settings and the signer cannot disagree, and every choice reads as words", () => {
  it("reads every headline and value sentence from the kernel's table", () => {
    expect(SETTING_HEADLINES).toBe(SETTING_WORDS.headlines);
    for (const key of Object.keys(POLICY_KEY_TABLE)) {
      const v = POLICY_DEFAULTS[key] ?? null;
      expect(settingValueWords(row(key), v, POLICY_DEFAULTS), key).toBe(settingValueText(key, v, POLICY_DEFAULTS));
    }
  });

  it("offers Change as one button that opens the form in place, and keeps Details a disclosure", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const input = { state: run(L), pendingKeys: new Map(), journal: null, now_ms: L.t };
    const html = renderRow(row("llm.enabled"), rowState(row("llm.enabled"), input), { kind: "keeper", intent: "t" });
    expect(html.match(/<summary class="button">Change<\/summary>/g)?.length).toBe(1);
    expect(html).toContain('<details class="setting-change" id="s-llm-enabled-change">');
    expect(html).toContain(`<summary>${SETTINGS_PAGE.details}</summary>`);
  });

  it("names each choice of a select in plain words, never its raw value", () => {
    const options = (key: string, current: Json): string[] =>
      [
        ...renderPolicyForm(policyForm(row(key)), current, { intent: "t", id: "x" }).matchAll(
          /<option [^>]*>([^<]*)</g,
        ),
      ].map((m) => m[1] ?? "");
    expect(options("kubernetes.configmap_values", "scan-values")).toEqual(["Names and values", "Names only", "Off"]);
    expect(options("digest.board_weekday", "mon")).toContain("Wednesday");
    expect(options("assurance.key_floor.authority", "synced")).toEqual([
      "Any passkey",
      "A passkey kept on one device",
      "A hardware security key",
    ]);
    expect(options("allowlists.cdn_provider", "none")).toContain("CloudFront");
    expect(options("agents.proposals", ["suppress"])).toContain("leads to follow");
    expect(options("observe.labels", { scope: "none", rules: false, orders: false })).toContain(
      "By account and region",
    );
    for (const key of Object.keys(POLICY_KEY_TABLE)) {
      for (const o of options(key, POLICY_DEFAULTS[key] ?? null)) {
        expect(o, key).not.toMatch(/_|^[a-z]+-[a-z]/);
        expect(o.length, key).toBeGreaterThan(0);
      }
    }
  });

  it("says what a licence turns on in words, never a feature id", () => {
    expect(featureListWords(["watch", "defend"])).toBe(
      "Watching and alerts and Defend, which contains an active case once an approver signs its plan",
    );
    expect(featureListWords(["watch", "alpha", "beta"])).toBe("Watching and alerts and 2 more features");
    expect(featureListWords([])).toBe("Watching only");
  });

  it("shows Defend on with its kinds of action when genesis carried the choice and it took effect", async () => {
    const e = estate();
    const res = await everySection(await page(e.L), ALICE);
    expect(res.body).toContain(escHtml(DEFEND_WORDS.on));
    expect(res.body).toContain(escHtml(DEFEND_WORDS.classes("identities and containment")));
  });

  // This test's subject changed again: the terminal readback is a fold input (-8), and `warden defend on` is now the one
  // command that reads it back, so the words say which path is waiting (that command, in the terminal, with its yes)
  // and that nothing acts until then.
  it("says which path a setup choice waits for, and that nothing acts until then", () => {
    expect(DEFEND_WORDS.not_yet).toMatch(/Run the command below, review the choices, then type yes\./);
    expect(DEFEND_WORDS.not_yet).toContain("takes no action on its own");
    for (const text of [DEFEND_WORDS.not_yet, DEFEND_WORDS.enable_approvals, DEFEND_WORDS.enable_at("09:30 UTC")]) {
      expect(witnessViolations(text)).toEqual([]);
      expect(claimViolations(text)).toEqual([]);
    }
  });

  it("shows the not-yet words exactly while the fold holds the setup choice not effective, at any later time", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, {
      license: defendTestLicense(L.account, L.t - 86_400_000),
      defend: {
        classes: ["identity"],
        scope: { accounts: [L.account], clusters: [] },
        hold: [{ account_id: L.account, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: {
          limits: { live_acts: 12, manual_acts_per_hour: 8, renewal_lifetime_s: 1_209_600 },
          protected_add: [],
        },
      },
    });
    for (const later of [MIN, 30 * 86_400_000]) {
      const at = L.t + later;
      const state = fold(L.input(), { early: at, late: at });
      expect(state.genesis_defend).toEqual({ classes: ["identity"], effective: false });
      const now = defendNow(state, at);
      expect(now).toMatchObject({ on: false, starting: true });
      const html = defendSection(state, at);
      expect(html).toContain(escHtml(DEFEND_WORDS.not_yet));
      expect(html).toContain(escHtml(DEFEND_WORDS.chosen("identities")));
      expect(html).not.toContain(escHtml(DEFEND_WORDS.on));
      expect(html).not.toContain(escHtml(DEFEND_WORDS.classes("identities")));
    }
    // With a Witness carried in genesis the same choice is effective, and the section says Defend is on instead.
    const e = estate(true);
    const at = e.L.t + MIN;
    const on = defendSection(fold(e.L.input(), { early: at, late: at }), at);
    expect(on).toContain(escHtml(DEFEND_WORDS.on));
    expect(on).not.toContain(escHtml(DEFEND_WORDS.not_yet));
    // with the A17 readback recorded for this genesis, the same choice is on without a Witness.
    const read = L.input({ commitments: { ...L.input().commitments, a17_readback: a17ReadbackRecord(g.hash) } });
    const after = defendSection(fold(read, { early: L.t + MIN, late: L.t + MIN }), L.t + MIN);
    expect(after).toContain(escHtml(DEFEND_WORDS.on));
    expect(after).not.toContain(escHtml(DEFEND_WORDS.not_yet));
  });
});
