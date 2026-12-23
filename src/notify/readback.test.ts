import { describe, expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ACCOUNT, homeRegionParam, keeperId, Ledger, newKey, WITNESS_ACCOUNT } from "../testing/authority-ledger.js";
import { frameMail } from "../witness/courier/mail.js";
import { gateMail } from "./deliver.js";
import { genesisReadbackMail, READBACK_DRAFT_LINES, READBACK_RECIPIENT, readbackDrafts } from "./readback.js";

// After genesis, one mail to the owner address lists what differs from the defaults, the watch boundary first, then
// grouped by screen, each with how to undo it; it confirms nothing.

const K1 = keeperId(1);

function founded(over: Record<string, Json>) {
  const L = new Ledger();
  L.genesis([newKey(K1)], undefined, over, [homeRegionParam("eu-west-1")]);
  return fold(L.input(), L.now());
}

describe("the genesis readback mail", () => {
  it("reports a signed model choice as recorded and inert in installed setup mail", () => {
    const state = founded({
      policy: [{ key: "agents.models", op: "set", subject: "lead", value: "eu.anthropic.claude-opus-5-5" }],
    });
    const lines = genesisReadbackMail(state, true)?.lines.join(" ");
    expect(lines).toContain("An AI checks grant is recorded. It has no effect on this scanner.");
    expect(lines).not.toContain("To undo: Settings > Agents");
  });

  it("reads a genesis model endpoint as a recorded grant with no effect", () => {
    const state = founded({
      egress: { hosts: ["models.example.test"] },
      model: {
        llm_enabled: true,
        planner_endpoint: { kind: "host", host: "models.example.test", model_slug: "planner" },
      },
    });
    expect(genesisReadbackMail(state, true)?.lines.join(" ")).toContain("An AI checks grant is recorded.");
  });

  it("goes to the owner address only, and lists only what differs from the defaults", () => {
    const s = founded({
      policy: [
        { key: "digest.max_items", op: "set", value: 10 },
        { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT, WITNESS_ACCOUNT] } },
        { key: "agents.proposals", op: "remove", value: "suppress" },
        { key: "assurance.critical_hold", op: "set", value: 1800 },
      ],
    });
    expect(s.degraded).toBeNull();
    const m = genesisReadbackMail(s);
    expect(m?.to).toBe(READBACK_RECIPIENT);
    expect(Object.keys(m ?? {}).sort()).toEqual(["lines", "subject", "to"]);
    const text = (m?.lines ?? []).join("\n");
    expect(text).toContain("digest.max_items is 10 (Warden's default is 5)");
    expect(text).toContain(`only these accounts: ${ACCOUNT}, ${WITNESS_ACCOUNT}`);
    expect(text).not.toContain("scan.interval_seconds");
    expect(text).not.toContain("rules.packs");
  });

  it("puts the watch boundary first, then each screen's choices in screen order, each with its undo", () => {
    const s = founded({
      policy: [
        { key: "digest.max_items", op: "set", value: 10 },
        { key: "scan.interval_seconds", op: "set", value: 43_200 },
        { key: "agents.proposals", op: "remove", value: "suppress" },
        { key: "assurance.critical_hold", op: "set", value: 1800 },
        { key: "scope.regions", op: "set", value: { mode: "only", regions: ["eu-west-1"] } },
      ],
    });
    const lines = genesisReadbackMail(s)?.lines ?? [];
    const at = (needle: string) => lines.findIndex((l) => l.includes(needle));
    expect(at("only these regions: eu-west-1")).toBeGreaterThan(-1);
    const order = ["only these regions", "People:", "Watching:", "Agents:", "Alerts:"].map(at);
    expect(order.every((x) => x > -1)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(lines[at("digest.max_items") + 1]).toMatch(/To undo: Settings > Alerts > digest\.max_items/);
    expect(lines[at("only these regions") + 1]).toMatch(/To undo: Settings > Watching, choose All/);
  });

  it("says everything is the default when nothing was chosen", () => {
    const text = (genesisReadbackMail(founded({}))?.lines ?? []).join("\n");
    expect(text).toContain("Everything: every account, region and cluster");
    expect(text).toContain("Everything else is Warden's default.");
  });

  it("never offers a way to confirm Defend: that stays the terminal readback", () => {
    const text = (genesisReadbackMail(founded({}))?.lines ?? []).join("\n");
    expect(text).toContain("Defend was not requested at setup.");
    expect(text).not.toMatch(/\btype\b|\byes\b|https?:/i);
  });

  it("says a Defend choice waits for the terminal readback, and gives no words or link", () => {
    const defend = {
      classes: ["identity"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: {},
    };
    const text = (genesisReadbackMail(founded({ defend }))?.lines ?? []).join("\n");
    expect(text).toMatch(/Defend was requested at setup\. Your administrator can review the choice/);
    expect(text).not.toMatch(/\btype\b|\byes\b|https?:/i);
  });

  it("has nothing to send from a fold that did not verify", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const degraded = fold(L.input({ commitments: { genesis: "f".repeat(64), recovery: null } }), L.now());
    expect(genesisReadbackMail(degraded)).toBeNull();
  });
});

// the draft the push step sends. The mail gate's rules hold: lines of at most 80 characters of fixed words (no double
// quote, no backslash), within the line budget, and nothing that asks its reader to act or to type words.
describe("the readback draft the push step sends", () => {
  const GATE = { packs: ["core"] as const, canaries: ["wardensec-canary-7QmZ"] };
  it("passes the mail gate as framed, indentation kept, quotes gone", () => {
    const s = founded({
      policy: [
        { key: "digest.max_items", op: "set", value: 10 },
        { key: "agents.proposals", op: "remove", value: "suppress" },
        { key: "scope.accounts", op: "set", value: { mode: "only", accounts: [ACCOUNT, WITNESS_ACCOUNT] } },
      ],
    });
    const mail = genesisReadbackMail(s);
    const drafts = readbackDrafts(mail as NonNullable<typeof mail>);
    expect(drafts).toHaveLength(1);
    const draft = drafts[0] as (typeof drafts)[number];
    expect(draft.subject).toBe("Warden: what was chosen at setup");
    expect(draft.lines.every((l) => l.length <= 80 && !/["\\]/.test(l))).toBe(true);
    expect(draft.lines.some((l) => l.startsWith("    To undo: Settings > Alerts > digest.max_items"))).toBe(true);
    const framed = frameMail(draft, { install_seal: null });
    expect(gateMail(framed, "notice", { packs: [...GATE.packs], canaries: GATE.canaries }).ok).toBe(true);
    // Only the confirmation mail may name an account: the boundary shows each by its last four digits.
    const text = draft.lines.join(" ");
    expect(text).toContain(`the account ending ${ACCOUNT.slice(-4)}`);
    expect(text).not.toContain(ACCOUNT);
  });

  // Nothing is cut: a long readback goes as numbered parts, each within the budget and
  // through the gate, and every line is in one of them.
  it("sends a long readback whole, as numbered parts each inside the mail's line budget", () => {
    const many = genesisReadbackMail(founded({})) as NonNullable<ReturnType<typeof genesisReadbackMail>>;
    const long = { ...many, lines: [...many.lines, ...Array.from({ length: 60 }, (_, i) => `  value ${i} line`)] };
    const drafts = readbackDrafts(long);
    expect(drafts.length).toBeGreaterThan(1);
    drafts.forEach((d, i) => {
      expect(d.lines.length).toBeLessThanOrEqual(READBACK_DRAFT_LINES);
      expect(d.subject).toBe(`Warden: what was chosen at setup, part ${i + 1} of ${drafts.length}`);
      expect(d.lines[0]).toBe(`Part ${i + 1} of ${drafts.length}.`);
      const framed = frameMail(d, { install_seal: null });
      expect(gateMail(framed, "notice", { packs: [...GATE.packs], canaries: GATE.canaries }).ok).toBe(true);
    });
    const all = drafts.flatMap((d) => d.lines).join("\n");
    for (let i = 0; i < 60; i++) expect(all).toContain(`  value ${i} line`);
    expect(all).not.toMatch(/Settings shows every choice/);
  });

  // The attack this guards: a page pads genesis with harmless non-default values to push the choices that matter out of
  // the mail. 48 changes, among them a narrowed boundary and a Defend choice: both are in the first part.
  it("shows the boundary and the Defend line first, whatever padding the page carried, and drops nothing", () => {
    const defend = {
      classes: ["identity"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: {},
    };
    const padding: Json[] = [
      { key: "digest.max_items", op: "set", value: 10 },
      { key: "assurance.critical_hold", op: "set", value: 1800 },
      { key: "scan.interval_seconds", op: "set", value: 43_200 },
      { key: "agents.proposals", op: "remove", value: "suppress" },
    ];
    const s = founded({
      defend,
      policy: [...padding, { key: "scope.regions", op: "set", value: { mode: "only", regions: ["eu-west-1"] } }],
    });
    expect(s.degraded).toBeNull();
    const mail = genesisReadbackMail(s) as NonNullable<ReturnType<typeof genesisReadbackMail>>;
    const padded = { ...mail, lines: [...mail.lines, ...Array.from({ length: 80 }, (_, i) => `  padding ${i}`)] };
    const drafts = readbackDrafts(padded);
    const first = (drafts[0]?.lines ?? []).join("\n");
    expect(first).toContain("only these regions: eu-west-1");
    expect(first).toMatch(/Defend was requested at setup/);
    const all = drafts.flatMap((d) => d.lines).join("\n");
    for (const p of padding) expect(all).toContain(String((p as { key: string }).key));
  });
});
