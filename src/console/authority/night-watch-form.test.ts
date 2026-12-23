import { describe, expect, it, vi } from "vitest";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { readNightWatchOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { ACCOUNT, DAY, HOUR, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1 } from "../../testing/defend-authority.js";
import { ordersInForce } from "../../verifier/authority.js";
import { defendSection } from "../pages/settings/defend.js";
import { DEFEND_CONTROL_WORDS as W } from "../words/settings.js";
import { DEFEND_FORM_FIELD, defendForm } from "./defend-forms.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Settings › Defend › Standing orders gains Start an overnight freeze and End. The form drafts the
// body the kernel reads (the fold's own reader), over Defend's effective accounts and the console's clock; the signed
// record applies after its lock and is listed in force with End; End drafts the stand-down that takes it out of force
// at once. The console signs and writes nothing: the ledger here stands in for the signer.

const LICENCE = { state: "valid", features: ["watch", "defend"] };
const licensed = (s: FoldState): FoldState => ({ ...s, license: LICENCE }) as unknown as FoldState;
const form = (entries: [string, string][]) => new URLSearchParams([[DEFEND_FORM_FIELD, "1"], ...entries]);
const keeper = { access: { kind: "keeper" as const, intent: "i".repeat(43) }, holds: [] };

const NIGHTLY: [string, string][] = [
  ["order_name", "night-watch"],
  ["order_window", "nightly"],
  ["order_start", "22:00"],
  ["order_end_time", "07:00"],
  ["order_zone", "Europe/Lisbon"],
  ["order_regions", "us-east-1\neu-west-1"],
  ["order_may_contain", `arn:aws:iam::${ACCOUNT}:user/ci AIDAEXAMPLECI0000000`],
  ["order_automation", `arn:aws:iam::${ACCOUNT}:role/rotation`],
  ["order_per_night", "2"],
  ["order_targets", "5"],
  ["order_days", "30"],
];

describe("Start an overnight freeze", () => {
  it("drafts the order the kernel reads, over Defend's accounts, rehearsing 7 days and ending within 30", () => {
    const { L } = estate(true);
    const s = foldNow(L);
    const d = defendForm("defend.order", form(NIGHTLY), s, "Watch while we sleep.", L.t);
    if (!d.ok) throw new Error(d.refusal);
    expect(d).toMatchObject({ kind: "defend.order", cls: "defend" });
    const o = readNightWatchOrder(JSON.parse(d.fields) as Record<string, Json>);
    expect(o).toMatchObject({
      subtype: "night_watch",
      window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "Europe/Lisbon" },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1", "eu-west-1"] },
      may_contain: { roles: [], users: [{ unique_id: "AIDAEXAMPLECI0000000" }] },
      automation: [`arn:aws:iam::${ACCOUNT}:role/rotation`],
      max_per_night: 2,
      max_targets: 5,
    });
    expect((o?.rehearse_until_ms ?? 0) - (o?.not_before_ms ?? 0)).toBe(7 * DAY);
    expect((o?.expires_ms ?? 0) - (o?.not_before_ms ?? 0)).toBe(30 * DAY);
  });

  it("proposes the kernel's least rehearsal, written exactly as seven days after its start", () => {
    const { L } = estate(true);
    const d = defendForm("defend.order", form(NIGHTLY), foldNow(L), "n", L.t);
    if (!d.ok) throw new Error(d.refusal);
    const f = JSON.parse(d.fields) as { not_before: string; rehearse_until: string };
    expect(f.rehearse_until).toBe(formatUtcSeconds(Date.parse(f.not_before) + 7 * DAY));
  });

  it("refuses a zone this console cannot resolve, a bound out of range, no clock, or Defend off", () => {
    const { L } = estate(true);
    const s = foldNow(L);
    const swap = (k: string, v: string) => form(NIGHTLY.map(([a, b]) => [a, a === k ? v : b]));
    expect(defendForm("defend.order", swap("order_zone", "Mars/Olympus_Mons"), s, "n", L.t)).toEqual({
      ok: false,
      refusal: "bad_order",
    });
    expect(defendForm("defend.order", swap("order_per_night", "11"), s, "n", L.t)).toMatchObject({ ok: false });
    expect(defendForm("defend.order", swap("order_days", "31"), s, "n", L.t)).toMatchObject({ ok: false });
    expect(defendForm("defend.order", swap("order_may_contain", "ci"), s, "n", L.t)).toMatchObject({
      ok: false,
      refusal: "bad_identity",
    });
    expect(defendForm("defend.order", form(NIGHTLY), s, "n")).toEqual({ ok: false, refusal: "bad_order" });
    const off = new Ledger();
    off.genesis([newKey(K1)]);
    expect(defendForm("defend.order", form(NIGHTLY), foldNow(off), "n", off.t)).toEqual({
      ok: false,
      refusal: "is_off",
    });
  });
});

describe("Standing orders: in force, and End", () => {
  it("lists a signed overnight freeze once it applies, with End, and ends it at once", () => {
    const { L, a } = estate(true);
    const d = defendForm("defend.order", form(NIGHTLY), foldNow(L), "Watch while we sleep.", L.t);
    if (!d.ok) throw new Error(d.refusal);
    const issued = L.put("defend.order", K1, JSON.parse(d.fields) as Record<string, Json>, { key: a });
    // The Witness mails the order's notice; a held record matures only once a checkpoint names it.
    const sent = new Date(issued.lm + MIN).toISOString().replace(/\.\d{3}Z$/, "Z");
    L.signCheckpoint({ account_id: ACCOUNT, notices: [{ record_hash: issued.hash, sent_at: sent }] });
    expect(defendSection(licensed(foldNow(L)), L.t, keeper)).toContain(W.orders_none);
    L.wait(3 * DAY);
    let s = licensed(foldNow(L));
    expect(ordersInForce(s, L.now()).map((o) => o.body_sha256)).toEqual([issued.body_sha256]);
    const html = defendSection(s, L.t, keeper);
    expect(html).toContain("<b>night-watch</b>");
    expect(html).toContain(W.order_window("22:00", "07:00", "Europe/Lisbon"));
    expect(html).toContain('action="/authority/defend.order_end/draft"');
    expect(html).toContain(`name="order" value="${issued.body_sha256}"`);
    expect(html).not.toContain(W.orders_none);

    const end = defendForm("defend.order_end", form([["order", issued.body_sha256]]), s, "Stand down.", L.t);
    if (!end.ok) throw new Error(end.refusal);
    expect(end).toMatchObject({ kind: "defend.order_end", cls: "standdown" });
    expect(JSON.parse(end.fields)).toEqual({ ref: { seq: issued.seq, body_sha256: issued.body_sha256 } });
    L.put("defend.order_end", K1, JSON.parse(end.fields) as Record<string, Json>, { key: a, link: "anchor" });
    s = licensed(foldNow(L));
    expect(ordersInForce(s, L.now())).toEqual([]);
    expect(defendSection(s, L.t, keeper)).toContain(W.orders_none);
    L.wait(2 * HOUR);
    expect(ordersInForce(licensed(foldNow(L)), L.now())).toEqual([]);
  });

  it("refuses to end an order that is not in force, and gives a viewer no control", () => {
    const { L } = estate(true);
    const s = licensed(foldNow(L));
    expect(defendForm("defend.order_end", form([["order", "e".repeat(64)]]), s, "n", L.t)).toEqual({
      ok: false,
      refusal: "no_order",
    });
    const html = defendSection(s, L.t, { access: { kind: "read" }, holds: [] });
    expect(html).toContain(W.orders_none);
    expect(html).not.toContain("/authority/defend.order/draft");
  });
});
