import { describe, expect, it, vi } from "vitest";
import { fold } from "../../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../../authority/kernel/genesiscarry.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { ACCOUNT, DAY, HOUR, keeperId, Ledger, MIN, newKey } from "../../../testing/authority-ledger.js";
import { defendTestLicense } from "../../../testing/license-keys.js";
import { ordersInForce } from "../../../verifier/authority.js";
import { defendForm } from "../../authority/defend-forms.js";
import { bundledTemplates } from "../../authority/managed-order-form.js";
import { MANAGED_ORDER_WORDS, ORDER_ACTIVITY_WORDS } from "../../words/orders.js";
import { defendSection } from "./defend.js";
import { orderName, renderRehearsalReport, reportOpened } from "./defend-rehearsal.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Settings › Defend lists a managed order in force beside night watch: by its template and version, watching at any
// hour, and, when signed to act at once, never as waiting on a rehearsal report.

const K1 = keeperId(1);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function managed(L: Ledger, id: string, rehearseMs: number): Record<string, Json> {
  const start = L.t + MIN;
  return {
    subtype: "managed",
    template: { id, version: 1, sha256: "c".repeat(64), release: "0.3.0-alpha.3" },
    scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
    exclude: { principals: [], paths: [] },
    protect: [],
    origin: { mode: "never" },
    caps: { per_hour: 6, per_activation: 3, live: 6 },
    class: rehearseMs === 0 ? "standard" : "critical",
    box_s: 3600,
    undo: "box_end",
    not_before: iso(start),
    rehearse_until: iso(start + rehearseMs),
    expires: iso(start + 20 * DAY),
  };
}

describe("a managed order in Settings › Defend", () => {
  it("is named by its template, and only a rehearsing one waits on its report", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, {
      license: defendTestLicense(ACCOUNT, L.t - DAY),
      defend: {
        classes: ["identity"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: {},
      },
    });
    L.put("defend.order", K1, managed(L, "T1-fresh-key", 0), { key: a });
    L.put("defend.order", K1, managed(L, "T3-escalation", DAY), { key: a });
    L.wait(3 * DAY);
    const base = L.input();
    const state = fold(
      L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
      L.now(),
    );
    const [atOnce, rehearsed] = ordersInForce(state, L.now());
    if (atOnce === undefined || rehearsed === undefined) throw new Error("two orders in force");
    expect([orderName(atOnce), orderName(rehearsed)]).toEqual(["T1-fresh-key v1", "T3-escalation v1"]);
    expect([reportOpened(atOnce), reportOpened(rehearsed)]).toEqual([true, false]);
    const html = defendSection(state, L.t, { access: { kind: "keeper", intent: "i" }, holds: [] });
    const row = (name: string) => html.split("<li>").find((x) => x.includes(`<b>${name}</b>`)) ?? "";
    expect(row("T1-fresh-key v1")).toContain("Watches at any hour.");
    expect(row("T1-fresh-key v1")).not.toContain("Rehearsal over");
    expect(row("T3-escalation v1")).toContain("Rehearsal over");
    expect(renderRehearsalReport({ order: rehearsed, rows: [], complete: true, now_ms: L.t, intent: null })).toContain(
      "T3-escalation v1",
    );
  });

  it("lists the release's templates, each live order's activations, and cancels in the words of what a cancel does", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, {
      license: defendTestLicense(ACCOUNT, L.t - DAY),
      defend: {
        classes: ["identity"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: {},
      },
    });
    L.put("defend.order", K1, managed(L, "T1-fresh-key", 0), { key: a });
    L.wait(3 * DAY);
    const base = L.input();
    const state = fold(
      L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
      L.now(),
    );
    const [order] = ordersInForce(state, L.now());
    if (order === undefined) throw new Error("one order in force");
    const keeper = { access: { kind: "keeper" as const, intent: "i" }, holds: [] };
    const html = defendSection(state, L.t, {
      ...keeper,
      activity: new Map([[order.body_sha256, { acted: 2, held: 1, would: 0, complete: true }]]),
    });
    for (const { template: t } of bundledTemplates()) expect(html).toContain(`href="/defend/orders/template/${t.id}"`);
    const row = html.split("<li>").find((x) => x.includes("<b>T1-fresh-key v1</b>")) ?? "";
    expect(row).toContain(MANAGED_ORDER_WORDS.limits(6, 3, 6));
    expect(row).toContain(`${ORDER_ACTIVITY_WORDS.acted(2)} ${ORDER_ACTIVITY_WORDS.held(1)}`);
    // Cancel is the stand-down record, named in the words of the ledger's rules for it.
    expect(row).toContain('action="/authority/defend.order_end/draft"');
    expect(row).toContain(MANAGED_ORDER_WORDS.cancel);
    expect(row).toContain("a cancel lapses after 60 minutes unless a second approver signs it");
    expect(row).toContain("it becomes final after its own 60-minute wait");
    expect(row).toContain("within 24 hours");
    expect(row).toContain("until each action");
    // Without activity read, nothing is said of it; unread says so; no ledger entry for an order is nothing yet.
    expect(defendSection(state, L.t, keeper)).not.toContain(ORDER_ACTIVITY_WORDS.none);
    expect(defendSection(state, L.t, { ...keeper, activity: null })).toContain(ORDER_ACTIVITY_WORDS.unread);
    expect(defendSection(state, L.t, { ...keeper, activity: new Map() })).toContain(ORDER_ACTIVITY_WORDS.none);
    // A reader is offered the templates and the activity, and no cancel.
    const read = defendSection(state, L.t, { access: { kind: "read" }, holds: [], activity: new Map() });
    expect(read).not.toContain("/authority/defend.order_end/draft");
    expect(read).toContain("/defend/orders/template/T1-fresh-key");
  });

  it("takes the signed review of a rehearsed order only once its rehearsal is over", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, {
      license: defendTestLicense(ACCOUNT, L.t - DAY),
      defend: {
        classes: ["identity"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: {},
      },
    });
    L.put("defend.order", K1, managed(L, "T3-escalation", DAY), { key: a });
    L.wait(3 * DAY);
    const base = L.input();
    const state = fold(
      L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
      L.now(),
    );
    const [order] = ordersInForce(state, L.now());
    if (order === undefined) throw new Error("one order in force");
    const review = new URLSearchParams([
      ["defend_form", "1"],
      ["order", order.body_sha256],
      ["would_fire", "0"],
      ["report_sha256", "a".repeat(64)],
    ]);
    // while it rehearses the review is refused; once the rehearsal is over it is drafted, loud, at once.
    const during = defendForm("defend.order_review", review, state, "n", order.order.rehearse_until_ms - HOUR);
    expect(during).toEqual({ ok: false, refusal: "rehearsing" });
    const after = defendForm("defend.order_review", review, state, "n", order.order.rehearse_until_ms + HOUR);
    expect(after).toMatchObject({ ok: true, kind: "defend.order_review", cls: "loud" });
  });
});
