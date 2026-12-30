import { describe, expect, it, vi } from "vitest";
import { canon } from "../../../authority/kernel/canon.js";
import { type FoldState, fold } from "../../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../../authority/kernel/genesiscarry.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { statePrefix } from "../../../model/manifest.js";
import { sha256Hex } from "../../../model/primitives.js";
import { createAccessKey, type Raw, user, uuid } from "../../../rules/clauses/__fixtures__/trail.js";
import { ACCOUNT, DAY, HOUR, keeperId, Ledger, MIN, newKey, type Placed } from "../../../testing/authority-ledger.js";
import { defendTestLicense } from "../../../testing/license-keys.js";
import { orderReviewedAt, ordersInForce } from "../../../verifier/authority.js";
import { delivered, MemorySlots, nightCtx } from "../../../verifier/standing/__fixtures__/night.js";
import { evaluateNightWatch, rehearsalEnd } from "../../../verifier/standing/night-watch.js";
import { ALICE, consoleHarness, HIGH, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { defendForm } from "../../authority/defend-forms.js";
import { AUTHORITY_DRAFT_FORM } from "../../authority/draft.js";
import { dumpViolations } from "../../words/plain.js";
import { bodiesOf } from "../__fixtures__/authority.js";
import { defendSection } from "./defend.js";
import { type RehearsalRow, renderRehearsalReport, reportDigest, reportOpened } from "./defend-rehearsal.js";

// The longest order there is still fits the real limit, so a test of a longer one lowers it.
const linkLimit = vi.hoisted(() => ({ chars: Number.POSITIVE_INFINITY }));
vi.mock("../../authority/limits.js", async (original) => {
  const real = await original<typeof import("../../authority/limits.js")>();
  return {
    ...real,
    tooLargeForLink: (...of: Parameters<typeof real.tooLargeForLink>) =>
      JSON.stringify(of[1]).length > linkLimit.chars
        ? { field: "characters", count: 1, max: 0 }
        : real.tooLargeForLink(...of),
  };
});

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (6.2 "Rehearsal"): the rehearsal report counts every would-have-fired event on this estate and shows each one, and
// the order cannot go live until a keeper has opened it: a `defend.order_review` signed after the rehearsal ended.
// Until then the verifier keeps rehearsing, whatever the dates say.

const K1 = keeperId(1);
/**
 * Alice at the console without MFA: a person, so the record alone makes her unusual while the history is unknown (an
 * IAM user's access-key call is a program and holds as `creator_unknown`, src/rules/clauses/creator.ts).
 */
const alice = (): Raw => ({
  ...user("alice", "ASIAEXAMPLE0000000A1"),
  sessionContext: { attributes: { mfaAuthenticated: "false" } },
});
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function founded(mayContain: Json = { roles: [], users: [] }) {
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
  const order = L.put(
    "defend.order",
    K1,
    {
      subtype: "night_watch",
      name: "night-watch",
      window: { mode: "always" },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
      may_contain: mayContain,
      automation: [],
      max_per_night: 3,
      max_targets: 10,
      class: "standard",
      not_before: iso(L.t),
      rehearse_until: iso(L.t + 7 * DAY),
      expires: iso(L.t + 20 * DAY),
    },
    { key: a },
  );
  return { L, a, g, order };
}

function run(L: Ledger, g: Placed): FoldState {
  const base = L.input();
  return fold(
    L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
    L.now(),
  );
}

const reviewBody = (order: Placed, would_fire = 2) => ({
  ref: { seq: order.seq as number, body_sha256: order.body_sha256 },
  report: { would_fire, sha256: "e".repeat(64) },
});

/** Night watch on one minted key, judged by the verifier at the ledger's now with the fold's review. */
function judgeNow(L: Ledger, g: Placed) {
  const s = run(L, g);
  const o = ordersInForce(s, L.now())[0];
  if (o === undefined || o.order.subtype !== "night_watch") throw new Error("no night watch order in force");
  const now = L.now().late;
  const trigger = createAccessKey(alice(), "bob", { eventTime: iso(now - MIN), eventID: uuid() });
  return evaluateNightWatch(
    delivered(trigger),
    [],
    nightCtx(o.order, {
      order_hash: o.body_sha256,
      effective_at: o.effective_at,
      now_ms: now,
      reviewed_at: orderReviewedAt(o),
    }),
    new MemorySlots(),
  );
}

describe("the order refuses to go live before its rehearsal report is opened", () => {
  it("keeps rehearsing past its rehearsal end until an approver's review is applied, then acts", async () => {
    const { L, a, g, order } = founded();
    L.wait(8 * DAY);
    const s = run(L, g);
    const o = ordersInForce(s, L.now())[0];
    expect(o && L.now().late >= rehearsalEnd(o.order, o.effective_at)).toBe(true);
    expect((await judgeNow(L, g)).outcome).toBe("rehearse");
    L.put("defend.order_review", K1, reviewBody(order), { key: a });
    L.wait(MIN);
    const after = run(L, g);
    expect(after.decisions.find((d) => d.kind === "defend.order_review")).toMatchObject({
      status: "applied",
      cls: "loud",
    });
    expect(after.defend_orders[0]?.reviews).toEqual([
      expect.objectContaining({ author: K1, report: { would_fire: 2, sha256: "e".repeat(64) } }),
    ]);
    expect((await judgeNow(L, g)).outcome).toBe("fire");
  });

  it("does not count a review signed while the order still rehearsed", async () => {
    const { L, a, g, order } = founded();
    L.wait(2 * DAY);
    L.put("defend.order_review", K1, reviewBody(order), { key: a });
    L.wait(7 * DAY);
    const o = ordersInForce(run(L, g), L.now())[0];
    expect(o?.reviews).toHaveLength(1);
    expect(o === undefined ? null : reportOpened(o)).toBe(false);
    expect((await judgeNow(L, g)).outcome).toBe("rehearse");
  });

  it("the kernel refuses a review naming no order it holds, a malformed one, and one of an order still locked", () => {
    const { L, a, g, order } = founded();
    L.put("defend.order_review", K1, reviewBody(order), { key: a });
    L.put(
      "defend.order_review",
      K1,
      { ref: { seq: 1, body_sha256: "f".repeat(64) }, report: { would_fire: 0, sha256: "e".repeat(64) } },
      { key: a },
    );
    L.put("defend.order_review", K1, { ref: reviewBody(order).ref }, { key: a });
    L.wait(8 * DAY);
    const s = run(L, g);
    const reviews = s.decisions.filter((d) => d.kind === "defend.order_review");
    expect(reviews.every((d) => d.status === "failed")).toBe(true);
    expect(s.defend_orders[0]?.reviews).toEqual([]);
  });
});

const ROWS: readonly RehearsalRow[] = [
  {
    seq: 7,
    at: "2026-10-08T03:12:30Z",
    account: ACCOUNT,
    event_id: "00000000-0000-4000-8000-000000000001",
    event_time: "2026-10-08T03:12:00Z",
    would_hold: null,
  },
  {
    seq: 8,
    at: "2026-10-08T03:12:31Z",
    account: ACCOUNT,
    event_id: "00000000-0000-4000-8000-000000000001",
    event_time: "2026-10-08T03:12:00Z",
    would_hold: null,
  },
  {
    seq: 9,
    at: "2026-10-08T03:12:32Z",
    account: ACCOUNT,
    event_id: "00000000-0000-4000-8000-000000000001",
    event_time: "2026-10-08T03:12:00Z",
    would_hold: "origin",
  },
  {
    seq: 12,
    at: "2026-10-09T23:40:00Z",
    account: ACCOUNT,
    event_id: "00000000-0000-4000-8000-000000000002",
    event_time: "2026-10-09T23:39:00Z",
    would_hold: "creator_usual",
  },
];

describe("the report counts every would-have-fired event and shows each one", () => {
  const { L, g } = founded();
  L.wait(8 * DAY);
  const o = ordersInForce(run(L, g), L.now())[0];
  if (o === undefined) throw new Error("no order");
  const now = L.now().late;

  it("counts the targets it would have frozen and their events, lists every row, and hashes them", () => {
    const r = reportDigest(o.body_sha256, ROWS);
    expect(r).toMatchObject({ would_fire: 2, events: 1 });
    expect(reportDigest(o.body_sha256, [...ROWS].reverse())).toEqual(r);
    expect(reportDigest(o.body_sha256, ROWS.slice(1)).sha256).not.toBe(r.sha256);
    const html = renderRehearsalReport({ order: o, rows: ROWS, complete: true, now_ms: now, intent: "i" });
    expect(html).toContain("It would have frozen 2 identities from 1 event, and held 2.");
    expect(html.match(/<tr><td>/g)).toHaveLength(ROWS.length);
    expect(html).toContain("held it: the creator has made identities");
    expect(html).toContain('action="/authority/defend.order_review/draft"');
    expect(html).toContain(`name="report_sha256" value="${r.sha256}"`);
    expect(dumpViolations(`<main>${html}</main>`)).toEqual([]);
  });

  it("offers no review while rehearsing, to a viewer, on a partial read, or once opened", () => {
    const form = 'action="/authority/defend.order_review/draft"';
    const v = { order: o, rows: ROWS, complete: true, now_ms: now, intent: "i" };
    expect(renderRehearsalReport({ ...v, now_ms: o.effective_at + DAY })).not.toContain(form);
    expect(renderRehearsalReport({ ...v, intent: null })).not.toContain(form);
    const partial = renderRehearsalReport({ ...v, complete: false });
    expect(partial).not.toContain(form);
    expect(partial).toContain("cannot be marked read");
    const opened = {
      ...o,
      reviews: [{ seq: 9, author: K1, effective_at: now, report: { would_fire: 2, sha256: "e".repeat(64) } }],
    };
    expect(renderRehearsalReport({ ...v, order: opened })).not.toContain(form);
    expect(renderRehearsalReport({ ...v, order: opened })).toContain("The order is watching.");
  });

  it("drafts the review only once the rehearsal is over, with the report's count and hash", () => {
    const state = run(L, g);
    const f = new URLSearchParams({ order: o.body_sha256, would_fire: "2", report_sha256: "e".repeat(64) });
    expect(defendForm("defend.order_review", f, state, "", o.effective_at + DAY)).toEqual({
      ok: false,
      refusal: "rehearsing",
    });
    expect(defendForm("defend.order_review", f, state, "", now)).toEqual({
      ok: true,
      kind: "defend.order_review",
      cls: "loud",
      fields: canon(reviewBody({ seq: o.seq, body_sha256: o.body_sha256 } as Placed)),
    });
    f.set("would_fire", "-1");
    expect(defendForm("defend.order_review", f, state, "", now)).toEqual({ ok: false, refusal: "bad_report" });
  });
});

describe("the report page, served under Defend", () => {
  async function world() {
    const { L, g } = founded();
    L.wait(8 * DAY);
    const h = await consoleHarness([HIGH]);
    h.clock.now = new Date(L.now().late);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L, g)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const o = ordersInForce(run(L, g), L.now())[0];
    if (o === undefined) throw new Error("no order");
    const put = (rel: string, value: Json) =>
      h.state.putBytesConditional(
        `${statePrefix(h.state.scope)}/${rel}`,
        Buffer.from(canon(value), "utf8"),
        "application/json",
        {
          ifNoneMatch: true,
        },
      );
    const entry = (seq: number, at: number, kind: string, hold?: string): Json => ({
      v: 1,
      seq,
      prev_hash: "0".repeat(64),
      at: iso(at),
      verifier_build: "b".repeat(64),
      drill: false,
      kind,
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 1 },
      hash: "e".repeat(64),
      order: o.body_sha256,
      delivery: "eventbridge",
      event: {
        account: ACCOUNT,
        region: "us-east-1",
        event_id: `00000000-0000-4000-8000-00000000000${seq}`,
        event_time: iso(at - MIN),
        sha256: "a".repeat(64),
      },
      ...(hold === undefined ? {} : { hold }),
    });
    return { h, o, put, entry, now: L.now().late, state: run(L, g) };
  }

  it("lists the order's rehearsal entries from the verifier's ledger, marks Defend and links from Settings", async () => {
    const { h, o, put, entry, now, state } = await world();
    await put("defend/head.json", {
      v: 1,
      seq: 3,
      hash: "1".repeat(64),
      active: [],
      paused: null,
      decided_index_sha256: "2".repeat(64),
    });
    await put("defend/ledger/000000000000.json", entry(0, o.effective_at - HOUR, "held_firing"));
    await put("defend/ledger/000000000001.json", entry(1, now - 3 * DAY, "rehearsal_match"));
    await put("defend/ledger/000000000002.json", entry(2, now - 2 * DAY, "rehearsal_match", "origin"));
    await put("defend/ledger/000000000003.json", entry(3, now - DAY, "held_firing"));
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, `/defend/orders/rehearsal/${o.body_sha256}`);
      expect(res.status, res.body).toBe(200);
      expect([...res.body.matchAll(/<a href="([^"]+)" aria-current="(?:page|true)"/g)].map((m) => m[1])).toEqual([
        "/defend",
      ]);
      expect(res.body).toMatch(/<main[^>]*>[\s\S]*<h1[ >]/);
      expect(dumpViolations(res.body)).toEqual([]);
      expect(res.body).toContain("It would have frozen 1 identity from 1 event, and held 1.");
      expect(res.body.includes('action="/authority/defend.order_review/draft"')).toBe(who === ALICE);
    }
    const orders = await h.get(ALICE, "/defend/orders");
    expect(orders.body).toContain(`href="/defend/orders/rehearsal/${o.body_sha256}"`);
    expect(orders.body).toContain(`href="/settings#defend-order-end-${o.body_sha256.slice(0, 12)}"`);
    expect((await h.get(VIEWER, "/defend/orders")).body).not.toContain("defend-order-end-");
    // Settings › Defend › Standing orders links each order's report, and says an unopened one does not act yet.
    const licensed = { ...state, license: { state: "valid", features: ["watch", "defend"] } } as unknown as FoldState;
    const settings = defendSection(licensed, now, { access: { kind: "keeper", intent: "i" }, holds: [] });
    expect(settings).toContain(`href="/defend/orders/rehearsal/${o.body_sha256}"`);
    expect(settings).toContain("it starts watching for live matches once an approver has opened its rehearsal report");
    expect((await h.get(VIEWER, `/defend/orders/rehearsal/${"0".repeat(64)}`)).status).toBe(404);
  });

  it("does not charge newer entries against a completed rehearsal", async () => {
    const { h, o, put, entry, now } = await world();
    await put("defend/head.json", {
      v: 1,
      seq: 20002,
      hash: "1".repeat(64),
      active: [],
      paused: null,
      decided_index_sha256: "2".repeat(64),
    });
    await put("defend/ledger/000000000000.json", entry(0, o.effective_at - HOUR, "held_firing"));
    await put("defend/ledger/000000000001.json", entry(1, o.effective_at + HOUR, "rehearsal_match"));
    const later = Buffer.from(canon(entry(2, now, "held_firing")));
    const read = h.state.getBytes.bind(h.state);
    vi.spyOn(h.state, "getBytes").mockImplementation((key, max) => {
      const seq = /defend\/ledger\/(\d+)\.json$/.exec(key)?.[1];
      return seq && Number(seq) > 1 ? Promise.resolve(later) : read(key, max);
    });
    const res = await h.get(ALICE, `/defend/orders/rehearsal/${o.body_sha256}`);
    expect(res.body).toContain('action="/authority/defend.order_review/draft"');
  });

  it("says the report may be short and offers no review when the ledger cannot be read to the order's start", async () => {
    const { h, o, put, entry, now } = await world();
    await put("defend/head.json", {
      v: 1,
      seq: 2,
      hash: "1".repeat(64),
      active: [],
      paused: null,
      decided_index_sha256: "2".repeat(64),
    });
    await put("defend/ledger/000000000002.json", entry(2, now - DAY, "rehearsal_match"));
    const res = await h.get(ALICE, `/defend/orders/rehearsal/${o.body_sha256}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain("cannot be marked read");
    expect(res.body).toContain("Retry the report");
    expect(res.body).not.toContain('action="/authority/defend.order_review/draft"');
  });

  it("drafts the review through the authority draft route for the signer", async () => {
    const { h, o } = await world();
    const res = await h.post(
      ALICE,
      "/authority/defend.order_review/draft",
      { defend_form: "1", order: o.body_sha256, would_fire: "0", report_sha256: "e".repeat(64), note: "read it" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("0 would-have-fired events");
  });
});

describe("the signing page gets the order that a review or an end names", () => {
  async function drafted(
    kind: "defend.order_review" | "defend.order_end",
    body: "signed" | "other" | "gone",
    may?: Json,
  ) {
    const { L, g } = founded(may);
    L.wait(8 * DAY);
    const o = ordersInForce(run(L, g), L.now())[0];
    if (o === undefined) throw new Error("no order");
    const signed = await bodiesOf(L)(o.body_sha256);
    const answers = { signed, other: `${signed} `, gone: null };
    const h = await consoleHarness([HIGH]);
    h.clock.now = new Date(L.now().late);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L, g)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: () => Promise.resolve(answers[body]),
    };
    const report: Record<string, string> =
      kind === "defend.order_review" ? { would_fire: "2", report_sha256: "e".repeat(64) } : {};
    const res = await h.post(
      ALICE,
      `/authority/${kind}/draft`,
      { defend_form: "1", order: o.body_sha256, ...report, note: "read it" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    const text = Buffer.from(/\/warrant#([A-Za-z0-9_-]+)"/.exec(res.body)?.[1] ?? "", "base64url").toString("utf8");
    return { link: JSON.parse(text) as { order?: string; kind?: string }, signed, sha: o.body_sha256 };
  }

  it.each(["defend.order_review", "defend.order_end"] as const)("%s carries its exact signed text", async (kind) => {
    const { link, signed, sha } = await drafted(kind, "signed");
    expect(link.order).toBe(signed);
    expect(sha256Hex(link.order ?? "")).toBe(sha);
  });

  it("carries none when the record cannot be read or is not the one it names", async () => {
    expect((await drafted("defend.order_end", "gone")).link).not.toHaveProperty("order");
    expect((await drafted("defend.order_review", "other")).link).not.toHaveProperty("order");
  });

  it("still lets a person end an order that makes the link too long", async () => {
    linkLimit.chars = 9_000;
    try {
      const { link, signed } = await drafted("defend.order_end", "signed", {
        roles: Array.from({ length: 20 }, (_, i) => ({
          arn: `arn:aws:iam::${ACCOUNT}:role/${"r".repeat(400)}${i}`,
          unique_id: `AROA${"A".repeat(16)}${i}`,
        })),
        users: [],
      });
      expect(signed?.length).toBeGreaterThan(linkLimit.chars);
      expect(link).not.toHaveProperty("order");
    } finally {
      linkLimit.chars = Number.POSITIVE_INFINITY;
    }
  });
});
