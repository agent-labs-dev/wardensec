import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { statePrefix } from "../../model/manifest.js";
import type { Ledger } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1, K2 } from "../../testing/defend-authority.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, BOB, consoleHarness, type Harness, HIGH, SIGN_HOST, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { HOLD_WORDS, NIGHT_WATCH_START } from "../pages/defend-orders.js";
import { dumpViolations } from "../words/plain.js";
import { isoDateTimeWords } from "../words/when.js";
import { ROUTES } from "./index.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// (3.20; Amendments 03 and 04): the orders page lists each standing order and each firing that waited for a person;
// the held-firing page reads the verifier's ledger. The one order this kernel judges, the night watch, is issued from
// Settings › Defend; a defend.order of any other shape is refused at the authority draft.

type Obj = { readonly [key: string]: Json };
const ACCT = "111122223333";
const H = (c: string) => c.repeat(64);

interface World {
  h: Harness;
  L: Ledger;
}

async function world(): Promise<World> {
  const { L, b } = estate(false);
  const h = await consoleHarness([HIGH]);
  h.deps.authority = {
    fold: () => Promise.resolve(foldNow(L)),
    invoke: () => Promise.reject(new Error("no notary here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB && b !== null ? K2 : null),
    outcomes: new SignOutcomes(),
  };
  h.deps.defend = { facts: () => Promise.resolve(null) } as typeof h.deps.defend;
  return { h, L };
}

const key = (h: Harness, rel: string) => `${statePrefix(h.state.scope)}/${rel}`;

async function put(w: World, rel: string, value: Json): Promise<void> {
  await w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(canon(value), "utf8"), "application/json", {
    ifNoneMatch: true,
  });
}

// A defend.order with a rule, a binder and an action of its own: a shape this kernel does not judge.
const GENERAL_ORDER: Json = {
  name: "off-host-guard",
  rule_id: "V-017a",
  title: "Instance-role credentials used away from their instance",
  predicate: { eq: ["userIdentity.type", "AssumedRole"] },
  derive: "caller.role",
  action: "aws.iam.role.quarantine",
  scope: { accounts: [ACCT], regions: ["us-east-1"] },
  may_contain: {},
  time_box_s: 3600,
  class: "critical",
  require_complete: true,
  max_event_age_s: 3600,
  max_per_hour: 1,
  max_per_day: 5,
  max_total: 20,
  rehearse_until: "2026-09-19T10:00:00Z",
  not_before: "2026-09-12T10:00:00Z",
  expires: "2026-10-12T10:00:00Z",
};

describe("GET /defend/orders", () => {
  it("offers no issue link to a keeper without a Defend entitlement", async () => {
    const { h, L } = await world();
    const state = foldNow(L);
    if (!h.deps.authority) throw new Error("missing authority");
    h.deps.authority = {
      ...h.deps.authority,
      fold: async () => ({ ...state, license: { ...state.license, state: "unlicensed" as const, features: [] } }),
    };
    for (const path of ["/defend", "/defend/orders"]) {
      const page = await h.get(ALICE, path);
      expect(page.status).toBe(200);
      expect(page.body).not.toContain(NIGHT_WATCH_START);
    }
  });

  it("lists orders and held firings; only an approver is offered night watch", async () => {
    const w = await world();
    const k = await w.h.get(ALICE, "/defend/orders");
    expect(k.status, k.body).toBe(200);
    expect(k.body).toContain("Standing orders");
    // the offer is night watch on Settings › Defend; there is no other order form.
    expect(k.body).toContain(`href="${NIGHT_WATCH_START}"`);
    expect(k.body).not.toContain("/defend/orders/new");
    const v = await w.h.get(VIEWER, "/defend/orders");
    expect(v.status).toBe(200);
    expect(v.body).not.toContain(NIGHT_WATCH_START);
  });
});

// Only the night watch is an order: there is no route for any other order's form or review, and the authority draft
// refuses one posted by hand.
describe("a defend.order the kernel does not judge", () => {
  it("has no form or review route, to anyone, and writes nothing", async () => {
    const w = await world();
    const before = w.h.bucket.objects.size;
    for (const who of [ALICE, VIEWER]) {
      expect((await w.h.get(who, "/defend/orders/new")).status, who).toBe(404);
    }
    expect(ROUTES.some((r) => r.template === "/defend/orders/new" || r.template === "/defend/orders/review")).toBe(
      false,
    );
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("refuses its fields at the authority draft, so no signer link is ever made for one", async () => {
    const w = await world();
    const drafted = await w.h.post(
      ALICE,
      "/authority/defend.order/draft",
      { class: "defend", fields: canon(GENERAL_ORDER), note: "Contain stolen instance credentials overnight." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(drafted.status).toBe(422);
    expect(drafted.body).toContain("Not drafted");
    expect(drafted.body).not.toContain(SIGN_HOST);
  });
});

describe("GET /defend/held/:seq, the held-firing page", () => {
  const entry = (kind: string): Obj => ({
    v: 1,
    seq: 4,
    prev_hash: H("0"),
    at: "2026-09-12T02:17:30Z",
    verifier_build: H("b"),
    drill: false,
    kind,
    authority_anchor: { head: H("c"), hash: H("d"), count: 1, seq: 1 },
    hash: H("e"),
    order: H("f"),
    delivery: "eventbridge",
    event: {
      account: ACCT,
      region: "us-east-1",
      event_id: "00000000-0000-4000-8000-000000000001",
      event_time: "2026-09-12T02:17:00Z",
      sha256: H("a"),
    },
  });
  const head = { v: 1, seq: 4, hash: H("1"), active: [], paused: null, decided_index_sha256: H("2") };

  it("says which order matched which event when, and why it held, and lists it on the orders page", async () => {
    const w = await world();
    await put(w, "defend/head.json", head);
    await put(w, "defend/ledger/000000000004.json", entry("held_firing"));
    const res = await w.h.get(VIEWER, "/defend/held/4");
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain(
      `matched event 00000000-0000-4000-8000-000000000001 at ${isoDateTimeWords("2026-09-12T02:17:00Z")}. It waited because an approver must decide.`,
    );
    expect(res.body).toContain("nothing acts without a signature");
    expect(res.body).toContain('href="/findings"');
    const list = await w.h.get(VIEWER, "/defend/orders");
    expect(list.body).toContain('href="/defend/held/4"');
  });

  it("says why it held, names the order, and links to the case's response plan or the finding", async () => {
    const w = await world();
    const inner = w.h.deps.authority?.fold;
    if (inner === undefined) throw new Error("no fold");
    w.h.deps.authority = {
      ...(w.h.deps.authority as NonNullable<typeof w.h.deps.authority>),
      fold: async () => {
        const s = await inner();
        if (s === null) return s;
        const order = { kind: "defend.order", body_sha256: H("f"), subject: "Night watch: stolen instance keys" };
        return { ...s, decisions: [...s.decisions, order as never] };
      },
    };
    await put(w, "defend/head.json", head);
    await put(w, "defend/ledger/000000000004.json", { ...entry("held_firing"), hold: "crown_jewel_account" });
    const plain = await w.h.get(VIEWER, "/defend/held/4");
    expect(plain.status, plain.body).toBe(200);
    expect(plain.body).toContain("Order Night watch: stolen instance keys matched event");
    expect(plain.body).toContain(`It waited because ${HOLD_WORDS.crown_jewel_account}.`);
    expect(plain.body).toContain('<a class="button" href="/findings">');
    await put(w, "defend/ledger/000000000005.json", { ...entry("held_firing"), seq: 5, hold: "coverage_incomplete" });
    const partialCov = await w.h.get(VIEWER, "/defend/held/5");
    expect(partialCov.status, partialCov.body).toBe(200);
    expect(partialCov.body).toContain(`It waited because ${HOLD_WORDS.coverage_incomplete}.`);

    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const snap = structuredClone(await sc.snapshot());
    const c = snap.cases[0];
    const ev = c?.evidence[0];
    if (c === undefined || ev === undefined) throw new Error("no case evidence in the fixture");
    snap.cases = [
      {
        ...c,
        status: "active_attack",
        evidence: [{ ...ev, event_id: "00000000-0000-4000-8000-000000000001" }, ...c.evidence.slice(1)],
      },
      ...snap.cases.slice(1),
    ];
    w.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    const linked = await w.h.get(VIEWER, "/defend/held/4");
    expect(linked.body).toContain(
      `<a class="button primary" href="/c/${c.case_id}#response">Open the case&#39;s response plan</a>`,
    );
  });

  it("answers 404 for any other entry or position", async () => {
    const w = await world();
    await put(w, "defend/head.json", head);
    await put(w, "defend/ledger/000000000004.json", { ...entry("rehearsal_match") });
    expect((await w.h.get(VIEWER, "/defend/held/4")).status).toBe(404);
    expect((await w.h.get(VIEWER, "/defend/held/5")).status).toBe(404);
  });
});

// (console coherence): the order pages sit under Defend, which owns them and links them, and each reads as a rail page
// does: the shell's rail with Defend marked, a page title, no raw dump outside one Details.
describe("the order pages follow the console's coherence", () => {
  const marked = (body: string) =>
    [...body.matchAll(/<a href="([^"]+)" aria-current="(?:page|true)"/g)].map((m) => m[1]);

  it("are one link from Defend, mark Defend in the rail and carry no raw dump", async () => {
    const w = await world();
    await put(w, "defend/head.json", {
      v: 1,
      seq: 4,
      hash: H("1"),
      active: [],
      paused: null,
      decided_index_sha256: H("2"),
    });
    await put(w, "defend/ledger/000000000004.json", {
      v: 1,
      seq: 4,
      prev_hash: H("0"),
      at: "2026-09-12T02:17:30Z",
      verifier_build: H("b"),
      drill: false,
      kind: "held_firing",
      authority_anchor: { head: H("c"), hash: H("d"), count: 1, seq: 1 },
      hash: H("e"),
      order: H("f"),
      delivery: "eventbridge",
      event: {
        account: ACCT,
        region: "us-east-1",
        event_id: "00000000-0000-4000-8000-000000000001",
        event_time: "2026-09-12T02:17:00Z",
        sha256: H("a"),
      },
    });
    const owner = await w.h.get(ALICE, "/defend");
    expect(owner.body.slice(owner.body.indexOf("<main"))).toContain('href="/defend/orders"');
    const pages = [
      await w.h.get(ALICE, "/defend/orders"),
      await w.h.get(VIEWER, "/defend/orders"),
      await w.h.get(VIEWER, "/defend/held/4"),
    ];
    for (const res of pages) {
      expect(res.status === 200 || res.status === 400, res.body).toBe(true);
      expect(marked(res.body)).toEqual(["/defend"]);
      expect(res.body).toMatch(/<main[^>]*>[\s\S]*<div class="page-title"><h1>/);
      expect(dumpViolations(res.body)).toEqual([]);
    }
  });
});
