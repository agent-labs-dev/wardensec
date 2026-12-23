import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  ACCOUNT,
  DAY,
  HOUR,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../../../testing/authority-ledger.js";
import { K2 } from "../../../testing/defend-authority.js";
import { defendTestLicense } from "../../../testing/license-keys.js";
import { ordersInForce } from "../../../verifier/authority.js";
import { warrantCases } from "../../__fixtures__/warrant.js";
import { defendView } from "../../project.js";
import { canon } from "../canon.js";
import { describeWarrant } from "../describe.js";
import { type FoldState, fold } from "../fold.js";
import { a17ReadbackRecord } from "../genesiscarry.js";
import { recoveryCommitment } from "../regenesis.js";
import type { Json } from "../strictjson.js";
import {
  MANAGED_OFFSPRING,
  type ManagedOrder,
  NIGHT_WATCH_BOUNDS,
  readManagedOrder,
  readNightWatchOrder,
  readOrder,
  readOrderEnd,
} from "./order.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The kernel issues a `defend.order` of subtype `night_watch` (class defend, its lock) and ends it with
// `defend.order_end` (a stand-down, at once); a defend.order of any other shape is not in this kernel. Which orders are in force is one reading, `ordersInForce`.

const K1 = keeperId(1);
const KEYSET = "9".repeat(64);

function nightWatchBody(over: Record<string, Json> = {}): Record<string, Json> {
  return {
    subtype: "night_watch",
    name: "night-watch",
    window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "Europe/Lisbon" },
    scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
    may_contain: { roles: [], users: [] },
    automation: [],
    max_per_night: 3,
    max_targets: 10,
    class: "standard",
    not_before: "2026-10-10T00:00:00Z",
    rehearse_until: "2026-10-17T00:00:00Z",
    expires: "2026-11-08T00:00:00Z",
    ...over,
  };
}

describe("a night watch order's body, read by the kernel", () => {
  it("reads every field within its bounds", () => {
    const o = readNightWatchOrder(nightWatchBody());
    expect(o).toMatchObject({
      subtype: "night_watch",
      window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "Europe/Lisbon" },
      max_per_night: 3,
      not_before_ms: Date.parse("2026-10-10T00:00:00Z"),
      expires_ms: Date.parse("2026-11-08T00:00:00Z"),
    });
    expect(readNightWatchOrder(nightWatchBody({ window: { mode: "always" } }))?.window).toEqual({ mode: "always" });
    expect(NIGHT_WATCH_BOUNDS).toMatchObject({ creation_bound_s: 900, max_box_s: 43_200, max_targets: 10 });
  });

  it.each<[string, Record<string, Json>]>([
    ["an expiry past 30 days", { expires: "2026-11-09T00:00:01Z" }],
    ["an expiry before it starts", { expires: "2026-10-09T00:00:00Z" }],
    ["fewer than 7 days of rehearsal", { rehearse_until: "2026-10-16T23:59:59Z" }],
    ["more than 10 firings a night", { max_per_night: 11 }],
    ["no firing a night", { max_per_night: 0 }],
    ["more than 10 targets a firing", { max_targets: 11 }],
    [
      "a window that starts where it ends",
      { window: { mode: "nightly", start: "22:00", end: "22:00", time_zone: "UTC" } },
    ],
    ["an hour that is not one", { window: { mode: "nightly", start: "24:00", end: "07:00", time_zone: "UTC" } }],
    [
      "a zone that is not a zone name",
      { window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "+01:00" } },
    ],
    ["a field of its own", { rule_id: "V-004" }],
    ["a role may_contain without its id", { may_contain: { roles: [{ arn: `arn:aws:iam::${ACCOUNT}:role/x` }] } }],
    ["an automation entry that is not a principal ARN", { automation: ["ci-bot"] }],
    ["a fractional time", { not_before: "2026-10-10T00:00:00.5Z" }],
  ])("refuses %s", (_, over) => {
    expect(readNightWatchOrder(nightWatchBody(over))).toBeNull();
  });

  it("reads an order end only as a reference by position and hash", () => {
    expect(readOrderEnd({ ref: { seq: 4, body_sha256: "a".repeat(64) } })).toEqual({
      seq: 4,
      body_sha256: "a".repeat(64),
    });
    expect(readOrderEnd({ ref: { seq: 4, body_sha256: "a".repeat(64) }, reason: "x" })).toBeNull();
    expect(readOrderEnd({ ref: { seq: -1, body_sha256: "a".repeat(64) } })).toBeNull();
  });
});

const DEFEND: Json = {
  classes: ["identity"],
  scope: { accounts: [ACCOUNT], clusters: [] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: KEYSET,
  settings: {},
};

function founded(): { L: Ledger; a: Key; g: Placed } {
  const L = new Ledger();
  const a = newKey(K1);
  const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), defend: DEFEND });
  return { L, a, g };
}

function run(L: Ledger, g: Placed): FoldState {
  const base = L.input();
  return fold(
    L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
    L.now(),
  );
}

describe("issuing and ending night watch in the fold", () => {
  it("applies a night watch order after its lock, at class defend, and lists it in force", () => {
    const { L, a, g } = founded();
    const issued = L.put("defend.order", K1, nightWatchBody(), { key: a });
    L.wait(MIN);
    let s = run(L, g);
    expect(s.decisions.find((d) => d.body_sha256 === issued.body_sha256)).toMatchObject({ cls: "defend" });
    expect(s.defend_orders).toEqual([]);
    L.wait(3 * DAY);
    s = run(L, g);
    expect(s.defend_orders).toHaveLength(1);
    expect(s.defend_orders[0]).toMatchObject({ body_sha256: issued.body_sha256, order: { name: "night-watch" } });
    expect(ordersInForce(s, L.now()).map((o) => o.body_sha256)).toEqual([issued.body_sha256]);
  });

  it("refuses a malformed night watch body, and a general order as not in this kernel (v1.1)", () => {
    const { L, a, g } = founded();
    const bad = L.put("defend.order", K1, nightWatchBody({ max_targets: 99 }), { key: a, refused: true });
    const general = L.put("defend.order", K1, { name: "mint-guard", rule_id: "V-004" }, { key: a, refused: true });
    const s = run(L, g);
    const why = (p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
    expect([why(bad), why(general)]).toEqual(["bad_body", "kind_not_in_kernel"]);
  });

  it("puts an ended order back in force when another keeper countermands the end", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), defend: DEFEND });
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
    const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    const spki = createHash("sha256").update(Buffer.from(b.spki, "base64url")).digest("hex");
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [spki] }, { key: a });
    L.wait(3 * DAY);
    // The confirm takes effect at once, so both keepers count: the order needs the second keeper's approval too.
    const issued = L.put("defend.order", K1, nightWatchBody(), { key: a });
    L.put("approve", K2, Ledger.ref(issued), { key: b });
    L.wait(3 * DAY);
    const live = (): string[] => ordersInForce(run(L, g), L.now()).map((o) => o.body_sha256);
    expect(live()).toEqual([issued.body_sha256]);
    const end = L.put(
      "defend.order_end",
      K1,
      { ref: { seq: issued.seq as number, body_sha256: issued.body_sha256 } },
      { key: a, link: "anchor" },
    );
    expect(live()).toEqual([]);
    L.put("countermand", K2, Ledger.ref(end), { key: b, link: "anchor" });
    expect(live()).toEqual([issued.body_sha256]);
  });

  it("ends every order its author signed, outright, when that author is removed as compromised", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), defend: DEFEND });
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
    const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    const spki = createHash("sha256").update(Buffer.from(b.spki, "base64url")).digest("hex");
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [spki] }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    // An order authored with `K2`'s key clears its lock and is in force. `K1`'s own order stands beside it.
    const stolen = L.put("defend.order", K2, nightWatchBody(), { key: b });
    const own = L.put("defend.order", K1, nightWatchBody({ name: "night-watch-2" }), { key: a });
    // Two keepers: each order carries the other's approval. `K2` co-signing `K1`'s order does not make it `K2`'s.
    L.put("approve", K1, Ledger.ref(stolen), { key: a });
    L.put("approve", K2, Ledger.ref(own), { key: b });
    L.wait(3 * DAY);
    const live = (): string[] => ordersInForce(run(L, g), L.now()).map((o) => o.body_sha256);
    expect(live().sort()).toEqual([stolen.body_sha256, own.body_sha256].sort());
    L.put("keeper.remove", K1, { keeper_id: K2, reason: "compromised" }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const s = run(L, g);
    expect(s.decisions.find((d) => d.body_sha256 === stolen.body_sha256)?.status).toBe("ended");
    expect(s.defend_orders.map((o) => o.body_sha256)).toEqual([own.body_sha256]);
    expect(live()).toEqual([own.body_sha256]);
  });

  it("restores an order when the solo keeper withdraws its end before the hour", () => {
    const { L, a, g } = founded();
    const issued = L.put("defend.order", K1, nightWatchBody(), { key: a });
    L.wait(3 * DAY);
    const end = L.put(
      "defend.order_end",
      K1,
      { ref: { seq: issued.seq, body_sha256: issued.body_sha256 } },
      { key: a, link: "anchor" },
    );
    expect(ordersInForce(run(L, g), L.now())).toEqual([]);
    const cancel = L.put("withdraw", K1, Ledger.ref(end), { key: a, mailbox: true, lm: end.lm + HOUR - 1000 });
    L.wait(HOUR);
    const state = run(L, g);
    expect(state.standdowns).toMatchObject([{ solo: true, withdrawals: [cancel.lm], countermandable: false }]);
    expect(ordersInForce(state, L.now()).map((o) => o.body_sha256)).toEqual([issued.body_sha256]);
  });

  it("voids earlier orders at recovery and releases the pause only on a mature resume", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const next = newKey(K2);
    const code = "QRSTUVWXYZ234567ABCDEFGH";
    L.recovery = recoveryCommitment(code);
    const g = L.genesis([a], undefined, {
      license: defendTestLicense(ACCOUNT, L.t - DAY),
      defend: DEFEND,
      recovery: { lock_days: 7, commitment: L.recovery },
    });
    const order = L.put("defend.order", K1, nightWatchBody(), { key: a });
    L.wait(2 * HOUR);
    expect(ordersInForce(run(L, g), L.now())).toHaveLength(1);
    const claim = L.regenesis(code, [next]);
    L.wait(7 * DAY + 5 * MIN);
    const recovered = run(L, g);
    expect(recovered.epoch).toBe(2);
    expect(recovered.defend_orders).toEqual([]);
    expect(recovered.decisions.find((d) => d.body_sha256 === order.body_sha256)?.status).toBe("ended");
    L.epoch = 2;
    L.epochRoot = claim.hash;
    const resume = L.put("defend.resume", K2, {}, { key: next });
    expect(defendView(run(L, g), L.now()).paused).toBe(true);
    L.wait(2 * HOUR);
    const resumed = run(L, g);
    expect(resumed.decisions.find((d) => d.body_sha256 === resume.body_sha256)?.status).toBe("applied");
    expect(resumed.defend_paused_by_recovery).toBe(false);
    expect(defendView(resumed, L.now())).toMatchObject({ enabled: true, paused: false });
    expect(ordersInForce(resumed, L.now())).toEqual([]);
  });

  it("ends an order at once with defend.order_end, durably with one keeper after its hour", () => {
    const { L, a, g } = founded();
    const issued = L.put("defend.order", K1, nightWatchBody(), { key: a });
    L.wait(3 * DAY);
    const end = L.put(
      "defend.order_end",
      K1,
      { ref: { seq: issued.seq as number, body_sha256: issued.body_sha256 } },
      { key: a, link: "anchor" },
    );
    let s = run(L, g);
    expect(s.standdowns.find((x) => x.body_sha256 === end.body_sha256)).toMatchObject({
      kind: "defend.order_end",
      order: issued.body_sha256,
    });
    expect(ordersInForce(s, L.now())).toEqual([]);
    // One keeper: the stand-down becomes durable after its solo hour; the order stays ended.
    L.wait(2 * HOUR);
    s = run(L, g);
    expect(ordersInForce(s, L.now())).toEqual([]);
  });

  it("refuses an end naming no order this fold holds", () => {
    const { L, a, g } = founded();
    const end = L.put(
      "defend.order_end",
      K1,
      { ref: { seq: 1, body_sha256: "e".repeat(64) } },
      {
        key: a,
        link: "anchor",
        refused: true,
      },
    );
    const s = run(L, g);
    expect(s.refused.find((r) => r.body_sha256 === end.body_sha256)?.reason).toBe("unknown_target");
  });

  it("holds no order in force once it expires, or while Defend is off", () => {
    const { L, a, g } = founded();
    L.put("defend.order", K1, nightWatchBody(), { key: a });
    L.wait(3 * DAY);
    const s = run(L, g);
    expect(
      ordersInForce(s, { early: Date.parse("2026-11-08T00:00:00Z"), late: Date.parse("2026-11-08T00:00:00Z") }),
    ).toEqual([]);
    const off = fold(L.input(), L.now());
    expect(off.defend_orders).toHaveLength(1);
    expect(ordersInForce(off, L.now())).toEqual([]);
  });
});

describe("the warrant a keeper signs for night watch", () => {
  const sha = (t: string) => createHash("sha256").update(t).digest("hex");
  const c = warrantCases(sha).find((x) => x.name === "defend.order night_watch");
  if (c === undefined) throw new Error("no case");

  it("shows every field the order signs, in night watch's own words", () => {
    const w = describeWarrant(c.text, c.facts);
    if (!w.ok) throw new Error(w.reason);
    const rows = Object.fromEntries(w.warrant.rows.map((r) => [r.label, r.value]));
    expect(rows).toMatchObject({
      "Kind of order": "Night watch",
      When: "Only in the night window",
      "Window opens": "22:00",
      "Window closes": "07:00",
      "Time zone": "Europe/Lisbon",
      "Most firings a night": "3",
      "Most targets a firing": "10",
      "Roles it may freeze when they made them": "None",
    });
  });

  it("refuses a subtype it has no words for, and a general order's field on a night watch body", () => {
    const body = JSON.parse(c.text) as Record<string, Json>;
    const unknown = describeWarrant(canon({ ...body, subtype: "day_watch" }), c.facts);
    expect(unknown).toMatchObject({ ok: false, reason: "bad_field" });
    const mixed = describeWarrant(canon({ ...body, rule_id: "V-004" }), c.facts);
    expect(mixed).toMatchObject({ ok: false, reason: "unknown_field" });
  });
});

// ---- the managed subtype --------------------------------------------------------------------------------------------

const DRAFTED = Date.parse("2026-10-10T00:00:00Z");
const ROLE = { arn: `arn:aws:iam::${ACCOUNT}:role/app`, unique_id: "AROAEXAMPLEAPPROLE01" };

/** T1, signed to act at once: the order starts when it was drafted and rehearses not at all. */
function managedBody(over: Record<string, Json> = {}): Record<string, Json> {
  return {
    subtype: "managed",
    template: { id: "T1-fresh-key", version: 1, sha256: "c".repeat(64), release: "0.3.0-alpha.3" },
    scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
    exclude: { principals: [`arn:aws:iam::${ACCOUNT}:role/ci-deploy`], paths: ["/deploy/"] },
    protect: ["AROAEXAMPLEPROTECT01"],
    origin: { mode: "never" },
    caps: { per_hour: 30, per_activation: 10, live: 30 },
    class: "standard",
    box_s: 86_400,
    undo: "box_end",
    not_before: "2026-10-10T00:00:00Z",
    rehearse_until: "2026-10-10T00:00:00Z",
    expires: "2026-11-09T00:00:00Z",
    ...over,
  };
}

/** T3, which can act on an existing caller: critical, at most 6 an hour, rehearsing 24 hours. */
function callerBody(over: Record<string, Json> = {}): Record<string, Json> {
  return managedBody({
    template: { id: "T3-escalation", version: 1, sha256: "d".repeat(64), release: "0.3.0-alpha.3" },
    origin: { mode: "listed", roles: [ROLE], users: [] },
    caps: { per_hour: 6, per_activation: 3, live: 6 },
    class: "critical",
    box_s: 14_400,
    rehearse_until: "2026-10-11T00:00:00Z",
    ...over,
  });
}

describe("a managed order's body, read by the kernel", () => {
  it("reads every field within its bounds, and takes the reach from the template id, not the body", () => {
    const o = readManagedOrder(managedBody(), DRAFTED);
    expect(o).toMatchObject({
      subtype: "managed",
      template: { id: "T1-fresh-key", version: 1, release: "0.3.0-alpha.3" },
      reach: "offspring",
      exclude: { principals: [`arn:aws:iam::${ACCOUNT}:role/ci-deploy`], paths: ["/deploy/"] },
      protect: ["AROAEXAMPLEPROTECT01"],
      origin: { mode: "never" },
      caps: { per_hour: 30, per_activation: 10, live: 30 },
      undo: "box_end",
      not_before_ms: DRAFTED,
      rehearse_until_ms: DRAFTED,
    });
    expect(Object.isFrozen(o?.scope.accounts)).toBe(true);
    expect(readManagedOrder(callerBody(), DRAFTED)).toMatchObject({ reach: "caller", origin: { roles: [ROLE] } });
    // A template id the kernel does not list as offspring-only is read as reaching an existing caller.
    const unknown = { id: "T9-new-thing", version: 1, sha256: "e".repeat(64), release: "0.3.0" };
    expect(readManagedOrder(callerBody({ template: unknown }), DRAFTED)?.reach).toBe("caller");
    expect(readManagedOrder(managedBody({ template: unknown }), DRAFTED)).toBeNull();
    expect(readManagedOrder(managedBody({ reach: "offspring" }), DRAFTED)).toBeNull();
    expect(MANAGED_OFFSPRING).toEqual(["T1-fresh-key", "T2-fresh-identity"]);
  });

  it("refuses to list a caller Defend can never stop: Warden's own, or a role AWS reserves (Identity Center's)", () => {
    for (const arn of [
      `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`,
      `arn:aws:iam::${ACCOUNT}:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport`,
      `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
      `arn:aws:iam::${ACCOUNT}:role/wardensec/anything`,
    ]) {
      const origin = { mode: "listed", roles: [{ arn, unique_id: "AROAEXAMPLERESERVED1" }], users: [] };
      expect(readManagedOrder(callerBody({ origin }), DRAFTED), arn).toBeNull();
    }
    expect(readManagedOrder(callerBody(), DRAFTED)).not.toBeNull();
  });

  it("reads either subtype through the one reader, and night watch's as before", () => {
    expect(readOrder(managedBody(), DRAFTED)?.subtype).toBe("managed");
    expect(readOrder(nightWatchBody(), DRAFTED)?.subtype).toBe("night_watch");
    expect(readOrder({ ...nightWatchBody(), subtype: "managed" }, DRAFTED)).toBeNull();
    expect(readOrder({ ...managedBody(), subtype: "night_watch" }, DRAFTED)).toBeNull();
  });

  it.each<[string, Record<string, Json>]>([
    ["a start before the record was drafted", { not_before: "2026-10-09T23:59:59Z" }],
    ["an expiry past 30 days", { expires: "2026-11-09T00:00:01Z" }],
    ["an expiry at its rehearsal end", { expires: "2026-10-10T00:00:00Z" }],
    ["a rehearsal that ends before it starts", { rehearse_until: "2026-10-09T23:59:59Z" }],
    ["a fractional time", { expires: "2026-11-01T00:00:00.5Z" }],
    ["a template without its release", { template: { id: "T1-fresh-key", version: 1, sha256: "c".repeat(64) } }],
    [
      "a template id that is not one",
      { template: { id: "fresh-key", version: 1, sha256: "c".repeat(64), release: "0.3.0" } },
    ],
    [
      "a template version 0",
      { template: { id: "T1-fresh-key", version: 0, sha256: "c".repeat(64), release: "0.3.0" } },
    ],
    [
      "a release that is not a version",
      { template: { id: "T1-fresh-key", version: 1, sha256: "c".repeat(64), release: "latest" } },
    ],
    [
      "a digest that is not one",
      { template: { id: "T1-fresh-key", version: 1, sha256: "C".repeat(64), release: "0.3.0" } },
    ],
    ["no account", { scope: { accounts: [], regions: ["us-east-1"] } }],
    ["an excluded caller that is not a principal ARN", { exclude: { principals: ["ci-bot"], paths: [] } }],
    ["an excluded path of everything", { exclude: { principals: [], paths: ["/"] } }],
    ["an excluded path that is not a prefix", { exclude: { principals: [], paths: ["/deploy"] } }],
    [
      "more than 10 excluded paths",
      { exclude: { principals: [], paths: Array.from({ length: 11 }, (_, i) => `/p${i}/`) } },
    ],
    ["a protected id that is not a unique id", { protect: [`arn:aws:iam::${ACCOUNT}:role/app`] }],
    ["the same protected id twice", { protect: ["AROAEXAMPLEPROTECT01", "AROAEXAMPLEPROTECT01"] }],
    [
      "more than 50 protected ids",
      { protect: Array.from({ length: 51 }, (_, i) => `AIDAEXAMPLEUSER${String(i).padStart(5, "0")}`) },
    ],
    ["an offspring template that may act on the caller", { origin: { mode: "listed", roles: [ROLE], users: [] } }],
    ["an origin of its own", { origin: { mode: "always" } }],
    ["a per-hour cap past its reach's ceiling", { caps: { per_hour: 61, per_activation: 10, live: 30 } }],
    ["no activation an hour", { caps: { per_hour: 0, per_activation: 10, live: 30 } }],
    ["more targets an activation than any template", { caps: { per_hour: 30, per_activation: 26, live: 30 } }],
    ["more live acts than the hard limit", { caps: { per_hour: 30, per_activation: 10, live: 101 } }],
    ["a cap of its own", { caps: { per_hour: 30, per_activation: 10, live: 30, per_day: 10 } }],
    ["a box past a day", { box_s: 86_401 }],
    ["a box under a minute", { box_s: 59 }],
    ["an undo of its own", { undo: "never" }],
    ["a class that is not one", { class: "urgent" }],
    ["a predicate", { where: { all: [] } }],
    ["a name", { name: "night-watch" }],
  ])("refuses %s", (_, over) => {
    expect(readManagedOrder(managedBody(), DRAFTED)).not.toBeNull();
    expect(readManagedOrder(managedBody(over), DRAFTED)).toBeNull();
  });

  it.each<[string, Record<string, Json>]>([
    ["less than 24 hours of rehearsal", { rehearse_until: "2026-10-10T23:59:59Z" }],
    ["acting at once", { rehearse_until: "2026-10-10T00:00:00Z" }],
    ["the standard class", { class: "standard" }],
    ["more than 6 activations an hour", { caps: { per_hour: 7, per_activation: 3, live: 6 } }],
    ["a listed origin naming nobody", { origin: { mode: "listed", roles: [], users: [] } }],
    ["a listed role without its id", { origin: { mode: "listed", roles: [{ arn: ROLE.arn }], users: [] } }],
  ])("refuses, for a template that can act on an existing caller, %s", (_, over) => {
    expect(readManagedOrder(callerBody(), DRAFTED)).not.toBeNull();
    expect(readManagedOrder(callerBody(over), DRAFTED)).toBeNull();
  });

  it("never lets a caller order skip the 24-hour rehearsal, the critical class or the hourly bound", () => {
    // A seeded walk over bodies a signer could send: every template id, class, cap, rehearsal and start. Whatever reads
    // as a caller order holds every bound of its reach, and an offspring order is never caller-listed.
    let seed = 0x5eed;
    const rnd = (n: number): number => {
      seed = (seed * 1_103_515_245 + 12_345) % 2 ** 31;
      return seed % n;
    };
    const ids = ["T1-fresh-key", "T2-fresh-identity", "T3-escalation", "T4-console-door", "T6-trail-tamper", "T9-x"];
    const at = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    const pick = <T>(xs: readonly T[]): T => xs[rnd(xs.length)] as T;
    let read = 0;
    for (let i = 0; i < 4000; i++) {
      const nb = DRAFTED + (rnd(3) - 1) * 3_600_000;
      const ru = nb + pick([0, 1, 3_600, 86_399, 86_400, 172_800]) * 1000;
      const body = managedBody({
        template: { id: pick(ids), version: 1 + rnd(3), sha256: "c".repeat(64), release: "0.3.0" },
        origin: rnd(2) === 0 ? { mode: "never" } : { mode: "listed", roles: [ROLE], users: [] },
        caps: { per_hour: pick([1, 6, 7, 30, 60, 61]), per_activation: 1 + rnd(25), live: 1 + rnd(100) },
        class: rnd(2) === 0 ? "standard" : "critical",
        not_before: at(nb),
        rehearse_until: at(ru),
        expires: at(nb + (1 + rnd(30)) * 86_400_000),
      });
      const o: ManagedOrder | null = readManagedOrder(body, DRAFTED);
      if (o === null) continue;
      read += 1;
      expect(o.not_before_ms).toBeGreaterThanOrEqual(DRAFTED);
      expect(o.expires_ms - o.not_before_ms).toBeLessThanOrEqual(NIGHT_WATCH_BOUNDS.max_life_s * 1000);
      expect(o.reach).toBe(MANAGED_OFFSPRING.includes(o.template.id) ? "offspring" : "caller");
      if (o.reach === "caller") {
        expect(o.rehearse_until_ms - o.not_before_ms).toBeGreaterThanOrEqual(86_400_000);
        expect([o.class, o.caps.per_hour <= 6]).toEqual(["critical", true]);
      } else {
        expect([o.origin.mode, o.caps.per_hour <= 60]).toEqual(["never", true]);
      }
    }
    expect(read).toBeGreaterThan(100);
  });
});

describe("issuing, reviewing and ending a managed order in the fold", () => {
  const fields = (L: Ledger, over: Record<string, Json> = {}, caller = false): Record<string, Json> => {
    // The test ledger drafts each record 50 seconds after its clock; the order starts a minute after it.
    const nb = new Date(L.t + MIN).toISOString().replace(/\.\d{3}Z$/, "Z");
    const ex = new Date(L.t + 20 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const ru = new Date(L.t + MIN + DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const base = { not_before: nb, rehearse_until: caller ? ru : nb, expires: ex, ...over };
    return caller ? callerBody(base) : managedBody(base);
  };

  it("keeps every lock of a first enrolment: one keeper waits the order's 1-hour lock, at class defend", () => {
    const { L, a, g } = founded();
    const issued = L.put("defend.order", K1, fields(L), { key: a });
    L.wait(30 * MIN);
    let s = run(L, g);
    expect(s.decisions.find((d) => d.body_sha256 === issued.body_sha256)).toMatchObject({
      cls: "defend",
      status: "locked",
    });
    expect(s.defend_orders).toEqual([]);
    L.wait(2 * HOUR);
    s = run(L, g);
    expect(s.defend_orders).toHaveLength(1);
    expect(s.defend_orders[0]?.order).toMatchObject({ subtype: "managed", reach: "offspring" });
    expect(ordersInForce(s, L.now()).map((o) => o.body_sha256)).toEqual([issued.body_sha256]);
  });

  it("needs the second keeper's approval with two keepers, and a veto refuses it", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), defend: DEFEND });
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
    const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    const spki = createHash("sha256").update(Buffer.from(b.spki, "base64url")).digest("hex");
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [spki] }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const unsigned = L.put("defend.order", K1, fields(L, {}, true), { key: a });
    const vetoed = L.put("defend.order", K1, fields(L, { box_s: 3600 }, true), { key: a });
    L.put("veto", K2, { ...Ledger.ref(vetoed), reason: "Not this week." }, { key: b, link: "anchor" });
    L.wait(3 * HOUR);
    const status = (p: Placed) => run(L, g).decisions.find((d) => d.body_sha256 === p.body_sha256)?.status;
    expect(status(unsigned)).toBe("pending");
    expect(status(vetoed)).toBe("vetoed");
    L.put("approve", K2, Ledger.ref(unsigned), { key: b });
    L.wait(2 * HOUR);
    const s = run(L, g);
    expect(s.defend_orders.map((o) => [o.body_sha256, o.order.subtype])).toEqual([[unsigned.body_sha256, "managed"]]);
  });

  it("refuses a managed order that starts before it was drafted, or that would skip its reach's rehearsal", () => {
    const { L, a, g } = founded();
    const early = new Date(L.t - HOUR).toISOString().replace(/\.\d{3}Z$/, "Z");
    const backdated = L.put("defend.order", K1, fields(L, { not_before: early, rehearse_until: early }), {
      key: a,
      refused: true,
    });
    const hasty = L.put("defend.order", K1, fields(L, { rehearse_until: fields(L).not_before as string }, true), {
      key: a,
      refused: true,
    });
    const s = run(L, g);
    const why = (p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
    expect([why(backdated), why(hasty)]).toEqual(["bad_body", "bad_body"]);
  });

  it("takes the signed review through defend.order_review, and ends at once through defend.order_end", () => {
    const { L, a, g } = founded();
    const issued = L.put("defend.order", K1, fields(L, {}, true), { key: a });
    L.wait(DAY + 2 * HOUR);
    const ref = { seq: issued.seq as number, body_sha256: issued.body_sha256 };
    L.put("defend.order_review", K1, { ref, report: { would_fire: 2, sha256: "f".repeat(64) } }, { key: a });
    let s = run(L, g);
    expect(s.defend_orders[0]?.reviews.map((r) => r.report)).toEqual([{ would_fire: 2, sha256: "f".repeat(64) }]);
    expect(ordersInForce(s, L.now())).toHaveLength(1);
    const end = L.put("defend.order_end", K1, { ref }, { key: a, link: "anchor" });
    s = run(L, g);
    expect(s.standdowns.find((x) => x.body_sha256 === end.body_sha256)).toMatchObject({ order: issued.body_sha256 });
    expect(ordersInForce(s, L.now())).toEqual([]);
  });
});

describe("the warrant a keeper signs for a managed order", () => {
  const sha = (t: string) => createHash("sha256").update(t).digest("hex");
  const c = warrantCases(sha).find((x) => x.name === "defend.order managed");
  if (c === undefined) throw new Error("no case");

  it("shows every bound the order signs, and its fixed undo", () => {
    const w = describeWarrant(c.text, c.facts);
    if (!w.ok) throw new Error(w.reason);
    const rows = Object.fromEntries(w.warrant.rows.map((r) => [r.label, r.value]));
    expect(rows).toMatchObject({
      "Kind of order": "Managed template",
      Template: "T3-escalation",
      "Template version": "1",
      "From release": "0.3.0-alpha.3",
      "Callers that never set it off": "arn:aws:iam::123456789012:role/ci-deploy",
      "Paths it never acts on": "/deploy/",
      "Also protected for this order": "AROAEXAMPLEPROTECT01",
      "Caller who made them": "If listed",
      "May act on role 1: id": "AROAEXAMPLEAPPROLE01",
      "Users it may act on": "None",
      "Most activations an hour": "6",
      "Most targets an activation": "3",
      "Most acts in force at once": "6",
      "Each act lasts (seconds)": "14400",
      Undo: "When its time is up, or by a signed undo",
    });
  });

  it("refuses a field the managed subtype does not sign", () => {
    const body = JSON.parse(c.text) as Record<string, Json>;
    expect(describeWarrant(canon({ ...body, window: { mode: "always" } }), c.facts)).toMatchObject({
      ok: false,
      reason: "unknown_field",
    });
  });
});
