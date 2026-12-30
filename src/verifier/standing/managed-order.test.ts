import { describe, expect, it, vi } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import {
  MANAGED_BOUNDS,
  MANAGED_OFFSPRING,
  type ManagedOrder,
  readManagedOrder,
} from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { TEMPLATE_LIMITS } from "../../standing/template-reader.js";
import { ACCOUNT, DAY, HOUR, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { defendAuthority, ordersInForce } from "../authority.js";
import { DEFEND_HARD_LIMITS } from "../judge/limits.js";
import { EMPTY_STATE, type LedgerState } from "../ledger.js";
import { nightScope } from "../main.js";
import { newFacts } from "../steps.js";
import { rehearsalEnd, rehearsing } from "./night-watch.js";
import { TEMPLATE_REGISTRY } from "./templates.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The kernel reads a managed order's reach from its template id and bounds it by that reach; the verifier's templates
// say the same thing in their own data. These tests hold the two readings equal, and hold the verifier's rehearsal
// and step 9's dispatch to the subtype each order is.

const at = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const DRAFTED = Date.parse("2026-10-10T00:00:00Z");

function managed(id: string, over: Record<string, Json> = {}): ManagedOrder {
  const caller = !MANAGED_OFFSPRING.includes(id);
  const o = readManagedOrder(
    {
      subtype: "managed",
      template: { id, version: 1, sha256: "c".repeat(64), release: "0.3.0-alpha.3" },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "never" },
      caps: { per_hour: 6, per_activation: 3, live: 6 },
      class: caller ? "critical" : "standard",
      box_s: 3600,
      undo: "box_end",
      not_before: at(DRAFTED),
      rehearse_until: at(DRAFTED + (caller ? DAY : 0)),
      expires: at(DRAFTED + 20 * DAY),
      ...over,
    },
    DRAFTED,
  );
  if (o === null) throw new Error("the body does not read");
  return o;
}

describe("the kernel's reading of a template's reach, against the templates the release bundles", () => {
  const read = TEMPLATE_REGISTRY.flatMap((e) => (e.ok ? [e.template] : []));

  it("lists as offspring-only exactly the bundled templates that reach no existing caller", () => {
    expect(read.length).toBe(TEMPLATE_REGISTRY.length);
    expect(read.filter((t) => t.reach === "offspring").map((t) => t.id)).toEqual([...MANAGED_OFFSPRING]);
    for (const t of read) expect(managed(t.id).reach).toBe(t.reach);
  });

  it("holds each reach to the template's own rehearsal and class, and the hard limits' hourly rows", () => {
    for (const t of read) {
      const r = MANAGED_BOUNDS.reach[t.reach];
      expect([t.id, r.rehearsal_min_s, r.critical]).toEqual([
        t.id,
        t.ceilings.rehearsal_min_s,
        t.ceilings.class_min === "critical",
      ]);
      expect(t.ceilings.per_activation).toBeLessThanOrEqual(MANAGED_BOUNDS.per_activation);
      expect(t.ceilings.live).toBeLessThanOrEqual(MANAGED_BOUNDS.live);
      expect(t.ceilings.box_s).toBeLessThanOrEqual(MANAGED_BOUNDS.box_s.max);
      expect(t.ceilings.box_s).toBeGreaterThanOrEqual(MANAGED_BOUNDS.box_s.min);
      expect(t.ceilings.per_hour).toBeLessThanOrEqual(r.per_hour);
      expect(r.listed).toBe(t.bind.origin_max === "listed" || t.reach === "caller");
    }
    const caps = DEFEND_HARD_LIMITS.caps;
    expect(MANAGED_BOUNDS.reach.offspring.per_hour).toBe(caps.template_offspring_firings_per_hour.ceiling);
    expect(MANAGED_BOUNDS.reach.caller.per_hour).toBe(caps.template_caller_firings_per_hour.ceiling);
    expect(MANAGED_BOUNDS.live).toBe(caps.order_live_items_per_account.ceiling);
    expect(MANAGED_BOUNDS.per_activation).toBe(TEMPLATE_LIMITS.per_activation);
    expect(MANAGED_BOUNDS.reach.caller.rehearsal_min_s).toBe(TEMPLATE_LIMITS.caller_rehearsal_min_s);
  });
});

describe("a managed order's rehearsal, as the verifier and the console read it", () => {
  it("never rehearses an offspring order signed to act at once, review or none", () => {
    const o = managed("T1-fresh-key");
    expect(rehearsalEnd(o, DRAFTED + 2 * HOUR)).toBe(DRAFTED);
    expect(rehearsing(o, DRAFTED + 2 * HOUR, null, DRAFTED + 2 * HOUR)).toBe(false);
  });

  it("counts a rehearsal from signing, and keeps it until a review signed after its end", () => {
    const o = managed("T3-escalation");
    const effective = DRAFTED + DAY;
    // The rehearsal ran during the lock: it ends at rehearse_until, not 7 days after taking effect.
    expect(rehearsalEnd(o, effective)).toBe(DRAFTED + DAY);
    expect(rehearsing(o, effective, null, DRAFTED + 2 * DAY)).toBe(true);
    expect(rehearsing(o, effective, DRAFTED + DAY - MIN, DRAFTED + 2 * DAY)).toBe(true);
    expect(rehearsing(o, effective, DRAFTED + DAY + MIN, DRAFTED + DAY + 2 * MIN)).toBe(false);
    // An offspring order the keeper chose to rehearse needs its review too.
    const counted = managed("T2-fresh-identity", { rehearse_until: at(DRAFTED + HOUR) });
    expect(rehearsing(counted, DRAFTED + HOUR, null, DRAFTED + DAY)).toBe(true);
    expect(rehearsing(counted, DRAFTED + HOUR, DRAFTED + 2 * HOUR, DRAFTED + DAY)).toBe(false);
  });
});

/** One keeper, Defend on with the identity class, a night watch and a managed order in force (two days on). */
function twoOrders() {
  const K1 = keeperId(1);
  const L = new Ledger();
  const a = newKey(K1);
  const defend: Json = {
    classes: ["identity"],
    scope: { accounts: [ACCOUNT], clusters: [] },
    hold: [{ account_id: ACCOUNT, mode: "account" }],
    release_keyset_sha256: "9".repeat(64),
    settings: {},
  };
  const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), defend });
  const night = L.put(
    "defend.order",
    K1,
    {
      subtype: "night_watch",
      name: "night-watch",
      window: { mode: "always" },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
      may_contain: { roles: [], users: [] },
      automation: [],
      max_per_night: 3,
      max_targets: 10,
      class: "standard",
      not_before: at(L.t),
      rehearse_until: at(L.t + 7 * DAY),
      expires: at(L.t + 20 * DAY),
    },
    { key: a },
  );
  const start = at(L.t + MIN);
  const order = L.put(
    "defend.order",
    K1,
    {
      subtype: "managed",
      template: { id: "T1-fresh-key", version: 1, sha256: "c".repeat(64), release: "0.3.0-alpha.3" },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "never" },
      caps: { per_hour: 30, per_activation: 10, live: 30 },
      class: "standard",
      box_s: 3600,
      undo: "box_end",
      not_before: start,
      rehearse_until: start,
      expires: at(L.t + 20 * DAY),
    },
    { key: a },
  );
  L.wait(2 * DAY);
  const foldAt = (now = L.now()) => {
    const base = L.input();
    return fold(
      L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
      now,
    );
  };
  const scopeAt = (now = L.now(), ledger: LedgerState | null = null, firing = true) => {
    const state = foldAt(now);
    const authority = defendAuthority({
      fold: state,
      lkg: null,
      anchor: null,
      kernel_sha256: "0".repeat(64),
      defend_marks: new Map(),
      now,
    });
    return { state, scope: nightScope({ ...newFacts(), served: state, authority, ledger }, now.late, null, firing) };
  };
  return { L, a, K1, night, order, scopeAt };
}

describe("step 9, beside a managed order in force", () => {
  it("is handed both orders, each with the subtype step.ts dispatches its evaluator on", () => {
    const { L, night, order, scopeAt } = twoOrders();
    const { state, scope } = scopeAt();
    expect(ordersInForce(state, L.now()).map((o) => o.body_sha256)).toEqual([night.body_sha256, order.body_sha256]);
    expect(scope?.orders.map((o) => [o.order_hash, o.order.subtype])).toEqual([
      [night.body_sha256, "night_watch"],
      [order.body_sha256, "managed"],
    ]);
  });

  it("is handed no order while the pause the verifier recorded after a wrong write stands", () => {
    const { L, scopeAt } = twoOrders();
    expect(scopeAt(L.now(), EMPTY_STATE).scope?.orders).toHaveLength(2);
    const paused = scopeAt(L.now(), { ...EMPTY_STATE, paused: { by: "deviation" } });
    expect(paused.scope?.orders).toEqual([]);
    // What an order already did is still put back and finished under it.
    expect(scopeAt(L.now(), { ...EMPTY_STATE, paused: { by: "deviation" } }, false).scope?.orders).toHaveLength(2);
    // Nothing a keeper signed says so: the pause is the ledger's alone.
    expect(ordersInForce(paused.state, L.now())).toHaveLength(2);
  });

  // The uninstall card asks for no defend.disable: once the signed removal is in force for the running release, no
  // standing order fires before Defend's stacks are deleted. The orders stay signed; they fire again if it runs out.
  it("is handed no order while a signed removal is in force for the running release", () => {
    const { L, a, K1, night, order, scopeAt } = twoOrders();
    const release = scopeAt().state.trust?.adopted?.release_sha256 as string;
    L.put(
      "install.decommission",
      K1,
      { release_sha256: release, reason: "retire", not_before: at(L.t), expires: at(L.t + 10 * DAY) },
      { key: a },
    );
    // Waiting its 1-hour solo lock: the orders still fire.
    expect(scopeAt(L.now(HOUR - 10 * MIN)).scope?.orders).toHaveLength(2);
    const inForce = scopeAt(L.now(2 * DAY));
    expect(inForce.state.install_records.decommissions.map((d) => d.status)).toEqual(["in_force"]);
    expect(ordersInForce(inForce.state, L.now(2 * DAY)).map((o) => o.body_sha256)).toEqual([
      night.body_sha256,
      order.body_sha256,
    ]);
    expect(inForce.scope?.orders).toEqual([]);
    // Expiry closes deletion authority. The installation remains held.
    expect(scopeAt(L.now(6 * DAY + 2 * HOUR)).scope?.orders).toEqual([]);
  });
});
