import { describe, expect, it, vi } from "vitest";
import type { DefendClass } from "../authority/kernel/genesiscarry.js";
import { ACCT, createAccessKey, event, INSTANCE, role, user, uuid } from "../rules/clauses/__fixtures__/trail.js";
import { K1 } from "../testing/defend-authority.js";
import { VerifierWorld } from "../testing/verifier-world.js";
import { verifierWake } from "./main.js";
import { envelope } from "./standing/__fixtures__/night.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The order queues on a day no order judges: the rules route from the moment the Defend stack makes them, whether or
// not an order exists, and the stall alarm pages when either queue's oldest event passes fifteen minutes. So every
// sweep reads both queues: while the fold says no order can judge (none signed or in force, Defend paused or not
// enabled), each event is deleted unjudged; while the fold is not healthy, nothing is read and the queues age, so a
// verifier that truly is not sweeping still pages.

const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const ROOT_KINDS = new Set(["standing_fired", "held_firing", "rehearsal_match"]);

/** `n` instance-role writes (the wide lane's pattern) and `n` key mints (the named lane's), stamped a minute ago. */
function routed(w: VerifierWorld, n = 1): void {
  const t = iso(w.at - 60_000);
  for (let i = 0; i < n; i++) routedOne(w, t);
}

function routedOne(w: VerifierWorld, t: string): void {
  const wide = event({
    userIdentity: role("app-node", INSTANCE),
    eventSource: "s3.amazonaws.com",
    eventName: "PutObject",
    readOnly: false,
    eventTime: t,
    eventID: uuid(),
  });
  const named = createAccessKey(user("eve", "ASIAEXAMPLE000000009"), "svcbravo", { eventTime: t, eventID: uuid() });
  w.send(w.env.WD_ORDER_WIDE_QUEUE as string, envelope(wide));
  w.send(w.env.WD_ORDER_QUEUE as string, envelope(named));
}

/** Places the authority records `write` puts into the world's authority bucket, at their own times. */
function publish(w: VerifierWorld, write: () => unknown): void {
  const from = w.L.hub.length;
  write();
  for (const v of w.L.hub.slice(from)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}

/**
 * An estate with a night watch order in force on the hub account, past its rehearsal and reviewed, at 02:00 UTC; Defend
 * carries the identity class unless `classes` says otherwise.
 */
function liveOrderEstate(classes?: readonly DefendClass[]): VerifierWorld {
  const w = new VerifierWorld({ witness: false, ...(classes === undefined ? {} : { classes }) });
  let order: { seq: number | null; body_sha256: string } = { seq: null, body_sha256: "" };
  publish(w, () => {
    order = w.L.put(
      "defend.order",
      K1,
      {
        subtype: "night_watch",
        name: "night-watch",
        window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" },
        scope: { accounts: [ACCT], regions: ["us-east-1"] },
        may_contain: { roles: [], users: [] },
        automation: [],
        max_per_night: 3,
        max_targets: 10,
        class: "standard",
        not_before: iso(w.L.t),
        rehearse_until: iso(w.L.t + 7 * DAY),
        expires: iso(w.L.t + 20 * DAY),
      },
      { key: w.key },
    );
  });
  w.L.wait(8 * DAY);
  publish(w, () =>
    w.L.put(
      "defend.order_review",
      K1,
      {
        ref: { seq: order.seq ?? 0, body_sha256: order.body_sha256 },
        report: { would_fire: 0, sha256: "c".repeat(64) },
      },
      { key: w.key },
    ),
  );
  const night = Math.ceil((w.L.t + 2 * DAY) / DAY) * DAY + 2 * 3_600_000;
  w.L.wait(night - w.L.t);
  w.at = night;
  return w;
}

const left = (w: VerifierWorld) => [
  w.onQueue(w.env.WD_ORDER_QUEUE as string),
  w.onQueue(w.env.WD_ORDER_WIDE_QUEUE as string),
];

function ledgerKinds(w: VerifierWorld): string[] {
  return w.state.objects
    .filter((o) => o.kind === "version" && /\/defend\/ledger\/\d{12}\.json$/.test(o.key))
    .map((o) => String((JSON.parse(o.body.toString("utf8")) as { kind?: unknown }).kind));
}

describe("the order queues are drained whether or not an order judges them", () => {
  it("empties both lanes on a healthy install with no order signed, and judges, writes and pages nothing", async () => {
    const w = new VerifierWorld();
    routed(w);
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(left(w)).toEqual([0, 0]);
    // Deleted unread: counted as events no order judges, never as refused deliveries.
    const drained = w.lines.find((l) => l.includes('"defend.standing.drained"'));
    expect(drained).toContain('"received":2');
    expect(drained).toContain('"ignored":2');
    expect(drained).toContain('"refused":{}');
    expect(ledgerKinds(w).filter((k) => ROOT_KINDS.has(k))).toEqual([]);
    expect(w.published.filter((p) => p.subject.startsWith("Warden night watch"))).toEqual([]);
    expect(w.ticks()[0]).toMatchObject({ healthy: true });
  });

  it("empties both lanes while Defend is paused: an event from the pause is never judged after it", async () => {
    // The control: the same order in force, not paused, keeps both events for the intake to rewitness.
    const live = liveOrderEstate();
    routed(live);
    await verifierWake(live.wiring());
    expect(left(live)).toEqual([1, 1]);

    const w = liveOrderEstate();
    publish(w, () => w.L.put("defend.pause", K1, { reason: "Hold." }, { key: w.key, link: "anchor" }));
    w.at = w.L.t + 60_000;
    routed(w);
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(left(w)).toEqual([0, 0]);
    expect(ledgerKinds(w).filter((k) => ROOT_KINDS.has(k))).toEqual([]);
  });

  it("empties both lanes past the judging cap in one sweep while no order is in force", async () => {
    // More than MAX_MESSAGES_PER_SWEEP (200), as an estate with many managed instances routes in a minute.
    const w = new VerifierWorld();
    routed(w, 130);
    expect(left(w)).toEqual([130, 130]);
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(left(w)).toEqual([0, 0]);
    const drained = w.lines.find((l) => l.includes('"defend.standing.drained"'));
    expect(drained).toContain('"received":260');
    expect(drained).toContain('"ignored":260');
    expect(w.ticks()[0]).toMatchObject({ healthy: true });
  });

  it("empties both lanes while Defend is disabled, judging nothing", async () => {
    const w = new VerifierWorld({ witness: false });
    publish(w, () => w.L.put("defend.disable", K1, {}, { key: w.key }));
    w.L.wait(2 * DAY);
    w.at = w.L.t + 60_000;
    routed(w);
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(left(w)).toEqual([0, 0]);
    expect(w.lines.find((l) => l.includes('"defend.standing.drained"'))).toContain('"ignored":2');
    expect(ledgerKinds(w).filter((k) => ROOT_KINDS.has(k))).toEqual([]);
  });

  it("empties both lanes while the identity class is off, though an order is signed and in force", async () => {
    // The control is the paused case's: the same order with the identity class on keeps both events.
    const w = liveOrderEstate(["contain"]);
    routed(w);
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(left(w)).toEqual([0, 0]);
    expect(w.lines.find((l) => l.includes('"defend.standing.drained"'))).toContain('"ignored":2');
    expect(ledgerKinds(w).filter((k) => ROOT_KINDS.has(k))).toEqual([]);
  });

  it("reads nothing while the fold is not the pinned genesis's: both lanes keep their events and age", async () => {
    const w = new VerifierWorld();
    routed(w);
    const env = { ...w.env, WD_GENESIS_SHA256: "0".repeat(64) };
    const r = await verifierWake({ ...w.wiring(), env: () => env });
    expect("outcomes" in r.result && r.result.outcomes.fold).toBe("failed");
    expect(left(w)).toEqual([1, 1]);
  });

  it("reads nothing while a Defend prefix is tampered with: both lanes keep their events and age", async () => {
    const w = new VerifierWorld();
    w.state.put("wardensec/a2b3c4d5/defend/holds/aa.json", "{}");
    w.state.put("wardensec/a2b3c4d5/defend/holds/aa.json", "{}", { deleteMarker: true });
    routed(w);
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.tamper).toBe("failed");
    expect(left(w)).toEqual([1, 1]);
  });
});
