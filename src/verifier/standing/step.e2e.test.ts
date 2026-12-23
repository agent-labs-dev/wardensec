import { describe, expect, it, vi } from "vitest";
import { createAccessKey, event, OTHER_ACCT, type Raw, user, uuid } from "../../rules/clauses/__fixtures__/trail.js";
import { K1 } from "../../testing/defend-authority.js";
import { VerifierWorld } from "../../testing/verifier-world.js";
import { verifierWake } from "../main.js";
import { installationParams, scan } from "./__fixtures__/inventory.js";
import { envelope } from "./__fixtures__/night.js";
import { REWITNESS_WAIT_MS } from "./step.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// ((1)): the verifier's step 9 over its production composition. The intake function indexes the estate's events and
// keeps the mints' bodies; the act function's sweep drains the order queue, rewitnesses the trigger over that index,
// and judges it under the night watch order the keepers signed. Every port is the verifier's own, over the world's
// buckets, queues and IAM.

const DAY = 86_400_000;
const NIGHT = Date.parse("2026-10-09T02:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** An estate whose second account is in Defend scope, with a rehearsing night watch order over it in force. */
function nightEstate(): VerifierWorld {
  // No Witness: the verifier reads no checkpoint, so a solo order could not mature in its fold otherwise.
  const w = new VerifierWorld({ params: installationParams, held: "account", witness: false });
  const before = w.L.hub.length;
  w.L.put(
    "defend.order",
    K1,
    {
      subtype: "night_watch",
      name: "night-watch",
      window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" },
      scope: { accounts: [OTHER_ACCT], regions: ["us-east-1"] },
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
  for (const v of w.L.hub.slice(before)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
  w.L.wait(NIGHT - w.L.t);
  scan(w, NIGHT);
  return w;
}

const eve = user("eve", "AKIAEXAMPLE000000009", OTHER_ACCT);
const at = (s: number) => iso(NIGHT + s * 1000);

function createUser(name: string, s: number): Raw {
  return event({
    userIdentity: eve,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: at(s),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
    requestParameters: { userName: name },
    responseElements: {
      user: {
        arn: `arn:aws:iam::${OTHER_ACCT}:user/${name}`,
        userId: `AIDAEXAMPLE${name.toUpperCase().padEnd(10, "0").slice(0, 10)}`,
        userName: name,
        path: "/",
        createDate: "Oct 9, 2026 2:00:00 AM",
      },
    },
  });
}

/** Two users and a key on the second, in two minutes: LR-04's mint fan-out, the key the named lane's trigger. */
function fanout(): { users: Raw[]; trigger: Raw } {
  const users = [createUser("svcalpha", 0), createUser("svcbravo", 60)];
  const trigger = createAccessKey(eve, "svcbravo", {
    eventTime: at(120),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
  });
  return { users, trigger };
}

function ledgerEntries(w: VerifierWorld): Record<string, unknown>[] {
  return w.state.objects
    .filter((o) => o.kind === "version" && /\/defend\/ledger\/\d{12}\.json$/.test(o.key))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Record<string, unknown>);
}

describe("the verifier's standing-orders step on its entry", () => {
  it("drains a fan-out at night to night watch with its offspring, under the rehearsing order", async () => {
    const w = nightEstate();
    const { users, trigger } = fanout();
    w.at = NIGHT + 150_000;
    for (const r of [...users, trigger]) w.send(w.env.WD_INTAKE_QUEUE as string, envelope(r));
    await w.intake();
    expect(w.onQueue(w.env.WD_INTAKE_QUEUE as string)).toBe(0);

    w.at = NIGHT + 180_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    const r = await verifierWake(w.wiring());
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);

    const matches = ledgerEntries(w).filter((e) => e.kind === "rehearsal_match");
    const ids = matches.map((e) => (e.event as { event_id: string }).event_id).sort();
    // The three mints are the offspring (the trigger's key and both users), and the caller is the origin: four
    // entries, each naming its own creation event, the origin the trigger's.
    expect(ids).toEqual(
      [String(users[0]?.eventID), String(users[1]?.eventID), String(trigger.eventID), String(trigger.eventID)].sort(),
    );
    expect(matches.every((e) => typeof e.order === "string" && e.delivery === "eventbridge")).toBe(true);
    // The creator's baselines cover no 30 days yet, and its key is long-term (a program): every target would hold.
    expect(new Set(matches.map((e) => e.hold))).toEqual(new Set(["creator_unknown", "origin"]));
    expect(ledgerEntries(w).some((e) => e.kind === "standing_fired")).toBe(false);
    // IAM's own last-use read went through the act role's observe session, bound to the minted key's user.
    const observe = w.assumes.filter((a) => a.roleSessionName.startsWith("wd-o-night-"));
    expect(observe.map((a) => Object.fromEntries((a.tags ?? []).map((t) => [t.key, t.value]))["wd-target"])).toEqual([
      "svcbravo",
    ]);
  });

  it("holds a trigger the index cannot rewitness, then judges it once the index has it", async () => {
    const w = nightEstate();
    const { users, trigger } = fanout();
    w.at = NIGHT + 180_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    const first = await verifierWake(w.wiring());
    expect("outcomes" in first.result && first.result.outcomes.standing_orders).toBe("ok");
    // Kept, untouched, and nothing written: the intake has not indexed it yet.
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(1);
    expect(ledgerEntries(w).filter((e) => e.kind === "rehearsal_match")).toEqual([]);

    for (const r of [...users, trigger]) w.send(w.env.WD_INTAKE_QUEUE as string, envelope(r));
    await w.intake();
    w.redeliver();
    w.at = NIGHT + 240_000;
    await verifierWake(w.wiring());
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(ledgerEntries(w).filter((e) => e.kind === "rehearsal_match")).toHaveLength(4);
  });

  it("stops waiting for the witness well inside the creation bound, and judges the trigger on what is proved", async () => {
    const w = nightEstate();
    const { trigger } = fanout();
    // Past the wait, inside the 15-minute bound: judged now, so a lagging index never makes a trigger go stale unjudged.
    w.at = NIGHT + 120_000 + REWITNESS_WAIT_MS + 60_000;
    expect(w.at - (NIGHT + 120_000)).toBeLessThan(15 * 60_000);
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    await verifierWake(w.wiring());
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(ledgerEntries(w).filter((e) => e.kind === "rehearsal_match").length).toBeGreaterThan(0);
  });

  it("judges an unwitnessed trigger past the creation bound on what is proved, and lets it go", async () => {
    const w = nightEstate();
    const { trigger } = fanout();
    w.at = NIGHT + 120_000 + 15 * 60_000 + 60_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    await verifierWake(w.wiring());
    // Older than night watch's bound: stale, ignored, deleted; nothing recorded.
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(ledgerEntries(w).filter((e) => e.kind === "rehearsal_match")).toEqual([]);
  });
});
