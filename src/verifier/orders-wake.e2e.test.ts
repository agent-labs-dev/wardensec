import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import type { ReceiveOptions } from "../awslite/svc/sqs.js";
import { createAccessKey, event, OTHER_ACCT, type Raw, user, uuid } from "../rules/clauses/__fixtures__/trail.js";
import { K1 } from "../testing/defend-authority.js";
import { INSTALL_ID, VerifierWorld } from "../testing/verifier-world.js";
import { DENY_ALL_DOCUMENT } from "./actions/held-docs.js";
import { ORDERS_HIDDEN_S, ORDERS_POLL_MS, type VerifierWiring, verifierWake } from "./main.js";
import { installationParams, scan } from "./standing/__fixtures__/inventory.js";
import { envelope } from "./standing/__fixtures__/night.js";
import { REWAIT_EVERY_MS, REWAIT_FOR_MS } from "./standing/step.js";
import { STEP_IDS, SWEEP_TIMEOUT_MS } from "./sweep.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The orders function (index.orders, U7): the order rule wakes it beside its queue, so a standing order's firing is
// judged and acted on within seconds of its event reaching the hub, not at the next one-minute sweep. It runs baked,
// fold, tamper and step 9 only, over the named order queue, writes no tick, and reads nothing while no order is in
// force. A trigger the index does not hold yet is judged again every two seconds for up to thirty. Each batch it takes
// is judged on a ledger opened after the batch arrived, so the sweep writing meanwhile never stops it.

const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const ROOT = `wardensec/${INSTALL_ID}/`;
const eve = user("eve", "ASIAEXAMPLE000000009", OTHER_ACCT);

function publish(w: VerifierWorld, from: number): void {
  for (const v of w.L.hub.slice(from)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}

/** A night watch order in force on the second account, rehearsed and reviewed; `live` false signs none. */
function estate(live = true): { w: VerifierWorld; night: number } {
  const w = new VerifierWorld({ params: installationParams, held: "account", witness: false });
  if (live) {
    let from = w.L.hub.length;
    const order = w.L.put(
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
    publish(w, from);
    w.L.wait(8 * DAY);
    from = w.L.hub.length;
    w.L.put(
      "defend.order_review",
      K1,
      {
        ref: { seq: order.seq ?? 0, body_sha256: order.body_sha256 },
        report: { would_fire: 0, sha256: "c".repeat(64) },
      },
      { key: w.key },
    );
    publish(w, from);
  }
  const night = Math.ceil((w.L.t + 2 * DAY) / DAY) * DAY + 2 * 3_600_000;
  w.L.wait(night - w.L.t);
  scan(w, night);
  w.fake.addPolicy(
    `arn:aws:iam::${OTHER_ACCT}:policy/wardensec/Wardensec-Defend-DenyAll`,
    JSON.stringify(DENY_ALL_DOCUMENT),
  );
  return { w, night };
}

function createUser(name: string, t: number, id: string): Raw {
  return event({
    userIdentity: eve,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: iso(t),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
    requestParameters: { userName: name },
    responseElements: {
      user: {
        arn: `arn:aws:iam::${OTHER_ACCT}:user/${name}`,
        userId: id,
        userName: name,
        path: "/",
        createDate: "Oct 9, 2026 2:00:00 AM",
      },
    },
  });
}

/** Two users and a key on the second, two minutes from `t`: LR-04's mint fan-out, made in the member account. */
function fanout(w: VerifierWorld, t: number, names: readonly [string, string], key: string) {
  const alpha = w.fake.addUser(names[0]);
  const bravo = w.fake.addUser(names[1], { keys: { [key]: "Active" } });
  const users = [createUser(alpha.name, t, alpha.id), createUser(bravo.name, t + 60_000, bravo.id)];
  const trigger = createAccessKey(eve, names[1], {
    eventTime: iso(t + 120_000),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
    responseElements: {
      accessKey: { accessKeyId: key, status: "Active", userName: names[1], createDate: "Oct 20, 2026 2:00:00 AM" },
    },
  });
  return { records: [...users, trigger], trigger };
}

/** The intake indexes the records, and the scanner's lane object holds them (the live use check reads both). */
async function indexed(w: VerifierWorld, records: readonly Raw[]): Promise<void> {
  for (const r of records) w.send(w.env.WD_INTAKE_QUEUE as string, envelope(r));
  await w.intake();
  const d = new Date(w.at).toISOString();
  const stamp = `${d.slice(0, 4)}${d.slice(5, 7)}${d.slice(8, 10)}T${d.slice(11, 13)}${d.slice(14, 16)}${d.slice(17, 19)}Z`;
  const key = `${ROOT}events/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/${stamp}-0a0b0c0d-${records.length}.ndjson.gz`;
  const text = records.map((r) => `${JSON.stringify({ event: JSON.parse(envelope(r)) })}\n`).join("");
  Object.assign(w.state.put(key, "", { checksum: null }), { body: gzipSync(Buffer.from(text, "utf8")) });
}

type Entry = Record<string, unknown>;
function ledger(w: VerifierWorld): Entry[] {
  return w.state.objects
    .filter((o) => o.kind === "version" && /\/defend\/ledger\/\d{12}\.json$/.test(o.key))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Entry);
}
/** The `standing_fired` entries whose firing names `trigger` as its trigger. */
const firedFor = (w: VerifierWorld, trigger: Raw) =>
  ledger(w).filter((e) => e.kind === "standing_fired" && JSON.stringify(e.firing).includes(String(trigger.eventID)));

/** The orders function's wiring over the world, with every receive it makes recorded (and `before` run first). */
function ordersWiring(
  w: VerifierWorld,
  o: { readonly before?: (n: number) => Promise<void>; readonly sleep?: (ms: number) => Promise<void> } = {},
) {
  const receives: { url: string; o: ReceiveOptions | undefined }[] = [];
  const base = w.wiring();
  const wiring: VerifierWiring = {
    ...base,
    orders: true,
    ...(o.sleep === undefined ? {} : { sleep: o.sleep }),
    aws: (env, raw) => {
      const a = base.aws(env, raw);
      return {
        ...a,
        sqs: {
          ...a.sqs,
          receiveMessage: async (url: string, ro?: ReceiveOptions) => {
            receives.push({ url, o: ro });
            await o.before?.(receives.length);
            return a.sqs.receiveMessage(url, ro);
          },
        },
      };
    },
  };
  return { wiring, receives };
}

describe("the orders function judges a standing order's event at once (U7)", () => {
  it.each(["eks", "ecs"] as const)("fires a signed IAM order inline on %s with no cluster reader", async (hosting) => {
    const { w, night } = estate();
    const { records, trigger } = fanout(w, night, ["svcalpha", "svcbravo"], "AKIAEXAMPLE000000077");
    w.at = night + 150_000;
    await indexed(w, records);
    w.at = night + 160_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    // An event of the wide lane is the sweep's: the orders function never reads that queue.
    w.send(w.env.WD_ORDER_WIDE_QUEUE as string, envelope(trigger));
    const { wiring, receives } = ordersWiring(w);
    const r = await verifierWake({ ...wiring, env: () => ({ ...w.env, WD_HOSTING: hosting }) });
    if (!("outcomes" in r.result)) throw new Error("refused");
    expect(r.tick).toBe("none");
    expect(w.ticks()).toEqual([]);
    const ran = ["baked", "fold", "tamper", "standing_orders"];
    for (const id of STEP_IDS) expect(r.result.outcomes[id], id).toBe(ran.includes(id) ? "ok" : "unbuilt");
    expect(firedFor(w, trigger)).toHaveLength(3);
    expect(w.fake.users.get("svcbravo")?.keys.get("AKIAEXAMPLE000000077")).toBe("Inactive");
    expect(w.published.filter((p) => p.message.includes("read back that the target was frozen"))).toHaveLength(3);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(w.onQueue(w.env.WD_ORDER_WIDE_QUEUE as string)).toBe(1);
    expect(new Set(receives.map((x) => x.url)).size).toBe(1);
    // Every message it takes stays hidden for its whole timeout, so no sweep judges one beside it.
    for (const x of receives) expect(x.o?.visibilityTimeout).toBe(ORDERS_HIDDEN_S);
    expect(ORDERS_HIDDEN_S * 1_000).toBe(SWEEP_TIMEOUT_MS);
  });

  it("long polls an empty queue in calls of at most 8 s until its poll ends, then exits", async () => {
    const { w, night } = estate();
    w.at = night;
    const { wiring, receives } = ordersWiring(w);
    const r = await verifierWake(wiring);
    if (!("outcomes" in r.result)) throw new Error("refused");
    expect(r.result.outcomes.standing_orders).toBe("ok");
    // The world's clock stands still: the poll is counted, never timed, so a quiet queue cannot keep it spinning.
    expect(receives).toHaveLength(Math.ceil(ORDERS_POLL_MS / 8_000));
    for (const x of receives) {
      expect(x.o?.waitTimeSeconds).toBe(8);
      expect(x.o?.maxNumberOfMessages).toBe(10);
    }
    expect(ORDERS_POLL_MS).toBeLessThan(60_000);
  });

  it("reads nothing while no order is in force, and leaves the event for the sweep to delete", async () => {
    const { w, night } = estate(false);
    w.at = night;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(createAccessKey(eve, "svcbravo", { eventTime: iso(night) })));
    const { wiring, receives } = ordersWiring(w);
    await verifierWake(wiring);
    expect(receives).toEqual([]);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(1);
    expect(ledger(w).filter((e) => e.kind === "standing_fired" || e.kind === "held_firing")).toEqual([]);
  });

  it("judges a trigger again every two seconds until the intake indexes it, where the sweep keeps it waiting", async () => {
    // Control: the sweep keeps a trigger the index does not hold yet, and it comes back after the visibility timeout.
    const control = estate();
    const c = fanout(control.w, control.night, ["svcalpha", "svcbravo"], "AKIAEXAMPLE000000077");
    control.w.at = control.night + 150_000;
    control.w.send(control.w.env.WD_ORDER_QUEUE as string, envelope(c.trigger));
    await verifierWake(control.w.wiring());
    expect(firedFor(control.w, c.trigger)).toEqual([]);
    expect(control.w.onQueue(control.w.env.WD_ORDER_QUEUE as string)).toBe(1);

    // The orders function: the intake (woken by the same rule) indexes the fan-out during its third pause.
    const { w, night } = estate();
    const { records, trigger } = fanout(w, night, ["svcalpha", "svcbravo"], "AKIAEXAMPLE000000077");
    w.at = night + 150_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    const pauses: number[] = [];
    const { wiring } = ordersWiring(w, {
      sleep: async (ms) => {
        pauses.push(ms);
        w.at += ms;
        if (pauses.length === 3) await indexed(w, records);
      },
    });
    await verifierWake(wiring);
    expect(pauses).toEqual([REWAIT_EVERY_MS, REWAIT_EVERY_MS, REWAIT_EVERY_MS]);
    expect(firedFor(w, trigger)).toHaveLength(3);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
  });

  it("keeps the message after thirty seconds of tries when the index never holds the trigger, and writes nothing", async () => {
    const { w, night } = estate();
    const { trigger } = fanout(w, night, ["svcalpha", "svcbravo"], "AKIAEXAMPLE000000077");
    w.at = night + 150_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    const pauses: number[] = [];
    const { wiring } = ordersWiring(w, {
      sleep: (ms) => {
        pauses.push(ms);
        w.at += ms;
        return Promise.resolve();
      },
    });
    await verifierWake(wiring);
    expect(pauses.reduce((a, b) => a + b, 0)).toBe(REWAIT_FOR_MS);
    expect(ledger(w).filter((e) => e.kind === "standing_fired" || e.kind === "held_firing")).toEqual([]);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(1);
    expect(w.fake.users.get("svcbravo")?.keys.get("AKIAEXAMPLE000000077")).toBe("Active");
  });

  it("judges each batch on a ledger opened after it arrived, so a sweep that wrote meanwhile never stops it", async () => {
    const { w, night } = estate();
    const first = fanout(w, night, ["svcalpha", "svcbravo"], "AKIAEXAMPLE000000077");
    const second = fanout(w, night + 300_000, ["svccharlie", "svcdelta"], "AKIAEXAMPLE000000078");
    const third = fanout(w, night + 600_000, ["svcecho", "svcfoxtrot"], "AKIAEXAMPLE000000079");
    w.at = night + 750_000;
    await indexed(w, [...first.records, ...second.records, ...third.records]);
    w.at = night + 760_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(first.trigger));
    const sweepMemos = w.memos();
    const { wiring } = ordersWiring(w, {
      // After the first batch is judged and acted on, the one-minute sweep runs beside the wake and fires on the
      // second fan-out, appending to the ledger; then the third fan-out's event arrives for the wake.
      before: async (n) => {
        if (n !== 3) return;
        w.send(w.env.WD_ORDER_QUEUE as string, envelope(second.trigger));
        await verifierWake(w.wiring({}, sweepMemos));
        w.send(w.env.WD_ORDER_QUEUE as string, envelope(third.trigger));
      },
    });
    const r = await verifierWake(wiring);
    if (!("outcomes" in r.result)) throw new Error("refused");
    expect(firedFor(w, first.trigger)).toHaveLength(3);
    expect(firedFor(w, second.trigger)).toHaveLength(3);
    expect(firedFor(w, third.trigger)).toHaveLength(3);
    expect(r.result.outcomes.standing_orders).toBe("ok");
    expect(w.fake.users.get("svcfoxtrot")?.keys.get("AKIAEXAMPLE000000079")).toBe("Inactive");
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
  });
});
