import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { readManagedOrder } from "../authority/kernel/kinds/order.js";
import { createAccessKey, event, OTHER_ACCT, type Raw, user, uuid } from "../rules/clauses/__fixtures__/trail.js";
import { generationKey, pointerKey, sliceCount, windowOf } from "../rules/clauses/creation-history.js";
import { historyHash } from "../rules/clauses/creation-history-record.js";
import { K1 } from "../testing/defend-authority.js";
import { INSTALL_ID, VerifierWorld } from "../testing/verifier-world.js";
import { DENY_ALL_DOCUMENT } from "./actions/held-docs.js";
import { verifierWake } from "./main.js";
import { installationParams, scan } from "./standing/__fixtures__/inventory.js";
import { envelope } from "./standing/__fixtures__/night.js";
import { TEMPLATE_REGISTRY } from "./standing/templates.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// A burst of standing-order triggers wakes several orders functions beside the one-minute sweep, and every wake
// opens the undo ledger on the tip it read: the losers' appends lose the write-once race. Each kept message is
// judged again in the same wake on a fresh tip, so a burst is contained whole on first delivery, with nothing
// left hidden on the queue for a later sweep.

const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const ROOT = `wardensec/${INSTALL_ID}/`;

function publish(w: VerifierWorld, from: number): void {
  for (const v of w.L.hub.slice(from)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}

/** A night watch order in force on the second account, rehearsed and reviewed, allowed ten firings a night. */
type WorldSettings = NonNullable<ConstructorParameters<typeof VerifierWorld>[0]>["settings"];

function estate(settings?: WorldSettings): {
  w: VerifierWorld;
  night: number;
} {
  const w = new VerifierWorld({ params: installationParams, held: "account", witness: false, settings });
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
      max_per_night: 10,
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
    { ref: { seq: order.seq ?? 0, body_sha256: order.body_sha256 }, report: { would_fire: 0, sha256: "c".repeat(64) } },
    { key: w.key },
  );
  publish(w, from);
  const night = Math.ceil((w.L.t + 2 * DAY) / DAY) * DAY + 2 * 3_600_000;
  w.L.wait(night - w.L.t);
  scan(w, night);
  w.fake.addPolicy(
    `arn:aws:iam::${OTHER_ACCT}:policy/wardensec/Wardensec-Defend-DenyAll`,
    JSON.stringify(DENY_ALL_DOCUMENT),
  );
  return { w, night };
}

const keyId = (n: number): string => `AKIAEXAMPLE${String(n).padStart(9, "0")}`;

function createUser(creator: Raw, name: string, t: number, id: string): Raw {
  return event({
    userIdentity: creator,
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

/**
 * Fan-out `n`: its own creator mints two users and a key on the second within two minutes of `t`. Distinct
 * creators keep each fan-out's witness to its own offspring, so any number of them share one base time.
 */
function fanout(w: VerifierWorld, t: number, n: number) {
  const creator = user(`eve${n}`, `ASIAEXAMPLE${String(n).padStart(9, "0")}`, OTHER_ACCT);
  const key = keyId(100 + n);
  const alpha = w.fake.addUser(`svc${n}a`);
  const bravo = w.fake.addUser(`svc${n}b`, { keys: { [key]: "Active" } });
  const users = [createUser(creator, alpha.name, t, alpha.id), createUser(creator, bravo.name, t + 60_000, bravo.id)];
  const trigger = createAccessKey(creator, bravo.name, {
    eventTime: iso(t + 120_000),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
    responseElements: {
      accessKey: { accessKeyId: key, status: "Active", userName: bravo.name, createDate: "Oct 20, 2026 2:00:00 AM" },
    },
  });
  return { records: [...users, trigger], trigger, key, bravo: bravo.name };
}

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
const firedFor = (w: VerifierWorld, trigger: Raw) =>
  ledger(w).filter((e) => e.kind === "standing_fired" && JSON.stringify(e.firing).includes(String(trigger.eventID)));

const ordersWake = (w: VerifierWorld) => verifierWake({ ...w.wiring({}, w.memos()), orders: true });

/**
 * One message per receive, as a burst of separately woken functions takes them: every wake holds one trigger and
 * opens the ledger on the tip the others read, so their appends really do race on the same write-once slot.
 */
function splitWake(w: VerifierWorld, orders: boolean) {
  const base = w.wiring({}, w.memos());
  return verifierWake({
    ...base,
    // The race retry's jitter is a real pause in the Lambda (timerSleep): a scaled real pause here, so the wakes
    // desynchronize as they would live instead of retrying in lockstep on the world's instant clock.
    sleep: (ms: number) => {
      w.at += ms;
      return new Promise((resolve) => setTimeout(resolve, Math.min(ms, 10)));
    },
    ...(orders ? { orders: true } : {}),
    aws: (env, raw) => {
      const a = base.aws(env, raw);
      return {
        ...a,
        sqs: {
          ...a.sqs,
          receiveMessage: (url: string, o?: Parameters<typeof a.sqs.receiveMessage>[1]) =>
            a.sqs.receiveMessage(url, { ...o, maxNumberOfMessages: 1 }),
        },
      };
    },
  });
}

async function burst(count: number, settings?: WorldSettings) {
  const { w, night } = estate(settings);
  const fans = Array.from({ length: count }, (_, n) => fanout(w, night, n));
  w.at = night + 150_000;
  await indexed(
    w,
    fans.flatMap((f) => f.records),
  );
  w.at = night + 160_000;
  for (const f of fans) w.send(w.env.WD_ORDER_QUEUE as string, envelope(f.trigger));
  return { w, fans };
}

function expectAllFired(w: VerifierWorld, fans: readonly ReturnType<typeof fanout>[]): void {
  for (const f of fans) {
    expect(firedFor(w, f.trigger), String(f.trigger.eventID)).toHaveLength(3);
    expect(w.fake.users.get(f.bravo)?.keys.get(f.key)).toBe("Inactive");
  }
  expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
}

/** A live T2 fresh-identity order on the second account: a caller with no history makes a role, it is quarantined. */
function managedEstate(): { w: VerifierWorld; at: number } {
  const w = new VerifierWorld({ params: installationParams, held: "account", witness: false });
  const t = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === "T2-fresh-identity");
  if (!t?.ok) throw new Error("no T2 template");
  let from = w.L.hub.length;
  const body = {
    subtype: "managed",
    template: { id: "T2-fresh-identity", sha256: t.sha256, version: 1, release: "0.3.0-alpha.3" },
    scope: { accounts: [OTHER_ACCT], regions: ["us-east-1"] },
    exclude: { principals: [], paths: [] },
    protect: [],
    origin: { mode: "never" },
    caps: { per_hour: 30, per_activation: 10, live: 30 },
    class: "standard",
    box_s: 3600,
    undo: "box_end",
    not_before: iso(w.L.t),
    rehearse_until: iso(w.L.t + DAY),
    expires: iso(w.L.t + 20 * DAY),
  };
  if (readManagedOrder(body as never, w.L.t) === null) throw new Error("the T2 order does not read");
  const order = w.L.put("defend.order", K1, body, { key: w.key, created: w.L.t });
  publish(w, from);
  w.L.wait(2 * DAY);
  from = w.L.hub.length;
  w.L.put(
    "defend.order_review",
    K1,
    { ref: { seq: order.seq ?? 0, body_sha256: order.body_sha256 }, report: { would_fire: 0, sha256: "c".repeat(64) } },
    { key: w.key },
  );
  publish(w, from);
  w.L.wait(DAY);
  const at = Math.floor(w.L.t / 1000) * 1000;
  scan(w, at);
  w.fake.addPolicy(
    `arn:aws:iam::${OTHER_ACCT}:policy/wardensec/Wardensec-Defend-DenyAll`,
    JSON.stringify(DENY_ALL_DOCUMENT),
  );
  return { w, at };
}

/** A creator-history generation over the trigger's window that has seen nobody, as a scanner run leaves it. */
function seedCreatorHistory(w: VerifierWorld, started: number): void {
  const window = windowOf(started);
  const attempt = "00000000-0000-4000-8000-000000000000";
  const generation = canon({
    account: OTHER_ACCT,
    number: 1,
    started,
    ...window,
    finished: started,
    attempt,
    slices: Array.from({ length: sliceCount(window.start, window.end) }, () => "f".repeat(64)),
    seen: {},
    days: {},
    disagrees: false,
  });
  w.state.put(`${ROOT}${generationKey(OTHER_ACCT, 1, attempt)}`, generation);
  w.state.put(
    `${ROOT}${pointerKey(OTHER_ACCT)}`,
    canon({
      current: { number: 1, attempt, sha256: historyHash(generation) },
      build: null,
      lease: 0,
      failures: 0,
      failure: null,
      retry: 0,
    }),
  );
}

function createRoleEvent(creator: Raw, name: string, id: string, arn: string, t: number): Raw {
  return event({
    userIdentity: creator,
    eventName: "CreateRole",
    readOnly: false,
    eventTime: iso(t),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
    requestParameters: { roleName: name },
    responseElements: { role: { roleName: name, roleId: id, arn, path: "/" } },
  });
}

describe("a burst of standing-order triggers is contained whole on first delivery", () => {
  it("fires three triggers taken by three sequential orders wakes", async () => {
    const { w, fans } = await burst(3);
    for (let n = 0; n < fans.length; n++) await ordersWake(w);
    expectAllFired(w, fans);
  });

  it("fires three triggers taken by three parallel orders wakes, none left on the queue", async () => {
    const { w, fans } = await burst(3);
    await Promise.all([splitWake(w, true), splitWake(w, true), splitWake(w, true)]);
    expectAllFired(w, fans);
    // The wakes really did race on the ledger tip, and the drain line names it instead of dropping the reason.
    expect(w.lines.join("\n")).toContain('"lost_race"');
  });

  it("fires three triggers raced by one orders wake and one minute sweep, none failed", async () => {
    const { w, fans } = await burst(3);
    const [orders, sweep] = await Promise.all([splitWake(w, true), splitWake(w, false)]);
    if (!("outcomes" in orders.result) || !("outcomes" in sweep.result)) throw new Error("refused");
    expect(orders.result.outcomes.standing_orders).toBe("ok");
    expect(sweep.result.outcomes.standing_orders).toBe("ok");
    expectAllFired(w, fans);
  });

  it("gives a target two competing triggers name at most one live act", async () => {
    const { w, night } = estate();
    const shared = w.fake.addUser("svcshared", { keys: { [keyId(201)]: "Active", [keyId(202)]: "Active" } });
    const triggers: Raw[] = [];
    const records: Raw[] = [];
    for (let n = 0; n < 2; n++) {
      const creator = user(`eve${n}`, `ASIAEXAMPLE${String(n).padStart(9, "0")}`, OTHER_ACCT);
      const other = w.fake.addUser(`svcother${n}`);
      const key = keyId(201 + n);
      records.push(
        createUser(creator, other.name, night, other.id),
        createUser(creator, shared.name, night + 60_000, shared.id),
      );
      const trigger = createAccessKey(creator, shared.name, {
        eventTime: iso(night + 120_000),
        eventID: uuid(),
        recipientAccountId: OTHER_ACCT,
        responseElements: {
          accessKey: {
            accessKeyId: key,
            status: "Active",
            userName: shared.name,
            createDate: "Oct 20, 2026 2:00:00 AM",
          },
        },
      });
      records.push(trigger);
      triggers.push(trigger);
    }
    w.at = night + 150_000;
    await indexed(w, records);
    w.at = night + 160_000;
    for (const t of triggers) w.send(w.env.WD_ORDER_QUEUE as string, envelope(t));
    await Promise.all([splitWake(w, true), splitWake(w, true)]);
    const onShared = ledger(w).filter(
      (e) =>
        e.kind === "standing_fired" &&
        JSON.stringify(e.firing).includes(`arn:aws:iam::${OTHER_ACCT}:user/${shared.name}`) &&
        JSON.stringify(e.firing).includes("quarantine"),
    );
    expect(onShared).toHaveLength(1);
    expect(w.fake.users.get(shared.name)?.keys.get(keyId(201))).toBe("Inactive");
    // The second trigger still fired on the offspring that was its own: only the shared target was held back.
    expect(w.fake.users.get("svcother1")?.attached.some((a) => a.endsWith("/Wardensec-Defend-DenyAll"))).toBe(true);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
  });

  it("never passes the signed live cap when parallel wakes contend for it", async () => {
    const { w, fans } = await burst(3, {
      limits: {
        live_acts: 12,
        manual_acts_per_hour: 8,
        renewal_lifetime_s: 1_209_600,
        order_live_items_per_account: 6,
      },
    });
    await Promise.all([splitWake(w, true), splitWake(w, true), splitWake(w, true)]);
    const fired = ledger(w).filter((e) => e.kind === "standing_fired");
    const liveItems = fired.reduce(
      (n, e) => n + ((e.firing as { plan?: { items?: unknown[] } }).plan?.items?.length ?? 0),
      0,
    );
    expect(liveItems).toBeGreaterThan(0);
    expect(liveItems).toBeLessThanOrEqual(6);
    expect(fans.length).toBe(3);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
  });

  it("quarantines ten roles in a T2 burst on the first wakes, within every signed cap", async () => {
    const { w, at } = managedEstate();
    const creator = user("mallory", "ASIAEXAMPLE000000777", OTHER_ACCT);
    const triggers: Raw[] = [];
    for (let n = 0; n < 10; n++) {
      const r = w.fake.addRole(`burstrole${n}`);
      triggers.push(createRoleEvent(creator, r.name, r.id, r.arn, at));
    }
    seedCreatorHistory(w, at);
    w.at = at + 150_000;
    await indexed(w, triggers);
    w.at = at + 160_000;
    for (const t of triggers) w.send(w.env.WD_ORDER_QUEUE as string, envelope(t));
    await Promise.all([splitWake(w, true), splitWake(w, true), splitWake(w, true), splitWake(w, true)]);
    const fired = ledger(w).filter((e) => e.kind === "standing_fired");
    expect(fired).toHaveLength(10);
    for (let n = 0; n < 10; n++) {
      expect(w.fake.roles.get(`burstrole${n}`)?.attached.some((a) => a.endsWith("/Wardensec-Defend-DenyAll"))).toBe(
        true,
      );
    }
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(w.lines.join("\n")).toContain('"lost_race"');
    // Zero cap violations: live items never passed the order's live ceiling or the signed per-account live row.
    const liveItems = fired.reduce(
      (n, e) => n + ((e.firing as { plan?: { items?: unknown[] } }).plan?.items?.length ?? 0),
      0,
    );
    expect(liveItems).toBe(10);
    expect(liveItems).toBeLessThanOrEqual(30);
  });

  it("fires a ten-trigger burst on the first wakes, with nothing failed left on the queue", async () => {
    const { w, fans } = await burst(10);
    await Promise.all([splitWake(w, true), splitWake(w, true), splitWake(w, true), splitWake(w, true)]);
    expectAllFired(w, fans);
    expect(ledger(w).filter((e) => e.kind === "standing_fired")).toHaveLength(30);
  });
});
