import { gzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { KEY_HOLD_WORDS } from "../defend/words.js";
import { createAccessKey, event, OTHER_ACCT, type Raw, user, uuid } from "../rules/clauses/__fixtures__/trail.js";
import { ADOPTED_KERNEL, actKey, body, K1 } from "../testing/defend-authority.js";
import { INSTALL_ID } from "../testing/verifier-world.js";
import { DENY_ALL_DOCUMENT } from "./actions/held-docs.js";
import { defendAuthority } from "./authority.js";
import { actHash } from "./challenge.js";
import { verifierWake } from "./main.js";
import { readFiringBody } from "./parse.js";
import { installationParams, scan } from "./standing/__fixtures__/inventory.js";
import { envelope } from "./standing/__fixtures__/night.js";
import { requestHours } from "./steps-acts.js";
import { VerifierWorld } from "./testing/__fixtures__/world.js";
import { signAct } from "./testing/judge.js";
import { answerOf, confirmAs, fileRequest } from "./testing/requests.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// ((2), (3)): night watch contains from the verifier's own entry. A night watch order a keeper signed, past its
// rehearsal and reviewed, judges a mint fan-out at night: each offspring it fires on becomes an act on its
// `standing_fired` entry, derived from the order and the decision, executed by the act engine through the act role's
// sessions, reported on the verifier's pager from its recorded result, and reverted at its box's end. Every port is
// the verifier's own, over the world's buckets, queues and IAM: nothing here stubs a port.

const DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const ROOT = `wardensec/${INSTALL_ID}/`;

/** Copies the authority records the ledger fixture placed since `from` into the world's authority bucket. */
function publish(w: VerifierWorld, from: number): void {
  for (const v of w.L.hub.slice(from)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}

/** An estate whose second account is in Defend scope, with a live (rehearsed and reviewed) night watch order on it. */
function liveNightEstate(lead = 0, protectAfterFiring = false, two = false) {
  const w = new VerifierWorld({ params: installationParams, held: "account", keepers: two ? 2 : 1, witness: false });
  const alpha = w.fake.addUser("svcalpha");
  const bravo = w.fake.addUser("svcbravo", { keys: { [KEY]: "Active" } });
  w.L.wait(lead);
  let from = w.L.hub.length;
  const order = w.L.put(
    "defend.order",
    K1,
    {
      subtype: "night_watch",
      name: "night-watch",
      window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" },
      scope: { accounts: [OTHER_ACCT], regions: ["us-east-1"] },
      may_contain: { roles: [], users: [{ arn: String(eve.arn), unique_id: String(eve.principalId) }] },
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
  if (two && w.key2)
    w.L.put(
      "approve",
      w.key2.keeper,
      { ref: { seq: order.seq, body_sha256: order.body_sha256 }, ref_body_c14n: order.body_c14n },
      { key: w.key2 },
    );
  publish(w, from);
  // The rehearsal ran its 7 days, and the keeper opened its report afterwards.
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
  // The next 02:00 UTC at least two days on: inside the window, the review long in force.
  const night = Math.ceil((w.L.t + 2 * DAY) / DAY) * DAY + 2 * 3_600_000;
  if (protectAfterFiring) {
    // The solo settings hold ends ten minutes into the simulated night, after the first firing.
    const from = w.L.hub.length;
    w.L.put(
      "defend.settings",
      K1,
      { protected_add: [bravo.id] },
      {
        key: w.key,
        lm: night - 3_600_000 + 600_000,
      },
    );
    publish(w, from);
  }
  w.L.wait(night - w.L.t);
  scan(w, night);
  return { w, night, alpha, bravo };
}

/** A person signed in to the console without MFA: night watch's creator rule reads that as unusual. */
const actorName = "evefixture9";
const eve = user(actorName, "ASIAEXAMPLE000000009", OTHER_ACCT);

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

const KEY = "AKIAEXAMPLE000000077";
const KEY2 = "AKIAEXAMPLE000000078";

/** Two users and a key on the second, in two minutes: LR-04's mint fan-out; the key is V-004's cross-user mint. */
function fanout(night: number, alpha: { name: string; id: string }, bravo: { name: string; id: string }) {
  const users = [createUser(alpha.name, night, alpha.id), createUser(bravo.name, night + 60_000, bravo.id)];
  const trigger = createAccessKey(eve, "svcbravo", {
    eventTime: iso(night + 120_000),
    eventID: uuid(),
    recipientAccountId: OTHER_ACCT,
  });
  return { users, trigger };
}

type Entry = Record<string, unknown>;
function ledger(w: VerifierWorld): Entry[] {
  return w.state.objects
    .filter((o) => o.kind === "version" && /\/defend\/ledger\/\d{12}\.json$/.test(o.key))
    .sort((a, b) => (a.key < b.key ? -1 : 1))
    .map((o) => JSON.parse(o.body.toString("utf8")) as Entry);
}

const nightPages = (w: VerifierWorld) => w.published.filter((p) => p.subject.includes("standing order"));

/**
 * The scanner's lane object holding these records, as its drain writes it: night watch's live use check proves every
 * indexed event since the first mint against it, and only then can it say a target is unused.
 */
function laneObject(w: VerifierWorld, at: number, records: readonly Raw[]): void {
  const d = new Date(at).toISOString();
  const stamp = `${d.slice(0, 4)}${d.slice(5, 7)}${d.slice(8, 10)}T${d.slice(11, 13)}${d.slice(14, 16)}${d.slice(17, 19)}Z`;
  const key = `${ROOT}events/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/${stamp}-0a0b0c0d-1.ndjson.gz`;
  const text = records.map((r) => `${JSON.stringify({ event: JSON.parse(envelope(r)) })}\n`).join("");
  Object.assign(w.state.put(key, "", { checksum: null }), { body: gzipSync(Buffer.from(text, "utf8")) });
}

/** The estate after the intake indexed the fan-out and one sweep judged its trigger at night. */
async function fired(
  o: {
    readonly two?: boolean;
    readonly lead?: number;
    readonly protectAfterFiring?: boolean;
    readonly aws?: (w: VerifierWorld) => ReturnType<VerifierWorld["aws"]>;
  } = {},
) {
  const { w, night, alpha, bravo } = liveNightEstate(o.lead, o.protectAfterFiring, o.two);
  // The offspring exist in the member account: two users, and the minted key on the second.
  // DenyAll as the member-defend template renders it: re-assertion compares its live document with that.
  w.fake.addPolicy(
    `arn:aws:iam::${OTHER_ACCT}:policy/wardensec/Wardensec-Defend-DenyAll`,
    JSON.stringify(DENY_ALL_DOCUMENT),
  );
  const { users, trigger } = fanout(night, alpha, bravo);
  w.at = night + 150_000;
  for (const r of [...users, trigger]) w.send(w.env.WD_INTAKE_QUEUE as string, envelope(r));
  await w.intake();
  laneObject(w, night + 150_000, [...users, trigger]);
  w.at = night + 180_000;
  const memos = w.memos();
  w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
  const r = await verifierWake({ ...w.wiring({}, memos), aws: () => o.aws?.(w) ?? w.aws() });
  return { w, night, users, trigger, memos, r };
}

function withoutWriteSessions(w: VerifierWorld) {
  const aws = w.aws();
  return {
    ...aws,
    sts: {
      assumeRole: (i: Parameters<typeof aws.sts.assumeRole>[0]) =>
        i.roleSessionName.startsWith("wd-a-")
          ? Promise.reject(new Error("test write session unavailable"))
          : aws.sts.assumeRole(i),
    },
  };
}

describe("night watch contains from the verifier's tick", () => {
  it("fires a live order on a fan-out at night: one act per offspring, with read-back notices", async () => {
    const { w, users, trigger, r } = await fired();
    expect("outcomes" in r.result && r.result.outcomes.standing_orders).toBe("ok");
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);

    const firedEntries = ledger(w).filter((e) => e.kind === "standing_fired");
    // The three mints are the offspring, each one act; the origin (the person who made them) is held for a keeper.
    expect(firedEntries.map((e) => (e.event as { event_id: string }).event_id).sort()).toEqual(
      [String(users[0]?.eventID), String(users[1]?.eventID), String(trigger.eventID)].sort(),
    );
    expect(
      ledger(w)
        .filter((e) => e.kind === "held_firing")
        .map((e) => e.hold),
    ).toEqual(["origin"]);
    for (const e of firedEntries) {
      // The act's body is derived from the signed order and the decision, and the entry's act is that body's.
      const body = readFiringBody(e.firing as never);
      expect(e.act_hash).toBe(actHash(canon(body)));
      expect(body).toMatchObject({ kind: "defend.firing", order: e.order, role: "offspring", intent: "apply" });
      expect((body.trigger as { event_id: string }).event_id).toBe(String(trigger.eventID));
      expect(typeof e.expires_at).toBe("string");
    }
    // Executed by the act engine, write-ahead, through act-mode sessions bound to each act.
    const attached = (name: string) => w.fake.users.get(name)?.attached ?? [];
    expect(attached("svcalpha").some((a) => a.endsWith("/Wardensec-Defend-DenyAll"))).toBe(true);
    expect(attached("svcbravo").some((a) => a.endsWith("/Wardensec-Defend-DenyAll"))).toBe(true);
    expect(w.fake.users.get("svcbravo")?.keys.get(KEY)).toBe("Inactive");
    const acts = new Set(firedEntries.map((e) => String(e.act_hash).slice(0, 32)));
    const actSessions = w.assumes.filter((a) => a.roleSessionName.startsWith("wd-a-"));
    expect(actSessions.length).toBeGreaterThan(0);
    for (const a of actSessions) expect(acts.has(a.roleSessionName.slice(5))).toBe(true);
    expect(ledger(w).filter((e) => e.kind === "applied").length).toBeGreaterThan(0);
    // The hold and the three read-back results publish through the ledger cursor.
    const pages = nightPages(w);
    expect(pages).toHaveLength(4);
    expect(pages.filter((p) => p.message.includes("read back that the target was frozen"))).toHaveLength(3);
    const sensitive = [actorName, "svcalpha", "svcbravo", KEY, OTHER_ACCT];
    for (const page of pages) {
      expect(page.topic).toBe(w.env.WD_PAGER_TOPIC);
      for (const name of sensitive) expect(page.message).not.toContain(name);
    }
  });

  it.each([
    { event: "CreateAccessKey", explainsHold: true },
    { event: "CreateUser", explainsHold: false },
  ])("delivers the appropriate owner-tag disclosure for $event", async ({ event, explainsHold }) => {
    const { w, users, trigger } = await fired();
    const events = [...users, trigger].filter((e) => e.eventName === event);
    expect(events.length).toBeGreaterThan(0);
    for (const e of events) {
      const entry = ledger(w).find(
        (row) => row.kind === "standing_fired" && (row.event as Entry).event_id === e.eventID,
      );
      expect(entry).toBeDefined();
      const ref = String(entry?.act_hash).slice(0, 12);
      const page = nightPages(w).find((p) => p.subject === `Warden ACTED standing order action ${ref}`);
      expect(page?.message.includes(KEY_HOLD_WORDS)).toBe(explainsHold);
    }
  });

  it("redelivery adds no firing notices", async () => {
    const { w, night, trigger, memos } = await fired();
    const before = ledger(w).length;
    w.at = night + 240_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    await verifierWake(w.wiring({}, memos));
    expect(ledger(w).filter((e) => e.kind === "standing_fired")).toHaveLength(3);
    expect(nightPages(w)).toHaveLength(4);
    expect(ledger(w).length).toBeGreaterThanOrEqual(before);
  });

  it("C2 refuses a replacement user introduced when the write session is issued", async () => {
    let original: string | undefined;
    const { w } = await fired({
      aws: (w) => {
        const aws = w.aws();
        const assumeRole = aws.sts.assumeRole;
        return {
          ...aws,
          sts: {
            assumeRole: (i) => {
              if (
                original === undefined &&
                i.roleSessionName.startsWith("wd-a-") &&
                i.tags?.some((t) => t.key === "wd-target" && t.value === "svcalpha")
              ) {
                original = w.fake.users.get("svcalpha")?.id;
                w.fake.addUser("svcalpha");
              }
              return assumeRole(i);
            },
          },
        };
      },
    });
    expect(original).toBeDefined();
    const replacement = w.fake.users.get("svcalpha");
    expect(replacement?.id).not.toBe(original);
    expect(replacement?.attached).toEqual([]);
    expect(ledger(w)).toContainEqual(
      expect.objectContaining({
        kind: "step_failed",
        call: expect.objectContaining({ outcome: "TargetIdentityChanged" }),
      }),
    );
  });

  it.each(["recovery", "inverse"] as const)("C2 keeps the replacement firing target untouched on %s", async (path) => {
    const { w, night } = await fired(
      path === "inverse"
        ? {}
        : {
            aws: (world) => {
              const aws = world.aws();
              return {
                ...aws,
                iamAs: (keys) => ({
                  ...aws.iamAs(keys),
                  attachUserPolicy: () => Promise.reject(new Error("write response unavailable")),
                }),
              };
            },
          },
    );
    const original = w.fake.users.get("svcalpha");
    if (!original) throw new Error("missing fixture user");
    const policies = [...original.attached];
    expect(policies.length).toBe(path === "inverse" ? 1 : 0);
    w.at = night + (path === "inverse" ? 7 * 3_600_000 : 240_000) + 1_000;
    const aws = w.aws();
    let changed = false;
    await verifierWake({
      ...w.wiring(),
      aws: () => ({
        ...aws,
        sts: {
          assumeRole: (input) => {
            const mode = path === "inverse" ? "revert" : "act";
            if (
              !changed &&
              input.tags?.some((tag) => tag.key === "wd-target" && tag.value === "svcalpha") &&
              input.tags.some((tag) => tag.key === "wd-mode" && tag.value === mode)
            ) {
              changed = true;
              w.fake.addUser("svcalpha").attached.push(...policies);
            }
            return aws.sts.assumeRole(input);
          },
        },
      }),
    });
    expect(changed).toBe(true);
    expect(w.fake.users.get("svcalpha")?.attached).toEqual(policies);
    expect(ledger(w)).toContainEqual(
      expect.objectContaining({
        kind: "step_failed",
        call: expect.objectContaining({ outcome: "TargetIdentityChanged" }),
      }),
    );
  });

  it("H5 does not reissue a completed action on a fresh orders wake", async () => {
    const { w, night, trigger } = await fired();
    const keys = w.fake.users.get("svcbravo")?.keys;
    expect(keys?.get(KEY)).toBe("Inactive");
    keys?.set(KEY, "Active");
    const intents = ledger(w).filter((e) => e.kind === "intent").length;
    w.at = night + 240_000;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    await verifierWake({ ...w.wiring(), orders: true });
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(keys?.get(KEY)).toBe("Active");
    expect(ledger(w).filter((e) => e.kind === "intent")).toHaveLength(intents);
  });

  it("H5 admits a late manifest row without sending a forward write after its original expiry", async () => {
    const { w, night } = await fired({
      aws: (w) => {
        const aws = w.aws();
        const put = aws.s3.putObjectIfAbsent;
        return {
          ...aws,
          s3: {
            ...aws.s3,
            putObjectIfAbsent: (bucket, key, body, options) =>
              /\/defend\/ledger\/\d{12}\.json$/.test(key) &&
              JSON.parse(Buffer.from(body).toString("utf8")).kind === "standing_fired"
                ? Promise.reject(new Error("test append unavailable"))
                : put(bucket, key, body, options),
          },
        };
      },
    });
    const queue = w.env.WD_ORDER_QUEUE as string;
    expect(w.onQueue(queue)).toBe(1);
    expect(ledger(w).filter((e) => e.kind === "standing_fired")).toHaveLength(0);

    w.redeliver();
    w.at = night + 7 * 3_600_000 + 1_000;
    await verifierWake({ ...w.wiring(), orders: true });
    expect(w.onQueue(queue)).toBe(0);
    expect(ledger(w).filter((e) => e.kind === "standing_fired")).toHaveLength(3);
    expect(ledger(w).filter((e) => e.kind === "intent")).toEqual([]);
    expect(w.fake.users.get("svcbravo")?.keys.get(KEY)).toBe("Active");
  });

  it("H6 closes never-started firings even when their original targets become protected", async () => {
    const { w, night } = await fired({ aws: withoutWriteSessions, protectAfterFiring: true });
    const acted = ledger(w).filter((e) => e.kind === "standing_fired");
    expect(acted).toHaveLength(3);
    expect(ledger(w).filter((e) => e.kind === "intent")).toEqual([]);
    w.at = night + 14 * 60_000;
    await verifierWake(w.wiring());
    expect(ledger(w).filter((e) => e.kind === "compensated")).toMatchObject(
      acted.map((e) => ({ act_hash: e.act_hash, call: { outcome: "NoMutation" } })),
    );
    expect(ledger(w).filter((e) => e.kind === "intent" || e.kind === "revert_intent")).toEqual([]);
  });

  it("H7 retries a failed publish and reports only observed firing states", async () => {
    let refused = 0;
    const { w, night } = await fired({
      aws: (w) => {
        const aws = withoutWriteSessions(w);
        return {
          ...aws,
          sns: {
            publish: (_topic, _text, options) => {
              if (options?.subject?.includes("standing order") || options?.subject?.startsWith("Warden night watch"))
                refused++;
              return Promise.reject(new Error("test pager unavailable"));
            },
          },
        };
      },
    });
    expect(refused).toBeGreaterThan(0);
    expect(ledger(w).some((e) => e.kind === "read_back_ok")).toBe(false);
    w.at = night + 240_000;
    await verifierWake({ ...w.wiring(), aws: () => withoutWriteSessions(w) });
    expect(w.published.some((p) => p.message.includes("is being frozen"))).toBe(true);
    expect(w.published.some((p) => p.message.includes("read back that the target was frozen"))).toBe(false);

    w.at = night + 14 * 60_000;
    await verifierWake(w.wiring());
    expect(w.published.some((p) => p.message.includes("could not be frozen"))).toBe(true);
  });

  it("reasserts only the unprotected firing after protection changes and still undoes the protected key", async () => {
    const { w, night, memos } = await fired({ protectAfterFiring: true });
    const first = w.fake.users.get("svcalpha");
    const protectedUser = w.fake.users.get("svcbravo");
    if (!first || !protectedUser) throw new Error("missing test user");
    expect(first.attached).toHaveLength(1);
    expect(protectedUser.attached).toHaveLength(1);
    expect(protectedUser.keys.get(KEY)).toBe("Inactive");
    first.attached.length = 0;
    protectedUser.attached.length = 0;
    for (const minutes of [12, 30]) {
      w.at = night + minutes * 60_000;
      await verifierWake(w.wiring({}, memos));
    }
    expect(first.attached).toHaveLength(1);
    expect(protectedUser.attached).toHaveLength(0);
    w.at = night + 7 * 3_600_000 + 120_000;
    await verifierWake(w.wiring({}, memos));
    expect(protectedUser.keys.get(KEY)).toBe("Active");
  });

  it("reverts each firing's act at its box's end, two hours after the window closes", async () => {
    const { w, night, memos } = await fired();
    const ends = ledger(w)
      .filter((e) => e.kind === "standing_fired")
      .map((e) => Date.parse(String(e.expires_at)));
    // The window ends at 07:00; every act's box runs to 09:00, at most 12 hours.
    for (const end of ends) expect(end).toBe(night + 7 * 3_600_000);
    w.at = Math.max(...ends) + 120_000;
    await verifierWake(w.wiring({}, memos));
    const attached = (name: string) => w.fake.users.get(name)?.attached ?? [];
    expect(attached("svcalpha").some((a) => a.endsWith("/Wardensec-Defend-DenyAll"))).toBe(false);
    expect(attached("svcbravo").some((a) => a.endsWith("/Wardensec-Defend-DenyAll"))).toBe(false);
    expect(w.fake.users.get("svcbravo")?.keys.get(KEY)).toBe("Active");
    expect(ledger(w).filter((e) => e.kind === "reverted").length).toBeGreaterThanOrEqual(3);
  });

  // (verifier/license.ts `firing`) the orders still drain and judge, and every target a fire
  // names is held for a keeper with a closed reason and paged, but no act is bound and nothing is written to IAM.
  const nothingActed = (w: VerifierWorld, hold: string) => {
    const entries = ledger(w);
    expect(entries.filter((e) => e.kind === "standing_fired")).toHaveLength(0);
    expect(entries.filter((e) => e.kind === "held_firing" && e.hold === hold)).toHaveLength(3);
    expect(entries.some((e) => e.kind === "applied" || e.kind === "accepted")).toBe(false);
    expect(w.assumes.some((a) => a.roleSessionName.startsWith("wd-a-"))).toBe(false);
    const attached = (name: string) => w.fake.users.get(name)?.attached ?? [];
    expect(attached("svcalpha")).toEqual([]);
    expect(attached("svcbravo")).toEqual([]);
    expect(w.fake.users.get("svcbravo")?.keys.get(KEY)).toBe("Active");
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(0);
    expect(nightPages(w)).toHaveLength(4);
  };

  it("on a rolled-back authority ledger, a second fan-out waits on its queue and nothing is written to IAM", async () => {
    // Review finding: a first fan-out fired cleanly, so the Defend ledger's entries anchor the authority head. Then the
    // authority ledger is rolled back past that head: the fold is `anchor_rollback` and the last known good is served,
    // the order still in force and Defend still enabled. The drain runs only behind the sweep's effect gate, so the
    // second fan-out's trigger stays on its queue, unjudged, and nothing acts.
    const { w, night, memos } = await fired();
    const kept = new Set(ledger(w).map((e) => JSON.stringify(e)));
    const newest = w.authority.objects
      .filter((x) => /^r\/\d{12}\.json$/.test(x.key))
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .pop();
    expect(newest).toBeDefined();
    w.authority.objects.splice(w.authority.objects.indexOf(newest as never), 1);
    const charlie = w.fake.addUser("svccharlie");
    const delta = w.fake.addUser("svcdelta", { keys: { [KEY2]: "Active" } });
    const t = night + 600_000;
    const users = [createUser(charlie.name, t, charlie.id), createUser(delta.name, t + 60_000, delta.id)];
    const trigger = createAccessKey(eve, "svcdelta", {
      eventTime: iso(t + 120_000),
      eventID: uuid(),
      recipientAccountId: OTHER_ACCT,
      responseElements: {
        accessKey: { accessKeyId: KEY2, status: "Active", userName: "svcdelta", createDate: "Oct 20, 2026 2:00:00 AM" },
      },
    });
    w.at = t + 150_000;
    for (const r of [...users, trigger]) w.send(w.env.WD_INTAKE_QUEUE as string, envelope(r));
    await w.intake();
    laneObject(w, t + 150_000, [...users, trigger]);
    w.at = t + 180_000;
    const pages = nightPages(w).length;
    const acting = w.assumes.filter((a) => a.roleSessionName.startsWith("wd-a-")).length;
    w.send(w.env.WD_ORDER_QUEUE as string, envelope(trigger));
    const r = await verifierWake(w.wiring({}, memos));
    expect("outcomes" in r.result && r.result.outcomes.fold).toBe("failed");
    expect(w.lines.some((l) => l.includes('"anchor_rollback"'))).toBe(true);
    expect(ledger(w).filter((e) => !kept.has(JSON.stringify(e)))).toEqual([]);
    const attached = (name: string) => w.fake.users.get(name)?.attached ?? [];
    expect(attached("svccharlie")).toEqual([]);
    expect(attached("svcdelta")).toEqual([]);
    expect(w.fake.users.get("svcdelta")?.keys.get(KEY2)).toBe("Active");
    expect(w.assumes.filter((a) => a.roleSessionName.startsWith("wd-a-")).length).toBe(acting);
    expect(w.onQueue(w.env.WD_ORDER_QUEUE as string)).toBe(1);
    expect(nightPages(w)).toHaveLength(pages);
  });

  it("under a license that no longer carries defend, holds every fire unlicensed and writes nothing to IAM", async () => {
    // The estate's only license (300 days from a day before genesis) lapses while the order is in force.
    const { w } = await fired({ lead: 290 * DAY });
    nothingActed(w, "unlicensed");
  });
});

it("an accepted undo closes a never-started firing before credentials return", async () => {
  const { w, night } = await fired({ two: true, aws: withoutWriteSessions });
  const at = night + 240000;
  const firing = ledger(w).find((e) => e.kind === "standing_fired");
  if (!firing || !w.key2) throw new Error("missing firing or second keeper");
  const ref = String(firing.act_hash);
  const f = readFiringBody(firing.firing as Json);
  const items = (f.plan as { items: Json[] }).items;
  const req = fileRequest(w, at, "revert", ref, items, String(f.instance_id));
  const wake = async (ms: number, restricted: boolean) => {
    w.at = ms;
    w.state.clock = () => ms;
    await verifierWake({ ...w.wiring(), aws: () => (restricted ? withoutWriteSessions(w) : w.aws()) });
    w.state.clock = null;
  };
  await wake(at + 10000, true);
  const plan = answerOf(w, req);
  if (!plan) throw new Error("no undo plan");
  const u = { ...body(at, { cls: "critical" }), intent: "revert", act_ref: ref, plan };
  const c = canon(u),
    hash = actHash(c);
  const roster = defendAuthority({
    fold: fold(w.L.input(), w.L.now(120000)),
    lkg: null,
    anchor: null,
    kernel_sha256: ADOPTED_KERNEL,
    defend_marks: new Map(),
    now: w.L.now(120000),
  }).roster;
  w.state.clock = () => at + 30000;
  w.state.put(
    ROOT + requestHours(at + 30000)[0] + hash + ".json",
    canon({ body: u, sigs: [signAct(actKey(w.key, roster), c)] }),
  );
  w.state.clock = null;
  await confirmAs(w, actKey(w.key2, roster), u, hash, at + 40000);
  await wake(at + 60000, true);
  expect(ledger(w).filter((e) => e.act_hash === ref && e.kind === "revert_accepted")).toHaveLength(1);
  await wake(at + 120000, false);
  const es = ledger(w).filter((e) => e.act_hash === ref);
  expect(es.filter((e) => e.kind === "intent")).toHaveLength(0);
  expect(es.filter((e) => e.kind === "compensated")).toMatchObject([{ call: { outcome: "NoMutation" } }]);
});
