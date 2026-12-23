import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { event, PUBLIC_IP, type Raw, user, uuid } from "../../rules/clauses/__fixtures__/trail.js";
import { BASELINE_DAYS } from "../../rules/clauses/creation-history.js";
import { bodySha256 } from "../intake/authentic.js";
import { indexKey, serialiseBodies, serialiseIndex } from "../intake/event-index.js";
import { MemoryStore } from "../intake/testing.js";
import { envelope, indexOf } from "./__fixtures__/night.js";
import { digestKey, foldCreators, readCreatorBaselines } from "./night-baseline.js";

// Night watch's creator baselines, kept by the verifier from its own intake index and bodies.

const DAY = 86_400_000;
const AT = Date.parse("2026-10-20T02:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const alice = user("alice");
const ALICE = String(alice.arn);

function mint(ms: number, over: Raw = {}): Raw {
  return event({
    userIdentity: alice,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: iso(ms),
    eventID: uuid(),
    requestParameters: { userName: "x" },
    ...over,
  });
}

/** The intake's two objects for one run at `ms`: the index of `bodies`, and the kept bodies beside it. */
async function intakeRun(store: MemoryStore, ms: number, bodies: readonly string[], index = bodies): Promise<void> {
  const key = indexKey(Math.floor(ms / 60_000) * 60_000, 0);
  await store.putIfAbsent(key, serialiseIndex(ms, [...indexOf(index).values()]));
  await store.putIfAbsent(key.replace("/index/", "/bodies/"), serialiseBodies(ms, bodies));
}

/** Every day's digest from `from` to `to`, empty and complete, as an intake that ran each day leaves them. */
async function ranEveryDay(store: MemoryStore, from: number, to: number): Promise<void> {
  for (let t = from; t <= to + DAY; t += DAY) {
    const day = iso(t).slice(0, 10);
    if (iso(t).slice(0, 10) > iso(to).slice(0, 10)) break;
    if ((await store.get(digestKey(day))) === null) {
      await store.putIfAbsent(digestKey(day), canon({ v: 1, day, complete: true, folded: [], p: {} }));
    }
  }
}

describe("the creator digests", () => {
  it("folds a proved creation and answers seen for it, never for the lineage's own last hour", async () => {
    const store = new MemoryStore();
    const old = AT - 3 * DAY;
    await intakeRun(store, old, [envelope(mint(old))]);
    expect(await foldCreators(store, old + 60_000)).toBe("ok");
    const burst = AT - 10 * 60_000;
    await intakeRun(store, burst, [envelope(mint(burst, { userIdentity: user("bob") }))]);
    expect(await foldCreators(store, burst + 60_000)).toBe("ok");
    const b = await readCreatorBaselines(store, AT, AT + 60_000);
    expect(b.creations(ALICE, AT)).toBe("seen");
    // Bob's only creation is inside the lineage's look-back: it is the burst, not history. The days are not all there.
    expect(b.creations(String(user("bob").arn), AT)).toBeNull();
    expect(b.network(ALICE, PUBLIC_IP, AT)).toBe("seen");
    // Her mint three nights ago was at 02:00, inside the window; a daytime window never saw her.
    expect(b.nightActivity(ALICE, { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" }, AT)).toBe(
      "seen",
    );
    expect(b.nightActivity(ALICE, { mode: "nightly", start: "09:00", end: "17:00", time_zone: "UTC" }, AT)).toBeNull();
    // A question for another instant is never answered from these digests.
    expect(b.creations(ALICE, AT + 1)).toBeNull();
  });

  it("never counts a body the index does not vouch for", async () => {
    const store = new MemoryStore();
    const old = AT - 3 * DAY;
    const real = envelope(mint(old));
    const forged = real.replace('"x"', '"y"');
    expect(bodySha256(forged)).not.toBe(bodySha256(real));
    await intakeRun(store, old, [forged], [real]);
    await foldCreators(store, old + 60_000);
    const b = await readCreatorBaselines(store, AT, AT + 60_000);
    expect(b.creations(ALICE, AT)).toBeNull();
  });

  it("answers new only when every day's digest is there, complete and has folded its whole day", async () => {
    const store = new MemoryStore();
    const from = AT - BASELINE_DAYS * DAY;
    await ranEveryDay(store, from, AT);
    const b = await readCreatorBaselines(store, AT, AT + 60_000);
    expect(b.creations(ALICE, AT)).toBe("new");
    // Networks and night activity are never `new`: the intake keeps writes, not a principal's reads.
    expect(b.network(ALICE, "203.0.113.9", AT)).toBeNull();

    // An index object of some day that its digest did not fold: that day is not proved, so nothing is new.
    const gap = AT - 10 * DAY;
    await intakeRun(store, gap, [envelope(mint(gap + 1000, { userIdentity: user("carol") }))]);
    expect((await readCreatorBaselines(store, AT, AT + 60_000)).creations(ALICE, AT)).toBeNull();

    // A missing day: the intake did not run that day.
    const s2 = new MemoryStore();
    await ranEveryDay(s2, from, AT);
    s2.objects.delete(digestKey(iso(AT - 5 * DAY).slice(0, 10)));
    expect((await readCreatorBaselines(s2, AT, AT + 60_000)).creations(ALICE, AT)).toBeNull();
  });

  it("answers seen for a creation inside the window on the day that holds its start, behind an earlier one", async () => {
    const store = new MemoryStore();
    const from = AT - BASELINE_DAYS * DAY;
    // The window starts at 02:00 that day: one creation before it (00:10), one inside it (16:00).
    const dayStart = Date.parse(`${iso(from).slice(0, 10)}T00:00:00Z`);
    for (const t of [dayStart + 10 * 60_000, dayStart + 16 * 3_600_000]) {
      await intakeRun(store, t, [envelope(mint(t))]);
      expect(await foldCreators(store, t + 60_000)).toBe("ok");
    }
    await ranEveryDay(store, from, AT);
    const b = await readCreatorBaselines(store, AT, AT + 60_000);
    expect(b.creations(ALICE, AT)).toBe("seen");
    expect(b.network(ALICE, PUBLIC_IP, AT)).toBe("seen");
  });

  it("writes today's digest even when nothing was indexed, and none for a day the intake never ran", async () => {
    const store = new MemoryStore();
    expect(await foldCreators(store, AT)).toBe("ok");
    expect(await store.get(digestKey(iso(AT).slice(0, 10)))).not.toBeNull();
    expect(await store.get(digestKey(iso(AT - DAY).slice(0, 10)))).toBeNull();
  });
});
