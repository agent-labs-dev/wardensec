import { describe, expect, it } from "vitest";
import type { CloudTrailLookupClient } from "../../awslite/svc/cloudtrail-lookup.js";
import type { Seen } from "../../rules/clauses/creator.js";
import { property } from "../../testing/rng.js";
import { delivered, T0 } from "./__fixtures__/night.js";
import { attachUserPolicy, mallory, role, template, user } from "./__fixtures__/templates.js";
import { type CallerBaselines, judgeCaller, readCallerHistory } from "./caller-history.js";

// The caller rule (T3, T4): an existing caller is unusual only when its own history of the template's call kind
// is new and at least `min` more signals are too, so one new network alone never makes a caller unusual.

const answers = (calls: Seen, network: Seen, creations: Seen = "seen"): CallerBaselines => ({
  creations: () => creations,
  network: () => network,
  nightActivity: () => "seen",
  calls: () => calls,
});

describe("the caller rule", () => {
  it("needs no history of the call kind and one more new signal; an unread answer is unknown", () => {
    const t = template("T3-escalation");
    const grant = attachUserPolicy(mallory(), "ops", "AdministratorAccess");
    expect(judgeCaller(t, grant, answers("seen", "new", "new"), T0)).toEqual({ unusual: false, why: "has_history" });
    expect(judgeCaller(t, grant, answers("new", "seen"), T0)).toEqual({ unusual: false, why: "too_few_signals" });
    expect(judgeCaller(t, grant, answers(null, "new"), T0)).toEqual({ unusual: false, why: "history_unknown" });
    expect(judgeCaller(t, grant, answers("new", null), T0)).toEqual({ unusual: false, why: "history_unknown" });
    expect(judgeCaller(t, grant, answers("new", "new"), T0)).toMatchObject({ unusual: true });
    expect(judgeCaller(t, grant, null, T0)).toEqual({ unusual: false, why: "history_unknown" });
  });

  it("an existing caller is unusual only with no history of the call kind and at least one more new signal", () => {
    const answers3: readonly Seen[] = ["new", "seen", null];
    const callers = [mallory(), user("onboard"), role("ci-deploy"), { ...role("person"), sessionContext: {} }];
    property({ seed: 0xca11e7, runs: 1500 }, (rand) => {
      const calls = rand.pick(answers3);
      const network = rand.pick(answers3);
      const b = answers(calls, network, rand.pick(answers3));
      const t = template(rand.pick(["T3-escalation", "T4-console-door"]));
      const raw = attachUserPolicy(rand.pick(callers), "eve", "AdministratorAccess");
      const v = judgeCaller(t, raw, b, T0);
      if (v.unusual) {
        expect(calls).toBe("new");
        expect(v.signals.length).toBeGreaterThanOrEqual(2);
      }
      if (calls !== "new") expect(v.unusual).toBe(false);
    });
  });
});

describe("verified caller history", () => {
  const t = template("T3-escalation");
  const detail = attachUserPolicy(mallory(), "ops", "AdministratorAccess");
  const trigger = delivered(detail);
  const row = (d: Record<string, unknown>) => ({
    eventId: String(d.eventID),
    eventName: String(d.eventName),
    eventSource: "iam.amazonaws.com",
    eventTime: new Date(String(d.eventTime)),
    accessKeyId: null,
    username: null,
    readOnly: "false",
    resources: [],
    cloudTrailEvent: JSON.stringify(d),
  });
  const one = row(detail);
  const past = row(attachUserPolicy(mallory(), "app", "ReadOnlyAccess", -60));
  // Settled: past the history lag, so an absence in the rows counts as new.
  const date = new Date(T0 + 31 * 60_000);
  const read = (lookupEvents: Pick<CloudTrailLookupClient, "lookupEvents">["lookupEvents"]) =>
    readCallerHistory(
      { lookupEvents },
      t,
      trigger,
      () => date.getTime(),
      () => Promise.resolve(),
    );
  it("checks every page and distinguishes a new call, a prior grant and a familiar network", async () => {
    const fresh = await read(async () => ({ items: [one], next: null, date }));
    expect(judgeCaller(t, detail, fresh, T0)).toMatchObject({ unusual: true });
    const history = await read(async (_, token) =>
      token ? { items: [past], next: null, date } : { items: [one], next: "next", date },
    );
    expect(judgeCaller(t, detail, history, T0)).toMatchObject({ why: "has_history" });
    const known = row({
      ...detail,
      eventID: past.eventId,
      eventName: "ListRoles",
      eventTime: past.eventTime.toISOString(),
    });
    const network = await read(async () => ({ items: [one, known], next: null, date }));
    expect(judgeCaller(t, detail, network, T0)).toMatchObject({ why: "too_few_signals" });
  });
  it("answers no new until the history has settled past the trigger, but a proved prior call counts at once", async () => {
    const early = new Date(T0 + 60_000);
    const readEarly = (lookupEvents: Pick<CloudTrailLookupClient, "lookupEvents">["lookupEvents"]) =>
      readCallerHistory(
        { lookupEvents },
        t,
        trigger,
        () => early.getTime(),
        () => Promise.resolve(),
      );
    const unsettled = await readEarly(async () => ({ items: [one], next: null, date: early }));
    expect(judgeCaller(t, detail, unsettled, T0)).toMatchObject({ why: "history_unknown" });
    const proved = await readEarly(async (_, token) =>
      token ? { items: [past], next: null, date: early } : { items: [one], next: "next", date: early },
    );
    expect(judgeCaller(t, detail, proved, T0)).toMatchObject({ why: "has_history" });
  });

  it("holds for missing triggers, gaps, wrong accounts, digest mismatches, unreadable pages and looping cursors", async () => {
    for (const items of [
      [],
      [one, one],
      [{ ...one, eventName: "Other" }],
      [row({ ...detail, recipientAccountId: "999999999999" })],
      [row({ ...detail, requestParameters: { userName: "other" } })],
    ])
      expect(await read(async () => ({ items, next: null, date }))).toBeNull();
    expect(await read(async () => ({ items: [one], next: null, date, gaps: 1 }))).toBeNull();
    expect(await read(async () => ({ items: [one], next: null, date: new Date(T0 - 1) }))).toBeNull();
    expect(await read(async (_, token) => ({ items: token ? [] : [one], next: "same", date }))).toBeNull();
    expect(
      await read(() => {
        throw Error("unread");
      }),
    ).toBeNull();
  });
});
