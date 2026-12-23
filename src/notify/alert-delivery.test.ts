import { describe, expect, it } from "vitest";
import { ALERT_DELIVERY_WORDS, alertDelivery, emailCheckFacts, type PagerRead } from "./alert-delivery.js";

const scan = (pager: PagerRead) => ({ pager, at: "2026-10-21T10:00:00Z" });
const checked = (items: Parameters<typeof emailCheckFacts>[0]["items"]) => ({
  at: "2026-10-22T10:00:00Z",
  facts: emailCheckFacts({ items }),
});

describe("alertDelivery", () => {
  it("uses a newer service read over the scan’s old subscription state", () => {
    const state = alertDelivery({
      scan: { at: "2026-11-27T12:00:00Z", pager: "none" },
      current: { at: "2026-11-27T13:00:00Z", pager: "confirmed" },
      defendWaiting: false,
    });
    expect(state.kind).toBe("test_needed");
    expect(state.current?.at).toBe("2026-11-27T13:00:00Z");
  });

  it("keeps a known missing subscriber visible during an unread refresh", () => {
    const current = { at: "2026-10-21T11:00:00Z", pager: "unread" } as const;
    expect(alertDelivery({ scan: scan("none"), current, defendWaiting: false }).kind).toBe("none");
    expect(alertDelivery({ scan: scan("confirmed"), current, defendWaiting: false }).kind).toBe("unread");
  });

  it("keeps subscription evidence distinct from the need for an inbox test", () => {
    expect(alertDelivery({ scan: scan("confirmed"), defendWaiting: false }).kind).toBe("test_needed");
    for (const pager of ["pending", "none", "unconfirmed", "cannot_page", "unread"] as const) {
      const d = alertDelivery({ scan: scan(pager), defendWaiting: false });
      expect(d.kind, pager).toBe(pager);
      expect(d.todo, pager).not.toBe("");
      for (const text of [d.status, d.sentence, d.todo]) {
        expect(text, pager).not.toMatch(/\bIn effect\b|Delivery OK|still names every case/);
      }
    }
    expect(ALERT_DELIVERY_WORDS.status.receipt_not_verified).not.toBe(ALERT_DELIVERY_WORDS.status.test_needed);
  });

  it("names A17 while Defend is chosen and the scan found no paging subscription", () => {
    const d = alertDelivery({ scan: scan("none"), defendWaiting: true });
    expect(d.kind).toBe("awaiting_defend");
    expect(d.todo).toContain("A17");
    expect(d.todo).toContain("Run it next");
    for (const pager of ["unconfirmed", "unread", "pending", "no_email"] as const) {
      expect(alertDelivery({ scan: scan(pager), defendWaiting: true }).kind).toBe(pager);
    }
    expect(alertDelivery({ scan: scan("confirmed"), defendWaiting: true }).kind).toBe("test_needed");
  });

  it("names authenticated confirmation and keeps unsubscribe protection unverified", () => {
    const check = checked([
      { subject: "wardensec-pager", reason: "sub_authenticated", detail: "2" },
      { subject: "wardensec-notice", reason: "no_email_subscription" },
    ]);
    const d = alertDelivery({ scan: scan("confirmed"), defendWaiting: false, check });
    expect(d.kind).toBe("protection_unverified");
    expect(d.check).toEqual({
      at: check.at,
      pager:
        "Pager topic: 2 confirmed email subscriptions, 0 awaiting confirmation. Of those confirmed, 2 were confirmed with an authenticated request. Unsubscribe protection is not verified.",
      notice: "Notice topic: no email subscriptions were found.",
    });
  });

  it("distinguishes an empty Pager email read from an absent route and retains worse scan evidence", () => {
    const check = checked([
      { subject: "wardensec-pager", reason: "no_email_subscription" },
      { subject: "wardensec-notice", reason: "sub_confirmed", detail: "1" },
    ]);
    expect(alertDelivery({ scan: scan("confirmed"), defendWaiting: false, check })).toMatchObject({
      kind: "no_email",
      check: {
        pager: "Pager topic: no email subscriptions were found.",
        notice:
          "Notice topic: 1 confirmed email subscription, 0 awaiting confirmation. Unsubscribe protection is not verified.",
      },
    });
    expect(alertDelivery({ scan: scan("cannot_page"), defendWaiting: false, check }).kind).toBe("cannot_page");
    const confirmed = checked([{ subject: "wardensec-pager", reason: "sub_authenticated", detail: "1" }]);
    expect(alertDelivery({ scan: scan("none"), defendWaiting: false, check: confirmed }).kind).toBe("none");
    expect(
      alertDelivery({
        scan: scan("none"),
        change: { ...scan("confirmed"), at: confirmed.at },
        defendWaiting: false,
      }).kind,
    ).toBe("none");
  });

  it("never puts the token's marker where a sentence goes on after it", () => {
    for (const group of [ALERT_DELIVERY_WORDS.todo, ALERT_DELIVERY_WORDS.sentence]) {
      for (const text of Object.values(group)) expect(text).not.toMatch(/Token\s*[:=]/i);
    }
  });
});

// The alarm's route and the topic's subscriptions are dated apart: a fresh SNS count never erases a route failure
// that no later alarm read has answered, and a route failure never hides what SNS counted.
describe("alertDelivery keeps the alarm route beside the subscriptions", () => {
  const OLD = "2026-12-06T16:00:00.000Z";
  const NOW = "2026-12-06T17:44:00.000Z";
  const NEW = "2026-12-06T17:50:00.000Z";
  const sns = (pager: PagerRead, active?: number) => ({ at: NOW, pager, ...(active === undefined ? {} : { active }) });
  const fail = (at: string, from: "scan" | "change" | "alarms" = "alarms") => ({ at, pages: false, from });
  const pages = (at: string) => ({ at, pages: true, from: "alarms" as const });
  const W = ALERT_DELIVERY_WORDS;
  it.each<[string, Parameters<typeof alertDelivery>[0], string, string | null]>([
    [
      "scan cannot page, SNS 1/0",
      { scan: scan("cannot_page"), current: sns("confirmed", 1), defendWaiting: false },
      "Cannot page",
      "Confirmed (1 active)",
    ],
    [
      "change check cannot page, SNS 2/0",
      { scan: null, change: { at: OLD, pager: "cannot_page" }, current: sns("confirmed", 2), defendWaiting: false },
      "Cannot page",
      "Confirmed (2 active)",
    ],
    [
      "earlier live alarm read cannot page, SNS 1/0",
      { scan: null, route: fail(OLD), current: sns("confirmed", 1), defendWaiting: false },
      "Cannot page",
      "Confirmed (1 active)",
    ],
    [
      "scan cannot page, newer alarm read pages, SNS 1/0",
      { scan: scan("cannot_page"), route: pages(OLD), current: sns("confirmed", 1), defendWaiting: false },
      "Confirmed (1 active)",
      null,
    ],
    [
      "earlier failure, newer alarm read pages",
      { scan: null, route: pages(NEW), current: sns("confirmed", 1), defendWaiting: false },
      "Confirmed (1 active)",
      null,
    ],
    // A scan's subscription verdict reads whatever topic the alarm names (Notice included), not the Pager ARN.
    [
      "newer scan finds confirmed subscriptions, the live alarm read failed before",
      { scan: { at: NEW, pager: "confirmed" }, route: fail(OLD), current: sns("confirmed", 1), defendWaiting: false },
      "Cannot page",
      "Confirmed (1 active)",
    ],
    [
      "newer change check finds confirmed subscriptions, the live alarm read failed before",
      {
        scan: null,
        change: { at: NEW, pager: "confirmed" },
        route: fail(OLD),
        current: sns("confirmed", 1),
        defendWaiting: false,
      },
      "Cannot page",
      "Confirmed (1 active)",
    ],
    [
      "live alarms do not page, SNS 0/1",
      { scan: null, route: fail(OLD), current: sns("pending"), defendWaiting: false },
      "Cannot page",
      W.status.pending,
    ],
    [
      "live alarms do not page, SNS 0/0",
      { scan: null, route: fail(OLD), current: sns("none"), defendWaiting: false },
      "Cannot page",
      W.status.none,
    ],
    [
      "scan cannot page, SNS unread",
      { scan: scan("cannot_page"), current: { at: NOW, pager: "unread" }, defendWaiting: false },
      "Cannot page",
      null,
    ],
    [
      "scan pending, live alarms do not page, SNS unread",
      { scan: scan("pending"), route: fail(NOW), current: { at: NOW, pager: "cannot_page" }, defendWaiting: false },
      "Cannot page",
      W.status.pending,
    ],
    [
      "no route failure, SNS 1/0, alarm read denied",
      { scan: null, current: sns("confirmed", 1), defendWaiting: false },
      "Confirmed (1 active)",
      null,
    ],
  ])("%s", (_, facts, status, beside) => {
    const d = alertDelivery(facts);
    expect(d.status).toBe(status);
    if (beside === null) expect(d.sentence).not.toContain("Pager subscriptions:");
    else expect(d.sentence).toContain(W.subscriptions_beside(beside));
    expect(d.sentence).not.toMatch(/could not verify/i);
  });
});
