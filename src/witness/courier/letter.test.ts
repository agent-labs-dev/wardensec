import { describe, expect, it } from "vitest";
import { gateMail } from "../../notify/deliver.js";
import { DeliveryRound, freshBook } from "../../notify/delivery.js";
import { letterDraft, letterDue } from "./letter.js";
import { frameMail } from "./mail.js";

// The push step's daily letter, built from the delivery book's day tally (src/notify/delivery.ts). Proof or silence: a
// day the book did not see whole prints "not read", never a count that covers less than it says.

const HOUR = 3_600_000;
const DAY0 = Date.parse("2026-10-20T07:00:00Z");
const counts = { new: 2, changed: 1, resolved: 1, open_critical: 0, open_high: 3 };
const GATE = { packs: ["core"] as const, canaries: ["wardensec-canary-7QmZ"] };

describe("the push step's daily letter", () => {
  it("is due at the first run at or after 07:00 UTC, once per UTC day", () => {
    const at = (s: string) => Date.parse(s);
    expect(letterDue(at("2026-10-20T06:59:59Z"), null, 0)).toBe(false);
    expect(letterDue(at("2026-10-20T07:00:00Z"), null, 0)).toBe(true);
    expect(letterDue(at("2026-10-20T18:00:00Z"), at("2026-10-20T07:00:00Z"), 0)).toBe(false);
    expect(letterDue(at("2026-10-21T03:00:00Z"), at("2026-10-20T07:00:00Z"), 0)).toBe(false);
    expect(letterDue(at("2026-10-21T07:10:00Z"), at("2026-10-20T07:00:00Z"), 0)).toBe(true);
  });

  it("prints the day's runs, findings and deliveries once the book has seen a whole day", () => {
    let book = freshBook(DAY0, null);
    for (let h = 0; h < 24; h++) {
      const r = new DeliveryRound(book, DAY0 + h * HOUR);
      r.tallyRun({
        profile: h === 0 ? "full" : "log",
        state: h === 5 ? "PARTIAL" : "COMPLETE",
        counts: h === 0 ? counts : { ...counts, new: 0, changed: 0, resolved: 0 },
        landed: h === 3 ? [{ kind: "suppress", keepers: 1 }] : [],
      });
      book = r.book;
    }
    const r = new DeliveryRound(book, DAY0 + 24 * HOUR);
    const draft = letterDraft(r.letterInput([]));
    expect(draft.subject).toBe("Daily report: 2 new findings, 0 critical open");
    expect(draft.lines).toContain("Runs: 1 Full scan and 22 Change checks complete, 1 failed.");
    expect(draft.lines).toContain("Findings: 2 new, 1 changed, 1 fixed. Open: 0 critical, 6 high.");
    expect(draft.lines).toContain("Signed records: 1 new (suppress), by 1 approver.");
    expect(draft.lines).toContain("Yesterday AWS accepted 0 mails; 0 of 0 webhooks were accepted.");
    expect(draft.lines.join(" ")).not.toMatch(/Watchdog/);
    // The mail gate carries it as a letter: fixed words, no link, nothing that reads as an account number.
    expect(gateMail(frameMail(draft, { install_seal: null }), "letter", GATE).ok).toBe(true);
    // The day starts again once it has gone.
    r.letterSent();
    expect(letterDraft(r.letterInput([])).lines.join(" ")).toMatch(/Not read: runs, findings/);
  });

  it("says not read, never zero, for a day the book did not see whole", () => {
    const r = new DeliveryRound(freshBook(DAY0, null), DAY0 + 2 * HOUR);
    r.tallyRun({ profile: "full", state: "COMPLETE", counts, landed: [] });
    const lines = letterDraft(r.letterInput([])).lines;
    // Not read is one line naming each part, never a zero and never a line per part.
    expect(lines.join(" ")).toMatch(/Not read: runs, findings, .*ledger/);
    expect(lines.some((l) => /^(Runs|Findings|Signed records): /.test(l))).toBe(false);
    expect(lines.some((l) => l.startsWith("Yesterday AWS accepted"))).toBe(false);
    expect(letterDraft(r.letterInput([])).subject).toBe("Daily report: findings not read");
  });
});
