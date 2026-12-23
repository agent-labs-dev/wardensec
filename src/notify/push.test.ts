import { describe, expect, it } from "vitest";
import { PRODUCT_LICENSE_FAILURES, WDL1_FAILURES } from "../authority/kernel/license.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import { gateOutbound } from "../llm/gate.js";
import type { LedgerCounts } from "../model/ledger.js";
import { BOARD_URL, notification, RUNBOOKS_URL } from "./__fixtures__/notification.js";
import { deliverySummary } from "./deliver.js";
import { type DeliveryOutcome, NotificationLine } from "./destination.js";
import { emailBody } from "./email.js";
import { neverPostNotification } from "./gate.js";
import { licenseLines } from "./license.js";
import { notificationLink, pushedNowhere, pushRecordOf, runNotification, runSummaryLine } from "./push.js";

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

// What a run hands the boundary. Two properties matter and neither is obvious from reading the code: the summary
// is built from integers and fixed words so an estate cannot write into the one free-text field a notification
// has, and the tally the ledger keeps can tell "nowhere to push" from "the push did not land".

function counts(over: Partial<LedgerCounts> = {}): LedgerCounts {
  return {
    new: 0,
    changed: 0,
    resolved: 0,
    reopened: 0,
    persisting: 0,
    unobserved: 0,
    suppressed: 0,
    learning: 0,
    shadow: 0,
    open_critical: 0,
    open_high: 0,
    by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
    ...over,
  };
}

const GATE = { packs: ["core"] as const, canaries: [], allowed_links: [BOARD_URL, RUNBOOKS_URL] };

describe("the one line every destination is handed", () => {
  it("is integers and fixed words, and says nothing on a quiet day but the zeros", () => {
    expect(runSummaryLine(counts())).toBe("0 new, 0 changed, 0 resolved; 0 open critical and 0 open high.");
    expect(runSummaryLine(counts({ new: 3, changed: 1, resolved: 2, open_critical: 1, open_high: 7 }))).toBe(
      "3 new, 1 changed, 2 resolved; 1 open critical and 7 open high.",
    );
    // Reopened is named only when it happened: a line that always carries every word is a line nobody reads.
    expect(runSummaryLine(counts({ reopened: 2 }))).toContain("2 reopened");
    expect(runSummaryLine(counts())).not.toContain("reopened");
  });

  const built = (n: number) =>
    runNotification({
      run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
      state: "COMPLETE",
      counts: counts({ new: n, changed: n, resolved: n, reopened: n, open_critical: n, open_high: n }),
      links: [...notificationLink("run bundle", BOARD_URL), ...notificationLink("runbooks", RUNBOOKS_URL)],
    });

  it("passes both walls on every count a run can produce", () => {
    // The gate is a wall, not a lottery: an install with Slack configured loses its digest the day the gate
    // refuses what this producer built, so the producer is held to the whole range a run can reach. A count is
    // findings, and a finding is a resource: eight digits is already a hundred million of them in one estate.
    for (const n of [0, 1, 9, 99, 1234, 999_999, 99_999_999]) {
      const value = built(n);
      expect(neverPostNotification(value, GATE), String(n)).toEqual([]);
      expect(gateOutbound(JSON.stringify(value), { canaries: [], packs: ["core"] }).ok, String(n)).toBe(true);
    }
  });

  it("names where the producer's guarantee ends: nine digits in the line reads as a telephone number", () => {
    // Kept as a test rather than a comment, so nobody widens the producer past this point without seeing it. The
    // detector is the one every outbound surface in this product runs, and a digest carrying a nine-digit number
    // has always been refused the same way; twelve digits is an account id on top. 10^8 findings is not a run.
    expect(neverPostNotification(built(999_999_999), GATE).map((v) => v.code)).toContain("SWEEP_HIT");
    expect(neverPostNotification(built(111_122_223_333), GATE).map((v) => v.code)).toContain("ACCOUNT_NUMBER");
  });

  it("drops a link nobody configured and caps a label rather than refusing the run", () => {
    expect(notificationLink("board", undefined)).toEqual([]);
    expect(notificationLink("board", "")).toEqual([]);
    expect(notificationLink("x".repeat(80), BOARD_URL)[0]?.label).toHaveLength(40);
  });
});

describe("what the ledger keeps about the round", () => {
  const outcome = (status: DeliveryOutcome["status"], id: DeliveryOutcome["id"]): DeliveryOutcome =>
    status === "delivered"
      ? { status, id, detail: "" }
      : status === "refused"
        ? { status, id, codes: [] }
        : { status, id, reason: "" };

  it("tells a run with nowhere to push from a run whose push did not land", () => {
    const nowhere = pushRecordOf([], [outcome("skipped", "slack"), outcome("skipped", "console")]);
    expect(nowhere).toEqual({ configured: [], delivered: 0, refused: 0, failed: 0, skipped: 2 });
    expect(pushedNowhere(nowhere)).toBe(true);

    const lost = pushRecordOf(["slack"], [outcome("failed", "slack"), outcome("skipped", "console")]);
    expect(lost).toEqual({ configured: ["slack"], delivered: 0, refused: 0, failed: 1, skipped: 1 });
    // Both leave `delivered: 0`, which is why `configured` has to exist: the two are not the same fact.
    expect(pushedNowhere(lost)).toBe(false);
  });

  it("counts the same four things the boundary's own summary does", () => {
    const outcomes = [outcome("delivered", "slack"), outcome("refused", "email"), outcome("skipped", "console")];
    const record = pushRecordOf(["slack", "email"], outcomes);
    const summary = deliverySummary(outcomes);
    expect({
      delivered: record.delivered,
      refused: record.refused,
      failed: record.failed,
      skipped: record.skipped,
    }).toEqual(summary);
  });
});

describe("the notification the run builds", () => {
  it("is parsed on the way out, so a field nobody declared never becomes a payload", () => {
    const n = runNotification({
      run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
      state: "PARTIAL",
      counts: counts({ new: 2 }),
      links: notificationLink("run bundle", BOARD_URL),
    });
    expect(n.kind).toBe("digest");
    expect(n.state).toBe("PARTIAL");
    expect(n.summary).toBe("2 new, 0 changed, 0 resolved; 0 open critical and 0 open high.");
    expect(Object.keys(n).sort()).toEqual(["counts", "kind", "links", "run_id", "state", "summary"]);
    // There is no evidence field and there never will be one: the structural half of the rule the gate enforces.
    expect("evidence" in n).toBe(false);
  });

  it("keeps at most the four links the interface admits", () => {
    const many = Array.from({ length: 9 }, () => ({ label: "board", url: BOARD_URL }));
    expect(runNotification({ ...notification(), links: many }).links).toHaveLength(4);
  });
});

// The license line: digest, e-mail and webhook carry one fixed-word line when the license is not `valid`, dates in
// words. The licensee, the estate and the free-text plan never leave the console.
describe("the license line a report carries", () => {
  const DAY = 86_400_000;
  const NOW = { early: Date.UTC(2027, 8, 20, 12), late: Date.UTC(2027, 8, 20, 12) };
  const summary = (over: Partial<NonNullable<LicenseStatus["license"]>> = {}) => ({
    license_id: "00000000-0000-4000-8000-000000000001",
    kid: "wd1-6540bc2b7d5f5437",
    plan: "defend-early",
    hub_account_id: null,
    issued_at: "2026-10-02T00:00:00Z",
    not_before: "2026-10-02T00:00:00Z",
    expires_at: "2027-10-02T00:00:00Z",
    ...over,
  });
  const valid: LicenseStatus = { state: "valid", position: 0, license: summary(), features: ["watch", "defend"] };
  const expiring: LicenseStatus = { ...valid, state: "expiring" };
  const expired: LicenseStatus = { ...valid, state: "expired" };
  const unlicensed: LicenseStatus = { state: "unlicensed" };

  it("says nothing while the license is valid, and one line in fixed words otherwise", () => {
    expect(licenseLines(valid, NOW)).toEqual([]);
    expect(licenseLines(null, NOW)).toEqual([]);
    expect(licenseLines(expiring, NOW)).toEqual(["License: Defend early access expires in 12 days, on 2 Oct 2027."]);
    expect(licenseLines({ ...expiring, license: summary({ expires_at: iso(NOW.early + DAY / 2) }) }, NOW)).toEqual([
      "License: Defend early access expires in 1 day, on 21 Sep 2027.",
    ]);
    expect(licenseLines(expired, NOW)).toEqual([
      "License expired on 2 Oct 2027: watching only; changes need a license.",
    ]);
    expect(licenseLines(unlicensed, NOW)).toEqual(["No license installed: watching only; changes need a license."]);
    expect(licenseLines({ state: "invalid", reason: "wrong_hub_account" }, NOW)).toEqual([
      "License not valid (wrong_hub_account): watching only; changes need a license.",
    ]);
  });

  it("never carries the free-text plan: an unknown id is named by its features", () => {
    const odd = { ...expiring, license: summary({ plan: "Example Ltd <b>" }) };
    expect(licenseLines(odd, NOW)[0]).toBe("License: Defend expires in 12 days, on 2 Oct 2027.");
    expect(licenseLines({ ...odd, features: ["watch"] }, NOW)[0]).toContain("License: Watch expires");
    expect(licenseLines({ ...expiring, license: summary({ plan: "community" }) }, NOW)[0]).toContain("Watch expires");
  });

  it("fits a notification line and passes both walls for every state and every failure name", () => {
    const statuses: LicenseStatus[] = [
      expiring,
      expired,
      unlicensed,
      ...[...WDL1_FAILURES, ...PRODUCT_LICENSE_FAILURES].map((reason): LicenseStatus => ({ state: "invalid", reason })),
    ];
    for (const s of statuses) {
      const lines = licenseLines(s, NOW);
      expect(lines, s.state).toHaveLength(1);
      for (const line of lines) expect(NotificationLine.safeParse(line).success, line).toBe(true);
      const n = runNotification({ ...notification(), links: notificationLink("run bundle", BOARD_URL), lines });
      expect(n.lines).toEqual(lines);
      expect(neverPostNotification(n, GATE), lines[0]).toEqual([]);
      expect(gateOutbound(JSON.stringify(n), { canaries: [], packs: ["core"] }).ok, lines[0]).toBe(true);
    }
  });

  // the Slack bot's chat message is gone with the bot; the e-mail body is the one place left.
  it("reaches the e-mail body, under the summary", () => {
    const n = runNotification({ ...notification(), lines: licenseLines(unlicensed, NOW) });
    const body = emailBody(n).split("\n");
    expect(body[0]).toBe(n.summary);
    expect(body[1]).toBe("No license installed: watching only; changes need a license.");
    // A valid license adds nothing anywhere: no key, no empty line.
    const quiet = runNotification({ ...notification(), lines: licenseLines(valid, NOW) });
    expect("lines" in quiet).toBe(false);
    expect(emailBody(quiet)).not.toContain("license");
  });
});
