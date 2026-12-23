import { describe, expect, it } from "vitest";
import type { Actor } from "../intel/actor.js";
import type { CaseNotice, CaseRecord } from "../run/steps/common.js";
import { frameMail } from "../witness/courier/mail.js";
import {
  attackEpisodeOpen,
  CASE_NOTICE_MAX,
  caseNoticeDraft,
  caseNoticeFacts,
  caseNoticeKey,
  caseNoticeOverflowDraft,
  caseNoticeText,
  casePath,
  caseRef,
  closedPages,
  dueCaseNotices,
  nextCaseNoticeLedger,
  sentSetOf,
} from "./case-notice.js";
import { gateMail } from "./deliver.js";

// A new Under attack or Blinded state is mailed at once, in code words and counts only, never an
// estate name, and every notice names the console page to read. The narrowed mail rule holds: no link, no ask; the gate
// passes every notice.

const CASE_ID = "3f9a2c1b".padEnd(64, "0");
const T = (min: number): string => new Date(Date.parse("2026-09-08T09:00:00Z") + min * 60_000).toISOString();
let n = 0;
const actor = (kind: Actor["kind"], entry: Actor["entry"], role: Actor["role_in_case"] = "member"): Actor => ({
  actor_id: `a/x${++n}`,
  kind,
  // Attacker-written names: none of them may reach the mail.
  value: (kind === "principal" ? "user-prod-payments-admin" : `cred-${n}`) as Actor["value"],
  first_seen: T(0),
  last_seen: T(0),
  entry,
  role_in_case: role,
  evidence: ["t/00000000-0000-4000-8000-000000000001"],
});

function record(over: Partial<CaseRecord["case"]> = {}, items = 3): CaseRecord {
  const actors = [
    actor("principal", "lineage", "origin"),
    actor("principal", "lineage"),
    actor("access_key", "lineage", "origin"),
    actor("access_key", "lineage", "child"),
    actor("access_key", "lineage", "child"),
    actor("session", "lineage"),
    actor("principal", "linked"),
    actor("source_ip", "linked"),
  ];
  return {
    case: { case_id: CASE_ID, status: "active_attack", severity: "critical", actors, blast_radius: null, ...over },
    case_sha256: "c".repeat(64),
    status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: T(5) },
    phase: { phase: "live", dark: [] },
    plan_request: {
      case_id: CASE_ID,
      case_sha256: "c".repeat(64),
      built_at: T(10),
      urgency: "active_attack",
      requests: Array.from({ length: items }, () => ({}) as never),
      because: {},
      context: [],
      not_suggested: [],
    },
    active_since: T(5),
  } as unknown as CaseRecord;
}
const notice = (kind: CaseNotice["kind"], since = T(5), dark: string[] = []): CaseNotice => ({
  case_id: CASE_ID as CaseNotice["case_id"],
  kind,
  severity: "critical",
  dark,
  at: T(10),
  since,
});
const gate = { packs: [], canaries: [] };
const framed = (d: { subject: string; lines: readonly string[] }) => frameMail(d, { install_seal: null });

describe("caseNoticeDraft: Under attack", () => {
  const f = caseNoticeFacts(record(), notice("under_attack"), { mode: "defend", state: "preparing" });
  const d = caseNoticeDraft(f);

  it("says what the case is in code words and counts", () => {
    expect(caseRef(CASE_ID)).toBe("k-3f9a2c1b");
    expect(d.subject).toBe("Under attack: case k-3f9a2c1b");
    const body = d.lines.join(" ");
    // The first line is when it began, not the subject again.
    expect(d.lines[0]).toBe("Under attack since 8 Sep 2026, 09:05 UTC, severity critical.");
    expect(body).toContain("Under attack since 8 Sep 2026, 09:05 UTC, severity critical.");
    expect(body).toContain("What the attacker holds: 3 keys (2 minted by the attacker), 2 principals, 1 session.");
    expect(body).not.toContain("0 workloads");
    expect(body).toContain("1 more actor is linked by behavior only and is not in the response.");
    expect(body).toContain("What the attacker can reach: not checked yet.");
    expect(body).toContain("Defend is preparing a response plan.");
  });

  it("names the console page instead of linking to it, and asks for nothing", () => {
    expect(d.lines[1]).toBe("Read case k-3f9a2c1b on the Cases page of your console.");
    const verdict = gateMail(framed(d), "notice", gate);
    expect(verdict.ok).toBe(true);
  });

  it("never carries an actor's name, whatever the attacker called it", () => {
    const text = [d.subject, ...d.lines, caseNoticeText(f)].join("\n");
    expect(text).not.toMatch(/user-|cred-|payments|prod/);
  });

  it("dates an inventory-only attack from its first observation", () => {
    const r = { ...record({ opened_at: T(1), updated_at: T(9) }), active_since: null };
    const body = caseNoticeText(caseNoticeFacts(r, notice("under_attack", T(9)), { mode: "defend", state: "none" }));
    expect(body).toContain("First observed 8 Sep 2026, 09:01 UTC, severity critical.");
    expect(body).not.toContain("Under attack since");
    expect(body).not.toContain("09:09 UTC");
  });

  it("says so when no act is proposed", () => {
    const none = caseNoticeDraft(
      caseNoticeFacts(record({}, 0), notice("under_attack"), { mode: "defend", state: "none" }),
    );
    expect(none.lines.join(" ")).toContain("No response plan was recorded for this scan.");
  });
});

describe("caseNoticeDraft: Blinded", () => {
  const d = caseNoticeDraft(
    caseNoticeFacts(record(), notice("blinded", T(2), ["trail:123456789012:us-east-1"]), {
      mode: "defend",
      state: "preparing",
    }),
  );

  it("names the case in Cases and the condition that clears blindness", () => {
    expect(d.subject).toBe("Blinded: case k-3f9a2c1b, 1 log source went dark");
    const body = d.lines.join(" ");
    expect(d.lines[0]).toBe("Blinded since 8 Sep 2026, 09:02 UTC: 1 log source went dark.");
    expect(body).toContain("In Cases, look for k-3f9a2c1b with the Blinded label.");
    expect(d.lines).toContain("Case page: /c/k-3f9a2c1b");
    expect(body).toContain("The case stays Blinded until a check verifies coverage for its actors.");
    // The dark source's id names an account: it never reaches the mail.
    expect(body).not.toContain("123456789012");
    expect(gateMail(framed(d), "notice", gate).ok).toBe(true);
  });
});

describe("dueCaseNotices: a state is mailed once, whichever run first builds its case", () => {
  const ns = [notice("under_attack", T(5)), notice("blinded", T(2), ["trail:x"])];

  // The rule was "since falls inside this run's window", which never mailed a case first built a run after its state
  // began. The subject is now the sent ledger: a notice is due until a run has delivered it.
  it("sends every notice no run has delivered, Blinded first", () => {
    expect(dueCaseNotices(ns, new Set()).due.map((x) => x.kind)).toEqual(["blinded", "under_attack"]);
    expect(dueCaseNotices(ns, new Set([caseNoticeKey(ns[1] as CaseNotice)])).due.map((x) => x.kind)).toEqual([
      "under_attack",
    ]);
    expect(dueCaseNotices(ns, new Set(ns.map(caseNoticeKey))).due).toEqual([]);
  });

  it("sends every current state when the ledger did not read: a repeat, never a drop", () => {
    expect(dueCaseNotices(ns, null).due).toHaveLength(2);
    expect(sentSetOf({ v: 2 })).toBeNull();
    expect(sentSetOf(null)).toEqual(new Set());
  });

  it("mails a case built a run after its state began exactly once", () => {
    // Run N (10:00-10:15) read no case seed; the trail stopped at 10:05. Run N+1 (10:15-10:30) builds the case.
    const stop = "2026-09-08T10:05:00.000Z";
    const late = notice("blinded", stop, ["trail:x"]);
    let raw: unknown = null; // the ledger as run N left it: nothing delivered yet.
    const runN1 = dueCaseNotices([late], sentSetOf(raw));
    expect(runN1.due).toEqual([late]);
    raw = nextCaseNoticeLedger(raw, runN1.due, "2026-09-08T10:30:00.000Z");
    // Run N+2 sees the same state: already delivered, so not mailed again; nor is it counted as held back.
    const runN2 = dueCaseNotices([late], sentSetOf(raw));
    expect(runN2).toEqual({ due: [], held: 0 });
    // The case leaves the state and enters it again later: a new `since` is a new notice.
    const again = notice("blinded", "2026-09-08T11:00:00.000Z", ["trail:x"]);
    expect(dueCaseNotices([again], sentSetOf(raw)).due).toEqual([again]);
  });

  it("forgets identities past the keep window and never parses an attacker-shaped ledger", () => {
    const old = notice("under_attack", "2026-07-01T00:00:00.000Z");
    const l = nextCaseNoticeLedger(null, [old, notice("blinded", T(2))], T(60));
    expect(l.sent.map((e) => e.key)).toEqual([caseNoticeKey(notice("blinded", T(2)))]);
    expect(sentSetOf({ v: 1, sent: [{ key: "x", since: "not a time" }] })).toBeNull();
  });

  it("caps the mails one run sends, worst first, and holds the rest for the next run", () => {
    const many = Array.from({ length: CASE_NOTICE_MAX + 4 }, (_, i) => ({
      ...notice("under_attack", T(5)),
      case_id: `${String(i).padStart(8, "0")}`.padEnd(64, "0") as CaseNotice["case_id"],
    }));
    const first = dueCaseNotices(many, new Set());
    expect(first.due).toHaveLength(CASE_NOTICE_MAX);
    expect(first.held).toBe(4);
    const over = caseNoticeOverflowDraft(first.held);
    expect(over?.subject).toBe("4 more cases under attack or blinded");
    expect(gateMail(framed(over as NonNullable<typeof over>), "notice", gate).ok).toBe(true);
    expect(caseNoticeOverflowDraft(0)).toBeNull();
    // The held ones were never delivered one by one, so the next run mails them.
    const next = dueCaseNotices(many, sentSetOf(nextCaseNoticeLedger(null, first.due, T(10))));
    expect(next).toEqual({ due: many.slice(CASE_NOTICE_MAX), held: 0 });
  });
});

describe("an attack episode ends at a close the ledger records beside its page", () => {
  const page = (since: string) => caseNoticeKey(notice("under_attack", since));
  it("marks the open pages of each case the run closed, once, and a marked page is no longer open", () => {
    const sent = new Set([page(T(5)), caseNoticeKey(notice("blinded", T(2)))]);
    expect(attackEpisodeOpen(sent, CASE_ID)).toBe(true);
    const marks = closedPages(sent, [CASE_ID, CASE_ID]);
    expect(marks).toEqual([{ case_id: CASE_ID, since: T(5) }]);
    // Another case closed marks nothing; an unread ledger marks nothing.
    expect(closedPages(sent, ["f".repeat(64)])).toEqual([]);
    expect(closedPages(null, [CASE_ID])).toEqual([]);
    const l = nextCaseNoticeLedger(null, [notice("under_attack", T(5))], T(60), marks);
    const after = sentSetOf(l) as ReadonlySet<string>;
    expect(after.has(`${CASE_ID}|closed|${T(5)}`)).toBe(true);
    expect(attackEpisodeOpen(after, CASE_ID)).toBe(false);
    // Marked once: a second close finds nothing open.
    expect(closedPages(after, [CASE_ID])).toEqual([]);
    // The close is kept as long as its page and pruned with it.
    const old = nextCaseNoticeLedger(null, [notice("under_attack", "2026-07-01T00:00:00.000Z")], T(60), [
      { case_id: CASE_ID, since: "2026-07-01T00:00:00.000Z" },
    ]);
    expect(old.sent).toEqual([]);
  });
});

describe("every case notice names its own case page", () => {
  it("puts the case's console path on its own line in the attack and the Blinded mail, and gates both", () => {
    for (const kind of ["under_attack", "blinded"] as const) {
      const d = caseNoticeDraft(
        caseNoticeFacts(record(), notice(kind, T(2), kind === "blinded" ? ["trail:123456789012:us-east-1"] : []), {
          mode: "defend",
          state: "preparing",
        }),
      );
      expect(d.lines).toContain("Case page: /c/k-3f9a2c1b");
      expect(gateMail(framed(d), "notice", gate).ok).toBe(true);
    }
  });

  it("names no page for an id that is not a case id", () => {
    expect(casePath("k/3f9a2c1b")).toBeNull();
    expect(casePath(CASE_ID)).toBe("/c/k-3f9a2c1b");
  });
});
