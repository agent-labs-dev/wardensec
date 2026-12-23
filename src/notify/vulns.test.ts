import { describe, expect, it } from "vitest";
import { ACCOUNT_NUMBER, EVIDENCE_REF, HEX_RUN, MENTION, URL_IN_TEXT } from "./patterns.js";
import {
  type NoticeUnit,
  noticeKey,
  routeVulnNotices,
  SURGE_NOTICE_KEY,
  VULN_NOTICE_MAX,
  vulnDigestLines,
  vulnNoticeDraft,
  vulnNoticeText,
  vulnOverflowDraft,
} from "./vulns.js";

const unit = (over: Partial<NoticeUnit> = {}): NoticeUnit => ({
  key: "image\u0000sha256:acme-payments-prod",
  band: "fix_now",
  rule_id: "V-047",
  severity: "critical",
  malicious: false,
  held: false,
  workloads: 3,
  internet_facing: 3,
  advisories: ["CVE-2026-12345"],
  ...over,
});
const POSTING = new Set(["V-046", "V-047"]);
const route = (units: NoticeUnit[], over: Partial<Parameters<typeof routeVulnNotices>[0]> = {}) =>
  routeVulnNotices({ units, policy: { vuln_ids: false, posting: POSTING }, sent: new Set(), surge: null, ...over });
const wordsOf = (n: ReturnType<typeof route>["due"][number]) =>
  [vulnNoticeDraft(n).subject, ...vulnNoticeDraft(n).lines, vulnNoticeText(n)].join("\n");

describe("who is told, and when", () => {
  it("a Fix-now unit notifies at once once its rule has left shadow", () => {
    const r = route([unit()]);
    expect(r.due).toHaveLength(1);
    expect(r.keys).toEqual([noticeKey(unit().key, "V-047")]);
    expect(r.digest.fix_now_notified).toBe(1);
  });

  it("while the rule is in shadow the unit is in the digest's shadow section and nobody is mailed", () => {
    const r = route([unit()], { policy: { vuln_ids: false, posting: new Set(["V-046"]) } });
    expect(r.due).toEqual([]);
    expect(r.digest.shadow).toEqual({ "V-047": 1 });
    expect(vulnDigestLines(r.digest).join(" ")).toMatch(/V-047 is not posting yet/);
  });

  it("each rule follows its own shadow state", () => {
    const r = route([unit(), unit({ key: "k2", rule_id: "V-046", severity: "high" })], {
      policy: { vuln_ids: false, posting: new Set(["V-046"]) },
    });
    expect(r.due.map((d) => d.rule_id)).toEqual(["V-046"]);
    expect(r.digest.shadow).toEqual({ "V-047": 1 });
  });

  it("a held match never notifies and is not in the digest's counts; the surge itself notifies once", () => {
    const held = unit({ held: true });
    const r = route([held], { surge: { held_matches: 40 } });
    expect(r.due.map((d) => d.kind)).toEqual(["surge"]);
    expect(r.keys).toEqual([SURGE_NOTICE_KEY]);
    expect(r.digest.held).toBe(1);
    expect(r.digest.fix_now_notified).toBe(0);
    const again = route([held], { surge: { held_matches: 40 }, sent: new Set([SURGE_NOTICE_KEY]) });
    expect(again.due).toEqual([]);
  });

  it("other bands go into the digest as counts only", () => {
    const r = route([
      unit({ key: "a", band: "this_week", severity: "high" }),
      unit({ key: "b", band: "plan", severity: "medium" }),
      unit({ key: "c", band: "plan", severity: "medium" }),
      unit({ key: "d", band: "long_tail", severity: "low" }),
    ]);
    expect(r.due).toEqual([]);
    expect(r.digest).toMatchObject({ this_week: 1, plan: 2, long_tail: 1, fix_now_notified: 0 });
    expect(vulnDigestLines(r.digest)).toEqual(["Vulnerabilities: 1 this week, 2 to plan, 1 in the long tail."]);
  });

  it("mails a unit once: an earlier run's identity is skipped, an unread ledger repeats rather than drops", () => {
    const sent = new Set([noticeKey(unit().key, "V-047")]);
    expect(route([unit()], { sent }).due).toEqual([]);
    expect(route([unit()], { sent }).digest.fix_now_notified).toBe(1);
    expect(route([unit()], { sent: null }).due).toHaveLength(1);
  });

  it("caps the mails at the limit, worst first, and counts the rest", () => {
    const units = Array.from({ length: VULN_NOTICE_MAX + 3 }, (_, n) =>
      unit({ key: `u${String(n).padStart(2, "0")}`, severity: n === VULN_NOTICE_MAX + 2 ? "critical" : "high" }),
    );
    const r = route(units);
    expect(r.due).toHaveLength(VULN_NOTICE_MAX);
    expect(r.overflow).toBe(3);
    expect(r.due[0]?.severity).toBe("critical");
    expect(vulnOverflowDraft(0)).toBeNull();
    expect(vulnOverflowDraft(3)?.subject).toContain("3 more vulnerability notices");
  });
});

describe("the words", () => {
  it("are code words, the band and counts: no estate name, link, account, hash or mention", () => {
    const [n] = route([unit({ key: "image\u0000sha256:acme-payments-prod" })]).due;
    const text = wordsOf(n as never);
    expect(text).toContain("Exploited vulnerability (V-047, critical) on 3 internet-facing workloads");
    expect(text).toContain("open Warden");
    for (const re of [URL_IN_TEXT, ACCOUNT_NUMBER, EVIDENCE_REF, HEX_RUN, MENTION]) expect(text).not.toMatch(re);
    expect(text).not.toMatch(/acme|payments|sha256|CVE-/);
    expect(text).not.toMatch(/https?:|www\./);
    for (const line of vulnNoticeDraft(n as never).lines) expect(line.length).toBeLessThanOrEqual(80);
    expect(/^[\x20-\x7e\n]*$/.test(text)).toBe(true);
  });

  it("name the advisory only when notify.vuln_ids is on", () => {
    const off = route([unit()]).due[0];
    const on = route([unit()], { policy: { vuln_ids: true, posting: POSTING } }).due[0];
    expect(wordsOf(off as never)).not.toContain("CVE-2026-12345");
    expect(wordsOf(on as never)).toContain("Advisory CVE-2026-12345.");
  });

  it("show at most three ids, then a count, and drop any id that fails the advisory grammar", () => {
    const advisories = ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "bad id with spaces", "<script>", ""];
    const n = route([unit({ advisories })], { policy: { vuln_ids: true, posting: POSTING } }).due[0];
    const text = wordsOf(n as never);
    expect(text).toContain("Advisory CVE-1, CVE-2, CVE-3 and 2 more.");
    expect(text).not.toMatch(/script|spaces/);
  });

  it("say a malicious package and a lone workload plainly, and keep the singular", () => {
    const n = route([unit({ malicious: true, internet_facing: 0, workloads: 1 })]).due[0];
    expect(vulnNoticeDraft(n as never).subject).toBe("Warden: Malicious package (V-047, critical) on 1 workload");
  });

  it("describe a surge by its count and name the page, not a flaw", () => {
    const n = route([], { surge: { held_matches: 12 } }).due[0];
    const text = wordsOf(n as never);
    expect(text).toContain("12 matches");
    expect(text).not.toMatch(/CVE|V-04/);
  });
});
