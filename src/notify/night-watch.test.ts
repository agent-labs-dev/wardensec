import { describe, expect, it } from "vitest";
import type { DefendActFact } from "../analytics/facts.js";
import { isSelfCode, selfCodeArea, selfCodeSpec } from "../rules/selfcodes/index.js";
import { DEACTIVATE, type OrderAction, type Target, USER_QUARANTINE } from "../verifier/standing/derive.js";
import type { NightDecision, NightTarget } from "../verifier/standing/night-watch.js";
import { neverPostBytes } from "./gate.js";
import {
  actRef,
  minuteIn,
  morningReport,
  morningReportDue,
  NIGHT_WATCH_CHANNELS,
  type NightActFact,
  nightWatchPage,
  nightWatchPages,
  nightWatchSignal,
  orderRef,
} from "./night-watch.js";

// (6.2 "Alarms", "Morning report"): a page per firing on every channel, in code words and counts only; the morning
// report with each act's Undo and Undo all (critical, the 30-minute early-revert hold).

const ORDER = "0badc0de".repeat(8);
const ACCT = "111122223333";
const EVENT = {
  account: ACCT,
  region: "us-east-1",
  event_id: "6f1c2a9e-1b2c-4d3e-8f9a-0b1c2d3e4f50",
  event_time: "2026-10-20T03:12:40Z",
  sha256: "e".repeat(64),
};

const key = (n: number): Target => ({
  kind: "access_key",
  account: ACCT,
  key_id: `AKIAEXAMPLE0000000${n}0`,
  user_name: `victim-${n}`,
});
const origin: Target = {
  kind: "user",
  account: ACCT,
  arn: `arn:aws:iam::${ACCT}:user/mallory`,
  unique_id: "AIDAEXAMPLEMALLORY01",
};

function t(target: Target, role: "offspring" | "origin", action: OrderAction = DEACTIVATE): NightTarget {
  return { order: ORDER, delivery: "eventbridge", event: EVENT, target, action, time_box_s: 3600, role };
}

type Firing = Exclude<NightDecision, { readonly outcome: "ignore" }>;
function firing(over: Partial<Firing> = {}): NightDecision {
  return {
    outcome: "fire",
    trigger: "V-004::Access key minted on another user",
    creator: { unusual: true, signals: ["first_night_activity_30d"] },
    fire: [1, 2, 3, 4].map((n) => t(key(n), "offspring")),
    held: [{ ...t(origin, "origin", USER_QUARANTINE), hold: "origin" }],
    too_old: 0,
    slots: [],
    alarms: ["DEFEND_ORDER_HELD"],
    ...over,
  };
}

const words = (d: NightDecision) => {
  const p = nightWatchPage({ decision: d, order_hash: ORDER, time_zone: "UTC" });
  if (p === null) throw new Error("no page");
  return { p, text: [p.draft.subject, ...p.draft.lines].join(" ") };
};

describe("night watch pages", () => {
  it("says what it froze in code words and counts, when, why the creator looked unusual, and offers the origin", () => {
    const { p, text } = words(firing());
    expect(text).toContain(
      "Night watch requested containment of 4 keys after activity by a principal that was never active at night in the last 30 days starting at 03:12.",
    );
    expect(text).toContain("The caller was held for an approver.");
    expect(text).toContain(`Order ${orderRef(ORDER)}, NIGHT_WATCH_FIRED.`);
    expect(p.draft.subject).toBe("Warden night watch requested containment of 4 keys");
    expect(p).toMatchObject({ frozen: 0, held: 1, code: "NIGHT_WATCH_FIRED" });
    expect(p.channels).toEqual(["email", "webhook", "pager"]);
    expect(NIGHT_WATCH_CHANNELS).toEqual(["email", "webhook", "pager"]);
  });

  it("reports the standing order's 24-hour cutoff and the cited IAM history generation", () => {
    const sha256 = "a".repeat(64);
    const page = nightWatchPage({
      decision: firing({ creator: { unusual: true, signals: ["no_creation_before_24h"] } }),
      order_hash: ORDER,
      template: "T1-fresh-key",
      time_zone: "UTC",
      history: {
        account: ACCT,
        creator: "b".repeat(32),
        generation: { number: 5, attempt: EVENT.event_id, sha256 },
        reason: null,
        trigger_at: Date.parse(EVENT.event_time),
        trigger_sha256: EVENT.sha256,
      },
    });
    const lines = page?.draft.lines.join(" ") ?? "";
    expect(lines).toContain("a caller Warden has not seen do it before the past 24 hours");
    expect(lines).not.toContain("reaches back 30 days");
    expect(lines).toContain(`Generation: 5, SHA-256 ${sha256}.`);
  });

  it("explains the owner tag once on an ordinary firing and a protected hold", () => {
    const held = firing({ outcome: "hold", fire: [], held: [{ ...t(key(1), "offspring"), hold: "protected" }] });
    for (const decision of [firing(), held]) {
      expect(words(decision).text.match(/hold tag on its user until undo removes it/g)).toHaveLength(1);
    }
  });

  it("carries no environment text: no user, key, account, ARN, region or event id, and passes the mail gate", () => {
    const { text } = words(firing());
    for (const s of ["victim-", "mallory", "AKIA", "AIDA", ACCT, "arn:aws", "us-east-1", EVENT.event_id]) {
      expect(text, s).not.toContain(s);
    }
    expect(neverPostBytes(text, [], { packs: [], canaries: [], allowed_links: [] })).toEqual([]);
  });

  it("reads the minute in the approver's time zone", () => {
    expect(minuteIn("2026-10-20T03:12:40Z", "Europe/Berlin")).toBe("05:12");
    expect(minuteIn("2026-10-20T03:12:40Z", "Not/AZone")).toBe("03:12 UTC");
  });

  it("pages a firing held whole, saying why nothing was frozen", () => {
    const held = firing({
      outcome: "hold",
      fire: [],
      creator: { unusual: false, why: "automation" },
      held: [
        { ...t(key(1), "offspring"), hold: "creator_automation" as never },
        { ...t(origin, "origin", USER_QUARANTINE), hold: "origin" },
      ],
    } as never);
    const { p, text } = words(held);
    expect(text).toContain("Night watch held 1 key for an approver after activity by a principal starting at 03:12.");
    expect(text).toContain("It did not act because the principal that made them is on the order's automation list.");
    expect(p.draft.subject).toBe("Warden night watch held 1 key for you");
  });

  it("counts kinds apart: users, roles and console passwords", () => {
    const user = (n: number): Target => ({
      kind: "user",
      account: ACCT,
      arn: `arn:aws:iam::${ACCT}:user/u${n}`,
      unique_id: `AIDAEXAMPLEU0000000${n}`,
    });
    const role: Target = {
      kind: "role",
      account: ACCT,
      arn: `arn:aws:iam::${ACCT}:role/r`,
      unique_id: "AROAEXAMPLER00000001",
    };
    const { text } = words(firing({ fire: [t(user(1), "offspring"), t(user(2), "offspring"), t(role, "offspring")] }));
    expect(text).toContain("requested containment of 2 users and 1 role after activity");
  });

  it("pages nothing for a rehearsal or an ignored event, and once per firing however often it is judged", () => {
    expect(
      nightWatchPage({ decision: firing({ outcome: "rehearse" }), order_hash: ORDER, time_zone: "UTC" }),
    ).toBeNull();
    expect(
      nightWatchPage({
        decision: { outcome: "ignore", why: "outside_window", alarms: [] },
        order_hash: ORDER,
        time_zone: "UTC",
      }),
    ).toBeNull();
    const one = { decision: firing(), order_hash: ORDER, time_zone: "UTC" };
    const other = {
      decision: firing({
        fire: [t(key(9), "offspring")].map((x) => ({ ...x, event: { ...EVENT, sha256: "f".repeat(64) } })),
      }),
      order_hash: ORDER,
      time_zone: "UTC",
    };
    const pages = nightWatchPages([one, one, other]);
    expect(pages).toHaveLength(2);
    expect(new Set(pages.map((p) => p.key)).size).toBe(2);
  });

  it("raises NIGHT_WATCH_FIRED (high) per page, with counts and the order's reference only", () => {
    const { p } = words(firing());
    expect(nightWatchSignal(p, ACCT as never)).toEqual({
      code: "NIGHT_WATCH_FIRED",
      account: ACCT,
      subject: `order:${orderRef(ORDER)}`,
      facts: { frozen: 0, held: 1 },
    });
    expect(isSelfCode("NIGHT_WATCH_FIRED")).toBe(true);
    expect(selfCodeArea("NIGHT_WATCH_FIRED")).toBe("defend");
    expect(selfCodeSpec("NIGHT_WATCH_FIRED").band).toEqual(["high", "high"]);
  });
});

describe("the morning report", () => {
  const act = (
    n: number,
    end: DefendActFact["end"],
    over: Partial<DefendActFact> = {},
  ): DefendActFact & NightActFact => ({
    act12: `${n}`.padStart(12, "a"),
    action: DEACTIVATE,
    class: "standard",
    source: "standing",
    order12: ORDER.slice(0, 12),
    night: "2026-10-19",
    t: { accepted: "2026-10-20T03:13:00Z", applied: "2026-10-20T03:13:05Z", renewed: [] },
    end,
    history: [
      "standing_fired",
      "intent",
      "applied",
      "read_back_ok",
      ...(end === "reverted_early" ? ["reverted"] : []),
    ].map((kind, seq) => ({ kind, seq })),
    ...over,
  });

  it("keeps an accepted firing awaiting verification out of both undo counts", () => {
    const firing = { ...act(1, "live"), history: [{ kind: "standing_fired" }, { kind: "applied" }] };
    const report = morningReport({ order_hash: ORDER, time_zone: "UTC", night: "2026-10-19", acts: [firing] });
    expect(report.acts[0]?.live).toBe(false);
    expect(report.acts[0]?.undo).toBeNull();
    expect(report.undo_all).toBeNull();
    expect(report.draft.lines.join(" ")).toContain("The write outcome is pending verification.");
  });

  it.each([
    { history: [{ kind: "read_back_ok" }, { kind: "held_contested" }], sentence: "The hold is contested." },
    {
      history: [{ kind: "read_back_ok" }, { kind: "read_back_failed", outcome: "FenceMismatch" }],
      sentence: "The hold is contested.",
    },
    { history: null, sentence: "The action’s current state could not be read." },
    { history: [{ kind: "compensated", outcome: "NoMutation" }], sentence: "The action never started." },
    { history: [{ kind: "intent" }, { kind: "step_failed" }], sentence: "A step failed." },
    { history: [{ kind: "read_back_ok" }, { kind: "revert_accepted" }], sentence: "Undo is in progress." },
  ])("reports the firing without an Undo when it reads $sentence", ({ history, sentence }) => {
    const report = morningReport({
      order_hash: ORDER,
      time_zone: "UTC",
      night: "2026-10-19",
      acts: [{ ...act(1, "live"), history }],
    });
    expect(report.acts[0]).toMatchObject({ live: false, undo: null });
    expect(report.undo_all).toBeNull();
    expect(report.draft.lines.join(" ")).toContain(sentence);
  });

  it("names a session cutoff in the plain words, not the signed ones", () => {
    const r = morningReport({
      order_hash: ORDER,
      time_zone: "UTC",
      night: "2026-10-19",
      acts: [act(1, "live", { action: "aws.iam.user.fence" as DefendActFact["action"] })],
    });
    const text = r.draft.lines.join(" ");
    expect(text).toContain("Cut off user sessions");
    expect(text).not.toMatch(/\bFence\b/);
  });

  it("lists every act of the night with its Undo, and Undo all as one critical bulk revert held 30 minutes", () => {
    const r = morningReport({
      order_hash: ORDER,
      time_zone: "UTC",
      night: "2026-10-19",
      acts: [
        act(1, "live"),
        act(2, "reverted_early"),
        act(3, "live", { order12: "ffffffffffff" }),
        act(4, "live", { source: "manual" }),
        act(5, "refused"),
        // the same order's act of another night is not last night's, and Undo all leaves it alone.
        act(6, "live", { night: "2026-10-18" }),
      ],
    });
    expect(r.acts).toEqual([
      { act12: act(1, "live").act12, live: true, undo: `/defend/a/${act(1, "live").act12}/undo` },
      { act12: act(2, "live").act12, live: false, undo: null },
    ]);
    expect(r.undo_all).toEqual({
      acts: [act(1, "live").act12],
      order12: ORDER.slice(0, 12),
      night: "2026-10-19",
      class: "critical",
      solo_hold_s: 1800,
      page: "/defend/undo-all",
    });
    const text = r.draft.lines.join(" ");
    expect(text).toContain(
      `${actRef(act(1, "live").act12)}: Turn off access key at 03:13. In force: its effect was read back after the change.`,
    );
    expect(text).toContain("This action was undone.");
    expect(text).toContain("Undo all from last night");
    expect(text).toContain("waits 30 minutes");
    expect(
      neverPostBytes([r.draft.subject, ...r.draft.lines].join("\n"), [], {
        packs: [],
        canaries: [],
        allowed_links: [],
      }),
    ).toEqual([]);
  });

  it("offers no Undo all when nothing is in force", () => {
    const r = morningReport({ order_hash: ORDER, time_zone: "UTC", night: "2026-10-19", acts: [] });
    expect(r.undo_all).toBeNull();
    expect(r.draft.lines.join(" ")).toContain("recorded no firings last night");
  });

  it("is due once, at the window's end", () => {
    const w = { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" } as const;
    const at = (h: string) => Date.parse(`2026-10-20T${h}:00Z`);
    expect(morningReportDue(w, at("06:55"), at("07:00"))).toBe(true);
    expect(morningReportDue(w, at("07:00"), at("07:05"))).toBe(false);
    expect(morningReportDue(w, at("03:00"), at("03:05"))).toBe(false);
    expect(morningReportDue({ mode: "always" }, at("06:55"), at("07:00"))).toBe(false);
  });
});
