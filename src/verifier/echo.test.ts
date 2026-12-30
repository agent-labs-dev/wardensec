import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { SEAL_WORDS, seal } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { KEY_CLASS_SHORT } from "../authority/words/keyclass.js";
import { displayWords } from "../defend/display-words.js";
import { ACT_ALERT_WORDS, ACT_MAIL_WORDS, ACTION_WORDS } from "../defend/words.js";
import { MAIL_RULE_LINES } from "../witness/courier/mail.js";
import { act12, actHash } from "./challenge.js";
import {
  EchoError,
  MAIL_FIRST_WORDS,
  MAIL_KINDS,
  type MailInput,
  mailContext,
  type PagerTopic,
  pagerMail,
  publishMail,
  SIGN_BEGIN,
  SIGN_END,
} from "./echo.js";
import { actBody, withClass } from "./testing/judge.js";

// The verifier's plain-text pager mail.

const CTX = { genesis_hash: "a".repeat(64) };
const K1 = "k_01J9ZK3Q8V5W2X7Y4N6M0P1R2S";
const K2 = "k_01J9ZK3Q8V5W2X7Y4N6M0P1R2T";
const BODY = actBody();
const TEXT = canon(BODY);
const HASH = actHash(TEXT);
const ARN = "arn:aws:iam::444455556666:role/ci-deployer";
const SEAL = seal(HASH)?.words.join(" ") ?? "";

const mail = (input: Partial<MailInput> & Pick<MailInput, "kind">): { subject: string; text: string } =>
  pagerMail({ body_c14n: TEXT, signers: [{ keeper: K1, key_class: "synced" }], ...input } as MailInput, CTX);

describe("the verifier's own e-mail", () => {
  it("draws the action's words as the reading layer does, never the signed coined words", () => {
    const item = (BODY.plan as { items: { action: string }[] }).items[0];
    const w = ACTION_WORDS[item?.action as keyof typeof ACTION_WORDS];
    const text = mail({ kind: "accepted", box_end: "2026-10-09T13:15:00Z" }).text;
    expect(text).toContain(`${displayWords(w.name)}: ${displayWords(w.does)}`);
    for (const a of Object.values(ACTION_WORDS)) expect(displayWords(a.name)).not.toMatch(/\bfence\b/i);
  });

  it("says APPROVED for a signed act and TEST RUN for a dry run, as its first word", () => {
    const acted = mail({ kind: "accepted", box_end: "2026-10-09T13:15:00Z" });
    expect(acted.text.split("\n")[0]).toBe("APPROVED");
    expect(acted.subject).toBe(`Warden APPROVED ${HASH.slice(0, 12)}`);
    const drillText = canon({ ...BODY, drill: true });
    const drill = pagerMail(
      {
        kind: "accepted",
        body_c14n: drillText,
        signers: [{ keeper: K1, key_class: "synced" }],
        box_end: "2026-10-09T13:15:00Z",
      },
      CTX,
    );
    expect(drill.text.split("\n")[0]).toBe("TEST RUN");
    expect(drill.text).toContain("Nothing was changed.");
    expect(drill.text).not.toContain("ACTED");
    expect(drill.text).not.toContain("Ends by itself");
    const passed = mail({ kind: "drill_passed" });
    expect(passed.text.split("\n")[0]).toBe("TEST RUN");
    expect(pagerMail({ kind: "standing_notice", ref: HASH, state: "pending" }, CTX).text.split("\n")[0]).toBe("ALERT");
  });

  // An event mail carries code words and counts, never an estate name: role names and tags
  // are attacker-written, so the target and its account stay on the console page. CONFIRM and HOLD keep the target, as
  // their own slices define.
  it.each([
    ["pending", "ALERT"],
    ["failed", "ALERT"],
    ["unverified", "ALERT"],
    ["frozen", "ACTED"],
    ["held", "HELD"],
  ] as const)("names the %s standing notice and its reference", (state, first) => {
    const notice = pagerMail({ kind: "standing_notice", state, ref: HASH }, CTX);
    const label = state === "held" ? "standing order" : "standing order action";
    expect(notice.subject).toBe(`Warden ${first} ${label} ${HASH.slice(0, 12)}`);
  });

  it("carries the action sentence, act12, the seal, the box end, the signers and where to read it, without the target or account", () => {
    const { text } = mail({ kind: "accepted", box_end: "2026-10-09T13:15:00Z" });
    expect(text).not.toContain(ARN);
    expect(text).not.toContain("ci-deployer");
    expect(text).not.toContain("Target:");
    expect(text).not.toContain("4444 5555 6666");
    expect(text).not.toContain("444455556666");
    for (const s of [
      ACTION_WORDS["aws.iam.role.quarantine"].does,
      `Action: ${HASH.slice(0, 12)}.0`,
      `Check words: ${SEAL}`,
      "Ends by itself: 9 Oct 2026, 13:15:00 UTC",
      `Signed by: ${K1} (${KEY_CLASS_SHORT.synced})`,
      "Open Defend in your console.",
    ])
      expect(text, s).toContain(s);
  });

  it("names every first word in its table, CONFIRM and HOLD among them", () => {
    expect([...MAIL_FIRST_WORDS]).toEqual([
      "APPROVED",
      "ACTED",
      "TEST RUN",
      "SIGN",
      "HELD",
      "UNDONE",
      "REVERTED",
      "ALERT",
      "CONFIRM",
      "HOLD",
      "ENDING",
    ]);
    const first = (m: { text: string }): string => m.text.split("\n")[0] ?? "";
    expect(first(pagerMail({ kind: "standing_notice", ref: HASH, state: "held" }, CTX))).toBe("HELD");
    expect(first(mail({ kind: "reverted" }))).toBe("REVERTED");
    expect(first(mail({ kind: "undone_externally" }))).toBe("UNDONE");
    for (const kind of ["revert_failed", "deviation"] as const) expect(first(mail({ kind }))).toBe("ALERT");
    expect(first(pagerMail({ kind: "bridge_renewal", act_hash: "a".repeat(64) }, CTX))).toBe("ALERT");
    expect(first(mail({ kind: "hold", hold_until: "2026-10-09T12:20:00Z" }))).toBe("HOLD");
    expect(first(pagerMail({ kind: "paused", until: "2026-10-09T13:00:00Z" }, CTX))).toBe("ALERT");
  });

  it("SIGN carries the canonical body as base64url between markers, and the signers' key classes", () => {
    const critical = canon(withClass(BODY, "critical"));
    const m = pagerMail(
      {
        kind: "pending_quorum",
        body_c14n: critical,
        signers: [
          { keeper: K1, key_class: "device_bound" },
          { keeper: K2, key_class: "attested_hardware" },
        ],
      },
      CTX,
    );
    expect(m.text.split("\n")[0]).toBe("SIGN");
    expect(m.text).toContain(
      `Signed by: ${K1} (${KEY_CLASS_SHORT.device_bound}), ${K2} (${KEY_CLASS_SHORT.attested_hardware})`,
    );
    expect(m.text).toContain(`Read request ${actHash(critical).slice(0, 12)} in Defend in your console.`);
    // Lines a mail system will not rewrap, and the exact bytes back for the terminal renderer.
    const lines = m.text.split("\n");
    const b = lines.indexOf(SIGN_BEGIN);
    const e = lines.indexOf(SIGN_END);
    expect(b).toBeGreaterThan(0);
    expect(e).toBeGreaterThan(b + 1);
    for (const l of lines.slice(b + 1, e)) expect(l).toMatch(/^[A-Za-z0-9_-]{1,76}$/);
    expect(Buffer.from(lines.slice(b + 1, e).join(""), "base64url").toString("utf8")).toBe(critical);
    // Only SIGN carries the body.
    expect(mail({ kind: "accepted", box_end: "2026-10-09T13:15:00Z" }).text).not.toContain(SIGN_BEGIN);
  });

  it("CONFIRM puts the action first and the four words inside the sentence; no other mail carries words", () => {
    const words = SEAL_WORDS.slice(200, 204) as string[];
    const m = mail({ kind: "confirm", words, valid_until: "2026-10-09T12:20:00Z" });
    expect(m.text.split("\n")[0]).toBe("CONFIRM");
    const sentence = m.text.split("\n")[1] ?? "";
    expect(sentence).toBe(`You signed: contain role ${ARN} in account 4444 5555 6666 for 1 hour.`);
    expect(m.text).toContain("Before typing, check that an approver can sign an undo");
    expect(m.text).toContain(`In your console, if you meant this action, type: ${words.join(" ")}.`);
    expect(m.text).toContain("Valid until: 9 Oct 2026, 12:20:00 UTC");
    expect(m.text).toContain(`Check words: ${SEAL}`);
    expect(m.text).toContain(`Signed by: ${K1} (${KEY_CLASS_SHORT.synced})`);
    expect(m.subject).not.toContain(words[0] as string);
    expect(m.text).toContain(`Install check words: ${seal(CTX.genesis_hash)?.words.join(" ")}`);
    expect(m.text).toContain("Your console's Ledger shows the same words on its first record.");
    expect(m.text.split("\n").slice(-2)).toEqual(MAIL_RULE_LINES);
    expect(m.text).not.toMatch(/https?:|[0-9]{4}-[0-9]{2}-[0-9]{2}T/);
    expect(() =>
      mail({ kind: "confirm", words: ["correct", "horse", "battery", "staple"], valid_until: "2026-10-09T12:20:00Z" }),
    ).toThrow(EchoError);
    expect(() => mail({ kind: "accepted", box_end: "2026-10-09T13:15:00Z", words } as never)).toThrow(EchoError);
  });

  // the four words of a dry run change nothing; its CONFIRM says so before the reader reaches the words.
  it("a dry run's CONFIRM says it is a dry run in its subject and first line; a real act's does not", () => {
    const words = SEAL_WORDS.slice(200, 204) as string[];
    const body_c14n = canon({ ...BODY, drill: true });
    const m = pagerMail(
      { kind: "confirm", body_c14n, signers: [], words, valid_until: "2026-10-09T12:20:00Z" } as MailInput,
      CTX,
    );
    const lines = m.text.split("\n");
    expect(m.subject).toBe("TEST RUN: Critical action signed (account ending 6666)");
    expect(lines[0]).toBe("TEST RUN");
    expect(lines[1]).toMatch(/^This is a test run\. Nothing will change\. You signed: contain role /);
    expect(lines[2]).toContain(`type: ${words.join(" ")}.`);
    const real = mail({ kind: "confirm", words, valid_until: "2026-10-09T12:20:00Z" });
    expect(real.subject).toBe("Critical action signed (account ending 6666)");
    expect(real.text).not.toContain("dry run");
  });

  it("ENDING names the act and its target, when its box ends, and says where to renew it", () => {
    const { subject, text } = mail({ kind: "ending", box_end: "2026-10-09T13:15:00Z" });
    const lines = text.split("\n");
    expect(lines[0]).toBe("ENDING");
    expect(subject).toBe(`Warden ENDING ${HASH.slice(0, 12)}`);
    expect(lines[1]).toContain("When it ends, Warden undoes it by itself");
    expect(text).toContain(`Target: ${ARN}`);
    expect(text).toContain("Ends by itself: 9 Oct 2026, 13:15:00 UTC");
    expect(lines).toContain(`To renew, open action ${HASH.slice(0, 12)} in Defend in your console.`);
    expect(lines.slice(-2)).toEqual(MAIL_RULE_LINES);
    expect(() => mail({ kind: "ending" })).toThrow(EchoError);
    expect(() =>
      pagerMail({ kind: "ending", body_c14n: canon({ ...BODY, drill: true }), box_end: "2026-10-09T13:15:00Z" }, CTX),
    ).toThrow(EchoError);
  });

  it("ENDING for a plan's steps names the plan and says where to renew it", () => {
    const plan_id = "01JC0000000000000000000001";
    const m = pagerMail({ kind: "plan_ending", plan_hash: HASH, plan_id, box_end: "2026-10-09T13:15:00Z" }, CTX);
    expect(m.subject).toBe(`Warden ENDING ${HASH.slice(0, 12)}`);
    expect(m.text.split("\n").slice(0, 5)).toEqual([
      "ENDING",
      ACT_MAIL_WORDS.plan_ending,
      `Plan: ${HASH.slice(0, 12)}`,
      "Ends by itself: 9 Oct 2026, 13:15:00 UTC",
      `To renew, open plan ${HASH.slice(0, 12)} in Defend in your console.`,
    ]);
    expect(() =>
      pagerMail({ kind: "plan_ending", plan_hash: HASH, plan_id: "x", box_end: "2026-10-09T13:15:00Z" }, CTX),
    ).toThrow(EchoError);
  });

  it("HOLD says when it takes effect, that it ends by itself, and both undo ways: Undo now in the console, then the printed undo", () => {
    const { text } = mail({ kind: "hold", hold_until: "2026-10-09T12:20:00Z" });
    expect(text).toContain(
      "It can take effect after 9 Oct 2026, 12:20:00 UTC. Once it applies, it ends by itself at the end of its time box.",
    );
    expect(text).toContain(`warden defend undo --print ${act12(HASH)}`);
    expect(text).toContain("use Undo now on its page in the console");
    expect(text).not.toMatch(/cancel/i);
    expect(text).toContain(`Signed by: ${K1} (${KEY_CLASS_SHORT.synced})`);
    expect(text).toContain(`Target: ${ARN}`);
  });

  it("HOLD on a held undo says an undo is held, not that an action will apply", () => {
    const revert = { ...actBody(), intent: "revert", act_ref: "7".repeat(64) } as Record<string, Json>;
    revert.plan = { ...(revert.plan as Record<string, Json>), intent: "revert" };
    const { text } = mail({ kind: "hold", body_c14n: canon(revert), hold_until: "2026-10-09T12:20:00Z" });
    expect(text).toContain("An undo is signed and held. It can take effect after 9 Oct 2026, 12:20:00 UTC.");
    expect(text).not.toContain("Once it applies");
  });

  it("CONFIRM on an undo or a renewal says what was signed, and is never a dry run's", () => {
    const words = SEAL_WORDS.slice(200, 204) as string[];
    for (const [intent, lead] of [
      ["revert", "You signed an undo of: contain role "],
      ["renew", "You signed a renewal of: contain role "],
    ] as const) {
      const b = { ...actBody(), intent, act_ref: "7".repeat(64), drill: true } as Record<string, Json>;
      b.plan = { ...(b.plan as Record<string, Json>), intent };
      const m = mail({ kind: "confirm", body_c14n: canon(b), words, valid_until: "2026-10-09T12:20:00Z" });
      expect(m.subject).toBe(`${intent === "revert" ? "Undo" : "Renewal"} signed (account ending 6666)`);
      expect(m.text.split("\n")[1]).toMatch(new RegExp(`^${lead}`));
      expect(m.text).not.toContain("dry run");
    }
  });

  it("builds only from a body that passed the strict ASCII parser, and never reads attacker text as a format", () => {
    // A body the parser refuses is not mailed.
    expect(() =>
      mail({ kind: "accepted", body_c14n: canon({ ...BODY, note: "x‮" }), box_end: "2026-10-09T13:15:00Z" }),
    ).toThrow(EchoError);
    expect(() => mail({ kind: "accepted", body_c14n: `${TEXT} `, box_end: "2026-10-09T13:15:00Z" })).toThrow(EchoError);
    // Format directives in the free text the parser allows never reach the mail, and a name full of the ARN's own
    // punctuation arrives verbatim.
    const open = ["$", "{"].join(""); // a template placeholder's opening, spelt so no linter reads it as one
    const odd = `arn:aws:iam::444455556666:role/%s-${open}x}`;
    expect(() =>
      mail({ kind: "accepted", body_c14n: canon(withTarget(odd)), box_end: "2026-10-09T13:15:00Z" }),
    ).toThrow(EchoError);
    const punct = "arn:aws:iam::444455556666:role/a+=,.@_-b".replace(",", "");
    const evil = canon({
      ...withTarget(punct),
      note: `%s%d%n {0} ${open}process.env} {{x}}`,
      evidence: { ...(BODY.evidence as Record<string, Json>), title: `%s %d ${open}a} {{b}}` },
    });
    const m = mail({ kind: "accepted", body_c14n: evil, box_end: "2026-10-09T13:15:00Z" });
    expect(m.text).not.toContain(punct);
    expect(m.text).not.toMatch(/%s|%d|%n|\{0\}|\$\{|\{\{/);
    // HOLD still names the target, and the name arrives verbatim there.
    const h = mail({ kind: "hold", body_c14n: evil, hold_until: "2026-10-09T12:20:00Z" });
    expect(h.text).toContain(`Target: ${punct}`);
    expect(h.text).not.toMatch(/%s|%d|%n|\{0\}|\$\{|\{\{/);
    // The module has no format function to misuse.
    const src = readFileSync(join(import.meta.dirname, "echo.ts"), "utf8");
    expect(src).not.toMatch(/node:util|\bformat\(|printf|%s|%d/);
  });

  it("words every kind when the authority record is unread, and says so", () => {
    const at = "2026-10-09T13:15:00Z";
    const plan = { plan_hash: HASH, plan_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S" };
    const act = { body_c14n: TEXT };
    const inputs: MailInput[] = [
      { kind: "accepted", ...act, box_end: at },
      { kind: "ending", ...act, box_end: at },
      ...(
        [
          "drill_passed",
          "pending_quorum",
          "reverted",
          "undone_externally",
          "deviation",
          "reasserted",
          "held_contested",
          "policy_tampered",
          "revert_held",
        ] as const
      ).map((kind) => ({ kind, ...act })),
      { kind: "revert_failed", act_hash: HASH, op: "detach_role_policy", reason: "" },
      { kind: "keeper_task", act_hash: HASH, op: "detach_role_policy" },
      { kind: "confirm", ...act, words: SEAL_WORDS.slice(0, 4), valid_until: at },
      { kind: "hold", ...act, hold_until: at },
      { kind: "plan_ending", ...plan, box_end: at },
      { kind: "acted", ...plan, tranche: "now", state: "complete", contained: 1, steps: 1, drill: false, ends: [] },
      { kind: "followed", plan_hash: HASH, outcome: "held", pending: 0, unconfirmed: 0, items: 0, held: 1, tasks: 0 },
      { kind: "standing_notice", ref: HASH, state: "failed" },
      { kind: "verified_item", act_hash: HASH },
      { kind: "never_started", act_hash: HASH },
      { kind: "bridge_renewal", act_hash: HASH },
      { kind: "act_alert", act_hash: HASH, alert: Object.keys(ACT_ALERT_WORDS)[0] as keyof typeof ACT_ALERT_WORDS },
      { kind: "held_ref", ref: HASH, plan: true, held: "revert_held" },
      { kind: "paused" },
    ];
    expect(new Set(inputs.map((i) => i.kind))).toEqual(new Set([...MAIL_KINDS, "held_ref", "paused"]));
    for (const input of inputs)
      expect(pagerMail(input, mailContext(null)).text, input.kind).toContain("Install check words not read.");
  });

  it("refuses an unknown kind, a malformed signer or time", () => {
    expect(() => mail({ kind: "applied" as never })).toThrow(EchoError);
    expect(() => mail({ kind: "reverted", signers: [{ keeper: "k_bad", key_class: "synced" }] })).toThrow(EchoError);
    expect(() => mail({ kind: "reverted", signers: [{ keeper: K1, key_class: "plastic" as never }] })).toThrow(
      EchoError,
    );
    expect(() => mail({ kind: "accepted", box_end: "2026-10-09 13:15" })).toThrow(EchoError);
    expect(() => mail({ kind: "accepted" })).toThrow(EchoError);
  });

  it("publishes through the topic and reports a failed page without throwing", async () => {
    const sent: [string, string][] = [];
    const ok: PagerTopic = { publish: async (s, t) => void sent.push([s, t]) };
    const m = mail({ kind: "reverted" });
    expect(await publishMail(ok, m)).toBe("ok");
    expect(sent).toEqual([[m.subject, m.text]]);
    const down: PagerTopic = {
      publish: () => Promise.reject(new Error("throttled")),
    };
    expect(await publishMail(down, m)).toBe("failed");
  });
});

// The act mail kinds the sweep publishes, in fixed words.
describe("the action mail kinds", () => {
  const PLAN_HASH = "ab".repeat(32);
  const PLAN_ID = "01J9ZK3Q8V5W2X7Y4N6M0P1R2S";
  const acted = (over: Record<string, unknown> = {}) =>
    pagerMail(
      {
        kind: "acted",
        plan_hash: PLAN_HASH,
        plan_id: PLAN_ID,
        tranche: "now",
        state: "partial",
        contained: 11,
        steps: 12,
        drill: false,
        ends: [{ n: 7, outcome: "failed", code: "LimitExceeded" }],
        ...over,
      } as MailInput,
      CTX,
    );

  it("words each alert from its closed list, with the action's reference alone, and refuses any other", () => {
    for (const [alert, words] of Object.entries(ACT_ALERT_WORDS)) {
      const m = pagerMail({ kind: "act_alert", act_hash: HASH, alert: alert as keyof typeof ACT_ALERT_WORDS }, CTX);
      expect(m.subject).toBe(`Warden ALERT ${HASH.slice(0, 12)}`);
      expect(m.text.split("\n").slice(0, 5)).toEqual([
        "ALERT",
        words,
        `Action: ${HASH.slice(0, 12)}`,
        "Open Defend in your console.",
        "",
      ]);
    }
    for (const bad of ["toString", "AccessDenied", undefined])
      expect(() => pagerMail({ kind: "act_alert", act_hash: HASH, alert: bad as never }, CTX)).toThrow(EchoError);
  });

  it("names accepted, acted, pending_quorum, drill_passed, reasserted, held_contested and revert_held", () => {
    for (const k of [
      "accepted",
      "acted",
      "pending_quorum",
      "drill_passed",
      "reasserted",
      "held_contested",
      "revert_held",
    ])
      expect(MAIL_KINDS, k).toContain(k);
  });

  it("words reasserted, held_contested and revert_held with their fixed lead and first word, and no environment name", () => {
    const want = {
      reasserted: ["UNDONE", ACT_MAIL_WORDS.reasserted],
      held_contested: ["ALERT", ACT_MAIL_WORDS.held_contested],
      revert_held: ["ALERT", ACT_MAIL_WORDS.revert_held],
    } as const;
    for (const [kind, [first, lead]] of Object.entries(want)) {
      const m = mail({ kind: kind as "reasserted" });
      const lines = m.text.split("\n");
      expect(lines[0], kind).toBe(first);
      expect(lines[1], kind).toBe(lead);
      expect(m.subject).toBe(`Warden ${first} ${HASH.slice(0, 12)}`);
      expect(m.text).toContain(`Action: ${HASH.slice(0, 12)}.0`);
      expect(m.text).toContain(`Check words: ${SEAL}`);
      expect(m.text).toContain("Open Defend in your console.");
      expect(m.text).not.toContain(ARN);
      expect(m.text).not.toContain("444455556666");
    }
  });

  it("words a plan waiting step's end as ACTED with counts and step outcomes, naming where to read the plan", () => {
    const m = acted();
    const lines = m.text.split("\n");
    expect(lines[0]).toBe("ACTED");
    expect(lines[1]).toBe(ACT_MAIL_WORDS.acted.partial);
    expect(m.text).toContain("Confirmed in place: 11 of 12 steps.");
    expect(m.text).toMatch(/^Step 7: .*\(LimitExceeded\)/m);
    expect(m.text).toContain(`Plan: ${PLAN_HASH.slice(0, 12)}`);
    expect(m.text).toContain(`Check words: ${seal(PLAN_HASH)?.words.join(" ")}`);
    expect(m.text).toContain("Open Defend in your console.");
    expect(m.subject).toBe(`Warden ACTED ${PLAN_HASH.slice(0, 12)}`);
    expect(acted({ state: "complete", contained: 12, ends: [] }).text.split("\n")[1]).toBe(
      ACT_MAIL_WORDS.acted.complete,
    );
    const failed = acted({ state: "failed", contained: 0 });
    expect(failed.text.split("\n")[0]).toBe("ALERT");
    const drill = acted({ drill: true, state: "complete", contained: 12, ends: [] });
    expect(drill.text.split("\n")[0]).toBe("TEST RUN");
    expect(drill.text).not.toContain("ACTED");
  });

  it("refuses an acted mail out of shape", () => {
    expect(() => acted({ plan_hash: "x" })).toThrow(EchoError);
    expect(() => acted({ plan_id: "plan-1" })).toThrow(EchoError);
    expect(() => acted({ state: "done" })).toThrow(EchoError);
    expect(() => acted({ contained: 13 })).toThrow(EchoError);
    expect(() => acted({ ends: [{ n: 7, outcome: "exploded" }] })).toThrow(EchoError);
    expect(() => acted({ ends: [{ n: 7, outcome: "failed", code: "%s" }] })).toThrow(EchoError);
    expect(() => acted({ note: "x" })).toThrow(EchoError);
  });
});

function withTarget(arn: string): Record<string, Json> {
  const plan = BODY.plan as Record<string, Json>;
  const item = (plan.items as Record<string, Json>[])[0] as Record<string, Json>;
  const target = { ...(item.target as Record<string, Json>), arn };
  const binding = item.binding as Record<string, Json>;
  const forward = (binding.forward as Record<string, Json>[]).map((s) => ({ ...s, resource_arn: arn }));
  return {
    ...BODY,
    evidence: { ...(BODY.evidence as Record<string, Json>), subjects: [arn] },
    plan: { ...plan, items: [{ ...item, target, binding: { ...binding, forward } }] },
  };
}
