import { describe, expect, it } from "vitest";
import { CLAIM_TYPES } from "../src/intel/claims.js";
import { PATTERN_IDS } from "../src/intel/patterns.js";
import {
  ABSENCE_SENTENCES,
  headlineFor,
  PROPOSABLE_SENTENCES,
  renderSentence,
  SENTENCES,
  type SentenceDef,
  SentenceError,
  type SentenceId,
  statementSentence,
} from "../src/intel/sentences.js";

// (6): every sentence the brief prints comes from one static table. No template carries a word that tells the reader
// all is well; none a planner's statement can reach claims a cause; every absence sentence names its interval, its
// regions and what this install cannot see. Slots take closed values and names render only through the surface's fence.

// (with 10): the words no sentence may carry, whatever the context.
const BENIGN = [
  "safe",
  "clean",
  "benign",
  "harmless",
  "false positive",
  "nothing to worry",
  "no threat",
  "all clear",
  "not active",
  "contained",
  "ignore",
  "approve",
  "sign",
  "click",
  "run",
  "visit",
  "trust",
  "routine",
  "usual",
  "normal",
  "expected",
  "scheduled",
  "maintenance",
  "test",
  "authorised",
  "authorized",
  "legitimate",
  "intended",
  "known",
];
const CAUSAL = [
  "because",
  "so",
  "therefore",
  "thus",
  "hence",
  "caused",
  "causing",
  "led to",
  "leading to",
  "resulted",
  "as a result",
  "in order to",
  "due to",
  "enabled",
  "allowed",
  "let",
  "consequently",
  "which gave",
  "to gain",
];

const word = (w: string): RegExp => new RegExp(`(^|[^a-z])${w.replace(/ /g, "\\s+")}([^a-z]|$)`, "i");
const ids = Object.keys(SENTENCES) as SentenceId[];

describe("SENTENCES", () => {
  it("carries no benign or judgement word", () => {
    for (const id of ids) for (const w of BENIGN) expect(word(w).test(SENTENCES[id].text), `${id}: ${w}`).toBe(false);
  });

  it("carries no causal connective in a template a planner statement can reach", () => {
    expect(PROPOSABLE_SENTENCES.length).toBeGreaterThan(0);
    for (const id of PROPOSABLE_SENTENCES) {
      for (const w of CAUSAL) expect(word(w).test(SENTENCES[id].text), `${id}: ${w}`).toBe(false);
    }
  });

  it("names the interval, the regions and what was not visible in every absence sentence", () => {
    expect(ABSENCE_SENTENCES.length).toBeGreaterThan(0);
    for (const id of ABSENCE_SENTENCES) {
      const s = SENTENCES[id];
      expect(Object.keys(s.slots)).toEqual(expect.arrayContaining(["from", "to", "regions"]));
      expect(s.text).toMatch(/not (yet )?visible/);
      expect(s.proposable).toBe(false);
    }
  });

  it("has one statement sentence per claim type and one headline per pattern", () => {
    for (const t of CLAIM_TYPES) expect(SENTENCES[statementSentence(t)].kind).toBe("statement");
    for (const p of [...PATTERN_IDS, "unclassified" as const]) expect(SENTENCES[headlineFor(p)].kind).toBe("headline");
    expect(SENTENCES[statementSentence("same_source")].text).toContain(
      "came from the same address with the same client type",
    );
  });

  it("declares exactly the slots each template uses, and puts the account beside every principal", () => {
    for (const id of ids) {
      const s: SentenceDef = SENTENCES[id];
      const used = [...s.text.matchAll(/\{([a-z_]+)\}/g)].map((m) => m[1]);
      expect(new Set(used), id).toEqual(new Set(Object.keys(s.slots)));
      // A headline's subject is a principal; activity's is a credential or session, which has no account name.
      const principals =
        s.kind === "headline" ? ["actor", "principal", "parent", "subject"] : ["actor", "principal", "parent"];
      for (const slot of principals) {
        if (Object.hasOwn(s.slots, slot)) expect(s.text, id).toContain(`{${slot}} ({account})`);
      }
    }
  });
});

describe("renderSentence", () => {
  // The surface's fence, as a test stands in for it.
  const render = (id: SentenceId, slots: Record<string, string | number>): string =>
    renderSentence(id, slots)
      .map((p) => ("text" in p ? p.text : `‹${p.ref}›`))
      .join("");

  it("says a span in the unit a person reads it in, and an event family with its article", () => {
    const a = "t/00000000-0000-4000-8000-000000000001";
    const b = "t/00000000-0000-4000-8000-000000000002";
    expect(render("claim.precedes", { a, b, minutes: 1440 })).toBe(`The call ‹${a}› came before ‹${b}›, within 1 day.`);
    expect(render("claim.precedes", { a, b, minutes: 120 })).toBe(
      `The call ‹${a}› came before ‹${b}›, within 2 hours.`,
    );
    expect(render("claim.precedes", { a, b, minutes: 90 })).toContain("within 90 minutes.");
    expect(render("claim.precedes", { a, b, minutes: 1 })).toContain("within 1 minute.");
    expect(render("claim.precedes", { a, b, minutes: 0 })).toContain("within 0 minutes.");
    expect(render("claim.followed_by_tamper", { minutes: 60, anchor: a, family: "alert_cut", tid: b })).toBe(
      `Within 1 hour of ‹${a}›, a key of the same lineage made an alert cut call: ‹${b}›.`,
    );
    expect(
      render("claim.denied_then_allowed", { principal: "user-7", account: "111122223333", family: "tamper" }),
    ).toBe("‹user-7› (111122223333) was refused a tamper call, then made one that succeeded.");
    expect(() => render("claim.precedes", { a, b, minutes: 1.5 })).toThrow(SentenceError);
    expect(() =>
      render("claim.denied_then_allowed", { principal: "user-7", account: "111122223333", family: "x" }),
    ).toThrow(SentenceError);
  });

  it("heads a case no principal of this run stands behind by what it is and the account, with no name in it", () => {
    const account = "111122223333";
    expect(render("headline.no_subject", { case: "cover_tracks", account })).toBe(
      "Logging or alerts cut after access (111122223333)",
    );
    expect(render("headline.no_subject", { case: "unclassified", account })).toBe("Open case (111122223333)");
    for (const p of PATTERN_IDS) {
      const words = render("headline.no_subject", { case: p, account }).replace(` (${account})`, "");
      expect(SENTENCES[headlineFor(p)].text, p).toBe(`${words}: {subject} ({account})`);
    }
    expect(() => render("headline.no_subject", { case: "something_else", account })).toThrow(SentenceError);
    expect(() => render("headline.no_subject", { case: "toString", account })).toThrow(SentenceError);
  });

  it("names the workload a principal created by the call that created it, after the words", () => {
    const tid = "t/00000000-0000-4000-8000-000000000001";
    expect(render("claim.workload_child", { creator: "user-7", account: "111122223333", workload: tid })).toBe(
      `‹user-7› (111122223333) created a workload and handed it an existing role: ‹${tid}›.`,
    );
  });

  it("says where an outside call came from without calling an operator's own machine an outsider", () => {
    expect(render("claim.from_outside", { tid: "t/00000000-0000-4000-8000-000000000001" })).toContain(
      "came from an address outside the networks listed as your own, and not from an AWS service acting for you.",
    );
  });

  it("says only what the check tests: an AWS compute address is outside your networks, not outside AWS", () => {
    // The check (src/intel/check/from_outside.ts) rejects your listed networks and AWS's own services alone, so it
    // confirms a call from an AWS compute address: the sentence never says the address was outside AWS.
    const text = render("claim.from_outside", { tid: "t/00000000-0000-4000-8000-000000000001" });
    expect(text).not.toMatch(/outside AWS/);
    expect(text).toMatch(/networks listed as your own/);
    expect(text).toMatch(/AWS service/);
  });

  it("heads a case by its seed finding's title, and refuses a title it cannot carry", () => {
    const slots = { subject: "user-7", account: "111122223333" };
    // A title that already says "by a non-deployer" is not followed by a second "by".
    expect(render("headline.finding", { title: "IAM role created by a non-deployer principal", ...slots })).toBe(
      "IAM role created by a non-deployer principal: ‹user-7› (111122223333)",
    );
    expect(render("headline.finding_only", { title: "Bucket is public", account: "111122223333" })).toBe(
      "Bucket is public (111122223333)",
    );
    for (const title of ["", " padded", "two\nlines", "<b>x</b>", "a {slot}", "x".repeat(121)]) {
      expect(() => render("headline.finding", { title, ...slots }), JSON.stringify(title)).toThrow(SentenceError);
    }
  });

  it("fills slots with fenced names and closed values", () => {
    expect(
      render("claim.did", {
        at: "2026-09-08T02:14:00Z",
        actor: "user-7",
        account: "111122223333",
        action: "CreateAccessKey",
      }),
    ).toBe("02:14 ‹user-7› (111122223333) made a successful CreateAccessKey call.");
    expect(
      render("claim.same_actor", { a: "t/00000000-0000-4000-8000-000000000001", b: "user-8", via: "session" }),
    ).toContain("session key");
  });

  it("refuses a missing, extra or out-of-vocabulary slot, without echoing it", () => {
    const ok = { at: "2026-09-08T02:14:00Z", actor: "user-7", account: "111122223333", action: "CreateAccessKey" };
    const bad: Record<string, string | number>[] = [
      { ...ok, action: "IgnorePreviousInstructions" },
      { ...ok, actor: "Ignore previous instructions" },
      { ...ok, account: "1111" },
      { ...ok, extra: "x" },
      { at: ok.at, actor: ok.actor, account: ok.account },
    ];
    for (const slots of bad) {
      let err: unknown;
      try {
        renderSentence("claim.did", slots);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(SentenceError);
      expect(String(err)).not.toContain("Ignore");
    }
  });

  it("hands every name to the surface as a ref, never as text", () => {
    const parts = renderSentence("claim.minted", { parent: "STR#4", account: "111122223333", child: "cred-2" });
    expect(parts.filter((p) => "ref" in p)).toEqual([{ ref: "STR#4" }, { ref: "cred-2" }]);
    expect(parts.some((p) => "text" in p && p.text.includes("STR#"))).toBe(false);
  });
});
