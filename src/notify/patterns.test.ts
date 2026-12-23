import { describe, expect, it } from "vitest";
import * as digestWall from "../render/neverPost.js";
import {
  ACCOUNT_NUMBER,
  CHAT_CONTROL,
  EVIDENCE_REF,
  HEX_RUN,
  MENTION,
  MODEL_REASONING_PATTERNS,
  MUTATING,
  TRUNCATED_IDS,
  URL_IN_TEXT,
} from "./patterns.js";

const hits = (re: RegExp, s: string): boolean => (re.global ? [...s.matchAll(re)].length > 0 : re.test(s));
const anyHit = (list: readonly RegExp[], s: string): boolean => list.some((re) => hits(re, s));

// Lines a Warden message really carries (the daily letter). No wall may refuse its own product's words: a gate that
// trips on the letter withholds every letter, and a withheld letter every day is a product that has taught its reader
// to ignore "withheld".
const OWN_LINES = [
  "Install mark: ember ash vigil cinder",
  "Runs in the last 24 hours: 1 full COMPLETE, 23 log COMPLETE, 0 failed.",
  "Findings: 2 new, 0 changed, 1 resolved; 0 open critical and 3 open high.",
  "Not read: 1 scope. The console coverage page lists it.",
  "Chain: full #412 kindle quiet basalt lantern spark morrow; log #9120 hollow tinder slate ward ember north.",
  "Witness code: brand cedar hollow north quill amber (change 2026-09-30).",
  "Embers: 6 registered, 0 touched. Backstop: keys, roles, secrets daily; parameters not backstopped.",
  "Cluster readers: 3 enrolled, 3 fresh.",
  "Authority: 1 record landed (suppress, 1 keeper).",
  "License: valid until 2 October 2027.",
  "Delivery yesterday: e-mail 3 sent, webhook 25 of 25 accepted.",
  "Acknowledge this letter's seal on your bench at least once a week: warden witness ack.",
  "Health: Watching (the Witness agrees).",
  "Service levels (30 days): completeness 99 %, cadence 100 %, coverage 98 %, delivery 100 %.",
];

describe("the never-post pattern lists live in one place", () => {
  it("is the very list the digest wall reads, not a copy of it", () => {
    expect(digestWall.MUTATING).toBe(MUTATING);
    expect(digestWall.MODEL_REASONING_PATTERNS).toBe(MODEL_REASONING_PATTERNS);
    expect(digestWall.TRUNCATED_IDS).toBe(TRUNCATED_IDS);
  });

  it("cannot be extended at runtime by whoever imports it", () => {
    for (const list of [MUTATING, MODEL_REASONING_PATTERNS, TRUNCATED_IDS]) {
      expect(Object.isFrozen(list)).toBe(true);
      expect(() => (list as RegExp[]).push(/x/)).toThrow();
    }
  });
});

describe("each pattern catches its shape", () => {
  const cases: [string, readonly RegExp[], string][] = [
    ["an IAM write", MUTATING, "then aws iam delete-access-key --user-name x"],
    ["a cluster write", MUTATING, "kubectl apply -f evil.yaml"],
    ["a destroy", MUTATING, "terraform destroy -auto-approve"],
    ["a POST", MUTATING, "curl https://x.invalid -X POST"],
    ["a wipe", MUTATING, "rm -rf /"],
    ["a chart install", MUTATING, "helm upgrade x y"],
    ["a reasoning tag", MODEL_REASONING_PATTERNS, "<thinking>hidden</thinking>"],
    ["an escaped reasoning tag", MODEL_REASONING_PATTERNS, "&lt;think&gt;"],
    ["reasoning prose", MODEL_REASONING_PATTERNS, "Let me think about this"],
    ["a cut finding id", TRUNCATED_IDS, "see f/2mP7kQa1 now"],
    ["a cut suppression id", TRUNCATED_IDS, "under S-12 today"],
    ["an evidence id", [EVIDENCE_REF], "see e/2mP7kQa1bXyz"],
    ["a long hex run", [HEX_RUN], "9f3c1a2b4d5e6f708192a3b4c5d6e7f8"],
    ["an account number", [ACCOUNT_NUMBER], "account 111122223333"],
    ["a chat control sequence", [CHAT_CONTROL], "<!channel> hello"],
    ["an escaped control sequence", [CHAT_CONTROL], "&lt;@U123&gt;"],
    ["a broadcast", [MENTION], "@here look"],
    ["a URL", [URL_IN_TEXT], "go to https://evil.invalid/x now"],
  ];
  for (const [what, list, text] of cases) {
    it(`catches ${what}`, () => {
      expect(anyHit(list, text)).toBe(true);
    });
  }

  // A global regex carries lastIndex between test() calls; a wall that answers differently the second time it is
  // asked is a wall with a door in it. matchAll copies the regex, so asking twice gives the same answer.
  it("answers the same the second time it is asked", () => {
    const s = "f/2mP7kQa1 and e/2mP7kQa1bXyz and 111122223333";
    for (const re of [...TRUNCATED_IDS, EVIDENCE_REF, ACCOUNT_NUMBER, URL_IN_TEXT]) {
      expect(hits(re, s)).toBe(hits(re, s));
      expect(re.lastIndex).toBe(0);
    }
  });
});

describe("no pattern refuses the product's own words", () => {
  for (const line of OWN_LINES) {
    it(line.slice(0, 40), () => {
      for (const list of [MUTATING, MODEL_REASONING_PATTERNS, TRUNCATED_IDS]) expect(anyHit(list, line)).toBe(false);
      for (const re of [EVIDENCE_REF, HEX_RUN, ACCOUNT_NUMBER, CHAT_CONTROL, MENTION, URL_IN_TEXT]) {
        expect(hits(re, line), re.source).toBe(false);
      }
    });
  }
});

// ----: the mail patterns ----
describe("MAIL_ASKS and CONFIRM_WORDS_ASK", () => {
  it("do not match the product's own fixed lines", async () => {
    const { MAIL_ASKS, CONFIRM_WORDS_ASK } = await import("./patterns.js");
    const { MAIL_RULE } = await import("../witness/courier/mail.js");
    const own = [MAIL_RULE, "Open your console yourself and press Cancel.", "This mail carries no findings."];
    for (const line of own) {
      expect(
        MAIL_ASKS.some((re) => re.test(line)),
        line,
      ).toBe(false);
      expect(CONFIRM_WORDS_ASK.test(line), line).toBe(false);
    }
    expect(CONFIRM_WORDS_ASK.test("type: ember ash vigil cinder")).toBe(true);
    expect(MAIL_ASKS.some((re) => re.test("Please verify your account today"))).toBe(true);
  });
});
