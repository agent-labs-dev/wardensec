import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { readBody } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import { bodyChallenge } from "../../authority/kernel/webauthn.js";
import { estateViolations } from "../../console/demo/site.js";
import { actHash, cancelHash, confirmHash } from "../challenge.js";
import {
  followRef,
  PLAN_TAG,
  plan12,
  planChallenge,
  planHash,
  planHashOf,
  planLabel,
  planMessage,
  planSeal,
  stepRef,
} from "./challenge.js";
import { parsePlan } from "./records.js";

// (principle 2). plan_hash = SHA-256("WDR1" 0x00 ‖ canonical(body)): the WebAuthn challenge, the ledger id and the
// seal's input. Hashes and seals are the recorded vectors' (Python's hashlib and the kernel's seal word file), and the
// cross-type checks hold that a plan signature never verifies as an act, a cancel, a confirmation, an authority record
// or an enrolment over the same bytes.

interface Vector {
  name: string;
  record: string;
  text: string;
  expect: { ok: boolean; hash?: string; seal?: string[]; act_tag_hash?: string; authority_challenge_hash?: string };
}
const DIR = join(import.meta.dirname, "__vectors__", "plans");
const signed: Vector[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(DIR, f), "utf8")) as Vector)
  .filter((v) => v.record === "plan" && v.expect.ok);

describe("the plan challenge", () => {
  it("is the recorded hash and seal for every signed plan", () => {
    expect(signed).toHaveLength(2);
    for (const v of signed) {
      const r = parsePlan(v.text);
      expect(r.ok, v.name).toBe(true);
      expect(planHash(v.text), v.name).toBe(v.expect.hash);
      expect(planHashOf(JSON.parse(v.text)), v.name).toBe(v.expect.hash);
      expect(planSeal(planHash(v.text)).words, v.name).toEqual(v.expect.seal);
    }
  });

  it("is the tag WDR1, a zero byte, then the canonical bytes, and nothing else", () => {
    const text = (signed[0] as Vector).text;
    const m = planMessage(text);
    expect(PLAN_TAG).toBe("WDR1");
    expect(m.subarray(0, 5)).toEqual(Buffer.from([0x57, 0x44, 0x52, 0x31, 0x00]));
    expect(m.subarray(5).toString("utf8")).toBe(text);
    expect(planHashOf({ a: 1.5 })).toBe(null);
  });

  it("binds every word: changing one preview line changes the hash", () => {
    const p = JSON.parse((signed[0] as Vector).text);
    p.preview[3] = p.preview[3].replace("1 h", "2 h");
    expect(planHash(canon(p))).not.toBe(signed[0]?.expect.hash);
  });

  it("is the WebAuthn challenge as 32 bytes of base64url, and names plan12, steps and follow items", () => {
    const h = signed[0]?.expect.hash as string;
    expect(Buffer.from(planChallenge(h), "base64url").toString("hex")).toBe(h);
    expect(planChallenge(h)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(plan12(h)).toBe(h.slice(0, 12));
    expect(stepRef(h, 1)).toBe(`${h.slice(0, 12)}.1`);
    expect(stepRef(h, 60)).toBe(`${h.slice(0, 12)}.60`);
    expect(followRef(h, 3)).toBe(`${h.slice(0, 12)}.f3`);
    for (const bad of [0, 61, 1.5]) expect(() => stepRef(h, bad)).toThrow();
    for (const bad of [0, 61]) expect(() => followRef(h, bad)).toThrow();
    expect(() => planChallenge(h.toUpperCase())).toThrow();
    expect(() => planSeal("x")).toThrow();
  });

  it("labels a plan for people with a letter first, so an all-digit plan12 never reads as an account id", () => {
    const twelve = "18".repeat(6);
    const digits = `${twelve}${"a".repeat(52)}`;
    expect(planLabel(digits)).toBe(`p-${twelve}`);
    expect(estateViolations(`Plan <code>${planLabel(digits)}</code> (plan ${planLabel(digits)})`)).toEqual([]);
    expect(estateViolations(`Plan <code>${plan12(digits)}</code>`)).toEqual([`account ${twelve}`]);
  });
});

describe("the cross-type checks", () => {
  it("never equal an act's, a cancel's, a confirmation's, an authority record's or an enrolment's challenge", () => {
    for (const v of signed) {
      const h = planHash(v.text);
      expect(actHash(v.text), v.name).toBe(v.expect.act_tag_hash);
      expect(h).not.toBe(actHash(v.text));
      expect(h).not.toBe(cancelHash(v.text));
      expect(h).not.toBe(confirmHash(v.text));
      expect(Buffer.from(bodyChallenge(v.text), "base64url").toString("hex"), v.name).toBe(
        v.expect.authority_challenge_hash,
      );
      expect(bodyChallenge(v.text)).not.toBe(planChallenge(h));
      expect(enrolChallenge(JSON.parse(v.text))).not.toBe(planChallenge(h));
    }
  });

  it("are refused by the kernel's authority reader as another ctx", () => {
    for (const v of signed) expect(readBody(v.text), v.name).toEqual({ ok: false, reason: "wrong_ctx" });
  });

  it("start with a tag no canonical body can start with", () => {
    for (const v of signed) {
      expect(v.text.startsWith("{")).toBe(true);
      expect(planMessage(v.text)[0]).not.toBe(0x7b);
    }
  });
});
