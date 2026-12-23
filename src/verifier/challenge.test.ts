import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import { enrolChallenge } from "../authority/kernel/enrol.js";
import { sealText } from "../authority/kernel/seal.js";
import { bodyChallenge } from "../authority/kernel/webauthn.js";
import {
  ACT_TAG,
  act12,
  actHash,
  actHashOf,
  actSeal,
  CONFIRM_TAG,
  cancelHash,
  challengeOf,
  confirmHash,
  itemRef,
  signedMessage,
} from "./challenge.js";
import { parseActRequest } from "./parse.js";

// (principle 2). A Defend signature is over a domain-tagged hash of canonical bytes, and the cross-type vectors below
// hold that it never verifies as another kind of record's: an authority record, an enrolment, a confirmation for a
// cancel or an act. Hashes and seals are the recorded vectors' (Python's hashlib and the seal word file), not this
// code's own output.

interface Vector {
  name: string;
  record: string;
  text: string;
  expect: { ok: boolean; hash?: string; seal?: string[]; authority_challenge_hash?: string };
}

const DIR = join(import.meta.dirname, "__vectors__", "records");
const VECTORS: Vector[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(DIR, f), "utf8")) as Vector);
const signed = VECTORS.filter((v) => v.expect.ok);

/** The canonical text a vector's hash covers: an act request's body, or the record itself. */
function covered(v: Vector): string {
  if (v.record !== "act_request") return v.text;
  const r = parseActRequest(v.text);
  if (!r.ok) throw new Error(r.path);
  return r.value.body_c14n;
}

const hashOf = (v: Vector): string =>
  v.record === "confirm"
    ? confirmHash(covered(v))
    : v.record === "cancel"
      ? cancelHash(covered(v))
      : actHash(covered(v));

describe("the Defend challenge", () => {
  it("is the recorded hash for every signed record, with the recorded seal", () => {
    expect(signed.map((v) => v.record).sort()).toEqual([
      "act_request",
      "act_request",
      "act_request",
      "cancel",
      "confirm",
    ]);
    for (const v of signed) {
      const h = hashOf(v);
      expect(h, v.name).toBe(v.expect.hash);
      expect(actSeal(h).words, v.name).toEqual(v.expect.seal);
      expect(sealText(actSeal(h)).split(" "), v.name).toHaveLength(6);
    }
  });

  it("is the tag, a zero byte, then the canonical bytes, and nothing else", () => {
    const text = covered(signed[0] as Vector);
    const m = signedMessage(ACT_TAG, text);
    expect(m.subarray(0, 5)).toEqual(Buffer.from([0x57, 0x44, 0x44, 0x31, 0x00]));
    expect(m.subarray(5).toString("utf8")).toBe(text);
    expect(signedMessage(CONFIRM_TAG, text).subarray(0, 5)).toEqual(Buffer.from("WDDC\0", "latin1"));
    // The hash is over the canonical form whatever spelling arrived.
    expect(actHashOf(JSON.parse(text))).toBe(actHash(text));
    expect(actHashOf({ a: 1.5 })).toBe(null);
  });

  it("is the WebAuthn challenge as the hash's 32 bytes in base64url, and names act12 and items", () => {
    const h = signed[0]?.expect.hash as string;
    expect(Buffer.from(challengeOf(h), "base64url").toString("hex")).toBe(h);
    expect(challengeOf(h)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(act12(h)).toBe(h.slice(0, 12));
    expect(itemRef(h, 2)).toBe(`${h.slice(0, 12)}.2`);
    expect(() => itemRef(h, 3)).toThrow();
    expect(() => challengeOf(h.toUpperCase())).toThrow();
    expect(() => actSeal("x")).toThrow();
  });
});

describe("the cross-type vectors", () => {
  it("never equal an authority record's challenge over the same bytes, nor an enrolment's", () => {
    for (const v of signed) {
      const text = covered(v);
      const h = hashOf(v);
      expect(bodyChallenge(text), v.name).not.toBe(challengeOf(h));
      expect(Buffer.from(bodyChallenge(text), "base64url").toString("hex"), v.name).toBe(
        v.expect.authority_challenge_hash,
      );
      expect(enrolChallenge(JSON.parse(text)), v.name).not.toBe(challengeOf(h));
    }
  });

  it("separate an act, a cancel and a confirmation over one text by tag, ctx and kind", () => {
    const text = covered(signed[0] as Vector);
    expect(actHash(text)).toBe(cancelHash(text));
    expect(confirmHash(text)).not.toBe(actHash(text));
    // So the kinds part by ctx and kind, which the parsers hold: a cancel never parses as an act.
    const cancel = VECTORS.find((v) => v.record === "cancel") as Vector;
    expect(
      parseActRequest(canon({ body: JSON.parse(cancel.text), sigs: JSON.parse(signed[0]?.text ?? "").sigs })),
    ).toMatchObject({
      ok: false,
      path: "request.body.act_hash",
    });
  });

  it("are refused by the kernel's authority reader as another ctx, and the reverse", () => {
    for (const v of signed.filter((x) => x.record !== "confirm")) {
      expect(readBody(covered(v)), v.name).toEqual({ ok: false, reason: "wrong_ctx" });
    }
    const authority = VECTORS.find((v) => v.record === "authority_as_act") as Vector;
    expect(parseActRequest(authority.text)).toEqual({ ok: false, reason: "schema", path: "request.body.ctx" });
  });

  it("start with a tag no canonical body can start with", () => {
    for (const v of signed) {
      expect(covered(v).startsWith("{"), v.name).toBe(true);
      for (const tag of [ACT_TAG, CONFIRM_TAG] as const) expect(signedMessage(tag, covered(v))[0]).not.toBe(0x7b);
    }
  });
});
