import { describe, expect, it } from "vitest";
import { DEFEND_INTENT_TTL_MS, IntentSigner } from "./intent.js";

const NOW = Date.parse("2026-09-12T10:00:00Z");

describe("IntentSigner", () => {
  const signer = new IntentSigner(Buffer.alloc(32, 3));

  it("verifies for the identity and form it was issued to, until it expires", () => {
    const t = signer.issue("sub-1", "decide:9Qa2Ttz7Kx", NOW);
    expect(signer.verify(t, "sub-1", "decide:9Qa2Ttz7Kx", NOW + 1_000)).toBe(true);
    expect(signer.verify(t, "sub-2", "decide:9Qa2Ttz7Kx", NOW)).toBe(false);
    expect(signer.verify(t, "sub-1", "decide:9Qa2Ttz7Ky", NOW)).toBe(false);
    expect(signer.verify(t, "sub-1", "decide:9Qa2Ttz7Kx", NOW + 600_001)).toBe(false);
    expect(new IntentSigner(Buffer.alloc(32, 4)).verify(t, "sub-1", "decide:9Qa2Ttz7Kx", NOW)).toBe(false);
  });

  it("keeps a Defend intent valid for 30 minutes", () => {
    const token = signer.issue("sub-1", "defend:confirm", NOW, DEFEND_INTENT_TTL_MS);
    expect(signer.verify(token, "sub-1", "defend:confirm", NOW + 1_799_999)).toBe(true);
    expect(signer.check(token, "sub-1", "defend:confirm", NOW + 1_800_000)).toMatchObject({ reason: "expired" });
  });

  it("refuses a malformed, tampered, missing or far-future token, and caps the lifetime at an hour", () => {
    const t = signer.issue("sub-1", "f", NOW);
    const [kid, exp, mac] = t.split(".") as [string, string, string];
    const flipped = `${kid}.${exp}.${mac.slice(0, -1)}${mac.endsWith("A") ? "B" : "A"}`;
    for (const bad of [
      null,
      undefined,
      "",
      "nope",
      `${exp}.${mac}`,
      flipped,
      `${kid}.${Number(exp) + 1}.${mac}`,
      `${kid}.${NOW + 7_200_000}.${mac}`,
    ]) {
      expect(signer.verify(bad, "sub-1", "f", NOW), String(bad)).toBe(false);
    }
    const long = signer.issue("sub-1", "f", NOW, 10 * 3_600_000);
    expect(Number(long.split(".")[1])).toBe(NOW + 3_600_000);
    expect(() => new IntentSigner(Buffer.alloc(16))).toThrow();
  });

  // The key id rides in front of the token so a refusal can say which key signed the form beside the key the pod that
  // received it holds. Nothing else in a POST distinguishes two consoles that disagree from a forged token, and
  // telling an operator "this form has expired" when the real answer is "the other replica issued it" is what shipped.
  it("carries a key id that names the key and follows it", () => {
    expect(signer.keyId).toMatch(/^[0-9a-f]{8}$/);
    expect(signer.issue("sub-1", "f", NOW).startsWith(`${signer.keyId}.`)).toBe(true);
    expect(new IntentSigner(Buffer.alloc(32, 3)).keyId).toBe(signer.keyId);
    expect(new IntentSigner(Buffer.alloc(32, 4)).keyId).not.toBe(signer.keyId);
    // Eight hex characters of a sha256 over the key: it names the key without carrying any of it.
    expect(signer.issue("sub-1", "f", NOW)).not.toContain(Buffer.alloc(32, 3).toString("base64"));
  });

  it("says why it refused, and separates another console's key from a token that signs something else", () => {
    const other = new IntentSigner(Buffer.alloc(32, 4));
    const mine = signer.issue("sub-1", "f", NOW);
    const theirs = other.issue("sub-1", "f", NOW);
    expect(signer.check(mine, "sub-1", "f", NOW)).toEqual({ ok: true });
    expect(signer.check(undefined, "sub-1", "f", NOW)).toEqual({ ok: false, reason: "absent", issuedKeyId: null });
    expect(signer.check("nope", "sub-1", "f", NOW)).toEqual({ ok: false, reason: "malformed", issuedKeyId: null });
    // The replica that received the form holds another key: an infrastructure mismatch, and the only reason code that
    // means one.
    expect(signer.check(theirs, "sub-1", "f", NOW)).toEqual({
      ok: false,
      reason: "other_key",
      issuedKeyId: other.keyId,
    });
    expect(signer.check(mine, "sub-1", "f", NOW + 600_001)).toEqual({
      ok: false,
      reason: "expired",
      issuedKeyId: signer.keyId,
    });
    // This key, in date, signing another person or another form: what a replay or a forgery looks like.
    expect(signer.check(mine, "sub-2", "f", NOW)).toEqual({ ok: false, reason: "mismatch", issuedKeyId: signer.keyId });
    expect(signer.check(mine, "sub-1", "g", NOW)).toEqual({ ok: false, reason: "mismatch", issuedKeyId: signer.keyId });
    // An expiry beyond the cap is not a token that aged: issue() never writes one.
    const [, , mac] = mine.split(".") as [string, string, string];
    expect(signer.check(`${signer.keyId}.${NOW + 7_200_000}.${mac}`, "sub-1", "f", NOW)).toEqual({
      ok: false,
      reason: "mismatch",
      issuedKeyId: signer.keyId,
    });
    expect(signer.verify(theirs, "sub-1", "f", NOW)).toBe(false);
  });

  it("hashes an actor stably per key, never to the identity itself", () => {
    const a = signer.actorHash("sub-1");
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(signer.actorHash("sub-1")).toBe(a);
    expect(signer.actorHash("sub-2")).not.toBe(a);
    expect(new IntentSigner(Buffer.alloc(32, 9)).actorHash("sub-1")).not.toBe(a);
    // Two replicas on the install's one key agree, so the sink counts a person once against its daily cap.
    expect(new IntentSigner(Buffer.alloc(32, 3)).actorHash("sub-1")).toBe(a);
  });
});
