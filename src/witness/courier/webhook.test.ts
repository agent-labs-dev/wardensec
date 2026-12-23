import { createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  COURIER_SECRET_MIN_CHARS,
  type CourierSigner,
  courierKeyId,
  courierPublicKeyPem,
  sendWebhook,
  stagedCourierSigner,
  verifyWebhook,
} from "./webhook.js";

// The push step signs its webhooks in-process with the keepers' staged webhook_signing_key. The key is derived from the
// staged value, so the same value always signs with the same published key, a receiver verifies with that key as
// the receiver sample gives it, and another key's signature is refused.

const STAGED = `${"s".repeat(20)}Q7mZ-4kd_9TbRw2x`;
const OTHER_STAGED = `${"t".repeat(20)}Q7mZ-4kd_9TbRw2x`;

async function captured(signer: CourierSigner, now = 1_760_000_000_000) {
  const seen: { headers: Record<string, string>; body: string }[] = [];
  const outcome = await sendWebhook(
    { target_id: "C-0000000e", url: "https://hooks.example.com/in", format: "json" },
    '{"text":"Warden run COMPLETE."}',
    "D-ABCDEFGHJKMNPQRSTVWX",
    {
      signer,
      release: "1.0.0",
      now: () => now,
      sleep: () => Promise.resolve(),
      resolve: () => Promise.resolve([{ address: "34.0.0.10", family: 4 }]),
      transport: (r) => {
        seen.push({ headers: { ...r.headers }, body: r.body });
        return Promise.resolve({ status: 200 });
      },
    },
  );
  return { outcome, sent: seen[0] as { headers: Record<string, string>; body: string }, nowS: Math.floor(now / 1000) };
}

describe("the staged courier key", () => {
  it("derives one key per staged value: the same value, the same published key; another value, another", () => {
    const a = stagedCourierSigner(STAGED);
    const b = stagedCourierSigner(STAGED);
    const c = stagedCourierSigner(OTHER_STAGED);
    expect(a).not.toBeNull();
    expect(a?.spki.equals(b?.spki ?? Buffer.alloc(0))).toBe(true);
    expect(courierKeyId(a?.spki ?? Buffer.alloc(0))).not.toBe(courierKeyId(c?.spki ?? Buffer.alloc(0)));
    expect(courierPublicKeyPem(a?.spki ?? Buffer.alloc(0))).toMatch(/^-----BEGIN PUBLIC KEY-----\n/);
    expect(stagedCourierSigner("x".repeat(COURIER_SECRET_MIN_CHARS - 1))).toBeNull();
  });

  it("signs a webhook a receiver verifies with the published key, for its own target only", async () => {
    const signer = stagedCourierSigner(STAGED) as CourierSigner;
    const { outcome, sent, nowS } = await captured(signer);
    expect(outcome.status).toBe("delivered");
    const publicKey = createPublicKey(courierPublicKeyPem(signer.spki));
    const verdict = (expectTarget: string) =>
      verifyWebhook({ headers: sent.headers, body: sent.body, publicKey, nowS, recordFirst: () => true, expectTarget });
    expect(await verdict("C-0000000e")).toEqual({
      ok: true,
      delivery_id: "D-ABCDEFGHJKMNPQRSTVWX",
      target_id: "C-0000000e",
    });
    expect(await verdict("C-0000000f")).toEqual({ ok: false, why: "target" });
  });

  it("refuses another key's signature, and an edited body", async () => {
    const signer = stagedCourierSigner(STAGED) as CourierSigner;
    const publicKey = createPublicKey(courierPublicKeyPem(signer.spki));
    // A key that claims the published key id but is not it.
    const forger = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const forged: CourierSigner = {
      spki: signer.spki,
      sign: (m) => Promise.resolve(sign("sha256", m, forger.privateKey)),
    };
    const f = await captured(forged);
    const check = (x: { headers: Record<string, string>; body: string }, nowS: number) =>
      verifyWebhook({
        headers: x.headers,
        body: x.body,
        publicKey,
        nowS,
        recordFirst: () => true,
        expectTarget: "C-0000000e",
      });
    expect(await check(f.sent, f.nowS)).toEqual({ ok: false, why: "signature" });
    // Another staged value's key: its key id is not the published one.
    const other = await captured(stagedCourierSigner(OTHER_STAGED) as CourierSigner);
    expect(await check(other.sent, other.nowS)).toEqual({ ok: false, why: "key" });
    const real = await captured(signer);
    expect(await check({ ...real.sent, body: real.sent.body.replace("COMPLETE", "FAILED") }, real.nowS)).toEqual({
      ok: false,
      why: "signature",
    });
  });
});
