import { describe, expect, it } from "vitest";
import { type FoldInput, type FoldState, fold } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DAY, hex, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { lastUsedOf } from "./last-used.js";

const K1 = keeperId(1);
const K2 = keeperId(2);
const K3 = keeperId(3);

const input = (hub: unknown, mailbox: unknown = [], capped = false) =>
  ({ hub, mailbox, capped }) as unknown as FoldInput;
const state = (signed: Record<string, string>, degraded: FoldState["degraded"] = null) => ({
  degraded,
  signed_at: new Map(Object.entries(signed)),
});

describe("lastUsedOf", () => {
  const signed = { K1AA: "2026-10-05T00:00:00Z", K2AA: "2026-10-09T00:00:00Z" };

  it("reads each credential's newest verified signature from the fold, and a complete read finds no other", () => {
    const r = lastUsedOf(input([]), state(signed));
    expect(r.complete).toBe(true);
    expect(r.at.get("K1AA")).toBe("2026-10-05T00:00:00Z");
    expect(r.at.get("K2AA")).toBe("2026-10-09T00:00:00Z");
    expect(r.at.has("K3AA")).toBe(false);
  });
  it("is not complete when the listing failed, was capped, a drop could not be fetched, or the fold is degraded", () => {
    expect(lastUsedOf(input(null), state(signed)).complete).toBe(false);
    expect(lastUsedOf(input([], [], true), state(signed)).complete).toBe(false);
    expect(lastUsedOf(input([], null), state(signed)).complete).toBe(false);
    expect(lastUsedOf(input([]), state(signed, "unfetchable")).complete).toBe(false);
    expect(
      lastUsedOf(
        input([], [{ key: "m", version_id: "x", lm: 1, size: 1, etag: '"e"', storage_class: "STANDARD", bytes: null }]),
        state(signed),
      ).complete,
    ).toBe(false);
  });
});

describe("lastUsedOf over a real fold", () => {
  const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });
  const fingerprint = (spki: string) => hex(Buffer.from(spki, "base64url"));

  /** Genesis; a second keeper confirmed whose key has signed nothing; then a third keeper invited. */
  function twoKeepers() {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const expires = () => new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const inv = L.put("keeper.invite", K1, { person: person(K2), expires: expires() }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b.spki)] }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const third = L.put("keeper.invite", K1, { person: person(K3), expires: expires() }, { key: a });
    return { L, a, b, third };
  }

  it("dates registration at the first signature", () => {
    const ledger = new Ledger();
    const key = newKey(K1);
    ledger.genesis([key]);
    const state = fold(ledger.input(), ledger.now());
    expect(state.install).not.toBeNull();
    expect(lastUsedOf(ledger.input(), state).firstRegistration?.get(key.credential_id)).toEqual(
      new Date(state.install?.genesis_lm ?? Number.NaN).toISOString(),
    );
  });

  it("credits a key that only ever approved, at its approval's created", () => {
    const { L, b, third } = twoKeepers();
    expect(lastUsedOf(L.input(), fold(L.input(), L.now())).at.has(b.credential_id)).toBe(false);
    const ok = L.put("approve", K2, Ledger.ref(third), { key: b });
    const r = lastUsedOf(L.input(), fold(L.input(), L.now()));
    expect(r.complete).toBe(true);
    expect(r.at.get(b.credential_id)).toBe(ok.body.created);
  });

  it("never credits a credential an envelope merely claims over a decided body", () => {
    const { L, a, b, third } = twoKeepers();
    const env = JSON.parse(third.raw.toString("utf8")) as Record<string, Json>;
    delete env.seq;
    const raw = Buffer.from(
      JSON.stringify({ ...env, sig: { ...(env.sig as Record<string, Json>), credential_id: b.credential_id } }),
    );
    L.mailbox.push({
      key: `drop/${hex(raw).slice(0, 16)}.json`,
      version_id: "v-copy",
      lm: third.lm + 1000,
      size: raw.length,
      etag: `"${hex(raw).slice(0, 32)}"`,
      storage_class: "STANDARD",
      bytes: new Uint8Array(raw),
    } as (typeof L.mailbox)[number]);
    const s = fold(L.input(), L.now());
    expect(s.decisions.some((d) => d.body_sha256 === third.body_sha256)).toBe(true);
    const r = lastUsedOf(L.input(), s);
    expect(r.at.has(b.credential_id)).toBe(false);
    expect(r.at.get(a.credential_id)).toBe(third.body.created);
  });
});
