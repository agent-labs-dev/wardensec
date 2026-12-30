import { describe, expect, it } from "vitest";
import {
  BUCKET,
  DAY,
  HOUR,
  hex,
  INSTANCE,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  WITNESS_ACCOUNT,
} from "../testing/authority-ledger.js";
import { type FoldInput, fold } from "./kernel/fold.js";
import { GENESIS_CLAIM_KEY } from "./kernel/genesis-claim.js";
import type { HubVersion } from "./kernel/walk.js";
import { decodeLkg, encodeLkg, foldLkg, type Lkg, lkgInput, lkgOf, replacesLkg, stateSha256 } from "./lkg.js";

// The last known good: each folder keeps its own newest clean fold, and a degraded fold refolds it with any restraint
// still readable on top. No lock matures past the instant the clean fold was made, so an unreadable bucket can neither
// arm nor disarm anything; only a signed record can.

const K1 = keeperId(1);
const K2 = keeperId(2);
const K3 = keeperId(3);
const EXPECT = { instance_id: INSTANCE, generation: 1, bucket: BUCKET };

const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });
const fingerprint = (k: Key): string => hex(Buffer.from(k.spki, "base64url"));

function invite(L: Ledger, by: Key, who: string): Placed {
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  return L.put("keeper.invite", by.keeper, { person: person(who), expires }, { key: by });
}

function bindFields(L: Ledger) {
  return {
    account_id: WITNESS_ACCOUNT,
    region: "eu-west-1",
    checkpoint_spki: L.witnessSpki(),
    notice_policy_sha256: "d".repeat(64),
    ...L.witnessKeys(),
  };
}

function twoKeepers() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const inv = invite(L, a, K2);
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b)] }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  return { L, a, b };
}

/** The write-once choice the notary stores before genesis, as every reader lists it: never fetched. */
function genesisClaim(L: Ledger, over: Partial<HubVersion> = {}): HubVersion {
  return {
    ...(L.hub[0] as HubVersion),
    key: GENESIS_CLAIM_KEY,
    version_id: "claim",
    size: 9,
    etag: '"bb3d9523b34ec2247a4dbeecf5f72d04"',
    bytes: null,
    ...over,
  };
}

function clean(L: Ledger): { lkg: Lkg; input: FoldInput } {
  const input = L.input();
  const now = L.now();
  const lkg = lkgOf(input, fold(input, now), now);
  if (lkg === null) throw new Error("expected a last known good");
  return { lkg, input };
}

describe("lkgOf: only a clean fold is kept, and it reproduces that fold exactly", () => {
  it("keeps a clean fold whose refold at its own instant has the same state hash", () => {
    const { L } = twoKeepers();
    const { lkg } = clean(L);
    const state = fold(L.input(), L.now());
    expect(lkg.state_sha256).toBe(stateSha256(state));
    expect(lkg.head).toEqual({ seq: state.head?.seq, hash: state.head?.hash });
    expect(lkg.folded_at).toEqual(L.now());
    const { hold_at, ...plain } = lkgInput(lkg, { ...L.input(), hub: null });
    expect(hold_at).toEqual(lkg.folded_at);
    expect(stateSha256(fold(plain, lkg.folded_at))).toBe(lkg.state_sha256);
  });

  it("keeps a clean fold whose listing holds the genesis claim, and refolds it to the same state", () => {
    const { L } = twoKeepers();
    const input = { ...L.input(), hub: [...L.hub, genesisClaim(L)] };
    const now = L.now();
    const state = fold(input, now);
    expect(state.strays).toEqual([]);
    const lkg = lkgOf(input, state, now);
    if (lkg === null) throw new Error("expected a last known good");
    expect(lkg.hub.map((o) => o.key)).toEqual(L.hub.map((v) => v.key));
    expect(lkg.state_sha256).toBe(stateSha256(state));
    expect(decodeLkg(encodeLkg(lkg), EXPECT)).toEqual(lkg);
    const held = foldLkg(lkg, { ...input, hub: null }, now);
    expect(held.degraded).toBeNull();
    expect(held.head).toEqual(state.head);
  });

  it.each([
    ["other bytes", { etag: '"00000000000000000000000000000000"' }],
    ["another size", { size: 10 }],
    ["a delete marker", { delete_marker: true }],
  ] as const)("keeps nothing when the genesis claim has %s", (_name, over) => {
    const { L } = twoKeepers();
    const input = { ...L.input(), hub: [...L.hub, genesisClaim(L, over)] };
    const now = L.now();
    expect(lkgOf(input, fold(input, now), now)).toBeNull();
  });

  it("keeps nothing from a degraded fold, a fold with strays or tampering, or one awaiting genesis", () => {
    const { L } = twoKeepers();
    const now = L.now();
    const unread = { ...L.input(), hub: null };
    expect(lkgOf(unread, fold(unread, now), now)).toBeNull();
    const base = L.hub[0] as HubVersion;
    const stray = { ...L.input(), hub: [...L.hub, { ...base, key: "junk", version_id: "j" }] };
    expect(lkgOf(stray, fold(stray, now), now)).toBeNull();
    const tampered = { ...L.input(), hub: [...L.hub, { ...base, version_id: "z", lm: base.lm + MIN }] };
    expect(lkgOf(tampered, fold(tampered, now), now)).toBeNull();
    const empty = new Ledger();
    const none = empty.input();
    expect(lkgOf(none, fold(none, empty.now()), empty.now())).toBeNull();
  });
});

describe("encode and decode", () => {
  it("returns null for JSON numbers outside the canonical subset", () => {
    const text = Buffer.from(encodeLkg(clean(twoKeepers().L).lkg)).toString("utf8");
    for (const n of ["1.5", "-0", "9007199254740992"]) {
      const malformed = text.replace('"epoch":1', `"epoch":${n}`);
      expect(malformed).not.toBe(text);
      expect(decodeLkg(Buffer.from(malformed), EXPECT)).toBeNull();
    }
  });

  it("round-trips, and refuses another install, another generation, another bucket or changed bytes", () => {
    const { L } = twoKeepers();
    const { lkg } = clean(L);
    const bytes = encodeLkg(lkg);
    expect(decodeLkg(bytes, EXPECT)).toEqual(lkg);
    expect(decodeLkg(bytes, { ...EXPECT, instance_id: "prod-2" })).toBeNull();
    expect(decodeLkg(bytes, { ...EXPECT, generation: 2 })).toBeNull();
    expect(decodeLkg(bytes, { ...EXPECT, bucket: "other" })).toBeNull();
    const text = Buffer.from(bytes).toString("utf8");
    const flipped = text.replace(`"epoch":1`, `"epoch":2`);
    expect(flipped).not.toBe(text);
    expect(decodeLkg(Buffer.from(flipped), EXPECT)).toBeNull();
    expect(decodeLkg(Buffer.from(`${text} `), EXPECT)).toBeNull();
    expect(decodeLkg(Buffer.from("{}"), EXPECT)).toBeNull();
    expect(decodeLkg(Buffer.from([0xff, 0xfe]), EXPECT)).toBeNull();
  });
});

describe("replacesLkg: never backwards", () => {
  it("a newer head replaces; an older head never does; the same head replaces only when its state moved on", () => {
    const { L, a, b } = twoKeepers();
    const first = clean(L).lkg;
    expect(replacesLkg(null, first)).toBe(true);
    expect(replacesLkg(first, first)).toBe(false);
    L.put("approve", K2, Ledger.ref(invite(L, a, K3)), { key: b });
    const second = clean(L).lkg;
    expect(replacesLkg(first, second)).toBe(true);
    expect(replacesLkg(second, first)).toBe(false);
    // A pair witness.bind waits the pair's hour: the head is fixed while its state moves on.
    const bind = L.put("witness.bind", K1, bindFields(L), { key: a });
    L.put("approve", K2, Ledger.ref(bind), { key: b });
    const third = clean(L).lkg;
    expect(replacesLkg(second, third)).toBe(true);
    expect(replacesLkg(third, second)).toBe(false);
    L.wait(DAY + 10 * MIN);
    const matured = clean(L).lkg;
    expect(matured.head).toEqual(third.head);
    expect(matured.state_sha256).not.toBe(third.state_sha256);
    expect(replacesLkg(third, matured)).toBe(true);
    expect(replacesLkg(matured, third)).toBe(false);
  });
});

describe("foldLkg: a degraded fold holds the last known good", () => {
  it("a lock pending at the last known good never matures while the bucket is unreadable", () => {
    const { L, a, b } = twoKeepers();
    // A pair witness.bind waits the pair's hour: locked at the last known good, applied three days later.
    const bind = L.put("witness.bind", K1, bindFields(L), { key: a });
    L.put("approve", K2, Ledger.ref(bind), { key: b });
    const { lkg } = clean(L);
    L.wait(3 * DAY);
    const ordinary = fold(L.input(), L.now());
    expect(ordinary.decisions.find((d) => d.body_sha256 === bind.body_sha256)?.status).toBe("applied");
    const held = foldLkg(lkg, { ...L.input(), hub: null }, L.now());
    const d = held.decisions.find((x) => x.body_sha256 === bind.body_sha256);
    expect(d?.status).not.toBe("applied");
    expect(held.roster.invites.find((i) => i.body_sha256 === bind.body_sha256)).toBeUndefined();
  });

  it("restraint readable now applies on top: a mailbox veto and a floating hub record past the head", () => {
    const { L, a, b } = twoKeepers();
    const inv = invite(L, a, K3);
    const { lkg } = clean(L);
    L.put("veto", K2, { ...Ledger.ref(inv), reason: "No." }, { key: b, mailbox: true });
    const freeze = L.put(
      "credential.freeze",
      K2,
      { credential_id: a.credential_id, reason: "suspect" },
      { key: b, link: "anchor" },
    );
    const later = invite(L, b, keeperId(4));
    const current = L.input();
    const input = lkgInput(lkg, current);
    expect(input.hub?.some((v) => v.key === `r/${String(freeze.seq).padStart(12, "0")}.json`)).toBe(true);
    expect(input.hub?.some((v) => v.key === `r/${String(later.seq).padStart(12, "0")}.json`)).toBe(false);
    L.wait(2 * DAY);
    const held = foldLkg(lkg, { ...current, hub: null }, L.now());
    expect(held.decisions.find((x) => x.body_sha256 === inv.body_sha256)?.status).toBe("vetoed");
    const heldFromHub = foldLkg(lkg, current, L.now());
    expect(heldFromHub.freezes).toMatchObject([{ credential_id: a.credential_id, in_force: true }]);
  });

  it("uses its own commitments and bucket, never the degraded reading's", () => {
    const { L } = twoKeepers();
    const { lkg } = clean(L);
    const s = foldLkg(
      lkg,
      { ...L.input(), hub: null, commitments: { genesis: "unread", recovery: "unread" } },
      L.now(HOUR),
    );
    expect(s.degraded).toBeNull();
    expect(s.head).toEqual(fold(L.input(), L.now()).head);
  });
});
