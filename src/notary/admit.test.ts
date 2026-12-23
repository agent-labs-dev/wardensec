import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { FOLD_REFUSALS, type FoldInput, type FoldState, fold } from "../authority/kernel/fold.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import { parseEnvelope } from "../authority/kernel/record.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { draftGenesis } from "../console/authority/genesis.js";
import { drawSetupCode } from "../setup/genesis.js";
import {
  ACCOUNT,
  DAY,
  INSTANCE,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  RP_ID,
  S,
} from "../testing/authority-ledger.js";
import { envelopeOf } from "./__fixtures__/notary.js";
import { admit, isNotaryRefusal, NOTARY_OWN_REFUSALS, NOTARY_REFUSALS } from "./admit.js";
import { storedBytes } from "./place.js";

// Admission (step 3; 6 "Notary"): the notary admits a record exactly when the fold, over what the notary listed plus
// that record at its position, accepts it. Held over 2,000 random histories against the fold of the same ledger with
// the record written by the ledger itself.

const K1 = keeperId(1);
const K9 = keeperId(9);
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

// A small deterministic generator, so a failure names its history.
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface World {
  readonly L: Ledger;
  readonly a: Key;
  readonly stranger: Key;
  readonly invites: Placed[];
  readonly input: (over?: Partial<FoldInput>) => FoldInput;
}

const HUB_OPS = ["invite", "bad_prev", "foreign", "stale", "stranger", "withdraw", "unlicensed", "late"] as const;
const OPS = [...HUB_OPS, "wait", "mail_withdraw"] as const;

// One record built and stored by the ledger, flagged refused so the head moves only when the fold says so.
function step(w: World, op: (typeof OPS)[number], r: () => number): Placed | null {
  const { L, a } = w;
  const expires = iso(L.t + 6 * DAY);
  const who = keeperId(2 + Math.floor(r() * 5));
  const target = w.invites[Math.floor(r() * w.invites.length)];
  switch (op) {
    case "wait":
      L.wait(Math.floor(r() * 2 * DAY));
      return null;
    case "invite":
      return L.put("keeper.invite", K1, { person: person(who), expires }, { key: a, refused: true });
    case "bad_prev":
      return L.put(
        "keeper.invite",
        K1,
        { person: person(who), expires },
        { key: a, refused: true, link: { prev: w.invites[0] ?? (L.head as Placed) } },
      );
    case "foreign":
      return L.put(
        "keeper.invite",
        K1,
        { person: person(who), expires },
        { key: a, refused: true, header: { instance_id: "other-1" } },
      );
    case "stale":
      return L.put(
        "keeper.invite",
        K1,
        { person: person(who), expires },
        { key: a, refused: true, created: L.t - 30 * MIN },
      );
    case "late":
      // Signed long ago, written within the window of nothing.
      return L.put("keeper.invite", K1, { person: person(who), expires }, { key: a, refused: true, lm: L.t + DAY });
    case "stranger":
      return L.put("keeper.invite", K9, { person: person(who), expires }, { key: w.stranger, refused: true });
    case "withdraw":
      if (target === undefined) return null;
      return L.put("withdraw", K1, Ledger.ref(target), { key: a, link: "anchor", refused: true });
    case "mail_withdraw":
      if (target === undefined) return null;
      L.put("withdraw", K1, Ledger.ref(target), { key: a, mailbox: true });
      return null;
    case "unlicensed": {
      const change = { key: "rules.packs", op: "add", value: "cognito" };
      const effect = {
        class: "loud",
        before_sha256: valueSha256(["core"]),
        after_sha256: valueSha256(["core", "cognito"]),
      };
      return L.put("policy.change", K1, { change, effect, reason: "More." }, { key: a, refused: true });
    }
  }
}

function verdictOf(state: FoldState, p: Placed): string {
  const refused = state.refused.find((x) => x.source === "hub" && x.seq === p.seq);
  if (refused !== undefined) return refused.reason;
  if (state.head?.seq === p.seq && state.head.hash === p.hash) return "accepted";
  return state.degraded !== null ? "degraded" : "not_accepted";
}

function world(): World {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return {
    L,
    a,
    stranger: newKey(K9),
    invites: [],
    input: (over = {}) => L.input({ sts_account_id: ACCOUNT, ...over }),
  };
}

describe("admit", () => {
  it("equals the fold's verdict for the next position over 2,000 histories", { timeout: 300_000 }, () => {
    const seen = new Map<string, number>();
    for (let h = 0; h < 2000; h++) {
      const r = mulberry32(h + 1);
      const w = world();
      const steps = 1 + Math.floor(r() * 4);
      for (let i = 0; i < steps; i++) {
        const p = step(w, OPS[Math.floor(r() * OPS.length)] as (typeof OPS)[number], r);
        if (p === null) continue;
        if (fold(w.input(), w.L.now()).head?.hash === p.hash) {
          w.L.head = p;
          if ((p.body.kind as string) === "keeper.invite") w.invites.push(p);
        }
      }
      let candidate: Placed | null = null;
      while (candidate === null) candidate = step(w, HUB_OPS[Math.floor(r() * HUB_OPS.length)] as never, r);
      const now = w.L.now();
      const want = verdictOf(fold(w.input(), now), candidate);

      // The notary's side: the listing without the record, the envelope as submitted, stored at the same position.
      const written = w.L.hub.pop();
      if (written === undefined || candidate.seq === null) throw new Error(`history ${h}: nothing to admit`);
      const parsed = parseEnvelope(Buffer.from(envelopeOf(candidate), "utf8"), { source: "mailbox" });
      if (!parsed.ok) throw new Error(`history ${h}: the envelope does not parse`);
      const stored = storedBytes(parsed.record, candidate.seq);
      expect(stored.equals(candidate.raw), `history ${h}`).toBe(true);
      const got = admit(w.input({ hub: [...w.L.hub] }), { seq: candidate.seq, stored, lm: written.lm }, now);
      expect(got.ok ? "accepted" : got.reason, `history ${h}`).toBe(want);
      if (got.ok) expect(got.record_hash).toBe(candidate.hash);
      seen.set(want, (seen.get(want) ?? 0) + 1);
    }
    // The property is not vacuous: both verdicts, and several refusal words, occur.
    expect(seen.get("accepted") ?? 0).toBeGreaterThan(100);
    for (const reason of ["bad_prev", "foreign_instance", "outside_window", "unlicensed"]) {
      expect(seen.get(reason) ?? 0, reason).toBeGreaterThan(10);
    }
    expect(seen.size).toBeGreaterThan(5);
  });

  it("refuses with `degraded` when the listing could not be read, whatever the record", () => {
    const w = world();
    const p = step(w, "invite", () => 0.5) as Placed;
    const written = w.L.hub.pop();
    const got = admit(w.input({ hub: null }), { seq: 1, stored: p.raw, lm: written?.lm ?? 0 }, w.L.now());
    expect(got).toMatchObject({ ok: false, reason: "degraded" });
    const noMail = admit(w.input({ mailbox: null }), { seq: 1, stored: p.raw, lm: written?.lm ?? 0 }, w.L.now());
    expect(noMail).toMatchObject({ ok: false, reason: "degraded" });
  });
});

describe("NOTARY_REFUSALS", () => {
  it("is one closed list: the fold's words and the notary's own, each once, each a fixed word", () => {
    expect(new Set(NOTARY_REFUSALS).size).toBe(NOTARY_REFUSALS.length);
    for (const r of FOLD_REFUSALS) expect(NOTARY_REFUSALS).toContain(r);
    for (const r of NOTARY_OWN_REFUSALS) expect(NOTARY_REFUSALS).toContain(r);
    expect(NOTARY_REFUSALS).toHaveLength(new Set([...FOLD_REFUSALS, ...NOTARY_OWN_REFUSALS]).size);
    for (const r of NOTARY_REFUSALS) expect(r).toMatch(/^[a-z][a-z0-9_]{0,63}$/);
    expect(Object.isFrozen(NOTARY_REFUSALS)).toBe(true);
    expect(isNotaryRefusal("re_sign")).toBe(true);
    expect(isNotaryRefusal("bad_prev")).toBe(true);
    expect(isNotaryRefusal("re-sign")).toBe(false);
    expect(isNotaryRefusal(undefined)).toBe(false);
  });
});

// the launcher binds the owner address into the hub role's commitment, and the console's browser draft must bind
// the same address, or the ledger writer refuses every first signature as `degraded`. Over an empty ledger (epoch 1,
// nothing listed), the trial genesis is admitted to head 0; a partial view still refuses, and says why.
describe("admit: the first signature over an empty ledger", () => {
  const OWNER = "owner@example.com";
  const drawn = drawSetupCode((n) => new Uint8Array(n).fill(7), OWNER);

  // The console's draft of the launcher's words, founded by its keeper's passkey, as the signer posts it back.
  const plainSha256 = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");

  function trial(owner: string | undefined, edit = (b: Record<string, Json>) => b) {
    const L = new Ledger();
    const d = draftGenesis(
      {
        words: drawn.words.join(" "),
        display: "AB",
        emailHmac: "c".repeat(64),
        instanceId: INSTANCE,
        signingHostname: RP_ID,
        consoleOrigin: "https://console.wd.example.test",
        install: {
          founderEmail: OWNER,
          hubAccountId: ACCOUNT,
          authorityBucket: L.bucket,
          generation: 1,
          release: {
            version: "1.0.0",
            release_sha256: "a".repeat(64),
            kernel_sha256: "b".repeat(64),
            seq: 1,
            fold_rules: [],
          },
          params: [],
          acceptedGaps: [],
        },
        ...(owner === undefined ? {} : { owner }),
      },
      new Date(L.t - 10 * S),
    );
    if (!d.ok) throw new Error(`draft refused: ${d.refusal} ${JSON.stringify(d.kernel)}`);
    const placed = L.found(edit(JSON.parse(d.draft.text) as Record<string, Json>), [newKey(d.draft.keeperId)]);
    const written = L.hub.pop();
    if (written === undefined) throw new Error("nothing stored");
    const input = (over: Partial<FoldInput> = {}): FoldInput =>
      L.input({
        hub: [],
        mailbox: [],
        sts_account_id: ACCOUNT,
        commitments: { genesis: drawn.commitment, recovery: null, a17_readback: null },
        ...over,
      });
    return { L, d: d.draft, placed, at: { seq: 0, stored: placed.raw, lm: written.lm }, input };
  }

  it("admits the console's owner-bound draft of the launcher's words to head 0", () => {
    const t = trial(OWNER);
    expect(t.d.commitment).toBe(drawn.commitment);
    expect(JSON.parse(t.d.text).setup).toEqual({ code: drawn.code, owner_fp: drawn.owner_fp });
    const got = admit(t.input(), t.at, t.L.now());
    expect(got.ok).toBe(true);
    if (!got.ok) return;
    expect(got.record_hash).toBe(t.placed.hash);
    expect(got.state.head?.seq).toBe(0);
    expect(got.state.epoch).toBe(1);
    expect(got.state.degraded).toBeNull();
  });

  it("never lands a genesis whose sealed GenesisCommitment is a stale render's", () => {
    const stale = "934a72e7".padEnd(64, "0");
    const t = trial(OWNER, (b) => ({
      ...b,
      install: {
        ...(b.install as Record<string, Json>),
        params: [{ stack: "hub", name: "GenesisCommitment", value_sha256: plainSha256(stale), shown: stale }],
      },
    }));
    expect(admit(t.input(), t.at, t.L.now())).toMatchObject({ ok: false, reason: "seal_commitment_mismatch" });
  });

  it("refuses the words-only draft the console made before, naming commitment_mismatch", () => {
    const t = trial(undefined);
    const got = admit(t.input(), t.at, t.L.now());
    expect(got).toMatchObject({ ok: false, reason: "degraded", cause: "commitment_mismatch" });
  });

  it("still refuses on a partial view, and names which part", () => {
    const t = trial(OWNER);
    const now = t.L.now();
    expect(admit(t.input({ hub: null }), t.at, now)).toMatchObject({ reason: "degraded", cause: "hub_unread" });
    expect(admit(t.input({ mailbox: null }), t.at, now)).toMatchObject({ reason: "degraded", cause: "mailbox_unread" });
    expect(admit(t.input({ capped: true }), t.at, now)).toMatchObject({ reason: "degraded", cause: "flood" });
    const tags = { genesis: "unread", recovery: "unread", a17_readback: "unread" } as const;
    expect(admit(t.input({ commitments: tags }), t.at, now)).toMatchObject({
      reason: "degraded",
      cause: "commitment_unread",
    });
    // A delete marker where none may be: position 0 shows an extra version.
    const marker = {
      key: "r/000000000000.json",
      version_id: "marker-1",
      lm: t.at.lm - 1_000,
      delete_marker: true,
      size: 0,
      etag: "",
      storage_class: "STANDARD",
      bytes: null,
    };
    expect(admit(t.input({ hub: [marker] }), t.at, now)).toMatchObject({
      ok: false,
      reason: "degraded",
      cause: "genesis_tampered",
    });
  });
});
