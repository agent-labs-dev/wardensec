import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { viewersWaiting } from "../authority/viewers-waiting.js";
import { DAY, iso, MIN } from "../testing/authority-ledger.js";
import { K1, K2, K3, Ledger, newKey, run, twoKeepers } from "./pages/__fixtures__/authority.js";
import {
  cachedPeople,
  DOOR_FOLD_TTL_MS,
  doorFor,
  emailHmac,
  keeperOfWith,
  PERSON_CONTEXT,
  personOf,
  roleFor,
} from "./roles.js";

// a person in the ledger is `email_hmac = HMAC-SHA256(people_key, "wardensec.person.v1\0" ‖ lower-cased e-mail)`. The
// console finds who a door identity is by it: a confirmed keeper, a keeper waiting for confirmation, the invitee of an
// open invite, or nobody. Only a confirmed keeper signs.

const KEY = new Uint8Array(32).fill(7);
const CY = "cy@example.com";

function inviteCy(t: ReturnType<typeof twoKeepers>, o: { expires?: number } = {}) {
  const person = { keeper_id: K3, email_hmac: emailHmac(KEY, CY), display: "Cy" };
  const inv = t.L.put("keeper.invite", K1, { person, expires: iso(o.expires ?? t.L.t + 6 * DAY) }, { key: t.a });
  t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
  return inv;
}

describe("email_hmac", () => {
  it("is HMAC-SHA256 under the people key of the person context and the lower-cased address", () => {
    const want = createHmac("sha256", KEY).update(`wardensec.person.v1\0${CY}`).digest("hex");
    expect(PERSON_CONTEXT).toBe("wardensec.person.v1\0");
    expect(emailHmac(KEY, CY)).toBe(want);
    expect(emailHmac(KEY, "Cy@Example.COM")).toBe(want);
    expect(emailHmac(new Uint8Array(32).fill(8), CY)).not.toBe(want);
  });

  it("refuses a people key that is not 32 bytes", () => {
    expect(() => emailHmac(new Uint8Array(31), CY)).toThrow(RangeError);
  });
});

describe("who a door identity is in the ledger", () => {
  it("finds a confirmed approver by their email_hmac", () => {
    const t = twoKeepers();
    const s = run(t.L);
    expect(personOf(s, "a".repeat(64), t.L.t)).toMatchObject({ as: "keeper", keeper: { keeper_id: K1 } });
    expect(personOf(s, "f".repeat(64), t.L.t)).toBeNull();
    expect(personOf(s, "not a hash", t.L.t)).toBeNull();
  });

  it("finds the invitee of an open invite, until it is used or expires", () => {
    const t = twoKeepers();
    const inv = inviteCy(t);
    t.L.wait(DAY + 10 * MIN);
    const mine = emailHmac(KEY, CY);
    expect(personOf(run(t.L), mine, t.L.t)).toMatchObject({ as: "invited", invite: { keeper_id: K3 } });
    expect(personOf(run(t.L), mine, t.L.t + 6 * DAY)).toBeNull();
    t.L.enrolling("keeper.accept", K3, Ledger.ref(inv), [newKey(K3)]);
    const s = run(t.L);
    expect(personOf(s, mine, t.L.t)).toMatchObject({ as: "pending_confirm", keeper: { keeper_id: K3 } });
  });

  it("signs only as a confirmed approver", () => {
    const t = twoKeepers();
    const inv = inviteCy(t);
    t.L.wait(DAY + 10 * MIN);
    t.L.enrolling("keeper.accept", K3, Ledger.ref(inv), [newKey(K3)]);
    const keeperOf = keeperOfWith(KEY, () => t.L.t);
    // Invited, then enrolled: no power yet.
    expect(keeperOf({ key: "k3", email: CY }, run(t.L))).toBeNull();
    const s = run(t.L);
    const acc = s.roster.keepers.find((k) => k.keeper_id === K3)?.accept;
    if (acc === undefined || acc === null) throw new Error("no accept");
    const accepted = t.L.hub.find((v) => v.key.endsWith(`${String(acc.seq).padStart(12, "0")}.json`));
    if (accepted === undefined) throw new Error("no accept record");
    const body = (JSON.parse(Buffer.from(accepted.bytes ?? []).toString("utf8")) as { body_c14n: string }).body_c14n;
    const confirm = t.L.put(
      "keeper.confirm",
      K1,
      { ref: { seq: acc.seq, body_sha256: acc.body_sha256 }, ref_body_c14n: body, spki_sha256: [...acc.fingerprints] },
      { key: t.a },
    );
    t.L.put("approve", K2, Ledger.ref(confirm), { key: t.b });
    t.L.wait(3 * DAY + 10 * MIN);
    expect(keeperOf({ key: "k3", email: CY }, run(t.L))).toBe(K3);
    expect(keeperOf({ key: "k9", email: "nobody@example.com" }, run(t.L))).toBeNull();
  });

  it("is nobody before genesis", () => {
    const L = new Ledger();
    const s = run(L);
    expect(personOf(s, emailHmac(KEY, CY), L.t)).toBeNull();
  });
});

// Who may open the console is the kernel fold and nothing else. A confirmed keeper signs; a people.set (or genesis)
// reader reads; an invitee and a keeper waiting for confirmation read so they can finish; before genesis only the
// founder comes in; anyone else is told to ask a keeper.
describe("roleFor, from the fold alone", () => {
  const CAM = "cam@example.com";

  it("makes a confirmed approver an approver and nobody else a signer", () => {
    const t = twoKeepers();
    const s = run(t.L);
    expect(roleFor(s, "a".repeat(64), "ab@example.com", t.L.t)).toBe("keeper");
    expect(roleFor(s, emailHmac(KEY, CAM), CAM, t.L.t)).toBeNull();
    expect(roleFor(s, "not a hash", CAM, t.L.t)).toBeNull();
  });

  it("lets a people.set viewer read, and stops when an approver takes it away", () => {
    const t = twoKeepers();
    const mine = emailHmac(KEY, CAM);
    const add = t.L.put("people.set", K1, { email_hmac: mine, display: "Cam", role: "viewer" }, { key: t.a });
    t.L.put("approve", K2, Ledger.ref(add), { key: t.b });
    t.L.wait(DAY + 10 * MIN);
    expect(roleFor(run(t.L), mine, CAM, t.L.t)).toBe("viewer");
    t.L.put("people.set", K1, { email_hmac: mine, display: "Cam", role: "none" }, { key: t.a, link: "anchor" });
    expect(roleFor(run(t.L, 2 * MIN), mine, CAM, t.L.t)).toBeNull();
  });

  it("lets a reader genesis named read", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, {
      people: [{ email_hmac: emailHmac(KEY, CAM), display: "Cam", role: "viewer" }],
    });
    expect(roleFor(run(L), emailHmac(KEY, CAM), CAM, L.t)).toBe("viewer");
  });

  it("lets an invitee and an approver waiting for confirmation read, so they can finish, and sign nothing", () => {
    const t = twoKeepers();
    const inv = inviteCy(t);
    t.L.wait(DAY + 10 * MIN);
    const mine = emailHmac(KEY, CY);
    expect(roleFor(run(t.L), mine, CY, t.L.t)).toBe("viewer");
    t.L.enrolling("keeper.accept", K3, Ledger.ref(inv), [newKey(K3)]);
    expect(roleFor(run(t.L), mine, CY, t.L.t)).toBe("viewer");
  });

  it("before genesis lets in the founder the install named, and nobody else", () => {
    const L = new Ledger();
    const s = run(L);
    expect(s.status).toBe("awaiting_genesis");
    expect(roleFor(s, emailHmac(KEY, CY), "Cy@Example.com", L.t, CY)).toBe("keeper");
    expect(roleFor(s, emailHmac(KEY, CAM), CAM, L.t, CY)).toBeNull();
    expect(roleFor(s, emailHmac(KEY, CY), CY, L.t)).toBeNull();
    expect(roleFor(s, emailHmac(KEY, CY), CY, L.t, "")).toBeNull();
  });
});

describe("doorFor", () => {
  const identity = { key: "k", email: CY };
  it("says unreadable when there is no source, the fold throws, or the people key cannot hash", async () => {
    expect(await doorFor(undefined, identity, 0)).toEqual({ role: null, why: "unreadable" });
    const t = twoKeepers();
    const state = run(t.L);
    const throws = () => Promise.reject(new Error("bucket down"));
    expect(await doorFor({ fold: throws, emailHmac: (e) => emailHmac(KEY, e) }, identity, 0)).toEqual({
      role: null,
      why: "unreadable",
    });
    const badKey = { fold: () => Promise.resolve(state), emailHmac: (e: string) => emailHmac(new Uint8Array(3), e) };
    expect(await doorFor(badKey, identity, 0)).toEqual({ role: null, why: "unreadable" });
    const good = { fold: () => Promise.resolve(state), emailHmac: (e: string) => emailHmac(KEY, e) };
    expect(await doorFor(good, identity, t.L.t)).toEqual({ role: null, why: "not_invited" });
    expect(await doorFor({ ...good, emailHmac: () => "a".repeat(64) }, identity, t.L.t)).toEqual({ role: "keeper" });
  });

  it("tells an approved viewer still in their hold when they can read, and nothing before approval", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const cy = emailHmac(KEY, CY);
    L.put("people.set", K1, { email_hmac: cy, display: "Cy", role: "viewer" }, { key: a });
    const state = run(L);
    const from = viewersWaiting(state)[0]?.apply_at;
    expect(typeof from).toBe("number");
    const source = { fold: () => Promise.resolve(state), emailHmac: (e: string) => emailHmac(KEY, e) };
    expect(await doorFor(source, identity, L.t)).toEqual({ role: null, why: "waiting", from_ms: from });
    // Approvals short: the person is not yet let in at any time, so the door says they are not invited.
    const t = twoKeepers();
    t.L.put("people.set", K1, { email_hmac: cy, display: "Cy", role: "viewer" }, { key: t.a });
    const short = run(t.L);
    expect(viewersWaiting(short).map((w) => w.status)).toEqual(["pending"]);
    const pending = { fold: () => Promise.resolve(short), emailHmac: (e: string) => emailHmac(KEY, e) };
    expect(await doorFor(pending, identity, t.L.t)).toEqual({ role: null, why: "not_invited" });
    // Once the hold ends the viewer reads (a sole approver with no Witness waits the access day).
    L.wait(DAY + 10 * MIN);
    const later = run(L);
    expect(await doorFor({ ...source, fold: () => Promise.resolve(later) }, identity, L.t)).toEqual({ role: "viewer" });
  });

  // a fold that is `folded` but degraded has no roster to read. Its founder is the keeper by the install's own
  // address, anyone else is unreadable (never unlisted), and both say why with the commitment prints.
  it("answers a folded-and-degraded fold as unreadable, the founder as keeper, with its cause and prints", async () => {
    const t = twoKeepers();
    const degraded = { ...run(t.L), degraded: "genesis_mismatch", degraded_cause: "commitment_mismatch" } as const;
    expect(degraded.status).toBe("folded");
    const prints = { live: "aaaaaaaaaaaa", genesis: "aaaaaaaaaaaa", snapshot: "bbbbbbbbbbbb" };
    const source = {
      fold: () => Promise.resolve(degraded),
      emailHmac: () => "a".repeat(64),
      founderEmail: "founder@example.com",
      prints: () => Promise.resolve(prints),
    };
    // The first keeper's hash, which the roster would name a keeper, does not open a degraded fold's door.
    expect(personOf(degraded, "a".repeat(64), t.L.t)).toBeNull();
    expect(roleFor(degraded, "a".repeat(64), CY, t.L.t, "founder@example.com")).toBeNull();
    expect(await doorFor(source, identity, t.L.t)).toEqual({
      role: null,
      why: "unreadable",
      degraded_cause: "commitment_mismatch",
      ...prints,
    });
    const founder = { key: "f", email: "Founder@Example.com" };
    expect(await doorFor(source, founder, t.L.t)).toEqual({
      role: "keeper",
      degraded_cause: "commitment_mismatch",
      ...prints,
    });
  });
});

// The door folds the roster for every request, static files included. One fold serves a short window;
// a fold that fails is not kept, so an unreadable roster never turns into a stale open door.
describe("the door's kept fold", () => {
  it("walks the ledger once per window, waits on a fold in flight, and never keeps a failure", async () => {
    const { L } = twoKeepers();
    let folds = 0;
    let fail = false;
    let now = 1_000;
    const source = cachedPeople(
      {
        fold: () => {
          folds += 1;
          return fail ? Promise.reject(new Error("down")) : Promise.resolve(run(L));
        },
        emailHmac: (e) => emailHmac(new Uint8Array(32).fill(7), e),
      },
      () => now,
    );
    await Promise.all([source.fold(), source.fold(), source.fold()]);
    expect(folds).toBe(1);
    now += DOOR_FOLD_TTL_MS - 1;
    await source.fold();
    expect(folds).toBe(1);
    now += 1;
    fail = true;
    await expect(source.fold()).rejects.toThrow("down");
    await expect(source.fold()).rejects.toThrow("down");
    expect(folds).toBe(3);
    fail = false;
    await source.fold();
    expect(folds).toBe(4);
    // A clock that steps back is a new window, not a kept answer from the future.
    now -= 60_000;
    await source.fold();
    expect(folds).toBe(5);
  });
});
