import { createHash, createPrivateKey, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { ENROLMENT_REFUSALS, type HardwareModel, KEY_CLASSES } from "./attest.js";
import { AUTHORITY_CTX } from "./body.js";
import { canon } from "./canon.js";
import { fromLastModified } from "./clock.js";
import { ENROL_REFUSALS, enrolChallenge } from "./enrol.js";
import {
  applyAccept,
  applyConfirm,
  applyCredentialAdd,
  applyCredentialRevoke,
  applyInvite,
  applyRemove,
  applyTrustRestrict,
  censusFacts,
  type EnrolEnv,
  foundRoster,
  KEEPER_REFUSALS,
  type KeeperResult,
  keeperViews,
  type LifecycleRecord,
  MAX_KEEPER_CREDENTIALS,
  type Roster,
} from "./keepers.js";
import { census } from "./quorum.js";
import type { Ceremony } from "./record.js";
import type { Json } from "./strictjson.js";

// ---------------------------------------------------------------------------------------------------------------
// Ceremonies, built the way a key and a browser build them.

const FIXTURES = fileURLToPath(new URL("./__fixtures__/attest/", import.meta.url));
const pemDer = (name: string): Buffer =>
  Buffer.from(
    readFileSync(`${FIXTURES}${name}.pem`, "utf8")
      .replace(/-----[^-]+-----/g, "")
      .replace(/\s+/g, ""),
    "base64",
  );
const b64u = (bytes: Uint8Array | string) => Buffer.from(bytes).toString("base64url");
const sha = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest();
const hex = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");

const AAGUID_A = "f1d0c0de-0000-4000-8000-00000000000a";
const AAGUID_C = "f1d0c0de-0000-4000-8000-00000000000c";
const RP_ID = "sign.wd.example.test";
const ORIGIN = `https://${RP_ID}`;
const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;
const AT = 0x40;

type CborIn = number | string | Uint8Array | CborIn[] | Map<number | string, CborIn>;
function head(major: number, n: number): number[] {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  return [(major << 5) | 25, n >> 8, n & 0xff];
}
function cbor(v: CborIn): Buffer {
  if (typeof v === "number") return Buffer.from(v >= 0 ? head(0, v) : head(1, -1 - v));
  if (typeof v === "string") return Buffer.concat([Buffer.from(head(3, Buffer.byteLength(v))), Buffer.from(v)]);
  if (v instanceof Uint8Array) return Buffer.concat([Buffer.from(head(2, v.length)), v]);
  if (Array.isArray(v)) return Buffer.concat([Buffer.from(head(4, v.length)), ...v.map(cbor)]);
  const parts: Buffer[] = [Buffer.from(head(5, v.size))];
  for (const [k, x] of v) parts.push(cbor(k), cbor(x));
  return Buffer.concat(parts);
}

interface Key {
  readonly id: Buffer;
  readonly cose: Map<number, CborIn>;
  readonly spki: string;
  readonly priv: KeyObject;
}

let keySerial = 0;
function newKey(spkiOf?: Key): Key {
  keySerial += 1;
  const id = Buffer.from(`keeper-credential-${String(keySerial).padStart(4, "0")}`);
  if (spkiOf !== undefined) return { ...spkiOf, id };
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const cose = new Map<number, CborIn>([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, Buffer.from(jwk.x ?? "", "base64url")],
    [-3, Buffer.from(jwk.y ?? "", "base64url")],
  ]);
  return { id, cose, spki: b64u(publicKey.export({ type: "spki", format: "der" })), priv: privateKey };
}

interface KeyOpts {
  readonly key?: Key;
  readonly flags?: number;
  readonly counter?: number;
  readonly aaguid?: string;
  /** A `packed` statement by the fixture leaf A, chained to root A: a verified model when AAGUID A is listed. */
  readonly packed?: boolean;
  readonly label?: string;
}

const LEAF_A = createPrivateKey(readFileSync(`${FIXTURES}leaf-a.key.pem`, "utf8"));

function ceremonyFor(key: Key, o: KeyOpts, challenge: string, origin = ORIGIN): Ceremony {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(o.counter ?? 0);
  const auth = Buffer.concat([
    sha(RP_ID),
    Buffer.from([o.flags ?? UP | UV | AT]),
    counter,
    Buffer.from((o.aaguid ?? AAGUID_A).replaceAll("-", ""), "hex"),
    Buffer.from([key.id.length >> 8, key.id.length & 0xff]),
    key.id,
    cbor(key.cose),
  ]);
  const client = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin }));
  const attStmt =
    o.packed === true
      ? new Map<number | string, CborIn>([
          ["alg", -7],
          ["sig", sign("sha256", Buffer.concat([auth, sha(client)]), LEAF_A)],
          ["x5c", [pemDer("leaf-a"), pemDer("inter-a")]],
        ])
      : new Map<number | string, CborIn>();
  const object = new Map<number | string, CborIn>([
    ["fmt", o.packed === true ? "packed" : "none"],
    ["attStmt", attStmt],
    ["authData", auth],
  ]);
  return { credential_id: b64u(key.id), client_data_json: b64u(client), attestation_object: b64u(cbor(object)) };
}

function claimOf(key: Key, o: KeyOpts): Record<string, Json> {
  const c: Record<string, Json> = {
    credential_id: b64u(key.id),
    alg: -7,
    spki: key.spki,
    aaguid: o.aaguid ?? AAGUID_A,
  };
  if (o.label !== undefined) c.label = o.label;
  return c;
}

// ---------------------------------------------------------------------------------------------------------------
// Bodies and records.

const K1 = "k_01HZX3J8K9M2N4P6Q8R0S1T2V1";
const K2 = "k_01HZX3J8K9M2N4P6Q8R0S1T2V2";
const K3 = "k_01HZX3J8K9M2N4P6Q8R0S1T2V3";
const T0 = Date.UTC(2026, 9, 5, 12, 0, 0);
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function header(kind: string, actor: string, at: number): Record<string, Json> {
  return {
    ctx: AUTHORITY_CTX,
    kind,
    instance_id: "prod-1",
    hub_account_id: "111122223333",
    generation: 1,
    epoch: 1,
    epoch_root: kind === "genesis" ? null : "e".repeat(64),
    link: kind === "genesis" ? null : { prev: { seq: 1, hash: "c".repeat(64) } },
    created: iso(at),
    sign_by: iso(at + 15 * MIN),
    actor,
    nonce: b64u(Buffer.alloc(16, keySerial & 0xff)),
    note: "Lifecycle.",
  };
}

const MODELS: readonly HardwareModel[] = [
  { aaguid: AAGUID_A, status: "trusted", aaguid_ext: "optional", roots: [b64u(pemDer("root-a"))] },
];
const ENV: EnrolEnv = { party: { rp_id: RP_ID, origin: ORIGIN }, models: MODELS, enrol_min: "synced" };

interface Enrolling {
  readonly body: Record<string, Json>;
  readonly ceremonies: Ceremony[];
  readonly keys: Key[];
}

// Puts claims into `pre` where its kind carries them and makes one ceremony per key over enrolChallenge(pre).
function enrol(pre: Record<string, Json>, opts: readonly KeyOpts[], put: (b: Record<string, Json>, c: Json[]) => void) {
  const challenge = enrolChallenge(pre);
  if (challenge === null) throw new Error("the test body has no enrolment challenge");
  const keys = opts.map((o) => o.key ?? newKey());
  const body = structuredClone(pre);
  put(
    body,
    keys.map((k, i) => claimOf(k, opts[i] ?? {})),
  );
  return { body, keys, ceremonies: keys.map((k, i) => ceremonyFor(k, opts[i] ?? {}, challenge)) } as Enrolling;
}

const PERSON1 = { keeper_id: K1, email_hmac: "a".repeat(64), display: "AB" };

function genesis(opts: readonly KeyOpts[] = [{}]): Enrolling {
  const pre: Record<string, Json> = { ...header("genesis", K1, T0), keeper: { ...PERSON1 } };
  return enrol(pre, opts, (b, c) => {
    (b.keeper as Record<string, Json>).credentials = c;
  });
}

function rec(seq: number, at: number, body: Json, over: Partial<LifecycleRecord> = {}): LifecycleRecord {
  return { seq, lm: fromLastModified(at), body_c14n: canon(body), signer: null, ...over };
}

function ok(r: KeeperResult): Roster {
  if (!r.ok) throw new Error(`refused: ${r.reason}`);
  return r.roster;
}
const reason = (r: KeeperResult) => (r.ok ? "ok" : r.reason);

function founded(opts: readonly KeyOpts[] = [{}]) {
  const g = genesis(opts);
  return { g, roster: ok(foundRoster(rec(0, T0 + MIN, g.body, { ceremonies: g.ceremonies }), ENV)) };
}

function inviteBody(person: { keeper_id: string; email_hmac: string; display: string }, at: number, days = 7) {
  return { ...header("keeper.invite", K1, at), person, expires: iso(at + days * DAY) };
}

function invited(roster: Roster, keeper = K2, at = T0 + HOUR) {
  const body = inviteBody({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" }, at);
  return { body, roster: ok(applyInvite(roster, rec(2, at + MIN, body))) };
}

function acceptBody(invite: Json, at: number, actor = K2): Record<string, Json> {
  const text = canon(invite);
  return { ...header("keeper.accept", actor, at), ref: { seq: 2, body_sha256: hex(text) }, ref_body_c14n: text };
}

function accepted(roster: Roster, invite: Json, opts: readonly KeyOpts[] = [{}], at = T0 + 2 * DAY) {
  const e = enrol(acceptBody(invite, at), opts, (b, c) => {
    b.credentials = c;
  });
  return { e, roster: ok(applyAccept(roster, rec(3, at + MIN, e.body, { ceremonies: e.ceremonies }), ENV)) };
}

function confirmBody(accept: Json, fingerprints: string[], at: number): Record<string, Json> {
  const text = canon(accept);
  return {
    ...header("keeper.confirm", K1, at),
    ref: { seq: 3, body_sha256: hex(text) },
    ref_body_c14n: text,
    spki_sha256: fingerprints,
  };
}

const fpOf = (k: Key) => hex(Buffer.from(k.spki, "base64url"));

// Genesis keeper `K1`, then `K2` invited, accepted and confirmed.
function twoKeepers(opts2: readonly KeyOpts[] = [{}]) {
  const f = founded();
  const inv = invited(f.roster);
  const acc = accepted(inv.roster, inv.body, opts2);
  const body = confirmBody(acc.e.body, acc.e.keys.map(fpOf), T0 + 3 * DAY);
  const signer = { keeper_id: K1, credential_id: b64u(f.g.keys[0]?.id ?? Buffer.alloc(0)) };
  const roster = ok(applyConfirm(acc.roster, rec(4, T0 + 3 * DAY + MIN, body, { signer })));
  return { f, inv, acc, roster };
}

const keeper = (r: Roster, id: string) => r.keepers.find((k) => k.keeper_id === id);

// ---------------------------------------------------------------------------------------------------------------

describe("genesis founds the roster", () => {
  it("makes the founder a confirmed keeper and stores what the kernel derived from each creation ceremony", () => {
    const { g, roster } = founded([{ counter: 7, label: "Laptop" }]);
    const k = keeper(roster, K1);
    expect(k?.state).toBe("confirmed");
    expect(k?.display).toBe("AB");
    const c = k?.credentials[0];
    expect(c).toMatchObject({
      credential_id: b64u(g.keys[0]?.id ?? ""),
      alg: -7,
      spki: g.keys[0]?.spki,
      spki_sha256: fpOf(g.keys[0] as Key),
      label: "Laptop",
      aaguid: AAGUID_A,
      aaguid_proven: false,
      key_class: "device_bound",
      backup_eligible: false,
      backed_up: false,
      attestation: { status: "none" },
      counter: 7,
      mark: { last_counter: 7, last_counter_at: T0 + MIN },
      synced_copy_seen: false,
      state: "live",
      enrolled_seq: 0,
    });
    expect(Object.isFrozen(roster)).toBe(true);
    expect(Object.isFrozen(k?.credentials)).toBe(true);
  });

  it("derives synced from BE and records BS, and attested hardware from a verified chain", () => {
    const { roster } = founded([{ flags: UP | UV | AT | BE | BS }, { packed: true }]);
    const [synced, hw] = keeper(roster, K1)?.credentials ?? [];
    expect(synced).toMatchObject({ key_class: "synced", backup_eligible: true, backed_up: true });
    expect(synced?.backed_up_since).toBe(T0 + MIN);
    expect(hw).toMatchObject({
      key_class: "attested_hardware",
      aaguid_proven: true,
      attestation: { status: "verified", model: AAGUID_A },
    });
  });

  it("takes one to three credentials, never none and never four", () => {
    expect(founded([{}, {}, {}]).roster.keepers[0]?.credentials).toHaveLength(3);
    for (const n of [0, 4]) {
      const g = genesis(Array.from({ length: n }, () => ({})));
      expect(reason(foundRoster(rec(0, T0 + MIN, g.body, { ceremonies: g.ceremonies }), ENV))).toBe("claim_count");
    }
  });

  it("applies enrol_min from policy, and refuses a ceremony that answered another body", () => {
    const g = genesis([{}]);
    const r = rec(0, T0 + MIN, g.body, { ceremonies: g.ceremonies });
    expect(reason(foundRoster(r, { ...ENV, enrol_min: "attested_hardware" }))).toBe("below_enrol_min");
    expect(reason(foundRoster(r, { ...ENV, enrol_min: "device_bound" }))).toBe("ok");
    const other = genesis([{}]);
    const swapped = rec(0, T0 + MIN, { ...g.body, note: "Another body." }, { ceremonies: g.ceremonies });
    expect(reason(foundRoster(swapped, ENV))).toBe("wrong_challenge");
    expect(reason(foundRoster(rec(0, T0 + MIN, other.body, { ceremonies: [] }), ENV))).toBe("claim_mismatch");
  });

  it("refuses a keeper without a display name, or one with a hidden character", () => {
    for (const display of ["", "A​B", "x".repeat(65)]) {
      const pre: Record<string, Json> = { ...header("genesis", K1, T0), keeper: { ...PERSON1, display } };
      const g = enrol(pre, [{}], (b, c) => {
        (b.keeper as Record<string, Json>).credentials = c;
      });
      expect(reason(foundRoster(rec(0, T0 + MIN, g.body, { ceremonies: g.ceremonies }), ENV))).toBe("bad_body");
    }
  });
});

describe("keeper.invite", () => {
  it("records the invite, expiring at most 7 days after it was created", () => {
    const { roster } = founded();
    const { roster: r } = invited(roster);
    expect(r.invites).toHaveLength(1);
    expect(r.invites[0]).toMatchObject({ keeper_id: K2, seq: 2, used: false });
    const at = T0 + HOUR;
    const person = { keeper_id: K3, email_hmac: "c".repeat(64), display: "EF" };
    expect(reason(applyInvite(roster, rec(2, at, inviteBody(person, at, 8))))).toBe("bad_expiry");
    expect(reason(applyInvite(roster, rec(2, at, inviteBody(person, at, 0))))).toBe("bad_expiry");
  });

  it("never reuses a keeper id, and holds the person to its closed shape", () => {
    const { roster } = founded();
    const at = T0 + HOUR;
    const same = inviteBody({ keeper_id: K1, email_hmac: "c".repeat(64), display: "EF" }, at);
    expect(reason(applyInvite(roster, rec(2, at, same)))).toBe("keeper_id_in_use");
    const { roster: r } = invited(roster);
    const again = inviteBody({ keeper_id: K2, email_hmac: "c".repeat(64), display: "EF" }, at);
    expect(reason(applyInvite(r, rec(5, at, again)))).toBe("keeper_id_in_use");
    const extra = { ...inviteBody({ keeper_id: K3, email_hmac: "c".repeat(64), display: "EF" }, at), x: 1 };
    expect(reason(applyInvite(roster, rec(2, at, extra)))).toBe("bad_body");
    const upper = inviteBody({ keeper_id: K3, email_hmac: "C".repeat(64), display: "EF" }, at);
    expect(reason(applyInvite(roster, rec(2, at, upper)))).toBe("bad_body");
    expect(reason(applyInvite(roster, rec(2, at, { ...same, kind: "keeper.remove" })))).toBe("wrong_kind");
  });
});

describe("keeper.accept", () => {
  it("makes the invitee pending_confirm with no power, and uses up the invite", () => {
    const { roster } = founded();
    const inv = invited(roster);
    const { roster: r } = accepted(inv.roster, inv.body, [{}, { flags: UP | UV | AT | BE }]);
    const k = keeper(r, K2);
    expect(k?.state).toBe("pending_confirm");
    expect(k?.credentials.map((c) => c.key_class)).toEqual(["device_bound", "synced"]);
    expect(r.invites[0]?.used).toBe(true);
    expect(census(keeperViews(r))).toBe(1);
  });

  it("refuses an unknown, expired, foreign or used invite", () => {
    const { roster } = founded();
    const inv = invited(roster);
    const at = T0 + 2 * DAY;
    const go = (r: Roster, body: Record<string, Json>, lm = at + MIN) => {
      const e = enrol(body, [{}], (b, c) => {
        b.credentials = c;
      });
      return reason(applyAccept(r, rec(3, lm, e.body, { ceremonies: e.ceremonies }), ENV));
    };
    expect(go(roster, acceptBody(inv.body, at))).toBe("unknown_invite");
    expect(go(inv.roster, acceptBody(inv.body, at, K3))).toBe("not_invitee");
    const late = T0 + HOUR + 7 * DAY;
    expect(go(inv.roster, acceptBody(inv.body, late - 5 * MIN), late)).toBe("invite_expired");
    const tampered = { ...acceptBody(inv.body, at), ref_body_c14n: canon({ ...inv.body, note: "Other." }) };
    expect(go(inv.roster, tampered)).toBe("bad_body");
    const once = accepted(inv.roster, inv.body);
    expect(go(once.roster, acceptBody(inv.body, at))).toBe("invite_used");
  });

  it("refuses a credential id or key already held by any keeper, or ever revoked", () => {
    const f = founded();
    const held = f.g.keys[0] as Key;
    const inv = invited(f.roster);
    const at = T0 + 2 * DAY;
    const go = (r: Roster, key: Key, env = ENV) => {
      const e = enrol(acceptBody(inv.body, at), [{ key }], (b, c) => {
        b.credentials = c;
      });
      return reason(applyAccept(r, rec(3, at + MIN, e.body, { ceremonies: e.ceremonies }), env));
    };
    expect(go(inv.roster, held)).toBe("credential_in_use");
    expect(go(inv.roster, newKey(held))).toBe("credential_in_use");
    // A key in use is named before the estate's minimum, as the closed list orders them.
    expect(go(inv.roster, newKey(held), { ...ENV, enrol_min: "attested_hardware" })).toBe("credential_in_use");
    const revoked = ok(
      applyCredentialRevoke(
        inv.roster,
        rec(
          4,
          at,
          {
            ...header("credential.revoke", K1, at),
            credential_id: b64u(held.id),
            spki_sha256: fpOf(held),
            reason: "x",
          },
          { signer: { keeper_id: K1, credential_id: b64u(held.id) } },
        ),
      ),
    );
    expect(go(revoked, held)).toBe("credential_tombstoned");
    expect(go(revoked, newKey(held))).toBe("credential_tombstoned");
  });
});

describe("keeper.confirm", () => {
  it("makes the keeper confirmed at the confirm's position, and says it raised the census from one to two", () => {
    const t = twoKeepers();
    expect(keeper(t.roster, K2)?.state).toBe("confirmed");
    expect(keeper(t.roster, K2)?.confirmed_seq).toBe(4);
    expect(census(keeperViews(t.roster))).toBe(2);
    expect(censusFacts(t.acc.roster, t.roster, "synced")).toEqual({ census_raise: true, census_drop: false });
  });

  it("refuses fingerprints that are not the accept's claims, in order", () => {
    const f = founded();
    const inv = invited(f.roster);
    const acc = accepted(inv.roster, inv.body, [{}, {}]);
    const fps = acc.e.keys.map(fpOf);
    const at = T0 + 3 * DAY;
    const go = (list: string[], lm = at + MIN, body = confirmBody(acc.e.body, list, at)) =>
      reason(applyConfirm(acc.roster, rec(4, lm, body)));
    expect(go(fps)).toBe("ok");
    expect(go([...fps].reverse())).toBe("fingerprint_mismatch");
    expect(go([fps[0] as string])).toBe("fingerprint_mismatch");
    expect(go([...fps, "0".repeat(64)])).toBe("fingerprint_mismatch");
    expect(go(["ZZ"])).toBe("bad_body");
  });

  it("closes 7 days after the accept, and confirms a keeper once", () => {
    const t = twoKeepers();
    const fps = t.acc.e.keys.map(fpOf);
    const acceptLm = T0 + 2 * DAY + MIN;
    const late = confirmBody(t.acc.e.body, fps, acceptLm + 7 * DAY - 5 * MIN);
    expect(reason(applyConfirm(t.acc.roster, rec(4, acceptLm + 7 * DAY, late)))).toBe("confirm_late");
    expect(reason(applyConfirm(t.acc.roster, rec(4, acceptLm + 7 * DAY - 1, late)))).toBe("ok");
    expect(reason(applyConfirm(t.roster, rec(5, acceptLm + DAY, late)))).toBe("not_pending");
    const stranger = { ...confirmBody(t.acc.e.body, fps, T0 + 3 * DAY), ref: { seq: 9, body_sha256: "0".repeat(64) } };
    expect(reason(applyConfirm(t.acc.roster, rec(4, T0 + 3 * DAY, stranger)))).toBe("bad_body");
  });
});

describe("keeper.remove", () => {
  const removeBody = (id: string, why: string) => ({
    ...header("keeper.remove", K1, T0 + 4 * DAY),
    keeper_id: id,
    reason: why,
  });

  it("keeps the last eligible credential at the signed floor even if another keeper remains", () => {
    const { roster } = twoKeepers([{ packed: true }]);
    const remove = rec(5, T0 + 4 * DAY, removeBody(K2, "left"));
    expect(reason(applyRemove(roster, remove, "attested_hardware"))).toBe("last_credential");
    const after = ok(applyRemove(roster, remove, "device_bound"));
    expect(reason(applyRemove(after, rec(6, T0 + 5 * DAY, removeBody(K1, "left"))))).toBe("last_credential");
  });

  it("revokes and tombstones every credential, names the subject, and says when the census drops to one", () => {
    const t = twoKeepers();
    const r = applyRemove(t.roster, rec(5, T0 + 4 * DAY, removeBody(K2, "left")));
    expect(r.ok && r.subject).toBe(K2);
    expect(r.ok && r.compromised).toBe(false);
    const after = ok(r);
    expect(keeper(after, K2)?.state).toBe("removed");
    expect(keeper(after, K2)?.credentials.every((c) => c.state === "revoked")).toBe(true);
    expect(after.tombstoned_ids).toContain(b64u(t.acc.e.keys[0]?.id ?? ""));
    expect(after.tombstoned_spkis).toContain(t.acc.e.keys[0]?.spki);
    expect(censusFacts(t.roster, after, "synced")).toEqual({ census_raise: false, census_drop: true });
    const c = applyRemove(t.roster, rec(5, T0 + 4 * DAY, removeBody(K2, "compromised")));
    expect(c.ok && c.compromised).toBe(true);
  });

  it("refuses an unknown or already removed keeper and a reason outside the list", () => {
    const t = twoKeepers();
    expect(reason(applyRemove(t.roster, rec(5, T0, removeBody(K3, "left"))))).toBe("unknown_keeper");
    expect(reason(applyRemove(t.roster, rec(5, T0, removeBody(K2, "bored"))))).toBe("bad_body");
    const gone = ok(applyRemove(t.roster, rec(5, T0, removeBody(K2, "lost_keys"))));
    expect(reason(applyRemove(gone, rec(6, T0, removeBody(K2, "left"))))).toBe("keeper_removed");
  });

  it("can remove a pending invitee, which is how a hijacked accept is ended", () => {
    const f = founded();
    const inv = invited(f.roster);
    const acc = accepted(inv.roster, inv.body);
    expect(keeper(ok(applyRemove(acc.roster, rec(4, T0, removeBody(K2, "compromised")))), K2)?.state).toBe("removed");
  });
});

describe("credential.add and credential.revoke", () => {
  function add(roster: Roster, actor: string, signerCred: string, opts: KeyOpts = {}, env = ENV) {
    const at = T0 + 5 * DAY;
    const e = enrol({ ...header("credential.add", actor, at) }, [opts], (b, c) => {
      b.credential = c[0] as Json;
    });
    const r = rec(6, at + MIN, e.body, {
      ceremonies: e.ceremonies,
      signer: { keeper_id: actor, credential_id: signerCred },
    });
    return { e, result: applyCredentialAdd(roster, r, env) };
  }

  it("adds a credential to the signer's own keeper, up to three, with enrol_min applied", () => {
    const t = twoKeepers();
    const own = b64u(t.acc.e.keys[0]?.id ?? "");
    const a = add(t.roster, K2, own, { flags: UP | UV | AT | BE });
    const r = ok(a.result);
    expect(keeper(r, K2)?.credentials.map((c) => c.key_class)).toEqual(["device_bound", "synced"]);
    expect(keeper(r, K2)?.credentials[1]?.enrolled_seq).toBe(6);
    expect(reason(add(t.roster, K2, own, {}, { ...ENV, enrol_min: "attested_hardware" }).result)).toBe(
      "below_enrol_min",
    );
    const r3 = ok(add(r, K2, own).result);
    expect(MAX_KEEPER_CREDENTIALS).toBe(3);
    expect(reason(add(r3, K2, own).result)).toBe("credential_cap");
  });

  it("refuses a signer key that is not the actor's own live key, and a key another keeper holds", () => {
    const t = twoKeepers();
    const k1Cred = b64u(t.f.g.keys[0]?.id ?? "");
    expect(reason(add(t.roster, K2, k1Cred).result)).toBe("signer_not_owner");
    const own = b64u(t.acc.e.keys[0]?.id ?? "");
    expect(reason(add(t.roster, K2, own, { key: newKey(t.f.g.keys[0]) }).result)).toBe("credential_in_use");
  });

  const revokeBody = (actor: string, key: Key, fp = fpOf(key)) => ({
    ...header("credential.revoke", actor, T0 + 6 * DAY),
    credential_id: b64u(key.id),
    spki_sha256: fp,
    reason: "Lost on a train.",
  });

  it("is restraint on your own key and root on another's, and the tombstone is permanent", () => {
    const t = twoKeepers();
    const k2Key = t.acc.e.keys[0] as Key;
    const signer = (id: string, key: Key) => ({ signer: { keeper_id: id, credential_id: b64u(key.id) } });
    const own = applyCredentialRevoke(t.roster, rec(7, T0, revokeBody(K2, k2Key), signer(K2, k2Key)));
    expect(own.ok && own.cls).toBe("restraint");
    expect(own.ok && own.subject).toBe(K2);
    const other = applyCredentialRevoke(t.roster, rec(7, T0, revokeBody(K1, k2Key), signer(K1, t.f.g.keys[0] as Key)));
    expect(other.ok && other.cls).toBe("root");
    const after = ok(own);
    expect(keeper(after, K2)?.credentials[0]?.state).toBe("revoked");
    expect(after.tombstoned_ids).toContain(b64u(k2Key.id));
    expect(censusFacts(t.roster, after, "synced").census_drop).toBe(true);
    expect(reason(applyCredentialRevoke(after, rec(8, T0, revokeBody(K2, k2Key), signer(K2, k2Key))))).toBe(
      "credential_revoked",
    );
  });

  // The last-credential guard exists only when the fold passes a floor: without one the old rule folds the record.
  it("with a guard floor refuses a revoke that leaves no live credential at it, and no other revoke", () => {
    const t = founded();
    const key = t.g.keys[0] as Key;
    const s = { signer: { keeper_id: K1, credential_id: b64u(key.id) } };
    const body = revokeBody(K1, key);
    expect(reason(applyCredentialRevoke(t.roster, rec(7, T0, body, s), "synced"))).toBe("last_credential");
    expect(applyCredentialRevoke(t.roster, rec(7, T0, body, s)).ok).toBe(true);
    const two = twoKeepers();
    const k2Key = two.acc.e.keys[0] as Key;
    const other = applyCredentialRevoke(
      two.roster,
      rec(7, T0, revokeBody(K1, k2Key), { signer: { keeper_id: K1, credential_id: b64u(two.f.g.keys[0]?.id ?? "") } }),
      "synced",
    );
    expect(other.ok).toBe(true);
  });

  it("refuses an unknown credential and a fingerprint that is not its key", () => {
    const t = twoKeepers();
    const k2Key = t.acc.e.keys[0] as Key;
    const s = { signer: { keeper_id: K2, credential_id: b64u(k2Key.id) } };
    expect(reason(applyCredentialRevoke(t.roster, rec(7, T0, revokeBody(K2, newKey()), s)))).toBe("unknown_credential");
    expect(reason(applyCredentialRevoke(t.roster, rec(7, T0, revokeBody(K2, k2Key, "0".repeat(64)), s)))).toBe(
      "fingerprint_mismatch",
    );
    const hidden = { ...revokeBody(K2, k2Key), reason: "a‮b" };
    expect(reason(applyCredentialRevoke(t.roster, rec(7, T0, hidden, s)))).toBe("bad_body");
  });
});

describe("trust.restrict binds verified models only", () => {
  const restrictBody = (aaguids: Json[]) => ({ ...header("trust.restrict", K1, T0 + 4 * DAY), deny_aaguids: aaguids });

  it("distrusts credentials of a verified model, and leaves a key that only claims that model alone", () => {
    const t = twoKeepers([{ packed: true }, {}]);
    const r = applyTrustRestrict(t.roster, rec(5, T0 + 4 * DAY, restrictBody([AAGUID_A])));
    expect(r.ok && r.distrusted).toEqual([b64u(t.acc.e.keys[0]?.id ?? "")]);
    const after = ok(r);
    expect(keeper(after, K2)?.credentials.map((c) => c.state)).toEqual(["distrusted", "live"]);
    expect(keeper(after, K1)?.credentials[0]?.state).toBe("live");
    expect(after.deny_aaguids).toEqual([AAGUID_A]);
  });

  it("with a guard floor refuses a restrict that distrusts every live credential at it", () => {
    const t = founded([{ packed: true }]);
    const body = restrictBody([AAGUID_A]);
    expect(keeper(t.roster, K1)?.credentials[0]?.attestation.status).toBe("verified");
    expect(reason(applyTrustRestrict(t.roster, rec(5, T0, body), "synced"))).toBe("last_credential");
    expect(applyTrustRestrict(t.roster, rec(5, T0, body)).ok).toBe(true);
  });

  it("narrows only, and refuses a list that adds nothing or is out of shape", () => {
    const { roster } = founded();
    const once = ok(applyTrustRestrict(roster, rec(5, T0, restrictBody([AAGUID_A]))));
    expect(reason(applyTrustRestrict(once, rec(6, T0, restrictBody([AAGUID_A]))))).toBe("restrict_no_change");
    const twice = ok(applyTrustRestrict(once, rec(6, T0, restrictBody([AAGUID_A, AAGUID_C]))));
    expect(twice.deny_aaguids).toEqual([AAGUID_A, AAGUID_C]);
    for (const bad of [[], [AAGUID_C, AAGUID_C], [AAGUID_C.toUpperCase()], [1]]) {
      expect(reason(applyTrustRestrict(roster, rec(5, T0, restrictBody(bad))))).toBe("bad_body");
    }
  });

  it("refuses a later enrolment of a verified restricted model, and enrols a claimed one at its flag class", () => {
    const { roster } = founded();
    const restricted = ok(applyTrustRestrict(roster, rec(1, T0, restrictBody([AAGUID_A]))));
    const inv = invited(restricted);
    const at = T0 + 2 * DAY;
    const go = (o: KeyOpts) => {
      const e = enrol(acceptBody(inv.body, at), [o], (b, c) => {
        b.credentials = c;
      });
      return applyAccept(inv.roster, rec(3, at + MIN, e.body, { ceremonies: e.ceremonies }), ENV);
    };
    expect(reason(go({ packed: true }))).toBe("model_denied");
    expect(keeper(ok(go({})), K2)?.credentials[0]?.key_class).toBe("device_bound");
  });
});

describe("refusals are closed words, and attacker bytes never throw", () => {
  it("keeps the lifecycle list closed and apart from the enrolment and claim lists", () => {
    const all = [...KEEPER_REFUSALS, ...ENROLMENT_REFUSALS, ...ENROL_REFUSALS];
    expect(new Set(all).size).toBe(all.length);
    expect(KEY_CLASSES).toEqual(["synced", "device_bound", "attested_hardware"]);
  });

  it("names only enrolment-list words for any mutated ceremony, and never proves a model from one", () => {
    const f = founded();
    const inv = invited(f.roster);
    const at = T0 + 2 * DAY;
    const e = enrol(acceptBody(inv.body, at), [{ packed: true }], (b, c) => {
      b.credentials = c;
    });
    const ceremony = e.ceremonies[0] as Ceremony;
    const object = Buffer.from(ceremony.attestation_object, "base64url");
    property({ runs: 300, seed: 0x4ee9e5 }, (rand) => {
      const bytes = Buffer.from(object);
      for (let i = rand.int(1, 4); i > 0; i -= 1) bytes[rand.int(0, bytes.length - 1)] = rand.int(0, 255);
      if (bytes.equals(object)) return;
      const r = applyAccept(
        inv.roster,
        rec(3, at + MIN, e.body, { ceremonies: [{ ...ceremony, attestation_object: b64u(bytes) }] }),
        ENV,
      );
      if (!r.ok) {
        expect(ENROLMENT_REFUSALS as readonly string[]).toContain(r.reason);
        return;
      }
      expect(keeper(r.roster, K2)?.credentials[0]?.key_class).not.toBe("attested_hardware");
    });
  });

  it("never throws on a body that is not a body, and leaves the roster it was given unchanged", () => {
    const { roster } = founded();
    const before = JSON.stringify(roster);
    const r = rec(2, T0, {});
    for (const body_c14n of ["", "{", "[]", "null", canon({ ctx: AUTHORITY_CTX }), "\u0000"]) {
      for (const apply of [applyInvite, applyRemove, applyTrustRestrict, applyConfirm]) {
        const out = apply(roster, { ...r, body_c14n });
        expect(out.ok).toBe(false);
        expect(KEEPER_REFUSALS as readonly string[]).toContain(out.ok ? "" : out.reason);
      }
      expect(applyAccept(roster, { ...r, body_c14n }, ENV).ok).toBe(false);
      expect(applyCredentialAdd(roster, { ...r, body_c14n }, ENV).ok).toBe(false);
    }
    expect(JSON.stringify(roster)).toBe(before);
  });
});
