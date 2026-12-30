// A test ledger: builds authority records the way a keeper's key, a browser and the notary build them, and lists them
// the way the reader hands them to the kernel fold.

import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { AUTHORITY_CTX } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import { enrolChallenge } from "../authority/kernel/enrol.js";
import type { FoldInput } from "../authority/kernel/fold.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import { evaluateChange } from "../authority/kernel/policykeys.js";
import type { Ceremony, KeeperSig } from "../authority/kernel/record.js";
import { recordKey } from "../authority/kernel/record.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { HubVersion, MailboxObject } from "../authority/kernel/walk.js";
import { bodyChallenge } from "../authority/kernel/webauthn.js";
import type { SignedCheckpoint } from "../authority/kernel/witness.js";
import { CHECKPOINT_CTX } from "../authority/kernel/witness.js";

export const RP_ID = "sign.wd.example.test";
export const ORIGIN = `https://${RP_ID}`;
export const INSTANCE = "a2b3c4d5";
export const ACCOUNT = "111122223333";
export const AAGUID = "f1d0c0de-0000-4000-8000-00000000000a";
export const BUCKET = `wardensec-authority-${ACCOUNT}-${INSTANCE}-g01`;
export const SETUP_CODE = "ABCDEFGHIJKLMNOPQRSTUVWX";
export const WITNESS_ACCOUNT = "444455556666";
export const UP = 0x01;
export const UV = 0x04;
export const BE = 0x08;
export const BS = 0x10;
const AT = 0x40;

export const S = 1000;
export const MIN = 60 * S;
export const HOUR = 60 * MIN;
export const DAY = 24 * HOUR;
export const T0 = Date.UTC(2026, 9, 5, 12, 0, 0);

export const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
export const b64u = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString("base64url");
export const sha = (bytes: Uint8Array | string): Buffer => createHash("sha256").update(bytes).digest();
export const hex = (bytes: Uint8Array | string): string => createHash("sha256").update(bytes).digest("hex");

/** The signed regional anchor on installs whose snapshot predates install.hub. */
export const homeRegionParam = (region: string) => ({
  stack: "hub",
  name: "HomeRegion",
  value_sha256: hex(region),
  shown: region,
});

export const keeperId = (n: number): string => `k_01HZX3J8K9M2N4P6Q8R0S1T2V${n}`;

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

/** A keeper's passkey. `synced` keys set BE (and BS) in every ceremony and assertion. */
export interface Key {
  readonly keeper: string;
  readonly id: Buffer;
  readonly credential_id: string;
  readonly cose: Map<number, CborIn>;
  readonly spki: string;
  readonly priv: KeyObject;
  readonly synced: boolean;
  /** BS: a synced key reports itself backed up. */
  bs: boolean;
  counter: number;
}

let serial = 0;
export function newKey(keeper: string, synced = false, bs = synced): Key {
  serial += 1;
  const id = Buffer.from(`fold-credential-${String(serial).padStart(5, "0")}`);
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const cose = new Map<number, CborIn>([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, Buffer.from(jwk.x ?? "", "base64url")],
    [-3, Buffer.from(jwk.y ?? "", "base64url")],
  ]);
  return {
    keeper,
    id,
    credential_id: b64u(id),
    cose,
    spki: b64u(publicKey.export({ type: "spki", format: "der" })),
    priv: privateKey,
    synced,
    bs,
    counter: 0,
  };
}

function flagsOf(key: Key): number {
  return UP | UV | (key.synced ? BE : 0) | (key.synced && key.bs ? BS : 0);
}

/** One creation ceremony for `key` over `challenge`, by default on this ledger's signing party. */
export function ceremonyFor(key: Key, challenge: string, rpId: string = RP_ID): Ceremony {
  const origin = `https://${rpId}`;
  const auth = Buffer.concat([
    sha(rpId),
    Buffer.from([flagsOf(key) | AT]),
    Buffer.alloc(4),
    Buffer.from(AAGUID.replaceAll("-", ""), "hex"),
    Buffer.from([key.id.length >> 8, key.id.length & 0xff]),
    key.id,
    cbor(key.cose),
  ]);
  const client = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin }));
  const object = new Map<number | string, CborIn>([
    ["fmt", "none"],
    ["attStmt", new Map()],
    ["authData", auth],
  ]);
  return { credential_id: key.credential_id, client_data_json: b64u(client), attestation_object: b64u(cbor(object)) };
}

export function claimOf(key: Key): Record<string, Json> {
  return { credential_id: key.credential_id, alg: -7, spki: key.spki, aaguid: AAGUID };
}

export interface SignOpts {
  /** Flags to use in place of the key's own. */
  readonly flags?: number;
  /** The counter to report; by default the key's counter (0 for a key that keeps none). */
  readonly counter?: number;
}

export function assertion(key: Key, bodyC14n: string, o: SignOpts = {}): KeeperSig {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(o.counter ?? key.counter);
  const auth = Buffer.concat([sha(RP_ID), Buffer.from([o.flags ?? flagsOf(key)]), counter]);
  const client = Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge: bodyChallenge(bodyC14n), origin: ORIGIN }),
  );
  const signature = sign("sha256", Buffer.concat([auth, sha(client)]), key.priv);
  return {
    credential_id: key.credential_id,
    authenticator_data: b64u(auth),
    client_data_json: b64u(client),
    signature: b64u(signature),
  };
}

export interface Placed {
  readonly seq: number | null;
  readonly lm: number;
  readonly body: Record<string, Json>;
  readonly body_c14n: string;
  readonly body_sha256: string;
  /** sha256 of the stored bytes (hub records). */
  readonly hash: string;
  readonly raw: Buffer;
}

export interface PutOpts extends SignOpts {
  /** Who signs; omit for kinds with no signature. */
  readonly key?: Key | null;
  readonly cosig?: Key;
  /** The link: the head (default for hub records), an anchor on the head (default for mailbox records), or given. */
  readonly link?: "prev" | "anchor" | "none" | { readonly prev: Placed } | { readonly anchor: Placed };
  readonly mailbox?: boolean;
  /** LastModified; by default one minute after the previous object. */
  readonly lm?: number;
  /** `created`, by default ten seconds before LastModified, whole seconds. */
  readonly created?: number;
  readonly ceremonies?: readonly Ceremony[];
  /** Header fields to override. */
  readonly header?: Record<string, Json>;
  /** Do not move the head: the test expects the record to be refused. */
  readonly refused?: boolean;
}

// One RSA 3,072 address key for every ledger in a test file: generating one is slow.
const ADDRESS_KEY: { spki?: string } = {};
function addressSpki(): string {
  ADDRESS_KEY.spki ??= b64u(
    generateKeyPairSync("rsa", { modulusLength: 3072 }).publicKey.export({ type: "spki", format: "der" }),
  );
  return ADDRESS_KEY.spki;
}

/** An in-memory authority bucket and mailbox. */
export class Ledger {
  readonly hub: HubVersion[] = [];
  readonly mailbox: MailboxObject[] = [];
  head: Placed | null = null;
  genesisHash: string | null = null;
  /** The epoch new records are written in, and its root; set by a test once a regenesis took effect. */
  epoch = 1;
  epochRoot: string | null = null;
  /** The hub role's recovery commitment tag, and the newest Witness checkpoint, as the reader would see them. */
  recovery: string | null = null;
  /** The hub role's genesis commitment tag: the words-only one by default; a test sets the launcher's owner-bound one. */
  genesisCommitment: string | null = setupCommitment(SETUP_CODE);
  checkpoint: SignedCheckpoint | null = null;
  readonly witness = generateKeyPairSync("ec", { namedCurve: "P-256" });
  readonly courier = generateKeyPairSync("ec", { namedCurve: "P-256" });
  t = T0;
  /** The authority generation this ledger's bucket and records belong to (a new generation starts a new Ledger). */
  generation = 1;
  private seq = 0;
  private nonce = 0;

  /** The hub account and instance this ledger's records name (an end-to-end run passes its estate's own). */
  constructor(
    readonly account: string = ACCOUNT,
    readonly instance: string = INSTANCE,
  ) {}

  /** This generation's authority bucket. */
  get bucket(): string {
    return `wardensec-authority-${this.account}-${this.instance}-g${String(this.generation).padStart(2, "0")}`;
  }

  /** The fold's "now", whole seconds, `skew` seconds of spread. */
  now(offsetMs = 0, skewS = 0): { early: number; late: number } {
    const t = Math.floor((this.t + offsetMs) / S) * S;
    return { early: t, late: t + skewS * S };
  }

  header(kind: string, actor: string, created: number, link: Json): Record<string, Json> {
    this.nonce += 1;
    const n = Buffer.alloc(16);
    n.writeUInt32BE(this.nonce);
    return {
      ctx: AUTHORITY_CTX,
      kind,
      instance_id: this.instance,
      hub_account_id: this.account,
      generation: this.generation,
      epoch: kind === "genesis" ? 1 : this.epoch,
      epoch_root: kind === "genesis" ? null : (this.epochRoot ?? this.genesisHash),
      link,
      created: iso(created),
      sign_by: iso(created + 15 * MIN),
      actor,
      nonce: b64u(n),
      note: "Test record.",
    };
  }

  /** Genesis at position 0: the founder with `keys`, quorums, the signing party. */
  genesis(
    keys: readonly Key[],
    quorum = { quiet: 1, access: 1, root: 1, defend: 1 },
    over: Record<string, Json> = {},
    params: readonly Json[] = [],
  ) {
    const founder = keys[0]?.keeper ?? keeperId(1);
    const lm = this.t;
    const pre: Record<string, Json> = {
      ...this.header("genesis", founder, lm - 10 * S, null),
      setup: { code: SETUP_CODE },
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: this.bucket,
        release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
        params,
        accepted_gaps: [],
      },
      keeper: { keeper_id: founder, email_hmac: "a".repeat(64), display: "AB" },
      people: [],
      quorum,
      recovery: { lock_days: 7 },
      signing: { notice_hold: false },
      license: null,
      baseline: "defaults-v1",
      ...over,
    };
    return this.found(pre, keys, lm);
  }

  /**
   * Genesis at position 0 from a pre-body drafted elsewhere (the console's browser draft): the founder's claims for
   * `keys` added, one ceremony per key over its enrolment challenge, stored at `lm`.
   */
  found(pre: Record<string, Json>, keys: readonly Key[], lm: number = this.t): Placed {
    const challenge = enrolChallenge(pre);
    if (challenge === null) throw new Error("no enrolment challenge");
    (pre.keeper as Record<string, Json>).credentials = keys.map(claimOf);
    const placed = this.store(pre, {
      key: null,
      ceremonies: keys.map((k) => ceremonyFor(k, challenge)),
      lm,
    });
    this.genesisHash = placed.hash;
    return placed;
  }

  /** Builds and stores one record. `fields` are the kind's own fields. */
  put(kind: string, actor: string, fields: Record<string, Json>, o: PutOpts = {}): Placed {
    const lm = o.lm ?? this.t + MIN;
    const created = o.created ?? Math.floor((lm - 10 * S) / S) * S;
    const link = this.linkFor(o);
    const body = { ...this.header(kind, actor, created, link), ...fields, ...(o.header ?? {}) };
    return this.store(body, { ...o, lm });
  }

  /** keeper.accept or credential.add: the body with its claims, and one ceremony per key over its challenge. */
  enrolling(
    kind: "keeper.accept" | "credential.add",
    actor: string,
    fields: Record<string, Json>,
    keys: readonly Key[],
    o: PutOpts = {},
  ): Placed {
    const lm = o.lm ?? this.t + MIN;
    const created = o.created ?? Math.floor((lm - 10 * S) / S) * S;
    const pre = { ...this.header(kind, actor, created, this.linkFor(o)), ...fields };
    const challenge = enrolChallenge(pre);
    if (challenge === null) throw new Error("no enrolment challenge");
    const body: Record<string, Json> =
      kind === "keeper.accept"
        ? { ...pre, credentials: keys.map(claimOf) }
        : { ...pre, credential: claimOf(keys[0] as Key) };
    return this.store(body, { ...o, lm, ceremonies: keys.map((k) => ceremonyFor(k, challenge)) });
  }

  /** A regenesis claim by a new keeper with `keys`, exactly linked to the head. */
  regenesis(code: string, keys: readonly Key[], carry: "policy" | "none" = "policy", o: PutOpts = {}): Placed {
    const lm = o.lm ?? this.t + MIN;
    const actor = keys[0]?.keeper ?? keeperId(9);
    const pre: Record<string, Json> = {
      ...this.header("regenesis", actor, Math.floor((lm - 10 * S) / S) * S, this.linkFor(o)),
      recovery: { code },
      keeper: { keeper_id: actor, email_hmac: "d".repeat(64), display: "GH" },
      reason: "Every key lost.",
      carry,
    };
    const challenge = enrolChallenge(pre);
    if (challenge === null) throw new Error("no enrolment challenge");
    (pre.keeper as Record<string, Json>).credentials = keys.map(claimOf);
    return this.store(pre, { ...o, lm, key: null, ceremonies: keys.map((k) => ceremonyFor(k, challenge)) });
  }

  /** The fold's input as the reader would build it. */
  input(over: Partial<FoldInput> = {}): FoldInput {
    return {
      hub: this.hub,
      mailbox: this.mailbox,
      trust: { models: [] },
      sts_account_id: null,
      commitments: { genesis: this.genesisCommitment, recovery: this.recovery },
      bucket: { name: this.bucket, generation: this.generation },
      checkpoint: this.checkpoint,
      ...over,
    };
  }

  /** The Witness key's SPKI, for `witness.bind`. */
  witnessSpki(): string {
    return b64u(this.witness.publicKey.export({ type: "spki", format: "der" }));
  }

  /**
   * The `witness.bind` extension: a courier key, an RSA 3,072 address key, the seed hash and the keepers' role in the
   * Witness account.
   */
  witnessKeys(account: string = WITNESS_ACCOUNT): Record<string, Json> {
    return {
      courier_spki: b64u(this.courier.publicKey.export({ type: "spki", format: "der" })),
      address_spki: addressSpki(),
      seed_sha256: "5".repeat(64),
      keeper_role_arn: `arn:aws:iam::${account}:role/WardensecWitnessKeeper`,
    };
  }

  /** A checkpoint signed with the Witness key. `fields` override the defaults. */
  signCheckpoint(fields: Record<string, Json> = {}): SignedCheckpoint {
    const body = canon({
      ctx: CHECKPOINT_CTX,
      generation: this.generation,
      genesis_hash: this.genesisHash ?? "0".repeat(64),
      recovery_commitment: null,
      head_seq: this.head?.seq ?? 0,
      head_hash: this.head?.hash ?? "0".repeat(64),
      state_sha256: "c".repeat(64),
      notices: [],
      at: iso(Math.floor(this.t / S) * S),
      account_id: WITNESS_ACCOUNT,
      ...fields,
    });
    const signature = b64u(sign("sha256", Buffer.from(body), { key: this.witness.privateKey, dsaEncoding: "der" }));
    this.checkpoint = { body, signature };
    return this.checkpoint;
  }

  /** RefFields naming a placed record. */
  static ref(target: Placed): Record<string, Json> {
    return { ref: { seq: target.seq ?? 0, body_sha256: target.body_sha256 }, ref_body_c14n: target.body_c14n };
  }

  linkFor(o: PutOpts): Json {
    const l = o.link ?? (o.mailbox === true ? "anchor" : "prev");
    const target = (p: Placed | null): Json => ({ seq: p?.seq ?? 0, hash: p?.hash ?? "0".repeat(64) });
    if (l === "none") return null;
    if (l === "prev") return { prev: target(this.head) };
    if (l === "anchor") return { anchor: target(this.head) };
    if ("prev" in l) return { prev: target(l.prev) };
    return { anchor: target(l.anchor) };
  }

  private store(body: Record<string, Json>, o: PutOpts & { readonly lm: number }): Placed {
    const bodyC14n = canon(body);
    const env: Record<string, Json> = { v: 2 };
    const mailbox = o.mailbox === true;
    const seq = mailbox ? null : this.seq;
    if (seq !== null) env.seq = seq;
    env.body_c14n = bodyC14n;
    if (o.key !== undefined && o.key !== null) {
      env.sig = assertion(o.key, bodyC14n, o) as unknown as Json;
    }
    if (o.cosig !== undefined) env.cosig = assertion(o.cosig, bodyC14n) as unknown as Json;
    if (o.ceremonies !== undefined) env.ceremonies = o.ceremonies as unknown as Json;
    const raw = Buffer.from(JSON.stringify(env));
    const placed: Placed = {
      seq,
      lm: o.lm,
      body,
      body_c14n: bodyC14n,
      body_sha256: hex(bodyC14n),
      hash: hex(raw),
      raw,
    };
    if (seq === null) {
      this.mailbox.push(object(`drop/${hex(raw).slice(0, 16)}.json`, o.lm, raw));
    } else {
      this.hub.push({ ...object(recordKey(seq), o.lm, raw), delete_marker: false });
      this.seq += 1;
      if (o.refused !== true) this.head = placed;
    }
    this.t = Math.max(this.t, o.lm);
    return placed;
  }

  /** Drains a mailbox record into the hub at the next position, as the notary does. */
  drain(p: Placed, lm = this.t + MIN): Placed {
    const env = JSON.parse(p.raw.toString("utf8")) as Record<string, Json>;
    const seq = this.seq;
    const raw = Buffer.from(
      JSON.stringify({ v: 2, seq, ...Object.fromEntries(Object.entries(env).filter(([k]) => k !== "v")) }),
    );
    this.hub.push({ ...object(recordKey(seq), lm, raw), delete_marker: false });
    this.seq += 1;
    const placed: Placed = { ...p, seq, lm, hash: hex(raw), raw };
    this.head = placed;
    this.t = Math.max(this.t, lm);
    return placed;
  }

  /** Lets time pass. */
  wait(ms: number): void {
    this.t += ms;
  }
}

function object(key: string, lm: number, raw: Buffer): MailboxObject {
  return {
    key,
    version_id: `v-${hex(raw).slice(0, 12)}`,
    lm,
    size: raw.length,
    etag: `"${hex(raw).slice(0, 32)}"`,
    storage_class: "STANDARD",
    bytes: new Uint8Array(raw),
  };
}

/** Away mode set until `value`, or ended early with null, by an estate's only approver. */
export function setAway(L: Ledger, key: Key, value: string | null, before: string | null): Placed {
  const change = { key: "assurance.away_until", op: "set", value };
  const v = evaluateChange(change, before, {
    at_ms: (L.t + MIN) as never,
    assurance: { keepers: [{ confirmed: true, live: ["device_bound"], frozen: [] }], floor_authority: "synced" },
  });
  if (!v.ok) throw new Error(v.reason);
  const effect = { class: v.class, before_sha256: v.before_sha256, after_sha256: v.after_sha256 };
  const link = v.class === "restraint" ? "anchor" : "prev";
  return L.put("policy.change", key.keeper, { change, effect, reason: "Away." }, { key, link });
}

/** A second approver, whom every release needs from here on, enrolled by the first. */
export function secondApprover(L: Ledger, first: Key): Key {
  const id = keeperId(2);
  const person = { keeper_id: id, email_hmac: "b".repeat(64), display: "CD" };
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  const invited = L.put("keeper.invite", first.keeper, { person, expires }, { key: first });
  L.wait(DAY + 10 * MIN);
  const second = newKey(id);
  const accepted = L.enrolling("keeper.accept", id, Ledger.ref(invited), [second]);
  const spki_sha256 = [hex(Buffer.from(second.spki, "base64url"))];
  L.put("keeper.confirm", first.keeper, { ...Ledger.ref(accepted), spki_sha256 }, { key: first });
  L.wait(3 * DAY + 10 * MIN);
  L.put("quorum.set", first.keeper, { quorum: { quiet: 1, access: 1, root: 2, defend: 2 } }, { key: first });
  L.wait(3 * DAY + 10 * MIN);
  return second;
}
