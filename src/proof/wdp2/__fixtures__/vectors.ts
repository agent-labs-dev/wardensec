import { createHash, createPrivateKey, createPublicKey, type KeyObject, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { canon } from "../../../authority/kernel/canon.js";
import type { KeeperSig } from "../../../authority/kernel/record.js";
import { bodyChallenge } from "../../../authority/kernel/webauthn.js";
import { render } from "../../drill/render.js";
import type { DrillStatement } from "../../drill/statement.js";
import { MAX_STATEMENT_CHARS, MAX_WDPROOF2_BYTES, WDP2_CODES, WDP2_STEPS, type WdproofKeeper } from "../format.js";
import { PROOF_RECORD_NOTE } from "../note.js";

// The shared WDP2 vectors: every verifier (the product's, the stand-alone one and the website's) gives each input,
// judged at `at`, exactly `expect`. Valid files for EKS and ECS, Defend on and off, something not seen, something
// held, a refusal by the company's own controls, a lock-out by a signed plan, two keepers, and each of the three key
// algorithms; and for every code at least one file that fails exactly there, built whole and re-signed where needed
// so that nothing else is wrong with it.
//
// The test keys are public. Ed25519 and P-256 private keys are SHA-256 of their seed label; the RSA key is the
// kernel's attestation fixture leaf-a-rsa.key.pem. ECDSA signatures are randomised, so a rebuild reuses each P-256
// signature already in the vector file when it still verifies over the same bytes, and the file rebuilds byte for byte.

const ATTEST_RSA = new URL("../../../authority/kernel/__fixtures__/attest/leaf-a-rsa.key.pem", import.meta.url);
const EXAMPLE = new URL("../../drill/__fixtures__/statement-example.json", import.meta.url);

const RP_ID = "sign.wd.example.test";
const ORIGIN = `https://${RP_ID}`;
const HUB = "111122223333";
const OTHER_HUB = "444455556666";
const LAUNCHER = `arn:aws:iam::${HUB}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`;
export const VECTOR_AT = "2026-11-01T00:00:00Z";
const ORDER_SEQ = 40;
const SEAL_SEQ = 57;
const [UP, UV, BE, BS, AT, ED] = [0x01, 0x04, 0x08, 0x10, 0x40, 0x80];

type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };
type Mutable = Record<string, unknown>;

const sha = (b: Uint8Array | string): Buffer => createHash("sha256").update(b).digest();
const hex = (b: Uint8Array | string): string => sha(b).toString("hex");
const b64u = (b: Uint8Array | string): string => Buffer.from(b).toString("base64url");
const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

// ---------------------------------------------------------------------------------------------------------------
// Keys.

export interface TestKey {
  readonly name: string;
  readonly keeper: string;
  readonly credential_id: string;
  readonly alg: -7 | -8 | -257;
  readonly spki: string;
  readonly priv: KeyObject;
  readonly synced: boolean;
  readonly source: string;
}

function p256(label: string): KeyObject {
  // SEC 1 ECPrivateKey with the private scalar and the curve; the platform derives the public point.
  const der = Buffer.concat([
    Buffer.from("30310201010420", "hex"),
    sha(label),
    Buffer.from("a00a06082a8648ce3d030107", "hex"),
  ]);
  return createPrivateKey({ key: der, format: "der", type: "sec1" });
}

function ed25519(label: string): KeyObject {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), sha(label)]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function testKey(
  name: string,
  keeper: string,
  alg: TestKey["alg"],
  priv: KeyObject,
  synced: boolean,
  source: string,
): TestKey {
  const spki = b64u(createPublicKey(priv).export({ type: "spki", format: "der" }));
  return { name, keeper, credential_id: b64u(`wdp2-test-${name}`), alg, spki, priv, synced, source };
}

const KEEPER_1 = "k_01HZX3J8K9M2N4P6Q8R0S1T2V1";
const KEEPER_2 = "k_01HZX3J8K9M2N4P6Q8R0S1T2V2";
const label = (n: string): string => `warden proof wdp2 test vector key ${n}`;

export const KEYS = {
  es256: testKey(
    "es256",
    KEEPER_1,
    -7,
    p256(label("es256")),
    false,
    `P-256, private scalar = SHA-256("${label("es256")}")`,
  ),
  ed25519: testKey(
    "ed25519",
    KEEPER_1,
    -8,
    ed25519(label("ed25519")),
    true,
    `Ed25519, seed = SHA-256("${label("ed25519")}")`,
  ),
  rs256: testKey(
    "rs256",
    KEEPER_2,
    -257,
    createPrivateKey(readFileSync(ATTEST_RSA, "utf8")),
    false,
    "RSA 2048, the kernel's attestation fixture src/authority/kernel/__fixtures__/attest/leaf-a-rsa.key.pem",
  ),
  // Never listed by a valid file: what a forger who re-signs has.
  other: testKey(
    "other",
    KEEPER_1,
    -7,
    p256(label("other")),
    false,
    `P-256, private scalar = SHA-256("${label("other")}")`,
  ),
} as const;

/**
 * Ed25519 keys no one holds a private key for: a point given as 32 bytes. The identity point (and its other spellings)
 * as key, with R the identity and S = 0, verifies over every message on platforms that do not refuse it.
 */
export interface ForgedKey extends Omit<TestKey, "priv" | "alg"> {
  readonly alg: -8;
  readonly point: string;
}

function forged(name: string, pointHex: string, source: string): ForgedKey {
  const spki = b64u(Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pointHex, "hex")]));
  return {
    name,
    keeper: KEEPER_1,
    credential_id: b64u(`wdp2-test-${name}`),
    alg: -8,
    spki,
    synced: true,
    source,
    point: pointHex,
  };
}

const IDENTITY = `01${"00".repeat(31)}`;
export const FORGED = {
  identity: forged("ed25519-identity", IDENTITY, "the identity point, canonical"),
  identityAbove: forged("ed25519-identity-p1", `ee${"ff".repeat(30)}7f`, "the identity point spelled y = p + 1"),
  identitySign: forged("ed25519-identity-sign", `01${"00".repeat(30)}80`, "the identity point with the sign bit set"),
  order2: forged("ed25519-order2", `ec${"ff".repeat(30)}7f`, "the point of order 2, y = p - 1"),
  order8: forged(
    "ed25519-order8",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "a point of order 8",
  ),
} as const;

/** R the identity point and S zero: the signature a small-order key needs no private key for. */
export const ZERO_SIGNATURE = Buffer.from(`${IDENTITY}${"00".repeat(32)}`, "hex");

export const listed = (k: TestKey | ForgedKey): WdproofKeeper => ({
  keeper: k.keeper,
  credential_id: k.credential_id,
  alg: k.alg,
  spki: k.spki,
  backup_eligible: k.synced,
});

// ---------------------------------------------------------------------------------------------------------------
// Signatures. P-256 signatures come from the cache when one already covers the same bytes under the same key.

const cache = new Map<string, string>();

function signBytes(k: TestKey, data: Buffer): Buffer {
  if (k.alg === -8) return sign(null, data, k.priv);
  if (k.alg === -257) return sign("sha256", data, k.priv);
  const at = `${k.spki}|${hex(data)}`;
  const hit = cache.get(at);
  const pub = createPublicKey(k.priv);
  if (hit !== undefined && verify("sha256", data, { key: pub, dsaEncoding: "der" }, Buffer.from(hit, "base64url")))
    return Buffer.from(hit, "base64url");
  const s = sign("sha256", data, { key: k.priv, dsaEncoding: "der" });
  cache.set(at, b64u(s));
  return s;
}

/** Reads every P-256 signature out of a previous vector file into the cache, keyed by its key and signed bytes. */
export function primeSignatureCache(previous: string | null): void {
  cache.clear();
  if (previous === null) return;
  const byId = new Map(Object.values(KEYS).map((k) => [k.credential_id, k.spki]));
  for (const v of (JSON.parse(previous) as { vectors: { input?: string }[] }).vectors) {
    let doc: { order?: { sig?: KeeperSig }; seal?: { sig?: KeeperSig } };
    try {
      doc = JSON.parse(v.input ?? "null") ?? {};
    } catch {
      continue;
    }
    for (const sig of [doc.order?.sig, doc.seal?.sig]) {
      if (sig === undefined || typeof sig.authenticator_data !== "string") continue;
      const spkis = [...Object.values(KEYS).map((k) => k.spki), byId.get(sig.credential_id)];
      const data = Buffer.concat([
        Buffer.from(sig.authenticator_data, "base64url"),
        sha(Buffer.from(sig.client_data_json, "base64url")),
      ]);
      // Kept only under the key it verifies with: two vectors may sign the same bytes with different keys.
      for (const spki of new Set(spkis)) {
        if (spki === undefined) continue;
        const pub = createPublicKey({ key: Buffer.from(spki, "base64url"), format: "der", type: "spki" });
        const sigBytes = Buffer.from(sig.signature, "base64url");
        if (pub.asymmetricKeyType === "ec" && verify("sha256", data, { key: pub, dsaEncoding: "der" }, sigBytes))
          cache.set(`${spki}|${hex(data)}`, sig.signature);
      }
    }
  }
}

export interface SignOpts {
  readonly flags?: number;
  readonly rpId?: string;
  readonly counter?: number;
  readonly authExtra?: number;
  /** Extension outputs after the fixed header, with the flag that says they are there. */
  readonly extensions?: Uint8Array;
  /** The client data object, or exact text, in place of the honest one. */
  readonly client?: Mutable | string;
  readonly challengeText?: string;
  /** Sign with this key but name `k`'s credential. */
  readonly signer?: TestKey;
  /** These signature bytes, in place of a signature made over the signed data. */
  readonly signature?: Buffer;
  /** The signature made over the signed data, changed by this. */
  readonly transform?: (signature: Buffer) => Buffer;
}

export function assertion(k: TestKey | ForgedKey, body: string, o: SignOpts = {}): KeeperSig {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(o.counter ?? (k.synced ? 0 : 7));
  const flags = o.flags ?? UP | UV | (k.synced ? BE | BS : 0) | (o.extensions === undefined ? 0 : ED);
  const tail = o.extensions ?? Buffer.alloc(o.authExtra ?? 0);
  const auth = Buffer.concat([sha(o.rpId ?? RP_ID), Buffer.from([flags]), counter, tail]);
  const honest = {
    type: "webauthn.get",
    challenge: bodyChallenge(o.challengeText ?? body),
    origin: ORIGIN,
    crossOrigin: false,
  };
  const clientText = typeof o.client === "string" ? o.client : JSON.stringify(o.client ?? honest);
  const client = Buffer.from(clientText, "utf8");
  const signer = o.signer ?? ("priv" in k ? k : null);
  if (o.signature === undefined && signer === null) throw new Error("a forged key signs only with given bytes");
  const made = o.signature ?? signBytes(signer as TestKey, Buffer.concat([auth, sha(client)]));
  const signature = o.transform === undefined ? made : o.transform(made);
  return {
    credential_id: k.credential_id,
    authenticator_data: b64u(auth),
    client_data_json: b64u(client),
    signature: b64u(signature),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Records.

function header(kind: string, actor: string, createdMs: number, seq: number, over: Mutable = {}): Mutable {
  return {
    ctx: "wardensec.authority.v2",
    kind,
    instance_id: "prod-1",
    hub_account_id: HUB,
    generation: 1,
    epoch: 1,
    epoch_root: null,
    link: { prev: { seq, hash: hex(`record ${seq}`) } },
    created: iso(createdMs),
    sign_by: iso(createdMs + 600_000),
    actor,
    nonce: b64u(sha(`nonce ${kind} ${createdMs} ${seq}`).subarray(0, 16)),
    note: PROOF_RECORD_NOTE,
    ...over,
  };
}

/** A proof.order body for a statement's run, rendered by the drill's own code, drafted 70 minutes before its window. */
export function orderBody(st: DrillStatement, actor: string, over: Mutable = {}, headerOver: Mutable = {}): Mutable {
  const r = render({
    run: st.id,
    partition: "aws",
    account: HUB,
    region: "us-east-1",
    launcher_role_arn: LAUNCHER,
    not_before: st.order.not_before,
    expires: st.order.expires,
  });
  const created = Date.parse(st.order.not_before) - 70 * 60_000;
  return { ...header("proof.order", actor, created, ORDER_SEQ, headerOver), ...clone(r.order), ...over };
}

export function sealBody(
  statementSha256: string,
  orderSha256: string,
  actor: string,
  createdMs: number,
  over: Mutable = {},
  headerOver: Mutable = {},
): Mutable {
  return {
    ...header("proof.seal", actor, createdMs, SEAL_SEQ, headerOver),
    ref: { seq: ORDER_SEQ, body_sha256: orderSha256 },
    statement_sha256: statementSha256,
    ...over,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Statements, from D1's pinned example.

export function baseStatement(): DrillStatement {
  return JSON.parse(readFileSync(EXAMPLE, "utf8")) as DrillStatement;
}

/** A statement as a vector edits it: every field writable. */
type St = Mutable & {
  id: string;
  steps: Mutable[];
  defend: Mutable & { orders: Mutable[] };
  drill: Mutable;
  window: Mutable;
  order: Mutable;
  caller: Mutable;
  cleanup: Mutable;
  validity: Mutable;
};
const fixed = (st: St): DrillStatement => st as unknown as DrillStatement;

/** Everything contained, nothing held, the caller locked out by a signed plan: ECS. */
function allContained(): DrillStatement {
  const st = clone(baseStatement()) as unknown as St;
  st.id = "r7t2m9w4";
  (st as Mutable).subject = { domain: "example.org" };
  (st as Mutable).hosting = "ecs";
  for (const s of st.steps) {
    if (s.move === "read") continue;
    Object.assign(s, { seen: s.made, contained: s.made, held_for_a_person: 0, held_reasons: [] });
  }
  Object.assign(st.steps[3] as Mutable, { seen: 5, median_contained_s: 75, worst_contained_s: 110 });
  (st as Mutable).defend = { ...st.defend, caller_plan: "signed" };
  (st as Mutable).caller = { seen_s: 45, signed_s: 300, in_force_s: 1260 };
  return fixed(st);
}

/** The caller locked out 5 minutes after the plan was signed: no 15-minute hold to claim. */
function quickLockOut(): DrillStatement {
  const st = clone(allContained()) as unknown as St;
  st.id = "h2k5n8r1";
  (st as Mutable).caller = { seen_s: 45, signed_s: 300, in_force_s: 600 };
  return fixed(st);
}

/** Defend off: a detection-only Proof. */
function defendOff(): DrillStatement {
  const st = clone(baseStatement()) as unknown as St;
  st.id = "d3n8p5q1";
  (st as Mutable).defend = { on: false, orders: [], caller_plan: "defend_off" };
  for (const s of st.steps)
    Object.assign(s, {
      contained: null,
      median_contained_s: null,
      worst_contained_s: null,
      held_for_a_person: null,
      held_reasons: [],
    });
  (st as Mutable).caller = { seen_s: 45, signed_s: null, in_force_s: null };
  return fixed(st);
}

/** The company's own controls refused two decoy users, so their keys were never made: ECS. */
function refusedByControls(): DrillStatement {
  const st = clone(baseStatement()) as unknown as St;
  st.id = "c6v1x9b2";
  (st as Mutable).hosting = "ecs";
  Object.assign(st.steps[1] as Mutable, {
    made: 8,
    refused_by_your_controls: 2,
    seen: 8,
    contained: 8,
    held_for_a_person: 0,
    held_reasons: [],
  });
  Object.assign(st.steps[2] as Mutable, { made: 8, refused_by_your_controls: 2, seen: 8, contained: 8 });
  (st as Mutable).cleanup = { ...st.cleanup, made: 21, removed: 21 };
  return fixed(st);
}

// ---------------------------------------------------------------------------------------------------------------
// Files.

export interface FileOpts {
  /** The order's signing key and the seal's; both default to the ES256 keeper. */
  readonly orderKey?: TestKey | ForgedKey;
  readonly sealKey?: TestKey | ForgedKey;
  readonly order?: Mutable;
  readonly orderHeader?: Mutable;
  /** The order's exact signed text, in place of the canonical one. */
  readonly orderText?: (canonical: string) => string;
  readonly seal?: Mutable;
  readonly sealHeader?: Mutable;
  readonly sealCreatedMs?: number;
  /** The statement the seal signs, if not the file's own. */
  readonly sealedStatement?: DrillStatement;
  readonly sealsOrder?: string;
  readonly orderSign?: SignOpts;
  readonly sealSign?: SignOpts;
  readonly keepers?: (ks: WdproofKeeper[]) => unknown[];
  readonly party?: Mutable;
  readonly envelope?: (env: Mutable) => Mutable;
  /** Keep the statement's order hash as given, rather than binding it to the file's order. */
  readonly keepRecordHash?: boolean;
}

/** The client data a browser would give for a statement's default order, with optional extra fields. */
function honestClient(st: DrillStatement, o: { extra?: boolean; more?: Mutable } = {}): Mutable {
  const body = canon(orderBody(bound(st), KEYS.es256.keeper));
  const base: Mutable = { type: "webauthn.get", challenge: bodyChallenge(body), origin: ORIGIN };
  if (o.extra) {
    base.other_keys_can_be_added_here = "do not compare clientDataJSON against a template. See https://goo.gl/yabPex";
    base.tokenBinding = { status: "supported" };
  }
  return { ...base, ...(o.more ?? {}) };
}

/** The parts of a file, every one consistent unless an option says otherwise. */
export function parts(st: DrillStatement, o: FileOpts = {}): Mutable {
  const ok = o.orderKey ?? KEYS.es256;
  const sk = o.sealKey ?? KEYS.es256;
  const orderObj = orderBody(st, ok.keeper, o.order, o.orderHeader);
  const orderCanon = canon(orderObj);
  const orderText = o.orderText === undefined ? orderCanon : o.orderText(orderCanon);
  const orderSha = hex(orderText);
  // The statement names the file's own order, unless the vector is about a statement that names another.
  const statement = o.keepRecordHash
    ? st
    : ({ ...st, order: { ...st.order, record_sha256: orderSha } } as DrillStatement);
  const sealed = o.sealedStatement ?? statement;
  const sealObj = sealBody(
    hex(canon(sealed)),
    o.sealsOrder ?? orderSha,
    sk.keeper,
    o.sealCreatedMs ?? Date.parse(st.validity.issued) + 12_000,
    o.seal,
    o.sealHeader,
  );
  const sealText = canon(sealObj);
  const keys = [...new Map([ok, sk].map((k) => [k.credential_id, listed(k)])).values()].sort((a, b) =>
    a.credential_id < b.credential_id ? -1 : 1,
  );
  const env: Mutable = {
    format: "WDP2",
    statement,
    order: { body_c14n: orderText, sig: assertion(ok, orderText, o.orderSign) },
    seal: { body_c14n: sealText, sig: assertion(sk, sealText, o.sealSign) },
    keepers: o.keepers === undefined ? keys : o.keepers(keys),
    party: o.party ?? { rp_id: RP_ID, origin: ORIGIN },
  };
  return o.envelope === undefined ? env : o.envelope(env);
}

/** An order header created `leadS` seconds before the statement's first move. */
export function leadOf(st: DrillStatement, leadS: number): Mutable {
  const created = Date.parse(st.window.first_move) - leadS * 1000;
  return { created: iso(created), sign_by: iso(created + 600_000) };
}

/** A whole statement whose order hash is the one its file will carry (so the default file is consistent). */
export function bound(
  st: DrillStatement,
  o: Pick<FileOpts, "orderKey" | "order" | "orderHeader"> = {},
): DrillStatement {
  const ok = o.orderKey ?? KEYS.es256;
  const orderSha = hex(canon(orderBody(st, ok.keeper, o.order, o.orderHeader)));
  return { ...st, order: { ...st.order, record_sha256: orderSha } };
}

export const fileText = (st: DrillStatement, o: FileOpts = {}): string => canon(parts(st, o));

// ---------------------------------------------------------------------------------------------------------------
// The vectors.

export type Expect =
  | {
      readonly ok: true;
      readonly statement_sha256: string;
      readonly keys: readonly {
        role: string;
        keeper: string;
        credential_id: string;
        alg: number;
        spki_sha256: string;
      }[];
      readonly claimed_domain: string;
      readonly dns: { readonly name: string; readonly value: string };
      readonly words: readonly string[];
    }
  | { readonly ok: false; readonly code: string; readonly record: "order" | "seal" | null };

export interface Vector {
  readonly name: string;
  readonly at: string;
  readonly input?: string;
  readonly input_hex?: string;
  readonly input_fill?: { readonly byte: number; readonly length: number };
  readonly expect: Expect;
}

const without = (o: Mutable, key: string): Mutable => {
  const { [key]: _, ...rest } = o;
  return rest;
};
const no = (code: string, record: "order" | "seal" | null = null): Expect => ({ ok: false, code, record });

/** The bytes a vector stands for. */
export function vectorBytes(v: Vector): Uint8Array {
  if (v.input !== undefined) return new TextEncoder().encode(v.input);
  if (v.input_hex !== undefined) return new Uint8Array(Buffer.from(v.input_hex, "hex"));
  if (v.input_fill !== undefined) return new Uint8Array(v.input_fill.length).fill(v.input_fill.byte);
  throw new Error("a vector has one input");
}

const withStatement = (st: DrillStatement, f: (s: St) => void): DrillStatement => {
  const s = clone(st) as unknown as St;
  f(s);
  return fixed(s);
};
const step = (s: St, move: string): Mutable => s.steps.find((x) => x.move === move) as Mutable;

export interface ValidCase {
  readonly name: string;
  readonly st: DrillStatement;
  readonly opts: FileOpts;
}

/** A short CBOR text string. */
const cborText = (text: string): Buffer => Buffer.from([0x60 + text.length, ...Buffer.from(text)]);
/** Entries of an extension map, `"appid": true` and `"credBlob"` with two bytes, in the order the map must hold them. */
const APPID = Buffer.concat([cborText("appid"), Buffer.from([0xf5])]);
const CRED_BLOB = Buffer.concat([cborText("credBlob"), Buffer.from([0x42, 1, 2])]);
const extensionMap = (...entries: Uint8Array[]): Buffer =>
  Buffer.concat([Buffer.from([0xa0 + entries.length]), ...entries]);
/** An otherwise valid map that takes the authenticator data to `total` bytes, by one long byte string. */
export const extensionsOfLength = (total: number): Buffer => {
  const value = Buffer.alloc(total - 37 - 1 - 9 - 3, 7);
  return extensionMap(
    Buffer.concat([cborText("credBlob"), Buffer.from([0x59, value.length >> 8, value.length & 255]), value]),
  );
};
/** A detection-only run after a record of its own: the file whose signatures carry the extension outputs below. */
const EXTENDED = { orderHeader: { link: { prev: { seq: ORDER_SEQ, hash: hex("record before extensions") } } } };

/** The valid files, before their expected verdicts are filled in (the test fills them from the product verifier). */
export function validCases(): ValidCase[] {
  const eks = baseStatement();
  return [
    {
      name: "valid: EKS, Defend on, a role not seen, a user held for a person (budget), no caller plan",
      st: bound(eks),
      opts: {},
    },
    {
      name: "valid: ECS, Defend on, all seen and contained, the caller locked out by a signed plan",
      st: bound(allContained()),
      opts: {},
    },
    {
      name: "valid: a signed caller plan that never took effect",
      st: bound({
        ...eks,
        defend: { ...eks.defend, caller_plan: "signed" },
        caller: { ...eks.caller, signed_s: 90, in_force_s: null },
      }),
      opts: {},
    },
    {
      name: "valid: ECS, the caller locked out 5 minutes after the plan was signed (the words claim no hold)",
      st: bound(quickLockOut()),
      opts: {},
    },
    {
      name: "valid: EKS, Defend off (detection only), synced Ed25519 passkey",
      st: bound(defendOff(), { orderKey: KEYS.ed25519 }),
      opts: { orderKey: KEYS.ed25519, sealKey: KEYS.ed25519 },
    },
    {
      name: "valid: EKS, the first move exactly 1 h after the order record's creation",
      st: bound(eks, { orderHeader: leadOf(eks, 3600) }),
      opts: { orderHeader: leadOf(eks, 3600) },
    },
    {
      name: "valid: ECS, two moves of each of two kinds refused by the company's controls, two keepers (ES256 order, RS256 seal)",
      st: bound(refusedByControls()),
      opts: { sealKey: KEYS.rs256 },
    },
    {
      name: "valid: the order's ECDSA signature with s replaced by n - s (both values verify; neither verifier asks for low s)",
      st: bound(eks),
      opts: { orderSign: { transform: otherS } },
    },
    {
      name: "valid: client data with fields a browser may add (other_keys_can_be_added_here, tokenBinding) and no crossOrigin",
      st: bound(eks),
      opts: { orderSign: { client: honestClient(eks, { extra: true }) } },
    },
    {
      name: "valid: signed extension outputs in both records' authenticator data (one entry, then two)",
      st: bound(defendOff(), EXTENDED),
      opts: {
        ...EXTENDED,
        orderSign: { extensions: extensionMap(APPID) },
        sealSign: { extensions: extensionMap(APPID, CRED_BLOB) },
      },
    },
  ];
}

// ---------------------------------------------------------------------------------------------------------------
// Signature spellings.

const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const ED25519_L = 2n ** 252n + 27742317777372353535851937790883648493n;
const bigOf = (b: Buffer): bigint => (b.length === 0 ? 0n : BigInt(`0x${b.toString("hex")}`));
const bytesOf = (n: bigint): Buffer => {
  const h = n.toString(16);
  return Buffer.from(h.length % 2 === 0 ? h : `0${h}`, "hex");
};
/** A minimal DER INTEGER for a positive value. */
const derInt = (n: bigint): Buffer => {
  const v = bytesOf(n);
  const body = (v[0] as number) & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v;
  return Buffer.concat([Buffer.from([0x02, body.length]), body]);
};
/** r and s of a strict DER ECDSA signature. */
function rs(sig: Buffer): [bigint, bigint] {
  const rLen = sig[3] as number;
  const r = sig.subarray(4, 4 + rLen);
  const s = sig.subarray(6 + rLen, 6 + rLen + (sig[5 + rLen] as number));
  return [bigOf(r), bigOf(s)];
}
const derSig = (parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
};

/** The same ECDSA signature with s replaced by n - s: the other of the two values that verify. */
export function otherS(sig: Buffer): Buffer {
  const [r, s] = rs(sig);
  return derSig([derInt(r), derInt(P256_N - s)]);
}
/** The same ECDSA signature with r written with one leading zero byte more than DER allows. */
function paddedR(sig: Buffer): Buffer {
  const [r, s] = rs(sig);
  const one = derInt(r);
  const padded = Buffer.concat([Buffer.from([0x02, (one[1] as number) + 1, 0]), one.subarray(2)]);
  return derSig([padded, derInt(s)]);
}
/** The same ECDSA signature with its outer length in the long form, which DER allows only from 128 bytes. */
function longLength(sig: Buffer): Buffer {
  return Buffer.concat([Buffer.from([0x30, 0x81, sig[1] as number]), sig.subarray(2)]);
}
/** The same Ed25519 signature with S + L in place of S: the same value mod L, not reduced. */
function sPlusL(sig: Buffer): Buffer {
  const s = sig.subarray(32);
  const le = (b: Buffer): bigint => bigOf(Buffer.from(b).reverse());
  const out = bytesOf(le(s) + ED25519_L).reverse();
  return Buffer.concat([sig.subarray(0, 32), out, Buffer.alloc(32 - out.length)]);
}

/** The failing files, each with the one code and record it must produce. */
export function failingCases(): {
  name: string;
  at?: string;
  input?: string;
  input_hex?: string;
  input_fill?: Vector["input_fill"];
  expect: Expect;
}[] {
  const base = bound(baseStatement());
  const good = fileText(base);
  const env = (): Mutable => JSON.parse(good) as Mutable;
  const reshaped = (f: (s: St) => void) => fileText(bound(withStatement(base, f)));
  const issuedMs = Date.parse(base.validity.issued);
  const endedMs = Date.parse(base.window.ended);
  const other = bound(allContained());
  const sealCanon = JSON.parse(good).seal.body_c14n as string;
  return [
    {
      name: "too large: one byte over 256 KiB",
      input_fill: { byte: 0x20, length: MAX_WDPROOF2_BYTES + 1 },
      expect: no("too_large"),
    },
    {
      name: "exactly 256 KiB is not too large (but is not JSON)",
      input_fill: { byte: 0x20, length: MAX_WDPROOF2_BYTES },
      expect: no("not_strict_json"),
    },
    {
      name: "statement too large: a release version takes the statement over 32 KiB",
      input: fileText({
        ...base,
        release: { ...base.release, version: base.release.version + "a".repeat(MAX_STATEMENT_CHARS) },
      }),
      expect: no("statement_too_large"),
    },
    {
      name: "not strict JSON: a duplicate key",
      input: good.replace('{"format":"WDP2",', '{"format":"WDP2","format":"WDP2",'),
      expect: no("not_strict_json"),
    },
    { name: "not strict JSON: a byte order mark", input: `﻿${good}`, expect: no("not_strict_json") },
    { name: "not strict JSON: text after the value", input: `${good} {}`, expect: no("not_strict_json") },
    { name: "not strict JSON: cut short", input: good.slice(0, -1), expect: no("not_strict_json") },
    {
      name: "not strict JSON: a byte that is not UTF-8",
      input_hex: Buffer.concat([
        Buffer.from(good.slice(0, 20)),
        Buffer.from([0xff]),
        Buffer.from(good.slice(20)),
      ]).toString("hex"),
      expect: no("not_strict_json"),
    },
    {
      name: "not canonical: pretty-printed",
      input: JSON.stringify(JSON.parse(good), null, 2),
      expect: no("not_canonical"),
    },
    { name: "not canonical: a trailing newline", input: `${good}\n`, expect: no("not_canonical") },
    {
      name: "not canonical: a number written 20.0",
      input: good.replace('"reads":20,', '"reads":20.0,'),
      expect: no("not_canonical"),
    },
    {
      name: "not canonical: an escaped letter",
      input: good.replace('"format":"WDP2"', '"format":"\\u0057DP2"'),
      expect: no("not_canonical"),
    },
    { name: "bad envelope: no party", input: canon(without(env(), "party")), expect: no("bad_envelope") },
    { name: "bad envelope: an extra field", input: canon({ ...env(), note: "x" }), expect: no("bad_envelope") },
    { name: "bad envelope: format WDP1", input: canon({ ...env(), format: "WDP1" }), expect: no("bad_envelope") },
    {
      name: "bad envelope: the origin is not the relying party's",
      input: canon({ ...env(), party: { rp_id: RP_ID, origin: "https://other.example.test" } }),
      expect: no("bad_envelope"),
    },
    {
      name: "bad envelope: a listed key no signature names",
      input: fileText(base, {
        keepers: (ks) => [...ks, listed(KEYS.rs256)].sort((a, b) => (a.credential_id < b.credential_id ? -1 : 1)),
      }),
      expect: no("bad_envelope"),
    },
    {
      name: "bad envelope: two keys out of order",
      input: fileText(bound(refusedByControls()), { sealKey: KEYS.rs256, keepers: (ks) => [...ks].reverse() }),
      expect: no("bad_envelope"),
    },
    {
      name: "bad envelope: an algorithm written as text",
      input: fileText(base, { keepers: (ks) => ks.map((k) => ({ ...k, alg: "ES256" })) }),
      expect: no("bad_envelope"),
    },
    {
      name: "unknown schema: wd.proof/1",
      input: reshaped((s) => {
        (s as Mutable).schema = "wd.proof/1";
      }),
      expect: no("unknown_schema"),
    },
    {
      name: "bad statement: an extra field",
      input: reshaped((s) => {
        (s as Mutable).note = "x";
      }),
      expect: no("bad_statement"),
    },
    {
      name: "bad statement: hosting gke",
      input: reshaped((s) => {
        (s as Mutable).hosting = "gke";
      }),
      expect: no("bad_statement"),
    },
    {
      name: "bad statement: a read counted as contained",
      input: reshaped((s) => {
        step(s, "read").contained = 0;
      }),
      expect: no("bad_statement"),
    },
    {
      name: "bad statement: Defend on with no order in force",
      input: reshaped((s) => {
        (s as Mutable).defend = { ...s.defend, orders: [] };
      }),
      expect: no("bad_statement"),
    },
    {
      name: "bad statement: a lock-out with no signed plan",
      input: reshaped((s) => {
        (s as Mutable).caller = { ...s.caller, in_force_s: 900 };
      }),
      expect: no("bad_statement"),
    },
    {
      name: "bad statement: a held reason that is not on the closed list (free words after 'held for a person')",
      input: reshaped((s) => {
        step(s, "user").held_reasons = ["approved_by_the_board"];
      }),
      expect: no("bad_statement"),
    },
    {
      name: "unknown drill: version 2",
      input: reshaped((s) => {
        (s.drill as Mutable).version = 2;
      }),
      expect: no("unknown_drill"),
    },
    {
      name: "counts do not add up: a user neither made nor refused",
      input: reshaped((s) => {
        Object.assign(step(s, "user"), { made: 9, seen: 9, contained: 8 });
        (s.cleanup as Mutable).made = 24;
        (s.cleanup as Mutable).removed = 24;
      }),
      expect: no("counts_do_not_add_up"),
    },
    {
      name: "counts do not add up: more seen than made",
      input: reshaped((s) => {
        step(s, "role").seen = 6;
      }),
      expect: no("counts_do_not_add_up"),
    },
    {
      name: "counts do not add up: contained and held pass made",
      input: reshaped((s) => {
        step(s, "user").contained = 10;
      }),
      expect: no("counts_do_not_add_up"),
    },
    {
      name: "counts do not add up: cleanup removed fewer than made",
      input: reshaped((s) => {
        (s.cleanup as Mutable).removed = 24;
      }),
      expect: no("counts_do_not_add_up"),
    },
    {
      name: "counts do not add up: the median past the worst",
      input: reshaped((s) => {
        step(s, "key").median_contained_s = 91;
      }),
      expect: no("counts_do_not_add_up"),
    },
    {
      name: "times out of order: the last move before the first",
      input: reshaped((s) => {
        (s.window as Mutable).last_move = "2026-10-06T14:16:59Z";
      }),
      expect: no("times_out_of_order"),
    },
    {
      name: "times out of order: a standing order in force after the first move",
      input: reshaped((s) => {
        ((s.defend.orders as Mutable[])[0] as Mutable).in_force_since = "2026-10-06T14:17:01Z";
      }),
      expect: no("times_out_of_order"),
    },
    {
      name: "times out of order: cleanup proven before the drill ended",
      input: reshaped((s) => {
        (s.cleanup as Mutable).verified_at = "2026-10-06T14:40:00Z";
      }),
      expect: no("times_out_of_order"),
    },
    {
      name: "times out of order: the first move before the order's window",
      input: reshaped((s) => {
        (s.window as Mutable).first_move = "2026-10-06T14:01:59Z";
      }),
      expect: no("times_out_of_order"),
    },
    {
      name: "validity too long: expiry 367 days after issue",
      input: reshaped((s) => {
        (s.validity as Mutable).expires = iso(issuedMs + 367 * 86_400_000);
      }),
      expect: no("validity_too_long"),
    },
    {
      name: "bad order: its text is not canonical",
      input: fileText(base, { orderText: (t) => t.replace('{"actor"', '{ "actor"') }),
      expect: no("bad_order"),
    },
    {
      name: "bad order: a floating link",
      input: fileText(base, { orderHeader: { link: { anchor: { seq: 39, hash: hex("record 39") } } } }),
      expect: no("bad_order"),
    },
    {
      name: "bad order: a window longer than a day",
      input: fileText(base, { order: { expires: "2026-10-07T14:02:01Z" } }),
      expect: no("bad_order"),
    },
    {
      name: "bad order: a note other than the one fixed sentence",
      input: fileText(base, { orderHeader: { note: "Approved by the security team" } }),
      expect: no("bad_order"),
    },
    {
      name: "bad order: the scope names two accounts",
      input: fileText(base, { order: { scope: { accounts: [HUB, OTHER_HUB], regions: ["us-east-1"], clusters: [] } } }),
      expect: no("bad_order"),
    },
    {
      name: "bad order: the scope names two Regions",
      input: fileText(base, {
        order: { scope: { accounts: [HUB], regions: ["us-east-1", "us-west-2"], clusters: [] } },
      }),
      expect: no("bad_order"),
    },
    {
      name: "bad order: the scope names a cluster",
      input: fileText(base, {
        order: {
          scope: {
            accounts: [HUB],
            regions: ["us-east-1"],
            clusters: [`arn:aws:eks:us-east-1:${HUB}:cluster/prod`],
          },
        },
      }),
      expect: no("bad_order"),
    },
    {
      name: "bad seal: a note other than the one fixed sentence",
      input: fileText(base, { sealHeader: { note: "Warden test run." } }),
      expect: no("bad_seal"),
    },
    {
      name: "bad seal: a publish record in its place",
      input: fileText(base, { sealHeader: { kind: "proof.publish" }, seal: { level: "public" } }),
      expect: no("bad_seal"),
    },
    { name: "bad seal: an extra field", input: fileText(base, { seal: { level: "public" } }), expect: no("bad_seal") },
    {
      name: "statement not sealed: one number changed after the seal",
      input: canon({
        ...env(),
        statement: withStatement(base, (s) => {
          step(s, "role").seen = 3;
        }),
      }),
      expect: no("statement_not_sealed"),
    },
    {
      name: "statement not sealed: the seal of another run swapped in",
      input: canon({ ...env(), seal: JSON.parse(fileText(other)).seal }),
      expect: no("statement_not_sealed"),
    },
    {
      name: "seal not for this order: it names another order",
      input: fileText(base, { sealsOrder: hex("another order") }),
      expect: no("seal_not_for_order"),
    },
    {
      name: "seal not for this order: it comes from another install",
      input: fileText(base, { sealHeader: { hub_account_id: OTHER_HUB } }),
      expect: no("seal_not_for_order"),
    },
    {
      name: "order mismatch: another run id",
      input: fileText(
        withStatement(base, (s) => {
          s.id = "z9z9z9z9";
        }),
        { order: { run_id: base.id } },
      ),
      expect: no("order_mismatch"),
    },
    {
      name: "order mismatch: the order signed another drill script",
      input: fileText(base, { order: { pack_sha256: hex("another script") } }),
      expect: no("order_mismatch"),
    },
    {
      name: "order mismatch: the statement names another order record",
      input: fileText(
        withStatement(base, (s) => {
          (s.order as Mutable).record_sha256 = hex("another record");
        }),
        { keepRecordHash: true },
      ),
      expect: no("order_mismatch"),
    },
    {
      name: "seal too early: dated before the drill ended",
      input: fileText(base, { sealCreatedMs: endedMs - 1000 }),
      expect: no("seal_too_early"),
    },
    {
      name: "seal too early: dated before the statement was issued",
      input: fileText(base, { sealCreatedMs: issuedMs - 1000 }),
      expect: no("seal_too_early"),
    },
    {
      name: "key not listed: the seal re-signed under a key the file does not list",
      input: fileText(base, { sealKey: KEYS.other, keepers: () => [listed(KEYS.es256)] }),
      expect: no("key_not_listed", "seal"),
    },
    {
      name: "actor mismatch: the order written by another keeper",
      input: fileText(base, { orderHeader: { actor: KEEPER_2 } }),
      expect: no("actor_mismatch", "order"),
    },
    {
      name: "bad client data: not JSON",
      input: fileText(base, { sealSign: { client: "webauthn.get" } }),
      expect: no("bad_client_data", "seal"),
    },
    {
      name: "wrong type: a creation, not a sign-in",
      input: fileText(base, {
        orderSign: {
          client: {
            type: "webauthn.create",
            challenge: bodyChallenge(JSON.parse(good).order.body_c14n),
            origin: ORIGIN,
          },
        },
      }),
      expect: no("wrong_type", "order"),
    },
    {
      name: "wrong challenge: the order's signature made over the seal",
      input: fileText(base, { orderSign: { challengeText: sealCanon } }),
      expect: no("wrong_challenge", "order"),
    },
    {
      name: "wrong origin: signed on the console",
      input: fileText(base, {
        sealSign: {
          client: {
            type: "webauthn.get",
            challenge: bodyChallenge(sealCanon),
            origin: "https://console.wd.example.test",
          },
        },
      }),
      expect: no("wrong_origin", "seal"),
    },
    {
      name: "wrong origin: the file names another signing party",
      input: canon({
        ...env(),
        party: { rp_id: "sign.other.example.test", origin: "https://sign.other.example.test" },
      }),
      expect: no("wrong_origin", "order"),
    },
    {
      name: "cross origin: signed inside another site's frame",
      input: fileText(base, {
        sealSign: {
          client: { type: "webauthn.get", challenge: bodyChallenge(sealCanon), origin: ORIGIN, crossOrigin: true },
        },
      }),
      expect: no("cross_origin", "seal"),
    },
    {
      name: "top origin: names a top-level page",
      input: fileText(base, {
        sealSign: {
          client: {
            type: "webauthn.get",
            challenge: bodyChallenge(sealCanon),
            origin: ORIGIN,
            crossOrigin: false,
            topOrigin: "https://other.example.test",
          },
        },
      }),
      expect: no("top_origin", "seal"),
    },
    {
      name: "bad authenticator data: one byte too long",
      input: fileText(base, { orderSign: { authExtra: 1 } }),
      expect: no("bad_authenticator_data", "order"),
    },
    {
      name: "bad authenticator data: attested credential data flagged",
      input: fileText(base, { orderSign: { flags: UP | UV | AT } }),
      expect: no("bad_authenticator_data", "order"),
    },
    ...(
      [
        ["extension outputs flagged and missing", Buffer.alloc(0)],
        ["an extension map cut short", extensionMap(APPID, CRED_BLOB).subarray(0, -1)],
        ["extension outputs that are not a map", Buffer.from("81f5", "hex")],
        ["an extension named twice", extensionMap(APPID, APPID)],
        ["extensions out of order", extensionMap(CRED_BLOB, APPID)],
        ["a byte after the extension map", Buffer.concat([extensionMap(APPID), Buffer.from([0])])],
        ["1025 bytes with a well-formed extension map", extensionsOfLength(1025)],
      ] as const
    ).map(([what, extensions]) => ({
      name: `bad authenticator data: ${what}`,
      input: fileText(bound(defendOff(), EXTENDED), { ...EXTENDED, orderSign: { extensions } }),
      expect: no("bad_authenticator_data", "order"),
    })),
    {
      name: "bad authenticator data: an extension map with its flag clear",
      input: fileText(bound(defendOff(), EXTENDED), {
        ...EXTENDED,
        orderSign: { extensions: extensionMap(APPID), flags: UP | UV },
      }),
      expect: no("bad_authenticator_data", "order"),
    },
    {
      name: "wrong relying party: signed for another relying party",
      input: fileText(base, { sealSign: { rpId: "console.wd.example.test" } }),
      expect: no("wrong_rp_id", "seal"),
    },
    {
      name: "user not present",
      input: fileText(base, { sealSign: { flags: UV } }),
      expect: no("user_not_present", "seal"),
    },
    {
      name: "user not verified",
      input: fileText(base, { orderSign: { flags: UP } }),
      expect: no("user_not_verified", "order"),
    },
    {
      name: "key class changed: a backup flag the listed key does not have",
      input: fileText(base, { sealSign: { flags: UP | UV | BE } }),
      expect: no("key_class_changed", "seal"),
    },
    {
      name: "bad algorithm: a listed key under ES384",
      input: fileText(base, { keepers: (ks) => ks.map((k) => ({ ...k, alg: -35 })) }),
      expect: no("bad_algorithm", "order"),
    },
    {
      name: "bad key: a P-256 key listed as Ed25519",
      input: fileText(base, { keepers: (ks) => ks.map((k) => ({ ...k, alg: -8 })) }),
      expect: no("bad_key", "order"),
    },
    {
      name: "bad signature: re-signed by another key under the listed key's id",
      input: fileText(base, { sealSign: { signer: KEYS.other } }),
      expect: no("bad_signature", "seal"),
    },
    {
      name: "bad signature: Ed25519 re-signed by another key under the listed key's id",
      input: fileText(bound(defendOff(), { orderKey: KEYS.ed25519 }), {
        orderKey: KEYS.ed25519,
        sealKey: KEYS.ed25519,
        orderSign: { signer: KEYS.other },
      }),
      expect: no("bad_signature", "order"),
    },
    {
      name: "bad signature: RSA re-signed by another key under the listed key's id",
      input: fileText(bound(refusedByControls()), { sealKey: KEYS.rs256, sealSign: { signer: KEYS.other } }),
      expect: no("bad_signature", "seal"),
    },
    ...forgedEd25519(),
    {
      name: "bad signature: ECDSA r with a leading zero byte DER does not allow",
      input: fileText(base, { orderSign: { transform: paddedR } }),
      expect: no("bad_signature", "order"),
    },
    {
      name: "bad signature: ECDSA with its length in the long form",
      input: fileText(base, { sealSign: { transform: longLength } }),
      expect: no("bad_signature", "seal"),
    },
    {
      name: "bad signature: an RSA signature one byte short",
      input: fileText(bound(refusedByControls()), {
        sealKey: KEYS.rs256,
        sealSign: { transform: (s) => s.subarray(1) },
      }),
      expect: no("bad_signature", "seal"),
    },
    {
      name: "bad signature: an RSA signature with a zero byte in front",
      input: fileText(bound(refusedByControls()), {
        sealKey: KEYS.rs256,
        sealSign: { transform: (s) => Buffer.concat([Buffer.from([0]), s]) },
      }),
      expect: no("bad_signature", "seal"),
    },
    {
      name: "bad signature: Ed25519 S + L in place of S (the same value mod L, not reduced)",
      input: fileText(bound(defendOff(), { orderKey: KEYS.ed25519 }), {
        orderKey: KEYS.ed25519,
        sealKey: KEYS.ed25519,
        orderSign: { transform: sPlusL },
      }),
      expect: no("bad_signature", "order"),
    },
    {
      name: "bad client data: nested 17 levels deep",
      input: fileText(base, {
        orderSign: { client: honestClient(base, { more: { x: JSON.parse(`${"[".repeat(16)}${"]".repeat(16)}`) } }) },
      }),
      expect: no("bad_client_data", "order"),
    },
    {
      name: "bad client data: a number too large to hold",
      input: fileText(base, {
        orderSign: { client: JSON.stringify(honestClient(base)).replace(/}$/, ',"x":1e400}') },
      }),
      expect: no("bad_client_data", "order"),
    },
    {
      name: "bad client data: a duplicate key",
      input: fileText(base, {
        orderSign: { client: JSON.stringify(honestClient(base)).replace(/}$/, ',"type":"webauthn.get"}') },
      }),
      expect: no("bad_client_data", "order"),
    },
    ...headerLimits(base),
    {
      name: "scratch: a rehearsal under test timing, otherwise valid",
      input: reshaped((s) => {
        (s as Mutable).schema = "wd.proof/2-scratch";
      }),
      expect: no("scratch"),
    },
    {
      name: "order too recent: the first move 59 min 59 s after the order record's creation",
      input: fileText(bound(base, { orderHeader: leadOf(base, 3599) }), { orderHeader: leadOf(base, 3599) }),
      expect: no("order_too_recent"),
    },
    {
      name: "not yet valid: checked one second before issue",
      at: iso(issuedMs - 1000),
      input: good,
      expect: no("not_yet_valid"),
    },
    { name: "expired: checked at the expiry", at: base.validity.expires, input: good, expect: no("expired") },
    ...jsonLimits(),
  ];
}

/** Ed25519 keys and R values a verifier refuses before any platform verifies: small order, or not canonical. */
function forgedEd25519(): { name: string; input: string; expect: Expect }[] {
  const st = bound(defendOff(), { orderKey: KEYS.ed25519 });
  const withKey = (k: ForgedKey) =>
    fileText(bound(defendOff(), { orderKey: k }), {
      orderKey: k,
      sealKey: k,
      orderSign: { signature: ZERO_SIGNATURE },
      sealSign: { signature: ZERO_SIGNATURE },
    });
  const genuine = (r: string) => {
    const good = Buffer.from(
      (JSON.parse(fileText(st, { orderKey: KEYS.ed25519, sealKey: KEYS.ed25519 })) as { order: { sig: KeeperSig } })
        .order.sig.signature,
      "base64url",
    );
    return Buffer.concat([Buffer.from(r, "hex"), good.subarray(32)]);
  };
  return [
    {
      name: "bad key: Ed25519, the identity point as the key, R the identity and S zero (verifies over any message without the refusal)",
      input: withKey(FORGED.identity),
      expect: no("bad_key", "order"),
    },
    {
      name: "bad key: Ed25519, the identity point spelled y = p + 1, not canonical",
      input: withKey(FORGED.identityAbove),
      expect: no("bad_key", "order"),
    },
    {
      name: "bad key: Ed25519, the identity point spelled with the sign bit set, not canonical",
      input: withKey(FORGED.identitySign),
      expect: no("bad_key", "order"),
    },
    { name: "bad key: Ed25519, the point of order 2", input: withKey(FORGED.order2), expect: no("bad_key", "order") },
    { name: "bad key: Ed25519, a point of order 8", input: withKey(FORGED.order8), expect: no("bad_key", "order") },
    {
      name: "bad signature: Ed25519 under the listed key, R the identity point and S zero",
      input: fileText(st, {
        orderKey: KEYS.ed25519,
        sealKey: KEYS.ed25519,
        orderSign: { signature: ZERO_SIGNATURE },
      }),
      expect: no("bad_signature", "order"),
    },
    {
      name: "bad signature: Ed25519 under the listed key, R spelled with y at or above p",
      input: fileText(st, {
        orderKey: KEYS.ed25519,
        sealKey: KEYS.ed25519,
        orderSign: { signature: genuine(`ee${"ff".repeat(30)}7f`) },
      }),
      expect: no("bad_signature", "order"),
    },
  ];
}

/** Each limit of a record's header, one over, in the order: each refuses as bad_order. */
function headerLimits(base: DrillStatement): { name: string; input: string; expect: Expect }[] {
  const over: [string, Mutable][] = [
    ["generation 0", { generation: 0 }],
    ["generation 100", { generation: 100 }],
    ["epoch 0", { epoch: 0 }],
    ["an install id of 17 characters", { instance_id: "a".repeat(17) }],
    ["an install id with a capital", { instance_id: "Prod-1" }],
    ["a hub account id of 11 digits", { hub_account_id: "11112222333" }],
    ["an epoch root in capitals", { epoch_root: "A".repeat(64) }],
    ["a link past the largest sequence", { link: { prev: { seq: 1_000_000_000_000, hash: hex("record") } } }],
    ["a nonce of 21 characters", { nonce: "A".repeat(21) }],
    ["a creation time with fractions", { created: "2026-10-06T12:52:00.000Z" }],
    ["a creation time on 30 February", { created: "2026-02-30T12:52:00Z" }],
    ["a sign-by time that is not a time", { sign_by: "soon" }],
    ["an actor that is not a keeper id", { actor: "k_01hzx3j8k9m2n4p6q8r0s1t2v1" }],
    ["another context", { ctx: "wardensec.authority.v1" }],
  ];
  return over.map(([what, h]) => ({
    name: `bad order: header limit, ${what}`,
    input: fileText(base, { orderHeader: h }),
    expect: no("bad_order"),
  }));
}

/** Files at the strict JSON limits: depth and number forms. */
function jsonLimits(): { name: string; input: string; expect: Expect }[] {
  return [
    {
      name: "not strict JSON: nested 17 levels deep",
      input: `${"[".repeat(17)}${"]".repeat(17)}`,
      expect: no("not_strict_json"),
    },
    {
      name: "bad envelope: nested 16 levels deep (strict JSON, not a Proof file)",
      input: `${"[".repeat(16)}${"]".repeat(16)}`,
      expect: no("bad_envelope"),
    },
    { name: "not strict JSON: a number too large to hold", input: '{"format":1e400}', expect: no("not_strict_json") },
    { name: "not strict JSON: a leading zero", input: '{"format":01}', expect: no("not_strict_json") },
    { name: "not strict JSON: a plus sign", input: '{"format":+1}', expect: no("not_strict_json") },
    { name: "not canonical: an exponent", input: '{"format":1e2}', expect: no("not_canonical") },
    { name: "not canonical: minus zero", input: '{"format":-0}', expect: no("not_canonical") },
    {
      name: "not canonical: past the largest safe integer",
      input: '{"format":9007199254740993}',
      expect: no("not_canonical"),
    },
    {
      name: "bad envelope: the largest safe integer is canonical",
      input: '{"format":9007199254740991}',
      expect: no("bad_envelope"),
    },
  ];
}

/** The whole vector file. `expectValid` gives each valid file's verdict (the product verifier's, checked by hand). */
export function buildVectors(expectValid: (bytes: Uint8Array, at: string) => Expect, previous: string | null) {
  primeSignatureCache(previous);
  const vectors: Vector[] = [];
  for (const c of validCases()) {
    const input = fileText(c.st, c.opts);
    vectors.push({
      name: c.name,
      at: VECTOR_AT,
      input,
      expect: expectValid(new TextEncoder().encode(input), VECTOR_AT),
    });
  }
  for (const c of failingCases()) {
    const { name, at, expect, ...input } = c;
    vectors.push({ name, at: at ?? VECTOR_AT, ...input, expect });
  }
  return {
    format: "WDP2",
    schema: "wd.proof/2",
    v: 1,
    about:
      "Shared WDP2 verifier vectors. Every verifier (product, stand-alone, website) gives each input, judged at the instant at, exactly the verdict expect: the code and record for a failure; the statement hash, keys, DNS record and words for a valid file. An input is UTF-8 text (input), raw bytes (input_hex) or length bytes of one value (input_fill). Test keys are public (test_keys); no production key list may hold them.",
    codes: WDP2_CODES,
    steps: WDP2_STEPS,
    max_wdproof_bytes: MAX_WDPROOF2_BYTES,
    max_statement_chars: MAX_STATEMENT_CHARS,
    test_keys: Object.values(KEYS).map((k) => ({
      name: k.name,
      keeper: k.keeper,
      credential_id: k.credential_id,
      alg: k.alg,
      spki: k.spki,
      source: k.source,
    })),
    vectors,
  };
}

export type { Json };
