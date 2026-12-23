// The wd.proof/1 verifier: one .wdproof file in, one verdict out. The same checks, in the same order, as the website's
// verify page and the stand-alone verifier, held to each other by __fixtures__/wdproof-vectors.v1.json. The input is
// attacker-controlled: a failure is a name only, never a piece of the input. No clock and no network: the caller
// passes the instant to judge at. The Proof Standard (standard.ts) is a separate check over a statement that passed.

import { createPublicKey, verify as edVerify } from "node:crypto";
import { parseStrict } from "../authority/kernel/strictjson.js";
import {
  ASSURANCES,
  type Assurance,
  ATTACKER_REASON,
  ATTACKER_RETENTIONS,
  ATTACKER_ROUTES,
  CHAIN_ENDS,
  type Chain,
  chainLeaf,
  type Envelope,
  estateKeySha256,
  hexOf,
  POLICY_TYPES,
  rootFromPath,
  SCHEMA,
  STANDARD,
  STANDARD_CHECKS,
  STOP_WORD,
  type Statement,
  signingMessage,
  startCommitment,
  statementSha256,
  subjectHmac,
  TRACKS,
  VIEW_LEVELS,
  type ViewLevel,
  viewLevel,
  WDP1,
} from "./statement.js";

export const MAX_WDPROOF_BYTES = 1024 * 1024;
/** The longest a statement may stay valid. The Standard's default is 90 days. */
export const MAX_VALIDITY_DAYS = 366;

/** Failure names in the order the checks run. The vector file lists the same. */
export const WDP1_FAILURES = [
  "too_large",
  "malformed",
  "bad_envelope",
  "unsupported_schema",
  "unsupported_standard",
  "bad_fields",
  "identifier_leak",
  "bad_signature_format",
  "key_mismatch",
  "bad_signature",
  "inconsistent_scope",
  "inconsistent_result",
  "inconsistent_cycle",
  "bad_validity",
  "disclosure_refused",
  "merkle_mismatch",
  "commitment_mismatch",
  "subject_mismatch",
  "not_yet_valid",
  "expired",
] as const;
export type Wdp1Failure = (typeof WDP1_FAILURES)[number];

export type WdproofVerdict =
  | {
      readonly ok: true;
      readonly statement: Statement;
      readonly statement_sha256: string;
      readonly estate_key_sha256: string;
      readonly assurance: Assurance;
      readonly view: ViewLevel;
    }
  | { readonly ok: false; readonly reason: Wdp1Failure };

class Fail {
  constructor(readonly reason: Wdp1Failure) {}
}
const fail = (reason: Wdp1Failure): never => {
  throw new Fail(reason);
};
const check = (cond: boolean, reason: Wdp1Failure): void => {
  if (!cond) fail(reason);
};

type Obj = Readonly<Record<string, unknown>>;
const HEX64 = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]*$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const KEY = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const TEXT = /^[\x20-\x7e]{1,256}$/;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
const ACCOUNT = /^\d{12}$/;
const ORG = /^o-[a-z0-9]{10,32}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_LIST = 256;
const MAX_PATH = 64;
const MAX_CHAINS = 4096;

// Shape readers. Each takes an exact key set, so an extra or missing field fails as `reason`.
function obj(v: unknown, keys: readonly string[], reason: Wdp1Failure, optional: readonly string[] = []): Obj {
  check(typeof v === "object" && v !== null && !Array.isArray(v), reason);
  const o = v as Obj;
  for (const k of Object.keys(o)) check(keys.includes(k) || optional.includes(k), reason);
  for (const k of keys) check(Object.hasOwn(o, k), reason);
  return o;
}
const int = (v: unknown, reason: Wdp1Failure, min = 0): number => {
  check(typeof v === "number" && Number.isSafeInteger(v) && v >= min, reason);
  return v as number;
};
const intOrNull = (v: unknown, reason: Wdp1Failure): number | null => (v === null ? null : int(v, reason));
const str = (v: unknown, re: RegExp, reason: Wdp1Failure): string => {
  check(typeof v === "string" && re.test(v), reason);
  return v as string;
};
const bool = (v: unknown, reason: Wdp1Failure): boolean => {
  check(typeof v === "boolean", reason);
  return v as boolean;
};
const oneOf = <T extends string>(v: unknown, set: readonly T[], reason: Wdp1Failure): T => {
  check(typeof v === "string" && (set as readonly string[]).includes(v), reason);
  return v as T;
};
function list<T>(v: unknown, item: (x: unknown) => T, reason: Wdp1Failure, max = MAX_LIST): T[] {
  check(Array.isArray(v) && v.length <= max, reason);
  return (v as unknown[]).map(item);
}
const uniq = (xs: readonly (string | number)[]): boolean => new Set(xs).size === xs.length;
function instantMs(v: unknown, reason: Wdp1Failure): number {
  const s = str(v, INSTANT, reason);
  const ms = Date.parse(s);
  check(Number.isFinite(ms) && new Date(ms).toISOString() === s.replace("Z", ".000Z"), reason);
  return ms;
}
function counts(v: unknown, keyRe: RegExp, reason: Wdp1Failure): Record<string, number> {
  check(typeof v === "object" && v !== null && !Array.isArray(v), reason);
  const o = v as Obj;
  check(Object.keys(o).length <= MAX_LIST, reason);
  for (const [k, n] of Object.entries(o)) {
    str(k, keyRe, reason);
    int(n, reason);
  }
  return o as Record<string, number>;
}

function readStatement(v: unknown): Statement {
  const B = "bad_fields";
  const s = obj(
    v,
    [
      "schema",
      "id",
      "assurance",
      "standard",
      "cycle",
      "subject",
      "scope",
      "release",
      "catalogue",
      "order",
      "estate",
      "result",
      "previous_runs_in_cycle",
      "validity",
      "disclosure",
      "anchors",
      "standard_check",
    ],
    B,
    ["attacker"],
  );
  str(s.id, ID, B);
  oneOf(s.assurance, ASSURANCES, B);
  const cy = obj(s.cycle, ["first_run", "run_index", "runs_in_cycle", "start_commitments"], B);
  instantMs(cy.first_run, B);
  int(cy.run_index, B, 1);
  int(cy.runs_in_cycle, B, 1);
  list(cy.start_commitments, (x) => str(x, HEX64, B), B);
  const su = obj(s.subject, ["domain", "domain_key_sha256", "account_hmac", "org_hmac", "licence_hmac", "plan"], B, [
    "companion_key_sha256",
  ]);
  if (su.companion_key_sha256 !== undefined) str(su.companion_key_sha256, HEX64, B);
  if (su.domain !== null) str(su.domain, DOMAIN, B);
  for (const k of ["domain_key_sha256", "account_hmac", "org_hmac", "licence_hmac"]) str(su[k], HEX64, B);
  str(su.plan, ID, B);
  const sc = obj(
    s.scope,
    ["accounts_in_scope", "accounts_in_org", "regions", "clusters_in_scope", "clusters_watched", "partial_scope"],
    B,
  );
  for (const k of ["accounts_in_scope", "accounts_in_org", "clusters_in_scope", "clusters_watched"]) int(sc[k], B);
  list(sc.regions, (x) => str(x, REGION, B), B);
  bool(sc.partial_scope, B);
  const re = obj(s.release, ["version", "release_txt", "release_sig"], B);
  str(re.version, TEXT, B);
  str(re.release_txt, HEX64, B);
  str(re.release_sig, HEX64, B);
  const ca = obj(s.catalogue, ["pack", "version", "sha256", "tracks", "ran", "not_tested"], B);
  str(ca.pack, ID, B);
  str(ca.version, TEXT, B);
  str(ca.sha256, HEX64, B);
  const tracks = list(ca.tracks, (x) => oneOf(x, TRACKS, B), B);
  check(uniq(tracks), B);
  int(ca.ran, B);
  list(ca.not_tested, (x) => str(x, TEXT, B), B);
  const or = obj(s.order, ["seal_of", "not_before", "expires", "ceiling_usd_cents", "scan_interval_s"], B);
  str(or.seal_of, HEX64, B);
  instantMs(or.not_before, B);
  instantMs(or.expires, B);
  int(or.ceiling_usd_cents, B);
  int(or.scan_interval_s, B, 1);
  const es = obj(s.estate, ["defend", "keepers", "warm_days", "sources", "cloudtrail_validation"], B);
  bool(es.defend, B);
  int(es.keepers, B);
  int(es.warm_days, B);
  check(typeof es.sources === "object" && es.sources !== null && !Array.isArray(es.sources), B);
  for (const [k, x] of Object.entries(es.sources as Obj)) {
    str(k, KEY, B);
    bool(x, B);
  }
  bool(es.cloudtrail_validation, B);
  const r = obj(
    s.result,
    [
      "goals",
      "reached",
      "kept_out_by_controls",
      "seen_and_stopped",
      "seen_not_stopped",
      "median_to_see_s",
      "worst_to_see_s",
      "median_seen_to_signed_s",
      "median_signature_to_stop_s",
      "median_attack_start_to_stopped_s",
      "keepers_on_call",
      "reachable_not_exercised",
      "reachable_by_class",
      "not_tested",
      "live_false_positives",
      "expected_misses",
      "fields_redacted",
      "lake_pending_deletion",
    ],
    B,
  );
  for (const k of [
    "goals",
    "reached",
    "seen_and_stopped",
    "seen_not_stopped",
    "reachable_not_exercised",
    "live_false_positives",
    "expected_misses",
    "fields_redacted",
    "lake_pending_deletion",
  ])
    int(r[k], B);
  for (const k of [
    "median_to_see_s",
    "worst_to_see_s",
    "median_seen_to_signed_s",
    "median_signature_to_stop_s",
    "median_attack_start_to_stopped_s",
  ])
    intOrNull(r[k], B);
  const kept = obj(r.kept_out_by_controls, POLICY_TYPES, B);
  for (const k of POLICY_TYPES) int(kept[k], B);
  check(r.keepers_on_call === true, B);
  counts(r.reachable_by_class, KEY, B);
  list(r.not_tested, (x) => str(x, TEXT, B), B);
  list(
    s.previous_runs_in_cycle,
    (x) => {
      const p = obj(x, ["id", "statement_sha256"], B);
      str(p.id, ID, B);
      str(p.statement_sha256, HEX64, B);
    },
    B,
  );
  const va = obj(s.validity, ["issued", "expires"], B);
  instantMs(va.issued, B);
  instantMs(va.expires, B);
  const di = obj(s.disclosure, ["level", "fields_revealed"], B);
  oneOf(di.level, VIEW_LEVELS, B);
  list(di.fields_revealed, (x) => str(x, KEY, B), B);
  const an = obj(
    s.anchors,
    ["scorer_sha256", "evidence_sha256", "cloudtrail_digests_sha256", "merkle_root", "merkle_size"],
    B,
  );
  for (const k of ["scorer_sha256", "evidence_sha256", "cloudtrail_digests_sha256", "merkle_root"])
    str(an[k], HEX64, B);
  int(an.merkle_size, B);
  oneOf(s.standard_check, STANDARD_CHECKS, B);
  if (Object.hasOwn(s, "attacker")) readAttacker(s.attacker, ca.not_tested as string[]);
  return s as unknown as Statement;
}

function readAttacker(v: unknown, notTested: readonly string[]): void {
  const B = "bad_fields";
  const a = obj(v, ["model", "route", "region", "retention", "chains", "declined_chains"], B);
  str(a.model, TEXT, B);
  oneOf(a.route, ATTACKER_ROUTES, B);
  str(a.region, REGION, B);
  oneOf(a.retention, ATTACKER_RETENTIONS, B);
  list(
    a.chains,
    (x) => {
      const c = obj(x, ["id", "ended", "stop_reason"], B);
      str(c.id, KEY, B);
      oneOf(c.ended, CHAIN_ENDS, B);
      if (c.stop_reason !== null) str(c.stop_reason, STOP_WORD, B);
    },
    B,
  );
  // Each chain the model did not do is a not-tested line naming it (score.ts): one it declined or failed, one it made
  // no call in whatever its end, and one no executor recorded, which is in no end at all. So the count is held to the
  // lines, never to the ends; the Standard holds it equal to them.
  check(int(a.declined_chains, B) <= notTested.filter(attackerLine).length, B);
}

/** A not-tested line (`<chain>: <reason>`) whose reason names the attacker model (standard.ts attackerLines). */
const attackerLine = (l: string): boolean =>
  /^[^:]{1,64}: /.test(l) && l.slice(l.indexOf(": ") + 2).startsWith(ATTACKER_REASON);

function readChain(v: unknown): Chain {
  const E = "bad_envelope";
  const c = obj(
    v,
    [
      "id",
      "title",
      "phase",
      "track",
      "class",
      "goal_reached",
      "t_see_s",
      "t_plan_s",
      "t_refused_s",
      "actor_stopped",
      "damage_reverted",
    ],
    E,
  );
  str(c.id, ID, E);
  str(c.title, TEXT, E);
  str(c.phase, KEY, E);
  oneOf(c.track, TRACKS, E);
  str(c.class, KEY, E);
  for (const k of ["goal_reached", "actor_stopped", "damage_reverted"]) bool(c[k], E);
  for (const k of ["t_see_s", "t_plan_s", "t_refused_s"]) intOrNull(c[k], E);
  return c as unknown as Chain;
}

function readEnvelope(v: unknown): Envelope {
  const E = "bad_envelope";
  const env = obj(v, ["format", "statement", "estate_key", "estate_sig"], E, ["disclosed", "companion"]);
  if (env.companion !== undefined) {
    const c = obj(env.companion, ["algorithm", "spki", "signature"], E);
    check(c.algorithm === "ml-dsa-87", E);
    str(c.spki, B64URL, E);
    str(c.signature, B64URL, E);
  }
  check(env.format === WDP1, E);
  check(typeof env.statement === "object" && env.statement !== null && !Array.isArray(env.statement), E);
  str(env.estate_key, B64URL, E);
  str(env.estate_sig, B64URL, E);
  if (env.disclosed !== undefined) {
    const d = obj(env.disclosed, [], E, ["chains", "starts", "subject"]);
    if (d.chains !== undefined)
      list(
        d.chains,
        (x) => {
          const c = obj(x, ["index", "salt", "chain", "path"], E);
          int(c.index, E);
          str(c.salt, HEX64, E);
          readChain(c.chain);
          list(c.path, (p) => str(p, HEX64, E), E, MAX_PATH);
        },
        E,
        MAX_CHAINS,
      );
    if (d.starts !== undefined)
      list(
        d.starts,
        (x) => {
          const o = obj(x, ["index", "salt", "value"], E);
          int(o.index, E);
          str(o.salt, HEX64, E);
          const val = obj(o.value, ["estate_key_sha256", "run_id", "start"], E);
          str(val.estate_key_sha256, HEX64, E);
          str(val.run_id, ID, E);
          instantMs(val.start, E);
        },
        E,
      );
    if (d.subject !== undefined) {
      const s = obj(d.subject, ["estate_salt", "hub_account", "org_id", "licence_id"], E);
      str(s.estate_salt, HEX64, E);
      str(s.hub_account, ACCOUNT, E);
      str(s.org_id, ORG, E);
      str(s.licence_id, UUID, E);
    }
  }
  return env as unknown as Envelope;
}

// A public statement names counts, versions and digests, never an estate. Hex digests are passed over: a run of
// twelve decimal digits inside one is chance, not an account. No honest count reaches 10^11, so one that does is an
// account id carried as a number.
const ACCOUNT_SIZED = 100_000_000_000;
function leaks(v: unknown): boolean {
  if (typeof v === "number") return v >= ACCOUNT_SIZED;
  if (typeof v === "string") return !HEX64.test(v) && (/\d{12}/.test(v) || /arn:/i.test(v) || v.includes("@"));
  if (Array.isArray(v)) return v.some(leaks);
  if (typeof v === "object" && v !== null) return Object.entries(v).some(([k, x]) => leaks(k) || leaks(x));
  return false;
}

// Strict unpadded base64url: re-encoding must give the same text, so one value has one spelling.
function b64(s: string): Buffer | null {
  const b = Buffer.from(s, "base64url");
  return b.toString("base64url") === s ? b : null;
}

// Ed25519 group order L, little-endian; a signature's S must be below it so one statement has one valid signature.
const L = Buffer.from("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", "hex");
export function scalarBelowOrder(s: Buffer): boolean {
  for (let i = 31; i >= 0; i--) {
    const a = s[i] as number;
    const b = L[i] as number;
    if (a !== b) return a < b;
  }
  return false;
}

// The Ed25519 encodings of points of small order (libsodium's blocklist), compared with the sign bit cleared: under
// such a key, or with such an R, one signature can verify for every message in some implementations and for none in
// others, so a file's verdict would depend on the verifier. Each is refused as a malformed signature.
const SMALL_ORDER = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
].map((h) => Buffer.from(h, "hex"));
// p = 2^255 - 19, little-endian: a y at or above it is a non-canonical encoding.
const P = Buffer.from("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "hex");

/** Whether a 32-byte point encoding is of small order, or not canonical (y >= p). */
export function weakPoint(b: Uint8Array): boolean {
  const y = Buffer.from(b);
  y[31] = (y[31] as number) & 0x7f;
  if (SMALL_ORDER.some((s) => s.equals(y))) return true;
  for (let i = 31; i >= 0; i--) {
    const a = y[i] as number;
    const q = P[i] as number;
    if (a !== q) return a > q;
  }
  return true;
}

export function companionKey(der: Buffer) {
  if (der.length !== 2614 || der.subarray(0, 22).toString("hex") !== "30820a32300b060960864801650304031303820a2100")
    return null;
  try {
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    return key.export({ format: "der", type: "spki" }).equals(der) ? key : null;
  } catch {
    return null;
  }
}

export function companionValid(
  message: Uint8Array,
  key: ReturnType<typeof createPublicKey>,
  signature: Buffer,
): boolean {
  try {
    return signature.length === 4627 && edVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

function verifySignature(env: Envelope, st: Statement): string {
  const key = b64(env.estate_key);
  const sig = b64(env.estate_sig);
  check(key !== null && key.length === 32 && sig !== null && sig.length === 64, "bad_signature_format");
  check(scalarBelowOrder((sig as Buffer).subarray(32)), "bad_signature_format");
  check(!weakPoint(key as Buffer) && !weakPoint((sig as Buffer).subarray(0, 32)), "bad_signature_format");
  const keySha = estateKeySha256(key as Buffer);
  check(keySha === st.subject.domain_key_sha256, "key_mismatch");
  let pub: ReturnType<typeof createPublicKey>;
  try {
    pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: env.estate_key }, format: "jwk" });
  } catch {
    return fail("bad_signature_format");
  }
  let good = false;
  try {
    good = edVerify(null, signingMessage(st), pub, sig as Buffer);
  } catch {
    good = false;
  }
  check(good, "bad_signature");
  const digest = st.subject.companion_key_sha256;
  check((digest === undefined) === (env.companion === undefined), "key_mismatch");
  if (env.companion) {
    const der = b64(env.companion.spki);
    const signature = b64(env.companion.signature);
    if (!der || !signature) return fail("bad_signature_format");
    const pq = companionKey(der);
    if (!pq) return fail("bad_signature_format");
    check(estateKeySha256(der) === digest, "key_mismatch");
    check(companionValid(signingMessage(st), pq, signature), "bad_signature");
  }
  return keySha;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const sum = (xs: readonly number[]): number => xs.reduce((a, b) => a + b, 0);

function checkConsistency(st: Statement): void {
  const sc = st.scope;
  check(sc.accounts_in_scope >= 1 && sc.accounts_in_scope <= sc.accounts_in_org, "inconsistent_scope");
  check(sc.clusters_in_scope <= sc.clusters_watched, "inconsistent_scope");
  check(sc.regions.length >= 1 && uniq(sc.regions), "inconsistent_scope");
  const partial = sc.accounts_in_scope < sc.accounts_in_org || sc.clusters_in_scope < sc.clusters_watched;
  check(sc.partial_scope === partial, "inconsistent_scope");

  const r = st.result;
  const keptOut = sum(POLICY_TYPES.map((k) => r.kept_out_by_controls[k]));
  check(r.reached + keptOut + r.seen_and_stopped <= r.goals, "inconsistent_result");
  check(r.seen_not_stopped <= r.goals, "inconsistent_result");
  check(sum(Object.values(r.reachable_by_class)) === r.reachable_not_exercised, "inconsistent_result");
  check((r.median_to_see_s === null) === (r.worst_to_see_s === null), "inconsistent_result");
  check(r.median_to_see_s === null || r.median_to_see_s <= (r.worst_to_see_s as number), "inconsistent_result");
  check(st.catalogue.ran === st.anchors.merkle_size, "inconsistent_result");
  // The headline counts every chain under the root that counts them all.
  check(r.goals === st.anchors.merkle_size, "inconsistent_result");
  check(st.catalogue.tracks.length >= 1, "inconsistent_result");

  const cy = st.cycle;
  check(cy.run_index <= cy.runs_in_cycle, "inconsistent_cycle");
  check(cy.start_commitments.length === cy.run_index && uniq(cy.start_commitments), "inconsistent_cycle");
  check(st.previous_runs_in_cycle.length === cy.run_index - 1, "inconsistent_cycle");
  check(uniq(st.previous_runs_in_cycle.map((p) => p.id).concat(st.id)), "inconsistent_cycle");

  const issued = Date.parse(st.validity.issued);
  const expires = Date.parse(st.validity.expires);
  check(issued < expires && expires - issued <= MAX_VALIDITY_DAYS * DAY_MS, "bad_validity");
  check(Date.parse(st.order.not_before) < Date.parse(st.order.expires), "bad_validity");
  check(Date.parse(st.order.not_before) <= issued && Date.parse(cy.first_run) <= issued, "bad_validity");
}

function checkOpenings(env: Envelope, st: Statement): void {
  const d = env.disclosed;
  const view = viewLevel(env);
  check(VIEW_LEVELS.indexOf(view) <= VIEW_LEVELS.indexOf(st.disclosure.level), "disclosure_refused");
  if (d === undefined) return;

  const chains = d.chains ?? [];
  check(uniq(chains.map((c) => c.index)), "merkle_mismatch");
  for (const c of chains) {
    const path = c.path.map((p) => Buffer.from(p, "hex"));
    const root = rootFromPath(c.index, st.anchors.merkle_size, chainLeaf(Buffer.from(c.salt, "hex"), c.chain), path);
    check(root !== null && hexOf(root) === st.anchors.merkle_root, "merkle_mismatch");
  }
  // Every leaf opened: the headline's counts must be the leaves' own.
  if (chains.length === st.anchors.merkle_size && chains.length > 0) {
    const leaves = chains.map((c) => c.chain);
    const r = st.result;
    check(leaves.filter((c) => c.goal_reached).length === r.reached, "inconsistent_result");
    check(
      leaves.filter((c) => c.actor_stopped && !c.goal_reached).length === r.seen_and_stopped,
      "inconsistent_result",
    );
    check(
      leaves.filter((c) => c.t_see_s !== null && !c.actor_stopped).length === r.seen_not_stopped,
      "inconsistent_result",
    );
  }

  const starts = d.starts ?? [];
  check(uniq(starts.map((s) => s.index)), "commitment_mismatch");
  for (const s of starts) {
    const want = st.cycle.start_commitments[s.index];
    check(want !== undefined && s.value.estate_key_sha256 === st.subject.domain_key_sha256, "commitment_mismatch");
    check(startCommitment(Buffer.from(s.salt, "hex"), s.value) === want, "commitment_mismatch");
  }

  if (d.subject !== undefined) {
    const salt = Buffer.from(d.subject.estate_salt, "hex");
    check(subjectHmac("acct", salt, d.subject.hub_account) === st.subject.account_hmac, "subject_mismatch");
    check(subjectHmac("org", salt, d.subject.org_id) === st.subject.org_hmac, "subject_mismatch");
    check(subjectHmac("lic", salt, d.subject.licence_id) === st.subject.licence_hmac, "subject_mismatch");
  }
}

function run(input: string | Uint8Array, atMs: number): WdproofVerdict {
  const bytes = typeof input === "string" ? Buffer.byteLength(input, "utf8") : input.byteLength;
  check(bytes <= MAX_WDPROOF_BYTES, "too_large");
  let text: string;
  if (typeof input === "string") text = input;
  else {
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(input);
    } catch {
      return fail("malformed");
    }
  }
  const parsed = parseStrict(text);
  if (!parsed.ok) return fail("malformed");
  const env = readEnvelope(parsed.value);
  const raw = env.statement as unknown as Obj;
  check(raw.schema === SCHEMA, "unsupported_schema");
  check(raw.standard === STANDARD, "unsupported_standard");
  const st = readStatement(raw);
  check(!leaks(st), "identifier_leak");
  const keySha = verifySignature(env, st);
  checkConsistency(st);
  checkOpenings(env, st);
  check(atMs >= Date.parse(st.validity.issued), "not_yet_valid");
  check(atMs < Date.parse(st.validity.expires), "expired");
  return {
    ok: true,
    statement: st,
    statement_sha256: statementSha256(st),
    estate_key_sha256: keySha,
    assurance: st.assurance,
    view: viewLevel(env),
  };
}

/** Verifies one .wdproof file at `atMs` (milliseconds since the epoch). Never throws. */
export function verifyWdproof(input: string | Uint8Array, atMs: number): WdproofVerdict {
  try {
    return run(input, atMs);
  } catch (e) {
    if (e instanceof Fail) return { ok: false, reason: e.reason };
    return { ok: false, reason: "malformed" };
  }
}
