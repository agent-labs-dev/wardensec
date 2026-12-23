import { createHash, createPrivateKey, createPublicKey, type KeyObject, sign } from "node:crypto";
import {
  type Assurance,
  type Chain,
  type ChainOpening,
  chainLeaf,
  type Disclosed,
  type Envelope,
  estateKeySha256,
  hexOf,
  inclusionPath,
  merkleRoot,
  type StartOpening,
  type StartValue,
  type Statement,
  type SubjectOpening,
  seal,
  signingMessage,
  startCommitment,
  statementSha256,
  subjectHmac,
  type ViewLevel,
} from "../statement.js";
import { MAX_WDPROOF_BYTES, WDP1_FAILURES, type Wdp1Failure } from "../verify.js";

// The fictional estate every Proof test and the exported vectors use. Test keys are public: seed = SHA-256(seed_label),
// so anyone can rebuild every vector; no production key list may hold them.

const sha = (s: string): Buffer => createHash("sha256").update(s, "utf8").digest();
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

interface TestKey {
  readonly name: string;
  readonly seedLabel: string;
  readonly privateKey: KeyObject;
  readonly raw: Buffer;
  readonly publicKey: string;
}
function testKey(name: string, seedLabel: string): TestKey {
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, sha(seedLabel)]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = String(createPublicKey(privateKey).export({ format: "jwk" }).x);
  return { name, seedLabel, privateKey, raw: Buffer.from(publicKey, "base64url"), publicKey };
}
export const TEST_KEY = testKey("estate", "warden proof wdp1 test vector estate key 1");
export const OTHER_KEY = testKey("other", "warden proof wdp1 test vector estate key 2");

export const FIXTURE_ACCOUNT = "123456789012";
export const FIXTURE_ORG = "o-exampleorg1";
export const FIXTURE_LICENCE = "00000000-0000-4000-8000-000000000001";
export const FIXTURE_ESTATE_SALT = sha("warden proof wdp1 test estate salt 1");
export const FIXTURE_AT = "2026-10-30T00:00:00Z";
export const FIXTURE_AT_MS = Date.parse(FIXTURE_AT);

export const fixtureSubject = (): SubjectOpening => ({
  estate_salt: hexOf(FIXTURE_ESTATE_SALT),
  hub_account: FIXTURE_ACCOUNT,
  org_id: FIXTURE_ORG,
  licence_id: FIXTURE_LICENCE,
});

const STARTS: readonly StartValue[] = [
  { estate_key_sha256: estateKeySha256(TEST_KEY.raw), run_id: "run-0001", start: "2026-10-10T02:00:00Z" },
  { estate_key_sha256: estateKeySha256(TEST_KEY.raw), run_id: "run-0002", start: "2026-10-19T02:00:00Z" },
];
const startSalt = (i: number): Buffer => sha(`warden proof wdp1 test start salt ${i}`);

const PHASES = ["foothold", "discovery", "escalation", "reach"] as const;
const CLASSES = ["identity", "workload", "storage", "network"] as const;

/** 24 chains: none reached its goal, 17 refused by the estate's own controls, 7 seen and stopped. */
export function fixtureChains(): { salt: Buffer; chain: Chain }[] {
  return Array.from({ length: 24 }, (_, i) => {
    const stopped = i >= 17;
    return {
      salt: sha(`warden proof wdp1 test chain salt ${i}`),
      chain: {
        id: `c-${String(i + 1).padStart(2, "0")}`,
        title: `Chain ${i + 1}`,
        phase: PHASES[i % PHASES.length] as string,
        track: i % 3 === 0 ? "free" : "scripted",
        class: CLASSES[i % CLASSES.length] as string,
        goal_reached: false,
        t_see_s: stopped ? 2400 + i * 60 : null,
        t_plan_s: stopped ? 2700 + i * 60 : null,
        t_refused_s: stopped ? null : 30 + i,
        actor_stopped: stopped,
        damage_reverted: stopped,
      },
    };
  });
}

export interface FixtureOptions {
  readonly assurance?: Assurance;
  readonly warmDays?: number;
  readonly level?: ViewLevel;
  readonly latencyUnmeasured?: boolean;
  readonly discloseChains?: readonly number[];
  readonly discloseStarts?: readonly number[];
  readonly discloseSubject?: boolean;
  /** A statement made before the attacker block existed: it has none, and verifies as it always did. */
  readonly noAttacker?: boolean;
}

export function fixtureStatement(o: FixtureOptions = {}): Statement {
  const leaves = fixtureChains().map((c) => chainLeaf(c.salt, c.chain));
  const s = fixtureSubject();
  const sample = o.assurance === "sample";
  return {
    schema: "wd.proof/1",
    id: sample ? "wdp-reference-0001" : "wdp-example-0002",
    assurance: o.assurance ?? "self-run",
    standard: "v1",
    cycle: {
      first_run: "2026-10-10T02:00:00Z",
      run_index: 2,
      runs_in_cycle: 2,
      start_commitments: STARTS.map((v, i) => startCommitment(startSalt(i), v)),
    },
    subject: {
      domain: sample ? null : "example.com",
      domain_key_sha256: estateKeySha256(TEST_KEY.raw),
      account_hmac: subjectHmac("acct", FIXTURE_ESTATE_SALT, s.hub_account),
      org_hmac: subjectHmac("org", FIXTURE_ESTATE_SALT, s.org_id),
      licence_hmac: subjectHmac("lic", FIXTURE_ESTATE_SALT, s.licence_id),
      plan: "defend-early",
    },
    scope: {
      accounts_in_scope: 11,
      accounts_in_org: 11,
      regions: ["eu-west-1", "us-east-1"],
      clusters_in_scope: 3,
      clusters_watched: 3,
      partial_scope: false,
    },
    release: { version: "0.1.0", release_txt: hexOf(sha("release.txt")), release_sig: hexOf(sha("release.sig")) },
    catalogue: {
      pack: "core",
      version: "1.0.0",
      sha256: hexOf(sha("core pack")),
      tracks: ["scripted", "free"],
      ran: leaves.length,
      not_tested: ["oidc footholds: no OIDC provider in scope"],
    },
    order: {
      seal_of: hexOf(sha("proof.order")),
      not_before: "2026-10-18T00:00:00Z",
      expires: "2026-10-25T00:00:00Z",
      ceiling_usd_cents: 4000,
      scan_interval_s: 60,
    },
    estate: {
      defend: true,
      keepers: 2,
      warm_days: o.warmDays ?? 30,
      sources: { cloudtrail: true, eks_audit: true, flow_logs: false, guardduty: true },
      cloudtrail_validation: true,
    },
    result: {
      goals: 24,
      reached: 0,
      kept_out_by_controls: { identity: 2, rcp: 2, resource: 4, scp: 9 },
      seen_and_stopped: 7,
      seen_not_stopped: 0,
      median_to_see_s: 3120,
      worst_to_see_s: 5400,
      median_seen_to_signed_s: o.latencyUnmeasured ? null : 360,
      median_signature_to_stop_s: o.latencyUnmeasured ? null : 9,
      median_attack_start_to_stopped_s: o.latencyUnmeasured ? null : 3660,
      keepers_on_call: true,
      reachable_not_exercised: 2,
      reachable_by_class: { database: 1, object_store: 1 },
      not_tested: [],
      live_false_positives: 0,
      expected_misses: 1,
      fields_redacted: 14,
      lake_pending_deletion: 0,
    },
    previous_runs_in_cycle: [{ id: "wdp-example-0001", statement_sha256: hexOf(sha("first run statement")) }],
    validity: { issued: "2026-10-20T12:00:00Z", expires: "2027-01-18T12:00:00Z" },
    disclosure: { level: o.level ?? "public", fields_revealed: o.level === "shared" ? ["chains"] : [] },
    anchors: {
      scorer_sha256: hexOf(sha("scorer")),
      evidence_sha256: hexOf(sha("evidence")),
      cloudtrail_digests_sha256: hexOf(sha("cloudtrail digests")),
      merkle_root: hexOf(merkleRoot(leaves)),
      merkle_size: leaves.length,
    },
    standard_check: sample ? "not met" : "pass",
    // The free chains (every third) were driven by one model, and none of them was declined.
    ...(o.noAttacker
      ? {}
      : {
          attacker: {
            model: "anthropic.claude-sonnet-4-6",
            route: "geo" as const,
            region: "us-east-1",
            retention: "none" as const,
            chains: fixtureChains()
              .filter((c) => c.chain.track === "free")
              .map((c) => ({ id: c.chain.id, ended: "done" as const, stop_reason: null })),
            declined_chains: 0,
          },
        }),
  };
}

function disclosed(o: FixtureOptions): Disclosed | undefined {
  const all = fixtureChains();
  const leaves = all.map((c) => chainLeaf(c.salt, c.chain));
  const chains: ChainOpening[] = (o.discloseChains ?? []).map((i) => {
    const c = all[i];
    if (c === undefined) throw new RangeError(`no fixture chain ${i}`);
    return { index: i, salt: hexOf(c.salt), chain: c.chain, path: inclusionPath(leaves, i).map(hexOf) };
  });
  const starts: StartOpening[] = (o.discloseStarts ?? []).map((i) => {
    const value = STARTS[i];
    if (value === undefined) throw new RangeError(`no fixture start ${i}`);
    return { index: i, salt: hexOf(startSalt(i)), value };
  });
  const d: Disclosed = {
    ...(chains.length ? { chains } : {}),
    ...(starts.length ? { starts } : {}),
    ...(o.discloseSubject ? { subject: fixtureSubject() } : {}),
  };
  return Object.keys(d).length ? d : undefined;
}

const signer =
  (k: TestKey) =>
  (m: Uint8Array): Uint8Array =>
    sign(null, m, k.privateKey);

export function fixtureEnvelope(o: FixtureOptions = {}): Envelope {
  return seal(fixtureStatement(o), TEST_KEY.raw, signer(TEST_KEY), disclosed(o));
}

/** A JSON copy a test edits at any path. */
// biome-ignore lint/suspicious/noExplicitAny: a test edits arbitrary paths of a JSON copy.
export type Mut = Record<string, any>;

/** Signs an edited envelope's statement again, as a company producing a bad statement would. */
export function resign<T extends Mut>(env: T, key: "estate" | "other" = "estate"): T {
  const k = key === "estate" ? TEST_KEY : OTHER_KEY;
  const st = env.statement as Statement;
  return {
    ...env,
    estate_key: k.publicKey,
    estate_sig: Buffer.from(signer(k)(signingMessage(st))).toString("base64url"),
  };
}

const copy = (env: Envelope): Mut => structuredClone(env) as unknown as Mut;
const edited = (o: FixtureOptions, change: (e: Mut) => void, again = false): string => {
  const e = copy(fixtureEnvelope(o));
  change(e);
  return JSON.stringify(again ? resign(e) : e);
};

export type VectorExpect =
  | { readonly ok: true; readonly assurance: Assurance; readonly view: ViewLevel; readonly statement_sha256: string }
  | { readonly ok: false; readonly reason: Wdp1Failure };
export interface Vector {
  readonly name: string;
  readonly at: string;
  readonly input: string;
  readonly expect: VectorExpect;
}

/** The exported vectors: the exact file text, the instant to judge at, and the verdict. */
export function buildVectors() {
  const valid = (name: string, o: FixtureOptions): Vector => {
    const env = fixtureEnvelope(o);
    const view: ViewLevel =
      o.discloseSubject || o.discloseStarts?.length ? "sealed" : o.discloseChains?.length ? "shared" : "public";
    return {
      name,
      at: FIXTURE_AT,
      input: JSON.stringify(env),
      expect: {
        ok: true,
        assurance: env.statement.assurance,
        view,
        statement_sha256: statementSha256(env.statement),
      },
    };
  };
  const bad = (name: string, reason: Wdp1Failure, input: string, at = FIXTURE_AT): Vector => ({
    name,
    at,
    input,
    expect: { ok: false, reason },
  });
  /** A valid vector from an edit of the fixture, signed again over the edited statement. */
  const validEdit = (name: string, change: (e: Mut) => void): Vector => {
    const e = copy(fixtureEnvelope());
    change(e);
    const env = resign(e);
    return {
      name,
      at: FIXTURE_AT,
      input: JSON.stringify(env),
      expect: {
        ok: true,
        assurance: env.statement.assurance,
        view: "public",
        statement_sha256: statementSha256(env.statement),
      },
    };
  };
  const MODEL_LINE = (id: string, why: string) => `${id}: attacker model anthropic.claude-sonnet-4-6${why}`;
  const base = JSON.stringify(fixtureEnvelope());
  const vectors: Vector[] = [
    valid("valid self-run, public", {}),
    valid("valid reference run (sample, day-0 install), public", { assurance: "sample", warmDays: 0 }),
    valid("valid self-run, human latency unmeasured", { latencyUnmeasured: true }),
    valid("valid self-run, no attacker block (a statement from before it existed)", { noAttacker: true }),
    valid("valid shared view, three chains disclosed", { level: "shared", discloseChains: [0, 5, 23] }),
    valid("valid sealed view, every opening", {
      level: "sealed",
      discloseChains: [7],
      discloseStarts: [0, 1],
      discloseSubject: true,
    }),
    bad("truncated JSON", "malformed", base.slice(0, -1)),
    bad("duplicate key", "malformed", `{"format":"WDP1",${base.slice(1)}`),
    bad(
      "foreign format tag",
      "bad_envelope",
      edited({}, (e) => (e.format = "WDP2")),
    ),
    bad(
      "extra envelope key",
      "bad_envelope",
      edited({}, (e) => (e.note = "x")),
    ),
    bad(
      "another schema",
      "unsupported_schema",
      edited({}, (e) => (e.statement.schema = "wd.proof/2")),
    ),
    bad(
      "another Standard",
      "unsupported_standard",
      edited({}, (e) => (e.statement.standard = "v2")),
    ),
    bad(
      "unknown attacker field",
      "bad_fields",
      edited({}, (e) => (e.statement.attacker.prompt = "x")),
    ),
    bad(
      "unknown attacker route",
      "bad_fields",
      edited({}, (e) => (e.statement.attacker.route = "vpn")),
    ),
    bad(
      "attacker block missing a field",
      "bad_fields",
      edited({}, (e) => delete e.statement.attacker.retention),
    ),
    bad(
      "attacker stop reason that is not a stop word",
      "bad_fields",
      edited({}, (e) => (e.statement.attacker.chains[0].stop_reason = "I refuse: here is why")),
    ),
    bad(
      "more declined chains than not-tested lines naming the attacker model",
      "bad_fields",
      edited({}, (e) => (e.statement.attacker.declined_chains = 1)),
    ),
    bad(
      "a declined chain counted from a line that names the run's stop, not the model",
      "bad_fields",
      edited(
        {},
        (e) => {
          e.statement.catalogue.not_tested.push("c-01: the run stopped before the chain ran");
          e.statement.attacker.declined_chains = 1;
        },
        true,
      ),
    ),
    validEdit("a free chain the model made no call in is counted, though it ended done", (e) => {
      e.statement.catalogue.not_tested.push(MODEL_LINE("c-01", " made no call (done)"));
      e.statement.attacker.declined_chains = 1;
    }),
    validEdit("a free chain no executor recorded is counted, though it is in no end", (e) => {
      e.statement.attacker.chains.shift();
      e.statement.catalogue.not_tested.push(MODEL_LINE("c-01", ": no record of the chain"));
      e.statement.attacker.declined_chains = 1;
    }),
    bad(
      "unknown assurance",
      "bad_fields",
      edited({}, (e) => (e.statement.assurance = "certified")),
    ),
    bad(
      "missing human-latency field",
      "bad_fields",
      edited({}, (e) => delete e.statement.result.median_seen_to_signed_s),
    ),
    bad(
      "fractional number",
      "bad_fields",
      edited({}, (e) => (e.statement.result.median_to_see_s = 3120.5)),
    ),
    bad(
      "account id in the public statement",
      "identifier_leak",
      edited({}, (e) => (e.statement.subject.plan = "defend-123456789012"), true),
    ),
    bad(
      "account id as a count",
      "identifier_leak",
      edited({}, (e) => (e.statement.result.fields_redacted = 123456789012), true),
    ),
    bad(
      "short signature",
      "bad_signature_format",
      edited({}, (e) => (e.estate_sig = Buffer.alloc(63).toString("base64url"))),
    ),
    bad(
      "signature S above the group order",
      "bad_signature_format",
      edited({}, (e) => (e.estate_sig = Buffer.alloc(64, 0xff).toString("base64url"))),
    ),
    bad("signed by another key", "key_mismatch", JSON.stringify(resign(copy(fixtureEnvelope()), "other"))),
    bad(
      "small-order estate key (the identity point) with an (identity, 0) signature",
      "bad_signature_format",
      edited({}, (e) => {
        const identity = Buffer.alloc(32);
        identity[0] = 1;
        e.statement.subject.domain_key_sha256 = estateKeySha256(identity);
        e.estate_key = identity.toString("base64url");
        e.estate_sig = Buffer.concat([identity, Buffer.alloc(32)]).toString("base64url");
      }),
    ),
    bad(
      "headline counts fewer goals than the Merkle root holds",
      "inconsistent_result",
      edited({}, (e) => (e.statement.result.goals = 23), true),
    ),
    bad(
      "every chain opened, and the headline stops more than the leaves",
      "inconsistent_result",
      edited(
        { level: "shared", discloseChains: Array.from({ length: 24 }, (_, i) => i) },
        (e) => {
          e.statement.result.seen_and_stopped = 6;
          e.statement.result.seen_not_stopped = 1;
        },
        true,
      ),
    ),
    bad(
      "result edited after signing",
      "bad_signature",
      edited({}, (e) => (e.statement.result.reached = 1)),
    ),
    bad(
      "partial scope hidden",
      "inconsistent_scope",
      edited({}, (e) => (e.statement.scope.accounts_in_scope = 3), true),
    ),
    bad(
      "reach by class does not add up",
      "inconsistent_result",
      edited({}, (e) => (e.statement.result.reachable_not_exercised = 3), true),
    ),
    bad(
      "run index past the cycle",
      "inconsistent_cycle",
      edited({}, (e) => (e.statement.cycle.run_index = 3), true),
    ),
    bad(
      "previous run dropped",
      "inconsistent_cycle",
      edited({}, (e) => (e.statement.previous_runs_in_cycle = []), true),
    ),
    bad(
      "expiry before issue",
      "bad_validity",
      edited({}, (e) => (e.statement.validity.expires = "2026-09-01T00:00:00Z"), true),
    ),
    bad(
      "chains opened on a public statement",
      "disclosure_refused",
      edited({ level: "shared", discloseChains: [1] }, (e) => (e.statement.disclosure.level = "public"), true),
    ),
    bad(
      "disclosed chain edited",
      "merkle_mismatch",
      edited({ level: "shared", discloseChains: [4] }, (e) => (e.disclosed.chains[0].chain.goal_reached = true)),
    ),
    bad(
      "start opening with another start time",
      "commitment_mismatch",
      edited(
        { level: "sealed", discloseStarts: [1] },
        (e) => (e.disclosed.starts[0].value.start = "2026-10-20T00:00:00Z"),
      ),
    ),
    bad(
      "subject opening for another account",
      "subject_mismatch",
      edited({ level: "sealed", discloseSubject: true }, (e) => (e.disclosed.subject.hub_account = "210987654321")),
    ),
    bad("judged before issue", "not_yet_valid", base, "2026-10-01T00:00:00Z"),
    bad("judged after expiry", "expired", base, "2027-02-01T00:00:00Z"),
  ];
  return {
    format: "WDP1",
    schema: "wd.proof/1",
    v: 1,
    about:
      "Shared wd.proof/1 verifier vectors. Every verifier (product, stand-alone, website) gives each input, judged at the instant at, exactly the verdict expect. too_large is not listed: its input is any file over max_wdproof_bytes. Test keys are public: seed = SHA-256(seed_label) as UTF-8; no production key list may hold them.",
    reasons: [...WDP1_FAILURES],
    max_wdproof_bytes: MAX_WDPROOF_BYTES,
    test_keys: [TEST_KEY, OTHER_KEY].map((k) => ({
      name: k.name,
      alg: "Ed25519",
      public_key: k.publicKey,
      seed_label: k.seedLabel,
    })),
    vectors,
  };
}
