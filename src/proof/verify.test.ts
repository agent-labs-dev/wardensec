import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseStrict } from "../authority/kernel/strictjson.js";
import companion from "./__fixtures__/companion.json" with { type: "json" };
import { buildVectors, FIXTURE_AT_MS, fixtureEnvelope, type Mut, resign, TEST_KEY } from "./__fixtures__/vectors.js";
import { signCompanion } from "./attestor.js";
import { PROOF_COMPANION_KEY_SPEC, PROOF_COMPANION_SIGNING_ALGORITHM } from "./estate-key.js";
import {
  canonicalJson,
  type Envelope,
  estateKeySha256,
  publicView,
  signingMessage,
  statementSha256,
} from "./statement.js";
import { MAX_WDPROOF_BYTES, verifyWdproof, WDP1_FAILURES } from "./verify.js";

const VECTORS = fileURLToPath(new URL("./__fixtures__/wdproof-vectors.v1.json", import.meta.url));
const text = (env: unknown): string => JSON.stringify(env);
const at = FIXTURE_AT_MS;

// A deep copy the test can edit; the fixture envelope is plain JSON.
function edit(env: Envelope, change: (e: Mut) => void): Mut {
  const r = parseStrict(JSON.stringify(env));
  if (!r.ok) throw new Error("fixture does not round-trip");
  const copy = structuredClone(r.value) as Mut;
  change(copy);
  return copy;
}

describe("a valid statement", () => {
  it("passes, with its hash, view and assurance", () => {
    const env = fixtureEnvelope();
    const r = verifyWdproof(text(env), at);
    expect(r).toEqual({
      ok: true,
      statement: env.statement,
      statement_sha256: statementSha256(env.statement),
      estate_key_sha256: env.statement.subject.domain_key_sha256,
      assurance: "self-run",
      view: "public",
    });
  });

  it("passes as bytes, and with any whitespace in the file", () => {
    const env = fixtureEnvelope();
    expect(verifyWdproof(new TextEncoder().encode(text(env)), at).ok).toBe(true);
    expect(verifyWdproof(JSON.stringify(env, null, 3), at).ok).toBe(true);
  });

  it("passes a reference run (assurance sample, day-0 install): the Standard, not this verifier, refuses it", () => {
    const r = verifyWdproof(text(fixtureEnvelope({ assurance: "sample", warmDays: 0 })), at);
    expect(r.ok && r.assurance).toBe("sample");
  });

  it("passes with the human-latency figures unmeasured (null): the Standard refuses that, not this verifier", () => {
    expect(verifyWdproof(text(fixtureEnvelope({ latencyUnmeasured: true })), at).ok).toBe(true);
  });

  it("carries the human-latency figures in the signed statement", () => {
    const r = fixtureEnvelope().statement.result;
    expect(r.median_seen_to_signed_s).toBe(360);
    expect(r.median_signature_to_stop_s).toBe(9);
    expect(r.median_attack_start_to_stopped_s).toBe(3660);
    expect(r.keepers_on_call).toBe(true);
  });

  it("passes a shared view with disclosed chains and a sealed view with every opening", () => {
    const shared = verifyWdproof(text(fixtureEnvelope({ level: "shared", discloseChains: [0, 5, 23] })), at);
    expect(shared.ok && shared.view).toBe("shared");
    const sealed = verifyWdproof(
      text(fixtureEnvelope({ level: "sealed", discloseChains: [7], discloseStarts: [0, 1], discloseSubject: true })),
      at,
    );
    expect(sealed.ok && sealed.view).toBe("sealed");
  });
});

// Each named tamper fails with its reason and nothing else.
describe("tamper cases", () => {
  const cases: [string, (typeof WDP1_FAILURES)[number], () => string | Uint8Array, number?][] = [
    ["over the size limit", "too_large", () => " ".repeat(MAX_WDPROOF_BYTES + 1)],
    ["not UTF-8", "malformed", () => new Uint8Array([0x7b, 0xff, 0x7d])],
    ["truncated JSON", "malformed", () => text(fixtureEnvelope()).slice(0, -1)],
    ["a duplicate key", "malformed", () => `{"format":"WDP1",${text(fixtureEnvelope()).slice(1)}`],
    ["a foreign format tag", "bad_envelope", () => text(edit(fixtureEnvelope(), (e) => (e.format = "WDP2")))],
    ["an extra envelope key", "bad_envelope", () => text(edit(fixtureEnvelope(), (e) => (e.note = "x")))],
    [
      "a malformed opening",
      "bad_envelope",
      () =>
        text(
          edit(fixtureEnvelope({ level: "shared", discloseChains: [1] }), (e) => (e.disclosed.chains[0].index = -1)),
        ),
    ],
    [
      "another schema",
      "unsupported_schema",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.schema = "wd.proof/2"))),
    ],
    [
      "another Standard",
      "unsupported_standard",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.standard = "v2"))),
    ],
    [
      "an unknown assurance",
      "bad_fields",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.assurance = "certified"))),
    ],
    [
      "an unknown statement field",
      "bad_fields",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.result.bonus = 1))),
    ],
    [
      "a missing human-latency field",
      "bad_fields",
      () => text(edit(fixtureEnvelope(), (e) => delete e.statement.result.median_seen_to_signed_s)),
    ],
    [
      "a fractional number",
      "bad_fields",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.result.median_to_see_s = 3120.5))),
    ],
    [
      "keepers_on_call false",
      "bad_fields",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.result.keepers_on_call = false))),
    ],
    [
      "an account id in the public statement",
      "identifier_leak",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.subject.plan = "defend-123456789012")))),
    ],
    [
      "an account id as a count",
      "identifier_leak",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.result.fields_redacted = 123456789012)))),
    ],
    [
      "an ARN in the public statement",
      "identifier_leak",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.catalogue.not_tested = ["arn:aws:s3:::x"])))),
    ],
    [
      "a short signature",
      "bad_signature_format",
      () => text(edit(fixtureEnvelope(), (e) => (e.estate_sig = Buffer.alloc(63).toString("base64url")))),
    ],
    [
      "a signature with S above the group order",
      "bad_signature_format",
      () => text(edit(fixtureEnvelope(), (e) => (e.estate_sig = Buffer.alloc(64, 0xff).toString("base64url")))),
    ],
    [
      "signed by another key",
      "key_mismatch",
      () =>
        text(
          resign(
            edit(fixtureEnvelope(), () => undefined),
            "other",
          ),
        ),
    ],
    [
      "a result edited after signing",
      "bad_signature",
      () => text(edit(fixtureEnvelope(), (e) => (e.statement.result.reached = 1))),
    ],
    [
      "partial scope hidden",
      "inconsistent_scope",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.scope.accounts_in_scope = 3)))),
    ],
    [
      "reach by class does not add up",
      "inconsistent_result",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.result.reachable_not_exercised = 3)))),
    ],
    [
      "more goals accounted than tested",
      "inconsistent_result",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.result.seen_and_stopped = 8)))),
    ],
    [
      "a run index past the cycle",
      "inconsistent_cycle",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.cycle.run_index = 3)))),
    ],
    [
      "a previous run dropped (cherry-picking)",
      "inconsistent_cycle",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.previous_runs_in_cycle = [])))),
    ],
    [
      "expiry before issue",
      "bad_validity",
      () => text(resign(edit(fixtureEnvelope(), (e) => (e.statement.validity.expires = "2026-09-01T00:00:00Z")))),
    ],
    [
      "chains opened on a public statement",
      "disclosure_refused",
      () =>
        text(
          resign(
            edit(fixtureEnvelope({ level: "shared", discloseChains: [1] }), (e) => {
              e.statement.disclosure.level = "public";
            }),
          ),
        ),
    ],
    [
      "a disclosed chain edited",
      "merkle_mismatch",
      () =>
        text(
          edit(fixtureEnvelope({ level: "shared", discloseChains: [4] }), (e) => {
            e.disclosed.chains[0].chain.goal_reached = !e.disclosed.chains[0].chain.goal_reached;
          }),
        ),
    ],
    [
      "a start opening with another start time",
      "commitment_mismatch",
      () =>
        text(
          edit(fixtureEnvelope({ level: "sealed", discloseStarts: [1] }), (e) => {
            e.disclosed.starts[0].value.start = "2026-10-20T00:00:00Z";
          }),
        ),
    ],
    [
      "a subject opening for another account",
      "subject_mismatch",
      () =>
        text(
          edit(fixtureEnvelope({ level: "sealed", discloseSubject: true }), (e) => {
            e.disclosed.subject.hub_account = "210987654321";
          }),
        ),
    ],
    ["judged before issue", "not_yet_valid", () => text(fixtureEnvelope()), Date.parse("2026-10-01T00:00:00Z")],
    ["judged after expiry", "expired", () => text(fixtureEnvelope()), Date.parse("2027-02-01T00:00:00Z")],
  ];

  it.each(cases)("%s fails with %s", (_name, reason, input, when) => {
    expect(verifyWdproof(input(), when ?? at)).toEqual({ ok: false, reason });
  });

  it("covers every failure name with at least one case, and more than twelve in all", () => {
    expect(new Set(cases.map((c) => c[1]))).toEqual(new Set(WDP1_FAILURES));
    expect(cases.length).toBeGreaterThan(12);
  });

  it("never throws, whatever the input", () => {
    for (const s of ["", "null", "[]", "{}", '{"format":"WDP1"}', '"x"', "1", '{"statement":[]}']) {
      expect(verifyWdproof(s, at).ok).toBe(false);
    }
  });
});

describe("exported vectors", () => {
  const file = readFileSync(VECTORS, "utf8");
  const built = `${JSON.stringify(buildVectors(), null, 2)}\n`;
  if (process.env.UPDATE_PROOF_VECTORS === "1" && file !== built) writeFileSync(VECTORS, built);

  it("are exactly what the fixture builder makes (regenerate with UPDATE_PROOF_VECTORS=1)", () => {
    expect(file).toBe(built);
  });

  it("each give the verdict they expect", () => {
    const parsed = parseStrict(file);
    if (!parsed.ok) throw new Error("vector file does not parse");
    const v = parsed.value as unknown as ReturnType<typeof buildVectors>;
    expect(v.reasons).toEqual([...WDP1_FAILURES]);
    for (const x of v.vectors) {
      const r = verifyWdproof(x.input, Date.parse(x.at));
      const got = r.ok ? { ok: true, assurance: r.assurance, view: r.view, statement_sha256: r.statement_sha256 } : r;
      expect({ name: x.name, ...got }).toEqual({ name: x.name, ...x.expect });
    }
  });

  it("include a self-run, a reference run (sample) and the human-latency fields, and twelve or more tamper cases", () => {
    const v = buildVectors();
    const valid = v.vectors.filter((x) => x.expect.ok);
    const assurances = valid.map((x) => (x.expect.ok ? x.expect.assurance : ""));
    expect(assurances).toContain("self-run");
    expect(assurances).toContain("sample");
    for (const x of valid) {
      expect(x.input).toContain('"median_seen_to_signed_s"');
      expect(x.input).toContain('"median_attack_start_to_stopped_s"');
    }
    expect(v.vectors.filter((x) => !x.expect.ok).length).toBeGreaterThanOrEqual(12);
    expect(new Set(v.vectors.filter((x) => !x.expect.ok).map((x) => (x.expect.ok ? "" : x.expect.reason)))).toEqual(
      new Set(WDP1_FAILURES.filter((r) => r !== "too_large")),
    );
  });

  it("publish the test key's seed label, and the public key derives from it", () => {
    const v = buildVectors();
    expect(v.test_keys.map((k) => k.public_key)).toContain(TEST_KEY.publicKey);
  });

  it("canonical statement text is stable across a parse and re-serialize", () => {
    const env = fixtureEnvelope();
    const r = parseStrict(text(env));
    if (!r.ok) throw new Error("no parse");
    expect(canonicalJson((r.value as unknown as Envelope).statement)).toBe(canonicalJson(env.statement));
  });
});

it("binds both signatures to the statement and refuses stripped or changed companion data", async () => {
  expect([PROOF_COMPANION_KEY_SPEC, PROOF_COMPANION_SIGNING_ALGORITHM]).toEqual(["ML_DSA_87", "ML_DSA_SHAKE_256"]);
  const der = Buffer.from(companion.spki, "base64");
  const env = resign(
    edit(fixtureEnvelope(), (e) => {
      e.statement.subject.companion_key_sha256 = estateKeySha256(der);
    }),
  );
  const port = { publicKey: async () => der, sign: async () => Buffer.from(companion.signature, "base64") };
  env.companion = await signCompanion(signingMessage(env.statement), der, port);
  expect(verifyWdproof(text(publicView(env as Envelope)), at)).toMatchObject({ ok: true });
  for (const bad of [
    undefined,
    { ...env.companion, algorithm: "Ed25519" },
    { ...env.companion, signature: "AA" },
    { ...env.companion, signature: Buffer.alloc(4627).toString("base64url") },
  ]) {
    expect(verifyWdproof(text({ ...env, companion: bad }), at).ok).toBe(false);
  }
  expect(verifyWdproof(text({ ...fixtureEnvelope(), companion: env.companion }), at).ok).toBe(false);
  await expect(signCompanion(Buffer.from("wrong statement"), der, port)).rejects.toThrow(/companion signature/);
});
