import { describe, expect, it } from "vitest";
import { EMBER_FIELDS as MATCH_FIELDS } from "../../embers/match.js";
import { EMBER_KINDS } from "../../model/config.js";
import { EMBER_FIELDS, EMBER_TOUCH_KINDS, type Finding, Suppression, sha256Hex } from "../../model/index.js";
import { CLASS_ACCEPTANCE_REFUSED, classAcceptable } from "../../policy/bind.js";
import { ACCOUNT, baseInput, healthyReceipts, NOW, REGION, receipt } from "../__fixtures__/estate.js";
import { expectBurstBounded, expectRepeatFiledNew } from "../__fixtures__/repeat.js";
import {
  alteredEstate,
  EMBER_KEY_ID,
  EMBER_PARAM_ARN,
  EMBER_ROLE_ARN,
  EMBER_SECRET_ARN,
  emberEvent,
  INTRUDER_H,
  INTRUDER_KEY_H,
  KEY_EMBER,
  KMS_EMBER,
  ownReadsEstate,
  ROLE_EMBER,
  SECRET_EMBER,
  SELF_ROLE_H,
  SLR_SESSION_H,
  selfRun,
  stateEstate,
  usedEstate,
  V045_FIXTURES,
} from "../__fixtures__/V-045.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { ORDER_ELIGIBLE_CHECKS } from "../clauses/V-045.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CODES, METADATA_ACTIONS, NO_CLASS_ACCEPTANCE, TITLES, V045 } from "./V-045.js";

// V-045: a decoy touched. Every check, the only exclusions (by action list, role and source identity together, never by
// session name), neutralisation caught, use by Warden's own role still critical, the key sweep's gaps declared, and
// no identifier anywhere in what the rule emits.

function run(input: Partial<Input> = {}) {
  // A wired run: the ember match set was built from the signed set (an empty view unless the test gives one).
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(baseInput({ run: selfRun(), embers: { key_coverage: [], state: [] }, ...input })),
  );
  const out = runEngine([V045], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function checks(findings: readonly Finding[]): string[] {
  return findings.map((f) => String(f.facts.check)).sort();
}

const IDENTIFIERS = [EMBER_KEY_ID, EMBER_ROLE_ARN, EMBER_SECRET_ARN, EMBER_PARAM_ARN, "ops-legacy-admin", "db-root"];

describe("V-045 contract", () => {
  it("satisfies the rule contract, is registered and matches its catalog row", () => {
    expect(ruleContractViolations(V045)).toEqual([]);
    expect(RULES).toContain(V045);
    // V-045 was the newest rule until V-043 replaced the list's contents, as rules/index.ts asks.
    expect(RULES_INTRODUCED_HERE).not.toContain("V-045");
    const catalog = loadCatalog();
    expect(catalogMismatches(V045, catalogEntry(catalog, "V-045"))).toEqual([]);
  });

  it("every fixture file passes", () => {
    for (const { path } of V045_FIXTURES) {
      const result = runFixture(V045, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
    }
  });

  it("holds the event record's vocabulary equal to the registry's and the matcher's", () => {
    expect([...EMBER_TOUCH_KINDS]).toEqual([...EMBER_KINDS]);
    expect(MATCH_FIELDS).toBe(EMBER_FIELDS);
  });

  it("no console class may accept any check, and a suppression lasts at most 24 hours", () => {
    expect([...(CLASS_ACCEPTANCE_REFUSED["V-045"] ?? [])].sort()).toEqual([...NO_CLASS_ACCEPTANCE].sort());
    for (const check of NO_CLASS_ACCEPTANCE)
      expect(classAcceptable({ rule_id: "V-045", facts: { check } })).toBe(false);
    const base = {
      id: "K-7",
      fingerprint: sha256Hex("f"),
      ahash_at_suppression: sha256Hex("a"),
      reason: "accepted_risk",
      note: "drill",
      owner: "keeper",
      created: "2026-09-08T00:00:00Z",
      max_severity: "high",
    } as const;
    expect(Suppression.safeParse({ ...base, rule_id: "V-045", expires: "2026-09-09T00:00:00Z" }).success).toBe(true);
    expect(Suppression.safeParse({ ...base, rule_id: "V-045", expires: "2026-09-09T00:00:01Z" }).success).toBe(false);
    expect(Suppression.safeParse({ ...base, rule_id: "V-044", expires: "2026-09-20T00:00:00Z" }).success).toBe(true);
  });

  it("only the use and assume checks are order-eligible", () => {
    expect([...ORDER_ELIGIBLE_CHECKS].sort()).toEqual([CODES.key_used, CODES.kms_used, CODES.role_assumed].sort());
    const { findings } = run(usedEstate());
    for (const f of findings) {
      expect(f.facts.order_eligible, String(f.facts.check)).toBe(
        ORDER_ELIGIBLE_CHECKS.includes(f.facts.check as never),
      );
    }
  });
});

describe("V-045 without the ember match set (proof or silence)", () => {
  it("a run with no match set holds every check UNOBSERVED and reports none observed-clean", () => {
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ run: selfRun() })));
    expect(ctx.embers).toBeUndefined();
    const out = runEngine([V045], ctx, "detect");
    expect(out.errors).toEqual([]);
    expect(out.findings).toEqual([]);
    const declared = (V045.checks ?? []).map((c) => c.id).sort();
    const lines = out.needs.filter((n) => n.rule_id === V045.id);
    expect(lines.map((n) => n.check).sort()).toEqual(declared);
    for (const n of lines) expect(n.met, String(n.check)).toBe(false);
    expect(out.skipped.map((s) => s.check).sort()).toEqual(declared);
    expect(new Set(out.unobserved.filter((u) => u.rule_id === V045.id).map((u) => u.check))).toEqual(new Set(declared));
    expect(out.evaluated).not.toContain(V045.id);
  });

  it("the same run with the match set wired evaluates the checks", () => {
    const out = run({});
    expect(out.evaluated).toContain(V045.id);
    expect(out.skipped.filter((s) => s.rule_id === V045.id)).toEqual([]);
  });
});

describe("V-045 use", () => {
  it("each call with a decoy key, success or denied, is its own critical finding on the caller", () => {
    const { findings } = run(usedEstate());
    expect([...new Set(checks(findings))]).toEqual(
      [CODES.key_used, CODES.parameter_read, CODES.role_assumed, CODES.secret_read].sort(),
    );
    const keys = findings.filter((f) => f.facts.check === CODES.key_used);
    expect(keys).toHaveLength(2);
    for (const key of keys) {
      expect(key).toMatchObject({
        title: TITLES.EMBER_KEY_USED,
        severity: { assigned: "critical" },
        facts: { ember_h: KEY_EMBER, ember_kind: "access_key", principal_h: INTRUDER_H, events: 1, per_call: true },
      });
      expect(key.evidence).toHaveLength(1);
      expect(V045.fingerprint(key)).toBe(key.fingerprint);
    }
    expect(keys.map((k) => k.facts.denied).sort()).toEqual([0, 1]);
  });

  it("records practice and excepted reads without giving either the real touch's fingerprint", () => {
    const events = usedEstate().events ?? [];
    const read = events.find((e) => e.event_name === "GetSecretValue");
    const assume = events.find((e) => e.event_name === "AssumeRole");
    if (!read || !assume) throw new Error("missing decoy fixtures");
    const plain = run({ events }).findings;
    const controlled = run({
      events,
      embers: {
        key_coverage: [],
        state: [],
        touch_decisions: {
          [read.tid]: { [`${SECRET_EMBER}:target`]: { label: "excepted", decision: sha256Hex("read") } },
          [assume.tid]: { [`${ROLE_EMBER}:target`]: { label: "drill", decision: sha256Hex("practice") } },
        },
      },
    }).findings;
    for (const [label, check] of [
      ["excepted", CODES.secret_read],
      ["drill", CODES.role_assumed],
    ]) {
      const f = controlled.find((f) => f.facts.check === check);
      expect(f).toMatchObject({ severity: { assigned: "info" }, facts: { ember_label: label, order_eligible: false } });
      if (!f) throw new Error("missing labelled touch");
      expect(f.fingerprint).not.toBe(plain.find((p) => p.facts.check === check)?.fingerprint);
      expect(V045.fingerprint(f)).toBe(f.fingerprint);
    }
    expect(controlled.filter((f) => f.facts.check === CODES.key_used)).toHaveLength(2);
    expect(
      controlled.filter((f) => f.facts.check === CODES.key_used).every((f) => f.severity.assigned === "critical"),
    ).toBe(true);
  });

  it("a burst of calls with a decoy key is ten findings and one gathering the rest; a look at its metadata is one", () => {
    const touch = [{ kind: "access_key" as const, h: KEY_EMBER, field: "caller_key" as const, via: "caller" as const }];
    const at = (n: number) => new Date(Date.parse(NOW) - (1000 - n) * 1000).toISOString();
    const calls = Array.from({ length: 1000 }, (_, n) =>
      emberEvent({ principal_h: INTRUDER_H, access_key_h: INTRUDER_KEY_H, name: "ListBuckets", time: at(n) }, touch),
    );
    expectBurstBounded((events) => run({ events }).findings.filter((f) => f.facts.check === CODES.key_used), calls);
    for (const f of run({ events: calls }).findings) expect(V045.fingerprint(f)).toBe(f.fingerprint);
  });

  it("a decoy touched again by the same caller while the first is held is a new finding citing only that call", () => {
    const touch = [{ kind: "access_key" as const, h: KEY_EMBER, field: "caller_key" as const, via: "caller" as const }];
    const at = (minutes: number) => new Date(Date.parse(NOW) - minutes * 60_000).toISOString();
    const use = (minutes: number, over: Partial<Parameters<typeof emberEvent>[0]> = {}) =>
      emberEvent(
        { principal_h: INTRUDER_H, access_key_h: INTRUDER_KEY_H, name: "ListBuckets", time: at(minutes), ...over },
        touch,
      );
    expectRepeatFiledNew(
      (events) => run({ events }).findings.filter((f) => f.facts.check === CODES.key_used),
      use(50),
      use(10),
      NOW,
    );
    // A deployment identity's repeats stay one finding.
    const deployer = run({ events: [use(50, { is_deployer: true }), use(10, { is_deployer: true })] }).findings;
    expect(deployer.map((f) => [f.facts.events, f.facts.per_call])).toEqual([[2, undefined]]);
  });

  it("an outside caller assuming a decoy role is critical and external", () => {
    const f = run(usedEstate()).findings.find((x) => x.facts.check === CODES.role_assumed) as Finding;
    expect(f).toMatchObject({ severity: { assigned: "critical" }, exposure: { external_principal: true } });
    expect(f.facts).toMatchObject({ ember_h: ROLE_EMBER, in_org: false });
  });

  it("a value read by Warden's own read role is still critical", () => {
    const f = run(usedEstate()).findings.find((x) => x.facts.check === CODES.secret_read) as Finding;
    expect(f).toMatchObject({ severity: { assigned: "critical" }, facts: { by_self: true, ember_h: SECRET_EMBER } });
  });

  it("a deployer identity has no exemption", () => {
    const events = [
      emberEvent({ principal_h: INTRUDER_H, access_key_h: INTRUDER_KEY_H, is_deployer: true, name: "ListBuckets" }, [
        { kind: "access_key", h: KEY_EMBER, field: "caller_key", via: "caller" },
      ]),
    ];
    expect(checks(run({ events }).findings)).toEqual([CODES.key_used]);
  });

  it("a sign family call on a decoy KMS key is EMBER_KMS_USED", () => {
    const kms = emberEvent({ principal_h: INTRUDER_H, name: "Decrypt", source: "kms.amazonaws.com" }, [
      { kind: "kms_key", h: KMS_EMBER, field: "kms_key_id", via: "target" },
    ]);
    expect(checks(run({ events: [kms] }).findings)).toEqual([CODES.kms_used]);
  });

  it("the events collector failed: nothing is emitted and the event checks are unobserved", () => {
    const out = run({
      ...usedEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toEqual([]);
    expect(out.unobserved.some((u) => u.check === CODES.key_used)).toBe(true);
  });
});

describe("V-045 calls on a decoy", () => {
  it("a delete is EMBER_ALTERED (critical); a lookup is EMBER_INSPECTED (high), whoever claims the run identity", () => {
    const { findings } = run(alteredEstate());
    expect(checks(findings)).toEqual([CODES.altered, CODES.inspected, CODES.inspected].sort());
    expect(findings.find((f) => f.facts.check === CODES.altered)?.severity.assigned).toBe("critical");
    for (const f of findings.filter((x) => x.facts.check === CODES.inspected)) expect(f.severity.assigned).toBe("high");
  });

  it("the only exclusions: the exact metadata list by our own role with the run identity, or a service-linked role", () => {
    expect(run(ownReadsEstate()).findings).toEqual([]);
    expect(METADATA_ACTIONS.size).toBe(11);
    // Our own role without the run's source identity is not excluded; nor is the run identity on another role.
    const noIdentity = emberEvent(
      { principal_h: INTRUDER_H, type: "AssumedRole", session_issuer_h: SELF_ROLE_H, name: "GetRole", read_only: true },
      [{ kind: "role", h: ROLE_EMBER, field: "role_name", via: "target" }],
    );
    expect(checks(run({ events: [noIdentity] }).findings)).toEqual([CODES.inspected]);
    // A call outside the list by our own role with the run identity is not excluded.
    const offList = emberEvent(
      {
        principal_h: INTRUDER_H,
        type: "AssumedRole",
        session_issuer_h: SELF_ROLE_H,
        name: "GetRolePolicy",
        read_only: true,
      },
      [{ kind: "role", h: ROLE_EMBER, field: "role_name", via: "target" }],
      { wd_run: true },
    );
    expect(checks(run({ events: [offList] }).findings)).toEqual([CODES.inspected]);
    // A service-linked role reading a value is a read.
    const slrRead = emberEvent(
      {
        principal_h: SLR_SESSION_H,
        type: "AssumedRole",
        name: "GetSecretValue",
        source: "secretsmanager.amazonaws.com",
      },
      [{ kind: "secret", h: SECRET_EMBER, field: "secret_id", via: "target" }],
      { slr: true },
    );
    expect(checks(run({ events: [slrRead] }).findings)).toEqual([CODES.secret_read]);
  });
});

describe("V-045 state", () => {
  it("an ember made inactive is EMBER_STATE (high) and a moved last use EMBER_LAST_USED_CHANGED (critical)", () => {
    const { findings } = run(stateEstate());
    expect(checks(findings)).toEqual([CODES.last_used, CODES.state].sort());
    const state = findings.find((f) => f.facts.check === CODES.state) as Finding;
    expect(state).toMatchObject({ severity: { assigned: "high" }, facts: { inactive: true, missing: false } });
    expect(state.evidence).toHaveLength(1);
    expect(V045.fingerprint(state)).toBe(state.fingerprint);
  });

  it("an ember found nowhere is judged at the hub account when the run holds the listing it cites", () => {
    const base = stateEstate();
    const record = base.evidence?.[0];
    if (record === undefined) throw new Error("fixture");
    const { findings } = run({
      evidence: [record],
      embers: { key_coverage: [], state: [{ kind: "secret", h: SECRET_EMBER, eid: record.eid, found: false }] },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      account: ACCOUNT,
      resources: [],
      facts: { check: CODES.state, missing: true },
    });
  });
});

describe("V-045 key sweep gaps", () => {
  it("an ember key over the cap or unread leaves EMBER_KEY_USED unobserved at its account-region", () => {
    const out = run({
      ...usedEstate(),
      embers: {
        key_coverage: [
          { account: ACCOUNT, region: REGION, keys: [{ h: KEY_EMBER, state: "unobserved", reason: "over_cap" }] },
          {
            account: ACCOUNT,
            region: "us-west-2",
            keys: [
              { h: KEY_EMBER, state: "unobserved", reason: "unread", stop: "Throttled" },
              { h: ROLE_EMBER, state: "observed" },
            ],
          },
        ],
        state: [],
      },
    });
    const gaps = out.unobserved.filter((u) => u.rule_id === "V-045");
    expect(gaps).toEqual([
      expect.objectContaining({
        check: CODES.key_used,
        need: "ev:ember_probe",
        scope: { account: ACCOUNT, region: REGION },
        reason: "BudgetExhausted",
      }),
      expect.objectContaining({ scope: { account: ACCOUNT, region: "us-west-2" }, reason: "Throttled" }),
    ]);
    // A use the trail did show still fires: a gap never hides a finding.
    expect(checks(out.findings)).toContain(CODES.key_used);
  });

  it("a fully observed sweep declares nothing", () => {
    const out = run({
      embers: {
        key_coverage: [{ account: ACCOUNT, region: REGION, keys: [{ h: KEY_EMBER, state: "observed" }] }],
        state: [],
      },
    });
    expect(out.unobserved.filter((u) => u.rule_id === "V-045")).toEqual([]);
  });
});

describe("V-045 never names an ember", () => {
  it("no finding carries an identifier, only registry hashes", () => {
    const all = [usedEstate(), alteredEstate(), stateEstate()].flatMap((e) => run(e).findings);
    expect(all.length).toBeGreaterThan(0);
    const text = JSON.stringify(all);
    for (const id of IDENTIFIERS) expect(text).not.toContain(id);
    expect(NOW).toBeDefined();
  });
});
