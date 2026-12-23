import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { baseInput, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import {
  hardenedEstate,
  looseEstate,
  openEstate,
  type PoolOpts,
  poolRecord,
  V020_FIXTURES,
  v020Input,
} from "../__fixtures__/V-020.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V020 } from "./V-020.js";

// V-020 Cognito posture and abuse, the state half: user pools and a summary of their app clients from the cognito
// collector. The event half is V-020a.

function run(input: ReturnType<typeof v020Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V020], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const one = (...evidence: EvidenceRecord[]) => run(v020Input(evidence)).findings;
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();
const pool = (o: PoolOpts) => one(poolRecord("p", o));

describe("V-020 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V020)).toEqual([]);
    expect(RULES).toContain(V020);
    expect(RULES_INTRODUCED_HERE).toContain("V-020");
    expect(catalogMismatches(V020, catalogEntry(loadCatalog(), "V-020"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V020_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V020, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("the pool checks", () => {
  it("files an open pool with nothing verified, HIGH with no second factor and MEDIUM with one", () => {
    const bare = pool({ selfSignup: true, verified: 0, mfa: "OFF" });
    expect(bare.find((f) => f.facts.check === "signup_open")?.severity.floor).toBe("high");
    const withMfa = pool({ selfSignup: true, verified: 0, mfa: "ON" });
    expect(checks(withMfa)).toEqual(["signup_open"]);
    expect(withMfa[0]?.severity.floor).toBe("medium");
    expect(withMfa[0]?.exposure.internet).toBe(true);
    expect(withMfa[0]?.title).toBe(TITLES.signup_open);
  });

  it("does not file sign-up when something verifies the user, or when sign-up is admin-only", () => {
    expect(pool({ selfSignup: true, verified: 1 })).toEqual([]);
    expect(pool({ selfSignup: false, verified: 0 })).toEqual([]);
  });

  it("files a missing second factor, MEDIUM on an open pool and LOW on an admin-only one; OPTIONAL and ON are fine", () => {
    expect(pool({ mfa: "OFF", selfSignup: true })[0]?.severity.floor).toBe("medium");
    const admin = pool({ mfa: "OFF", selfSignup: false });
    expect(checks(admin)).toEqual(["mfa_off"]);
    expect(admin[0]?.severity.floor).toBe("low");
    expect(pool({ mfa: "OPTIONAL" })).toEqual([]);
    expect(pool({ mfa: "ON" })).toEqual([]);
  });

  it("files a minimum password length under eight, and not eight", () => {
    expect(pool({ minLength: 7 })[0]?.facts).toMatchObject({ check: "password_weak", min_length: 7 });
    expect(pool({ minLength: 8 })).toEqual([]);
  });

  it("is silent about a setting the collector did not read", () => {
    const bare: EvidenceRecord = { ...poolRecord("p"), material: {} };
    expect(one(bare)).toEqual([]);
  });
});

describe("declared pools", () => {
  it("matches only the named pool and grants, retaining MFA and abuse checks", () => {
    const record = poolRecord("customers", {
      selfSignup: true,
      verified: 0,
      mfa: "OFF",
      clients: [{ passwordFlow: true }],
    });
    const policy = {
      policy: {
        cognito: { pools: { "us-east-1_customers": { self_signup: true, auth_flows: ["ALLOW_USER_PASSWORD_AUTH"] } } },
      },
    };
    const observed = (grant: string) => ({
      ...record,
      material: {
        ...record.material,
        clients: [{ passwordFlow: true, passwordFlows: [grant], preventUserExistenceErrors: "ENABLED" }],
      },
    });
    const evaluate = (r: EvidenceRecord) => checks(run(v020Input([r], { policy })).findings);
    expect(evaluate(observed("ALLOW_USER_PASSWORD_AUTH"))).toEqual(["mfa_off"]);
    expect(evaluate(observed("ALLOW_ADMIN_USER_PASSWORD_AUTH"))).toEqual(["client_password_flow", "mfa_off"]);
    expect(evaluate(record)).toEqual(["client_password_flow", "mfa_off"]);
    expect(evaluate(poolRecord("other", { selfSignup: true, verified: 0 }))).toEqual(["signup_open"]);
  });
});

describe("the client checks", () => {
  it("counts the clients that send the password, and how many of them are public", () => {
    const f = pool({ clients: [{ passwordFlow: true }, { passwordFlow: true, secret: true }, {}] });
    expect(f.map((x) => x.facts)).toEqual([
      expect.objectContaining({ check: "client_password_flow", clients: 2, public_clients: 1 }),
    ]);
  });

  it("counts the clients that do not hide which users exist: LEGACY and UNSET, not ENABLED", () => {
    const f = pool({ clients: [{ existenceErrors: "LEGACY" }, { existenceErrors: "UNSET" }, {}] });
    expect(f.map((x) => x.facts)).toEqual([expect.objectContaining({ check: "client_enumeration", clients: 2 })]);
  });

  it("files nothing from clients that were not all read, and nothing for a pool with no clients", () => {
    expect(pool({ clientsRead: false })).toEqual([]);
    expect(pool({ clients: [] })).toEqual([]);
  });

  it("files a pool's clients alongside its own settings, one finding each", () => {
    expect(checks(one(...looseEstate()))).toEqual(["client_enumeration", "client_password_flow", "password_weak"]);
  });
});

describe("the estates", () => {
  it("files the open estate and none of the hardened one", () => {
    expect(checks(one(...openEstate()))).toEqual(["mfa_off", "signup_open"]);
    expect(one(...hardenedEstate())).toEqual([]);
  });

  it("cites the setting it judged and no name", () => {
    const [f] = pool({ minLength: 6 });
    expect(f?.evidence[0]?.fields).toEqual(["material.passwordMinLength"]);
    expect(JSON.stringify(f)).not.toContain("web-users");
  });
});

describe("coverage", () => {
  it("is UNOBSERVED, never clean, when the Cognito receipt is missing or failed", () => {
    const missing = run(baseInput({ evidence: openEstate() }));
    expect(missing.findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(missing.skipped).not.toEqual([]);
    const failed = run(
      baseInput({
        evidence: openEstate(),
        receipts: [...healthyReceipts(), receipt("cognito", { status: "FAILED", reason: "AccessDenied" })],
      }),
    );
    expect(failed.findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("keeps a finding's fingerprint when the setting's value moves, and moves it with the pool", () => {
    const a = one(poolRecord("p", { minLength: 6 }));
    const b = one(poolRecord("p", { minLength: 4 }));
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(one(poolRecord("q", { minLength: 6 }))[0]?.fingerprint).not.toBe(a[0]?.fingerprint);
  });
});
