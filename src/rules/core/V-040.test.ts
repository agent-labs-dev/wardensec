import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { baseInput, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import {
  parameterRecord,
  plaintextEstate,
  secretRecord,
  staleEstate,
  V040_FIXTURES,
  v040Input,
} from "../__fixtures__/V-040.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { STALE_DAYS, TITLES, V040 } from "./V-040.js";

// V-040 Application token stores and plaintext recovery secrets: Secrets Manager and SSM Parameter Store metadata.
// State only: tokens issued after a revocation need a revocation list an AWS read does not hold.

function run(input: ReturnType<typeof v040Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V040], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-040 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V040)).toEqual([]);
    expect(RULES).toContain(V040);
    expect(RULES_INTRODUCED_HERE).toContain("V-040");
    expect(catalogMismatches(V040, catalogEntry(loadCatalog(), "V-040"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V040_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V040, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("plain-text parameters", () => {
  it("files a recovery phrase as critical and a password as high, each once, on its own record", () => {
    const { findings } = run(v040Input(plaintextEstate()));
    expect(checks(findings)).toEqual(["plaintext_recovery", "plaintext_secret"]);
    const rec = findings.find((f) => f.facts.check === "plaintext_recovery") as Finding;
    expect(rec.title).toBe(TITLES.PLAINTEXT_RECOVERY);
    expect(rec.severity.assigned).toBe("critical");
    expect(rec.evidence[0]?.fields).toEqual(["material.Type", "material.RecoveryNamed"]);
    expect(findings.find((f) => f.facts.check === "plaintext_secret")?.severity.assigned).toBe("high");
  });

  it("does not file an encrypted parameter, or a plain one whose name reads as nothing", () => {
    const { findings } = run(
      v040Input([
        parameterRecord("a", { type: "SecureString", recoveryNamed: true, changedDaysAgo: 1 }),
        parameterRecord("b", { type: "String", changedDaysAgo: 1 }),
      ]),
    );
    expect(findings).toEqual([]);
  });

  it("a plain recovery-named parameter is one finding, not also a token or a secret finding", () => {
    const { findings } = run(
      v040Input([parameterRecord("x", { type: "String", recoveryNamed: true, tokenNamed: true, changedDaysAgo: 900 })]),
    );
    expect(checks(findings)).toEqual(["plaintext_recovery"]);
  });
});

describe("tokens with no expiry", () => {
  it("files a token parameter with no expiration policy only once it has not changed for a year", () => {
    const at = (d: number | undefined, over = {}) =>
      run(v040Input([parameterRecord("t", { tokenNamed: true, changedDaysAgo: d, ...over })])).findings;
    expect(at(STALE_DAYS - 1)).toEqual([]);
    const f = at(STALE_DAYS);
    expect(checks(f)).toEqual(["token_no_expiry"]);
    expect(f[0]?.facts).toMatchObject({ age_days: STALE_DAYS, type: "SecureString" });
    // No date is no proof: silent. An expiration policy is the fix: silent.
    expect(at(undefined)).toEqual([]);
    expect(at(900, { expiration: true, tier: "Advanced" })).toEqual([]);
  });

  it("files a token secret that is not rotated and has not changed for a year; not a rotated, managed or replica one", () => {
    const f = (o: Parameters<typeof secretRecord>[1]) => run(v040Input([secretRecord("s", o)])).findings;
    expect(checks(f({ tokenNamed: true, changedDaysAgo: 400 }))).toEqual(["secret_token_unrotated"]);
    expect(f({ tokenNamed: true, changedDaysAgo: 100 })).toEqual([]);
    expect(f({ tokenNamed: true, rotation: true, changedDaysAgo: 400 })).toEqual([]);
    expect(f({ tokenNamed: true, serviceManaged: true, changedDaysAgo: 400 })).toEqual([]);
    expect(f({ tokenNamed: true, replica: true, changedDaysAgo: 400 })).toEqual([]);
    expect(f({ changedDaysAgo: 400 })).toEqual([]);
    expect(f({ tokenNamed: true })).toEqual([]);
  });
});

describe("coverage", () => {
  it("is UNOBSERVED, never clean, when both receipts are missing", () => {
    const { findings, skipped } = run(baseInput({ evidence: [...plaintextEstate(), ...staleEstate()] }));
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("a failed parameter receipt silences the parameter checks only; the secret check still files", () => {
    const input = baseInput({
      evidence: [...plaintextEstate(), ...staleEstate()],
      receipts: [
        ...healthyReceipts(),
        receipt("ssm-parameters", { status: "FAILED", reason: "AccessDenied" }),
        receipt("secretsmanager"),
      ],
    });
    const { findings } = run(input);
    expect(checks(findings.filter((f) => f.state !== "UNOBSERVED"))).toEqual(["secret_token_unrotated"]);
  });

  it("keeps a finding's fingerprint stable across runs and distinct per check and record", () => {
    const one = run(v040Input(plaintextEstate()));
    const two = run(v040Input(plaintextEstate()));
    expect(one.findings.map((f) => f.fingerprint)).toEqual(two.findings.map((f) => f.fingerprint));
    expect(new Set(one.findings.map((f) => f.fingerprint)).size).toBe(2);
  });
});
