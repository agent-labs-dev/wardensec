import { describe, expect, it } from "vitest";
import { type ConditionEntry, restrictingCondition, summariseConditions } from "./conditions.js";

const c = (op: string, key: string, ...values: ConditionEntry["values"]): ConditionEntry => ({ op, key, values });

describe("restrictingCondition", () => {
  it.each(["aws:MultiFactorAuthPresent", "aws:ViaAWSService", "aws:PrincipalIsAWSService"])(
    "%s restricts only when it asks for true",
    (key) => {
      for (const yes of [true, "true"]) expect(restrictingCondition(c("Bool", key, yes)), String(yes)).toBe(true);
      for (const no of [false, "false"]) expect(restrictingCondition(c("Bool", key, no)), String(no)).toBe(false);
      expect(restrictingCondition(c("Bool", key, true, false))).toBe(false);
      expect(restrictingCondition(c("Bool", key))).toBe(false);
      expect(restrictingCondition(c("BoolIfExists", key, true))).toBe(false);
      expect(restrictingCondition(c("Bool", key.toUpperCase(), false))).toBe(false);
    },
  );

  it("reads any other restrictive key by its operator and its values", () => {
    expect(restrictingCondition(c("StringEquals", "aws:PrincipalOrgID", "h1"))).toBe(true);
    expect(restrictingCondition(c("NumericLessThan", "aws:MultiFactorAuthAge", 900))).toBe(true);
    expect(restrictingCondition(c("StringLike", "aws:PrincipalOrgID", "wild:h1"))).toBe(false);
    expect(restrictingCondition(c("StringNotEquals", "aws:PrincipalOrgID", "h1"))).toBe(false);
    expect(restrictingCondition(c("Bool", "aws:SecureTransport", true))).toBe(false);
  });
});

it("counts a condition that asks for no MFA as vacuous", () => {
  const raw = [c("Bool", "aws:MultiFactorAuthPresent", "false"), c("IpAddress", "aws:SourceIp", "h1")];
  expect(summariseConditions(raw)).toEqual({ total: 2, restricting: 1, vacuous: 1 });
});
