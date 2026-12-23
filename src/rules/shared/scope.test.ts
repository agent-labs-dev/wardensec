import { describe, expect, it } from "vitest";
import { z } from "zod";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { ACCOUNT, OTHER_ACCOUNT } from "../__fixtures__/estate.js";
import { h } from "../__fixtures__/V-010.js";
import { ConditionEntry } from "../conditions.js";
import { scopesService } from "./scope.js";

describe("service source restrictions", () => {
  const context = "kms:EncryptionContext:aws:cloudtrail:arn";
  const pattern = `arn:aws:cloudtrail:*:${ACCOUNT}:trail/*`;
  function condition(key: string, value: string | string[], op = "StringLike") {
    const Condition = { [op]: { [key]: value } };
    const Statement = { Effect: "Allow", Action: "kms:GenerateDataKey*", Resource: "*", Condition };
    const parsed = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h);
    expect(parsed?.dropped).toEqual([]);
    const statements = z.array(z.object({ Condition: z.array(ConditionEntry) })).parse(parsed?.policy.Statement);
    const entry = statements[0]?.Condition[0];
    if (!entry) throw new Error("condition expected");
    return entry;
  }

  it("binds the exact trail wildcard only for CloudTrail on its own account's key", () => {
    const trail = condition(context, pattern);
    expect(scopesService(trail, ACCOUNT, true, true)).toBe(true);
    expect(scopesService(trail, OTHER_ACCOUNT, true, true)).toBe(false);
    expect(scopesService(trail, ACCOUNT, true)).toBe(false);
    expect(scopesService(trail, ACCOUNT, false, true)).toBe(false);
    expect(JSON.stringify(trail)).not.toContain(pattern);
    for (const other of ["*", pattern.replace("trail/*", "*"), pattern.replace(ACCOUNT, OTHER_ACCOUNT)]) {
      expect(scopesService(condition(context, [pattern, other]), ACCOUNT, true, true)).toBe(false);
    }
  });

  it("keeps ARN matching separate from StringLike for wildcard sources", () => {
    for (const key of ["aws:SourceArn", "kms:EncryptionContext:aws:logs:arn"]) {
      expect(scopesService(condition(key, pattern), ACCOUNT, true, true)).toBe(false);
      expect(scopesService(condition(key, pattern, "ArnLike"), ACCOUNT, true, true)).toBe(true);
    }
    for (const op of ["StringLikeIfExists", "StringNotLike", "ForAllValues:StringLike"]) {
      expect(scopesService(condition(context, pattern, op), ACCOUNT, true, true)).toBe(false);
    }
  });
});
