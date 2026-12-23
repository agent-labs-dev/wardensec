import { describe, expect, it } from "vitest";
import type { ChangeRecord, Finding } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { ABSENT_HASH } from "../../normalise/canonical.js";
import { copyFor } from "../../render/templates.js";
import { baseInput } from "../__fixtures__/estate.js";
import { accountRole, h32, orgRecords, roleRecord, updateTrustEvent } from "../__fixtures__/V-009.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V009 } from "./V-009.js";

const ROLE = roleRecord("app", [{ action: ["sts:AssumeRole"], aws: [accountRole("123456789012", "ci")] }]);
const LEAF = (i: number) => `material.AssumeRolePolicyDocument.Statement[0].Principal.AWS[${i}].h`;
const A = sha256Hex("principal-a");
const B = sha256Hex("principal-b");

function update(paths: ChangeRecord["changed_paths"] | null, callers = 1): Finding {
  const changes: ChangeRecord[] = paths === null ? [] : [{ eid: ROLE.eid, kind: "CHANGED", changed_paths: paths }];
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      baseInput({
        evidence: [...orgRecords(), ROLE],
        changes,
        // Each caller's calls are a group of their own (V-009 eventFindings).
        events: Array.from({ length: callers }, (_, i) =>
          updateTrustEvent({ resource_h: h32("arn:aws:iam::123456789012:role/app"), principal_h: h32(`caller-${i}`) }),
        ),
      }),
    ),
  );
  const out = runEngine([V009], ctx, "detect");
  expect(out.errors).toEqual([]);
  return out.findings.find((f) => f.facts.event === "UpdateAssumeRolePolicy") as Finding;
}

describe("V-009 says what a trust update changed, as an observation", () => {
  it("counts principal entries removed without calling the change a narrowing", () => {
    const f = update([
      { path: LEAF(0), from_hash: A, to_hash: B },
      { path: LEAF(1), from_hash: B, to_hash: ABSENT_HASH },
    ]);
    expect(f.facts).toMatchObject({ principals_added: 0, principals_removed: 1 });
    const what = copyFor(f).what ?? "";
    expect(what).toContain("0 principal entries added and 1 principal entry removed");
    expect(what).toContain("depends on each statement's effect, actions and conditions");
    expect(what).not.toMatch(/narrow(?:ed|ing)? the trust|added no one|back door/);
  });

  it("counts principal entries added, and never says what an addition means without the statement", () => {
    const f = update([{ path: LEAF(1), from_hash: ABSENT_HASH, to_hash: B }]);
    expect(f.facts).toMatchObject({ principals_added: 1, principals_removed: 0 });
    expect(copyFor(f).what).toContain("1 principal entry added and 0 principal entries removed");
  });

  it("says a change moved no principal entry without naming conditions as the cause", () => {
    const f = update([{ path: "material.AssumeRolePolicyDocument.Statement[0].Effect", from_hash: A, to_hash: B }]);
    expect(f.facts).toMatchObject({ principals_added: 0, principals_removed: 0 });
    const what = copyFor(f).what ?? "";
    expect(what).toContain("shows changes to it, with no principal entry added or removed");
    expect(what).not.toContain("conditions changed");
  });

  it("counts nothing when the role record changed but its trust document did not", () => {
    const f = update([{ path: "material.MaxSessionDuration", from_hash: A, to_hash: B }]);
    expect(f.facts.principals_added).toBeUndefined();
    expect(f.facts.principals_removed).toBeUndefined();
    const what = copyFor(f).what ?? "";
    expect(what).not.toMatch(/another part|no principal entry/);
    expect(what).toContain("says nothing about what changed");
  });

  // The words with no diff to read, for one caller or several: an observation of the call, never a claim of effect.
  const observational = (f: Finding) => {
    const copy = copyFor(f);
    const words = `${copy.label} ${copy.what ?? ""}`;
    expect(words).toContain("replaced this role's trust document");
    expect(words).toContain("says nothing about what changed");
    expect(words).not.toMatch(
      /who may assume the role changed|which principals can assume|hands? the role|quiet way to hand yourself|grants?/i,
    );
  };

  it("binds the run's one diff to a role only when one group of updates names it", () => {
    const two = update([{ path: LEAF(1), from_hash: ABSENT_HASH, to_hash: B }], 2);
    expect(two.facts.principals_added).toBeUndefined();
    expect(two.facts.principals_removed).toBeUndefined();
    observational(two);
  });

  it("without a diff of the role it claims neither, and the default words accuse nobody", () => {
    const f = update(null);
    expect(f.facts.principals_added).toBeUndefined();
    observational(f);
  });
});
