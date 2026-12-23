import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt, resetCounters } from "../__fixtures__/estate.js";
import {
  ADMIN_POLICY,
  adminEstate,
  assignment,
  instanceRecord,
  permissionSet,
  READ_POLICY,
  sessionEstate,
  V028_FIXTURES,
  v028Input,
} from "../__fixtures__/V-028.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { LONG_SESSION_SECONDS, TITLES, V028 } from "./V-028.js";

// V-028 Identity Center principals and assignments: the permission sets, their policies and the account assignments of
// the Identity Center collector.

function run(input: ReturnType<typeof v028Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V028], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-028 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V028)).toEqual([]);
    expect(RULES).toContain(V028);
    expect(RULES_INTRODUCED_HERE).toContain("V-028");
    expect(catalogMismatches(V028, catalogEntry(loadCatalog(), "V-028"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V028_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V028, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("the assignment checks", () => {
  it("knows AdministratorAccess in every partition", () => {
    for (const partition of ["aws-us-gov", "aws-cn"]) {
      const { findings } = run(
        v028Input([
          instanceRecord(OTHER_ACCOUNT),
          ...permissionSet("admin", { managed: [`arn:${partition}:iam::aws:policy/AdministratorAccess`] }),
          assignment("admin", "USER", "u"),
        ]),
      );
      expect(checks(findings), partition).toEqual(["admin_to_user"]);
    }
    const lookalike = run(
      v028Input([
        instanceRecord(OTHER_ACCOUNT),
        ...permissionSet("admin", { managed: ["arn:aws:iam::123456789012:policy/AdministratorAccess"] }),
        assignment("admin", "USER", "u"),
      ]),
    );
    expect(checks(lookalike.findings)).toEqual([]);
  });

  it("files an administrator set held by a person, citing the assignment and the policy page that proved it", () => {
    const { findings } = run(
      v028Input([
        instanceRecord(OTHER_ACCOUNT),
        ...permissionSet("admin", { managed: [ADMIN_POLICY] }),
        assignment("admin", "USER", "u"),
      ]),
    );
    expect(checks(findings)).toEqual(["admin_to_user"]);
    const f = findings[0] as Finding;
    expect(f.title).toBe(TITLES.ADMIN_TO_USER);
    expect(f.severity.assigned).toBe("high");
    expect(f.evidence).toHaveLength(2);
    expect(f.evidence.map((e) => e.ref)).toContain(f.evidence[0]?.ref);
  });

  it("an inline policy that allows everything is administrator without the managed policy", () => {
    const { findings } = run(
      v028Input([
        instanceRecord(OTHER_ACCOUNT),
        ...permissionSet("custom", { inlineAdmin: true }),
        assignment("custom", "USER", "u"),
      ]),
    );
    expect(checks(findings)).toEqual(["admin_to_user"]);
  });

  it("a group holding administrator is not a person, but is a finding in the management account", () => {
    const member = run(
      v028Input([
        instanceRecord(ACCOUNT),
        ...permissionSet("admin", { managed: [ADMIN_POLICY] }),
        assignment("admin", "GROUP", "g", OTHER_ACCOUNT),
      ]),
    );
    expect(member.findings).toEqual([]);
    const mgmt = run(
      v028Input([
        instanceRecord(ACCOUNT),
        ...permissionSet("admin", { managed: [ADMIN_POLICY] }),
        assignment("admin", "GROUP", "g"),
      ]),
    );
    expect(checks(mgmt.findings)).toEqual(["admin_in_management"]);
    expect(mgmt.findings[0]?.facts).toMatchObject({ principal_type: "GROUP" });
  });

  it("files nothing for scoped sets, whoever holds them and wherever", () => {
    const { findings } = run(
      v028Input([
        instanceRecord(ACCOUNT),
        ...permissionSet("read", { managed: [READ_POLICY] }),
        assignment("read", "USER", "u"),
        assignment("read", "GROUP", "g", OTHER_ACCOUNT),
      ]),
    );
    expect(findings).toEqual([]);
  });

  it("is silent about a set whose policies were not read, and about an assignment to a set it does not hold", () => {
    const { findings } = run(
      v028Input([
        instanceRecord(ACCOUNT),
        ...permissionSet("unread", {}, false),
        assignment("unread", "USER", "u"),
        assignment("elsewhere", "USER", "u"),
      ]),
    );
    expect(findings).toEqual([]);
  });

  it("does not read the management account from an instance it has not seen", () => {
    const { findings } = run(
      v028Input([...permissionSet("admin", { managed: [ADMIN_POLICY] }), assignment("admin", "GROUP", "g")]),
    );
    expect(findings).toEqual([]);
  });
});

describe("the session check", () => {
  it("flags an administrator set past eight hours, not at eight and not a scoped one", () => {
    const { findings } = run(
      v028Input([
        ...permissionSet("long", { managed: [ADMIN_POLICY], seconds: LONG_SESSION_SECONDS + 1 }),
        ...permissionSet("edge", { managed: [ADMIN_POLICY], seconds: LONG_SESSION_SECONDS }),
        ...permissionSet("read", { managed: [READ_POLICY], seconds: 12 * 3600 }),
      ]),
    );
    expect(checks(findings)).toEqual(["long_admin_session"]);
    expect(findings[0]?.severity.assigned).toBe("medium");
  });
});

describe("coverage", () => {
  it("is UNOBSERVED, never clean, when the Identity Center receipt is missing", () => {
    const { findings, skipped } = run(baseInput({ evidence: [...adminEstate(), ...sessionEstate()] }));
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("still judges what was read from a PARTIAL receipt", () => {
    const { findings } = run(
      baseInput({
        evidence: adminEstate(),
        receipts: [
          ...healthyReceipts(),
          receipt("identity-center", {
            status: "PARTIAL",
            reason: "AccessDenied",
            expected_actions_denied: ["rolesanywhere:ListProfiles"],
          }),
        ],
      }),
    );
    expect(findings.filter((f) => f.state !== "UNOBSERVED").length).toBe(4);
  });

  it("keeps a finding's fingerprint stable across runs and distinct per check and assignment", () => {
    const one = run(v028Input(adminEstate()));
    const two = run(v028Input(adminEstate()));
    expect(one.findings.map((f) => f.fingerprint)).toEqual(two.findings.map((f) => f.fingerprint));
    expect(new Set(one.findings.map((f) => f.fingerprint)).size).toBe(4);
  });
});
