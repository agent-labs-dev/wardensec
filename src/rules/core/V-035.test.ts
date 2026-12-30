import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { baseInput, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import { ADMIN_ARN, accessKeyRecordFor, groupRecord, h, RECENT_USED, userRecord } from "../__fixtures__/V-010.js";
import {
  changeNew,
  ownedKey,
  ownerUser,
  quietEstate,
  sharedEstate,
  unmappedEstate,
  V035_FIXTURES,
  v035Input,
} from "../__fixtures__/V-035.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { RECENT_USE_DAYS, SHARED_APART_DAYS, TITLES, V035 } from "./V-035.js";

// V-035 Credential-consumer inventory: active access keys no tag attributes to anyone, and identities two consumers
// hold at once. Reads the closed OwnerTagged boolean, never a tag.

function run(input: ReturnType<typeof v035Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V035], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-035 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V035)).toEqual([]);
    expect(RULES).toContain(V035);
    expect(RULES_INTRODUCED_HERE).toContain("V-035");
    expect(catalogMismatches(V035, catalogEntry(loadCatalog(), "V-035"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V035_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V035, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("unmapped keys", () => {
  it.each(["user", "group"])("recognizes broad NotAction grants on the key owner's %s", (owner) => {
    const key = accessKeyRecordFor("AKIAV010ADM000000001", "member", "Active", RECENT_USED);
    const check = (grant: { Action: string } | { NotAction: string[] }) => {
      const Statement = { Effect: "Allow", ...grant, Resource: "*" };
      const parsed = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h);
      if (!parsed) throw new Error("policy expected");
      expect(parsed.dropped).toEqual([]);
      const user = userRecord("member", {
        console: true,
        groups: ["admins"],
        inline: owner === "user" ? [parsed.policy] : [],
      });
      const group = groupRecord("admins", { inline: owner === "group" ? [parsed.policy] : [] });
      return run(v035Input([user, group, key])).findings;
    };
    for (const NotAction of [["iam:GetAccountSummary"], ["iam:CreateUser", "iam:CreateAccessKey", "organizations:*"]]) {
      expect(check({ NotAction })).toMatchObject([
        { facts: { check: "key_unmapped", administrator_key: true }, severity: { assigned: "high" } },
      ]);
    }
    expect(check({ NotAction: ["iam:*"] })).toEqual([]);
    expect(check({ Action: "iam:PassRole" })).toEqual([]);
  });

  it("keeps an inherited administrator key high by ARN only while escalation survives", () => {
    const group = groupRecord("admins", { attached: [ADMIN_ARN] });
    const key = accessKeyRecordFor("AKIAV010ADM000000001", "member", "Active", RECENT_USED);
    const check = (Action: string) => {
      const Statement = { Effect: "Deny", Action, Resource: "*" };
      const deny = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h);
      if (!deny) throw new Error("policy expected");
      const user = userRecord("member", { mfa: true, groups: ["admins"], inline: [deny.policy] });
      return run(v035Input([user, group, key])).findings;
    };
    expect(check("iam:CreateUser")).toMatchObject([
      { facts: { check: "key_unmapped", administrator_key: true }, severity: { assigned: "high" } },
    ]);
    expect(check("iam:*")).toEqual([]);
  });

  it("raises an existing key when the owner's group grants standing administrator rights", () => {
    const user = userRecord("console-admin", { console: true, groups: ["admins"], passwordLastUsed: RECENT_USED });
    const group = groupRecord("admins", { attached: [ADMIN_ARN] });
    const key = accessKeyRecordFor("AKIAV010ADM000000001", "console-admin", "Active", RECENT_USED);
    const { OwnerTagged: _, ...withoutTagAnswer } = user.volatile;
    for (const volatile of [
      withoutTagAnswer,
      { ...withoutTagAnswer, OwnerTagged: true },
      { ...withoutTagAnswer, OwnerTagged: false },
    ]) {
      const [finding] = run(v035Input([{ ...user, volatile }, group, key])).findings;
      expect(finding?.severity.assigned).toBe("high");
      expect(finding?.facts).toMatchObject({ administrator_key: true, new_key: false });
      expect(finding?.evidence.map((c) => c.ref)).toContain(group.eid);
    }
  });
  it("files an old key MEDIUM and a key new in the diff HIGH, each once, on the key's own record", () => {
    resetCounters();
    const e = unmappedEstate();
    const { findings } = run(v035Input(e.evidence, { changes: e.changes }));
    expect(checks(findings)).toEqual(["key_unmapped", "key_unmapped"]);
    const old = findings.find((f) => f.facts.new_key === false) as Finding;
    const fresh = findings.find((f) => f.facts.new_key === true) as Finding;
    expect(old.severity.assigned).toBe("medium");
    expect(fresh.severity.assigned).toBe("high");
    expect(fresh.evidence.map((c) => c.fields)).toContainEqual(["volatile.OwnerTagged"]);
  });

  it("keeps one fingerprint for a key as it stops being new, so the next run keeps the finding open", () => {
    resetCounters();
    const e = unmappedEstate();
    const first = run(v035Input(e.evidence, { changes: e.changes })).findings;
    const second = run(v035Input(e.evidence)).findings;
    expect(second.map((f) => f.fingerprint).sort()).toEqual(first.map((f) => f.fingerprint).sort());
    expect(second.every((f) => f.severity.assigned === "medium")).toBe(true);
  });

  it("is quiet for a tagged user, an Inactive key, a user with no tag answer and a key whose user was not read", () => {
    resetCounters();
    expect(run(v035Input(quietEstate())).findings).toEqual([]);
  });

  it("raises only the key that is new when its neighbour on the same user is not", () => {
    resetCounters();
    const old = ownedKey("k", { user: "u", createdDaysAgo: 10 });
    const other = ownedKey("other", { user: "u", createdDaysAgo: 1 });
    const { findings } = run(
      v035Input([ownerUser("u", { ownerTagged: false }), old, other], { changes: [changeNew(other)] }),
    );
    expect(findings.map((f) => `${String(f.facts.new_key)}:${f.severity.assigned}`).sort()).toEqual([
      "false:medium",
      "true:high",
    ]);
  });
});

describe("shared identities", () => {
  it("files two Active keys both used within the window and made far apart, as one finding on the user", () => {
    resetCounters();
    const { findings } = run(v035Input(sharedEstate()));
    expect(checks(findings)).toEqual(["key_shared"]);
    expect(findings[0]?.title).toBe(TITLES.KEY_SHARED);
    expect(findings[0]?.facts).toMatchObject({ keys_in_use: 2 });
  });

  it("draws the line at the window and at the gap between creation dates", () => {
    const at = (usedA: number, usedB: number, apart: number) => {
      resetCounters();
      return run(
        v035Input([
          ownerUser("u"),
          ownedKey("a", { user: "u", createdDaysAgo: 400, usedDaysAgo: usedA }),
          ownedKey("b", { user: "u", createdDaysAgo: 400 - apart, usedDaysAgo: usedB }),
        ]),
      ).findings;
    };
    expect(checks(at(RECENT_USE_DAYS, RECENT_USE_DAYS, SHARED_APART_DAYS))).toEqual(["key_shared"]);
    expect(at(RECENT_USE_DAYS + 1, 1, 100)).toEqual([]);
    expect(at(1, 1, SHARED_APART_DAYS - 1)).toEqual([]);
    // The newer key must be that old itself: a younger one is a rotation still under way.
    expect(checks(at(1, 1, 400 - SHARED_APART_DAYS))).toEqual(["key_shared"]);
    expect(at(1, 1, 400 - SHARED_APART_DAYS + 1)).toEqual([]);
  });
});

describe("coverage", () => {
  it("is UNOBSERVED, never clean, when the IAM receipt is missing or failed", () => {
    resetCounters();
    const e = unmappedEstate();
    const failed = baseInput({
      evidence: e.evidence,
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "iam"),
        receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    const { findings, skipped } = run(failed);
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("keeps a finding's fingerprint stable across runs and distinct per check and record", () => {
    resetCounters();
    const one = run(v035Input(sharedEstate()));
    resetCounters();
    const two = run(v035Input(sharedEstate()));
    expect(one.findings.map((f) => f.fingerprint)).toEqual(two.findings.map((f) => f.fingerprint));
    resetCounters();
    const e = unmappedEstate();
    const many = run(v035Input(e.evidence, { changes: e.changes }));
    expect(new Set(many.findings.map((f) => f.fingerprint)).size).toBe(2);
  });
});
