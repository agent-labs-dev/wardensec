import { describe, expect, it } from "vitest";
import { finding } from "../model/__fixtures__/samples.js";
import { Allowlists, type Finding, PolicyFile } from "../model/index.js";
import { event, KEY_H, PRINCIPAL_H, PRINCIPAL_H2 } from "../rules/__fixtures__/estate.js";
import {
  clusterAdmin,
  decideAllowlists,
  deployerModifierAllowed,
  dormantByDesign,
  iacShaped,
  isIntentionallyPublicBucket,
  knownExternalAccount,
  weakImdsAllowance,
} from "./allowlists.js";

const policy = PolicyFile.parse({});
const withDeployers = Allowlists.parse({ deployer_principals: ["arn:aws:iam::*:role/iac-deploy"] });

function logFinding(ruleId: string, tids: string[], facts: Finding["facts"] = {}): Finding {
  return {
    ...finding(),
    rule_id: ruleId,
    facts,
    evidence: tids.map((tid) => ({
      ref: tid,
      fields: ["event_name"],
      ahash_at_eval: finding().evidence[0]?.ahash_at_eval ?? "",
    })),
  };
}

describe("I7 deployer allowlist", () => {
  it("never applies to tamper/logging, revocation or alert-cut rules", () => {
    expect(deployerModifierAllowed("V-002", {})).toBe(false);
    expect(deployerModifierAllowed("V-016", {})).toBe(false);
    expect(deployerModifierAllowed("V-024", {})).toBe(false);
  });

  it("applies to key-lifecycle rules only for V-004's rotation-shaped sub-finding", () => {
    expect(deployerModifierAllowed("V-004", {})).toBe(false);
    expect(deployerModifierAllowed("V-004", { rotation_shaped: true })).toBe(true);
    expect(deployerModifierAllowed("V-006", { rotation_shaped: true })).toBe(false);
    expect(deployerModifierAllowed("V-003", {})).toBe(true);
  });

  it("recognizes an IaC-shaped change by the normaliser's is_deployer conjunction, never by name or user agent", () => {
    expect(
      iacShaped(event({ is_deployer: true, type: "AssumedRole", invoked_by: "cloudformation.amazonaws.com" })),
    ).toBe(true);
    expect(iacShaped(event({ is_deployer: true, type: "AssumedRole", session_issuer_h: PRINCIPAL_H2 }))).toBe(true);
    expect(iacShaped(event({ is_deployer: true, type: "IAMUser" }))).toBe(false);
    expect(iacShaped(event({ is_deployer: false, type: "AssumedRole", session_issuer_h: PRINCIPAL_H2 }))).toBe(false);
    expect(iacShaped(event({ is_deployer: false, type: "AssumedRole", ua_class: "terraform" }))).toBe(false);
  });

  it("lowers only when every cited event is IaC-shaped, and never drops a finding", () => {
    const iac = event({ is_deployer: true, type: "AssumedRole", session_issuer_h: PRINCIPAL_H2, access_key_h: KEY_H });
    const human = event({ is_deployer: false, principal_h: PRINCIPAL_H });
    const lowered = logFinding("V-003", [iac.tid]);
    const mixed = { ...logFinding("V-003", [iac.tid, human.tid]), finding_id: "f/2Rk8Vn4Dc7" as const };
    const tamper = { ...logFinding("V-002", [iac.tid]), finding_id: "f/3Pq7Lm2Zx1" as const };
    const report = decideAllowlists([lowered, mixed, tamper], [iac, human], { policy, allowlists: withDeployers });
    expect(report.considered).toBe(3);
    expect(report.decisions.size).toBe(3);
    expect(report.decisions.get(lowered.finding_id)?.deployer).toBe(true);
    expect(report.decisions.get(mixed.finding_id)?.deployer).toBe(false);
    expect(report.decisions.get(tamper.finding_id)?.deployer).toBe(false);
  });

  it("does nothing with an empty deployer list", () => {
    const iac = event({ is_deployer: true, type: "AssumedRole", session_issuer_h: PRINCIPAL_H2 });
    const report = decideAllowlists([logFinding("V-003", [iac.tid])], [iac], {
      policy,
      allowlists: Allowlists.parse({}),
    });
    expect([...report.decisions.values()][0]?.deployer).toBe(false);
  });

  it("takes public_by_design from the rule's evidence-derived fact only when the policy lists any", () => {
    const listed = PolicyFile.parse({ assets: { public_by_design: ["arn:aws:rds:us-east-1:123456789012:db:public"] } });
    const f = logFinding("V-008", [], { public_by_design: true });
    expect(
      decideAllowlists([f], [], { policy: listed, allowlists: withDeployers }).decisions.get(f.finding_id)
        ?.public_by_design,
    ).toBe(true);
    expect(
      decideAllowlists([f], [], { policy, allowlists: withDeployers }).decisions.get(f.finding_id)?.public_by_design,
    ).toBe(false);
  });
});

describe("other allowlists", () => {
  it("knows an external account until it expires, then reports the expiry", () => {
    const a = Allowlists.parse({
      known_external_accounts: [{ id: "210987654321", reason: "vendor", expires: "2026-12-01" }],
    });
    expect(knownExternalAccount(a, "210987654321", "2026-09-08T00:00:00Z")).toMatchObject({
      known: true,
      expired: false,
    });
    expect(knownExternalAccount(a, "210987654321", "2026-12-02T00:00:00Z")).toMatchObject({
      known: false,
      expired: true,
    });
    expect(knownExternalAccount(a, "111111111111", "2026-09-08T00:00:00Z")).toEqual({
      known: false,
      expired: false,
    });
  });

  it("answers bucket and IMDS allowances", () => {
    const a = Allowlists.parse({
      intentionally_public_buckets: ["public-assets"],
      weak_imds_asgs: [{ asg_or_lt_tag: "fleet=build", max_count: 5 }],
    });
    expect(isIntentionallyPublicBucket(a, "public-assets")).toBe(true);
    expect(isIntentionallyPublicBucket(a, "private")).toBe(false);
    expect(weakImdsAllowance(a, "fleet=build")).toBe(5);
    expect(weakImdsAllowance(a, "fleet=other")).toBeUndefined();
  });

  it("finds an identity kept idle by design until its entry lapses, the live entry reviewed last standing", () => {
    const h = "1".repeat(32);
    const entries = [
      { h, kind: "break_glass" as const, reviewed: "2026-08-01", expires: "2026-10-01" },
      { h, kind: "break_glass" as const, reviewed: "2026-09-10", expires: "2026-12-01" },
      { h: "2".repeat(32), kind: "warden" as const, reviewed: "2026-06-01", expires: "2026-09-01" },
    ];
    const live = {
      listed: true,
      expired: false,
      misdated: false,
      kind: "break_glass",
      reviewed: "2026-09-10",
      expires: "2026-12-01",
    };
    expect(dormantByDesign(entries, h, "2026-09-12T06:00:00Z")).toEqual(live);
    // The git entry lapsed; its renewal stands.
    expect(dormantByDesign(entries, h, "2026-10-15T06:00:00Z")).toEqual(live);
    // Both lapsed: the one that lapsed last is named, and nothing is lowered. An entry lapses on its date.
    expect(dormantByDesign(entries, h, "2026-12-01T00:00:00Z")).toEqual({ ...live, listed: false, expired: true });
    expect(dormantByDesign(entries, "2".repeat(32), "2026-09-12T06:00:00Z")).toMatchObject({
      listed: false,
      expired: true,
      kind: "warden",
    });
    expect(dormantByDesign(entries, "3".repeat(32), "2026-09-12T06:00:00Z")).toEqual({
      listed: false,
      expired: false,
      misdated: false,
    });
  });

  // The same standing as an identity kept idle by design, without a kind.
  it("finds a cluster admin until the entry lapses, the live entry reviewed last standing", () => {
    const h = "5".repeat(32);
    const entries = [
      { h, reviewed: "2026-08-01", expires: "2026-10-01" },
      { h, reviewed: "2026-09-10", expires: "2026-12-01" },
    ];
    const live = {
      listed: true,
      expired: false,
      misdated: false,
      reviewed: "2026-09-10",
      expires: "2026-12-01",
    };
    expect(clusterAdmin(entries, h, "2026-09-12T06:00:00Z")).toEqual(live);
    expect(clusterAdmin(entries, h, "2026-12-01T00:00:00Z")).toEqual({ ...live, listed: false, expired: true });
    expect(clusterAdmin(entries, "6".repeat(32), "2026-09-12T06:00:00Z")).toEqual({
      listed: false,
      expired: false,
      misdated: false,
    });
    expect(
      clusterAdmin([{ h, reviewed: "2027-01-01", expires: "2027-03-31" }], h, "2026-09-12T06:00:00Z"),
    ).toMatchObject({
      listed: false,
      misdated: true,
    });
  });

  it("an entry reviewed after now is not live: it lowers nothing, is named mis-dated, and never stands before a live one", () => {
    const h = "4".repeat(32);
    const future = { h, kind: "break_glass" as const, reviewed: "2027-01-01", expires: "2027-03-31" };
    expect(dormantByDesign([future], h, "2026-09-08T06:00:00Z")).toEqual({
      listed: false,
      expired: false,
      misdated: true,
      kind: "break_glass",
      reviewed: "2027-01-01",
      expires: "2027-03-31",
    });
    // An entry reviewed today is live, and stands before the mis-dated renewal.
    const today = { h, kind: "break_glass" as const, reviewed: "2026-09-08", expires: "2026-12-01" };
    expect(dormantByDesign([future, today], h, "2026-09-08T06:00:00Z")).toMatchObject({
      listed: true,
      misdated: false,
      reviewed: "2026-09-08",
    });
    // Once its day comes, the same entry is live.
    expect(dormantByDesign([future], h, "2027-01-01T00:00:00Z")).toMatchObject({ listed: true, misdated: false });
    // The day is reached once it has begun anywhere: fourteen hours before it begins in UTC.
    expect(dormantByDesign([future], h, "2026-12-31T10:00:00Z")).toMatchObject({ listed: true, misdated: false });
    expect(dormantByDesign([future], h, "2026-12-31T09:59:00Z")).toMatchObject({ listed: false, misdated: true });
  });
});
