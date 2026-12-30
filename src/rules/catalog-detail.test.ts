import { describe, expect, it } from "vitest";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { type Finding, type Sev, sevRank } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { baseInput, control, plannedReceipts, receipt } from "./__fixtures__/estate.js";
import { daysAgo, hoursAgo, keyRecord, mintEvent, userRecord } from "./__fixtures__/V-004.js";
import { catalogEntry, catalogMismatches, loadCatalog, parseCatalog } from "./catalog.js";
import { V020A } from "./cognito/V-020a.js";
import { V002 } from "./core/V-002.js";
import { GRACE_DAYS, V004 } from "./core/V-004.js";
import { V021 } from "./core/V-021.js";
import { V022, CHECKS as V022_CHECKS } from "./core/V-022.js";
import { V025 } from "./core/V-025.js";
import { V027 } from "./core/V-027.js";
import { LONG_SESSION_SECONDS, V028, FLOOR as V028_FLOOR } from "./core/V-028.js";
import { V032 } from "./core/V-032.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture, runFixture } from "./fixtures.js";
import type { Rule } from "./types.js";

// The catalog's thresholds, severity conditions and actor sentences are what the website shows for a rule. Each is held
// here to the rule's own constants or to what its code does on its own fixtures, so the words cannot drift from it.

const catalog = loadCatalog();
const entryOf = (id: string) => {
  const e = catalogEntry(catalog, id);
  if (e === undefined) throw new Error(`${id} not in the catalog`);
  return e;
};

const positives = (rule: Rule): Finding[] =>
  rule.fixtures.positive.flatMap((p) => runFixture(rule, loadRuleFixture(p)).findings);

type Ev = ReturnType<typeof loadRuleFixture>["input"]["events"][number];
// The rule's positive fixtures with every event changed, and the findings that are left.
function withEvents(rule: Rule, change: (e: Ev) => Ev): Finding[] {
  return rule.fixtures.positive.flatMap((p) => {
    const f = loadRuleFixture(p);
    return runFixture(rule, { ...f, input: { ...f.input, events: f.input.events.map(change) } }).findings;
  });
}
const asDeployer = (e: Ev): Ev => ({ ...e, principal: { ...e.principal, is_deployer: true } });
const asService = (e: Ev): Ev => ({ ...e, principal: { ...e.principal, type: "AWSService" } });
const refused = (e: Ev): Ev => ({ ...e, error_code: "AccessDenied" });

describe("catalog thresholds", () => {
  const rules = [V002, V004, V020A, V027, V028];

  for (const rule of rules) {
    it(`${rule.id} states every threshold its code holds, at the value the code holds`, () => {
      const stated = entryOf(rule.id).thresholds;
      expect(Object.keys(stated).sort()).toEqual(Object.keys(rule.thresholds ?? {}).sort());
      for (const [name, value] of Object.entries(rule.thresholds ?? {})) expect(stated[name]?.value, name).toBe(value);
      expect(catalogMismatches(rule, entryOf(rule.id))).toEqual([]);
    });
  }

  it("names a threshold that differs from the code's as a mismatch", () => {
    const entry = entryOf("V-004");
    const burst = entry.thresholds.burst_keys;
    if (burst === undefined) throw new Error("burst_keys not stated");
    const drifted = { ...entry, thresholds: { ...entry.thresholds, burst_keys: { ...burst, value: burst.value + 1 } } };
    expect(catalogMismatches(V004, drifted)).toContain("thresholds");
  });

  it.each([
    [
      "a threshold on an undeclared check",
      '    thresholds:\n      x: { value: 3, unit: keys, check: nope, says: "A sentence about it." }\n',
      /undeclared check nope/,
    ],
    [
      "a threshold on an inherited property",
      '    thresholds:\n      x: { value: 3, unit: keys, check: constructor, says: "A sentence about it." }\n',
      /undeclared check constructor/,
    ],
    [
      "a severity outside the band",
      '    severity:\n      critical: "Critical for a thing in the account."\n      high: "High for a thing in the account."\n      low: "Low for a thing in the account."\n',
      /severity low is outside the band/,
    ],
    [
      "severity with a missing band endpoint",
      '    severity:\n      high: "High for a thing in the account."\n',
      /no condition for critical/,
    ],
  ] as const)("refuses %s", (_label, fields, issue) => {
    const head = 'version: 1\nrules:\n  - id: V-004\n    title: T\n    what: "Finds a thing in the account."\n';
    const tail =
      "    pack: core\n    phase: 1\n    mode: [log]\n    band: [high, critical]\n    sources: [aws ID-01]\n    remediation: R-04\n";
    expect(() => parseCatalog(head + fields + tail)).toThrow(issue);
  });

  it("says eight hours for V-028 only while the code's long session is eight hours", () => {
    expect(entryOf("V-028").thresholds.long_session_seconds?.value).toBe(LONG_SESSION_SECONDS);
    expect(entryOf("V-028").what).toContain("eight hours");
    expect(entryOf("V-028").severity.medium).toContain("eight hours");
  });

  it("V-004 grace_days marks overdue only past 7 days and excludes rotated-out inactive keys used within 7 days", () => {
    const runV004 = (input: Partial<Input>) => {
      const ctx = buildRuleCtx(
        RuleCtxInput.parse(baseInput({ run: { ...baseInput().run, cloudtrail_source: "cwlogs" }, ...input })),
      );
      return withFindingHasher(keyedHasher(), () => runEngine([V004], ctx, "detect")).findings;
    };
    const multiAtAge = (ageDays: number) =>
      runV004({
        evidence: [
          userRecord("alice"),
          keyRecord("alice-1", { user: "alice", created: daysAgo(40), last_used: daysAgo(30) }),
          keyRecord("alice-2", { user: "alice", created: daysAgo(ageDays) }),
        ],
        events: [mintEvent({ by: "alice", time: daysAgo(ageDays), key: "alice-2" })],
      }).find((f) => f.facts.code === "multi_active");
    const atGrace = multiAtAge(GRACE_DAYS);
    const afterGrace = multiAtAge(GRACE_DAYS + 1);
    expect(atGrace?.facts).toMatchObject({ newest_key_age_days: GRACE_DAYS, overdue: false, phase: "rotation" });
    expect(entryOf("V-004").thresholds.grace_days?.says).toContain("more than this many days");
    expect(atGrace?.severity.floor).toBe("high");
    expect(afterGrace?.facts).toMatchObject({ newest_key_age_days: GRACE_DAYS + 1, overdue: true, phase: "overdue" });
    expect(afterGrace?.severity.floor).toBe("critical");

    const rotatedMint = (lastUsedDaysBefore: number, by = "erin") =>
      runV004({
        evidence: [
          userRecord("erin"),
          keyRecord("erin-1", {
            user: "erin",
            status: "Inactive",
            created: daysAgo(400),
            last_used: daysAgo(lastUsedDaysBefore),
          }),
          keyRecord("erin-2", { user: "erin", created: hoursAgo(0) }),
        ],
        events: [mintEvent({ by, time: hoursAgo(0), key: "erin-2" })],
      }).find((f) => f.facts.code === "mint");
    expect(rotatedMint(GRACE_DAYS)).toBeUndefined();
    expect(rotatedMint(GRACE_DAYS + 1)?.facts).toMatchObject({ target_aged: true, minted_by: "self" });
    expect(rotatedMint(GRACE_DAYS, "alice")?.facts).toMatchObject({ target_aged: true, minted_by: "other" });

    const thresholds = entryOf("V-004").thresholds;
    expect(thresholds.grace_days?.value).toBe(GRACE_DAYS);
    expect(thresholds.grace_days?.says).toContain("more than this many days");
    expect(thresholds.aged_days?.says).toContain("skipping inactive keys last used from the grace window onward");
    expect(thresholds.aged_days?.says).toContain("if the owner or deployer made the new key");
    expect(thresholds.idle_days?.says).toContain("with the same rotation exception as the age check");
  });
});

describe("catalog severity conditions", () => {
  it("every level a rule's own fixtures start a finding at has a condition in the catalog", () => {
    for (const rule of [V021, V022, V028, V032]) {
      const levels = Object.keys(entryOf(rule.id).severity);
      for (const f of positives(rule)) expect(levels, `${rule.id} ${String(f.facts.code)}`).toContain(f.severity.floor);
    }
  });

  it("V-022 names the levels its checks start at, refused sign-ins at low, and unread root MFA at info", () => {
    const floors = new Set<Sev>(Object.values(V022_CHECKS).map((c) => c.floor));
    floors.add("low");
    floors.add("info");
    expect(new Set(Object.keys(entryOf("V-022").severity))).toEqual(floors);
    expect(V022_CHECKS.CONSOLE_USER_NO_MFA.floor).toBe("medium");
    expect(entryOf("V-022").severity.medium).toContain("no MFA");
    for (const c of ["ROOT_ACCESS_KEY", "ROOT_MFA_OFF", "ROOT_ACTIVITY"] as const) {
      expect(V022_CHECKS[c].floor).toBe("critical");
    }
  });

  it("V-028 names exactly the levels its checks start at", () => {
    expect(new Set(Object.keys(entryOf("V-028").severity))).toEqual(new Set(Object.values(V028_FLOOR)));
    expect(V028_FLOOR.LONG_ADMIN_SESSION).toBe("medium");
  });

  it("V-021 names both grades, including medium for declared egress and high for outside pins", () => {
    const conditions = entryOf("V-021").severity;
    expect(Object.keys(conditions)).toEqual(V021.band);
    expect(conditions.medium).toContain("every allowed range is inside declared egress");
    expect(conditions.high).toContain("outside host pinned");
  });

  it("V-025 grades each condition the catalog names at the level it names it", () => {
    const run = (input: Partial<Input>) => {
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ receipts: plannedReceipts(), ...input })));
      return withFindingHasher(keyedHasher(), () => runEngine([V025], ctx, "meta")).findings;
    };
    const others = (...c: string[]) => plannedReceipts().filter((r) => !c.includes(r.collector));
    const sevOf = (fs: Finding[], code: string) => fs.find((f) => f.facts.code === code)?.severity.assigned;
    const receipts = run({
      receipts: [
        receipt("kms", { status: "FAILED", reason: "AccessDenied", expected_actions_denied: ["kms:ListKeys"] }),
        receipt("ec2", { status: "PARTIAL", reason: "DeliveryLag" }),
        receipt("cloudtrail-events", { status: "PARTIAL", reason: "HighVolumeSkipped" }),
        receipt("iam", { controls: [control("C1", "FAIL"), control("C1b", "FAIL"), control("C7", "FAIL")] }),
        ...others("kms", "ec2", "cloudtrail-events", "iam"),
      ],
    });
    const policy = run({
      engine: {
        orphan_suppressions: ["S-0007"],
        policy_delta: {
          config_changed: false,
          suppressions: { added: 1, removed: 0, changed: 0 },
          allowlists: { added: 0, removed: 0, changed: 0 },
          demotes_critical: true,
        },
      },
    } as Partial<Input>);
    const said = entryOf("V-025").severity;
    const controlGrade = (id: string) => receipts.find((f) => f.facts.control === id)?.severity.assigned;
    const cases: [Sev, Sev | undefined, string][] = [
      ["high", controlGrade("C1"), "other than C1b or C7"],
      ["medium", controlGrade("C1b"), "unusually few writes (C1b)"],
      ["info", controlGrade("C7"), "C7 fails because coverage is still provisional"],
      ["critical", sevOf(policy, "POLICY_DEMOTES_CRITICAL"), "demotes critical findings"],
      ["high", receipts.find((f) => f.facts.collector === "kms")?.severity.assigned, "failed"],
      ["high", sevOf(receipts, "EXPECTED_PERMISSION_MISSING"), "missing expected permission"],
      ["medium", sevOf(receipts, "DELIVERY_LAG"), "late delivery"],
      ["low", receipts.find((f) => f.facts.collector === "cloudtrail-events")?.severity.assigned, "the run expects"],
      ["low", sevOf(policy, "SUPPRESSION_ORPHAN"), "matches no current finding"],
      ["info", sevOf(receipts, "COVERAGE_PROVISIONAL"), "provisional"],
    ];
    for (const [level, got, words] of cases) {
      expect(got, words).toBe(level);
      expect(said[level], level).toContain(words);
    }
    expect(Object.keys(said).sort((a, b) => sevRank(a as Sev) - sevRank(b as Sev))).toEqual([
      "info",
      "low",
      "medium",
      "high",
      "critical",
    ]);
  });
});

describe("catalog actor conditions", () => {
  it("V-032 judges no listed deployer, AWS service or refused call, as its sentence says", () => {
    const actors = entryOf("V-032").actors ?? "";
    expect(actors).toContain("listed deployer");
    expect(actors).toContain("AWS service");
    expect(actors).toContain("Counts successful calls");
    expect(positives(V032).length).toBeGreaterThan(0);
    for (const change of [asDeployer, asService, refused]) expect(withEvents(V032, change)).toEqual([]);
  });

  it("V-027 judges no listed deployer, AWS service or refused bucket call, as its sentence says", () => {
    const actors = entryOf("V-027").actors ?? "";
    expect(actors).toContain("listed deployer");
    expect(actors).toContain("Counts successful bucket and object calls");
    const calls = (fs: Finding[]) => fs.filter((f) => f.facts.code !== "EGRESS_VOLUME" && f.state !== "UNOBSERVED");
    expect(calls(positives(V027)).length).toBeGreaterThan(0);
    for (const change of [asDeployer, asService, refused]) expect(calls(withEvents(V027, change))).toEqual([]);
  });

  it("V-020a leaves deployers and services out of account and settings changes, while user listing counts both and sign-ups count by network", () => {
    const actors = entryOf("V-020a").actors ?? "";
    expect(actors).toContain("exclude deployers, services and unidentified callers");
    expect(actors).toContain("user listings require a known caller");
    expect(actors).toContain("sign-ups are grouped by source network");
    const codes = (fs: Finding[]) => new Set(fs.map((f) => String(f.facts.code)));
    const before = codes(positives(V020A));
    const afterDeployer = codes(withEvents(V020A, asDeployer));
    const afterService = codes(withEvents(V020A, asService));
    expect(before.has("ADMIN_CREATED") && before.has("POOL_CONFIG_CHANGED") && before.has("POOL_LISTED")).toBe(true);
    expect(afterDeployer.has("ADMIN_CREATED") || afterDeployer.has("POOL_CONFIG_CHANGED")).toBe(false);
    expect(afterService.has("ADMIN_CREATED") || afterService.has("POOL_CONFIG_CHANGED")).toBe(false);
    expect(afterDeployer.has("POOL_LISTED")).toBe(true);
    expect(afterService.has("POOL_LISTED")).toBe(true);
    if (before.has("SIGNUP_BURST")) expect(afterDeployer.has("SIGNUP_BURST")).toBe(true);
  });

  it("V-022's sign-in checks read only IAM users, and root activity leaves out calls a service made for root", () => {
    const checks = entryOf("V-022").checks;
    expect(checks.CONSOLE_LOGIN_NO_MFA).toContain("leaving out federated sign-ins");
    expect(checks.ROOT_ACTIVITY).toContain("except calls an AWS service made for root");
    const codes = (fs: Finding[]) => new Set(fs.map((f) => String(f.facts.code)));
    expect(codes(positives(V022)).has("CONSOLE_LOGIN_NO_MFA")).toBe(true);
    const federated = withEvents(V022, (e) =>
      e.event_name === "ConsoleLogin" ? { ...e, principal: { ...e.principal, type: "AssumedRole" } } : e,
    );
    expect(codes(federated).has("CONSOLE_LOGIN_NO_MFA")).toBe(false);
    const forRoot = withEvents(V022, (e) =>
      e.principal.type === "Root" ? { ...e, invoked_by: "ec2.amazonaws.com" } : e,
    );
    expect(codes(forRoot).has("ROOT_ACTIVITY")).toBe(false);
  });

  it("V-022 LOGIN_PROFILE_EXISTING_USER skips users created in the same run, and IAM_USER_CONSOLE_LOGIN requires trusted SAML or zero console passwords", () => {
    const checks = entryOf("V-022").checks;
    const eventsFixture = loadRuleFixture("fixtures/rules/V-022/pos/root-activity-and-console-events.json");
    const lpEvent = eventsFixture.input.events.find(
      (e) => e.event_name === "CreateLoginProfile" || e.event_name === "UpdateLoginProfile",
    );
    if (lpEvent === undefined) throw new Error("expected login profile event in V-022 fixture");
    expect(runFixture(V022, eventsFixture).findings.some((f) => f.facts.code === "LOGIN_PROFILE_EXISTING_USER")).toBe(
      true,
    );
    const createdSameRun: Ev = {
      ...lpEvent,
      tid: "t/11111111-1111-4111-8111-111111111111",
      event_name: "CreateUser",
      time: new Date(Date.parse(lpEvent.time) - 60_000).toISOString(),
    };
    const withSameRunCreate = runFixture(V022, {
      ...eventsFixture,
      input: { ...eventsFixture.input, events: [createdSameRun, ...eventsFixture.input.events] },
    }).findings;
    expect(withSameRunCreate.some((f) => f.facts.code === "LOGIN_PROFILE_EXISTING_USER")).toBe(false);
    expect(checks.LOGIN_PROFILE_EXISTING_USER).toContain("unless the same run created that user");

    expect(checks.LOGIN_PROFILE_EXISTING_USER).toContain("a first password for an unknown target");
    // The window after a CreateUser excuses a first password alone: a reset names a user that existed already.
    const unnamed = (event_name: "CreateLoginProfile" | "UpdateLoginProfile") =>
      runFixture(V022, {
        ...eventsFixture,
        input: {
          ...eventsFixture.input,
          events: [
            { ...createdSameRun, resources: [], request: {} },
            { ...lpEvent, event_name, resources: [], request: {} },
          ],
        },
      }).findings.some((f) => f.facts.code === "LOGIN_PROFILE_EXISTING_USER");
    expect(unnamed("CreateLoginProfile")).toBe(false);
    expect(unnamed("UpdateLoginProfile")).toBe(true);
    const samlFixture = loadRuleFixture("fixtures/rules/V-022/pos/trusted-saml-provider-login.json");
    const trustedOut = runFixture(V022, samlFixture).findings.find((f) => f.facts.code === "IAM_USER_CONSOLE_LOGIN");
    expect(trustedOut?.facts).toMatchObject({ saml_providers_trusted: 1, console_users: 1 });
    const untrustedOut = runFixture(V022, {
      ...samlFixture,
      input: {
        ...samlFixture.input,
        evidence: samlFixture.input.evidence.filter((r) => r.kind !== "iam.role"),
      },
    }).findings;
    expect(untrustedOut.some((f) => f.facts.code === "IAM_USER_CONSOLE_LOGIN")).toBe(false);
    const noPasswordOut = runFixture(V022, {
      ...samlFixture,
      input: {
        ...samlFixture.input,
        evidence: samlFixture.input.evidence
          .filter((r) => r.kind !== "iam.role" && r.kind !== "iam.saml_provider")
          .map((r) =>
            r.kind === "iam.credential_report" && r.material.is_root !== true
              ? { ...r, material: { ...r.material, password_enabled: false } }
              : r,
          ),
      },
    }).findings.find((f) => f.facts.code === "IAM_USER_CONSOLE_LOGIN");
    expect(noPasswordOut?.facts).toMatchObject({ saml_providers_trusted: 0, console_users: 0 });
    expect(checks.IAM_USER_CONSOLE_LOGIN).toContain("trusted SAML provider");
    expect(checks.IAM_USER_CONSOLE_LOGIN).toContain("if roles could not be fully read");
    expect(checks.IAM_USER_CONSOLE_LOGIN).toContain("no console passwords");
  });
});

describe("catalog rule summaries", () => {
  it("V-020 describes user pool settings and app clients", () => {
    const words = entryOf("V-020").what;
    expect(words).toContain("user pool");
    expect(words).toContain("app clients");
    expect(words).not.toContain("identity pools");
  });

  it("V-021 summary matches own public egress and undeclared pinned load-balancer or ingress addresses", () => {
    const found = positives(V021);
    expect(found.some((f) => f.facts.code === "OWN_EGRESS_TRUSTED")).toBe(true);
    const pinned = found.filter((f) => f.facts.code === "PINNED_THIRD_PARTY");
    expect(new Set(pinned.map((f) => f.facts.allowlist))).toEqual(new Set(["load_balancer", "ingress"]));
    const declaredNeg = loadRuleFixture("fixtures/rules/V-021/neg/office-ranges-and-org-egress.json");
    expect(runFixture(V021, declaredNeg).findings).toEqual([]);
    const undeclared = runFixture(V021, {
      ...declaredNeg,
      input: {
        ...declaredNeg.input,
        policy: {
          ...declaredNeg.input.policy,
          policy: {
            ...declaredNeg.input.policy.policy,
            network: { ...declaredNeg.input.policy.policy.network, org_egress_cidrs: [] },
          },
        },
      },
    }).findings;
    expect(undeclared.map((f) => [f.facts.pinned_hosts, f.severity.assigned])).toEqual([[1, "high"]]);
    expect(pinned.some((f) => Number(f.facts.pinned_hosts) > 1)).toBe(true);
    expect(entryOf("V-021").severity.high).toContain("public outside host pinned");
    const what = entryOf("V-021").what;
    expect(what).toContain("own public egress address");
    expect(what).toContain("security groups");
    expect(entryOf("V-021").severity.high).toContain("security groups");
    expect(what).toContain("load balancers or ingresses");
    expect(what).toContain("undeclared outside address pins");
    expect(what).toContain("security groups (high)");
    expect(what).toContain("load balancers or ingresses (medium only within declared egress)");
  });

  it("V-032 summary and high severity condition cover user data and serial console enablement", () => {
    const found = positives(V032);
    const byCode = new Map(found.map((f) => [String(f.facts.code), f] as const));
    for (const code of [
      "RUN_COMMAND",
      "SHELL_SESSION",
      "SSH_KEY_PUSHED",
      "SERIAL_CONSOLE_KEY",
      "USER_DATA_CHANGED",
      "SERIAL_CONSOLE_ENABLED",
    ]) {
      expect(byCode.has(code), code).toBe(true);
    }
    expect(byCode.get("SERIAL_CONSOLE_KEY")?.severity.floor).toBe("critical");
    expect(byCode.get("SERIAL_CONSOLE_ENABLED")?.severity.floor).toBe("high");
    expect(byCode.get("USER_DATA_CHANGED")?.severity.floor).toBe("high");
    const entry = entryOf("V-032");
    expect(entry.what).toContain("user data");
    expect(entry.what).toContain("serial console access turned on");
    expect(entry.severity.high).toContain("other host execution calls");
    expect(entry.severity.critical).toContain("serial console key");
  });

  it("V-020a summary matches by-hand creations and settings changes, per-principal listing, and per-network sign-ups", () => {
    const found = positives(V020A);
    const byCode = new Map(found.map((f) => [String(f.facts.code), f] as const));
    expect(typeof byCode.get("POOL_LISTED")?.facts.principal_h).toBe("string");
    expect(typeof byCode.get("SIGNUP_BURST")?.facts.net_h).toBe("string");
    expect(byCode.get("SIGNUP_BURST")?.facts.principal_h).toBeUndefined();
    const afterDeployer = new Set(withEvents(V020A, asDeployer).map((f) => String(f.facts.code)));
    expect(afterDeployer.has("ADMIN_CREATED")).toBe(false);
    expect(afterDeployer.has("POOL_CONFIG_CHANGED")).toBe(false);
    const what = entryOf("V-020a").what;
    expect(what).toContain("created by hand");
    expect(entryOf("V-020a").thresholds.list_min?.says).toContain("per known principal across an account's pools");
    expect(entryOf("V-020a").thresholds.signup_min?.says).toContain("per account and source network");
    expect(what).toContain("configuration changes made by hand");
  });

  it("V-027 summary matches bucket configuration changes, object read or delete bursts, and unknown-host egress", () => {
    const found = positives(V027);
    const codes = new Set(found.map((f) => String(f.facts.code)));
    for (const code of [
      "VERSIONING_SUSPENDED",
      "LIFECYCLE_EXPIRY",
      "ENCRYPTION_REMOVED",
      "REPLICATION_OUT",
      "DELETE_BURST",
      "EGRESS_VOLUME",
    ]) {
      expect(codes.has(code), code).toBe(true);
    }
    expect((V027.checks ?? []).map((c) => c.id)).toContain("READ_BURST");
    expect(found.filter((f) => f.facts.code === "EGRESS_VOLUME").every((f) => f.facts.peer_class === "unknown")).toBe(
      true,
    );
    const what = entryOf("V-027").what;
    expect(what).toContain("versioning, encryption or lifecycle changed, replication out");
    expect(what).toContain("bursts of reads, deletes or egress");
    expect(entryOf("V-027").thresholds.egress_bytes?.says).toContain("unknown internet hosts");
  });
});
