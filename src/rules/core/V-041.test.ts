import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { FindingProjection } from "../../llm/project.js";
import { findingClaimText } from "../../llm/verify.js";
import {
  citedFieldsChanged,
  type EvidenceRecord,
  type Finding,
  Finding as FindingSchema,
  sevRank,
} from "../../model/index.js";
import { CLASS_ACCEPTANCE_REFUSED } from "../../policy/bind.js";
import { boardListed, boardRemovalWork } from "../../render/types.js";
import { ACCOUNT, OTHER_ACCOUNT, REGION } from "../__fixtures__/estate.js";
import { signingKeyRecord } from "../__fixtures__/privilege.js";
import { clusterRecord, EXTERNAL_ACCOUNT, h32, orgRecords } from "../__fixtures__/V-009.js";
import {
  ADMIN_ARN,
  type ConditionEntry,
  doc,
  groupRecord,
  h,
  roleArn,
  statement,
  WILDCARD_ADMIN_DOC,
} from "../__fixtures__/V-010.js";
import {
  accessKey,
  aggregatesEstate,
  BUCKET_READ,
  BY_DESIGN_EXPIRES,
  cleanEstate,
  customerPolicy,
  DENY_ALL,
  daysAgo,
  daysAhead,
  dormantByDesignEstate,
  eksCluster,
  externalTrustEstate,
  hoursAgo,
  type IamReceiptOpts,
  idleRolesEstate,
  instance,
  instanceProfile,
  instanceProfilesEstate,
  nodegroup,
  oidc,
  oidcProvider,
  podIdentity,
  policyVersionsEstate,
  profileAssociation,
  quarantineEstate,
  type RoleSpec,
  reportRow,
  role,
  root,
  saml,
  samlLeftoversEstate,
  samlProvider,
  serviceAccount,
  trust,
  user,
  userCredentialsEstate,
  v041Fixtures,
  v041Input,
  v041Receipts,
} from "../__fixtures__/V-041.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { loadTemplates } from "../templates.js";
import { AGGREGATE_TITLES, CHECKS, type CheckCode, CODES, NO_CLASS_ACCEPTANCE, TITLES, V041 } from "./V-041.js";

// The engine's output calibrated as the pipeline calibrates it: severities below are what a reader sees.
function detect(input: Partial<Input>, iam: IamReceiptOpts = {}): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(v041Input(input, iam)));
  const out = runEngine([V041], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return calibrateAll(out.findings, new Map(), ctx.run.packs).findings;
}

const checks = (findings: readonly Finding[]): string[] => findings.map((f) => String(f.facts.check)).sort();
const withCheck = (findings: readonly Finding[], code: CheckCode): Finding[] =>
  findings.filter((f) => f.facts.check === code);
const one = (findings: readonly Finding[], code: CheckCode): Finding => {
  const list = withCheck(findings, code);
  expect(list, code).toHaveLength(1);
  return list[0] as Finding;
};

type Receipts = ReturnType<typeof v041Receipts>;
function degrade(collector: string, status: "FAILED" | "PARTIAL", account = ACCOUNT): Receipts {
  return v041Receipts().map((r) =>
    r.collector === collector && r.account === account
      ? { ...r, status, reason: status === "FAILED" ? "AccessDenied" : "Throttled", next_token_exhausted: false }
      : r,
  );
}

const inAccount = (evidence: EvidenceRecord[]): Partial<Input> => ({ evidence: [...orgRecords(), ...evidence] });
const UNOBSERVED_FORMS: readonly CheckCode[] = [
  "role_use_unobserved",
  "role_trust_provider_unobserved",
  "provider_trust_unobserved",
  "instance_profile_scope_unobserved",
  "user_credential_use_unobserved",
];

describe("V-041 idle and dangling identity", () => {
  it("fires every decided check across the positive scenarios, inside the band, with reproducible fingerprints", () => {
    const seen = new Set<string>();
    for (const path of V041.fixtures.positive) {
      const fixture = loadRuleFixture(path);
      const out = runEngine([V041], buildRuleCtx(fixture.input), "detect");
      expect(out.errors, path).toEqual([]);
      expect(out.rejected, path).toEqual([]);
      for (const f of out.findings) {
        seen.add(String(f.facts.check));
        expect(FindingSchema.safeParse(f).success).toBe(true);
        expect(V041.fingerprint(f)).toBe(f.fingerprint);
        expect(V041.titles).toContain(f.title);
        expect(["R-16", "R-17"]).toContain(f.remediation_template);
        expect(f.region).toBe("global");
        expect(f.attack.sources.every((s) => V041.sources.includes(s))).toBe(true);
        expect(sevRank(f.severity.floor)).toBeGreaterThanOrEqual(sevRank(V041.band[0]));
        expect(sevRank(f.severity.ceiling)).toBeLessThanOrEqual(sevRank(V041.band[1]));
      }
    }
    expect([...seen].sort()).toEqual(CODES.filter((c) => !UNOBSERVED_FORMS.includes(c)).sort());
  });

  it("I1: an iam PARTIAL leaves only UNOBSERVED forms; a failed or missing C3 leaves no absence claim", () => {
    const partial = loadRuleFixture("fixtures/rules/V-041/empty/iam-partial-provider-list.json");
    const out = runEngine([V041], buildRuleCtx(partial.input), "detect");
    expect(out.rejected).toEqual([]);
    expect(out.findings.length).toBeGreaterThan(0);
    for (const f of out.findings) {
      expect(f.state).toBe("UNOBSERVED");
      expect(f.facts.decidable).toBe(false);
    }
    expect(new Set(checks(out.findings))).toEqual(new Set(["role_use_unobserved", "role_trust_provider_unobserved"]));

    const failed = detect(samlLeftoversEstate(), { c3: "FAIL" });
    expect(failed.some((f) => f.facts.absence_based === true)).toBe(false);
    expect(withCheck(failed, "role_trust_provider_unobserved")).toHaveLength(3);
    const noC3 = v041Receipts().map((r) => (r.collector === "iam" ? { ...r, controls: [] } : r));
    expect(detect({ ...samlLeftoversEstate(), receipts: noC3 }).some((f) => f.facts.absence_based === true)).toBe(
      false,
    );
  });

  it("C3 FAIL: no role, password or key is judged; only the UNOBSERVED forms remain", () => {
    // GAAD and the credential report disagree on who exists: no use claim stands, however clear a record looks.
    const evidence = [...(idleRolesEstate().evidence ?? []), ...(userCredentialsEstate().evidence ?? []).slice(3)];
    const fs = detect({ evidence }, { c3: "FAIL" });
    expect(checks(fs)).toEqual([...Array(7).fill("role_use_unobserved"), "user_credential_use_unobserved"]);
    for (const f of fs) expect(f.facts.decidable).toBe(false);
    expect(one(fs, "user_credential_use_unobserved").facts).toMatchObject({ marker: "account", users_unjudged: 5 });
  });

  it("a record that never answered last use, on an OK receipt, is role_use_unobserved and nothing else", () => {
    const fs = detect(
      inAccount([role("app-a", { trust: trust({ aws: [root(ACCOUNT)] }), inline: [BUCKET_READ], read: false })]),
    );
    expect(checks(fs)).toEqual(["role_use_unobserved"]);
    expect(one(fs, "role_use_unobserved")).toMatchObject({
      state: "UNOBSERVED",
      coverage_note: "role last use unread (collector iam)",
      facts: { decidable: false, collector: "iam" },
    });
  });

  it("ages: 30 d never used is new, 120 d never since creation, 500 d none in the window, 91 d idle", () => {
    const at = (created: string, lastUsed: string | null) =>
      detect(
        inAccount([role("aged", { trust: trust({ aws: [root(ACCOUNT)] }), inline: [BUCKET_READ], created, lastUsed })]),
      );
    expect(at(daysAgo(30), null)).toEqual([]);
    expect(one(at(daysAgo(120), null), "role_idle").facts).toMatchObject({
      use_state: "never_since_creation",
      age_band: "90d",
      idle_band: "400d_or_never",
    });
    expect(one(at(daysAgo(500), null), "role_idle").facts).toMatchObject({
      use_state: "none_in_tracking_window",
      age_band: "400d_or_never",
    });
    expect(one(at(daysAgo(500), daysAgo(91)), "role_idle").facts).toMatchObject({
      use_state: "idle",
      idle_band: "90d",
    });
    expect(at(daysAgo(500), daysAgo(89))).toEqual([]);
  });

  it("a last-use tick inside its band moves no fingerprint, no cited field and no claim text (M9)", () => {
    const build = (lastUsed: string) =>
      role("ticking", { trust: trust({ aws: [root(ACCOUNT)] }), inline: [BUCKET_READ], lastUsed });
    const a = build(daysAgo(100));
    const b = build(daysAgo(120));
    expect(b.ahash).toBe(a.ahash);
    const fa = one(detect(inAccount([a])), "role_idle");
    const fb = one(detect(inAccount([b])), "role_idle");
    expect(fb.fingerprint).toBe(fa.fingerprint);
    expect(fb.facts).toEqual(fa.facts);
    expect(fb.evidence).toEqual(fa.evidence);
    expect(citedFieldsChanged(["volatile.RoleLastUsed.LastUsedDate"], fa.evidence[0]?.fields ?? [])).toBe(false);
    const claim = (f: Finding) => findingClaimText({ title: f.title, facts: f.facts } as unknown as FindingProjection);
    expect(claim(fb)).toBe(claim(fa));
  });

  it("consumer scope: an unread ec2 or eks read, a non-resident issuer or an unread service is unknown, never role_idle", () => {
    const worker = role("worker", {
      trust: trust({ service: ["ec2.amazonaws.com"] }),
      inline: [BUCKET_READ],
      lastUsed: daysAgo(200),
    });
    expect(one(detect({ ...inAccount([worker]) }), "role_idle").facts).toMatchObject({ consumer_scope: "complete" });
    for (const [collector, status, gap] of [
      ["ec2", "FAILED", "ec2_unread"],
      ["eks", "PARTIAL", "eks_unread"],
    ] as const) {
      const fs = detect({ ...inAccount([worker]), receipts: degrade(collector, status) });
      expect(withCheck(fs, "role_idle")).toEqual([]);
      expect(one(fs, "role_idle_consumer_unknown").facts).toMatchObject({
        consumer_gap: gap,
        consumer_scope: "partial",
      });
    }
    const lambda = role("fn", {
      trust: trust({ service: ["lambda.amazonaws.com"] }),
      inline: [BUCKET_READ],
      lastUsed: null,
    });
    // Only Lambda can assume it: its own check, still with the consumer status unknown and never role_idle.
    expect(one(detect(inAccount([lambda])), "role_service_trust_idle").facts).toMatchObject({
      consumer_gap: "service_consumers_unread",
      trust_services_only: true,
    });
    const issuer = "oidc.eks.us-east-1.amazonaws.com/id/NONRESIDENT00000000000000000000000";
    const irsa = role("irsa", {
      trust: trust({ federated: [oidc(issuer, "eks")] }),
      inline: [BUCKET_READ],
      lastUsed: null,
    });
    const fs = detect({
      ...inAccount([irsa, oidcProvider(issuer, "eks"), clusterRecord("cluster/elsewhere", h(issuer))]),
      clusters: [{ account: ACCOUNT, region: REGION, name: "elsewhere", resident: false }],
    });
    expect(one(fs, "role_idle_consumer_unknown").facts).toMatchObject({ consumer_gap: "k8s_not_resident" });
  });

  it("a consumer found is role_idle_consumer_attached with no non-use claim, for every join", () => {
    const ISSUER = "oidc.eks.us-east-1.amazonaws.com/id/RESIDENT0000000000000000000000000";
    const idle = (name: string, service: string) =>
      role(name, { trust: trust({ service: [service] }), inline: [BUCKET_READ], lastUsed: daysAgo(200) });
    const cases: [string, EvidenceRecord[]][] = [
      [
        "instance",
        [
          idle("r-instance", "ec2.amazonaws.com"),
          instanceProfile("p-instance", ["r-instance"]),
          instance("i-0a0a0a0a0a0a0a0a0", "p-instance", "running"),
        ],
      ],
      [
        "association",
        [
          idle("r-assoc", "ec2.amazonaws.com"),
          instanceProfile("p-assoc", ["r-assoc"]),
          profileAssociation("iip-assoc-0a0a0a0a0a0a0a0a0", "p-assoc"),
        ],
      ],
      ["node group", [idle("r-node", "ec2.amazonaws.com"), nodegroup("workers", "r-node")]],
      ["pod identity", [idle("r-pod", "pods.eks.amazonaws.com"), podIdentity("app", "r-pod")]],
      [
        "irsa",
        [
          role("r-irsa", {
            trust: trust({ federated: [oidc(ISSUER, "eks")] }),
            inline: [BUCKET_READ],
            lastUsed: daysAgo(200),
          }),
          oidcProvider(ISSUER, "eks"),
          serviceAccount("app", "r-irsa"),
        ],
      ],
      ["cluster role", [idle("r-cluster", "eks.amazonaws.com"), eksCluster("main", "r-cluster")]],
    ];
    for (const [name, evidence] of cases) {
      const f = one(detect(inAccount(evidence)), "role_idle_consumer_attached");
      expect(f.structural_nonuse, name).toBeUndefined();
      expect(f.facts.claims_nonuse, name).toBeUndefined();
      expect(f.facts.removal_path, name).toBe("detach_consumer");
      expect(f.evidence.length, name).toBeGreaterThan(1);
    }
  });

  it("outside trust: unconditioned is CRITICAL, conditioned and scoped HIGH; an unread organization decides nothing", () => {
    const fs = detect(externalTrustEstate());
    expect(withCheck(fs, "role_external_trust_idle").map((f) => [f.facts.known_external, f.severity.assigned])).toEqual(
      expect.arrayContaining([
        [false, "critical"],
        [true, "high"],
      ]),
    );
    const vendor = role("vendor", {
      trust: trust({ aws: [root(EXTERNAL_ACCOUNT)] }),
      inline: [BUCKET_READ],
      lastUsed: daysAgo(150),
    });
    const unread = detect({ evidence: [vendor], receipts: degrade("orgs", "FAILED") });
    expect(withCheck(unread, "role_external_trust_idle")).toEqual([]);
    expect(one(unread, "role_idle").facts).toMatchObject({ org_role: "unobserved", trust_external: false });
  });

  it("an idle scoped role trusted by a member is low, with one idle finding", () => {
    const peerRole = role("peer", {
      trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
      inline: [BUCKET_READ],
      lastUsed: daysAgo(200),
    });
    const findings = detect(inAccount([peerRole]));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: { assigned: "low" },
      facts: { trust_external: false, org_role: "management" },
    });
  });

  it("Principal * pinned to this organization by aws:PrincipalOrgID is no outside trust; unpinned or pinned elsewhere it is", () => {
    const orgId = (id: string): ConditionEntry[] => [
      { op: "StringEquals", key: "aws:PrincipalOrgID", values: [h32(id)] },
    ];
    const anyone = (name: string, condition?: ConditionEntry[]) =>
      role(name, {
        trust: trust({ any: true, ...(condition === undefined ? {} : { condition }) }),
        inline: [BUCKET_READ],
        created: daysAgo(500),
        lastUsed: daysAgo(200),
      });
    const pinned = detect(inAccount([anyone("org-pinned", orgId("o-example"))]));
    expect(checks(pinned)).toEqual(["role_idle"]);
    expect(one(pinned, "role_idle")).toMatchObject({
      severity: { assigned: "medium" },
      facts: { trust_external: false, org_role: "management" },
    });
    expect(one(detect(inAccount([anyone("open")])), "role_external_trust_idle")).toMatchObject({
      severity: { assigned: "critical" },
      facts: { trust_external: true, removal_path: "remove_statement" },
    });
    expect(checks(detect(inAccount([anyone("elsewhere", orgId("o-elsewhere"))])))).toEqual([
      "role_external_trust_idle",
    ]);
    // An organisation that was not read decides no pin either way: the statement is skipped as undecided and the role
    // falls to #1/#2 with org_role unobserved, rather than posting CRITICAL and resolving on the next OK day.
    const unread = detect({
      ...inAccount([anyone("unread", orgId("o-example")), anyone("unread-elsewhere", orgId("o-elsewhere"))]),
      receipts: degrade("orgs", "FAILED"),
    });
    expect(checks(unread)).toEqual(["role_idle", "role_idle"]);
    expect(unread.every((f) => f.facts.org_role === "unobserved" && f.facts.trust_external === false)).toBe(true);
    // With no organisation at all, nothing is inside one: the pin admits outsiders and the statement stands.
    const noOrg = detect({
      evidence: [anyone("no-org", orgId("o-example"))],
      receipts: v041Receipts().map((r) =>
        r.collector === "orgs" ? { ...r, status: "SKIPPED", reason: "NoOrganization", next_token_exhausted: false } : r,
      ),
    });
    expect(checks(noOrg)).toEqual(["role_external_trust_idle"]);
  });

  it("missing provider: SAML HIGH, an EKS issuer MEDIUM, a third-party issuer HIGH; present, nothing; dangling beside a live principal", () => {
    const leftovers = detect(samlLeftoversEstate());
    expect(checks(leftovers)).toEqual(Array(3).fill("role_trusts_missing_provider"));
    const present = detect({ evidence: [...(samlLeftoversEstate().evidence ?? []), samlProvider("Google")] });
    expect(withCheck(present, "role_trusts_missing_provider")).toEqual([]);
    expect(withCheck(present, "provider_untrusted")).toEqual([]);
    const gone = (name: string, issuer: string, kind: "eks" | "other") =>
      role(name, {
        trust: trust({ federated: [oidc(issuer, kind)] }),
        inline: [BUCKET_READ],
        lastUsed: null,
        created: daysAgo(300),
      });
    const eks = one(
      detect(
        inAccount([gone("irsa-gone", "oidc.eks.us-east-1.amazonaws.com/id/GONE0000000000000000000000000000", "eks")]),
      ),
      "role_trusts_missing_provider",
    );
    expect(eks).toMatchObject({
      severity: { assigned: "medium" },
      facts: { provider_kind: "oidc_eks", all_principals_dangling: true, absence_of: "iam.oidc_provider" },
    });
    const ci = one(
      detect(inAccount([gone("ci-gone", "token.actions.githubusercontent.com", "other")])),
      "role_trusts_missing_provider",
    );
    expect(ci.severity.assigned).toBe("high");
    const mixed = detect(
      inAccount([
        role("mixed", {
          trust: trust({ federated: [saml("Gone")] }, { aws: [root(ACCOUNT)] }),
          inline: [BUCKET_READ],
          lastUsed: null,
          created: daysAgo(300),
        }),
      ]),
    );
    expect(checks(mixed)).toEqual(["role_idle", "role_trusts_missing_provider"]);
    expect(one(mixed, "role_trusts_missing_provider").facts).toMatchObject({
      all_principals_dangling: false,
      removal_path: "remove_statement",
    });
  });

  it("worked examples, verbatim", () => {
    const sev = (fs: readonly Finding[], code: CheckCode) => one(fs, code).severity.assigned;
    expect(
      withCheck(detect(samlLeftoversEstate()), "role_trusts_missing_provider").map((f) => f.severity.assigned),
    ).toEqual(["high", "high", "high"]);
    const adminRole = role("admin", { trust: trust({ aws: [root(ACCOUNT)] }), attached: [ADMIN_ARN], lastUsed: null });
    expect(sev(detect(inAccount([adminRole])), "role_idle")).toBe("critical");
    const scopedRole = role("scoped", {
      trust: trust({ aws: [root(ACCOUNT)] }),
      inline: [BUCKET_READ],
      lastUsed: null,
    });
    expect(sev(detect(inAccount([scopedRole])), "role_idle")).toBe("medium");
    const reader = role("reader", {
      account: OTHER_ACCOUNT,
      trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
      inline: [doc(statement(["secretsmanager:GetSecretValue"]))],
      lastUsed: daysAgo(200),
    });
    expect(one(detect(inAccount([reader])), "role_idle")).toMatchObject({
      severity: { assigned: "high" },
      facts: { privilege: "data", org_role: "member" },
    });
    expect(sev(detect(idleRolesEstate()), "role_idle_consumer_unknown")).toBe("medium");
    const vendors = withCheck(detect(externalTrustEstate()), "role_external_trust_idle");
    expect(vendors.find((f) => f.facts.external_id_condition === true)?.severity.assigned).toBe("high");
    expect(vendors.find((f) => f.facts.external_id_condition === false)?.severity.assigned).toBe("critical");
    const users = detect(userCredentialsEstate());
    expect(
      withCheck(users, "user_password_idle").find(
        (f) => f.facts.mfa_active === false && f.facts.password_use_state === "used",
      )?.severity.assigned,
    ).toBe("high");
    expect(withCheck(users, "user_password_idle").find((f) => f.facts.mfa_active === true)?.severity.assigned).toBe(
      "medium",
    );
    const key = detect(
      inAccount([
        user("k", { account: OTHER_ACCOUNT }),
        accessKey("AKIAV041WORKEDEX0001", "k", { account: OTHER_ACCOUNT, status: "Active", lastUsed: daysAgo(50) }),
        reportRow("k", { account: OTHER_ACCOUNT, keys: [{ active: true, lastUsed: daysAgo(50) }] }),
      ]),
    );
    expect(sev(key, "user_access_key_idle")).toBe("high");
    const breakGlass = detect(dormantByDesignEstate());
    expect(sev(breakGlass, "role_idle")).toBe("medium");
    expect(sev(breakGlass, "dormant_by_design_used")).toBe("critical");
  });

  // A trust only AWS services can use has no consumer outside those services, and the service's own use of the
  // role is what RoleLastUsed records: idle is idle. LOW from the floor; a mixed trust keeps "consumer status
  // unknown", and an attached consumer keeps "still attached".
  it("routes a role only an AWS service can assume, idle, to its own LOW check; a mixed trust stays unknown", () => {
    const cfn = role("cdk-cfn-exec", {
      trust: trust({ service: ["cloudformation.amazonaws.com"] }),
      lastUsed: daysAgo(200),
    });
    const f = one(detect(inAccount([cfn])), "role_service_trust_idle");
    expect(f.severity.assigned).toBe("low");
    expect(f.facts).toMatchObject({
      trust_services_only: true,
      consumer_gap: "service_consumers_unread",
      claims_nonuse: true,
      removal_path: "quarantine_then_delete",
    });
    expect(f.title).toBe(TITLES.role_service_trust_idle);
    const two = role("chatbot-and-lambda", {
      trust: trust({ service: ["chatbot.amazonaws.com", "lambda.amazonaws.com"] }),
      lastUsed: null,
    });
    expect(one(detect(inAccount([two])), "role_service_trust_idle").facts.use_state).toBe("none_in_tracking_window");
    const mixed = role("lambda-or-account", {
      trust: trust({ service: ["lambda.amazonaws.com"], aws: [root(ACCOUNT)] }),
      lastUsed: daysAgo(200),
    });
    const m = one(detect(inAccount([mixed])), "role_idle_consumer_unknown");
    expect(m.facts.trust_services_only).toBe(false);
    // A service Warden reads the consumers of is judged on those consumers: role_idle, not this check.
    const ec2 = role("ec2-only", { trust: trust({ service: ["ec2.amazonaws.com"] }), lastUsed: daysAgo(200) });
    expect(checks(detect(inAccount([ec2])))).not.toContain("role_service_trust_idle");
  });

  it("classes: a service-linked role is LOW on its own check, an Identity Center role its own, neither a role_idle form", () => {
    const fs = detect(idleRolesEstate());
    expect(one(fs, "service_linked_role_idle").severity.assigned).toBe("low");
    expect(one(fs, "sso_role_idle").facts).toMatchObject({
      role_class: "sso_reserved",
      removal_path: "remove_assignment",
    });
    const admin = role("service-admin", {
      trust: trust({ service: ["ecs.amazonaws.com"] }),
      attached: [ADMIN_ARN],
      roleClass: "service_linked",
      lastUsed: daysAgo(200),
    });
    expect(one(detect(inAccount([admin])), "service_linked_role_idle").severity.assigned).toBe("low");
    for (const f of fs.filter(
      (x) => x.facts.role_class === "service_linked" || x.facts.role_class === "sso_reserved",
    )) {
      expect(String(f.facts.check)).not.toMatch(/^role_idle/);
    }
  });

  it("users: nothing on the clean estate (a key V-001 owns, a young Inactive key); a user in a group nobody read is unobserved_groups", () => {
    expect(detect(cleanEstate())).toEqual([]);
    const grouped = detect(
      inAccount([
        user("grouped", { account: OTHER_ACCOUNT, groups: ["developers"] }),
        reportRow("grouped", { account: OTHER_ACCOUNT }),
      ]),
    );
    expect(one(grouped, "user_no_credentials_idle")).toMatchObject({
      severity: { assigned: "low" },
      coverage_note:
        "group-inherited grants unobserved (an iam.group record was not read this run); SSH public keys and service-specific credentials unread (collector iam)",
      facts: { privilege: "unobserved_groups", groups: 1 },
    });
  });

  it("users: the tier counts what a group grants, and the group is cited beside the grant", () => {
    const member = (group: EvidenceRecord): Finding =>
      one(
        detect(
          inAccount([
            user("grouped", { account: OTHER_ACCOUNT, groups: ["developers"] }),
            reportRow("grouped", { account: OTHER_ACCOUNT }),
            group,
          ]),
        ),
        "user_no_credentials_idle",
      );
    const admins = groupRecord("developers", { account: OTHER_ACCOUNT, attached: [ADMIN_ARN] });
    const admin = member(admins);
    expect(admin).toMatchObject({
      severity: { assigned: "medium" },
      coverage_note: "SSH public keys and service-specific credentials unread (collector iam)",
      facts: { privilege: "admin", groups: 1 },
    });
    expect(admin.evidence[0]?.fields).toContain("material.GroupList_h");
    expect(admin.evidence.find((e) => e.ref === admins.eid)?.fields).toEqual([
      "material.AttachedManagedPolicies",
      "material.GroupName_h",
    ]);
    // A group that was read and grants nothing that ranks leaves the user scoped: no group note, no group citation.
    const readers = groupRecord("developers", {
      account: OTHER_ACCOUNT,
      inline: [doc(statement(["s3:ListBucket"], { resources: [h("arn:aws:s3:::logs")] }))],
    });
    const scoped = member(readers);
    expect(scoped).toMatchObject({
      severity: { assigned: "low" },
      coverage_note: "SSH public keys and service-specific credentials unread (collector iam)",
      facts: { privilege: "scoped", groups: 1 },
    });
    expect(scoped.evidence.map((e) => e.ref)).not.toContain(readers.eid);
  });

  it("a password never used (no_information) counts from when it was set: 3 days old nothing, 60 days idle", () => {
    const setDaysAgo = (days: number) =>
      detect(
        inAccount([
          user("newcomer", { account: OTHER_ACCOUNT, console: true, created: daysAgo(days) }),
          reportRow("newcomer", {
            account: OTHER_ACCOUNT,
            created: daysAgo(days),
            password: { lastUsed: "no_information", changed: daysAgo(days) },
          }),
        ]),
      );
    expect(setDaysAgo(3)).toEqual([]);
    expect(one(setDaysAgo(60), "user_password_idle")).toMatchObject({
      severity: { assigned: "high" },
      facts: { password_use_state: "no_information", idle_band: "400d_or_never", mfa_active: false },
    });
  });

  it("explains the lower grade for an idle non-production key without discounting an administrator", () => {
    for (const admin of [false, true]) {
      const who = user("k", { account: OTHER_ACCOUNT, attached: admin ? [ADMIN_ARN] : [] });
      const fs = detect(
        inAccount([
          { ...who, volatile: { ...who.volatile, NonProduction: true } },
          accessKey("AKIAV041WORKEDEX0001", "k", { account: OTHER_ACCOUNT, status: "Active", lastUsed: daysAgo(50) }),
          reportRow("k", { account: OTHER_ACCOUNT, keys: [{ active: true, lastUsed: daysAgo(50) }] }),
        ]),
      );
      const finding = one(fs, "user_access_key_idle");
      if (admin) {
        expect(finding.facts.lowered_by).toBeUndefined();
        expect(["high", "critical"]).toContain(finding.severity.assigned);
      } else {
        expect(finding.severity.assigned).toBe("medium");
        expect(finding.facts.lowered_by).toBe("non_production_tag");
        expect(finding.coverage_note).toContain("non-production");
        expect(finding.evidence).toContainEqual(
          expect.objectContaining({ ref: who.eid, fields: ["volatile.NonProduction"] }),
        );
      }
    }
  });

  it("keeps non-production keys at high outside member accounts and avoids lowering dormant-by-design keys twice", () => {
    const keyInput = (account: string) => {
      const who = user("k", { account });
      return [
        { ...who, volatile: { ...who.volatile, NonProduction: true } },
        accessKey("AKIAV041WORKEDEX0001", "k", { account, status: "Active", lastUsed: daysAgo(50) }),
        reportRow("k", { account, keys: [{ active: true, lastUsed: daysAgo(50) }] }),
      ];
    };
    const management = one(detect(inAccount(keyInput(ACCOUNT))), "user_access_key_idle");
    expect(management.severity.assigned).toBe("high");
    expect(management.facts.lowered_by).toBeUndefined();

    const standalone = one(detect({ evidence: keyInput(ACCOUNT) }), "user_access_key_idle");
    expect(standalone.severity.assigned).toBe("high");
    expect(standalone.facts.lowered_by).toBeUndefined();

    const byDesign = one(
      detect({
        ...inAccount(keyInput(OTHER_ACCOUNT)),
        policy: {
          dormant_by_design_h: [
            {
              h: h(`arn:aws:iam::${OTHER_ACCOUNT}:user/k`),
              kind: "break_glass",
              reviewed: "2026-08-20",
              expires: BY_DESIGN_EXPIRES,
            },
          ],
        },
      }),
      "user_access_key_idle",
    );
    expect(byDesign.severity.assigned).toBe("medium");
    expect(byDesign.facts.lowered_by).toBe("dormant_by_design");
  });

  it("dormant_by_design: the floor drops by one with I10's facts, a use after review alerts, a lapsed entry lowers nothing", () => {
    const fs = detect(dormantByDesignEstate());
    expect(one(fs, "role_idle")).toMatchObject({
      severity: { floor: "medium", assigned: "medium" },
      facts: {
        dormant_by_design: true,
        floor_without_allowlist: "high",
        dormant_by_design_expires: BY_DESIGN_EXPIRES,
        lowered_by: "dormant_by_design",
      },
    });
    expect(one(fs, "dormant_by_design_used")).toMatchObject({
      severity: { assigned: "critical", reasons: ["freshness"] },
      facts: { identity: "role", freshness_sensitive: true },
    });
    const lapsed = detect({
      ...inAccount([
        role("break-glass-l", {
          account: OTHER_ACCOUNT,
          trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
          attached: [ADMIN_ARN],
          lastUsed: daysAgo(150),
        }),
      ]),
      policy: {
        dormant_by_design_h: [
          {
            h: h(roleArn("break-glass-l", OTHER_ACCOUNT)),
            kind: "break_glass",
            reviewed: "2026-05-01",
            expires: "2026-07-30",
          },
        ],
      },
    });
    const f = one(lapsed, "role_idle");
    expect(f.severity.assigned).toBe("high");
    expect(f.facts).toMatchObject({ dormant_by_design: false, dormant_by_design_expired: true });
    expect(f.facts.floor_without_allowlist).toBeUndefined();
    expect(f.facts.lowered_by).toBeUndefined();
  });

  it("dormant_by_design dated after the run lowers nothing and hides no use", () => {
    const estate = dormantByDesignEstate();
    const future = (estate.policy?.dormant_by_design_h ?? []).map((e) => ({
      ...e,
      reviewed: "2027-01-01",
      expires: "2027-03-31",
    }));
    const fs = detect({ ...estate, policy: { dormant_by_design_h: future } });
    const idle = one(fs, "role_idle");
    expect(idle).toMatchObject({
      severity: { floor: "high", assigned: "high" },
      facts: { dormant_by_design: false, dormant_by_design_misdated: true },
    });
    expect(idle.facts.floor_without_allowlist).toBeUndefined();
    expect(one(fs, "dormant_by_design_used")).toMatchObject({
      severity: { assigned: "critical" },
      facts: { identity: "role", dormant_by_design_misdated: true },
    });
  });

  it("a short iam day still alerts on a declared or quarantined role's recorded use, beside the idle sibling's UNOBSERVED form", () => {
    const short: IamReceiptOpts = {
      status: "PARTIAL",
      reason: "Timeout",
      errors: [{ api: "iam:GetCredentialReport", code: "CredentialReportNotReady", count: 1 }],
    };
    const declared = detect(dormantByDesignEstate(), short);
    expect(checks(declared)).toEqual(["dormant_by_design_used", "role_use_unobserved"]);
    expect(one(declared, "dormant_by_design_used").severity.assigned).toBe("critical");
    expect(checks(detect(quarantineEstate(), short))).toEqual(["quarantined_role_assumed"]);

    // #10 and #20 stand on the record's own dates, so a lapsed entry on a role whose last use is older than the window
    // alerts on no day: the short receipt is not what makes a use recent.
    const lapsed = (usedDaysAgo: number): Partial<Input> => ({
      evidence: [
        ...orgRecords(),
        role("break-glass-lapsed", {
          account: OTHER_ACCOUNT,
          trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
          attached: [ADMIN_ARN],
          created: daysAgo(600),
          lastUsed: daysAgo(usedDaysAgo),
        }),
      ],
      policy: {
        dormant_by_design_h: [
          {
            h: h(roleArn("break-glass-lapsed", OTHER_ACCOUNT)),
            kind: "break_glass",
            reviewed: "2026-05-01",
            expires: "2026-07-30",
          },
        ],
      },
    });
    expect(checks(detect(lapsed(89)))).toEqual(["dormant_by_design_used"]);
    expect(checks(detect(lapsed(89), short))).toEqual(["dormant_by_design_used"]);
    expect(checks(detect(lapsed(91)))).toEqual(["role_idle"]);
    expect(checks(detect(lapsed(91), short))).toEqual(["role_use_unobserved"]);
  });

  it("quarantine: deny-all, the board's use finding and a use since posts; with no board history nothing does", () => {
    const q = quarantineEstate();
    expect(checks(detect(q))).toEqual(["quarantined_role_assumed"]);
    expect(detect({ evidence: q.evidence ?? [] })).toEqual([]);
  });

  it("instance profiles: empty is LOW, one on no instance is unattached, an unread ec2 region is one marker per account", () => {
    const fs = detect(instanceProfilesEstate());
    expect(one(fs, "instance_profile_empty").severity.assigned).toBe("low");
    expect(one(fs, "instance_profile_unattached").structural_nonuse).toMatchObject({ scope_complete: false });
    const dark = detect({ ...instanceProfilesEstate(), receipts: degrade("ec2", "FAILED") });
    expect(checks(dark)).toEqual(["instance_profile_empty", "instance_profile_scope_unobserved"]);
    expect(one(dark, "instance_profile_scope_unobserved")).toMatchObject({
      state: "UNOBSERVED",
      facts: { collector: "ec2", profiles_unjudged: 1, decidable: false },
    });
  });

  it("D12: a broader non-default version is HIGH in the management account, MEDIUM in a member; an idle Inactive key is LOW", () => {
    const fs = detect(policyVersionsEstate());
    expect(one(fs, "policy_version_broader_than_default")).toMatchObject({
      severity: { assigned: "high" },
      facts: { org_role: "management", broadest_tier: "admin", default_tier: "scoped", attached: true },
    });
    expect(one(fs, "user_inactive_key_idle").severity.assigned).toBe("low");
    const member = detect(
      inAccount([
        customerPolicy(
          "parked",
          [
            { document: WILDCARD_ADMIN_DOC, isDefault: false },
            { document: BUCKET_READ, isDefault: true },
          ],
          { account: OTHER_ACCOUNT, attachments: 0 },
        ),
      ]),
    );
    expect(one(member, "policy_version_broader_than_default")).toMatchObject({
      severity: { assigned: "medium" },
      facts: { attached: false },
    });
    const usedLately = detect(
      inAccount([
        user("recent-key"),
        accessKey("AKIAV041USEDLATELY01", "recent-key", { status: "Inactive", lastUsed: daysAgo(30) }),
        reportRow("recent-key", { keys: [{ active: false, lastUsed: daysAgo(30) }] }),
      ]),
    );
    expect(usedLately).toEqual([]);
  });

  it("reads no side-table string, and re-seeding every handle changes no fingerprint, title, fact or severity (I5)", () => {
    const source = readFileSync(new URL("./V-041.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|ua_class|\.text\b|expand\(/);
    const evidence = [...(idleRolesEstate().evidence ?? []), ...(userCredentialsEstate().evidence ?? []).slice(3)];
    const reseeded = evidence.map((r) => ({
      ...r,
      untrusted: Object.fromEntries(Object.keys(r.untrusted).map((k) => [k, "STR#9999"])),
    }));
    const view = (fs: readonly Finding[]) => fs.map((f) => [f.fingerprint, f.title, f.facts, f.severity]);
    expect(view(detect({ evidence: reseeded }))).toEqual(view(detect({ evidence })));
  });

  it("agrees with the rule contract, the catalog row, the templates, the console refusal list and I2's title rule", () => {
    expect(ruleContractViolations(V041)).toEqual([]);
    expect(catalogMismatches(V041, catalogEntry(loadCatalog(), "V-041"))).toEqual([]);
    const templates = loadTemplates().templates;
    expect(templates["R-16"]?.for).toContain("V-041");
    expect(templates["R-17"]?.for).toContain("V-041");
    for (const spec of Object.values(CHECKS)) for (const s of spec.sources) expect(V041.sources).toContain(s);
    expect(Object.keys(TITLES).sort()).toEqual([...CODES].sort());
    for (const t of Object.values(TITLES)) expect(t).not.toMatch(/\b(unused|dormant|removable)\b/i);
    expect([...(CLASS_ACCEPTANCE_REFUSED["V-041"] ?? [])].sort()).toEqual([...NO_CLASS_ACCEPTANCE].sort());
  });

  it("ships its fixtures on disk and they hold", () => {
    const declared = [...V041.fixtures.positive, ...V041.fixtures.negative, ...V041.fixtures.empty].sort();
    expect(
      v041Fixtures()
        .map((f) => f.path)
        .sort(),
    ).toEqual(declared);
    for (const [key, kind] of [
      ["positive", "positive"],
      ["negative", "negative"],
      ["empty", "empty"],
    ] as const) {
      for (const path of V041.fixtures[key]) {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(fixture.rule_id).toBe("V-041");
        expect(runFixture(V041, fixture).failures, path).toEqual([]);
      }
    }
  });
});

// ---- the quarantine hold (R-16's 14-day watch) and the citation cap ---------------------------------------------

describe("V-041 reads what the owner already did", () => {
  // An admin role in the management account nobody has used: CRITICAL by the rule's own arithmetic, which is what
  // a first run's criticals typically are.
  const parked = (extra: Partial<RoleSpec> = {}) => [
    ...orgRecords(),
    role("parked", {
      trust: trust({ aws: [root(ACCOUNT)] }),
      attached: [ADMIN_ARN],
      lastUsed: null,
      created: daysAgo(500),
      ...extra,
    }),
  ];

  it("a quarantined role with a removal date still ahead drops to the board and says when it goes", () => {
    const loud = detect(inAccount(parked()));
    const before = one(loud, "role_idle");
    expect(before.severity.assigned).toBe("critical");
    expect(before.facts.quarantined).toBe(false);

    const held = detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) })));
    const f = one(held, "role_idle");
    expect(f.facts.quarantined).toBe(true);
    expect(f.facts.quarantine_hold).toBe(true);
    expect(f.facts.quarantine_overdue).toBe(false);
    expect(f.facts.severity_without_quarantine).toBe("critical");
    expect(sevRank(f.severity.assigned)).toBeLessThanOrEqual(sevRank("medium"));
    // The date travels on the finding so its own words can carry it, as a day and nothing else.
    expect(String(f.facts.quarantine_delete_after)).toMatch(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/);
    // The deletion is not removal work while the watch runs; the row still stands on the board.
    expect(boardListed(f)).toBe(true);
    expect(boardRemovalWork(f)).toBe(false);
  });

  it("keeps other explicit restrictions when grading removal after quarantine", () => {
    const blocked = doc(statement(["iam:*"], { effect: "Deny" }));
    const before = one(detect(inAccount(parked({ inline: [blocked] }))), "role_idle");
    const overdue = one(
      detect(inAccount(parked({ inline: [DENY_ALL, blocked], deleteAfter: daysAgo(1) }))),
      "role_idle",
    );
    expect(before.facts.privilege).toBe("data");
    expect(overdue.facts.privilege).toBe(before.facts.privilege);
    expect(overdue.severity.assigned).toBe(before.severity.assigned);
  });

  it("the hold comes off the day the removal date passes, and the row is removal work again", () => {
    const overdue = detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAgo(1) })));
    const f = one(overdue, "role_idle");
    expect(f.facts.quarantine_hold).toBe(false);
    expect(f.facts.quarantine_overdue).toBe(true);
    expect(f.severity.assigned).toBe("critical");
    expect(f.facts.severity_without_quarantine).toBeUndefined();
    expect(boardRemovalWork(f)).toBe(true);
  });

  it("a removal date past R-16's watch holds nothing: the value comes off a tag anyone with iam:TagRole can write", () => {
    // Deny-all now, cheap and reversible by whoever set it, plus a far-dated tag, held a CRITICAL at MEDIUM and
    // out of every removal prompt indefinitely — a persistence shape whose only surface was a board row reading
    // "removal due 2126-08-15". 14 days is R-16's watch and a week of slack rides on it.
    for (const days of [40, 365, 36500]) {
      const f = one(
        detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(days) }))),
        "role_idle",
      );
      expect(f.facts.quarantine_hold, String(days)).toBe(false);
      expect(f.facts.quarantine_scheduled, String(days)).toBe(true);
      expect(f.facts.quarantine_overdue, String(days)).toBe(false);
      expect(f.severity.assigned, String(days)).toBe("critical");
      expect(boardRemovalWork(f), String(days)).toBe(true);
      expect(Number(f.facts.quarantine_horizon_days), String(days)).toBeGreaterThan(20);
    }
    // Inside the watch, and a little past it, the hold still holds: a removal dated a week late is not an attack.
    for (const days of [1, 14, 20]) {
      const f = one(
        detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(days) }))),
        "role_idle",
      );
      expect(f.facts.quarantine_hold, String(days)).toBe(true);
      expect(f.facts.quarantine_horizon_days, String(days)).toBeUndefined();
    }
  });

  it("the quarantine phase is in the fingerprint, so the day the date passes posts instead of persisting", () => {
    // The clock crosses the tag and nothing about the role moves: no cited field changed, so the overdue CRITICAL
    // was not CHANGED, and PERSISTING is not an item state. Up to six days of silence on the one day the rule's
    // own comment says an operator must see it. V-004 put its phase in the fingerprint for the same reason.
    const held = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) }))),
      "role_idle",
    );
    const over = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAgo(1) }))),
      "role_idle",
    );
    const far = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(365) }))),
      "role_idle",
    );
    const undated = one(detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ] }))), "role_idle");
    const prints = [held, over, far, undated].map((f) => f.fingerprint);
    expect(new Set(prints).size).toBe(4);
    // And the fingerprint is recomputable from the finding alone: the rule's own function agrees.
    for (const f of [held, over, far, undated]) expect(V041.fingerprint(f)).toBe(f.fingerprint);
    // A role with no quarantine at all keys as it always did — the phase rides only on a judged quarantine.
    const plain = one(detect(inAccount(parked())), "role_idle");
    expect(V041.fingerprint(plain)).toBe(plain.fingerprint);
  });

  it("a quarantine with no removal date holds nothing and says so", () => {
    const f = one(detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ] }))), "role_idle");
    expect(f.facts.quarantined).toBe(true);
    expect(f.facts.quarantine_scheduled).toBe(false);
    expect(f.facts.quarantine_hold).toBe(false);
    expect(f.severity.assigned).toBe("critical");
  });

  it("a quarantined role that was used still raises its own CRITICAL, untouched by the hold", () => {
    const found = detect(quarantineEstate());
    const assumed = one(found, "quarantined_role_assumed");
    expect(assumed.severity.assigned).toBe("critical");
    expect(assumed.facts.quarantine_hold).toBeUndefined();
    expect(assumed.facts.freshness_sensitive).toBe(true);
  });

  it("the removal date is cited, so moving it moves the finding rather than extending the hold in silence", () => {
    const f = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) }))),
      "role_idle",
    );
    expect(f.evidence[0]?.fields).toContain("material.QuarantineDeleteAfter");
    expect(citedFieldsChanged(["material.QuarantineDeleteAfter"], f.evidence[0]?.fields ?? [])).toBe(true);
  });

  // Two users an operator had already locked (deny-all, delete-after) stood at HIGH for a fortnight beside the
  // quarantined roles the board was holding at MEDIUM: the hold read RolePolicyList and nothing else.
  const lockedUser = (extra: { inline?: RoleSpec["inline"]; deleteAfter?: string }) => [
    ...orgRecords(),
    user("pay-signer", { attached: [ADMIN_ARN], created: daysAgo(500), ...extra }),
    reportRow("pay-signer", { created: daysAgo(500) }),
  ];

  it("a quarantined user is held like a quarantined role, and comes back the day its removal date passes", () => {
    const before = one(detect(inAccount(lockedUser({}))), "user_no_credentials_idle");
    expect(before.facts.quarantined).toBeUndefined();
    expect(sevRank(before.severity.assigned)).toBeGreaterThan(sevRank("medium"));

    const held = one(
      detect(inAccount(lockedUser({ inline: [DENY_ALL], deleteAfter: daysAhead(6) }))),
      "user_no_credentials_idle",
    );
    expect(held.facts.quarantined).toBe(true);
    expect(held.facts.quarantine_hold).toBe(true);
    expect(held.facts.severity_without_quarantine).toBe(before.severity.assigned);
    expect(sevRank(held.severity.assigned)).toBeLessThanOrEqual(sevRank("medium"));
    expect(String(held.facts.quarantine_delete_after)).toMatch(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/);
    // An edited removal date moves the finding, as it does for a role.
    expect(held.evidence[0]?.fields).toContain("material.QuarantineDeleteAfter");

    const overdue = one(
      detect(inAccount(lockedUser({ inline: [DENY_ALL], deleteAfter: daysAgo(1) }))),
      "user_no_credentials_idle",
    );
    expect(overdue.facts.quarantine_hold).toBe(false);
    expect(overdue.facts.quarantine_overdue).toBe(true);
    expect(overdue.severity.assigned).toBe(before.severity.assigned);

    // A deny that is narrower than R-16's, or a date with no deny-all behind it, holds nothing.
    const tagOnly = one(detect(inAccount(lockedUser({ deleteAfter: daysAhead(6) }))), "user_no_credentials_idle");
    expect(tagOnly.facts.quarantine_hold).toBeUndefined();
    expect(tagOnly.severity.assigned).toBe(before.severity.assigned);
  });

  // A credential-less user holding kms:Sign on every key in the account: the privilege join is what can run to
  // hundreds of citations and tens of KB a finding.
  const signerOverEveryKey = (n: number): EvidenceRecord[] => [
    user("signer-many", { inline: [doc(statement(["kms:Sign"]))], created: daysAgo(400) }),
    reportRow("signer-many", { created: daysAgo(400) }),
    ...Array.from({ length: n }, (_, i) =>
      signingKeyRecord(`0f0e0d0c-0b0a-4908-8706-05040302${String(i).padStart(4, "0")}`),
    ),
  ];

  it("caps the records one finding cites, deterministically, and says how many matched", () => {
    const found = detect(inAccount(signerOverEveryKey(40)));
    const f = one(found, "user_no_credentials_idle");
    expect(f.evidence.length).toBe(26);
    expect(f.resources.length).toBe(f.evidence.length);
    expect(f.facts.evidence_truncated).toBe(true);
    expect(Number(f.facts.evidence_joined)).toBeGreaterThan(f.evidence.length);
    // Deterministic: the same estate cites the same records, in the same order, on every run, and the cap moves
    // no fingerprint — the condition keys never read the citation list.
    const again = one(detect(inAccount(signerOverEveryKey(40))), "user_no_credentials_idle");
    expect(again.evidence.map((e) => e.ref)).toEqual(f.evidence.map((e) => e.ref));
    const small = one(detect(inAccount(signerOverEveryKey(3))), "user_no_credentials_idle");
    expect(small.facts.evidence_truncated).toBeUndefined();
    expect(small.fingerprint).toBe(f.fingerprint);
  });
});

// ---- per-account aggregates -------------------------------------------------------------------------------------

// Every rule output is free of side-table handles outside `resources` (I5), and an aggregate's facts carry no name,
// ARN or account id of the identities it stands for: they travel as handles, through `resources`, or not at all.
const HANDLE_RE = /\b(res|user)-[0-9]+\b|STR#/;
function expectNoHandles(f: Finding, names: readonly string[] = []): void {
  expect(f.title).not.toMatch(HANDLE_RE);
  expect(f.coverage_note ?? "").not.toMatch(HANDLE_RE);
  for (const [key, value] of Object.entries(f.facts)) {
    expect(["string", "number", "boolean"], key).toContain(typeof value);
    if (typeof value !== "string") continue;
    expect(value, key).not.toMatch(HANDLE_RE);
    expect(value, key).not.toMatch(/arn:|[0-9]{12}|\//);
    for (const name of names) expect(value, key).not.toContain(name);
  }
  expect(V041.fingerprint(f)).toBe(f.fingerprint);
  expect(FindingSchema.safeParse(f).success).toBe(true);
}

describe("V-041 reports floor-level identities of one check once per account", () => {
  const linked = (name: string, account = ACCOUNT): EvidenceRecord =>
    role(name, {
      account,
      trust: trust({ service: ["elasticbeanstalk.amazonaws.com"] }),
      roleClass: "service_linked",
      lastUsed: daysAgo(120),
    });
  const fn = (name: string, extra: Partial<RoleSpec> = {}): EvidenceRecord =>
    role(name, {
      account: OTHER_ACCOUNT,
      trust: trust({ service: ["lambda.amazonaws.com"] }),
      inline: [BUCKET_READ],
      lastUsed: null,
      created: daysAgo(300),
      ...extra,
    });
  const eids = (records: readonly EvidenceRecord[]): string[] => records.map((r) => r.eid).sort();

  it("two identities at the floor are one finding: plural title, the members cited in eid order, the count a fact", () => {
    const members = [linked("linked-a"), linked("linked-b")];
    const f = one(detect(inAccount(members)), "service_linked_role_idle");
    expect(f.title).toBe(AGGREGATE_TITLES.service_linked_role_idle);
    expect(V041.titles).toContain(f.title);
    expect(f.facts).toEqual({
      check: "service_linked_role_idle",
      identities: 2,
      role_class: "service_linked",
      org_role: "management",
      quarantined: false,
      removal_path: "delete_via_service",
    });
    expect(f.evidence.map((e) => e.ref)).toEqual(eids(members));
    expect(f.resources.map((r) => r.handle).sort()).toEqual(members.map((r) => r.resource.handle).sort());
    expect(f.evidence.every((e) => e.fields.includes("material.RoleLastUsedRead"))).toBe(true);
    expect(f.severity).toMatchObject({ floor: "low", ceiling: "medium", assigned: "low" });
    expect(f.account).toBe(ACCOUNT);
    expect(f.remediation_template).toBe("R-16");
    expect(boardListed(f)).toBe(true);
    expect(boardRemovalWork(f)).toBe(true);
  });

  it("one identity is the finding it always was", () => {
    const record = linked("linked-only");
    const f = one(detect(inAccount([record])), "service_linked_role_idle");
    expect(f.title).toBe(TITLES.service_linked_role_idle);
    expect(f.facts.identities).toBeUndefined();
    expect(f.facts.idle_band).toBe("90d");
    expect(f.evidence.map((e) => e.ref)).toEqual([record.eid]);
    // One per account is still one: the second account's role is not a second member of the first's.
    const split = withCheck(
      detect(inAccount([linked("linked-here"), linked("linked-there", OTHER_ACCOUNT)])),
      "service_linked_role_idle",
    );
    expect(split.map((x) => [x.title, x.facts.identities])).toEqual([
      [TITLES.service_linked_role_idle, undefined],
      [TITLES.service_linked_role_idle, undefined],
    ]);
  });

  it("an identity raised above the floor keeps its own finding and is no member", () => {
    const members = [fn("fn-a"), fn("fn-b"), fn("fn-c")];
    const admin = fn("fn-admin", { inline: [], attached: [ADMIN_ARN] });
    const found = withCheck(detect(inAccount([...members, admin])), "role_service_trust_idle");
    expect(found).toHaveLength(2);
    const aggregate = found.find((f) => f.facts.identities !== undefined) as Finding;
    const single = found.find((f) => f.facts.identities === undefined) as Finding;
    expect(aggregate.facts.identities).toBe(3);
    expect(aggregate.title).toBe(AGGREGATE_TITLES.role_service_trust_idle);
    expect(aggregate.evidence.map((e) => e.ref)).toEqual(eids(members));
    expect(aggregate.severity.assigned).toBe("low");
    // I2: the plural keeps the suffix its incomplete consumer scope requires, and the structural block with it.
    expect(aggregate.title).toMatch(/consumer status unknown$/);
    expect(aggregate.facts.claims_nonuse).toBe(true);
    expect(aggregate.structural_nonuse).toMatchObject({ scope_complete: false, resource_policy_ref: false });
    expect(single.title).toBe(TITLES.role_service_trust_idle);
    expect(single.evidence[0]?.ref).toBe(admin.eid);
    expect(single.facts.privilege).toBe("admin");
    expect(sevRank(single.severity.assigned)).toBeGreaterThan(sevRank("low"));
  });

  it("an allowlist entry or a quarantine judged on one identity keeps it apart, facts and fingerprint as before", () => {
    const members = [fn("fn-a"), fn("fn-b")];
    const held = fn("fn-held", { inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) });
    const declared = fn("fn-declared");
    const found = withCheck(
      detect({
        ...inAccount([...members, held, declared]),
        policy: {
          dormant_by_design_h: [
            {
              h: h(roleArn("fn-declared", OTHER_ACCOUNT)),
              kind: "bootstrap",
              reviewed: "2026-08-20",
              expires: BY_DESIGN_EXPIRES,
            },
          ],
        },
      }),
      "role_service_trust_idle",
    );
    const byAnchor = (record: EvidenceRecord): Finding =>
      found.find((f) => f.facts.identities === undefined && f.evidence[0]?.ref === record.eid) as Finding;
    expect(found).toHaveLength(3);
    expect(found.find((f) => f.facts.identities !== undefined)?.evidence.map((e) => e.ref)).toEqual(eids(members));
    expect(byAnchor(held).facts).toMatchObject({ quarantined: true, quarantine_hold: true });
    expect(boardRemovalWork(byAnchor(held))).toBe(false);
    expect(byAnchor(declared).facts).toMatchObject({ dormant_by_design: true, floor_without_allowlist: "low" });
    expect(boardRemovalWork(byAnchor(declared))).toBe(false);
  });

  it("the fingerprint is the account's and the check's: a member more moves the citations and nothing else", () => {
    const two = one(detect(inAccount([linked("linked-a"), linked("linked-b")])), "service_linked_role_idle");
    const three = one(
      detect(inAccount([linked("linked-a"), linked("linked-b"), linked("linked-c")])),
      "service_linked_role_idle",
    );
    expect(three.facts.identities).toBe(3);
    expect(three.fingerprint).toBe(two.fingerprint);
    expect(three.finding_id).toBe(two.finding_id);
    expect(three.title).toBe(two.title);
    // A different anchor does not move it either: the first member by eid leaving is a membership change like any.
    const others = one(detect(inAccount([linked("linked-y"), linked("linked-z")])), "service_linked_role_idle");
    expect(others.evidence[0]?.ref).not.toBe(two.evidence[0]?.ref);
    expect(others.fingerprint).toBe(two.fingerprint);
    // Another account, another check and the single finding are each a different board entry.
    const there = one(
      detect(inAccount([linked("linked-a", OTHER_ACCOUNT), linked("linked-b", OTHER_ACCOUNT)])),
      "service_linked_role_idle",
    );
    const trusts = one(detect(inAccount([fn("fn-a"), fn("fn-b")])), "role_service_trust_idle");
    const single = one(detect(inAccount([linked("linked-a")])), "service_linked_role_idle");
    expect(new Set([two.fingerprint, there.fingerprint, trusts.fingerprint, single.fingerprint]).size).toBe(4);
    for (const f of [two, three, others, there, trusts, single]) expect(V041.fingerprint(f)).toBe(f.fingerprint);
  });

  it("cites 25 members at most, says how many there are, and cuts the same way on every run", () => {
    const many = Array.from({ length: 30 }, (_, i) => linked(`linked-${String(i).padStart(2, "0")}`));
    const f = one(detect(inAccount(many)), "service_linked_role_idle");
    expect(f.evidence).toHaveLength(25);
    expect(f.resources).toHaveLength(25);
    expect(f.evidence.map((e) => e.ref)).toEqual(eids(many).slice(0, 25));
    expect(f.facts).toMatchObject({ identities: 30, evidence_joined: 30, evidence_truncated: true });
    const again = one(detect(inAccount([...many].reverse())), "service_linked_role_idle");
    expect(again.evidence).toEqual(f.evidence);
    const whole = one(detect(inAccount(many.slice(0, 25))), "service_linked_role_idle");
    expect(whole.evidence).toHaveLength(25);
    expect(whole.facts.evidence_truncated).toBeUndefined();
    expect(whole.facts.evidence_joined).toBeUndefined();
  });

  it("users and instance profiles fold the same way, each under its own runbook and its own words", () => {
    const account = OTHER_ACCOUNT;
    const left = ["left-a", "left-b"].flatMap((name) => [
      user(name, { account, inline: [BUCKET_READ], created: daysAgo(200) }),
      reportRow(name, { account, created: daysAgo(200) }),
    ]);
    const spare = [
      role("worker-s", {
        account,
        trust: trust({ service: ["ec2.amazonaws.com"] }),
        inline: [BUCKET_READ],
        profiles: ["spare-p1", "spare-p2"],
      }),
      instanceProfile("spare-p1", ["worker-s"], account),
      instanceProfile("spare-p2", ["worker-s"], account),
    ];
    const found = detect(inAccount([...left, ...spare]));
    expect(checks(found)).toEqual(["instance_profile_unattached", "user_no_credentials_idle"]);
    const users = one(found, "user_no_credentials_idle");
    expect(users.title).toBe(AGGREGATE_TITLES.user_no_credentials_idle);
    expect(users.facts).toEqual({
      check: "user_no_credentials_idle",
      identities: 2,
      org_role: "member",
      keys_active: 0,
      ssh_public_keys_read: false,
      service_specific_credentials_read: false,
      removal_path: "quarantine_then_delete",
    });
    expect(users.evidence.map((e) => e.ref)).toEqual(eids(left.filter((r) => r.kind === "iam.user")));
    expect(users.remediation_template).toBe("R-17");
    expect(users.coverage_note).toBe("SSH public keys and service-specific credentials unread (collector iam)");
    const profiles = one(found, "instance_profile_unattached");
    expect(profiles.title).toBe(AGGREGATE_TITLES.instance_profile_unattached);
    expect(profiles.facts).toMatchObject({ identities: 2, consumer_instances: 0, launch_templates_read: false });
    expect(profiles.structural_nonuse).toMatchObject({ scope_complete: false });
    expect(profiles.evidence.map((e) => e.ref)).toEqual(eids(spare.filter((r) => r.kind === "iam.instance_profile")));
  });

  it("no name, ARN, account id or handle of a member reaches the facts, the title or the note (I5)", () => {
    const found = detect(aggregatesEstate());
    const aggregates = found.filter((f) => f.facts.identities !== undefined);
    expect(aggregates.map((f) => f.title).sort()).toEqual(Object.values(AGGREGATE_TITLES).sort());
    const names = ["linked-a", "fn-a", "left-a", "spare-p1", "worker-s", ACCOUNT, OTHER_ACCOUNT];
    for (const f of found) expectNoHandles(f, names);
    for (const t of Object.values(AGGREGATE_TITLES)) expect(t).not.toMatch(/\b(unused|dormant|removable)\b/i);
  });

  // The board as the previous run left it: every finding standing.
  const boardOf = (findings: readonly Finding[]): Finding[] =>
    findings.map((f) => ({
      ...f,
      state: f.state === "UNOBSERVED" ? "UNOBSERVED" : "PERSISTING",
      first_seen: daysAgo(30),
      last_seen: daysAgo(1),
      age_days: 29,
    }));
  const idleUser = (name: string, extra: { inline?: RoleSpec["inline"]; deleteAfter?: string } = {}) => [
    user(name, { account: OTHER_ACCOUNT, inline: [BUCKET_READ], created: daysAgo(200), ...extra }),
    reportRow(name, { account: OTHER_ACCOUNT, created: daysAgo(200) }),
  ];
  const citing = (findings: readonly Finding[], record: EvidenceRecord): Finding[] =>
    findings.filter(
      (f) => f.facts.check === "user_no_credentials_idle" && f.evidence.some((e) => e.ref === record.eid),
    );

  it("an identity that did not change keeps its fingerprint when its account's entry shrinks to it", () => {
    const [stays] = idleUser("left-a");
    const first = detect(inAccount([...idleUser("left-a"), ...idleUser("left-b")]));
    const entry = one(first, "user_no_credentials_idle");
    expect(entry.facts.identities).toBe(2);
    const board = boardOf(first);

    // left-b's inactive key did not answer GetAccessKeyLastUsed this run: a read gap, not a change to either user.
    // left-a's records are byte-identical, so its board entry must be the one that reports it.
    const unread = accessKey("AKIAV041FLAP0000KEY1", "left-b", {
      account: OTHER_ACCOUNT,
      status: "Inactive",
      created: daysAgo(150),
      read: false,
    });
    const gap = detect({
      ...inAccount([...idleUser("left-a"), ...idleUser("left-b"), unread]),
      history: { baseline: board },
    });
    const [held] = citing(gap, stays as EvidenceRecord);
    expect(held?.fingerprint).toBe(entry.fingerprint);
    expect(held?.finding_id).toBe(entry.finding_id);
    expect(held?.facts).toMatchObject({ identities: 1, board_held: "aggregate" });
    expect(held === undefined ? undefined : V041.fingerprint(held)).toBe(held?.fingerprint);
    expect(held?.evidence.map((e) => e.ref)).toEqual([stays?.eid]);
    // The unread user and its key are the run's UNOBSERVED markers, never silently dropped.
    expect(
      withCheck(gap, "user_credential_use_unobserved")
        .map((f) => f.facts.marker)
        .sort(),
    ).toEqual(["account", "key"]);

    // The read comes back: the entry is the same board entry with both members again, and says nothing was held.
    const back = detect({
      ...inAccount([...idleUser("left-a"), ...idleUser("left-b")]),
      history: { baseline: boardOf(gap) },
    });
    const whole = one(back, "user_no_credentials_idle");
    expect(whole.fingerprint).toBe(entry.fingerprint);
    expect(whole.facts.identities).toBe(2);
    expect(whole.facts.board_held).toBeUndefined();

    // The owner quarantines left-b (R-16): it leaves the entry for a held finding of its own, and left-a stays put.
    const quarantined = detect({
      ...inAccount([
        ...idleUser("left-a"),
        ...idleUser("left-b", { inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) }),
      ]),
      history: { baseline: board },
    });
    const users = withCheck(quarantined, "user_no_credentials_idle");
    expect(users).toHaveLength(2);
    expect(citing(quarantined, stays as EvidenceRecord).map((f) => f.fingerprint)).toEqual([entry.fingerprint]);
    expect(users.find((f) => f.fingerprint !== entry.fingerprint)?.facts.quarantine_hold).toBe(true);

    // With no board the same estate is the single finding it always was: the hold is the board's, never the rule's.
    const fresh = one(
      detect(inAccount([...idleUser("left-a"), ...idleUser("left-b"), unread])),
      "user_no_credentials_idle",
    );
    expect(fresh.facts.identities).toBeUndefined();
    expect(fresh.facts.board_held).toBeUndefined();
    expect(fresh.title).toBe(TITLES.user_no_credentials_idle);
  });

  it("an identity the board reports on its own keeps that finding when it drops back to the floor", () => {
    // left-c signs: kms:Sign on every key of its account is the funds tier, raised out of the entry. A run whose KMS
    // read missed the key ranks it scoped and at the floor; its own board finding must stay its board entry.
    const signer = user("left-c", {
      account: OTHER_ACCOUNT,
      inline: [doc(statement(["kms:Sign"]))],
      created: daysAgo(200),
    });
    const signerRow = reportRow("left-c", { account: OTHER_ACCOUNT, created: daysAgo(200) });
    const key = signingKeyRecord("0f0e0d0c-0b0a-4908-8706-0504030277aa", { account: OTHER_ACCOUNT });
    const estate = [...idleUser("left-a"), ...idleUser("left-b"), signer, signerRow];
    const first = detect(inAccount([...estate, key]));
    const [own] = citing(first, signer);
    expect(own?.facts.identities).toBeUndefined();
    expect(own?.facts.privilege).toBe("funds");
    const entry = first.find((f) => f.facts.check === "user_no_credentials_idle" && f.facts.identities === 2);
    expect(entry).toBeDefined();

    const missed = detect({ ...inAccount(estate), history: { baseline: boardOf(first) } });
    const [kept] = citing(missed, signer);
    expect(kept?.fingerprint).toBe(own?.fingerprint);
    expect(kept?.facts).toMatchObject({ privilege: "scoped", board_held: "apart" });
    expect(kept?.facts.identities).toBeUndefined();
    expect(kept === undefined ? undefined : V041.fingerprint(kept)).toBe(kept?.fingerprint);
    // The entry it would have joined is unchanged: same fingerprint, the same two members.
    const still = missed.find((f) => f.facts.identities !== undefined && f.facts.check === "user_no_credentials_idle");
    expect(still?.fingerprint).toBe(entry?.fingerprint);
    expect(still?.facts.identities).toBe(2);

    // Without a standing entry for the account, a floor-level identity folds as it always did.
    const cold = detect(inAccount(estate));
    expect(citing(cold, signer).map((f) => f.facts.identities)).toEqual([3]);
  });

  it("a quarantine that did not hold still alerts when the board knew the role only through its account's aggregate", () => {
    const idle = [fn("fn-a"), fn("fn-b")];
    const reported = one(detect(inAccount(idle)), "role_service_trust_idle");
    expect(reported.facts.identities).toBe(2);
    const board: Finding = {
      ...reported,
      state: "PERSISTING",
      first_seen: daysAgo(30),
      last_seen: daysAgo(1),
      age_days: 29,
    };
    const assumed = fn("fn-a", { inline: [DENY_ALL, BUCKET_READ], created: daysAgo(300), lastUsed: hoursAgo(1) });
    const stranger = fn("fn-new", { inline: [DENY_ALL, BUCKET_READ], created: daysAgo(300), lastUsed: hoursAgo(1) });
    const found = detect({
      ...inAccount([assumed, idle[1] as EvidenceRecord, stranger]),
      history: { baseline: [board] },
    });
    const alert = one(found, "quarantined_role_assumed");
    expect(alert.evidence[0]?.ref).toBe(assumed.eid);
    expect(alert.severity.assigned).toBe("critical");
  });
});
