import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { FindingProjection } from "../../llm/project.js";
import { findingClaimText } from "../../llm/verify.js";
import {
  citedFieldsChanged,
  type EvidenceKind,
  type EvidenceRecord,
  type Finding,
  Finding as FindingSchema,
  sevRank,
  sha256Hex,
} from "../../model/index.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { policyDocumentsStated } from "../../normalise/iam-posture-fields.js";
import { CLASS_ACCEPTANCE_REFUSED } from "../../policy/bind.js";
import { boardInput } from "../../render/__fixtures__/digest.js";
import { renderDigest } from "../../render/index.js";
import { buildBoardReply } from "../../render/layouts.js";
import { copyFor } from "../../render/templates.js";
import { boardListed, boardRemovalWork, DigestInput } from "../../render/types.js";
import { boardInputOf, parkedOf, whatSegments } from "../../run/digest.js";
import { parseTickRecords, serialiseTickRecords } from "../../run/tick-records.js";
import { seededRng } from "../../testing/rng.js";
import { ACCOUNT, NOW, OTHER_ACCOUNT, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { signingKeyRecord } from "../__fixtures__/privilege.js";
import { clusterRecord, EXTERNAL_ACCOUNT, externalIdCondition, h32, orgRecords } from "../__fixtures__/V-009.js";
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
  awsManagedPolicy,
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
  MANAGED_MEMBER,
  managementAccessEstate,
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

// Every line of the weekly removal order a board of these findings alone would carry.
function removalLines(...findings: Finding[]): string[] {
  const raw = {
    ...boardInput(),
    board: boardInputOf(findings, new Map(), new HandleTable({ rng: seededRng(5) }), [], NOW),
  };
  const input = DigestInput.parse(raw);
  expect(input.board?.open).toHaveLength(findings.length);
  const { handles: table, accounts, packs, detector_packs } = input;
  const reply = buildBoardReply(input, { table, accounts, packs, detector_packs });
  return reply?.work_order?.tasks.flatMap((t) => t.findings) ?? [];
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
    expect(one(at(daysAgo(120), null), "role_idle_consumer_unknown").facts).toMatchObject({
      use_state: "never_since_creation",
      age_band: "90d",
      idle_band: "400d_or_never",
    });
    expect(one(at(daysAgo(500), null), "role_idle_consumer_unknown").facts).toMatchObject({
      use_state: "none_in_tracking_window",
      age_band: "400d_or_never",
    });
    expect(one(at(daysAgo(500), daysAgo(91)), "role_idle_consumer_unknown").facts).toMatchObject({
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
    const fa = one(detect(inAccount([a])), "role_idle_consumer_unknown");
    const fb = one(detect(inAccount([b])), "role_idle_consumer_unknown");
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
    expect(one(unread, "role_idle_consumer_unknown").facts).toMatchObject({
      org_role: "unobserved",
      trust_external: false,
    });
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
    expect(checks(pinned)).toEqual(["role_idle_consumer_unknown"]);
    expect(one(pinned, "role_idle_consumer_unknown")).toMatchObject({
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
    expect(checks(unread)).toEqual(["role_idle_consumer_unknown", "role_idle_consumer_unknown"]);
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
    expect(checks(mixed)).toEqual(["role_idle_consumer_unknown", "role_trusts_missing_provider"]);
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
    expect(sev(detect(inAccount([adminRole])), "role_idle_consumer_unknown")).toBe("critical");
    const scopedRole = role("scoped", {
      trust: trust({ aws: [root(ACCOUNT)] }),
      inline: [BUCKET_READ],
      lastUsed: null,
    });
    expect(sev(detect(inAccount([scopedRole])), "role_idle_consumer_unknown")).toBe("medium");
    const reader = role("reader", {
      account: OTHER_ACCOUNT,
      trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
      inline: [doc(statement(["secretsmanager:GetSecretValue"]))],
      lastUsed: daysAgo(200),
    });
    expect(one(detect(inAccount([reader])), "role_idle_consumer_unknown")).toMatchObject({
      severity: { assigned: "high" },
      facts: { privilege: "data", org_role: "member" },
    });
    expect(withCheck(detect(idleRolesEstate()), "role_idle_consumer_unknown").map((f) => f.severity.assigned)).toEqual([
      "medium",
      "medium",
    ]);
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
    expect(sev(breakGlass, "role_idle_consumer_unknown")).toBe("medium");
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
    expect(one(fs, "role_idle_consumer_unknown")).toMatchObject({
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
    const f = one(lapsed, "role_idle_consumer_unknown");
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
    const idle = one(fs, "role_idle_consumer_unknown");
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
    expect(checks(detect(lapsed(91)))).toEqual(["role_idle_consumer_unknown"]);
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
    const before = one(loud, "role_idle_consumer_unknown");
    expect(before.severity.assigned).toBe("critical");
    expect(before.facts.quarantined).toBe(false);

    const held = detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) })));
    const f = one(held, "role_idle_consumer_unknown");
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
    const before = one(detect(inAccount(parked({ inline: [blocked] }))), "role_idle_consumer_unknown");
    const overdue = one(
      detect(inAccount(parked({ inline: [DENY_ALL, blocked], deleteAfter: daysAgo(1) }))),
      "role_idle_consumer_unknown",
    );
    expect(before.facts.privilege).toBe("data");
    expect(overdue.facts.privilege).toBe(before.facts.privilege);
    expect(overdue.severity.assigned).toBe(before.severity.assigned);
  });

  it("the hold comes off the day the removal date passes, and the row is removal work again", () => {
    const overdue = detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAgo(1) })));
    const f = one(overdue, "role_idle_consumer_unknown");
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
        "role_idle_consumer_unknown",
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
        "role_idle_consumer_unknown",
      );
      expect(f.facts.quarantine_hold, String(days)).toBe(true);
      expect(f.facts.quarantine_horizon_days, String(days)).toBeUndefined();
    }
  });

  it("the digest renders a removal date past the watch, and says how far out it is", () => {
    const far = "2026-10-15T00:00:00.000Z";
    const f = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: far }))),
      "role_idle_consumer_unknown",
    );
    const board = boardInputOf([f], new Map(), new HandleTable({ rng: seededRng(5) }), [], NOW);
    const parsed = DigestInput.safeParse({ ...boardInput(), board });
    expect(parsed.error?.issues ?? []).toEqual([]);
    expect(renderDigest({ ...boardInput(), board }).ok).toBe(true);
    expect(whatSegments(f)).toContainEqual({
      kind: "text",
      text: "quarantined (deny-all), but removal is dated 2026-10-15, 36 days out, past the 14-day watch, so the severity is not held",
    });
  });

  it("a saved removal date holds an identity only when it is a real day and nothing else", () => {
    const roleOn = (deleteAfter: string) =>
      one(detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter }))), "role_idle_consumer_unknown");
    const userOn = (deleteAfter: string) =>
      one(detect(inAccount(lockedUser({ inline: [DENY_ALL], deleteAfter }))), "user_no_credentials_idle");
    for (const [on, severity] of [
      [roleOn, "critical"],
      [userOn, one(detect(inAccount(lockedUser({}))), "user_no_credentials_idle").severity.assigned],
    ] as const) {
      for (const day of ["2026-09-14", "2026-09-14T00:00:00Z", "2026-09-14T00:00:00.000Z"]) {
        const f = on(day);
        expect(f.facts, day).toMatchObject({ quarantine_hold: true, quarantine_delete_after: "2026-09-14" });
        expect(f.severity.assigned, day).toBe("medium");
        expect(removalLines(f), day).toEqual([]);
      }
      for (const day of [
        "2026-09-31",
        "2026-09-31T00:00:00.000Z",
        "2026-02-29",
        "2026-02-29T00:00:00.000Z",
        "2026-13-01",
        "2026-09-00",
        "2026-09-13T24:00:00Z",
        "2026-09-14 (unknown)",
        "2026-09-14T00:00:00.000Z (unknown)",
        "2026-09-14 ",
        " 2026-09-14",
        "2026-09-14T00:00:00",
        "2026-09-14T00:00:00+00:00",
        "2026-9-14",
        "September 14, 2026",
        "",
      ]) {
        const f = on(day);
        expect(f.facts, day).toMatchObject({ quarantined: true, quarantine_hold: false, quarantine_scheduled: false });
        expect(f.facts, day).not.toHaveProperty("quarantine_watch");
        expect(f.facts, day).not.toHaveProperty("quarantine_delete_after");
        expect(f.severity.assigned, day).toBe(severity);
        expect(removalLines(f), day).toHaveLength(1);
      }
    }
  });

  it("the quarantine phase is in the fingerprint, so the day the date passes posts instead of persisting", () => {
    // The clock crosses the tag and nothing about the role moves: no cited field changed, so the overdue CRITICAL
    // was not CHANGED, and PERSISTING is not an item state. Up to six days of silence on the one day the rule's
    // own comment says an operator must see it. V-004 put its phase in the fingerprint for the same reason.
    const held = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(6) }))),
      "role_idle_consumer_unknown",
    );
    const over = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAgo(1) }))),
      "role_idle_consumer_unknown",
    );
    const far = one(
      detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ], deleteAfter: daysAhead(365) }))),
      "role_idle_consumer_unknown",
    );
    const undated = one(detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ] }))), "role_idle_consumer_unknown");
    const prints = [held, over, far, undated].map((f) => f.fingerprint);
    expect(new Set(prints).size).toBe(4);
    // And the fingerprint is recomputable from the finding alone: the rule's own function agrees.
    for (const f of [held, over, far, undated]) expect(V041.fingerprint(f)).toBe(f.fingerprint);
    // A role with no quarantine at all keys as it always did — the phase rides only on a judged quarantine.
    const plain = one(detect(inAccount(parked())), "role_idle_consumer_unknown");
    expect(V041.fingerprint(plain)).toBe(plain.fingerprint);
  });

  it("a quarantine with no removal date holds nothing and says so", () => {
    const f = one(detect(inAccount(parked({ inline: [DENY_ALL, BUCKET_READ] }))), "role_idle_consumer_unknown");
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
      "role_idle_consumer_unknown",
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

    // A policy beside the deny-all that was not read is stored as null, and hides neither the user nor the quarantine.
    const beside = lockedUser({ inline: [DENY_ALL], deleteAfter: daysAhead(6) }).map((r) =>
      r.kind === "iam.user"
        ? { ...r, material: { ...r.material, UserPolicyList: [null, { PolicyDocument: DENY_ALL }] } }
        : r,
    ) as EvidenceRecord[];
    const unread = one(detect(inAccount(beside)), "user_no_credentials_idle");
    expect(unread.facts).toEqual(held.facts);
    expect(unread.severity.assigned).toBe(held.severity.assigned);

    // A deny that is narrower than R-16's, or a date with no deny-all behind it, holds nothing.
    const tagOnly = one(detect(inAccount(lockedUser({ deleteAfter: daysAhead(6) }))), "user_no_credentials_idle");
    expect(tagOnly.facts.quarantine_hold).toBeUndefined();
    expect(tagOnly.severity.assigned).toBe(before.severity.assigned);
  });

  it("a saved list that is not one hides neither a user nor what protects it, and lowers nothing", () => {
    const material = (records: EvidenceRecord[], over: Record<string, unknown>) =>
      records.map((r) =>
        r.kind === "iam.user" ? { ...r, material: { ...r.material, ...over } } : r,
      ) as EvidenceRecord[];
    const before = one(detect(inAccount(lockedUser({}))), "user_no_credentials_idle");
    const locked = lockedUser({ inline: [DENY_ALL], deleteAfter: daysAhead(6) });
    const declared = {
      dormant_by_design_h: [
        {
          h: locked.find((r) => r.kind === "iam.user")?.material.Arn_h as string,
          kind: "break_glass" as const,
          reviewed: daysAgo(20).slice(0, 10),
          expires: BY_DESIGN_EXPIRES,
        },
      ],
    } as Partial<Input>["policy"];
    for (const value of [null, {}, false, "unknown"]) {
      const name = JSON.stringify(value);
      const bare = one(
        detect(inAccount(material(lockedUser({}), { UserPolicyList: value }))),
        "user_no_credentials_idle",
      );
      expect(bare.severity, name).toEqual(before.severity);
      expect(removalLines(bare), name).toHaveLength(1);

      for (const policy of [{}, declared]) {
        const f = one(
          detect({ ...inAccount(material(locked, { UserPolicyList: value })), policy }),
          "user_no_credentials_idle",
        );
        expect(f.severity.assigned, name).toBe(before.severity.assigned);
        expect(f.facts, name).toMatchObject({
          quarantine_watch: true,
          quarantine_hold: false,
          lowering_withheld: true,
        });
        expect(f.facts, name).not.toHaveProperty("quarantined");
        expect(f.facts, name).not.toHaveProperty("lowered_by");
        expect(f.evidence[0]?.fields, name).toContain("material.QuarantineDeleteAfter");
        expect(parkedOf(f), name).toBeUndefined();
        expect(removalLines(f), name).toEqual([]);
      }

      // The quarantine is read from its own list, whatever became of the others.
      for (const field of ["AttachedManagedPolicies", "GroupList_h", "MFADevices", "PermissionsBoundary"]) {
        const f = one(detect(inAccount(material(locked, { [field]: value }))), "user_no_credentials_idle");
        expect(f.facts, `${field} ${name}`).toMatchObject({ quarantined: true, quarantine_hold: true });
        expect(removalLines(f), `${field} ${name}`).toEqual([]);
      }
      // A password that cannot be read is not the absence of one.
      expect(
        withCheck(detect(inAccount(material(locked, { LoginProfile: value }))), "user_no_credentials_idle"),
      ).toEqual([]);
    }
  });

  it("anything unread on a user keeps a non-production key High, declared or not, and is never called scoped", () => {
    const who = user("k", { account: OTHER_ACCOUNT });
    const declared = {
      dormant_by_design_h: [
        {
          h: who.material.Arn_h as string,
          kind: "break_glass" as const,
          reviewed: daysAgo(20).slice(0, 10),
          expires: BY_DESIGN_EXPIRES,
        },
      ],
    } as Partial<Input>["policy"];
    const key = (over: Record<string, unknown>, marks: Record<string, unknown>, policy: Partial<Input>["policy"]) => {
      const record = {
        ...who,
        material: { ...who.material, ...over },
        volatile: { ...who.volatile, NonProduction: true, ...marks },
      } as EvidenceRecord;
      const evidence = [
        record,
        accessKey("AKIAV041WORKEDEX0001", "k", { account: OTHER_ACCOUNT, status: "Active", lastUsed: daysAgo(50) }),
        reportRow("k", { account: OTHER_ACCOUNT, keys: [{ active: true, lastUsed: daysAgo(50) }] }),
      ];
      return one(detect({ ...inAccount(evidence), policy }), "user_access_key_idle");
    };
    const whole = {
      BoundaryAttachmentComplete: true,
      PolicyInventoryComplete: true,
      GroupMembershipComplete: true,
    };
    for (const policy of [{}, declared])
      for (const marks of [{}, whole]) {
        const f = key({}, marks, policy);
        expect(f.facts.privilege).toBe("scoped");
        expect(f.severity.assigned).toBe("medium");
        expect(f.facts).not.toHaveProperty("lowering_withheld");
      }
    const NOT_ONE = [null, {}, false, "unknown"];
    const LISTS = ["UserPolicyList", "AttachedManagedPolicies", "GroupList_h", "MFADevices"];
    const cases: [string, Record<string, unknown>, Record<string, unknown>][] = [
      ...[...LISTS, "PermissionsBoundary"].flatMap((field) =>
        NOT_ONE.map((value): [string, Record<string, unknown>, Record<string, unknown>] => [
          `${field} ${JSON.stringify(value)}`,
          { [field]: value },
          whole,
        ]),
      ),
      ...LISTS.flatMap((field) =>
        [[null], [{}], ["unknown"]].map((value): [string, Record<string, unknown>, Record<string, unknown>] => [
          `${field} ${JSON.stringify(value)}`,
          { [field]: value },
          whole,
        ]),
      ),
      ["an inline document that is not one", { UserPolicyList: [{ PolicyDocument: "unknown" }] }, whole],
      ["an inline statement that is not one", { UserPolicyList: [{ PolicyDocument: { Statement: [null] } }] }, whole],
      ...Object.keys(whole).map((mark): [string, Record<string, unknown>, Record<string, unknown>] => [
        `${mark} false`,
        {},
        { ...whole, [mark]: false },
      ]),
    ];
    for (const [name, over, marks] of cases)
      for (const policy of [{}, declared]) {
        const f = key(over, marks, policy);
        const live = policy === declared;
        expect(["unresolved", "unobserved_groups"], name).toContain(f.facts.privilege);
        expect(f.severity.assigned, `${name}, ${live ? "declared" : "undeclared"}`).toBe("high");
        expect(f.facts, name).not.toHaveProperty("lowered_by");
        expect(f.facts.lowering_withheld, name).toBe(live ? true : undefined);
        // Its owner's word still keeps it out of the removal order.
        expect(removalLines(f), name).toHaveLength(live ? 0 : 1);
      }
  });

  it("an unread instance profile list leaves the role's consumers unknown, never a role to delete", () => {
    const idle = role("app", { trust: trust({ service: ["ec2.amazonaws.com"] }), lastUsed: daysAgo(150) });
    expect(checks(detect(inAccount([idle])))).toEqual(["role_idle"]);
    for (const value of [null, {}, false, "unknown", [null]]) {
      const record = { ...idle, material: { ...idle.material, InstanceProfileList: value } } as EvidenceRecord;
      const f = one(detect(inAccount([record])), "role_idle_consumer_unknown");
      expect(f.facts).toMatchObject({ consumer_gap: "ec2_unread", consumer_scope: "partial" });
      expect(f.facts.removal_path).not.toBe("delete");
    }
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
    // Already at the lowest severity the check has: the entry protects it and has nothing to lower.
    expect(byAnchor(declared).facts).toMatchObject({ dormant_by_design: true });
    expect(byAnchor(declared).facts).not.toHaveProperty("floor_without_allowlist");
    expect(byAnchor(declared).facts).not.toHaveProperty("lowered_by");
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

describe("V-041 roles an account can assume are never deleted on silence", () => {
  const orgAccess = managementAccessEstate();
  const anchored = (fs: readonly Finding[], record: EvidenceRecord): Finding[] =>
    fs.filter((f) => f.evidence[0]?.ref === record.eid);

  it("the role only the management account can assume is Medium and kept, whatever it grants", () => {
    const f = one(detect(orgAccess), "role_management_access_idle");
    expect(f).toMatchObject({
      title: TITLES.role_management_access_idle,
      severity: { floor: "medium", ceiling: "medium", assigned: "medium" },
      facts: { privilege: "admin", org_role: "member", removal_path: "restrict_trust", trust_external: false },
    });
    expect(f.structural_nonuse).toBeUndefined();
    expect(f.facts.claims_nonuse).toBeUndefined();
  });

  it("a second way in, or the management account's own root role, takes the ordinary check", () => {
    const at = (account: string, spec: Partial<RoleSpec> & Pick<RoleSpec, "trust">) =>
      checks(detect(inAccount([role("r", { account, attached: [ADMIN_ARN], lastUsed: daysAgo(200), ...spec })])));
    expect(at(OTHER_ACCOUNT, { trust: trust({ aws: [root(ACCOUNT)] }, { aws: [root(OTHER_ACCOUNT)] }) })).toEqual([
      "role_idle_consumer_unknown",
    ]);
    expect(
      at(OTHER_ACCOUNT, { trust: trust({ aws: [root(ACCOUNT)] }, { service: ["lambda.amazonaws.com"] }) }),
    ).toEqual(["role_idle_consumer_unknown"]);
    expect(at(OTHER_ACCOUNT, { trust: trust({ aws: [root(EXTERNAL_ACCOUNT)] }) })).toEqual([
      "role_external_trust_idle",
    ]);
    expect(at(ACCOUNT, { trust: trust({ aws: [root(ACCOUNT)] }) })).toEqual(["role_idle_consumer_unknown"]);
  });

  it("trust the management account shares with another principal still keeps the role", () => {
    const shared = [
      trust({ aws: [root(ACCOUNT)] }, { aws: [root(OTHER_ACCOUNT)] }),
      trust({ aws: [root(ACCOUNT), root(OTHER_ACCOUNT)] }),
      trust({ aws: [root(ACCOUNT)] }, { service: ["lambda.amazonaws.com"] }),
    ];
    for (const [i, t] of shared.entries()) {
      const r = role("r", { account: OTHER_ACCOUNT, attached: [ADMIN_ARN], lastUsed: daysAgo(200), trust: t });
      const f = one(detect(inAccount([r])), "role_idle_consumer_unknown");
      expect(f.facts, String(i)).toMatchObject({ trust_management: true, removal_path: "restrict_trust" });
      const copy = copyFor(f);
      expect(copy.fix).toMatch(/^Keep the role: your organization's management account can assume it/);
      expect(copy.agent).toMatch(/^Do not delete, quarantine or detach anything from this role/);
    }
    // No management account in the trust: the quarantine path stands.
    const own = role("r", { account: OTHER_ACCOUNT, trust: trust({ aws: [root(OTHER_ACCOUNT)] }), lastUsed: null });
    const f = one(detect(inAccount([own])), "role_idle_consumer_unknown");
    expect(f.facts.trust_management).toBeUndefined();
    expect(f.facts.removal_path).toBe("quarantine_then_delete");
  });

  it("an unread organization leaves the same role with its consumers unknown", () => {
    const evidence = (orgAccess.evidence ?? []).filter((r) => r.kind === "iam.role");
    const fs = detect({
      ...orgAccess,
      evidence,
      receipts: v041Receipts({}, MANAGED_MEMBER).map((r) =>
        r.collector === "orgs" ? { ...r, status: "FAILED", reason: "AccessDenied", next_token_exhausted: false } : r,
      ),
    });
    expect(one(fs, "role_idle_consumer_unknown").facts).toMatchObject({
      consumer_gap: "account_consumers_unread",
      consumer_scope: "partial",
      removal_path: "quarantine_then_delete",
    });
  });

  it("no role an AWS account can assume is ever sent to deletion", () => {
    const trusts = [
      trust({ aws: [root(ACCOUNT)] }),
      trust({ aws: [root(OTHER_ACCOUNT)] }),
      trust({ aws: [root(ACCOUNT), root(OTHER_ACCOUNT)] }),
      trust({ aws: [{ h: h(roleArn("ci", ACCOUNT)), account: ACCOUNT, kind: "role" }] }),
      trust({ aws: [root(ACCOUNT)], service: ["ec2.amazonaws.com"] }),
      trust({ any: true, condition: [{ op: "StringEquals", key: "aws:PrincipalOrgID", values: [h32("o-example")] }] }),
      trust({ aws: [root(EXTERNAL_ACCOUNT)] }),
    ];
    for (const account of [ACCOUNT, OTHER_ACCOUNT]) {
      for (const [i, t] of trusts.entries()) {
        const r = role(`trusted-${i}`, { account, trust: t, inline: [BUCKET_READ], lastUsed: daysAgo(200) });
        const fs = anchored(detect(inAccount([r])), r);
        expect(fs, `${account} ${i}`).toHaveLength(1);
        expect(fs[0]?.facts.removal_path, `${account} ${i}`).not.toBe("delete");
      }
    }
  });
});

describe("V-041 the alert on a quarantined role", () => {
  const quarantinedRole = (lastUsed: string): EvidenceRecord =>
    role("held", {
      trust: trust({ aws: [root(ACCOUNT)] }),
      inline: [DENY_ALL, BUCKET_READ],
      deleteAfter: daysAhead(6),
      lastUsed,
    });
  const asBoard = (f: Finding, last_seen: string): Finding => ({
    ...f,
    state: "PERSISTING",
    first_seen: daysAgo(30),
    last_seen,
    age_days: 29,
  });
  // Yesterday's board: the role was quarantined, and reported with no use in 90 days.
  const [reported] = detect(inAccount([quarantinedRole(daysAgo(120))]));
  if (reported === undefined) throw new Error("the quarantined idle role was not reported");
  const quarantinedRow = asBoard(reported, daysAgo(1));
  const twoHoursBefore = new Date(Date.parse(daysAgo(1)) - 2 * 3600 * 1000).toISOString();

  it("fires on a use IAM dated before the last scan, when that scan called the quarantined role idle", () => {
    expect(quarantinedRow.facts.quarantined).toBe(true);
    const fs = detect({
      ...inAccount([quarantinedRole(twoHoursBefore)]),
      history: { baseline: [quarantinedRow] },
    });
    expect(one(fs, "quarantined_role_assumed").severity.assigned).toBe("critical");
    // A row from before the quarantine says nothing about the days since: only a later use counts.
    const before = { ...quarantinedRow, facts: { ...quarantinedRow.facts, quarantined: false } };
    expect(detect({ ...inAccount([quarantinedRole(twoHoursBefore)]), history: { baseline: [before] } })).toEqual([]);
  });

  it("stays open for 14 days after the use, then closes; so does lifting the quarantine", () => {
    const alert = (used: string) =>
      asBoard(
        one(
          detect({ ...inAccount([quarantinedRole(hoursAgo(1))]), history: { baseline: [quarantinedRow] } }),
          "quarantined_role_assumed",
        ),
        used,
      );
    const next = (used: string, state: Finding["state"] = "PERSISTING") =>
      checks(
        detect({
          ...inAccount([quarantinedRole(used)]),
          history: { baseline: [{ ...alert(daysAgo(1)), state }] },
        }),
      );
    expect(next(daysAgo(2))).toEqual(["quarantined_role_assumed"]);
    expect(next(daysAgo(14))).toEqual(["quarantined_role_assumed"]);
    expect(next(daysAgo(15))).toEqual([]);
    const lifted = role("held", {
      trust: trust({ aws: [root(ACCOUNT)] }),
      inline: [BUCKET_READ],
      lastUsed: daysAgo(2),
    });
    expect(detect({ ...inAccount([lifted]), history: { baseline: [alert(daysAgo(1))] } })).toEqual([]);
  });

  it("still fires when the deny-all lost a piece, which proves no quarantine and hides no use", () => {
    const held = quarantinedRole(hoursAgo(1));
    const [denial, ...rest] = held.material.RolePolicyList as { PolicyDocument: { Statement: object[] } }[];
    const Statement = denial?.PolicyDocument.Statement.map((st) => ({ ...st, incomplete: true }));
    const RolePolicyList = [{ PolicyDocument: { Statement } }, ...rest];
    const partly = { ...held, material: { ...held.material, RolePolicyList } } as EvidenceRecord;
    const f = one(
      detect({ ...inAccount([partly]), history: { baseline: [quarantinedRow] } }),
      "quarantined_role_assumed",
    );
    expect(f.severity.assigned).toBe("critical");
    expect(f.facts.quarantined).toBe(false);
  });
});

describe("V-041 a vendor role that must present its external id", () => {
  const vendor = (actions: string[], externalId: boolean): Finding =>
    one(
      detect(
        inAccount([
          role("vendor", {
            account: OTHER_ACCOUNT,
            trust: trust({
              aws: [root(EXTERNAL_ACCOUNT)],
              ...(externalId ? { condition: [externalIdCondition()] } : {}),
            }),
            inline: [doc(statement(actions))],
            lastUsed: daysAgo(150),
          }),
        ]),
      ),
      "role_external_trust_idle",
    );

  it("is High when all it can do is read objects", () => {
    const f = vendor(["s3:GetObject"], true);
    expect(f.facts).toMatchObject({ privilege: "data", external_id_condition: true });
    expect(f.severity).toMatchObject({ ceiling: "high", assigned: "high" });
  });

  it("stays Critical without an external id, or with secrets, whole-service KMS, role chaining or writes", () => {
    expect(vendor(["s3:GetObject"], false).severity.assigned).toBe("critical");
    for (const extra of ["secretsmanager:GetSecretValue", "kms:*", "sts:AssumeRole", "s3:PutObject", "s3:*"]) {
      expect(vendor(["s3:GetObject", extra], true).severity.assigned, extra).toBe("critical");
    }
  });

  describe("with more than one policy", () => {
    const READS = doc(statement(["s3:GetObject", "s3:ListBucket"]));
    const LISTS = doc(statement(["ec2:DescribeInstances", "s3:GetBucketLocation"]));
    const arn = (name: string) => `arn:aws:iam::${OTHER_ACCOUNT}:policy/${name}`;
    const managed = (name: string, document: ReturnType<typeof doc>) =>
      customerPolicy(name, [{ document, isDefault: true }], { account: OTHER_ACCOUNT });
    const graded = (grants: Pick<RoleSpec, "inline" | "attached">, policies: EvidenceRecord[] = []) => {
      const r = role("vendor", {
        account: OTHER_ACCOUNT,
        trust: trust({ aws: [root(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] }),
        lastUsed: daysAgo(150),
        ...grants,
      });
      const fs = detect(inAccount([r, ...policies]));
      return one(fs, "role_external_trust_idle").severity.assigned;
    };

    it("is High when every inline and attached document only reads", () => {
      expect(graded({ inline: [READS, LISTS] })).toBe("high");
      expect(graded({ inline: [READS], attached: [arn("lists")] }, [managed("lists", LISTS)])).toBe("high");
      expect(
        graded({ attached: [arn("reads"), arn("lists")] }, [managed("reads", READS), managed("lists", LISTS)]),
      ).toBe("high");
    });

    it("stays Critical when one document beside the reads writes or administers, however narrow its scope", () => {
      const scoped = { resources: [h("arn:aws:s3:::one-bucket/*")] };
      const others: [string, ReturnType<typeof doc>][] = [
        ["object write", doc(statement(["s3:PutObject"]))],
        ["scoped object write", doc(statement(["s3:PutObject"], scoped))],
        ["conditioned object delete", doc(statement(["s3:DeleteObject"], { condition: [externalIdCondition()] }))],
        ["another service's write", doc(statement(["dynamodb:PutItem"]))],
        ["all but one service", doc(statement(["iam:*"], { not: true }))],
        ["administrator", WILDCARD_ADMIN_DOC],
      ];
      for (const [name, other] of others) {
        expect(graded({ inline: [READS, other] }), `${name}, inline`).toBe("critical");
        expect(
          graded({ inline: [READS], attached: [arn("other")] }, [managed("other", other)]),
          `${name}, attached`,
        ).toBe("critical");
      }
      expect(graded({ inline: [READS], attached: [ADMIN_ARN] })).toBe("critical");
    });

    it("stays Critical when an attached policy has no record", () => {
      expect(graded({ inline: [READS], attached: [arn("missing")] })).toBe("critical");
      expect(graded({ inline: [READS], attached: ["arn:aws:iam::aws:policy/SecurityAudit"] })).toBe("critical");
    });

    it("stays Critical under a narrow boundary when an administrator policy is known by its ARN alone", () => {
      const attached = role("vendor", {
        account: OTHER_ACCOUNT,
        trust: trust({ aws: [root(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] }),
        attached: [ADMIN_ARN],
        lastUsed: daysAgo(150),
      });
      const PermissionsBoundary = { PermissionsBoundaryArn_h: h(arn("lists")) };
      const bounded = { ...attached, material: { ...attached.material, PermissionsBoundary } };
      const boundary = managed("lists", LISTS);
      const idle = (...evidence: EvidenceRecord[]) => {
        const f = one(detect(inAccount(evidence)), "role_external_trust_idle");
        return { privilege: f.facts.privilege, assigned: f.severity.assigned };
      };
      expect(idle(bounded, boundary)).toEqual({ privilege: "unresolved", assigned: "critical" });
      const read = awsManagedPolicy(ADMIN_ARN, [{ document: WILDCARD_ADMIN_DOC, isDefault: true }]);
      expect(idle(bounded, boundary, read)).toEqual({ privilege: "scoped", assigned: "high" });
    });
  });

  // Raw items as IAM returns them, through the normaliser: it writes no key for an empty list and none for a field it
  // refuses, so only a record it made can show whether the two are told apart.
  describe("as the normaliser records it", () => {
    type Raw = Record<string, unknown>;
    const reads = (over: Raw = {}): Raw => ({
      Effect: "Allow",
      Action: ["s3:GetObject", "s3:ListBucket"],
      Resource: "*",
      ...over,
    });
    const encoded = (...statements: unknown[]): string =>
      encodeURIComponent(JSON.stringify({ Version: "2012-10-17", Statement: statements }));
    const inline = (...statements: unknown[]): Raw => ({
      PolicyName: "vendor",
      PolicyDocument: encoded(...statements),
    });
    const policyArn = `arn:aws:iam::${OTHER_ACCOUNT}:policy/vendor-reads`;
    const attachedTo = { PolicyName: "vendor-reads", PolicyArn: policyArn };
    const vendorTrust = (over: Raw = {}): Raw => ({
      Effect: "Allow",
      Principal: { AWS: `arn:aws:iam::${EXTERNAL_ACCOUNT}:root` },
      Action: "sts:AssumeRole",
      Condition: { StringEquals: { "sts:ExternalId": "vendor-issued-id" } },
      ...over,
    });

    const normalised = (kind: EvidenceKind, raw: Raw) => {
      const r = normaliseEvidence(kind, raw, {
        run_id: RUN_ID,
        account: OTHER_ACCOUNT,
        region: "global",
        observed_at: NOW,
        source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex("page") },
        keyed: h,
        handles: new HandleTable({ rng: seededRng(7) }),
      });
      if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
      return r;
    };
    const vendorRole = (over: Raw) =>
      normalised("iam.role", {
        RoleName: "vendor",
        RoleId: "AROAEXAMPLE0000000001",
        Arn: roleArn("vendor", OTHER_ACCOUNT),
        Path: "/",
        CreateDate: "2025-01-01T00:00:00Z",
        AssumeRolePolicyDocument: encoded(vendorTrust()),
        AttachedManagedPolicies: [],
        RolePolicyList: [],
        InstanceProfileList: [],
        RoleLastUsed: { LastUsedDate: daysAgo(150), Region: REGION },
        ...over,
      });
    const vendorPolicy = (over: Raw = {}, statement: unknown = reads()) =>
      normalised("iam.policy", {
        PolicyName: "vendor-reads",
        PolicyId: "ANPAEXAMPLE0000000001",
        Arn: policyArn,
        Path: "/",
        DefaultVersionId: "v2",
        AttachmentCount: 1,
        PermissionsBoundaryUsageCount: 0,
        IsAttachable: true,
        CreateDate: "2025-01-01T00:00:00Z",
        UpdateDate: "2025-01-01T00:00:00Z",
        PolicyVersionList: [
          { VersionId: "v2", IsDefaultVersion: true, Document: encoded(statement) },
          { VersionId: "v1", IsDefaultVersion: false, Document: encoded(reads()) },
        ],
        ...over,
      });
    const severity = (...items: { record: EvidenceRecord }[]) =>
      one(detect(inAccount(items.map((i) => i.record))), "role_external_trust_idle").severity.assigned;

    it("is High for a role with only inline policies, whose empty attachment list leaves no key", () => {
      const r = vendorRole({ RolePolicyList: [inline(reads())] });
      expect(r.dropped).toEqual([]);
      expect(r.record.material).not.toHaveProperty("AttachedManagedPolicies");
      expect(severity(r)).toBe("high");
    });

    it("is High for a role with only managed policies, whose empty inline list leaves no key", () => {
      const r = vendorRole({ AttachedManagedPolicies: [attachedTo] });
      expect(r.record.material).not.toHaveProperty("RolePolicyList");
      expect(severity(r, vendorPolicy())).toBe("high");
      expect(severity(r, vendorPolicy({}, { Effect: "Allow", Action: "s3:*", Resource: "*" }))).toBe("critical");
    });

    it("stays Critical when the normaliser refused any policy field, though what it kept only reads", () => {
      const kept = inline(reads());
      const roles: [string, Raw][] = [
        ["an action", { RolePolicyList: [inline(reads({ Action: ["s3:GetObject", "s3:Put Object"] }))] }],
        ["a statement", { RolePolicyList: [inline(reads(), "unreadable")] }],
        ["a condition", { RolePolicyList: [inline(reads({ Condition: "unreadable" }))] }],
        ["an effect", { RolePolicyList: [inline(reads(), reads({ Effect: "allow" }))] }],
        ["a document cut short", { RolePolicyList: [kept, { PolicyName: "cut", PolicyDocument: "%7B%22Version" }] }],
        [
          "a trust value",
          {
            RolePolicyList: [kept],
            AssumeRolePolicyDocument: encoded(
              vendorTrust({ Condition: { StringEquals: { "sts:ExternalId": ["vendor-issued-id", {}] } } }),
            ),
          },
        ],
        ["an attachment", { RolePolicyList: [kept], AttachedManagedPolicies: [{ PolicyArn: 7 }] }],
        ["the boundary", { RolePolicyList: [kept], PermissionsBoundary: { PermissionsBoundaryArn: 7 } }],
      ];
      for (const [name, over] of roles) {
        const r = vendorRole(over);
        expect(r.dropped, name).not.toEqual([]);
        expect(severity(r), name).toBe("critical");
      }
      const role = vendorRole({ AttachedManagedPolicies: [attachedTo] });
      const partial = vendorPolicy({}, reads({ Action: ["s3:GetObject", "s3:Put Object"] }));
      expect(partial.dropped).not.toEqual([]);
      expect(severity(role, partial)).toBe("critical");
    });

    it("stays Critical when a list or a document was never returned", () => {
      const kept = [inline(reads())];
      const never: [string, Raw][] = [
        ["no attachment list", { RolePolicyList: kept, AttachedManagedPolicies: undefined }],
        ["an attachment list that is not one", { RolePolicyList: kept, AttachedManagedPolicies: "none" }],
        ["an attachment with no ARN", { RolePolicyList: kept, AttachedManagedPolicies: [{ PolicyName: "other" }] }],
        ["a policy known by name alone", { RolePolicyList: [...kept, { PolicyName: "other" }] }],
        ["a boundary with no ARN", { RolePolicyList: kept, PermissionsBoundary: {} }],
      ];
      for (const [name, over] of never) expect(severity(vendorRole(over)), name).toBe("critical");
      const role = { AttachedManagedPolicies: [attachedTo], RolePolicyList: kept };
      expect(severity(vendorRole({ ...role, RolePolicyList: undefined }), vendorPolicy()), "no inline list").toBe(
        "critical",
      );
      expect(
        severity(vendorRole(role), vendorPolicy({ PolicyVersionList: [{ VersionId: "v2", IsDefaultVersion: true }] })),
        "a version with no document",
      ).toBe("critical");
      expect(severity(vendorRole(role), vendorPolicy({ IamJoinAmbiguous: true })), "two policies on one ARN").toBe(
        "critical",
      );
    });

    // What a later run judges: the records as they were stored and read back, never the raw items.
    const saved = (...items: { record: EvidenceRecord }[]) => {
      const text = serialiseTickRecords({
        v: 1,
        cycle: "20260101T000000Z-0123abcd",
        records: items.map((i) => i.record),
        gone: [],
      });
      const back = parseTickRecords(text);
      if (back === null) throw new Error("the stored records did not read back");
      return back.records.map((record) => ({ record }));
    };
    const outside = (...items: { record: EvidenceRecord }[]) => {
      const f = one(detect(inAccount(items.map((i) => i.record))), "role_external_trust_idle");
      return { privilege: f.facts.privilege, assigned: f.severity.assigned };
    };
    const lists = reads({ Action: ["ec2:DescribeInstances"] });
    // What the normaliser keeps of each reads as a whole document that grants little.
    const partial: [string, unknown[]][] = [
      ["a statement refused", [lists, null]],
      ["an action refused", [{ ...lists, Action: ["ec2:DescribeInstances", "not an action!"] }]],
      ["a blank resource", [{ ...lists, Resource: ["*", ""] }]],
      ["an empty exclusion", [{ ...lists, NotResource: [] }]],
      ["a null exclusion", [{ ...lists, NotResource: null }]],
      ["a null resource", [{ ...lists, Resource: null }]],
      [
        "a condition value refused",
        [{ ...lists, Condition: { StringEquals: { "aws:RequestedRegion": ["us-east-1", {}] } } }],
      ],
    ];

    it("is High for a role whose every document was read and grants nothing that ranks", () => {
      const whole = { privilege: "scoped", assigned: "high" };
      expect(outside(vendorRole({ RolePolicyList: [inline(lists)] }))).toEqual(whole);
      expect(outside(vendorRole({}))).toEqual(whole);
      const attached = vendorRole({ AttachedManagedPolicies: [attachedTo] });
      const policy = vendorPolicy({}, lists);
      expect(outside(attached, policy)).toEqual(whole);
      expect(outside(...saved(attached, policy))).toEqual(whole);
    });

    it("stays Critical when the only grant was lost and what is left looks scoped", () => {
      const cut = encoded(reads()).slice(0, 40);
      const lost: [string, { record: EvidenceRecord }[]][] = [
        ["an inline document cut short", [vendorRole({ RolePolicyList: [{ PolicyName: "a", PolicyDocument: cut }] })]],
        ["an inline policy with no document", [vendorRole({ RolePolicyList: [{ PolicyName: "a" }] })]],
        ["an inline statement refused", [vendorRole({ RolePolicyList: [inline("unreadable")] })]],
        ["an inline document with no statement", [vendorRole({ RolePolicyList: [inline()] })]],
        ["no inline list", [vendorRole({ RolePolicyList: undefined })]],
        ["no attachment list", [vendorRole({ AttachedManagedPolicies: undefined })]],
        ["an attachment refused", [vendorRole({ AttachedManagedPolicies: [{ PolicyArn: 7 }] })]],
        ["an attachment with no ARN", [vendorRole({ AttachedManagedPolicies: [{ PolicyName: "a" }] })]],
        [
          "a managed statement refused",
          [vendorRole({ AttachedManagedPolicies: [attachedTo] }), vendorPolicy({}, "unreadable")],
        ],
      ];
      for (const [name, items] of lost) {
        // A list that was never returned leaves no trace in the record: only the missing mark says so.
        const absent = name.startsWith("no ");
        const expected = { privilege: absent ? "scoped" : "unresolved", assigned: "critical" };
        expect(outside(...items), name).toEqual(expected);
        expect(outside(...saved(...items)), `${name}, saved`).toEqual(expected);
      }
    });

    describe("with a list the provider returned as something else, fresh or read back", () => {
      const NOT_ONE = [null, {}, false, "unknown"] as const;
      const denyAll = inline({ Effect: "Deny", Action: "*", Resource: "*" });
      const Tags = [{ Key: "delete-after", Value: daysAhead(6).slice(0, 10) }];
      const bothWays = (item: { record: EvidenceRecord }) =>
        [
          ["fresh", item.record],
          ["saved", (saved(item)[0] as { record: EvidenceRecord }).record],
        ] as const;
      const rawUser = (over: Raw = {}) =>
        normalised("iam.user", {
          UserName: "k",
          UserId: "AIDAEXAMPLE0000000001",
          Arn: `arn:aws:iam::${OTHER_ACCOUNT}:user/k`,
          Path: "/",
          CreateDate: daysAgo(500),
          AttachedManagedPolicies: [],
          UserPolicyList: [],
          GroupList: [],
          MFADevices: [],
          Tags: [{ Key: "environment", Value: "nonprod" }],
          ...over,
        });

      it("keeps a role with a removal date out of the removal order when its inline list was not one", () => {
        const idle = { AssumeRolePolicyDocument: encoded(vendorTrust()), Tags };
        for (const value of [...NOT_ONE, [null], [{ PolicyName: "a" }]])
          for (const [state, record] of bothWays(vendorRole({ ...idle, RolePolicyList: value }))) {
            const name = `${JSON.stringify(value)}, ${state}`;
            const f = one(detect(inAccount([record])), "role_external_trust_idle");
            expect(f.facts, name).toMatchObject({ quarantine_watch: true, quarantine_hold: false, quarantined: false });
            expect(f.severity.assigned, name).toBe("critical");
            expect(removalLines(f), name).toEqual([]);
          }
      });

      it("keeps a user with a removal date out of the removal order when its inline list was not one", () => {
        const row = reportRow("k", { account: OTHER_ACCOUNT, created: daysAgo(500) });
        const held = one(
          detect(inAccount([rawUser({ UserPolicyList: [denyAll], Tags }).record, row])),
          "user_no_credentials_idle",
        );
        expect(held.facts).toMatchObject({ quarantined: true, quarantine_hold: true });
        for (const value of [...NOT_ONE, [null], [{ PolicyName: "a" }]])
          for (const [state, record] of bothWays(rawUser({ UserPolicyList: value, Tags }))) {
            const name = `${JSON.stringify(value)}, ${state}`;
            const f = one(detect(inAccount([record, row])), "user_no_credentials_idle");
            expect(f.facts, name).toMatchObject({ quarantine_watch: true, quarantine_hold: false });
            expect(f.facts.privilege, name).toBe("unresolved");
            expect(removalLines(f), name).toEqual([]);
          }
      });

      it("never sends an idle instance role to deletion when its profile list was not one", () => {
        const idle = {
          AssumeRolePolicyDocument: encoded({
            Effect: "Allow",
            Principal: { Service: "ec2.amazonaws.com" },
            Action: "sts:AssumeRole",
          }),
        };
        expect(checks(detect(inAccount([vendorRole(idle).record])))).toEqual(["role_idle"]);
        for (const value of [...NOT_ONE, [null], [{}], [{ Arn: false }], [{ Arn: "unknown" }]])
          for (const [state, record] of bothWays(vendorRole({ ...idle, InstanceProfileList: value }))) {
            const name = `${JSON.stringify(value)}, ${state}`;
            const fs = detect(inAccount([record]));
            expect(checks(fs), name).toEqual(["role_idle_consumer_unknown"]);
            expect(fs[0]?.facts, name).toMatchObject({ consumer_gap: "ec2_unread", consumer_scope: "partial" });
            expect(fs[0]?.facts.removal_path, name).not.toBe("delete");
          }
      });

      it("keeps a non-production key High when the user or its group was not read whole", () => {
        const group = (over: Raw = {}) =>
          normalised("iam.group", {
            GroupName: "ops",
            GroupId: "AGPAEXAMPLE0000000001",
            Arn: `arn:aws:iam::${OTHER_ACCOUNT}:group/ops`,
            Path: "/",
            CreateDate: "2025-01-01T00:00:00Z",
            AttachedManagedPolicies: [],
            GroupPolicyList: [],
            ...over,
          });
        const key = (...items: { record: EvidenceRecord }[]) => {
          const owner = items[0]?.record as EvidenceRecord;
          const made = accessKey("AKIAV041WORKEDEX0001", "k", {
            account: OTHER_ACCOUNT,
            status: "Active",
            lastUsed: daysAgo(50),
          });
          const f = one(
            detect(
              inAccount([
                ...items.map((i) => i.record),
                { ...made, material: { ...made.material, UserId_h: owner.resource.stable_id_h } },
                reportRow("k", { account: OTHER_ACCOUNT, keys: [{ active: true, lastUsed: daysAgo(50) }] }),
              ]),
            ),
            "user_access_key_idle",
          );
          return [f.facts.privilege, f.severity.assigned];
        };
        const member = rawUser({ GroupList: ["ops"] });
        expect(key(rawUser())).toEqual(["scoped", "medium"]);
        expect(key(member, group())).toEqual(["scoped", "medium"]);
        expect(key(...saved(member, group()))).toEqual(["scoped", "medium"]);
        const both = (name: string, tier: string, ...items: { record: EvidenceRecord }[]) => {
          expect(key(...items), name).toEqual([tier, "high"]);
          const back = saved(...items);
          back.sort((a, b) => (a.record.kind < b.record.kind ? 1 : -1));
          expect(back[0]?.record.kind).toBe("iam.user");
          expect(key(...back), `${name}, saved`).toEqual([tier, "high"]);
        };
        for (const value of [...NOT_ONE, [null], [{ PolicyName: "a" }]]) {
          const name = JSON.stringify(value);
          for (const field of ["UserPolicyList", "AttachedManagedPolicies"]) {
            const item = rawUser({ [field]: value });
            expect(item.record.volatile.PolicyInventoryComplete, `${field} ${name}`).toBe(false);
            both(`${field} ${name}`, "unresolved", item);
          }
          for (const field of ["GroupPolicyList", "AttachedManagedPolicies"]) {
            const item = group({ [field]: value });
            expect(item.record.volatile.PolicyInventoryComplete, `group ${field} ${name}`).toBe(false);
            both(`group ${field} ${name}`, "unresolved", member, item);
          }
        }
        for (const value of NOT_ONE) {
          const name = JSON.stringify(value);
          both(`GroupList ${name}`, "unobserved_groups", rawUser({ GroupList: value }));
          both(`MFADevices ${name}`, "unresolved", rawUser({ MFADevices: value }));
          both(`PermissionsBoundary ${name}`, "unresolved", rawUser({ PermissionsBoundary: value }));
        }
        both("a group name that is not one", "unobserved_groups", rawUser({ GroupList: [7] }));
        both("a device with no serial", "unresolved", rawUser({ MFADevices: [{ SerialNumber: 7 }] }));
        const PermissionsBoundary = { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: policyArn };
        const holders = [rawUser({ AttachedManagedPolicies: [attachedTo] }), rawUser({ PermissionsBoundary })];
        const attachedGroup = group({ AttachedManagedPolicies: [attachedTo] });
        const version = (...statements: unknown[]) =>
          vendorPolicy({
            PolicyVersionList: [{ VersionId: "v2", IsDefaultVersion: true, Document: encoded(...statements) }],
          });
        for (const holder of holders) expect(key(holder, version(lists))).toEqual(["scoped", "medium"]);
        // Capped to nothing that ranks, an administrator policy is still one nobody read until its document was.
        const admin = { AttachedManagedPolicies: [{ PolicyName: "admin", PolicyArn: ADMIN_ARN }] };
        const adminRead = {
          record: awsManagedPolicy(ADMIN_ARN, [{ document: WILDCARD_ADMIN_DOC, isDefault: true }]),
        };
        for (const [name, held] of [
          ["its own", [rawUser({ ...admin, PermissionsBoundary }), version(lists)]],
          ["its group's", [rawUser({ GroupList: ["ops"], PermissionsBoundary }), group(admin), version(lists)]],
        ] as const) {
          both(`${name} administrator policy by ARN alone`, "unresolved", ...held);
          expect(key(...held, adminRead), name).toEqual(["scoped", "medium"]);
        }
        both("a device with a blank serial", "unresolved", rawUser({ MFADevices: [{ SerialNumber: "  " }] }));
        expect(key(member, attachedGroup, version(lists))).toEqual(["scoped", "medium"]);
        for (const [name, statements] of partial) {
          both(`inline, ${name}`, "unresolved", rawUser({ UserPolicyList: [inline(...statements)] }));
          both(`group, ${name}`, "unresolved", member, group({ GroupPolicyList: [inline(...statements)] }));
          both(`group attachment, ${name}`, "unresolved", member, attachedGroup, version(...statements));
          for (const [i, holder] of holders.entries())
            both(`${["attached", "boundary"][i]}, ${name}`, "unresolved", holder, version(...statements));
        }
      });

      it("lowers no idle role on its owner's word while one of its policies was not read whole", () => {
        const own = `arn:aws:iam::${OTHER_ACCOUNT}`;
        const live = { Effect: "Allow", Principal: { AWS: `${own}:root` }, Action: "sts:AssumeRole" };
        const gone = {
          Effect: "Allow",
          Principal: { Federated: `${own}:saml-provider/Gone` },
          Action: "sts:AssumeRoleWithSAML",
        };
        const policy = {
          dormant_by_design_h: [
            {
              h: h(roleArn("vendor", OTHER_ACCOUNT)),
              kind: "break_glass" as const,
              reviewed: daysAgo(20).slice(0, 10),
              expires: BY_DESIGN_EXPIRES,
            },
          ],
        };
        const trusted = { AssumeRolePolicyDocument: encoded(live, gone) };
        const judged = (items: { record: EvidenceRecord }[]) => {
          const fs = detect({ ...inAccount(items.map((i) => i.record)), policy });
          expect(checks(fs)).toEqual(["role_idle_consumer_unknown", "role_trusts_missing_provider"]);
          return fs;
        };
        const PermissionsBoundary = { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: policyArn };
        const version = (...statements: unknown[]) =>
          vendorPolicy({
            PolicyVersionList: [{ VersionId: "v2", IsDefaultVersion: true, Document: encoded(...statements) }],
          });
        for (const over of [{}, { AttachedManagedPolicies: [attachedTo] }, { PermissionsBoundary }])
          for (const f of judged([vendorRole({ ...trusted, ...over }), version(lists)]))
            expect(f.facts).toMatchObject({ privilege: "scoped", lowered_by: "dormant_by_design" });
        const unread: [string, { record: EvidenceRecord }[]][] = [
          ["no attachments", [vendorRole({ ...trusted, AttachedManagedPolicies: null })]],
          ["no policies", [vendorRole({ ...trusted, AttachedManagedPolicies: null, RolePolicyList: null })]],
          ["no document", [vendorRole({ ...trusted, RolePolicyList: [{ PolicyName: "a" }] })]],
          ["no boundary", [vendorRole({ ...trusted, PermissionsBoundary: null })]],
          ...partial.flatMap(([name, statements]): [string, { record: EvidenceRecord }[]][] => [
            [`inline, ${name}`, [vendorRole({ ...trusted, RolePolicyList: [inline(...statements)] })]],
            [
              `attached, ${name}`,
              [vendorRole({ ...trusted, AttachedManagedPolicies: [attachedTo] }), version(...statements)],
            ],
            [`boundary, ${name}`, [vendorRole({ ...trusted, PermissionsBoundary }), version(...statements)]],
          ]),
        ];
        for (const [name, items] of unread)
          for (const [state, held] of [
            ["fresh", items],
            ["saved", saved(...items)],
          ] as const)
            for (const f of judged(held)) {
              expect(f.facts, `${name}, ${state}`).toMatchObject({ privilege: "unresolved", lowering_withheld: true });
              expect(f.facts, `${name}, ${state}`).not.toHaveProperty("lowered_by");
              expect(parkedOf(f), `${name}, ${state}`).toBeUndefined();
            }
      });

      it("lowers nobody on their owner's word beside a grant that was read while another policy was not", () => {
        const own = `arn:aws:iam::${OTHER_ACCOUNT}`;
        const live = { Effect: "Allow", Principal: { AWS: `${own}:root` }, Action: "sts:AssumeRole" };
        const gone = {
          Effect: "Allow",
          Principal: { Federated: `${own}:saml-provider/Gone` },
          Action: "sts:AssumeRoleWithSAML",
        };
        const entry = { kind: "break_glass" as const, reviewed: daysAgo(20).slice(0, 10), expires: BY_DESIGN_EXPIRES };
        const policy = {
          dormant_by_design_h: [
            { ...entry, h: h(roleArn("vendor", OTHER_ACCOUNT)) },
            { ...entry, h: h(`${own}:user/k`) },
          ],
        };
        const row = reportRow("k", {
          account: OTHER_ACCOUNT,
          created: daysAgo(500),
          password: { lastUsed: daysAgo(150) },
          mfa: true,
          keys: [{ active: true, lastUsed: daysAgo(150) }],
        });
        const judged = (records: EvidenceRecord[]) => {
          const owner = records.find((r) => r.kind === "iam.user");
          const made = accessKey("AKIAV041WORKEDEX0001", "k", {
            account: OTHER_ACCOUNT,
            status: "Active",
            lastUsed: daysAgo(150),
          });
          const beside = owner && [
            { ...made, material: { ...made.material, UserId_h: owner.resource.stable_id_h } },
            row,
          ];
          return detect({ ...inAccount([...records, ...(beside ?? [])]), policy });
        };
        const grants = inline(reads());
        const attachments = { AttachedManagedPolicies: [attachedTo] };
        const holders = [
          {
            list: "RolePolicyList",
            make: (over: Raw) => vendorRole({ AssumeRolePolicyDocument: encoded(live, gone), ...over }),
            graded: { role_idle_consumer_unknown: "high", role_trusts_missing_provider: "critical" },
          },
          {
            list: "UserPolicyList",
            make: (over: Raw) => rawUser(over),
            graded: { user_access_key_idle: "critical", user_password_idle: "high" },
          },
        ];
        const lower = { critical: "high", high: "medium" } as const;
        const version = (...statements: unknown[]) =>
          vendorPolicy({
            PolicyVersionList: [{ VersionId: "v2", IsDefaultVersion: true, Document: encoded(...statements) }],
          });
        for (const { list, make, graded } of holders) {
          for (const whole of [
            [make({ [list]: [grants] })],
            [make({ [list]: [grants], ...attachments }), version(lists)],
          ]) {
            const fs = judged(whole.map((i) => i.record));
            expect(checks(fs)).toEqual(Object.keys(graded));
            for (const f of fs) {
              expect(f.facts).toMatchObject({ privilege: "data", lowered_by: "dormant_by_design" });
              const before = graded[f.facts.check as keyof typeof graded] as keyof typeof lower;
              expect(f.severity.assigned, String(f.facts.check)).toBe(lower[before]);
              expect(parkedOf(f)).toBeDefined();
            }
          }
          const unread: [string, { record: EvidenceRecord }[]][] = [
            ["no boundary", [make({ [list]: [grants], PermissionsBoundary: null })]],
            ["a blank boundary", [make({ [list]: [grants], PermissionsBoundary: { PermissionsBoundaryArn: " " } })]],
            ["no attachments", [make({ [list]: [grants], AttachedManagedPolicies: null })]],
            ["an attachment with no policy", [make({ [list]: [grants], ...attachments })]],
            ["another with no document", [make({ [list]: [grants, { PolicyName: "a" }] })]],
            ...partial.flatMap(([name, statements]): [string, { record: EvidenceRecord }[]][] => [
              [`inline, ${name}`, [make({ [list]: [grants, inline(...statements)] })]],
              [`the same document, ${name}`, [make({ [list]: [inline(reads(), ...statements)] })]],
              [`attached, ${name}`, [make({ [list]: [grants], ...attachments }), version(...statements)]],
            ]),
          ];
          if (list === "UserPolicyList") unread.push(["a group", [make({ [list]: [grants], GroupList: ["ops"] })]]);
          for (const [what, items] of unread)
            for (const [state, held] of [
              ["fresh", items],
              ["saved", saved(...items)],
            ] as const) {
              const name = `${list}, ${what}, ${state}`;
              const fs = judged(held.map((i) => i.record));
              expect(checks(fs), name).toEqual(Object.keys(graded));
              for (const f of fs) {
                expect(f.facts, name).toMatchObject({ privilege: "data", lowering_withheld: true });
                expect(f.facts, name).not.toHaveProperty("lowered_by");
                expect(f.severity.assigned, name).toBe(graded[f.facts.check as keyof typeof graded]);
                expect(parkedOf(f), name).toBeUndefined();
              }
            }
        }
      });

      it("lowers no password on its owner's word when no user record answers for the credential report row", () => {
        const arn = `arn:aws:iam::${OTHER_ACCOUNT}:user/k`;
        const policy = {
          dormant_by_design_h: [
            {
              h: h(arn),
              kind: "break_glass" as const,
              reviewed: daysAgo(20).slice(0, 10),
              expires: BY_DESIGN_EXPIRES,
            },
          ],
        };
        const row = {
          record: reportRow("k", {
            account: OTHER_ACCOUNT,
            created: daysAgo(500),
            password: { lastUsed: daysAgo(150) },
            mfa: true,
          }),
        };
        const receipts = (status: "PASS" | "NA") =>
          v041Receipts().map((r) =>
            r.collector === "iam" ? { ...r, controls: r.controls.map((c) => ({ ...c, status })) } : r,
          );
        const idle = (c3: "PASS" | "NA", ...items: { record: EvidenceRecord }[]) =>
          one(
            detect({ ...inAccount(items.map((i) => i.record)), policy, receipts: receipts(c3) }),
            "user_password_idle",
          );
        const joined = idle("PASS", rawUser(), row);
        expect(joined.facts).toMatchObject({ privilege: "scoped", lowered_by: "dormant_by_design" });
        expect(parkedOf(joined)).toBeDefined();
        const unread = idle("PASS", rawUser({ UserPolicyList: null }), row);
        const nameless = rawUser({ Arn: 7 });
        expect(nameless.record.material).not.toHaveProperty("Arn_h");
        for (const [name, c3, items] of [
          ["no user record", "NA", [row]],
          ["no user record, C3 passed", "PASS", [row]],
          ["a user record with no ARN", "PASS", [nameless, row]],
          ["a user record with no ARN, C3 not run", "NA", [nameless, row]],
        ] as const)
          for (const [state, held] of [
            ["fresh", items],
            ["saved", saved(...items)],
          ] as const) {
            const f = idle(c3, ...held);
            expect(f.facts, `${name}, ${state}`).toMatchObject({
              privilege: "unresolved",
              dormant_by_design: true,
              lowering_withheld: true,
            });
            expect(f.facts, `${name}, ${state}`).not.toHaveProperty("lowered_by");
            expect(f.severity.assigned, `${name}, ${state}`).toBe(unread.severity.assigned);
            expect(sevRank(f.severity.assigned)).toBeGreaterThan(sevRank(joined.severity.assigned));
            expect(parkedOf(f), `${name}, ${state}`).toBeUndefined();
          }
      });

      it("a deny-all that lost a piece caps and parks nobody, and its removal date still protects them", () => {
        const admin = { AttachedManagedPolicies: [{ PolicyName: "admin", PolicyArn: ADMIN_ARN }] };
        const live = {
          Effect: "Allow",
          Principal: { AWS: `arn:aws:iam::${OTHER_ACCOUNT}:root` },
          Action: "sts:AssumeRole",
        };
        const row = reportRow("k", {
          account: OTHER_ACCOUNT,
          created: daysAgo(500),
          password: { lastUsed: daysAgo(150) },
          mfa: true,
        });
        const holders = [
          {
            list: "RolePolicyList",
            make: (over: Raw) => vendorRole({ AssumeRolePolicyDocument: encoded(live), ...admin, ...over }),
            code: "role_idle_consumer_unknown",
          },
          { list: "UserPolicyList", make: (over: Raw) => rawUser({ ...admin, ...over }), code: "user_password_idle" },
        ] as const;
        const deny = { Effect: "Deny", Action: "*", Resource: "*" };
        const past = [{ Key: "delete-after", Value: daysAgo(1).slice(0, 10) }];
        for (const { list, make, code } of holders) {
          const found = (record: EvidenceRecord) =>
            one(detect(inAccount(record.kind === "iam.user" ? [record, row] : [record])), code);
          expect(found(make({}).record).severity.assigned, list).toBe("high");
          const whole = found(make({ [list]: [denyAll], Tags }).record);
          expect(whole.severity.assigned, list).toBe("medium");
          expect(whole.facts, list).toMatchObject({ quarantined: true, quarantine_hold: true });
          for (const lost of [
            { Resource: ["*", ""] },
            { Resource: ["*", " "] },
            { Action: ["*", 7] },
            { Action: ["*", "not an action!"] },
            { NotResource: [] },
            { NotResource: null },
            { Principal: "*" },
            { NotPrincipal: "*" },
          ])
            for (const [state, record] of bothWays(make({ [list]: [inline({ ...deny, ...lost })], Tags }))) {
              const name = `${list}, ${JSON.stringify(lost)}, ${state}`;
              const f = found(record);
              expect(f.severity.assigned, name).toBe("high");
              expect(f.facts, name).toMatchObject({
                quarantine_watch: true,
                quarantine_hold: false,
                lowering_withheld: true,
              });
              expect(f.facts.quarantined === true, name).toBe(false);
              expect(f.facts, name).not.toHaveProperty("severity_without_quarantine");
              expect(parkedOf(f), name).toBeUndefined();
              expect(removalLines(f), name).toEqual([]);
            }
          // One that names no resource is no deny-all, and lowers as little.
          for (const Resource of [[], null])
            for (const [state, record] of bothWays(make({ [list]: [inline({ ...deny, Resource })], Tags }))) {
              const f = found(record);
              expect(f.severity.assigned, `${list}, ${state}`).toBe("high");
              expect(f.facts.quarantined === true || f.facts.quarantine_hold === true, `${list}, ${state}`).toBe(false);
              expect(parkedOf(f), `${list}, ${state}`).toBeUndefined();
            }
          const partly = [inline({ ...deny, Resource: ["*", ""] })];
          expect(removalLines(found(make({ [list]: partly, Tags: past }).record)), list).toHaveLength(1);
          // A second deny-all that was kept whole is in force whatever became of the first.
          expect(found(make({ [list]: [...partly, denyAll], Tags }).record).facts, list).toEqual(whole.facts);
        }
      });

      it("raises an idle role in the management account when a policy or its boundary was not read", () => {
        const idle = role("app", { trust: trust({ aws: [root(ACCOUNT)] }), lastUsed: null });
        const severity = (material: Raw) =>
          one(
            detect(inAccount([{ ...idle, material: { ...idle.material, ...material } } as EvidenceRecord])),
            "role_idle_consumer_unknown",
          ).severity.assigned;
        expect(severity({})).toBe("medium");
        for (const material of [{ RolePolicyList: [null] }, { RolePolicyList: [{}] }, { PermissionsBoundary: null }])
          expect(severity(material), JSON.stringify(material)).toBe("high");
      });
    });

    it("stays Critical when the only grant is a managed policy with no document to read", () => {
      const attached = vendorRole({ AttachedManagedPolicies: [attachedTo] });
      const version = { VersionId: "v2", IsDefaultVersion: true };
      const cut = { ...version, Document: encoded(reads()).slice(0, 40) };
      const lost: [string, { record: EvidenceRecord }[]][] = [
        ["no policy record", [attached]],
        ["a version with no document", [attached, vendorPolicy({ PolicyVersionList: [version] })]],
        ["a version cut short", [attached, vendorPolicy({ PolicyVersionList: [cut] })]],
        ["no version list", [attached, vendorPolicy({ PolicyVersionList: undefined })]],
        ["an empty version list", [attached, vendorPolicy({ PolicyVersionList: [] })]],
      ];
      for (const [name, items] of lost) {
        expect(outside(...items), name).toEqual({ privilege: "unresolved", assigned: "critical" });
        expect(outside(...saved(...items)), `${name}, saved`).toEqual({
          privilege: "unresolved",
          assigned: "critical",
        });
      }
    });

    it("does not grade a role nobody proved harmless lower for lacking an external id", () => {
      const open = { AssumeRolePolicyDocument: encoded(vendorTrust({ Condition: undefined })) };
      expect(outside(vendorRole({ ...open, RolePolicyList: [{ PolicyName: "a" }] })).assigned).toBe("critical");
    });

    it("stays Critical, saved or not, when a trust principal was refused", () => {
      const vendorArn = `arn:aws:iam::${EXTERNAL_ACCOUNT}:root`;
      const principals: [string, unknown][] = [
        ["an AWS entry", { AWS: [vendorArn, 7] }],
        ["an empty AWS entry", { AWS: [vendorArn, ""] }],
        ["an AWS entry that names nobody", { AWS: [vendorArn, "arn:aws:iam::"] }],
        ["a service", { AWS: vendorArn, Service: [{}] }],
        ["a federated provider", { AWS: vendorArn, Federated: [null] }],
        ["a canonical user", { AWS: vendorArn, CanonicalUser: [7] }],
        ["an empty list", { AWS: vendorArn, Service: [] }],
        ["a principal type nobody knows", { AWS: vendorArn, Robot: "x" }],
        ["a root with no account", { AWS: [vendorArn, "arn:aws:iam:::root"] }],
        ["a role with no account", { AWS: [vendorArn, "arn:aws:iam:::role/deployer"] }],
        ["a user with no account", { AWS: [vendorArn, "arn:aws:iam:::user/deployer"] }],
        ["a role session with no account", { AWS: [vendorArn, "arn:aws:sts:::assumed-role/deployer/s"] }],
      ];
      for (const [name, Principal] of principals) {
        const r = vendorRole({
          AssumeRolePolicyDocument: encoded(vendorTrust({ Principal })),
          RolePolicyList: [inline(reads())],
        });
        expect(r.record.volatile, name).not.toHaveProperty("PolicyDocumentsComplete");
        expect(severity(r), name).toBe("critical");
        expect(severity(...saved(r)), `${name}, saved`).toBe("critical");
      }
      // A second statement whose principal is gone altogether.
      const second = vendorRole({
        AssumeRolePolicyDocument: encoded(vendorTrust(), vendorTrust({ Principal: undefined })),
        RolePolicyList: [inline(reads())],
      });
      expect(second.record.volatile).not.toHaveProperty("PolicyDocumentsComplete");
      expect(severity(second)).toBe("critical");
    });

    it("withholds the mark from a raw document wherever a saved one like it is refused", () => {
      const roles: [string, Raw][] = [
        ["an empty action", { RolePolicyList: [inline(reads({ Action: [""] }))] }],
        ["an action with a space", { RolePolicyList: [inline(reads({ Action: ["s3:Get Object"] }))] }],
        ["an empty condition", { RolePolicyList: [inline(reads({ Condition: {} }))] }],
        ["a condition with no key", { RolePolicyList: [inline(reads({ Condition: { StringEquals: {} } }))] }],
        ["an empty resource", { RolePolicyList: [inline(reads({ Resource: [""] }))] }],
        ["a blank resource", { RolePolicyList: [inline(reads({ Resource: ["*", " "] }))] }],
        [
          "an empty service in the trust",
          { AssumeRolePolicyDocument: encoded(vendorTrust(), vendorTrust({ Principal: { Service: [""] } })) },
        ],
      ];
      for (const [name, over] of roles) {
        const r = vendorRole(over);
        expect(r.record.volatile, name).not.toHaveProperty("PolicyDocumentsComplete");
        expect(severity(r), name).toBe("critical");
      }
      const older = (Document?: unknown) => ({
        PolicyVersionList: [
          { VersionId: "v2", IsDefaultVersion: true, Document: encoded(lists) },
          { VersionId: "v1", IsDefaultVersion: false, Document },
        ],
      });
      const attached = vendorRole({ AttachedManagedPolicies: [attachedTo] });
      for (const document of [encoded(reads({ Resource: undefined })), encoded(reads({ Resource: "" })), undefined]) {
        const policy = vendorPolicy(older(document));
        expect(policy.record.volatile).not.toHaveProperty("PolicyDocumentsComplete");
        expect(severity(attached, policy)).toBe("critical");
      }
      expect(severity(attached, vendorPolicy(older(encoded(reads()))))).toBe("high");
    });

    describe("under a permissions boundary", () => {
      const bounded = vendorRole({
        RolePolicyList: [inline(reads())],
        PermissionsBoundary: { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: policyArn },
      });
      const version = { VersionId: "v2", IsDefaultVersion: true };
      const withDocument = (Document: unknown) => vendorPolicy({ PolicyVersionList: [{ ...version, Document }] });

      it("is High when the boundary was read whole, saved or not", () => {
        expect(bounded.record.volatile.PolicyDocumentsComplete).toBe(true);
        expect(severity(bounded, vendorPolicy())).toBe("high");
        expect(severity(...saved(bounded, vendorPolicy()))).toBe("high");
      });

      it("stays Critical when the boundary is missing", () => {
        expect(severity(bounded)).toBe("critical");
        expect(severity(...saved(bounded))).toBe("critical");
      });

      it("stays Critical, saved or not, when the boundary document was lost in whole or in part", () => {
        const boundaries: [string, { record: EvidenceRecord }][] = [
          ["no document", vendorPolicy({ PolicyVersionList: [version] })],
          ["a document cut short", withDocument(encoded(reads()).slice(0, 40))],
          ["no statement", withDocument(encoded())],
          ["no statement member", withDocument(encodeURIComponent(JSON.stringify({ Version: "2012-10-17" })))],
          ["a statement refused", withDocument(encoded(reads(), "unreadable"))],
          ["an action refused", withDocument(encoded(reads({ Action: ["s3:GetObject", "s3:Get Object"] })))],
          ["a statement with no action", withDocument(encoded(reads(), reads({ Action: undefined })))],
          ["a statement with no resource", withDocument(encoded(reads(), reads({ Resource: undefined })))],
          ["a deny refused in part", withDocument(encoded(reads(), reads({ Effect: "Deny", Resource: ["*", 7] })))],
        ];
        for (const [name, boundary] of boundaries) {
          expect(boundary.record.volatile, name).not.toHaveProperty("PolicyDocumentsComplete");
          expect(severity(bounded, boundary), name).toBe("critical");
          expect(severity(...saved(bounded, boundary)), `${name}, saved`).toBe("critical");
        }
      });

      it("stays Critical on a saved boundary whose mark its own document does not bear out", () => {
        for (const boundary of [withDocument(encoded()), withDocument(encoded(reads({ Action: undefined })))]) {
          const { record } = boundary;
          const marked = { record: { ...record, volatile: { ...record.volatile, PolicyDocumentsComplete: true } } };
          expect(severity(...saved(bounded, marked))).toBe("critical");
        }
      });
    });

    it("stays Critical on a saved record whose mark one of its documents does not bear out", () => {
      type Item = { record: EvidenceRecord };
      const edited = (item: Item, material: Record<string, unknown>): Item => ({
        record: {
          ...item.record,
          material: { ...item.record.material, ...material } as EvidenceRecord["material"],
          volatile: { ...item.record.volatile, PolicyDocumentsComplete: true },
        },
      });
      // The document as it was stored, with one member of its first statement gone, emptied or replaced.
      const without = (document: unknown, member: string, value?: unknown): Raw => {
        const tree = structuredClone(document) as { Statement: Raw[] };
        const [first] = tree.Statement;
        if (first?.[member] === undefined) throw new Error(`no ${member} to take away`);
        if (value === undefined) delete first[member];
        else first[member] = value;
        return tree;
      };
      const role = vendorRole({
        AttachedManagedPolicies: [attachedTo],
        RolePolicyList: [inline(lists)],
        PermissionsBoundary: { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: `${policyArn}-cap` },
      });
      const policy = vendorPolicy({}, lists);
      const cap = vendorPolicy(
        { PolicyName: "vendor-reads-cap", PolicyId: "ANPAEXAMPLE0000000002", Arn: `${policyArn}-cap` },
        lists,
      );
      expect(outside(...saved(role, policy, cap))).toEqual({ privilege: "scoped", assigned: "high" });

      const versions = (item: Item) => item.record.material.PolicyVersionList as Raw[];
      const lostVersion = (item: Item, value?: unknown): Item =>
        edited(item, {
          PolicyVersionList: versions(item).map((v) => ({ ...v, Document: without(v.Document, "Resource", value) })),
        });
      const lostInline = (value?: unknown): Item => {
        const [entry] = role.record.material.RolePolicyList as Raw[];
        return edited(role, {
          RolePolicyList: [{ ...entry, PolicyDocument: without(entry?.PolicyDocument, "Resource", value) }],
        });
      };
      const lostTrust = edited(role, {
        AssumeRolePolicyDocument: without(role.record.material.AssumeRolePolicyDocument, "Principal"),
      });
      // A second trust statement, so the vendor's own still names the outsider the finding is about.
      const beside = (statement: Raw): Item => {
        const { Statement } = role.record.material.AssumeRolePolicyDocument as unknown as { Statement: Raw[] };
        return edited(role, { AssumeRolePolicyDocument: { Statement: [...Statement, statement] } });
      };
      const assume = { Effect: "Allow", Action: ["sts:AssumeRole"] };
      const nowhere = { AWS: [{ h: h("arn:aws:iam:::root"), account: null, kind: "root" }] };
      const broken: [string, Item[]][] = [
        ["inline, no resource", [lostInline(), policy, cap]],
        ["inline, an empty resource list", [lostInline([]), policy, cap]],
        ["inline, no document", [edited(role, { RolePolicyList: [{}] }), policy, cap]],
        ["managed, no resource", [role, lostVersion(policy), cap]],
        ["managed, an empty resource list", [role, lostVersion(policy, []), cap]],
        ["boundary, no resource", [role, policy, lostVersion(cap)]],
        ["boundary, an empty resource list", [role, policy, lostVersion(cap, [])]],
        ["trust, no principal", [beside(assume), policy, cap]],
        ["trust, an empty principal", [beside({ ...assume, Principal: {} }), policy, cap]],
        ["trust, a root with no account", [beside({ ...assume, Principal: nowhere }), policy, cap]],
        ["trust, everyone but one", [beside({ ...assume, NotPrincipal: nowhere }), policy, cap]],
      ];
      // A member the normaliser refuses, in the first statement of a document that is otherwise whole.
      const refused: [string, string, unknown][] = [
        ["an empty action", "Action", [""]],
        ["an action with a space", "Action", ["ec2:DescribeInstances", "s3:Get Object"]],
        ["an empty condition", "Condition", [{}]],
        ["a condition with no values", "Condition", [{ op: "StringEquals", key: "aws:PrincipalOrgID" }]],
        ["a condition key with a space", "Condition", [{ op: "StringEquals", key: "aws: id", values: [h("o")] }]],
        [
          "a condition value nobody stored",
          "Condition",
          [{ op: "StringEquals", key: "aws:PrincipalArn", values: [""] }],
        ],
        ["no condition entry", "Condition", []],
        ["an empty resource", "Resource", [""]],
        ["a resource nobody stored", "Resource", ["arn:aws:s3:::plain"]],
        ["an effect nobody knows", "Effect", "Permit"],
      ];
      const replaced = (document: unknown, member: string, value: unknown): Raw => {
        const { Statement } = structuredClone(document) as { Statement: Raw[] };
        return { Statement: Statement.map((st) => ({ ...st, [member]: value })) };
      };
      const replacedVersion = (item: Item, member: string, value: unknown): Item =>
        edited(item, {
          PolicyVersionList: versions(item).map((v) => ({ ...v, Document: replaced(v.Document, member, value) })),
        });
      for (const [what, member, value] of refused) {
        const [entry] = role.record.material.RolePolicyList as Raw[];
        const document = replaced(entry?.PolicyDocument, member, value);
        broken.push(
          [
            `inline, ${what}`,
            [edited(role, { RolePolicyList: [{ ...entry, PolicyDocument: document }] }), policy, cap],
          ],
          [`managed, ${what}`, [role, replacedVersion(policy, member, value), cap]],
          [`boundary, ${what}`, [role, policy, replacedVersion(cap, member, value)]],
        );
        if (member === "Effect") continue;
        broken.push([
          `trust, ${what}`,
          [beside({ ...assume, Principal: { AWS: [root(OTHER_ACCOUNT)] }, [member]: value }), policy, cap],
        ]);
      }
      for (const [what, Principal] of [
        ["an empty service", { Service: [""] }],
        ["a service with a space", { Service: ["ec2 amazonaws.com"] }],
        ["an empty service beside a good principal", { AWS: [root(OTHER_ACCOUNT)], Service: [""] }],
        ["an empty list", { AWS: [root(OTHER_ACCOUNT)], Service: [] }],
        ["a user with no account", { AWS: [{ ...root(OTHER_ACCOUNT), account: null, kind: "user" }] }],
        ["a role session with no account", { AWS: [{ ...root(OTHER_ACCOUNT), account: null, kind: "assumed_role" }] }],
        ["an unnamed canonical user", { AWS: [root(OTHER_ACCOUNT)], CanonicalUser: [{}] }],
        ["a principal type nobody knows", { AWS: [root(OTHER_ACCOUNT)], Robot: ["x"] }],
      ] as const)
        broken.push([`trust, ${what}`, [beside({ ...assume, Principal }), policy, cap]]);
      // Only the version not in force is broken: it is one call away from being the one that is.
      const lostOlder = (item: Item, member: string, value?: unknown): Item =>
        edited(item, {
          PolicyVersionList: versions(item).map((v) =>
            v.IsDefaultVersion === true ? v : { ...v, Document: without(v.Document, member, value) },
          ),
        });
      const noOlderDocument = (item: Item): Item =>
        edited(item, {
          PolicyVersionList: versions(item).map((v) =>
            v.IsDefaultVersion === true ? v : { VersionId: v.VersionId, IsDefaultVersion: false },
          ),
        });
      broken.push(
        ["managed, no resource in the older version", [role, lostOlder(policy, "Resource"), cap]],
        ["managed, an empty action in the older version", [role, lostOlder(policy, "Action", [""]), cap]],
        ["managed, no document in the older version", [role, noOlderDocument(policy), cap]],
        ["boundary, no resource in the older version", [role, policy, lostOlder(cap, "Resource")]],
        ["boundary, an empty action in the older version", [role, policy, lostOlder(cap, "Action", [""])]],
        ["boundary, no document in the older version", [role, policy, noOlderDocument(cap)]],
      );
      for (const [name, items] of broken) {
        const back = saved(...items);
        for (const { record } of back) expect(record.volatile.PolicyDocumentsComplete, name).toBe(true);
        expect(outside(...back).assigned, name).toBe("critical");
      }
      // An effect nobody knows, an entry with no hash or a malformed account leaves a trust nobody can judge: the role is a
      // gap to close, never a grade.
      const vendor = { AWS: [root(OTHER_ACCOUNT)] };
      for (const statement of [
        { ...assume, Effect: "Permit", Principal: vendor },
        { ...assume, Principal: { AWS: [{ account: OTHER_ACCOUNT, kind: "root" }] } },
        { ...assume, Principal: { AWS: [{ ...root(OTHER_ACCOUNT), account: "" }] } },
      ]) {
        const back = saved(beside(statement), policy, cap);
        expect(checks(detect(inAccount(back.map((i) => i.record))))).toEqual(["role_use_unobserved"]);
      }
      // With its only principal gone the trust names no outsider, and the role is not reported as an outside one.
      const fs = detect(inAccount(saved(lostTrust, policy, cap).map((i) => i.record)));
      expect(withCheck(fs, "role_external_trust_idle")).toEqual([]);
    });

    describe("when the owner declared it idle by design or quarantined it", () => {
      const denyAll = inline({ Effect: "Deny", Action: "*", Resource: "*" });
      const unread = { PolicyName: "unread" };
      const declared = {
        dormant_by_design_h: [
          {
            h: h(roleArn("vendor", OTHER_ACCOUNT)),
            kind: "break_glass" as const,
            reviewed: daysAgo(20).slice(0, 10),
            expires: BY_DESIGN_EXPIRES,
          },
        ],
      };
      const found = (over: Raw, policy: Partial<Input> = {}): Finding =>
        one(detect({ ...inAccount([vendorRole(over).record]), ...policy }), "role_external_trust_idle");
      const Tags = [{ Key: "delete-after", Value: daysAhead(6).slice(0, 10) }];

      const words = (f: Finding): string =>
        whatSegments(f)
          .map((w) => (w.kind === "text" ? w.text : ""))
          .join(" · ");

      it("stays Critical and open while a policy is unread, and still never reaches the removal order", () => {
        const open = { RolePolicyList: [inline(lists), unread] };
        const locked = { RolePolicyList: [inline(lists), denyAll, unread], Tags };
        const entry = { dormant_by_design: true, dormant_by_design_expires: BY_DESIGN_EXPIRES };
        const watch = { quarantined: true, quarantine_watch: true, quarantine_hold: false, quarantine_overdue: false };
        const cases: [string, Finding, Raw][] = [
          ["declared", found(open, { policy: declared }), entry],
          ["quarantined", found(locked), watch],
          ["both", found(locked, { policy: declared }), { ...entry, ...watch }],
        ];
        for (const [name, f, facts] of cases) {
          expect(f.severity, name).toMatchObject({ floor: "critical", ceiling: "critical", assigned: "critical" });
          expect(f.facts, name).toMatchObject({ ...facts, lowering_withheld: true });
          for (const claim of ["lowered_by", "floor_without_allowlist", "severity_without_quarantine"])
            expect(f.facts, `${name}, ${claim}`).not.toHaveProperty(claim);
          expect(parkedOf(f), name).toBeUndefined();
          expect(boardListed(f), name).toBe(true);
          expect(removalLines(f), name).toEqual([]);
        }
        const [kept, held] = [cases[0]?.[1] as Finding, cases[1]?.[1] as Finding];
        expect(words(kept)).toContain("kept idle by design (break glass)");
        expect(words(kept)).toContain("so the severity is not lowered");
        expect(words(held)).toContain("already quarantined (deny-all), removal due");
        expect(words(held)).toContain("so the severity is not held");
      });

      it("stays Critical and open wherever the unread policy sits in the list, saved or not", () => {
        const kept = inline(lists);
        const watch = { quarantined: true, quarantine_watch: true, quarantine_hold: false };
        const orders: [string, Raw, Raw][] = [
          ["unread, inline", { RolePolicyList: [unread, kept] }, {}],
          ["inline, unread", { RolePolicyList: [kept, unread] }, {}],
          ["unread, inline, deny-all", { RolePolicyList: [unread, kept, denyAll], Tags }, watch],
          ["inline, unread, deny-all", { RolePolicyList: [kept, unread, denyAll], Tags }, watch],
          ["inline, deny-all, unread", { RolePolicyList: [kept, denyAll, unread], Tags }, watch],
        ];
        for (const [order, over, locked] of orders) {
          const fresh = vendorRole(over);
          for (const [state, items] of [
            ["fresh", [fresh]],
            ["saved", saved(fresh)],
          ] as const)
            for (const policy of [{}, declared]) {
              const live = policy === declared;
              const name = `${order}, ${state}, ${live ? "declared" : "undeclared"}`;
              const fs = detect({ ...inAccount(items.map((i) => i.record)), policy });
              expect(checks(fs), name).toEqual(["role_external_trust_idle"]);
              const f = fs[0] as Finding;
              expect(f.severity, name).toMatchObject({ floor: "critical", ceiling: "critical", assigned: "critical" });
              expect(f.facts, name).toMatchObject({
                privilege: "unresolved",
                ...locked,
                ...(live ? { dormant_by_design: true } : {}),
              });
              expect(f.facts.quarantined, name).toBe(locked.quarantined === true);
              expect(parkedOf(f), name).toBeUndefined();
              expect(boardListed(f), name).toBe(true);
              expect(removalLines(f), name).toHaveLength(live || locked.quarantined === true ? 0 : 1);
            }
        }
      });

      describe("with a saved list or boundary replaced by something else", () => {
        const NOT_ONE = [null, {}, false, "unknown"] as const;
        const capArn = `${policyArn}-cap`;
        const attached = vendorPolicy({}, lists);
        const cap = vendorPolicy({ PolicyName: "cap", PolicyId: "ANPAEXAMPLE0000000002", Arn: capArn }, lists);
        const held = (over: Raw = {}) =>
          vendorRole({
            AttachedManagedPolicies: [attachedTo],
            RolePolicyList: [inline(lists)],
            InstanceProfileList: [{ Arn: `arn:aws:iam::${OTHER_ACCOUNT}:instance-profile/vendor` }],
            PermissionsBoundary: { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: capArn },
            ...over,
          });
        // The stored role with members of its material replaced and its completeness mark left as it was.
        const reload = (item: { record: EvidenceRecord }, material: Raw): EvidenceRecord[] => {
          expect(item.record.volatile.PolicyDocumentsComplete).toBe(true);
          const record = { ...item.record, material: { ...item.record.material, ...material } } as EvidenceRecord;
          const back = saved({ record }, attached, cap).map((i) => i.record);
          const role = back.find((r) => r.kind === "iam.role");
          expect(role?.volatile.PolicyDocumentsComplete).toBe(true);
          expect(role?.material).toMatchObject(material);
          return back;
        };
        const judge = (evidence: EvidenceRecord[], policy: Partial<Input>["policy"], name: string): Finding => {
          const fs = detect({ ...inAccount(evidence), policy });
          expect(checks(fs), name).toEqual(["role_external_trust_idle"]);
          const f = fs[0] as Finding;
          expect(f.severity, name).toMatchObject({ floor: "critical", ceiling: "critical", assigned: "critical" });
          expect(f.state, name).not.toBe("UNOBSERVED");
          expect(parkedOf(f), name).toBeUndefined();
          expect(boardListed(f), name).toBe(true);
          return f;
        };
        const FIELDS = [
          "RolePolicyList",
          "AttachedManagedPolicies",
          "InstanceProfileList",
          "PermissionsBoundary",
        ] as const;

        it("grades the same role High, or Medium under its owner's word, when nothing was replaced", () => {
          const whole = saved(held(), attached, cap);
          expect(outside(...whole)).toEqual({ privilege: "scoped", assigned: "high" });
          const f = one(
            detect({ ...inAccount(whole.map((i) => i.record)), policy: declared }),
            "role_external_trust_idle",
          );
          expect(f.severity.assigned).toBe("medium");
        });

        it.each(FIELDS)(
          "stays Critical and open whatever stands in for %s, and is removed only if nothing protects it",
          (field) => {
            for (const value of [
              ...NOT_ONE,
              ...(field === "PermissionsBoundary" ? [[]] : [[null], [{}], ["unknown"]]),
            ]) {
              for (const quarantined of [false, true]) {
                const role = held(quarantined ? { RolePolicyList: [inline(lists), denyAll], Tags } : {});
                for (const policy of [{}, declared]) {
                  const live = policy === declared;
                  const name = `${JSON.stringify(value)}, ${live ? "declared" : "undeclared"}, quarantined ${quarantined}`;
                  const f = judge(reload(role, { [field]: value }), policy, name);
                  const kept = live || quarantined;
                  expect(f.facts.lowering_withheld, name).toBe(kept ? true : undefined);
                  expect(f.facts.dormant_by_design, name).toBe(live ? true : undefined);
                  expect(f.facts.quarantine_watch, name).toBe(quarantined ? true : undefined);
                  // With the inline list gone the deny-all is gone with it, and only its date is left to say so.
                  expect(f.facts.quarantined, name).toBe(quarantined && field !== "RolePolicyList");
                  expect(removalLines(f), name).toHaveLength(kept ? 0 : 1);
                  if (quarantined)
                    expect(words(f), name).toContain(
                      field === "RolePolicyList" ? "tagged for removal, due" : "already quarantined (deny-all)",
                    );
                }
              }
            }
          },
        );

        it("stays Critical when a profile entry names no instance profile, saved or as returned", () => {
          const good = `arn:aws:iam::${OTHER_ACCOUNT}:instance-profile/vendor`;
          const hash = h(good);
          const entries = [
            { Arn_h: "unknown" },
            { Arn_h: hash.toUpperCase().replace(/^./, "Z") },
            { Arn_h: `${hash}0` },
            { Arn_h: false },
            { Arn: "unknown" },
            { Arn: good },
            { Arn_h: hash, Arn: false },
          ];
          const raws = [
            false,
            7,
            "",
            "unknown",
            `${good} (unknown)`,
            `arn:aws:iam::${OTHER_ACCOUNT}:role/vendor`,
            "arn:aws:iam::12:instance-profile/vendor",
            `arn:aws:iam::${OTHER_ACCOUNT}:instance-profile/`,
          ];
          for (const policy of [{}, declared]) {
            for (const entry of entries)
              for (const list of [[entry], [{ Arn_h: hash }, entry]]) {
                const name = JSON.stringify(list);
                const back = reload(held(), { InstanceProfileList: list });
                const role = back.find((r) => r.kind === "iam.role") as EvidenceRecord;
                expect(policyDocumentsStated("iam.role", role.material), name).toBe(false);
                judge(back, policy, name);
              }
            for (const Arn of raws)
              for (const list of [[{ Arn }], [{ Arn: good }, { Arn }]]) {
                const name = `returned ${JSON.stringify(list)}`;
                const item = held({ InstanceProfileList: list });
                expect(item.record.volatile, name).not.toHaveProperty("PolicyDocumentsComplete");
                const f = judge(
                  saved(item, attached, cap).map((i) => i.record),
                  policy,
                  name,
                );
                expect(f.facts.consumer_gap, name).toBe("ec2_unread");
              }
          }
          for (const Arn of [
            good,
            `arn:aws:iam::${OTHER_ACCOUNT}:instance-profile/team/app/web_1+=,.@-x`,
            `arn:aws-us-gov:iam::${OTHER_ACCOUNT}:instance-profile/vendor`,
          ])
            expect(held({ InstanceProfileList: [{ Arn }] }).record.volatile.PolicyDocumentsComplete, Arn).toBe(true);
        });

        it("is removal work once the date beside an unread inline list has passed, and claims no quarantine", () => {
          const past = held({ Tags: [{ Key: "delete-after", Value: daysAgo(2).slice(0, 10) }] });
          const f = judge(reload(past, { RolePolicyList: null }), {}, "past");
          expect(f.facts).not.toHaveProperty("quarantine_watch");
          expect(f.facts.quarantined).toBe(false);
          expect(removalLines(f)).toHaveLength(1);
        });

        it("stays Critical and open when all of them are replaced at once, or the removal date is", () => {
          for (const value of NOT_ONE) {
            const all = Object.fromEntries(FIELDS.map((field) => [field, value]));
            for (const policy of [{}, declared]) {
              const f = judge(reload(held(), all), policy, JSON.stringify(value));
              expect(f.facts.privilege).toBe("unresolved");
              expect(removalLines(f)).toHaveLength(policy === declared ? 0 : 1);
            }
            judge(reload(held(), { RolePolicyList: value, QuarantineDeleteAfter: value }), {}, JSON.stringify(value));
          }
        });

        it("stays Critical and open when the version list of its policy or its boundary is the one replaced", () => {
          for (const target of [attached, cap])
            for (const value of [...NOT_ONE, [null], [{}]])
              for (const policy of [{}, declared]) {
                const name = `${target === cap ? "boundary" : "managed"}, ${JSON.stringify(value)}`;
                const items = saved(held(), attached, cap).map(({ record }) =>
                  record.eid === target.record.eid
                    ? { ...record, material: { ...record.material, PolicyVersionList: value } }
                    : record,
                ) as EvidenceRecord[];
                const f = judge(items, policy, name);
                expect(removalLines(f), name).toHaveLength(policy === declared ? 0 : 1);
              }
        });

        it("still sees the vendor when part of the trust is replaced, and judges nothing when no outsider is left", () => {
          const trustOf = (item: { record: EvidenceRecord }) =>
            (item.record.material.AssumeRolePolicyDocument as unknown as { Statement: Raw[] }).Statement;
          const [vendor] = trustOf(held()) as [Raw];
          const own = { AWS: [root(OTHER_ACCOUNT)] };
          for (const value of NOT_ONE) {
            const trusts: [string, Raw[]][] = [
              ["the vendor's own condition", [{ ...vendor, Condition: value }]],
              ["a service list", [{ ...vendor, Principal: { ...(vendor.Principal as Raw), Service: value } }]],
              ["a provider list", [{ ...vendor, Principal: { ...(vendor.Principal as Raw), Federated: value } }]],
              ["another statement's principal", [vendor, { ...vendor, Principal: value }]],
              ["another statement's accounts", [vendor, { ...vendor, Principal: { AWS: value } }]],
              ["another statement", [vendor, value as unknown as Raw]],
            ];
            for (const [what, Statement] of trusts)
              for (const policy of [{}, declared]) {
                const name = `${what}, ${JSON.stringify(value)}`;
                const f = judge(reload(held(), { AssumeRolePolicyDocument: { Statement } }), policy, name);
                expect(removalLines(f), name).toHaveLength(policy === declared ? 0 : 1);
              }
            const inside = [{ ...vendor, Principal: { ...own, Service: value } }];
            const back = reload(held(), { AssumeRolePolicyDocument: { Statement: inside } });
            expect(checks(detect(inAccount(back)))).toEqual(["role_use_unobserved"]);
            // The part that is missing may be the statement that trusts the provider.
            const provider = samlProvider("idp", OTHER_ACCOUNT);
            expect(checks(detect(inAccount([...back, provider])))).toEqual([
              "provider_trust_unobserved",
              "role_use_unobserved",
            ]);
            const part = reload(held(), {
              AssumeRolePolicyDocument: { Statement: [vendor, { ...vendor, Principal: { Federated: value } }] },
            });
            expect(checks(detect(inAccount([...part, provider])))).toEqual([
              "provider_trust_unobserved",
              "role_external_trust_idle",
            ]);
          }
        });
      });

      it("stays Critical and open, saved or not, when a condition names no value to compare with", () => {
        const KEY = "aws:PrincipalOrgID";
        const PLACES = ["inline", "trust", "managed", "managed, older", "boundary", "boundary, older"] as const;
        // The vendor role with an attached policy and a boundary, and the condition in one document of the three.
        const estate = (place: (typeof PLACES)[number], value: unknown) => {
          const only = (at: string): Raw => (at === place ? { Condition: { StringEquals: { [KEY]: value } } } : {});
          const policy = (at: "managed" | "boundary", over: Raw) =>
            vendorPolicy({
              PolicyVersionList: [
                { VersionId: "v2", IsDefaultVersion: true, Document: encoded({ ...lists, ...only(at) }) },
                { VersionId: "v1", IsDefaultVersion: false, Document: encoded({ ...lists, ...only(`${at}, older`) }) },
              ],
              ...over,
            });
          const issued = { "sts:ExternalId": "vendor-issued-id", ...(place === "trust" ? { [KEY]: value } : {}) };
          return [
            vendorRole({
              AssumeRolePolicyDocument: encoded(vendorTrust({ Condition: { StringEquals: issued } })),
              AttachedManagedPolicies: [attachedTo],
              RolePolicyList: [inline({ ...lists, ...only("inline") })],
              PermissionsBoundary: { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: `${policyArn}-cap` },
            }),
            policy("managed", {}),
            policy("boundary", {
              PolicyName: "vendor-reads-cap",
              PolicyId: "ANPAEXAMPLE0000000002",
              Arn: `${policyArn}-cap`,
            }),
          ];
        };
        const judged = (items: { record: EvidenceRecord }[], policy: Partial<Input>["policy"]) => {
          const f = one(detect({ ...inAccount(items.map((i) => i.record)), policy }), "role_external_trust_idle");
          return { assigned: f.severity.assigned, parked: parkedOf(f) !== undefined };
        };
        const marks = (items: { record: EvidenceRecord }[]) =>
          items.filter((i) => i.record.volatile.PolicyDocumentsComplete === true).length;
        // The stored records with the values of that one condition replaced, their marks left as they were.
        const replaced = (items: { record: EvidenceRecord }[], values: unknown) =>
          items.map(({ record }) => ({
            record: JSON.parse(JSON.stringify(record), (_, v) => (v?.key === KEY ? { ...v, values } : v)),
          }));

        for (const place of PLACES) {
          // An empty string is a value: an s3:prefix of "" is how a policy names a bucket's top level.
          for (const value of ["o-abc123", ["o-abc123"], ""]) {
            const whole = estate(place, value);
            expect(marks(whole), place).toBe(3);
            for (const items of [whole, saved(...whole)]) {
              expect(judged(items, {}), place).toEqual({ assigned: "high", parked: false });
              expect(judged(items, declared), place).toEqual({ assigned: "medium", parked: true });
            }
          }
          const open = { assigned: "critical", parked: false };
          for (const value of [[], null, [null], ["o-abc123", null]]) {
            const name = `${place}, ${JSON.stringify(value)}`;
            const raw = estate(place, value);
            expect(marks(raw), name).toBe(2);
            const edited = replaced(estate(place, "o-abc123"), value);
            expect(marks(edited), name).toBe(3);
            for (const [state, items] of [
              ["raw", raw],
              ["raw then saved", saved(...raw)],
              ["edited once saved", saved(...edited)],
            ] as const) {
              expect(judged([...items], {}), `${name}, ${state}`).toEqual(open);
              expect(judged([...items], declared), `${name}, ${state}, declared`).toEqual(open);
            }
          }
        }
      });

      it("is removal work with nothing to protect it: no entry, a lapsed one, or a watch that ended", () => {
        const open = { RolePolicyList: [inline(lists), unread] };
        const lapsed = {
          dormant_by_design_h: declared.dormant_by_design_h.map((e) => ({ ...e, expires: daysAgo(1).slice(0, 10) })),
        };
        const over = {
          RolePolicyList: [inline(lists), denyAll, unread],
          Tags: [{ Key: "delete-after", Value: daysAgo(2).slice(0, 10) }],
        };
        for (const f of [found(open), found(open, { policy: lapsed }), found(over)]) {
          expect(f.severity.assigned).toBe("critical");
          expect(f.facts).not.toHaveProperty("lowering_withheld");
          expect(f.facts).not.toHaveProperty("quarantine_watch");
          expect(removalLines(f)).toEqual([expect.stringContaining(f.finding_id)]);
        }
      });

      it("claims no reduction where the entry changed no floor, and still protects the role", () => {
        const over = { RolePolicyList: [inline(reads({ Action: "s3:GetObject" }))] };
        const alone = found(over);
        const kept = found(over, { policy: declared });
        expect(alone.severity.floor).toBe("high");
        expect(kept.severity).toEqual(alone.severity);
        expect(kept.facts).toMatchObject({ dormant_by_design: true, dormant_by_design_kind: "break_glass" });
        for (const claim of ["lowered_by", "floor_without_allowlist", "lowering_withheld"])
          expect(kept.facts, claim).not.toHaveProperty(claim);
        expect(removalLines(alone)).toHaveLength(1);
        expect(removalLines(kept)).toEqual([]);
        expect(parkedOf(kept)).toEqual({ why: "by_design", until: BY_DESIGN_EXPIRES });
      });

      it("still lowers by each once every policy was read", () => {
        const kept = found({ RolePolicyList: [inline(reads({ Action: "s3:*" }))] }, { policy: declared });
        expect(kept.severity.assigned).toBe("high");
        expect(kept.facts).toMatchObject({
          dormant_by_design: true,
          lowered_by: "dormant_by_design",
          floor_without_allowlist: "critical",
        });
        expect(removalLines(kept)).toEqual([]);
        const held = found({ RolePolicyList: [inline(lists), denyAll], Tags });
        expect(held.severity.assigned).toBe("medium");
        expect(held.facts).toMatchObject({ quarantine_hold: true, quarantine_watch: true });
        expect(parkedOf(held)).toMatchObject({ why: "quarantine" });
        expect(removalLines(held)).toEqual([]);
      });
    });

    it("stays Critical on a record from before the normaliser marked complete documents", () => {
      const { record } = vendorRole({ RolePolicyList: [inline(reads())] });
      const { PolicyDocumentsComplete: _, ...volatile } = record.volatile;
      expect(severity({ record: { ...record, volatile } })).toBe("critical");
    });
  });
});
