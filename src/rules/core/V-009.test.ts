import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Finding, Finding as FindingSchema, sevRank } from "../../model/index.js";
import {
  ACCOUNT,
  baseInput,
  healthyReceipts,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  receipt,
} from "../__fixtures__/estate.js";
import {
  accountRole,
  accountRoot,
  audCondition,
  bareId,
  changeOf,
  clusterRecord,
  cognitoAmr,
  cognitoAud,
  cognitoFederated,
  EXTERNAL_ACCOUNT,
  EXTERNAL_ACCOUNT2,
  exactSub,
  externalIdCondition,
  h32,
  IRSA_ISSUER,
  ISSUER_H,
  ISSUER_H2,
  KNOWN_EXPIRES,
  knownExternalPolicy,
  oidcFederated,
  oidcFederatedHostless,
  oidcProviderRecord,
  orgAccountRecord,
  orgOrganizationRecord,
  orgRecords,
  POD_IDENTITY_ACTIONS,
  podIdentityRecord,
  requestTagConditions,
  roleRecord,
  sevOf,
  sourceAccountCondition,
  trustEvent,
  updateTrustEvent,
  v009CleanEstate,
  v009Estate,
  v009Fixtures,
  v009WebIdentityEstate,
  WEB_IDENTITY_ACTIONS,
  wildcardSub,
} from "../__fixtures__/V-009.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, collectorForNeed, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { orgSetOf } from "../shared/org.js";
import { loadTemplates } from "../templates.js";
import type { CheckDecl } from "../types.js";
import { CHECKS, type CheckCode, TITLES, V009 } from "./V-009.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V009], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const withCheck = (findings: readonly Finding[], code: CheckCode): Finding[] =>
  findings.filter((f) => f.facts.check === code);
const one = (findings: readonly Finding[], code: CheckCode): Finding => {
  const list = withCheck(findings, code);
  expect(list, code).toHaveLength(1);
  return list[0] as Finding;
};
const failedReceipts = (collector: string) => [
  ...healthyReceipts().filter((r) => r.collector !== collector),
  receipt(collector as Parameters<typeof receipt>[0], { status: "FAILED", reason: "AccessDenied" }),
];

describe("V-009 trust surface", () => {
  it("all four members are internal even with one watched account", () => {
    const accounts = [ACCOUNT, OTHER_ACCOUNT, "444444444444", "555555555555"];
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          evidence: [orgOrganizationRecord(ACCOUNT), ...accounts.map((id) => orgAccountRecord(id))],
          regions_by_account: { [ACCOUNT]: [REGION] },
        }),
      ),
    );
    const org = orgSetOf(ctx);
    expect(accounts.map((id) => org.classify(id))).toEqual(["org", "org", "org", "org"]);
    expect(org.roleOf(ACCOUNT)).toBe("management");
    expect(org.roleOf(OTHER_ACCOUNT)).toBe("member");
    expect(org.classify(EXTERNAL_ACCOUNT)).toBe("external");
  });

  it("a partial directory proves only the accounts it actually returned", () => {
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          evidence: [orgOrganizationRecord(ACCOUNT), orgAccountRecord(OTHER_ACCOUNT)],
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "orgs"),
            receipt("orgs", { status: "PARTIAL", reason: "Throttled" }),
          ],
          regions_by_account: { [ACCOUNT]: [REGION], [EXTERNAL_ACCOUNT]: [REGION] },
        }),
      ),
    );
    const org = orgSetOf(ctx);
    expect(org.roleOf(ACCOUNT)).toBe("management");
    expect(org.roleOf(OTHER_ACCOUNT)).toBe("member");
    expect(org.classify(OTHER_ACCOUNT)).toBe("org");
    expect(org.classify(EXTERNAL_ACCOUNT)).toBe("unknown");
  });

  it("uses the member's own organization read even when the account list could not be read", () => {
    const role = roleRecord("OrganizationAccountAccessRole", [{ aws: [accountRoot(OTHER_ACCOUNT)] }]);
    const external = roleRecord("ExternalRole", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }]);
    const { findings } = run({
      evidence: [role, external, orgOrganizationRecord(OTHER_ACCOUNT)],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "PARTIAL", reason: "AccessDenied", region: "global" }),
      ],
    });
    const remaining = one(findings, "third_party_no_external_id");
    expect(remaining.evidence[0]?.ref).toBe(external.eid);
    expect(remaining).toMatchObject({
      state: "NEW",
      title: "Cross-account role trust without sts:ExternalId",
      coverage_note: "organization membership unverified (collector orgs)",
    });
  });

  it("does not grant the management-account exception or a lower grade from a failed DescribeOrganization", () => {
    const role = roleRecord("outside", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }]);
    const failed = [
      {
        ...receipt("orgs", { status: "PARTIAL", reason: "AccessDenied" }),
        errors: [{ api: "organizations:DescribeOrganization" as const, code: "AccessDenied", count: 1 }],
      },
      receipt("orgs", { status: "FAILED", reason: "AccessDenied" }),
    ];
    for (const orgs of failed) {
      const input = {
        evidence: [role, orgOrganizationRecord(EXTERNAL_ACCOUNT)],
        receipts: [...healthyReceipts().filter((r) => r.collector !== "orgs"), orgs],
      };
      const org = orgSetOf(buildRuleCtx(RuleCtxInput.parse(baseInput(input))));
      expect(org.managementOf(ACCOUNT)).toBeUndefined();
      expect(org.roleOf(ACCOUNT)).toBe("unobserved");
      expect(org.classify(EXTERNAL_ACCOUNT)).toBe("unknown");
      const f = one(run(input).findings, "third_party_no_external_id");
      // Unread membership is never called outside, and never buys a lower grade than an outsider's.
      expect(f).toMatchObject({
        state: "NEW",
        title: "Cross-account role trust without sts:ExternalId",
        severity: { floor: "critical" },
        exposure: { external_principal: false },
      });
    }
  });

  it("does not infer common membership from two separate account lists", () => {
    const outside = orgAccountRecord(EXTERNAL_ACCOUNT);
    const { findings } = run({
      evidence: [
        orgAccountRecord(ACCOUNT),
        { ...outside, source: { ...outside.source, account: EXTERNAL_ACCOUNT } },
        roleRecord("outside", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] }]),
      ],
      receipts: [...healthyReceipts(), receipt("orgs", { account: EXTERNAL_ACCOUNT })],
    });
    expect(one(findings, "external_account_trust")).toMatchObject({ state: "NEW" });
  });

  it("fires every clause on the estate, inside the band, with reproducible fingerprints", () => {
    const { findings } = run(v009Estate());
    expect(findings).toHaveLength(10);
    const codes = findings.map((f) => f.facts.check).sort();
    expect(codes).toEqual(
      [
        "bare_principal_id",
        "oidc_provider_dangling",
        "pod_identity_assoc_diff",
        "pod_identity_default_sa",
        "pod_identity_trust_unconditioned",
        "principal_any",
        "third_party_no_external_id",
        "trust_event",
        "web_identity_unbound",
        "web_identity_wildcard_sub",
      ].sort(),
    );
    for (const f of findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(V009.fingerprint(f)).toBe(f.fingerprint);
      expect(f.remediation_template).toBe("R-07");
      expect(f.attack.attck).toEqual(["T1098.003"]);
      expect(f.attack.sources.every((s) => V009.sources.includes(s))).toBe(true);
      expect(sevRank(f.severity.floor)).toBeGreaterThanOrEqual(sevRank(V009.band[0]));
      expect(sevRank(f.severity.ceiling)).toBeLessThanOrEqual(sevRank(V009.band[1]));
      expect(f.severity.floor).toBe(sevOf(f.facts.check as CheckCode));
      expect(f.state).toBe("NEW");
      expect(V009.titles).toContain(f.title);
    }
    expect(findings.find((f) => f.title === TITLES.third_party_no_external_id)).toMatchObject({
      region: "global",
      title: TITLES.third_party_no_external_id,
      exposure: { external_principal: true },
      facts: { principal_kind: "root", external_id_condition: false, known_external: false, decidable: true },
    });
    expect(one(findings, "oidc_provider_dangling").facts).toMatchObject({
      live_issuers: 0,
      clusters_observed: 1,
      eks_clusters_observed: true,
    });
    expect(one(findings, "pod_identity_assoc_diff")).toMatchObject({
      mode: "diff",
      region: REGION,
      title: TITLES.pod_identity_assoc_added,
    });
    expect(one(findings, "trust_event")).toMatchObject({ mode: "log", facts: { principal_any: true, events: 1 } });
  });

  it("is silent on a clean trust surface", () => {
    expect(run(v009CleanEstate()).findings).toEqual([]);
  });

  describe("role trust to accounts outside the organization", () => {
    it("skips member-account trust and ignores Deny statements", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          roleRecord("in-org", [{ aws: [accountRoot(OTHER_ACCOUNT), accountRole(ACCOUNT, "ops")] }]),
          roleRecord("denied", [{ effect: "Deny", aws: [accountRoot(EXTERNAL_ACCOUNT)] }]),
          roleRecord("vendor", [
            { aws: [accountRoot(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] },
            { aws: [accountRole(EXTERNAL_ACCOUNT2, "reader")] },
          ]),
        ],
      });
      expect(findings).toHaveLength(2);
      const conditioned = one(findings, "external_account_trust");
      const bare = findings.find((f) => f.facts.principal_kind === "role");
      expect(conditioned.facts).toMatchObject({ principal_kind: "root", external_id_condition: true, statements: 1 });
      expect(bare?.facts).toMatchObject({ principal_kind: "role", external_id_condition: false });
      expect(conditioned.fingerprint).not.toBe(bare?.fingerprint);
    });

    it("a principal named with and without ExternalId across statements lacks it", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          roleRecord("mixed", [
            { aws: [accountRoot(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] },
            { aws: [accountRoot(EXTERNAL_ACCOUNT)], action: ["sts:TagSession"] },
          ]),
        ],
      });
      expect(one(findings, "third_party_no_external_id").facts.statements).toBe(2);
    });

    it("known_external_accounts: a live entry lowers the floor and posts as its own NEW; a lapsed entry is unknown again", () => {
      const evidence = [
        ...orgRecords(),
        roleRecord("vendor", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] }]),
        roleRecord("auditor", [{ aws: [accountRoot(EXTERNAL_ACCOUNT2)], condition: [externalIdCondition()] }]),
      ];
      const unknown = run({ evidence }).findings;
      const listed = run({ evidence, policy: knownExternalPolicy() }).findings;
      expect(unknown).toHaveLength(2);
      expect(listed).toHaveLength(2);
      const known = listed.find((f) => f.facts.known_external === true) as Finding;
      const lapsed = listed.find((f) => f.facts.known_external_expired === true) as Finding;
      // The floor the entry would have left, for I10 (policy/delta.ts): the conditioned trust's own HIGH, so no demotion.
      expect(known.facts).toMatchObject({
        known_external_expires: KNOWN_EXPIRES,
        decidable: true,
        floor_without_allowlist: CHECKS.external_account_trust.floor,
      });
      expect(known.severity.floor).toBe(sevOf("external_account_trust", true));
      expect(known.title).toBe(TITLES.external_account_trust);
      expect(lapsed.facts).toMatchObject({ known_external: false, known_external_expired: true });
      expect(lapsed.facts.floor_without_allowlist).toBeUndefined();
      // NEW at first sight, NEW again at expiry: the allowlist state is a condition key.
      const unlisted = (rec: Finding) => unknown.find((u) => u.evidence[0]?.ref === rec.evidence[0]?.ref) as Finding;
      expect(known.fingerprint).not.toBe(unlisted(known).fingerprint);
      expect(lapsed.fingerprint).toBe(unlisted(lapsed).fingerprint);
      for (const f of listed) expect(V009.fingerprint(f)).toBe(f.fingerprint);
    });

    it("known_external_accounts: an entry that floors an unconditioned trust below CRITICAL states the floor it lowered", () => {
      const evidence = [...orgRecords(), roleRecord("vendor", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }])];
      const unknown = one(run({ evidence }).findings, "third_party_no_external_id");
      const known = one(run({ evidence, policy: knownExternalPolicy() }).findings, "third_party_no_external_id");
      expect(unknown.severity.floor).toBe("critical");
      expect(unknown.facts.floor_without_allowlist).toBeUndefined();
      expect(known.severity.floor).toBe("high");
      expect(known.facts).toMatchObject({ known_external: true, floor_without_allowlist: "critical" });
      expect(V009.fingerprint(known)).toBe(known.fingerprint);
    });

    it("org.mode none: a configured peer still makes a cross-account trust", () => {
      const receipts = [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" }),
      ];
      const regions_by_account = { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] };
      const peer = run({
        evidence: [roleRecord("peer", [{ aws: [accountRoot(OTHER_ACCOUNT)] }])],
        receipts,
        regions_by_account,
      });
      expect(one(peer.findings, "third_party_no_external_id")).toMatchObject({ state: "NEW" });
      const outsider = run({
        evidence: [roleRecord("outsider", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }])],
        receipts,
        regions_by_account,
      });
      expect(one(outsider.findings, "third_party_no_external_id").facts).toMatchObject({
        decidable: true,
        org_membership_observed: true,
      });
    });

    it("organization unreadable: an unconditioned trust stands while outside membership remains unverified", () => {
      const evidence = [
        roleRecord("candidate", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] }]),
        roleRecord("member", [{ aws: [accountRoot(OTHER_ACCOUNT)] }]),
      ];
      const dark = run({ evidence, receipts: failedReceipts("orgs"), regions_by_account: { [ACCOUNT]: [REGION] } });
      expect(dark.findings).toHaveLength(2);
      const placeholders = dark.findings.filter((f) => f.state === "UNOBSERVED");
      expect(placeholders).toHaveLength(1);
      expect(one(dark.findings, "third_party_no_external_id")).toMatchObject({ state: "NEW" });
      for (const f of placeholders) {
        expect(f.facts).toMatchObject({ decidable: false, collector: "orgs", org_membership_observed: false });
        expect(f.coverage_note).toBe("organization membership unverified (collector orgs)");
        expect(V009.fingerprint(f)).toBe(f.fingerprint);
      }
      const decided = run({ evidence, receipts: failedReceipts("orgs"), policy: knownExternalPolicy() });
      const known = decided.findings.find((f) => f.facts.known_external === true) as Finding;
      expect(known.state).toBe("NEW");
      expect(known.facts).toMatchObject({ decidable: true, org_membership_observed: false });
      // The answer, once observed, is a different fingerprint from the placeholder: it posts as NEW, not PERSISTING.
      const light = run({ evidence: [...orgRecords(), ...evidence] });
      const placeholder = placeholders.find((f) => f.evidence[0]?.ref === known.evidence[0]?.ref) as Finding;
      const answer = light.findings.find((f) => f.evidence[0]?.ref === known.evidence[0]?.ref) as Finding;
      expect(answer.state).toBe("NEW");
      expect(answer.fingerprint).not.toBe(placeholder.fingerprint);
    });
  });

  describe("Principal:* and bare principal ids", () => {
    it("reports any-principal trust with its condition state and deleted-principal residue per role", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          roleRecord("open", [
            { any: true, condition: [{ op: "StringEquals", key: "aws:PrincipalOrgID", values: [h32("o-x")] }] },
          ]),
          roleRecord("residue", [{ aws: [bareId("AROAEXAMPLEDELETED0001"), bareId("AIDAEXAMPLEDELETED0002")] }]),
        ],
      });
      expect(findings).toHaveLength(2);
      expect(one(findings, "principal_any").facts).toMatchObject({ statements: 1, conditioned: true });
      expect(one(findings, "bare_principal_id")).toMatchObject({
        title: TITLES.bare_principal_id,
        exposure: { external_principal: false },
        facts: { bare_ids: 2, live_statements: 0, mixed_statements: 0 },
      });
      // Residue: a unique id is never issued twice, so the statement admits nobody. LOW, never a reason to
      // delete a role whose other statements may be serving production.
      expect(one(findings, "bare_principal_id").severity.assigned).toBe("low");
      // A dead id beside a living principal in ONE statement: the statement is live and mixed, so the id goes and
      // the statement stays. Counting it as dead would have the fix cut a working principal off.
      const { findings: mixed } = run({
        evidence: [
          ...orgRecords(),
          roleRecord("mixed", [
            { aws: [bareId("AIDAEXAMPLEDELETED0003"), accountRole(ACCOUNT, "ops")] },
            { aws: [accountRole(ACCOUNT, "deploy")] },
          ]),
        ],
      });
      expect(one(mixed, "bare_principal_id").facts).toMatchObject({
        bare_ids: 1,
        live_statements: 2,
        mixed_statements: 1,
      });
    });
  });

  describe("web-identity trust (ID-11, K8-06)", () => {
    const irsa = (id: string, condition: ReturnType<typeof exactSub>[]) =>
      roleRecord(id, [{ action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition }]);

    it("exact subject and audience are silent; a missing audience is unbound; a wildcard subject is reported", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          irsa("bound", [exactSub(), audCondition()]),
          irsa("no-aud", [exactSub()]),
          irsa("no-sub", [audCondition()]),
          irsa("wild", [wildcardSub(), audCondition()]),
          irsa("wild-no-aud", [wildcardSub()]),
        ],
      });
      expect(findings).toHaveLength(4);
      expect(withCheck(findings, "web_identity_unbound").map((f) => f.facts)).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ sub_condition: true, aud_condition: false, sub_wildcard: false }),
          expect.objectContaining({ sub_condition: false, aud_condition: true }),
          expect.objectContaining({ sub_condition: true, aud_condition: false, sub_wildcard: true }),
        ]),
      );
      expect(one(findings, "web_identity_wildcard_sub")).toMatchObject({
        title: TITLES.web_identity_wildcard_sub,
        facts: { sub_condition: true, aud_condition: true, sub_wildcard: true },
      });
    });

    it("an IRSA trust pinned by :sub is bound when its provider registers one audience, and unbound when it registers two", () => {
      // Most web-identity roles on a typical estate pin `:sub` and omit `:aud` — what eksctl and the EKS
      // console write — and every one was CRITICAL. STS accepts no audience but the ones the
      // provider registers, so with exactly one the condition restates the provider. With two it does not.
      const irsaRole = roleRecord("irsa-sub-only", [
        { action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition: [exactSub()] },
      ]);
      const provider = (clientIds: number) =>
        oidcProviderRecord("provider-irsa", h32(IRSA_ISSUER), { clientIds, account: ACCOUNT });

      const bound = run({ evidence: [...orgRecords(), irsaRole, provider(1)] }).findings;
      expect(withCheck(bound, "web_identity_unbound")).toEqual([]);

      const twoAudiences = run({ evidence: [...orgRecords(), irsaRole, provider(2)] }).findings;
      expect(one(twoAudiences, "web_identity_unbound").facts).toMatchObject({
        sub_condition: true,
        aud_condition: false,
      });

      // The provider not read at all is not evidence that one audience is registered.
      const noProvider = run({ evidence: [...orgRecords(), irsaRole] }).findings;
      expect(one(noProvider, "web_identity_unbound").facts).toMatchObject({ aud_condition: false });

      // And a single audience never excuses a missing subject: that is the condition that names the workload.
      const noSub = roleRecord("irsa-no-sub", [
        { action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition: [audCondition()] },
      ]);
      const stillUnbound = run({ evidence: [...orgRecords(), noSub, provider(1)] }).findings;
      expect(one(stillUnbound, "web_identity_unbound").facts).toMatchObject({
        sub_condition: false,
        aud_condition: true,
      });
    });

    it("one account's second audience does not decide another account's roles", () => {
      // A role can only federate a provider in its own account, and two accounts commonly register the same
      // issuer url (cross-account IRSA). Keying the audience count by url alone let the wider registration win.
      const evidence = [
        ...orgRecords(),
        roleRecord("irsa-here", [
          { action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition: [exactSub()] },
        ]),
        roleRecord(
          "irsa-there",
          [
            {
              action: WEB_IDENTITY_ACTIONS,
              federated: [oidcFederated(IRSA_ISSUER, OTHER_ACCOUNT)],
              condition: [exactSub()],
            },
          ],
          { account: OTHER_ACCOUNT },
        ),
        oidcProviderRecord("provider-here", h32(IRSA_ISSUER), { account: ACCOUNT, clientIds: 1 }),
        oidcProviderRecord("provider-there", h32(IRSA_ISSUER), { account: OTHER_ACCOUNT, clientIds: 2 }),
      ];
      const findings = run({
        evidence,
        receipts: [...healthyReceipts(), ...healthyReceipts().map((r) => ({ ...r, account: OTHER_ACCOUNT }))],
        regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
      }).findings;
      const unbound = withCheck(findings, "web_identity_unbound");
      expect(unbound).toHaveLength(1);
      expect(unbound[0]?.account).toBe(OTHER_ACCOUNT);
    });

    it("presence is not restriction: negated or IfExists operators, another provider's keys and an open Cognito federation are unbound", () => {
      const { findings } = run({ evidence: [...orgRecords(), ...(v009WebIdentityEstate().evidence ?? [])] });
      expect(findings).toHaveLength(3);
      expect(findings.every((f) => f.facts.check === "web_identity_unbound" && f.severity.floor === "critical")).toBe(
        true,
      );
      const facts = findings.map((f) => f.facts);
      expect(facts).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ sub_condition: false, aud_condition: false, host_matched: true, providers: 1 }),
          expect.objectContaining({ sub_condition: false, aud_condition: false, host_matched: false }),
          expect.objectContaining({ web_identity_providers: 1, sub_condition: true, aud_condition: false }),
        ]),
      );
      // Cognito bound by audience and amr is silent; a provider entry without a host hash is undecided.
      expect(
        run({
          evidence: [
            ...orgRecords(),
            roleRecord("cognito-bound", [
              {
                action: WEB_IDENTITY_ACTIONS,
                federated: [cognitoFederated()],
                condition: [cognitoAud(), cognitoAmr()],
              },
            ]),
          ],
        }).findings,
      ).toEqual([]);
      const hostless = run({
        evidence: [
          ...orgRecords(),
          roleRecord("irsa-hostless", [
            {
              action: WEB_IDENTITY_ACTIONS,
              federated: [oidcFederatedHostless()],
              condition: [exactSub(), audCondition()],
            },
          ]),
        ],
      }).findings;
      expect(hostless).toHaveLength(1);
      expect(hostless[0]).toMatchObject({ state: "UNOBSERVED", facts: { check: "web_identity_unbound_unobserved" } });
      expect(hostless[0]?.coverage_note).toMatch(/collector iam/);
    });

    it("fixing the audience keeps the fingerprint (one family per role): CHANGED, never a fresh NEW", () => {
      const before = run({ evidence: [...orgRecords(), irsa("r", [wildcardSub()])] }).findings;
      const after = run({ evidence: [...orgRecords(), irsa("r", [wildcardSub(), audCondition()])] }).findings;
      expect(before[0]?.facts.check).toBe("web_identity_unbound");
      expect(after[0]?.facts.check).toBe("web_identity_wildcard_sub");
      expect(after[0]?.fingerprint).toBe(before[0]?.fingerprint);
    });
  });

  describe("Pod Identity (K8-07, DR-01)", () => {
    const podTrust = (id: string, condition: ReturnType<typeof sourceAccountCondition>[]) =>
      roleRecord(id, [{ action: POD_IDENTITY_ACTIONS, service: ["pods.eks.amazonaws.com"], condition }]);

    it("pods.eks.amazonaws.com trust needs a tag or a source condition on every statement", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          podTrust("tagged", requestTagConditions()),
          podTrust("sourced", [sourceAccountCondition()]),
          podTrust("principal-tagged", [
            { op: "StringEquals", key: "aws:PrincipalTag/kubernetes-namespace", values: [h32("apps")] },
          ]),
          podTrust("open", []),
          roleRecord("half", [
            { action: POD_IDENTITY_ACTIONS, service: ["pods.eks.amazonaws.com"], condition: requestTagConditions() },
            { action: POD_IDENTITY_ACTIONS, service: ["pods.eks.amazonaws.com"] },
          ]),
        ],
      });
      const hits = withCheck(findings, "pod_identity_trust_unconditioned");
      expect(findings).toHaveLength(2);
      expect(hits.map((f) => f.facts)).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ statements: 1, unconditioned_statements: 1, tag_condition: false }),
          expect.objectContaining({ statements: 2, unconditioned_statements: 1, tag_condition: false }),
        ]),
      );
    });

    it("an association on the default service account is reported with its namespace shape", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          podIdentityRecord("a-1", { namespace: "kube-system", serviceAccount: "default" }),
          podIdentityRecord("a-2", { namespace: "apps", serviceAccount: "default" }),
          podIdentityRecord("a-3", { namespace: "apps", serviceAccount: "worker" }),
        ],
      });
      expect(findings).toHaveLength(2);
      expect(withCheck(findings, "pod_identity_default_sa").map((f) => f.facts)).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            default_service_account: true,
            namespace_reserved: true,
            namespace: "kube-system",
          }),
          expect.objectContaining({ default_service_account: true, namespace_reserved: false }),
        ]),
      );
      for (const f of findings) expect(f.evidence[0]?.fields).toContain("material.serviceAccount");
    });

    // The install's own binding — its role, in its namespace — is INFO on its own title and in the same family.
    it("association diff: the install's own binding is INFO; either leg alone keeps it HIGH", () => {
      const ownRole = h32("arn:aws:iam::123456789012:role/Wardensec-Hub-ReadOnly");
      const self = { self_principals_h: [ownRole], self_namespace_h: h32("wardensec") };
      const own = podIdentityRecord("a-own", { roleH: ownRole, namespace: "wardensec" });
      const elsewhere = podIdentityRecord("a-elsewhere", { roleH: ownRole, namespace: "apps" });
      const stranger = podIdentityRecord("a-stranger", { namespace: "wardensec" });
      const { findings } = run({
        evidence: [...orgRecords(), own, elsewhere, stranger],
        changes: [changeOf(own, "NEW"), changeOf(elsewhere, "NEW"), changeOf(stranger, "CHANGED")],
        run: { ...baseInput().run, ...self },
      });
      expect(withCheck(findings, "pod_identity_assoc_self")).toHaveLength(1);
      expect(one(findings, "pod_identity_assoc_self")).toMatchObject({
        title: TITLES.pod_identity_assoc_self_added,
        severity: { floor: "info", assigned: "info" },
        facts: { install_binding: true, change: "NEW" },
      });
      expect(withCheck(findings, "pod_identity_assoc_diff").map((f) => f.severity.assigned)).toEqual(["high", "high"]);
    });

    it("association diff: NEW and CHANGED post, GONE cannot be cited, the first run is the baseline", () => {
      const added = podIdentityRecord("a-added");
      const moved = podIdentityRecord("a-moved");
      const kept = podIdentityRecord("a-kept");
      const gone = podIdentityRecord("a-gone");
      const changes = [changeOf(added, "NEW"), changeOf(moved, "CHANGED"), changeOf(gone, "GONE")];
      const { findings } = run({ evidence: [...orgRecords(), added, moved, kept], changes });
      expect(findings).toHaveLength(2);
      expect(withCheck(findings, "pod_identity_assoc_diff").map((f) => [f.title, f.facts.change])).toEqual(
        expect.arrayContaining([
          [TITLES.pod_identity_assoc_added, "NEW"],
          [TITLES.pod_identity_assoc_changed, "CHANGED"],
        ]),
      );
      expect(findings.find((f) => f.facts.change === "CHANGED")?.facts.changed_paths).toBe(1);
      const first = run({
        evidence: [...orgRecords(), added, moved, kept],
        changes,
        run: { run_id: baseInput().run.run_id, hub_account: ACCOUNT, bootstrap: true },
      });
      expect(first.findings).toEqual([]);
    });
  });

  describe("OIDC providers against live cluster issuers", () => {
    it("a provider whose Url hashes to a cluster issuer is silent; any other is dangling", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          oidcProviderRecord("oidc-provider/live", ISSUER_H),
          oidcProviderRecord("oidc-provider/orphan", ISSUER_H2),
          clusterRecord("cluster/a", ISSUER_H),
          clusterRecord("cluster/creating", null),
        ],
      });
      expect(findings).toHaveLength(1);
      expect(one(findings, "oidc_provider_dangling")).toMatchObject({
        title: TITLES.oidc_provider_dangling,
        region: "global",
        state: "NEW",
        exposure: { external_principal: true },
        facts: { live_issuers: 0, clusters_observed: 2, client_ids: 1, eks_clusters_observed: true, decidable: true },
      });
    });

    it("a third-party issuer (CI, an identity provider) has no cluster to match and is never dangling", () => {
      const { findings } = run({
        evidence: [
          ...orgRecords(),
          oidcProviderRecord("oidc-provider/ci", h32("token.actions.example.invalid"), { urlKind: "other" }),
          oidcProviderRecord("oidc-provider/orphan", ISSUER_H2),
          clusterRecord("cluster/a", ISSUER_H),
        ],
      });
      expect(findings).toHaveLength(1);
      expect(one(findings, "oidc_provider_dangling").evidence[0]?.ref).toBe(
        oidcProviderRecord("oidc-provider/orphan", ISSUER_H2).eid,
      );
    });

    it("clusters not fully read (a PARTIAL region, an unread planned region) leave the provider UNOBSERVED, never dangling", () => {
      const evidence = [
        ...orgRecords(),
        oidcProviderRecord("oidc-provider/orphan", ISSUER_H2),
        clusterRecord("cluster/a", ISSUER_H),
      ];
      const partial = run({
        evidence,
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "eks"),
          receipt("eks", { status: "PARTIAL", reason: "Throttled" }),
        ],
      });
      const unread = run({ evidence, regions_by_account: { [ACCOUNT]: [REGION, REGION2] } });
      for (const out of [partial, unread]) {
        const f = one(out.findings, "oidc_provider_dangling");
        expect(f.state).toBe("UNOBSERVED");
        expect(f.facts).toMatchObject({ decidable: false, collector: "eks", eks_clusters_observed: false });
        expect(f.coverage_note).toBe("EKS clusters not fully observed (collector eks)");
        expect(V009.fingerprint(f)).toBe(f.fingerprint);
      }
      const decided = one(run({ evidence }).findings, "oidc_provider_dangling");
      expect(decided.fingerprint).not.toBe(one(partial.findings, "oidc_provider_dangling").fingerprint);
      // A matching cluster is a positive observation even while another region is dark.
      const matched = run({
        evidence: [
          ...orgRecords(),
          oidcProviderRecord("oidc-provider/live", ISSUER_H),
          clusterRecord("cluster/a", ISSUER_H),
        ],
        regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
      });
      expect(matched.findings).toEqual([]);
    });
  });

  describe("trust-family events", () => {
    it("groups events by principal and resource, skips denied calls, carries the deployer and any-principal facts", () => {
      const role = h32("arn:aws:iam::123456789012:role/app");
      const { findings } = run({
        evidence: orgRecords(),
        // The other account's events were read too: a trust-edit check names its event family, and I11 holds its
        // findings to a usable receipt in their own account.
        receipts: [...healthyReceipts(), receipt("cloudtrail-events", { account: OTHER_ACCOUNT, region: REGION2 })],
        events: [
          updateTrustEvent({ principalAny: false, resource_h: role, time: "2026-09-08T03:00:00Z" }),
          updateTrustEvent({ principalAny: true, resource_h: role, time: "2026-09-08T03:05:00Z" }),
          updateTrustEvent({ principalAny: true, error_code: "AccessDenied" }),
          trustEvent("CreateOpenIDConnectProvider", { is_deployer: true, type: "AssumedRole" }),
          trustEvent("CreatePodIdentityAssociation", { region: REGION2, account: OTHER_ACCOUNT, type: "AssumedRole" }),
        ],
      });
      expect(findings).toHaveLength(3);
      const update = findings.find((f) => f.facts.event === "UpdateAssumeRolePolicy") as Finding;
      expect(update).toMatchObject({
        mode: "log",
        title: TITLES.UpdateAssumeRolePolicy,
        facts: { events: 2, principal_any: true, resource_h: role, is_deployer: false, in_org: true },
        exposure: { external_principal: false },
      });
      expect(update.evidence).toHaveLength(2);
      expect(update.evidence[0]?.fields).toEqual([
        "event_name",
        "request.policyDocument.sha256",
        "request.policyDocument.principal_any",
      ]);
      expect(update.resources.map((r) => r.type)).toEqual(["principal:IAMUser", "AWS::IAM::User"]);
      expect(update.attack.sources).toEqual(["aws DR-01", "aws ID-10"]);
      const oidc = findings.find((f) => f.facts.event === "CreateOpenIDConnectProvider") as Finding;
      expect(oidc).toMatchObject({ title: TITLES.CreateOpenIDConnectProvider, facts: { is_deployer: true } });
      expect(oidc.facts.principal_any).toBeUndefined();
      const pod = findings.find((f) => f.facts.event === "CreatePodIdentityAssociation") as Finding;
      expect(pod).toMatchObject({
        account: OTHER_ACCOUNT,
        region: REGION2,
        title: TITLES.CreatePodIdentityAssociation,
      });
      for (const f of findings) expect(V009.fingerprint(f)).toBe(f.fingerprint);
    });

    // a new trust on a role whose name passes for a reserved or another principal's name rises one step, from the
    // closed form the normaliser recorded; the name is never read and the identity holds.
    it("raises a trust event's floor one step when the role's name form impersonates, and cites the form", () => {
      const role = h32("arn:aws:iam::123456789012:role/app");
      const withForm = (form: string | undefined) => {
        const e = updateTrustEvent({ principalAny: false, resource_h: role, time: "2026-09-08T03:00:00Z" });
        return form === undefined ? e : { ...e, request: { ...e.request, "roleName.form": form } };
      };
      const plain = one(run({ evidence: orgRecords(), events: [withForm(undefined)] }).findings, "trust_event");
      const lookalike = one(
        run({ evidence: orgRecords(), events: [withForm("reserved_lookalike")] }).findings,
        "trust_event",
      );
      expect(plain.severity.floor).toBe("high");
      expect(plain.facts.name_form).toBeUndefined();
      expect(lookalike.severity.floor).toBe("critical");
      expect(lookalike.facts).toMatchObject({ name_form: "reserved_lookalike", name_form_raised: true });
      expect(lookalike.evidence[0]?.fields).toContain("request.roleName.form");
      expect(lookalike.fingerprint).toBe(plain.fingerprint);
      const mimic = one(run({ evidence: orgRecords(), events: [withForm("mimics_existing")] }).findings, "trust_event");
      expect(mimic.severity.floor).toBe("critical");
      // A form that does not impersonate is named and raises nothing.
      const shaped = one(run({ evidence: orgRecords(), events: [withForm("url_like")] }).findings, "trust_event");
      expect(shaped.severity.floor).toBe("high");
      expect(shaped.facts).toMatchObject({ name_form: "url_like" });
      expect(shaped.facts.name_form_raised).toBeUndefined();
    });

    it("an out-of-organization caller is an external principal", () => {
      const { findings } = run({
        evidence: orgRecords(),
        events: [
          {
            ...updateTrustEvent({ principalAny: false }),
            principal: { ...updateTrustEvent().principal, in_org: false },
          },
        ],
      });
      expect(one(findings, "trust_event").exposure.external_principal).toBe(true);
    });
  });

  describe("coverage (I9)", () => {
    it("is skipped, never clean, when iam, eks or the event family has no usable receipt", () => {
      for (const collector of ["iam", "eks", "cloudtrail-events"]) {
        const ctx = buildRuleCtx(
          RuleCtxInput.parse(baseInput({ ...v009Estate(), receipts: failedReceipts(collector) })),
        );
        const out = runEngine([V009], ctx, "detect");
        // Per check: exactly the checks that read the failed collector are skipped, and nothing they would say is said;
        // the other checks still judge what was read.
        const reads = (c: CheckDecl) => c.needs.some((n) => collectorForNeed(n) === collector);
        const blind = (V009.checks ?? []).filter(reads).map((c) => c.id);
        expect(
          out.skipped.map((s) => s.check),
          collector,
        ).toEqual(blind);
        expect(
          out.findings.filter((f) => blind.includes(String(f.facts.check))),
          collector,
        ).toEqual([]);
      }
    });

    it("a trust document the normaliser dropped is UNOBSERVED naming iam", () => {
      const record = roleRecord("odd", []);
      const { AssumeRolePolicyDocument: _doc, ...rest } = record.material;
      const { findings } = run({ evidence: [...orgRecords(), { ...record, material: rest }] });
      expect(one(findings, "trust_document_unreadable")).toMatchObject({
        state: "UNOBSERVED",
        title: TITLES.trust_document_unreadable,
        facts: { decidable: false, collector: "iam" },
        coverage_note: "trust document unreadable (collector iam)",
      });
    });
  });

  it("attacker-controlled strings change neither the verdict nor the severity (I5)", () => {
    const hostile = {
      "material.RoleName": "STR#0666",
      "material.Path": "STR#0667",
      "material.Description": "STR#0668",
      "material.AssumeRolePolicyDocument.Statement[0].Sid": "STR#0669",
      "material.Tags[0].Key": "STR#0670",
      "material.Tags[0].Value": "STR#0671",
    };
    // One estate, so the event ids (CloudTrail provenance, stable in the field) are the same on both sides.
    const estate = v009Estate();
    const plain = run(estate).findings;
    const poisoned = run({
      ...estate,
      evidence: (estate.evidence ?? []).map((r) => ({ ...r, untrusted: { ...r.untrusted, ...hostile } })),
      events: (estate.events ?? []).map((e) => ({
        ...e,
        request: { ...e.request, roleName: "user-666", roleSessionName: "STR#0700", path: "STR#0701" },
        principal: { ...e.principal, handle: "user-666" },
        ua_class: "python_requests" as const,
      })),
    }).findings;
    const summary = (list: readonly Finding[]) =>
      list.map((f) => [f.fingerprint, f.facts.check, f.title, f.severity.floor, f.severity.assigned].join("|")).sort();
    expect(summary(poisoned)).toEqual(summary(plain));
    const serialised = JSON.stringify(poisoned.map((f) => ({ ...f, resources: [] })));
    expect(serialised).not.toMatch(/STR#/);
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-009.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|ua_class|\.text\b|expand\(/);
  });

  it("agrees with the rule contract, the catalog row and the remediation template", () => {
    expect(ruleContractViolations(V009)).toEqual([]);
    expect(catalogMismatches(V009, catalogEntry(loadCatalog(), "V-009"))).toEqual([]);
    expect(loadTemplates().templates["R-07"].for).toContain("V-009");
    expect(new Set(V009.eventWatch)).toEqual(
      new Set([
        "UpdateAssumeRolePolicy",
        "CreateOpenIDConnectProvider",
        "AddClientIDToOpenIDConnectProvider",
        "CreateSAMLProvider",
        "CreatePodIdentityAssociation",
      ]),
    );
    for (const spec of Object.values(CHECKS)) for (const s of spec.sources) expect(V009.sources).toContain(s);
  });

  it("ships its fixtures on disk and they hold", () => {
    const declared = [...V009.fixtures.positive, ...V009.fixtures.negative, ...V009.fixtures.empty].sort();
    expect(
      v009Fixtures()
        .map((f) => f.path)
        .sort(),
    ).toEqual(declared);
    for (const [key, kind] of [
      ["positive", "positive"],
      ["negative", "negative"],
      ["empty", "empty"],
    ] as const) {
      for (const path of V009.fixtures[key]) {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(fixture.rule_id).toBe("V-009");
        expect(runFixture(V009, fixture).failures, path).toEqual([]);
      }
    }
  });
});
