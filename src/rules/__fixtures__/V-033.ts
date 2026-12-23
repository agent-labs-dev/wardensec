import type { z } from "zod";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-033.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import { h, roleArn, roleRecord, S3_READ_DOC, trust, WILDCARD_ADMIN_DOC } from "./V-010.js";

// V-033 scenario builders and the fixtures/rules/V-033/* files they generate (tools/gen-rule-fixtures.ts). A project
// and a stored source credential are shaped as the normaliser leaves them (collectors/aws/cicd-identity.ts through
// normalise/kinds.ts): closed enums, booleans and counts, the service role keyed so it joins the role's Arn_h. Roles
// come from V-010's builders, so the admin reading is V-010's own. Nothing here names a real estate.
export const RULE_ID = "V-033";
export const BUILD_TRUST = trust({ service: ["codebuild.amazonaws.com"] });

export interface ProjectOpts {
  role?: string;
  sourceType?: string;
  privileged?: boolean;
  visibility?: "PRIVATE" | "PUBLIC_READ";
  secretNamed?: number;
  // undefined: no webhook at all.
  webhook?: { events: string[]; untrusted: boolean; gated: boolean };
}

export function projectRecord(name: string, o: ProjectOpts = {}): EvidenceRecord {
  const arn = `arn:aws:codebuild:${REGION}:${ACCOUNT}:project/${name}`;
  const material: Record<string, JsonValue> = {
    serviceRole_h: h(roleArn(o.role ?? "build-role")),
    sourceType: o.sourceType ?? "GITHUB",
    sourceAuthType: "OAUTH",
    buildspecInline: false,
    environmentType: "LINUX_CONTAINER",
    imageKind: "managed",
    privilegedMode: o.privileged ?? false,
    envPlaintext: 1,
    envParameterStore: 0,
    envSecretsManager: 0,
    envSecretNamed: o.secretNamed ?? 0,
    visibility: o.visibility ?? "PRIVATE",
    badgeEnabled: false,
    webhook: o.webhook !== undefined,
    webhookGroups: o.webhook === undefined ? 0 : 1,
    ...(o.webhook === undefined
      ? {}
      : {
          webhookEvents: o.webhook.events,
          webhookUntrustedEvents: o.webhook.untrusted,
          webhookActorGated: o.webhook.gated,
        }),
  };
  return {
    eid: eidFor("cicd.project", ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "cicd.project",
    source: {
      api: "codebuild:BatchGetProjects",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: { names: 1 },
    },
    resource: { type: "AWS::CodeBuild::Project", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.name": "STR#3301" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function credentialRecord(name: string, authType: string, serverType = "GITHUB"): EvidenceRecord {
  const arn = `arn:aws:codebuild:${REGION}:${ACCOUNT}:token/${name}`;
  const material: Record<string, JsonValue> = { serverType, authType };
  return {
    eid: eidFor("cicd.source_credential", ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "cicd.source_credential",
    source: {
      api: "codebuild:ListSourceCredentials",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: {},
    },
    resource: { type: "AWS::CodeBuild::SourceCredential", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export const adminRole = (name: string): EvidenceRecord =>
  roleRecord(name, { trust: BUILD_TRUST, inline: [WILDCARD_ADMIN_DOC] });
export const scopedRole = (name: string): EvidenceRecord =>
  roleRecord(name, { trust: BUILD_TRUST, inline: [S3_READ_DOC] });

export function v033Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: [...healthyReceipts(), receipt("cicd-identity")], ...over });
}

const OPEN = { events: ["PULL_REQUEST_CREATED", "PULL_REQUEST_UPDATED"], untrusted: true, gated: false };

export function openEstate(): EvidenceRecord[] {
  return [
    adminRole("deploy-role"),
    projectRecord("deploy", { role: "deploy-role", privileged: true, webhook: OPEN }),
    projectRecord("docs-site", { role: "docs-role", visibility: "PUBLIC_READ" }),
    scopedRole("docs-role"),
  ];
}

export function secretsEstate(): EvidenceRecord[] {
  return [
    scopedRole("build-role"),
    projectRecord("api", { secretNamed: 2 }),
    credentialRecord("github-pat", "PERSONAL_ACCESS_TOKEN"),
    credentialRecord("bitbucket", "BASIC_AUTH", "BITBUCKET"),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V033_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-033/pos/admin-role-open-webhook-public-project.json",
    fixture: {
      name: "a project as an administrator, started by pull requests anyone can open, and a publicly readable one",
      rule_id: RULE_ID,
      kind: "positive",
      input: v033Input(openEstate()),
      expect: {
        findings: 3,
        severities: { "check=role_admin": "high", "check=webhook_open": "high", "check=project_public": "high" },
        titles: [TITLES.ROLE_ADMIN, TITLES.WEBHOOK_OPEN, TITLES.PROJECT_PUBLIC],
        facts: [
          { check: "role_admin", privileged_mode: true, webhook: true },
          { check: "webhook_open", events: 2, role_admin: true, privileged_mode: true },
          { check: "project_public", public: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-033/pos/plaintext-secret-and-token-credential.json",
    fixture: {
      name: "secret-named plaintext variables and two stored source credentials that are long-lived tokens",
      rule_id: RULE_ID,
      kind: "positive",
      input: v033Input(secretsEstate()),
      expect: {
        findings: 3,
        severities: { "check=plaintext_secret": "medium", "check=static_credential": "medium" },
        titles: [TITLES.PLAINTEXT_SECRET, TITLES.STATIC_CREDENTIAL],
        facts: [
          { check: "plaintext_secret", variables: 2 },
          { check: "static_credential", auth_type: "PERSONAL_ACCESS_TOKEN", server_type: "GITHUB" },
          { check: "static_credential", auth_type: "BASIC_AUTH", server_type: "BITBUCKET" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-033/neg/gated-scoped-private-and-oauth.json",
    fixture: {
      name: "a gated webhook, push-only webhook, a scoped role, private projects and an OAuth credential",
      rule_id: RULE_ID,
      kind: "negative",
      input: v033Input([
        scopedRole("build-role"),
        projectRecord("gated", {
          webhook: { events: ["PULL_REQUEST_CREATED"], untrusted: true, gated: true },
        }),
        projectRecord("push-only", { webhook: { events: ["PUSH"], untrusted: false, gated: false } }),
        // A role this snapshot does not hold (another account's): no verdict, never an administrator by default.
        projectRecord("elsewhere", { role: "not-in-this-snapshot" }),
        credentialRecord("oauth", "OAUTH"),
        credentialRecord("connection", "CODECONNECTIONS"),
      ]),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-033/empty/cicd-identity-receipt-failed.json",
    fixture: {
      name: "the CodeBuild receipt FAILED: the rule is UNOBSERVED, never clean, even with an open project in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...openEstate(), ...secretsEstate()],
        receipts: [...healthyReceipts(), receipt("cicd-identity", { status: "FAILED", reason: "AccessDenied" })],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
