import type { z } from "zod";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../cognito/V-020.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";
import { h } from "./V-010.js";

// V-020 scenario builders and the fixtures/rules/V-020/* files they generate (tools/gen-rule-fixtures.ts). A pool is
// shaped as the normaliser leaves it (collectors/aws/cognito-pools.ts through normalise/kinds.ts): closed enums,
// booleans and counts, its clients summarised. Nothing here names a real estate.
export const RULE_ID = "V-020";

export interface ClientOpts {
  secret?: boolean;
  passwordFlow?: boolean;
  existenceErrors?: "ENABLED" | "LEGACY" | "UNSET";
}

export interface PoolOpts {
  mfa?: "OFF" | "ON" | "OPTIONAL";
  selfSignup?: boolean;
  verified?: number;
  minLength?: number;
  // undefined: the clients were not all read.
  clients?: ClientOpts[];
  clientsRead?: boolean;
}

export function poolRecord(name: string, o: PoolOpts = {}): EvidenceRecord {
  const arn = `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_${name}`;
  const clientsRead = o.clientsRead ?? o.clients !== undefined;
  const material: Record<string, JsonValue> = {
    mfaConfiguration: o.mfa ?? "ON",
    selfSignup: o.selfSignup ?? false,
    autoVerifiedAttributes: o.verified ?? 1,
    passwordMinLength: o.minLength ?? 10,
    passwordRequiredClasses: 4,
    deletionProtection: "ACTIVE",
    clientsRead,
    ...(clientsRead && (o.clients ?? []).length > 0
      ? {
          clients: (o.clients ?? []).map((c) => ({
            secretSet: c.secret ?? false,
            passwordFlow: c.passwordFlow ?? false,
            preventUserExistenceErrors: c.existenceErrors ?? "ENABLED",
          })),
        }
      : {}),
  };
  return {
    eid: eidFor("cognito.pool", ACCOUNT, REGION, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "cognito.pool",
    source: {
      api: "cognito-idp:DescribeUserPool",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: {},
    },
    resource: { type: "AWS::Cognito::UserPool", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.name": "STR#3301" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function v020Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: [...healthyReceipts(), receipt("cognito")], ...over });
}

export function openEstate(): EvidenceRecord[] {
  return [poolRecord("customers", { selfSignup: true, verified: 0, mfa: "OFF", clients: [] })];
}

export function looseEstate(): EvidenceRecord[] {
  return [
    poolRecord("web", {
      minLength: 6,
      clients: [
        { passwordFlow: true, secret: false },
        { passwordFlow: true, secret: true, existenceErrors: "LEGACY" },
        { existenceErrors: "UNSET" },
      ],
    }),
  ];
}

export function hardenedEstate(): EvidenceRecord[] {
  return [
    // Admin-only, MFA on, verified, long passwords, SRP-only clients that hide who exists.
    poolRecord("staff", { clients: [{ secret: true }, {}] }),
    // Sign-up is open but verification and a second factor stand.
    poolRecord("public", { selfSignup: true, verified: 2, mfa: "OPTIONAL", clients: [{}] }),
    // Admin-only with no second factor is a LOW finding elsewhere; here the clients were never read, so none is filed.
    poolRecord("partial", { clientsRead: false }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V020_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-020/pos/open-signup-no-second-factor.json",
    fixture: {
      name: "a pool anyone can sign up to with nothing verified and no second factor",
      rule_id: RULE_ID,
      kind: "positive",
      input: v020Input(openEstate()),
      expect: {
        findings: 2,
        severities: { "check=signup_open": "high", "check=mfa_off": "medium" },
        titles: [TITLES.signup_open, TITLES.mfa_off],
        facts: [
          { check: "signup_open", mfa_off: true },
          { check: "mfa_off", self_signup: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-020/pos/weak-password-and-leaky-clients.json",
    fixture: {
      name: "a six-character minimum, two clients that send the password and two that say which users exist",
      rule_id: RULE_ID,
      kind: "positive",
      input: v020Input(looseEstate()),
      expect: {
        findings: 3,
        severities: { "*": "low" },
        titles: [TITLES.password_weak, TITLES.client_password_flow, TITLES.client_enumeration],
        facts: [
          { check: "password_weak", min_length: 6 },
          { check: "client_password_flow", clients: 2, public_clients: 1 },
          { check: "client_enumeration", clients: 2 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-020/neg/admin-only-verified-and-hardened.json",
    fixture: {
      name: "an admin-only pool, an open one with verification and a second factor, and one whose clients were not read",
      rule_id: RULE_ID,
      kind: "negative",
      input: v020Input(hardenedEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-020/empty/cognito-receipt-failed.json",
    fixture: {
      name: "the Cognito receipt FAILED: the rule is UNOBSERVED, never clean, even with an open pool in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: [...openEstate(), ...looseEstate()],
        receipts: [...healthyReceipts(), receipt("cognito", { status: "FAILED", reason: "AccessDenied" })],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
