import type { z } from "zod";
import type { EventRecord, KeyedHash } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { COGNITO_SOURCE, TITLES } from "../cognito/V-020a.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { requestTitles } from "../shared/request-titles.js";
import { ACCOUNT, baseInput, type EventOpts, event, healthyReceipts, RUN_ID, receipt } from "./estate.js";

// V-020a scenario builders and the fixtures/rules/V-020a/* files they generate (tools/gen-rule-fixtures.ts). Every
// identifier is the fixtures' own; a username never appears, because the records never carry one.
export const RULE_ID = "V-020a";
const h = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);

export const SUPPORT_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/support-tool`);
export const STOLEN_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/eng-laptop`);
export const PIPELINE_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/ci-deploy/run-91`);
export const POOL_H: KeyedHash = h("us-west-2_ExamplePool");
export const CLIENT_H: KeyedHash = h("7example0client0id0000000");
export const BOT_NET: KeyedHash = h("192.0.2.0/24");
export const CLOUD_NET: KeyedHash = h("198.51.100.0/24");
export const MIXED_NET: KeyedHash = h("203.0.113.0/24");
export const BOT_IP: KeyedHash = h("192.0.2.77");

const minutes = (n: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + n * 60_000).toISOString();
export const T_MINUS = (n: number): string => minutes(-n);

function ev(opts: EventOpts): EventRecord {
  return event({ source: COGNITO_SOURCE, ip_class: "org_egress", ...opts });
}

// The stolen-key shape: a long-lived key, from a network nobody had seen, creating accounts in an identity pool
// outside its sign-up flow, setting each a permanent password and putting one in a group; every call succeeded.
export function poolSeedingEstate(): Pick<RuleCtxInput, "events"> {
  const who = STOLEN_H;
  const base: EventOpts = {
    principal_h: who,
    ip_class: "unknown",
    net_h: BOT_NET,
    ip_h: BOT_IP,
    ua_class: "aws_sdk_python",
  };
  const created = [0, 1, 2, 3].map((i) =>
    ev({
      ...base,
      name: "AdminCreateUser",
      request: { userPoolId: POOL_H, messageAction: "SUPPRESS" },
      time: T_MINUS(90 - i),
    }),
  );
  const passwords = [0, 1, 2, 3].map((i) =>
    ev({
      ...base,
      name: "AdminSetUserPassword",
      request: { userPoolId: POOL_H, permanent: true },
      time: T_MINUS(85 - i),
    }),
  );
  const grouped = ev({ ...base, name: "AdminAddUserToGroup", request: { userPoolId: POOL_H }, time: T_MINUS(80) });
  return { events: [...created, ...passwords, grouped] };
}

// A support tool walking the whole pool from an AWS-hosted box the estate does not own, and a sign-up script
// from one residential /24: half its sign-ups refused as duplicates.
export function walkAndBurstEstate(): Pick<RuleCtxInput, "events"> {
  const listed = Array.from({ length: 24 }, (_, i) =>
    ev({
      principal_h: SUPPORT_H,
      name: "ListUsers",
      read_only: true,
      ip_class: "aws_cloud",
      net_h: CLOUD_NET,
      request: { userPoolId: POOL_H, limit: 60 },
      time: T_MINUS(200 - i),
    }),
  );
  const signups = Array.from({ length: 12 }, (_, i) =>
    ev({
      type: "Unknown",
      principal_h: h("unknown"),
      name: "SignUp",
      ip_class: "unknown",
      net_h: BOT_NET,
      ip_h: BOT_IP,
      ua_class: "other",
      request: { clientId: CLIENT_H },
      ...(i % 2 === 0 ? { error_code: "UsernameExistsException" } : {}),
      time: T_MINUS(60 - i),
    }),
  );
  return { events: [...listed, ...signups] };
}

// A person creating an app client and changing the pool by hand, from a network the estate owns.
export function configChangeEstate(): Pick<RuleCtxInput, "events"> {
  return {
    events: [
      ev({ principal_h: STOLEN_H, name: "CreateUserPoolClient", request: { userPoolId: POOL_H }, time: T_MINUS(30) }),
      ev({ principal_h: STOLEN_H, name: "UpdateUserPool", request: { userPoolId: POOL_H }, time: T_MINUS(29) }),
    ],
  };
}

// Everyday traffic: the pipeline creating users and changing the pool, a support tool paging a few times, sign-ups
// spread over networks, one admin call refused, and a service acting for a principal.
export function everydayEstate(): Pick<RuleCtxInput, "events"> {
  const pipeline = (name: string, minute: number): EventRecord =>
    ev({
      principal_h: PIPELINE_H,
      type: "AssumedRole",
      is_deployer: true,
      name,
      request: { userPoolId: POOL_H },
      time: T_MINUS(minute),
    });
  const listed = Array.from({ length: 5 }, (_, i) =>
    ev({
      principal_h: SUPPORT_H,
      name: "ListUsers",
      read_only: true,
      request: { userPoolId: POOL_H, limit: 60 },
      time: T_MINUS(150 - i),
    }),
  );
  const signups = Array.from({ length: 9 }, (_, i) =>
    ev({
      type: "Unknown",
      principal_h: h("unknown"),
      name: "SignUp",
      ip_class: "unknown",
      net_h: i % 3 === 0 ? BOT_NET : i % 3 === 1 ? CLOUD_NET : MIXED_NET,
      ip_h: h(`ip|${i}`),
      ua_class: "console",
      request: { clientId: CLIENT_H },
      time: T_MINUS(100 - i),
    }),
  );
  return {
    events: [
      pipeline("AdminCreateUser", 40),
      pipeline("AdminCreateUser", 39),
      pipeline("UpdateUserPoolClient", 38),
      ...listed,
      ...signups,
      ev({
        principal_h: STOLEN_H,
        name: "AdminCreateUser",
        error_code: "AccessDenied",
        request: { userPoolId: POOL_H },
        time: T_MINUS(20),
      }),
      ev({
        principal_h: SUPPORT_H,
        name: "AdminCreateUser",
        invoked_by: "lambda.amazonaws.com",
        request: { userPoolId: POOL_H },
        time: T_MINUS(10),
      }),
    ],
  };
}

type FixtureInput = z.input<typeof RuleFixture>;

export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

const withPack = (over: Partial<RuleCtxInput>): RuleCtxInput =>
  baseInput({
    run: { run_id: RUN_ID, hub_account: ACCOUNT, packs: ["core", "cognito"] },
    ...over,
  });

export const V020A_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-020a/pos/accounts-minted-by-hand.json",
    fixture: {
      name: "four customer accounts created by hand from an unknown network, each given a permanent password: one HIGH row",
      rule_id: RULE_ID,
      kind: "positive",
      input: withPack(poolSeedingEstate()),
      expect: {
        findings: 1,
        severities: { "code=ADMIN_CREATED": "high" },
        titles: [TITLES.ADMIN_CREATED],
        facts: [
          {
            code: "ADMIN_CREATED",
            users: 4,
            passwords_set: 4,
            groups_added: 1,
            ip_class: "unknown",
            pools: 1,
            events: 9,
            events_cited: 9,
          },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-020a/pos/pool-walked-and-signup-burst.json",
    fixture: {
      name: "a support tool pages the whole pool from a cloud box; a sign-up script from one network, half refused",
      rule_id: RULE_ID,
      kind: "positive",
      input: withPack(walkAndBurstEstate()),
      expect: {
        findings: 2,
        severities: { "code=POOL_LISTED": "medium", "code=SIGNUP_BURST": "medium" },
        titles: [TITLES.POOL_LISTED, requestTitles["V-020a"]],
        facts: [
          { code: "POOL_LISTED", calls: 24, ip_class: "aws_cloud", by_deployer: false },
          { code: "SIGNUP_BURST", signups: 12, failed: 6, ip_class: "unknown", pools: 0 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-020a/pos/pool-configuration-changed.json",
    fixture: {
      name: "an app client created and the pool changed by hand from the office: one MEDIUM row",
      rule_id: RULE_ID,
      kind: "positive",
      input: withPack(configChangeEstate()),
      expect: {
        findings: 1,
        severities: { "code=POOL_CONFIG_CHANGED": "medium" },
        titles: [TITLES.POOL_CONFIG_CHANGED],
        facts: [
          { code: "POOL_CONFIG_CHANGED", changes: 2, event_names: 2, pool_deleted: false, ip_class: "org_egress" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-020a/neg/pipeline-and-everyday-traffic.json",
    fixture: {
      name: "the pipeline mints users and changes the pool, support pages a little, sign-ups spread out, one refusal",
      rule_id: RULE_ID,
      kind: "negative",
      input: withPack(everydayEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-020a/empty/events-receipt-failed.json",
    fixture: {
      name: "the events collector failed: the pool is unread, nothing is called quiet",
      rule_id: RULE_ID,
      kind: "empty",
      input: withPack({
        ...poolSeedingEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
