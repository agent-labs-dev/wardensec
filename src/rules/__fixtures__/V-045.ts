import type { z } from "zod";
import { emberHash } from "../../embers/registry.js";
import type { EmberTouch, EventRecord, KeyedHash } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-045.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  accessKeyRecord,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

// V-045 scenario builders and the fixtures/rules/V-045/* files they generate (tools/gen-rule-fixtures.ts). An event
// carries only what the normaliser keeps of an ember: its registry hash, kind, field and direction
// (EventRecord.ember, src/embers/match.ts); the identifiers below exist only to compute those hashes.
export const RULE_ID = "V-045";
const h = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);

export const SALT = "ab".repeat(32);
export const EMBER_KEY_ID = "AKIAEMBER00000000045";
export const EMBER_ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ops-legacy-admin`;
export const EMBER_SECRET_ARN = `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/db-root-Ab12Cd`;
export const EMBER_PARAM_ARN = `arn:aws:ssm:us-east-1:${ACCOUNT}:parameter/prod/deploy/token`;
export const EMBER_KMS_ARN = `arn:aws:kms:us-east-1:${ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;

export const KEY_EMBER = emberHash(SALT, "access_key", EMBER_KEY_ID);
export const ROLE_EMBER = emberHash(SALT, "role", EMBER_ROLE_ARN);
export const SECRET_EMBER = emberHash(SALT, "secret", EMBER_SECRET_ARN);
export const PARAM_EMBER = emberHash(SALT, "parameter", EMBER_PARAM_ARN);
export const KMS_EMBER = emberHash(SALT, "kms_key", EMBER_KMS_ARN);

export const INTRUDER_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/decoy-holder`);
export const INTRUDER_KEY_H: KeyedHash = h(EMBER_KEY_ID);
export const OUTSIDER_H: KeyedHash = h("arn:aws:sts::999999999999:assumed-role/x/y");
// Warden's own read role (what run/analyse.ts selfPrincipals keys) and one of its sessions.
export const SELF_ROLE_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:role/wardensec-spoke`);
export const SELF_SESSION_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-spoke/wardensec-run`);
export const OTHER_ROLE_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:role/inventory-tool`);
export const SLR_SESSION_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/AWSServiceRoleForConfig/x`);

const minutes = (n: number): string => new Date(Date.parse(NOW) - n * 60_000).toISOString();

function touch(kind: EmberTouch["kind"], hash: string, field: EmberTouch["field"], via: EmberTouch["via"]): EmberTouch {
  return { kind, h: hash, field, via };
}

/** An event as the normaliser leaves it when an ember matched. */
export function emberEvent(
  opts: EventOpts,
  touches: EmberTouch[],
  principal: Partial<Pick<EventRecord["principal"], "wd_run" | "slr">> = {},
): EventRecord {
  const e = event(opts);
  return { ...e, principal: { ...e.principal, ...principal }, ember: touches };
}

const ownSession = (o: EventOpts): EventOpts => ({
  ...o,
  type: "AssumedRole",
  principal_h: SELF_SESSION_H,
  session_issuer_h: SELF_ROLE_H,
  read_only: true,
});

// The decoy key is used twice (once refused, in two regions), the decoy role is assumed from outside, the decoy
// secret is read by Warden's own role (still critical) and the decoy parameter is read by path.
export function usedEstate(): Pick<RuleCtxInput, "events"> {
  const byKey: EventOpts = { principal_h: INTRUDER_H, access_key_h: INTRUDER_KEY_H, read_only: true };
  return {
    events: [
      emberEvent({ ...byKey, name: "ListBuckets", source: "s3.amazonaws.com", time: minutes(50) }, [
        touch("access_key", KEY_EMBER, "caller_key", "caller"),
      ]),
      emberEvent(
        {
          ...byKey,
          name: "GetCallerIdentity",
          source: "sts.amazonaws.com",
          region: REGION2,
          error_code: "AccessDenied",
          time: minutes(45),
        },
        [touch("access_key", KEY_EMBER, "caller_key", "caller")],
      ),
      emberEvent(
        {
          principal_h: OUTSIDER_H,
          type: "AssumedRole",
          in_org: false,
          principal_account: "999999999999",
          name: "AssumeRole",
          source: "sts.amazonaws.com",
          time: minutes(40),
        },
        [touch("role", ROLE_EMBER, "role_arn", "target"), touch("role", ROLE_EMBER, "resource_arn", "target")],
      ),
      emberEvent(
        ownSession({ name: "GetSecretValue", source: "secretsmanager.amazonaws.com", time: minutes(30) }),
        [touch("secret", SECRET_EMBER, "secret_id", "target")],
        { wd_run: true },
      ),
      emberEvent(
        {
          principal_h: INTRUDER_H,
          name: "GetParametersByPath",
          source: "ssm.amazonaws.com",
          read_only: true,
          time: minutes(20),
        },
        [touch("parameter", PARAM_EMBER, "parameter_path", "target")],
      ),
    ],
  };
}

// The decoy key deleted, the decoy role looked up by a tool of the estate, and the decoy secret described by a session
// that claims the run's source identity from a role that is not Warden's.
export function alteredEstate(): Pick<RuleCtxInput, "events"> {
  return {
    events: [
      emberEvent({ principal_h: INTRUDER_H, name: "DeleteAccessKey", time: minutes(50) }, [
        touch("access_key", KEY_EMBER, "access_key_id", "target"),
      ]),
      emberEvent(
        {
          principal_h: h("inventory-session"),
          type: "AssumedRole",
          session_issuer_h: OTHER_ROLE_H,
          name: "GetRole",
          read_only: true,
          time: minutes(40),
        },
        [touch("role", ROLE_EMBER, "role_name", "target")],
      ),
      emberEvent(
        {
          principal_h: h("spoofed-session"),
          type: "AssumedRole",
          session_issuer_h: OTHER_ROLE_H,
          name: "DescribeSecret",
          source: "secretsmanager.amazonaws.com",
          read_only: true,
          time: minutes(30),
        },
        [touch("secret", SECRET_EMBER, "secret_id", "target")],
        { wd_run: true },
      ),
    ],
  };
}

const KEY_RECORD = (): ReturnType<typeof accessKeyRecord> => accessKeyRecord(EMBER_KEY_ID, INTRUDER_KEY_H, "Inactive");

// The wholesale read: the decoy key made inactive and its last-used date moved; a role whose state the run cannot
// judge, and a secret whose cited record the run does not hold: neither is judged.
export function stateEstate(): Pick<RuleCtxInput, "evidence" | "embers"> {
  const record = KEY_RECORD();
  return {
    evidence: [record],
    embers: {
      key_coverage: [],
      state: [
        {
          kind: "access_key",
          h: KEY_EMBER,
          account: ACCOUNT,
          eid: record.eid,
          found: true,
          inactive: true,
          last_used_moved: true,
        },
        {
          kind: "role",
          h: ROLE_EMBER,
          account: ACCOUNT,
          eid: record.eid,
          found: "unknown",
          last_used_moved: "unknown",
        },
        { kind: "secret", h: SECRET_EMBER, eid: "e/111111111111", found: false },
      ],
    },
  };
}

// Warden's own metadata reads (its role and its run source identity) and a service-linked role's, on decoys:
// the only exclusions. An everyday event with no ember beside them.
export function ownReadsEstate(): Pick<RuleCtxInput, "events"> {
  return {
    events: [
      emberEvent(
        ownSession({ name: "GetRole", time: minutes(50) }),
        [touch("role", ROLE_EMBER, "role_name", "target")],
        {
          wd_run: true,
        },
      ),
      emberEvent(
        ownSession({ name: "DescribeSecret", source: "secretsmanager.amazonaws.com", time: minutes(45) }),
        [touch("secret", SECRET_EMBER, "secret_id", "target")],
        { wd_run: true },
      ),
      emberEvent(
        {
          principal_h: SLR_SESSION_H,
          type: "AssumedRole",
          name: "ListGrants",
          source: "kms.amazonaws.com",
          read_only: true,
          time: minutes(40),
        },
        [touch("kms_key", KMS_EMBER, "kms_key_id", "target")],
        { slr: true },
      ),
      event({ principal_h: INTRUDER_H, name: "ListUsers", read_only: true, time: minutes(30) }),
    ],
  };
}

export function selfRun(): RuleCtxInput["run"] {
  return { run_id: RUN_ID, hub_account: ACCOUNT, self_principals_h: [SELF_ROLE_H] };
}

type FixtureInput = z.input<typeof RuleFixture>;

// The view a run passes when it built the match set and nothing is registered or read (V-045's Rule.unwired holds every
// check while RuleCtx.embers is absent, so a scenario that judges events carries it).
const NO_EMBERS: NonNullable<RuleCtxInput["embers"]> = { key_coverage: [], state: [] };

export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

export const V045_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-045/pos/ember-used.json",
    fixture: {
      name: "a decoy key used, a decoy role assumed from outside, a decoy secret read by our own role, a parameter read by path",
      rule_id: RULE_ID,
      kind: "positive",
      input: { embers: NO_EMBERS, ...baseInput({ run: selfRun(), ...usedEstate() }) },
      expect: {
        findings: 5,
        severities: { "*": "critical" },
        titles: [
          TITLES.EMBER_KEY_USED,
          TITLES.EMBER_ROLE_ASSUMED,
          TITLES.EMBER_SECRET_READ,
          TITLES.EMBER_PARAMETER_READ,
        ],
        facts: [
          { check: "EMBER_KEY_USED", events: 1, denied: 1, order_eligible: true, per_call: true },
          { check: "EMBER_ROLE_ASSUMED", in_org: false, order_eligible: true },
          { check: "EMBER_SECRET_READ", by_self: true, order_eligible: false },
          { check: "EMBER_PARAMETER_READ", field: "parameter_path" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-045/pos/ember-altered-and-inspected.json",
    fixture: {
      name: "a decoy key deleted, a decoy role looked up by a tool, a decoy secret described under a borrowed source identity",
      rule_id: RULE_ID,
      kind: "positive",
      input: { embers: NO_EMBERS, ...baseInput({ run: selfRun(), ...alteredEstate() }) },
      expect: {
        findings: 3,
        severities: { "check=EMBER_ALTERED": "critical", "check=EMBER_INSPECTED": "high" },
        titles: [TITLES.EMBER_ALTERED, TITLES.EMBER_INSPECTED],
        facts: [
          { check: "EMBER_ALTERED", ember_kind: "access_key" },
          { check: "EMBER_INSPECTED", ember_kind: "role" },
          { check: "EMBER_INSPECTED", ember_kind: "secret", by_self: false },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-045/pos/ember-state.json",
    fixture: {
      name: "the decoy key made inactive and its last use moved; an undecidable role and an uncited secret stay silent",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput({ run: selfRun(), ...stateEstate() }),
      expect: {
        findings: 2,
        severities: { "check=EMBER_STATE": "high", "check=EMBER_LAST_USED_CHANGED": "critical" },
        titles: [TITLES.EMBER_STATE, TITLES.EMBER_LAST_USED_CHANGED],
        facts: [
          { check: "EMBER_STATE", inactive: true, missing: false },
          { check: "EMBER_LAST_USED_CHANGED", ember_kind: "access_key" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-045/neg/own-metadata-reads.json",
    fixture: {
      name: "our own read role's and a service-linked role's metadata calls on decoys: nothing",
      rule_id: RULE_ID,
      kind: "negative",
      input: { embers: NO_EMBERS, ...baseInput({ run: selfRun(), ...ownReadsEstate() }) },
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-045/empty/events-receipt-failed.json",
    fixture: {
      name: "the events collector failed: decoy use is unread, nothing is called quiet",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        run: selfRun(),
        ...usedEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
