import { describe, expect, it } from "vitest";
import { buildMatchSet } from "../../embers/match.js";
import { emberHash, reconcileEmbers } from "../../embers/registry.js";
import { EMBER_TYPE_LABELS } from "../../model/config.js";
import type { EventRecord, Finding } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, RUN_ID } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES, V045 } from "./V-045.js";

// The producer → consumer joins V-045 depends on: the signed registry and the Secret reconcile to a watched set
// (src/embers/registry.ts), the event normaliser matches each raw CloudTrail record against it while the identifiers
// are in memory and keeps only hashes (EventRecord.ember), and decides `wd_run` from the raw sourceIdentity; the rule
// reads only those and its findings carry no identifier.

const JOIN_SALT = "5a".repeat(32);
const JOIN_KEY = "AKIAJOINEMBER0000045";
const JOIN_ROLE = `arn:aws:iam::${ACCOUNT}:role/legacy/break-glass`;
const JOIN_SECRET = `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/root-db-Xy12Zq`;
const JOIN_KMS = `arn:aws:kms:us-east-1:${ACCOUNT}:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;
const SECRET_SET = [
  { kind: "access_key", id: JOIN_KEY },
  { kind: "role", id: JOIN_ROLE },
  { kind: "secret", id: JOIN_SECRET },
  { kind: "kms_key", id: JOIN_KMS },
] as const;
const JOIN_REGISTRY = {
  salt: JOIN_SALT,
  embers: SECRET_SET.map((e) => ({
    kind: e.kind,
    h: emberHash(JOIN_SALT, e.kind, e.id),
    type_label: EMBER_TYPE_LABELS[e.kind],
  })),
  count: SECRET_SET.length,
};
const SELF_ROLE = `arn:aws:iam::${ACCOUNT}:role/wardensec-spoke`;
const keyed = keyedHasher();

function joinCtx(): EventContext {
  const r = reconcileEmbers(JOIN_REGISTRY, SECRET_SET);
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(45) }),
    ipClass: new IpClassifier(["198.51.100.0/24"]),
    orgAccounts: new Set([ACCOUNT]),
    embers: buildMatchSet(JOIN_SALT, r.watch, SECRET_SET),
  };
}

let seq = 0x4500;
function rawEvent(
  source: string,
  name: string,
  params: Record<string, unknown> | null,
  identity: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  seq += 1;
  return {
    eventVersion: "1.08",
    eventID: `${seq.toString(16).padStart(8, "0")}-1234-4abc-8def-0123456789ab`,
    eventTime: "2026-09-08T05:10:00Z",
    eventName: name,
    eventSource: source,
    awsRegion: "us-east-1",
    readOnly: true,
    sourceIPAddress: "203.0.113.9",
    userAgent: "aws-cli/2.15.0",
    recipientAccountId: ACCOUNT,
    userIdentity: identity,
    requestParameters: params,
    responseElements: null,
    ...extra,
  };
}

const BY_EMBER_KEY = {
  type: "IAMUser",
  principalId: "AIDAJOIN000000000045",
  arn: `arn:aws:iam::${ACCOUNT}:user/svc-legacy`,
  accountId: ACCOUNT,
  accessKeyId: JOIN_KEY,
};
const BY_OUTSIDER = {
  type: "AssumedRole",
  principalId: "AROAOUT0000000000045:x",
  arn: "arn:aws:sts::999999999999:assumed-role/x/y",
  accountId: "999999999999",
  accessKeyId: "ASIAOUT0000000000045",
};
function ownSession(sourceIdentity: string, issuer = SELF_ROLE): Record<string, unknown> {
  return {
    type: "AssumedRole",
    principalId: "AROASELF000000000045:wardensec-run",
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/wardensec-spoke/wardensec-run`,
    accountId: ACCOUNT,
    accessKeyId: "ASIASELF000000000045",
    sessionContext: {
      sessionIssuer: { type: "Role", principalId: "AROASELF000000000045", arn: issuer, accountId: ACCOUNT },
      sourceIdentity,
      attributes: { mfaAuthenticated: "false", creationDate: "2026-09-08T05:00:00Z" },
    },
  };
}

function normalised(records: Record<string, unknown>[], ctx: EventContext = joinCtx()): EventRecord[] {
  return records.map((r) => {
    const n = normaliseCloudTrailRecord(r, ctx);
    if (!n.ok) throw new Error(`${n.reason}: ${n.detail}`);
    return n.record;
  });
}

function run(events: EventRecord[]): Finding[] {
  const input = baseInput({
    run: { run_id: RUN_ID, hub_account: ACCOUNT, self_principals_h: [keyed(SELF_ROLE)] },
    events,
    embers: { key_coverage: [], state: [] },
  });
  const out = runEngine([V045], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const RUN_IDENTITY = "wardensec-run-01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const IDS = [JOIN_KEY, JOIN_ROLE, JOIN_SECRET, JOIN_KMS, "break-glass", "root-db"];

describe("V-045 joins", () => {
  it("a decoy key's call, a decoy role assumed and a decoy secret read, through the normaliser, never named", () => {
    const events = normalised([
      rawEvent("s3.amazonaws.com", "ListBuckets", null, BY_EMBER_KEY),
      rawEvent("sts.amazonaws.com", "AssumeRole", { roleArn: JOIN_ROLE, roleSessionName: "s" }, BY_OUTSIDER, {
        resources: [{ ARN: JOIN_ROLE, accountId: ACCOUNT, type: "AWS::IAM::Role" }],
      }),
      rawEvent("secretsmanager.amazonaws.com", "GetSecretValue", { secretId: "prod/root-db" }, BY_OUTSIDER),
      rawEvent("s3.amazonaws.com", "ListBuckets", null, BY_OUTSIDER),
    ]);
    expect(events[0]?.ember).toEqual([
      { kind: "access_key", h: emberHash(JOIN_SALT, "access_key", JOIN_KEY), field: "caller_key", via: "caller" },
    ]);
    expect(events[3]?.ember).toBeUndefined();
    const findings = run(events);
    expect(findings.map((f) => f.facts.check).sort()).toEqual(
      [CODES.key_used, CODES.role_assumed, CODES.secret_read].sort(),
    );
    const text = JSON.stringify({ events, findings });
    for (const id of IDS) expect(text).not.toContain(id);
  });

  it("the run's own metadata read is excluded by role and source identity together, decided from the raw record", () => {
    const own = normalised([
      rawEvent("iam.amazonaws.com", "GetRole", { roleName: "break-glass" }, ownSession(RUN_IDENTITY)),
    ]);
    expect(own[0]?.principal.wd_run).toBe(true);
    expect(own[0]?.ember?.map((t) => t.field)).toEqual(["role_name"]);
    expect(run(own)).toEqual([]);

    // A chosen sourceIdentity on another role, or a near-miss of the run form on ours, is not excluded.
    const spoofed = normalised([
      rawEvent(
        "iam.amazonaws.com",
        "GetRole",
        { roleName: "break-glass" },
        ownSession(RUN_IDENTITY, `arn:aws:iam::${ACCOUNT}:role/other`),
      ),
      rawEvent("iam.amazonaws.com", "GetRole", { roleName: "break-glass" }, ownSession("wardensec-run-anything")),
    ]);
    expect(spoofed[1]?.principal.wd_run).toBeUndefined();
    // One session made both calls: one finding on it, both cited.
    expect(run(spoofed)).toMatchObject([{ facts: { check: CODES.inspected, events: 2 } }]);

    // A value read by the run's own session is critical.
    const read = normalised([
      rawEvent("secretsmanager.amazonaws.com", "GetSecretValue", { secretId: JOIN_SECRET }, ownSession(RUN_IDENTITY)),
    ]);
    expect(run(read)).toMatchObject([
      { facts: { check: CODES.secret_read, by_self: true }, severity: { assigned: "critical" } },
    ]);
  });

  it("neutralising a decoy, read from the raw delete, is EMBER_ALTERED", () => {
    const events = normalised([
      rawEvent(
        "iam.amazonaws.com",
        "UpdateAccessKey",
        { accessKeyId: JOIN_KEY, status: "Inactive", userName: "svc-legacy" },
        BY_OUTSIDER,
        {
          readOnly: false,
        },
      ),
    ]);
    expect(run(events).map((f) => f.facts.check)).toEqual([CODES.altered]);
  });

  it("without a watched set the normaliser keeps nothing and the rule has nothing to judge", () => {
    const { embers: _drop, ...plain } = joinCtx();
    const events = normalised([rawEvent("s3.amazonaws.com", "ListBuckets", null, BY_EMBER_KEY)], plain);
    expect(events[0]?.ember).toBeUndefined();
    expect(run(events)).toEqual([]);
  });
});
