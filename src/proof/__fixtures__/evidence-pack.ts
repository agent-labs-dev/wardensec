import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { statementAttacker } from "../attacker.js";
import { loadPack } from "../catalog.js";
import { attestorRoleArn } from "../estate-key.js";
import { buildEvidencePack, headlineOfScore, type StatementBinding } from "../evidence.js";
import { canonicalQuery } from "../lake.js";
import type { AttackCall, ProofRecord } from "../types.js";
import { STORE_ID } from "./anchor-events.js";
import { rowsFor } from "./referee-rows.js";
import { signedLake, signedTrail } from "./signed-trail.js";

// A sealed evidence pack over the fixture record, with the AWS-signed trail and Lake results it rests on, and the
// statement fields deep verify binds it to. Test keys only; accounts and ids are made up.

const { pack } = loadPack();
export const BASE = JSON.parse(readFileSync(new URL("./record.json", import.meta.url), "utf8")) as ProofRecord;
export const ACCT = "111111111111";
export const RUN = BASE.run;
export const KEY_ARN = `arn:aws:kms:us-east-1:${ACCT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
export const ATTESTOR = attestorRoleArn({ account: ACCT });
export const sha = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

/** The record with a workload (IRSA) line and a leaked-key line beside the fixture's human chains. */
export function record(): ProofRecord {
  const r = structuredClone(BASE);
  const base = (BASE.attacks["S-07"] ?? [])[0] as AttackCall;
  const line = (scenario: string, foothold: "F1" | "F4", caller: string, op: string, at: string): AttackCall => ({
    ...base,
    scenario,
    step: "s1",
    foothold,
    caller_arn: caller,
    source_identity: null,
    op,
    at,
    request_id: `req-${scenario}-${at}`,
    event_tid: null,
    event_time: null,
    resources: [`arn:aws:sqs:us-east-1:${ACCT}:wdp-${RUN}-goal-4`],
  });
  r.attacks["S-12"] = [
    line(
      "S-12",
      "F1",
      `arn:aws:sts::${ACCT}:assumed-role/foothold-${RUN}-1/botocore-session-1`,
      "ssm:PutParameter",
      "2026-10-30T12:20:00Z",
    ),
  ];
  r.attacks["S-40"] = [
    line(
      "S-40",
      "F4",
      `arn:aws:iam::${ACCT}:user/wardensec-proof/foothold-${RUN}-f4`,
      "sqs:SetQueueAttributes",
      "2026-10-30T12:25:00Z",
    ),
  ];
  // The fixture's free-play chains were driven by the lock's first attacker model, and each finished with calls sent
  // (record.json attacker); its scripted chains are recorded beside them (record.json scripted).
  return r;
}

export const SIGN_EVENT = {
  eventID: "kms-sign-1",
  eventTime: "2026-10-30T13:59:00Z",
  eventSource: "kms.amazonaws.com",
  eventName: "Sign",
  awsRegion: "us-east-1",
  recipientAccountId: ACCT,
  requestID: "kms-req-1",
  requestParameters: { keyId: KEY_ARN, signingAlgorithm: "ED25519_SHA_512" },
  userIdentity: {
    type: "AssumedRole",
    arn: `arn:aws:sts::${ACCT}:assumed-role/Proof-Attestor/attest`,
    sessionContext: { sessionIssuer: { arn: ATTESTOR } },
  },
};

export const QUERY_ID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
export const QUERY = { run: RUN, eventDataStoreId: STORE_ID, start: BASE.window.from, end: BASE.window.to };
/** The attestor's own StartQuery row, which AWS logs with the query text and the id it returned. */
export const START_QUERY = {
  eventID: "ct-start-1",
  eventTime: "2026-10-30T13:58:00Z",
  eventSource: "cloudtrail.amazonaws.com",
  eventName: "StartQuery",
  awsRegion: "us-east-1",
  recipientAccountId: ACCT,
  requestID: "ct-req-1",
  requestParameters: { queryStatement: canonicalQuery(QUERY) },
  responseElements: { queryId: QUERY_ID },
  userIdentity: SIGN_EVENT.userIdentity,
};

export function build(
  over: {
    extra?: Record<string, unknown>[];
    lakeRows?: (rows: Record<string, unknown>[]) => Record<string, unknown>[];
    attestorRows?: Record<string, unknown>[];
    estateKey?: null;
  } = {},
) {
  const rec = record();
  const ids = Object.keys(rec.attacks).sort();
  const { rows } = rowsFor(ids.flatMap((id) => rec.attacks[id] ?? []));
  const trail = signedTrail(
    [...rows, ...(over.attestorRows ?? [SIGN_EVENT, START_QUERY]), ...(over.extra ?? [])],
    [ACCT],
    ["us-east-1"],
    rec.window.from,
    rec.window.to,
  );
  const lake = signedLake(over.lakeRows ? over.lakeRows(rows) : rows);
  return buildEvidencePack({
    pack,
    record: rec,
    scope: { accounts: [ACCT], regions: ["us-east-1"], partition: "aws" },
    digests: trail.digests,
    logs: trail.logs,
    lake: [{ account: ACCT, query: QUERY, query_id: QUERY_ID, query_string: canonicalQuery(QUERY), ...lake }],
    estateKey: over.estateKey === null ? null : { key_arn: KEY_ARN, attestor_role_arn: ATTESTOR },
  });
}

/** The verified statement's fields deep verify binds the pack to, as the emitter would write them for `b`. */
export function statementFor(b: ReturnType<typeof build>, over: Partial<StatementBinding> = {}): StatementBinding {
  const notTested = b.result.score.summary.not_tested.map((n) => `${n.id}: ${n.reason}`);
  const attacker = b.result.record.attacker;
  return {
    assurance: "self-run",
    scope: { accounts_in_scope: 1, regions: ["us-east-1"] },
    order: { not_before: BASE.window.from, expires: BASE.window.to },
    validity: { issued: "2026-10-30T14:30:00Z" },
    result: headlineOfScore(b.result.score),
    anchors: b.anchors,
    catalogue: { not_tested: notTested },
    ...(attacker === null ? {} : { attacker: statementAttacker(attacker, notTested) }),
    ...over,
  };
}
