// The local console's "single" story: the suspected case's role contained by one single action an approver signed
// from the case's finding, in force, and its undo signed and in its hold. Every object is shaped as the console files it
// and the verifier writes it, so the console reads them through its own readers (routes/defend.ts defendHeld).

import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { ContainFacts } from "../../defend/contain.js";
import { act12, actHash } from "../../verifier/challenge.js";
import { actBody, withClass } from "../../verifier/testing/judge.js";
import { defendKeys } from "../routes/defend.js";

type Obj = { readonly [key: string]: Json };

const MIN = 60_000;
const ACCOUNT = "123456789012";
const ROLE = "etl-runner-temp";
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/${ROLE}`;
/** The finding the action was planned from: the suspected case's unexplained role creation. */
export const SINGLE_FID = "f/RoLeMade42";
export const SINGLE_RULE = "V-003";
export const SINGLE_TITLE = "IAM role created by a non-deployer principal";

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const hex = (c: string) => c.repeat(64);

/** The finding's facts as the run wrote them: the role named by its ARN alone, its unique id left to the verifier. */
export function singleFacts(runId: string): ContainFacts {
  return {
    run_id: runId,
    chain_hash: hex("1"),
    checkpoint: "rules",
    finding_id: SINGLE_FID,
    rule_id: SINGLE_RULE,
    title: SINGLE_TITLE,
    fingerprint: hex("2"),
    citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: hex("3") }],
    trail_events: [],
    targets: [{ cloud: "aws", account: ACCOUNT, region: "global", type: "iam.role", arn: ROLE_ARN }],
  };
}

export const SINGLE_SESSION = `arn:aws:sts::${ACCOUNT}:assumed-role/ops-admin/ops`;

/** The facts once a later read holds the role's deletion by the session, `agoMs` before now. */
export function singleGoneFacts(runId: string, nowMs: number, agoMs: number): ContainFacts {
  const at = iso(nowMs - agoMs);
  return {
    ...singleFacts(runId),
    targets: [],
    gone: [{ arn: ROLE_ARN, type: "iam.role", why: "deleted", at, by: SINGLE_SESSION }],
  };
}

function sig(credentialId: string): Obj {
  return {
    kind: "webauthn",
    credential_id: credentialId,
    authenticator_data: "A".repeat(64),
    client_data_json: "B".repeat(96),
    signature: "C".repeat(96),
  };
}

export function demoActEntry(seq: number, kind: string, hash: string, atMs: number, extra: Obj = {}): Obj {
  return {
    v: 1,
    seq,
    prev_hash: hex("a"),
    at: iso(atMs),
    verifier_build: hex("b"),
    drill: false,
    kind,
    authority_anchor: { head: hex("c"), hash: hex("d"), count: 1, seq: 1 },
    hash: hex("e"),
    act: hash.slice(0, 12),
    act_hash: hash,
    ...extra,
  };
}

/** The call a revert's entry carries, as the verifier writes it. */
function revertCall(hash: string): Obj {
  return {
    item: 0,
    step: 0,
    op: "detach_role_policy",
    account: ACCOUNT,
    region: "global",
    resource_arn: ROLE_ARN,
    params: { PolicyArn: `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll` },
    session: {
      role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
      session_name: `wd-a-${hash.slice(0, 32)}`,
      source_identity: `wd-defend-${hash.slice(0, 32)}`,
      access_key_id: "ASIAEXAMPLEEXAMPLE02",
      mode: "act",
      expires: "2026-10-19T12:15:00Z",
    },
  };
}

export interface DemoSingle {
  /** Objects under the state prefix, by key, stored canonical. */
  readonly objects: ReadonlyMap<string, string>;
  /** The head's live item for the action; null once it has ended. */
  readonly item: Obj | null;
  /** The action's ledger entries, accepted, read back and (ended) reverted, oldest first, at the head's last numbers. */
  readonly entries: readonly ((seq: number) => Obj)[];
}

/**
 * Signed 40 minutes before `atMs` by `credentialId`, in force from 23 minutes before it for an hour; its undo signed 10
 * minutes before it and confirmed, in a hold of 30 minutes that ends 20 minutes after it. `ended`: the same an hour
 * earlier, so the undo took effect 40 minutes before `atMs` and nothing of the action is in force.
 */
export function demoSingle(atMs: number, credentialId: string, runId: string, ended = false): DemoSingle {
  const facts = singleFacts(runId);
  const from = ended ? atMs - 60 * MIN : atMs;
  const signed = from - 40 * MIN;
  const applied = from - 23 * MIN;
  const ends = applied + 60 * MIN;
  const base = JSON.parse(
    canon(actBody()).split("444455556666").join(ACCOUNT).split("role/ci-deployer").join(`role/${ROLE}`),
  ) as Obj;
  const plan = base.plan as Obj;
  const body: Obj = {
    ...base,
    created: iso(signed),
    not_after: iso(signed + 14 * MIN),
    note: `Contain the role named by finding ${SINGLE_RULE}.`,
    evidence: {
      ...(base.evidence as Obj),
      finding_id: SINGLE_FID,
      rule_id: SINGLE_RULE,
      title: SINGLE_TITLE,
      subjects: [ROLE_ARN],
      run_id: runId,
    },
    plan: { ...plan, at: iso(signed - 30_000) },
  };
  const hash = actHash(canon(body));
  const request = { body, sigs: [sig(credentialId)] } as Obj;
  const undoSigned = from - 10 * MIN;
  const undone = undoSigned + 30 * MIN + MIN;
  const critical = withClass(body as Record<string, Json>, "critical");
  const undoBody: Obj = {
    ...critical,
    intent: "revert",
    act_ref: hash,
    created: iso(undoSigned),
    not_after: iso(undoSigned + 45 * MIN),
    plan: { ...(critical.plan as Obj), intent: "revert", at: iso(undoSigned - 30_000) },
  };
  const undoHash = actHash(canon(undoBody));
  const objects = new Map<string, string>([
    [defendKeys.act(hash, signed), canon(request)],
    [defendKeys.act(undoHash, undoSigned), canon({ body: undoBody, sigs: [sig(credentialId)] })],
    [`defend/verdicts/${hash}.json`, canon({ v: 1, act_hash: hash, verdict: "accepted", at: iso(applied) })],
    ...(ended
      ? [
          [
            `defend/verdicts/${undoHash}.json`,
            canon({ v: 1, act_hash: undoHash, verdict: "accepted", at: iso(undone) }),
          ] as const,
        ]
      : []),
    [
      `defend/holds/${undoHash}.json`,
      canon({
        v: 1,
        kind: "held",
        act_hash: undoHash,
        act12: act12(undoHash),
        hold_until: iso(undoSigned + 30 * MIN),
        notice_at: iso(undoSigned + MIN),
        hold_s: 1800,
        counted: [{ credential_id: credentialId, counter: 1 }],
      }),
    ],
  ]);
  const item = facts.targets[0] as Obj;
  return {
    objects,
    item: ended
      ? null
      : {
          act12: act12(hash),
          item: 0,
          action: "aws.iam.role.quarantine",
          target_sha256: actHash(canon(item)),
          class: "standard",
          expires_at: iso(ends),
        },
    entries: [
      (seq) =>
        demoActEntry(seq, "accepted", hash, applied, { request, matches_suggestion: false, expires_at: iso(ends) }),
      (seq) => demoActEntry(seq, "read_back_ok", hash, applied + 1000),
      ...(ended
        ? [
            (seq: number) => demoActEntry(seq, "revert_accepted", hash, undone, { request_hash: undoHash }),
            (seq: number) => demoActEntry(seq, "reverted", hash, undone, { call: revertCall(hash) }),
          ]
        : []),
    ],
  };
}
