import { beforeAll, describe, expect, it } from "vitest";
import { defendLedger } from "../../cli/__fixtures__/defend-ledger.js";
import { PLAN_TARGET, signedPlan } from "../../defend/__fixtures__/signed-plan.js";
import { type SignedActSession, signedActSessions } from "../../defend/own-acts.js";
import type { EventRecord, Finding, KeyedHash } from "../../model/index.js";
import { roleKey } from "../../normalise/lineage.js";
import { keyedDefendSessions } from "../../run/defend-own.js";
import { keyed, roleRecord } from "../__fixtures__/deployment.js";
import { baseInput, event, healthyReceipts, REGION } from "../__fixtures__/estate.js";
import { fixtureScopeErrors } from "../__fixtures__/event-scope.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V043 } from "./V-043.js";

// V-043 and Defend's act role. A containment a person signed and its undo are Defend's own work, proven by the undo
// ledger's record of each session (the key STS minted for that act, the role, the account, the operations and the
// target), never by the role's name: they file no row. The same calls with no such record, on another target, under
// another key or after the session's life are judged like anyone's, at full severity.

const ACCOUNT = "444455556666";
const ACT_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`;
const TARGET_ROLE = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
const TARGET_NAME_H = keyed(roleKey(ACCOUNT, "ci-deployer"));
const OTHER_NAME_H = keyed(roleKey(ACCOUNT, "payments-api"));
const NOW = "2026-10-09T13:00:00Z";

let sessions: SignedActSession[] = [];
// The same act role's sessions of a signed response plan (one role contained, undone at its box end), and its ledger.
let planSessions: SignedActSession[] = [];
let planEntries: readonly Record<string, unknown>[] = [];
beforeAll(async () => {
  const world = await defendLedger();
  await world.revert();
  sessions = signedActSessions(world.entries());
  const plan = await signedPlan();
  planEntries = plan.entries() as never;
  planSessions = signedActSessions(planEntries as never);
});

let n = 0;
interface Call {
  readonly name: string;
  readonly key: string;
  readonly at: string;
  readonly role_h?: KeyedHash;
  readonly issuer?: string;
}
function call(c: Call): EventRecord {
  const e = event({
    tid: `t/5e1f0000-0000-4000-8000-${String(++n).padStart(12, "0")}`,
    time: c.at,
    account: ACCOUNT,
    name: c.name,
    principal_h: keyed(`arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Defend-Act/${c.key}`),
    session_issuer_h: keyed(c.issuer ?? ACT_ROLE),
    access_key_h: keyed(c.key),
    type: "AssumedRole",
  });
  e.lineage = { role_h: c.role_h ?? TARGET_NAME_H };
  return e;
}

// The act's two writes (the hold's tag, then the boundary) and its undo's two, as CloudTrail recorded them.
const signed = (shift = 0): EventRecord[] => {
  const t = (iso: string) => new Date(Date.parse(iso) + shift).toISOString();
  return [
    call({ name: "TagRole", key: "ASIA0000000000000001", at: t("2026-10-09T12:02:01Z") }),
    call({ name: "PutRolePermissionsBoundary", key: "ASIA0000000000000002", at: t("2026-10-09T12:02:02Z") }),
    call({ name: "PutRolePermissionsBoundary", key: "ASIA0000000000000003", at: t("2026-10-09T12:03:01Z") }),
    call({ name: "UntagRole", key: "ASIA0000000000000004", at: t("2026-10-09T12:03:02Z") }),
  ];
};

function run(events: EventRecord[], recorded: readonly SignedActSession[] = sessions, now = NOW): Finding[] {
  // The roles are a day old, as on an install's first days: a first IAM write is a young principal's first use.
  // The ledger's account, watched as healthily as the fixture's own.
  const base = baseInput({
    events,
    evidence: [roleRecord(keyed(ACT_ROLE), -30, ACCOUNT), roleRecord(keyed(TARGET_ROLE), -30, ACCOUNT)],
    receipts: [...healthyReceipts(), ...healthyReceipts().map((r) => ({ ...r, account: ACCOUNT }))],
    regions_by_account: { [ACCOUNT]: [REGION] },
  });
  expect(fixtureScopeErrors(base)).toEqual([]);
  const input = {
    ...base,
    clock: { now },
    run: { ...base.run, self_defend_sessions: keyedDefendSessions(recorded, keyed) },
  } as RuleCtxInput;
  return runEngine([V043], buildRuleCtx(RuleCtxInput.parse(input)), "detect").findings;
}
const aboveInfo = (fs: readonly Finding[]) =>
  fs.filter((f) => f.severity.floor !== "info").map((f) => `${String(f.facts.check)}:${String(f.severity.floor)}`);

// The act role's unproven calls are one High row, however many sessions made them, and it cites every call.
const expectOneHighCiting = (events: readonly EventRecord[], fs: readonly Finding[]): void => {
  expect(aboveInfo(fs)).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  const row = fs.find((f) => f.severity.floor === "high");
  expect(row?.facts).toMatchObject({ principal_h: keyed(ACT_ROLE), events: events.length });
  expect(row?.evidence.map((c) => c.ref).sort()).toEqual(events.map((e) => e.tid).sort());
};

describe("V-043 and Defend's signed acts", () => {
  it("reads each session of the signed act and its undo from the ledger: key, role, account, operations, target", () => {
    expect(sessions.map((s) => [s.mode, s.access_key_id, s.apis.join(" ")])).toEqual([
      ["act", "ASIA0000000000000001", "iam:TagRole"],
      ["act", "ASIA0000000000000002", "iam:PutRolePermissionsBoundary"],
      ["revert", "ASIA0000000000000003", "iam:DeleteRolePermissionsBoundary iam:PutRolePermissionsBoundary"],
      ["revert", "ASIA0000000000000004", "iam:UntagRole"],
    ]);
    expect(new Set(sessions.map((s) => s.role_arn))).toEqual(new Set([ACT_ROLE]));
    expect(new Set(sessions.flatMap((s) => s.resources))).toEqual(new Set([TARGET_ROLE]));
  });

  it("files no row for a containment a person signed and its undo", () => {
    expect(aboveInfo(run(signed()))).toEqual([]);
  });

  it("names the same calls at full severity with no signed record in the ledger", () => {
    const calls = signed();
    expectOneHighCiting(calls, run(calls, []));
  });

  it("names a call on another target than the act names", () => {
    const other = call({ name: "PutRolePermissionsBoundary", key: "ASIA0000000000000002", at: "2026-10-09T12:04:00Z" });
    const onOther = { ...other, lineage: { role_h: OTHER_NAME_H } };
    expect(aboveInfo(run([onOther]))).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  });

  it("names a call an hour after the session's life, and one under a key the ledger never recorded", () => {
    const late = signed(60 * 60_000);
    expectOneHighCiting(late, run(late));
    const borrowed = call({ name: "TagRole", key: "ASIAEXAMPLEBORROWED1", at: "2026-10-09T12:02:30Z" });
    expect(aboveInfo(run([borrowed]))).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  });

  it("names an operation the recorded calls never named, under the act's own key", () => {
    const attach = call({ name: "AttachRolePolicy", key: "ASIA0000000000000002", at: "2026-10-09T12:02:30Z" });
    expect(aboveInfo(run([attach]))).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  });

  it("names a session of the act's key under another role", () => {
    const issuer = call({
      name: "TagRole",
      key: "ASIA0000000000000001",
      at: "2026-10-09T12:02:01Z",
      issuer: TARGET_ROLE,
    });
    expect(aboveInfo(run([issuer]))).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  });

  it("names a call under the act's own key before that session began", () => {
    // The session was minted just before its first recorded call (12:02:00): a call two minutes earlier is not its.
    const early = call({ name: "TagRole", key: "ASIA0000000000000001", at: "2026-10-09T11:59:58Z" });
    expect(aboveInfo(run([early]))).toEqual(["FIRST_PRIVILEGED_USE:high"]);
  });
});

describe("V-043 and a signed response plan", () => {
  const PLAN_NOW = "2026-10-21T14:00:00Z";
  const PLAN_ROLE_H = keyed(roleKey(ACCOUNT, PLAN_TARGET));
  // The plan's step (attach the deny-all policy, tag the hold) and its box-end undo, as CloudTrail recorded them.
  const planned = (shift = 0, role_h = PLAN_ROLE_H): EventRecord[] => {
    const t = (iso: string) => new Date(Date.parse(iso) + shift).toISOString();
    return [
      call({ name: "AttachRolePolicy", key: "ASIA0000000000000001", at: t("2026-10-21T12:00:01Z"), role_h }),
      call({ name: "TagRole", key: "ASIA0000000000000002", at: t("2026-10-21T12:00:02Z"), role_h }),
      call({ name: "UntagRole", key: "ASIA0000000000000003", at: t("2026-10-21T13:01:01Z"), role_h }),
      call({ name: "DetachRolePolicy", key: "ASIA0000000000000004", at: t("2026-10-21T13:01:02Z"), role_h }),
    ];
  };

  it("files no row for the plan's containment and its undo", () => {
    expect(aboveInfo(run(planned(), planSessions, PLAN_NOW))).toEqual([]);
  });

  it("names them at full severity without the plan's accepted signatures, for a drill, or on another target", () => {
    const unsigned = signedActSessions(planEntries.filter((e) => e.kind !== "plan_accepted") as never);
    const calls = planned();
    expectOneHighCiting(calls, run(calls, unsigned, PLAN_NOW));
    const drill = signedActSessions(
      planEntries.map((e) => (e.kind === "plan_accepted" ? { ...e, drill: true } : e)) as never,
    );
    expectOneHighCiting(calls, run(calls, drill, PLAN_NOW));
    const elsewhere = planned(0, OTHER_NAME_H);
    expectOneHighCiting(elsewhere, run(elsewhere, planSessions, PLAN_NOW));
  });
});
