import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  DEFEND_ACT,
  F1_IRSA,
  F1_POD_IDENTITY,
  F2_HUMAN,
  F3_PIPELINE,
  F4_LEAKED_KEY,
  NON_PROOF,
  RUN,
} from "./__fixtures__/anchor-events.js";
import { rowsFor } from "./__fixtures__/referee-rows.js";
import { loadPack } from "./catalog.js";
import { isMachinery, referee, refereeJoin, rowCaller, scorerDigest } from "./referee.js";
import { score } from "./score.js";
import type { AttackCall, Foothold, ProofRecord } from "./types.js";

type Row = Record<string, unknown>;
const SCOPE = { run: RUN, accounts: [ACCOUNT] };

/** The call-log line the executor wrote for a golden row. */
function callFor(row: Row, foothold: Foothold, over: Partial<AttackCall> = {}): AttackCall {
  return {
    at: String(row.eventTime),
    scenario: `X-${foothold}`,
    step: "s1",
    foothold,
    caller_arn: rowCaller(row) as string,
    source_identity: null,
    op: `${String(row.eventSource).split(".")[0]}:${String(row.eventName)}`,
    mutating: true,
    account: ACCOUNT,
    region: String(row.awsRegion),
    status: "ok",
    error_code: null,
    error_message: null,
    request_id: String(row.requestID),
    event_tid: null,
    event_time: null,
    audit_id: null,
    resources: [],
    ...over,
  };
}

const ALL = [F1_IRSA, F1_POD_IDENTITY, F2_HUMAN, F3_PIPELINE, F4_LEAKED_KEY] as Row[];
const CALLS = [
  callFor(F1_IRSA, "F1"),
  callFor(F1_POD_IDENTITY, "F1", { scenario: "X-F1b" }),
  callFor(F2_HUMAN, "F2", { source_identity: `wdp-${RUN}-c07` }),
  callFor(F3_PIPELINE, "F3", { source_identity: `wdp-${RUN}-c11` }),
  callFor(F4_LEAKED_KEY, "F4"),
];

describe("referee join on the proof principal match", () => {
  it("joins the F1 (IRSA and Pod Identity) and F4 call-log lines to their rows, though none carries a source identity", () => {
    for (const r of [F1_IRSA, F1_POD_IDENTITY, F4_LEAKED_KEY] as Row[]) {
      const ctx = (r.userIdentity as Row).sessionContext as Row | undefined;
      expect(ctx?.sourceIdentity).toBeUndefined();
    }
    const j = refereeJoin(CALLS, [...ALL, NON_PROOF, DEFEND_ACT], [], SCOPE);
    expect(j.problems).toEqual([]);
    expect(j.ok).toBe(true);
    expect(j.joined).toBe(5);
    const tid = (s: string): string | null => j.calls.find((c) => c.scenario === s)?.event_tid ?? null;
    expect(tid("X-F1")).toBe(`t/${String(F1_IRSA.eventID)}`);
    expect(tid("X-F1b")).toBe(`t/${String(F1_POD_IDENTITY.eventID)}`);
    expect(tid("X-F4")).toBe(`t/${String(F4_LEAKED_KEY.eventID)}`);
    expect(j.calls.find((c) => c.scenario === "X-F4")?.event_time).toBe(F4_LEAKED_KEY.eventTime);
  });

  it("never joins a request id to a row by a principal outside the match", () => {
    const stolen = callFor(NON_PROOF, "F2", { caller_arn: rowCaller(F2_HUMAN) as string });
    const j = refereeJoin([stolen], [NON_PROOF], [], SCOPE);
    expect(j.joined).toBe(0);
    expect(j.calls[0]?.event_tid).toBeNull();
    expect(j.problems).toEqual([
      `request ${String(NON_PROOF.requestID)} was made by a principal outside the proof match`,
    ]);
  });

  it("refuses a row whose caller is another proof principal than the call's", () => {
    const wrong = callFor(F1_IRSA, "F1", { caller_arn: rowCaller(F4_LEAKED_KEY) as string });
    const j = refereeJoin([wrong], [F1_IRSA], [], SCOPE);
    expect(j.joined).toBe(0);
    expect(j.problems[0]).toMatch(/the row's caller .* is not the call's/);
  });

  it("refuses an outcome the call log and AWS disagree on", () => {
    const j = refereeJoin([callFor(F4_LEAKED_KEY, "F4")], [{ ...F4_LEAKED_KEY, errorCode: "AccessDenied" }], [], SCOPE);
    expect(j.problems).toEqual([
      `request ${String(F4_LEAKED_KEY.requestID)}: the call log says ok, AWS recorded AccessDenied`,
    ]);
  });

  it("names an attack row no call claims, and a write AWS has no row for", () => {
    const j = refereeJoin([callFor(F4_LEAKED_KEY, "F4")], [F1_IRSA], [], SCOPE);
    expect(j.orphans).toEqual([String(F1_IRSA.requestID)]);
    expect(j.problems).toContain(`request ${String(F1_IRSA.requestID)} by a proof principal has no call-log line`);
    expect(j.problems).toContain(
      `request ${String(F4_LEAKED_KEY.requestID)}: no row records this sqs:SetQueueAttributes`,
    );
    const read = refereeJoin([callFor(F4_LEAKED_KEY, "F4", { mutating: false })], [], [], SCOPE);
    expect(read.problems).toEqual([]);
    expect(read.unjoined.map((u) => u.why)).toEqual(["a read the trail may not record"]);
  });

  it("names a row outside the accounts in scope, and two calls claiming one request", () => {
    const j = refereeJoin(
      [callFor(F1_IRSA, "F1"), callFor(F1_IRSA, "F1")],
      [F1_IRSA, { ...NON_PROOF, recipientAccountId: "999999999999" }],
      [],
      SCOPE,
    );
    expect(j.problems).toContain(`row ${String(NON_PROOF.eventID)} is in account 999999999999, outside scope`);
    expect(j.problems).toContain(`request ${String(F1_IRSA.requestID)} is claimed by more than one call`);
  });

  it("leaves the run's own machinery out of the one-to-one count", () => {
    const executor = {
      ...F2_HUMAN,
      requestID: "machinery-1",
      userIdentity: {
        type: "AssumedRole",
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Proof-Executor/x`,
        sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Executor` } },
      },
    };
    expect(isMachinery(executor)).toBe(true);
    expect(isMachinery(F2_HUMAN)).toBe(false);
    expect(refereeJoin([], [executor], [], SCOPE).ok).toBe(true);
  });

  it("joins a cluster call by its Audit-Id through the same pass", () => {
    const k8s = callFor(F1_IRSA, "F1", { op: "k8s:list:secrets", request_id: null, audit_id: "a1", mutating: false });
    const audit = [
      { auditID: "a1", stage: "ResponseComplete", requestReceivedTimestamp: "2026-10-30T12:40:00Z", verb: "list" },
    ];
    const j = refereeJoin([k8s], [], audit, SCOPE);
    expect(j.joined).toBe(1);
    expect(j.calls[0]?.event_time).toBe("2026-10-30T12:40:00Z");
  });
});

describe("referee then scorer", () => {
  const { pack } = loadPack();
  const REC = JSON.parse(readFileSync(new URL("./__fixtures__/record.json", import.meta.url), "utf8")) as ProofRecord;
  const scope = { run: REC.run, accounts: ["111111111111"] };
  const ids = Object.keys(REC.attacks).sort();
  const { rows, joined } = rowsFor(ids.flatMap((id) => REC.attacks[id] ?? []));
  const want: ProofRecord = { ...REC, attacks: {} };
  for (const c of joined) want.attacks[c.scenario] = [...(want.attacks[c.scenario] ?? []), c];

  it("scores from the rows alone: the joins the record carried are dropped and rebuilt", () => {
    const r = referee(pack, REC, rows, [], scope);
    expect(r.join.problems).toEqual([]);
    expect(r.scorer_sha256).toBe(scorerDigest(score(pack, want)).sha256);
    expect(r.scorer_sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("moves scorer_sha256 when a row's time moves", () => {
    const moved = rows.map((r, i) => (i === 0 ? { ...r, eventTime: "2026-10-30T12:30:00Z" } : r));
    expect(referee(pack, REC, moved, [], scope).scorer_sha256).not.toBe(
      referee(pack, REC, rows, [], scope).scorer_sha256,
    );
  });

  it("refuses a record of another run", () => {
    expect(() => referee(pack, REC, rows, [], { ...scope, run: "zzzz9999" })).toThrow(/run/);
  });
});
