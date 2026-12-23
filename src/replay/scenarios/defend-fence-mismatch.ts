import { FENCE_DOCUMENT, fencePolicyArn } from "../../verifier/actions/fence.js";
// A forged fence document is deleted and Defend pauses.

import type { Json } from "../../authority/kernel/strictjson.js";
import { runFenceWriter, type WriterIam } from "../../fence-writer/index.js";
import { routeHands } from "../../verifier/hands/common.js";
import { IAM_OPS, type IamApi, iamHand } from "../../verifier/hands/iam.js";
import {
  FENCE_OPS,
  fenceHand,
  fenceMismatch,
  type WriterAnswer,
  type WriterRequest,
} from "../../verifier/hands/iam-fence.js";
import { ACT12_MARK } from "../../verifier/judge/plan.js";
import { executeAccepted } from "../../verifier/reconcile.js";
import { actLedger } from "../../verifier/testing/__fixtures__/act-ledger.js";
import type { DefendPlanScenario } from "../defend-plan.js";

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const ROLE_ID = "AROAEXAMPLE000000001";
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/app/orders-api`;
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${"0123456789abcdef".repeat(2)}`,
  source_identity: `wd-defend-${"0123456789abcdef".repeat(2)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
const FORWARD: Obj[] = [
  {
    i: 0,
    op: "tag_role",
    account: ACCOUNT,
    region: "global",
    resource_arn: ROLE_ARN,
    params: { Key: "wardensec-fenced", Value: ACT12_MARK },
  },
  {
    i: 1,
    op: "write_role_fence",
    account: ACCOUNT,
    region: "global",
    resource_arn: ROLE_ARN,
    params: { PolicyArn: fencePolicyArn(ROLE_ARN, "abcdefgh") },
  },
];
const FORGED = JSON.stringify({
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
});

export interface FenceMismatchResult {
  readonly writer_writes: number;
  readonly forged_left: boolean;
  readonly policies_left: number;
  readonly ledger: readonly string[];
  readonly finding: string | null;
  readonly paused_by: string | null;
}

export const DEFEND_FENCE_MISMATCH: DefendPlanScenario<FenceMismatchResult> = {
  id: "defend-fence-mismatch",
  name: "A changed session cutoff policy is detected and Defend pauses",
  what: "Someone replaces the session cutoff policy between the writer's write and the read-back; Defend stops and records the mismatch",
  async run() {
    const tags = new Map<string, string>();
    const attached = new Set<string>();
    let document = JSON.stringify(FENCE_DOCUMENT);
    const writes: WriterRequest[] = [];
    const iam = {
      getRole: () =>
        Promise.resolve({ permissionsBoundaryArn: null, tags: [...tags].map(([key, value]) => ({ key, value })) }),
      tagRole: (_n: string, t: readonly { key: string; value: string }[]) => {
        for (const x of t) tags.set(x.key, x.value);
        return Promise.resolve({});
      },
      untagRole: (_n: string, keys: readonly string[]) => {
        for (const k of keys) tags.delete(k);
        return Promise.resolve({});
      },
    } as unknown as IamApi;
    const writerIam: WriterIam = {
      getRole: () => Promise.resolve({ arn: ROLE_ARN, roleId: ROLE_ID }),
      getUser: () => Promise.reject(new Error("unused")),
      attachRolePolicy: (_n, p) => {
        attached.add(p);
        return Promise.resolve({ requestId: null });
      },
      detachRolePolicy: (_n, p) => {
        attached.delete(p);
        return Promise.resolve({ requestId: null });
      },
      listAttachedRolePolicies: () =>
        Promise.resolve({
          items: [...attached].map((policyArn) => ({ policyArn })),
          next: null,
        }),
      attachUserPolicy: () => Promise.reject(new Error("unused")),
      detachUserPolicy: () => Promise.reject(new Error("unused")),
      listAttachedUserPolicies: () => Promise.reject(new Error("unused")),
      getPolicy: () => Promise.resolve({ defaultVersionId: "v1" }),
      getPolicyVersion: () => Promise.resolve({ document }),
      listRoleTags: () => Promise.resolve({ items: [...tags].map(([key, value]) => ({ key, value })), next: null }),
      listUserTags: () => Promise.reject(new Error("unused")),
    };
    const mismatches: string[] = [];
    const L = await actLedger(
      FORWARD,
      (clock) =>
        routeHands([
          [IAM_OPS, iamHand({ reader: iam, writer: () => iam, ...clock }) as never],
          [
            FENCE_OPS,
            fenceHand({
              install: "abcdefgh",
              reader: writerIam,
              writer: () => ({
                invoke: async (req: WriterRequest): Promise<WriterAnswer> => {
                  if (req.op === "remove") tags.set("wardensec-fence-removing", req.act12);
                  const a = (await runFenceWriter(
                    { ...req, principal_id: ROLE_ID, write_until_ms: null },
                    {
                      iam: writerIam,
                      install: "abcdefgh",
                      account: ACCOUNT,
                      protected: [],
                      now: clock.now,
                      sleep: clock.sleep,
                    },
                    req.op === "remove",
                  )) as WriterAnswer;
                  if (req.op === "write") {
                    writes.push(req);
                    // The attacker's write lands right after the writer's own.
                    document = FORGED;
                  }
                  return a;
                },
              }),
              mismatch: (h) => {
                mismatches.push(h);
                return Promise.resolve();
              },
              ...clock,
            }) as never,
          ],
        ]),
      { inverse_rule: "remove_fence", session: SESSION },
    );
    await executeAccepted(
      { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true },
      L.accepted,
    );
    // The verifier's mismatch port: the deviation and the pause go on the ledger, the finding is raised.
    let finding: string | null = null;
    const ledger = await L.open();
    if (mismatches.length > 0) {
      const applied = L.entries().find((e) => e.kind === "applied" && (e.call as Obj).op === "write_role_fence") as
        | Obj
        | undefined;
      const call = (applied?.call ?? FORWARD[1]) as Obj;
      finding = (await fenceMismatch(ledger, L.act_hash, call))?.code ?? null;
    }
    const after = await L.open();
    return {
      writer_writes: writes.length,
      forged_left: document === FORGED,
      policies_left: attached.size,
      ledger: L.kinds(),
      finding,
      paused_by: after.state.paused === null ? null : String((after.state.paused as { by?: string }).by ?? "paused"),
    };
  },
};
