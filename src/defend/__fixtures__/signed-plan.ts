// Test support: an undo ledger holding one signed response plan, run through the verifier's own plan executor and its
// box-end revert. The plan contains one role (attach the deny-all policy, then tag the hold); at the step's box end
// the verifier detaches and untags it. Each call is made in its own act-role session with its own key, minted when
// the call is made and given STS's fifteen minutes.

import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { s3Client } from "../../awslite/s3.js";
import type { DefendEntry } from "../../verifier/ledger.js";
import { executeTranche } from "../../verifier/plan/execute.js";
import type { ResponsePlan } from "../../verifier/plan/records.js";
import { revertDue } from "../../verifier/revert.js";
import type { DefendStore } from "../../verifier/store.js";
import { SESSION_SECONDS } from "../../verifier/tags.js";
import { ACCOUNT, hashOf, makePlan, PlanWorld } from "../../verifier/testing/plan-world.js";

export { ACCOUNT as PLAN_ACCOUNT, T0 as PLAN_T0 } from "../../verifier/testing/plan-world.js";

/** The role the plan contains, by name (the fixture's step target). */
export const PLAN_TARGET = "r1";

export interface SignedPlanWorld {
  readonly plan: ResponsePlan;
  readonly plan_hash: string;
  /** What a reader of this ledger opens its store with (selfcheck/defend-reads.ts readDefendLedger). */
  readonly storeOptions: ConstructorParameters<typeof DefendStore>[0];
  entries(): DefendEntry[];
}

const iso = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

/** `account`: the account the plan's target and Defend's roles live in (default the plan world's own). */
export async function signedPlan(o: { account?: string } = {}): Promise<SignedPlanWorld> {
  const account = o.account ?? ACCOUNT;
  const made = makePlan([{ target: PLAN_TARGET }]);
  const plan = (
    account === ACCOUNT
      ? made
      : JSON.parse(
          canon(made as unknown as Json)
            .split(ACCOUNT)
            .join(account),
        )
  ) as ResponsePlan;
  const plan_hash = hashOf(plan);
  const w = new PlanWorld(plan);
  const ledger = await w.ledger();
  const base = w.context(ledger);
  const hands = base.hands;
  const ctx = {
    ...base,
    hands: {
      ...hands,
      session: async (...a: Parameters<typeof hands.session>) => {
        const s = await hands.session(...a);
        return {
          ...s,
          role_arn: `arn:aws:iam::${account}:role/Wardensec-Defend-Act`,
          expires: iso(w.t + SESSION_SECONDS * 1000),
        };
      },
    },
  };
  const r = await executeTranche(
    ctx,
    { plan, plan_hash, tranche: "now", steps: plan.steps.map((s) => s.n), apply_ms: w.t },
    w.entries(),
  );
  if (r?.state !== "complete") throw new Error("the plan's tranche did not complete");
  // The step's box end: the verifier's revert sweep brings it back.
  const ends = w
    .entries()
    .filter((e) => e.kind === "plan_cursor")
    .map((e) => Date.parse(String(e.expires_at)));
  w.t = Math.max(...ends) + 60_000;
  const back = await revertDue(ctx, w.entries());
  if (back.reverted !== 1) throw new Error("the plan's step was not reverted at its box end");
  return {
    plan,
    plan_hash,
    storeOptions: {
      s3: s3Client({
        region: "eu-west-1",
        credentials: () => ({
          accessKeyId: "ASIA" + "EXAMPLEEXAMPLE01",
          secretAccessKey: "s".repeat(40),
          sessionToken: "t",
        }),
        transport: w.bucket.transport,
      }),
      bucket: "wd-state",
      instance: "prod",
    },
    entries: () => w.entries(),
  };
}
