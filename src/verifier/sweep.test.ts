import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { ObsLine } from "../obs/line.js";
import { VERIFIER_ENV, type VerifierEnv } from "./inputs.js";
import {
  BUILT_STEPS,
  chainSteps,
  EFFECT_CUTOFF_MS,
  STEP_IDS,
  type Step,
  type StepId,
  type Steps,
  SWEEP_STEPS,
  SWEEP_TIMEOUT_MS,
  sweep,
  wake,
} from "./sweep.js";

// The order, the time budget, fail-closed baked data, and health that is claimed only when every step ran.

const ENV: Record<string, string> = {
  WD_INSTALL_ID: "a2b3c4d5",
  WD_STATE_BUCKET: "wardensec-state-111122223333",
  WD_AUTHORITY_BUCKET: "wardensec-authority-111122223333-abcdefgh-g01",
  WD_HUB_ACCOUNT: "111122223333",
  WD_SIGNING_HOST: "sign.wardensec.example.com",
  WD_GENESIS_SHA256: "a".repeat(64),
  WD_RELEASE: "v1.0.0",
  WD_DEFEND_EIP: "203.0.113.7",
  WD_STS_VPCE_DNS: "vpce-0abc.sts.eu-central-1.vpce.amazonaws.com",
  WD_TRAIL_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-trail",
  WD_INTAKE_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-intake",
  WD_ORDER_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-orders",
  WD_ORDER_WIDE_QUEUE: "arn:aws:sqs:eu-central-1:111122223333:wardensec-defend-orders-wide",
  WD_PAGER_TOPIC: "arn:aws:sns:eu-central-1:111122223333:wardensec-pager",
  WD_CONFIRM_MAC_ARN: "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};
const env = ENV as unknown as VerifierEnv;

function stepsWith(over: Partial<Record<StepId, Step>>, order?: StepId[]): Steps {
  const ok: Step = () => Promise.resolve("ok");
  return Object.fromEntries(
    STEP_IDS.map((id) => [
      id,
      (ctx: Parameters<Step>[0]) => {
        order?.push(id);
        return (over[id] ?? ok)(ctx);
      },
    ]),
  ) as Steps;
}

function recorder(): { log: ObsLine; lines: { level: string; event: string; fields: unknown }[] } {
  const lines: { level: string; event: string; fields: unknown }[] = [];
  const at =
    (level: string) =>
    (event: string, fields: unknown): void => {
      lines.push({ level, event, fields });
    };
  return { log: { debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") } as ObsLine, lines };
}

describe("one sweep", () => {
  it("runs the twelve steps in the design's order", async () => {
    expect(STEP_IDS).toEqual([
      "baked",
      "fold",
      "tamper",
      "recover",
      "renewals",
      "reverts",
      "hold_check",
      "confirmations",
      "standing_orders",
      "act_requests",
      "plan_requests",
      "health",
    ]);
    const order: StepId[] = [];
    const r = await sweep(env, stepsWith({}, order), () => 0);
    expect(order).toEqual(STEP_IDS);
    expect(r.healthy).toBe(true);
    expect(r.ran).toBe(12);
  });

  it("starts nothing new after 60 seconds, but still reads, holds and probes", async () => {
    let t = 0;
    const order: StepId[] = [];
    const steps = stepsWith(
      {
        reverts: () => {
          t = EFFECT_CUTOFF_MS;
          return Promise.resolve("ok");
        },
      },
      order,
    );
    const r = await sweep(env, steps, () => t);
    expect(order).toEqual([
      "baked",
      "fold",
      "tamper",
      "recover",
      "renewals",
      "reverts",
      "hold_check",
      "confirmations",
      "plan_requests",
      "health",
    ]);
    expect(r.outcomes.standing_orders).toBe("deferred");
    expect(r.outcomes.act_requests).toBe("deferred");
    expect(r.healthy).toBe(false);
    for (const s of SWEEP_STEPS)
      if (s.starts_effects)
        expect(["recover", "renewals", "reverts", "standing_orders", "act_requests"]).toContain(s.id);
  });

  it("begins no step with less than its reserve left before the timeout", async () => {
    let t = 0;
    const order: StepId[] = [];
    const r = await sweep(
      env,
      stepsWith(
        {
          fold: () => {
            t = SWEEP_TIMEOUT_MS - 1_000;
            return Promise.resolve("ok");
          },
        },
        order,
      ),
      () => t,
    );
    expect(order).toEqual(["baked", "fold"]);
    expect(r.deferred).toBe(10);
  });

  it("fails closed when baked data does not load: nothing else runs", async () => {
    const order: StepId[] = [];
    const r = await sweep(env, stepsWith({ baked: () => Promise.resolve("failed") }, order), () => 0);
    expect(order).toEqual(["baked"]);
    expect(r.aborted).toBe(true);
    expect(r.healthy).toBe(false);
    expect(r.first_failed).toBe("baked");
  });

  it.each(["throws", "failed"])("stops before recovery when the version scan %s", async (how) => {
    const order: StepId[] = [];
    const r = await sweep(
      env,
      stepsWith(
        {
          tamper: () =>
            how === "throws" ? Promise.reject(new Error("listing incomplete")) : Promise.resolve("failed"),
        },
        order,
      ),
      () => 0,
    );
    expect(order).toEqual(["baked", "fold", "tamper"]);
    expect(r).toMatchObject({ aborted: true, first_failed: "tamper", healthy: false });
  });

  it("counts a non-gating step that throws or answers outside its outcomes as failed, and goes on", async () => {
    const order: StepId[] = [];
    const steps = stepsWith(
      {
        recover: () => Promise.reject(new Error("x")),
        health: () => Promise.resolve("healthy" as never),
      },
      order,
    );
    const r = await sweep(env, steps, () => 0);
    expect(order).toEqual(STEP_IDS);
    expect(r.outcomes.recover).toBe("failed");
    expect(r.outcomes.health).toBe("failed");
    expect(r.failed).toBe(2);
    expect(r.first_failed).toBe("recover");
    expect(r.healthy).toBe(false);
  });

  it("is never healthy as built so far: baked data is unbuilt, so the sweep stops there", async () => {
    const r = await sweep(env, BUILT_STEPS, () => 0);
    expect(r.outcomes).toEqual({ baked: "unbuilt" });
    expect(r.unbuilt).toBe(1);
    expect(r.aborted).toBe(true);
    expect(r.healthy).toBe(false);
  });
});

describe("a wake", () => {
  it("refuses a bad environment in one line and sweeps nothing", async () => {
    const order: StepId[] = [];
    const { log, lines } = recorder();
    const r = await wake({
      env: () => ({ ...ENV, WD_HUB_ACCOUNT: "x" }),
      steps: stepsWith({}, order),
      now: () => 0,
      log,
    });
    expect(r).toEqual({ outcome: "refused", reason: "env_malformed" });
    expect(order).toEqual([]);
    expect(lines).toEqual([{ level: "error", event: "defend.env.refused", fields: { reason: "env_malformed" } }]);
  });

  it("writes one line of counts and codes per sweep, warning when not healthy", async () => {
    const { log, lines } = recorder();
    await wake({ env: () => ENV, steps: BUILT_STEPS, now: () => 0, log });
    expect(lines).toEqual([
      {
        level: "warn",
        event: "defend.sweep.finished",
        fields: {
          ran: 1,
          deferred: 0,
          failed: 0,
          unbuilt: 1,
          first_failed: null,
          aborted: true,
          healthy: false,
          ms: 0,
        },
      },
    ]);
    const ok = recorder();
    await wake({ env: () => ENV, steps: stepsWith({}), now: () => 0, log: ok.log });
    expect(ok.lines[0]?.level).toBe("info");
    expect(VERIFIER_ENV.every((n) => n in ENV)).toBe(true);
  });

  it("names AWS's code for the first error a step threw, and nothing else of it", async () => {
    const secret = "arn:aws:s3:::acme-bucket token=hunter2";
    const denied = new AwsError("s3", "ListObjectVersions", "denied", 403, "AccessDenied", secret);
    const line = async (over: Partial<Record<StepId, Step>>) => {
      const { log, lines } = recorder();
      const report = await wake({ env: () => ENV, steps: stepsWith(over), now: () => 0, log });
      expect(JSON.stringify([lines, report])).not.toMatch(/acme|arn:|hunter2/);
      return lines;
    };
    expect(
      await line({
        fold: () => Promise.reject(denied),
        health: () => Promise.reject(new AwsError("kms", "Sign", "throttled", 400, "ThrottlingException", null)),
      }),
    ).toMatchObject([{ level: "warn", fields: { failed: 2, first_failed: "fold", first_error: "AccessDenied" } }]);
    // A part of a chained step throws the same way.
    expect(
      await line({
        act_requests: chainSteps(
          () => Promise.resolve("ok"),
          () => Promise.reject(denied),
        ),
      }),
    ).toMatchObject([{ fields: { first_failed: "act_requests", first_error: "AccessDenied" } }]);
    expect(await line({ fold: () => Promise.reject(new Error(secret)) })).toMatchObject([
      { fields: { first_failed: "fold", first_error: "other" } },
    ]);
  });
});
