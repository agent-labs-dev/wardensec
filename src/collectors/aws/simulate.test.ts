import { IAMClient, SimulateCustomPolicyCommand, SimulatePrincipalPolicyCommand } from "@aws-sdk/client-iam";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { blastRadius, EMPTY_SWEEP_CACHE, outcomeOf, planSimulation, sweepCachePut } from "../../intel/blast.js";
import { JEWEL_ACTIONS, type Jewel, kindOfArn, MAX_SIM_RESOURCES } from "../../intel/jewel-actions.js";
import { accessDenied, HUB_ACCOUNT, makeCtx, offlineClients, throttled } from "./__fixtures__/context.js";
import { systemClock } from "./clock.js";
import { RateLimiters } from "./ratelimit.js";
import { pageDecisions, runSimRequests } from "./simulate.js";
import { ApiCallBudget, type ScopeContext } from "./types.js";

// The composition the run step makes: plan in L1, send here, read in L1.
async function simulatePrincipal(
  ctx: ScopeContext,
  deps: Parameters<typeof runSimRequests>[1],
  arn: string,
  jewels: readonly Jewel[],
) {
  const plan = planSimulation(arn, jewels);
  const run = await runSimRequests(ctx, deps, plan.account, plan.requests);
  return { outcome: outcomeOf(plan, run, new Date(ctx.clock.now()).toISOString()), calls: run.calls };
}

const iam = mockClient(IAMClient);
const SPOKE = "123456789012";
const R = "eu-west-1";
const HUB_ADMIN = `arn:aws:iam::${HUB_ACCOUNT}:role/ci-admin`;
const SPOKE_DEV = `arn:aws:iam::${SPOKE}:user/dev`;
const KEY = `arn:aws:kms:${R}:${SPOKE}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
const BUCKET = "arn:aws:s3:::audit-logs-123";
const TRAIL = `arn:aws:cloudtrail:${R}:${SPOKE}:trail/org-trail`;
const HUB_TRAIL = `arn:aws:cloudtrail:${R}:${HUB_ACCOUNT}:trail/org-trail`;

const jewel = (arn: string, cls: Jewel["class"], account: string, handle: string): Jewel => ({
  arn,
  kind: kindOfArn(arn) as Jewel["kind"],
  class: cls,
  account,
  handle,
});
const JEWELS = [
  jewel(KEY, "signing_key", SPOKE, "res-1"),
  jewel(TRAIL, "audit_log", SPOKE, "res-2"),
  jewel(BUCKET, "audit_log", SPOKE, "res-3"),
  jewel(HUB_TRAIL, "audit_log", HUB_ACCOUNT, "res-4"),
];

// Recorded from SimulatePrincipalPolicy's documented response shape: one result per (action, resource) pair when
// ResourceArns are given, `ResourceSpecificResults` when AWS splits a decision by resource, decisions in AWS's words.
const RECORDED = {
  $metadata: { httpStatusCode: 200, requestId: "00000000-0000-0000-0000-000000000000" },
  IsTruncated: false,
  EvaluationResults: [
    {
      EvalActionName: "kms:Sign",
      EvalResourceName: KEY,
      EvalDecision: "allowed",
      MatchedStatements: [{ SourcePolicyId: "dev-inline", SourcePolicyType: "IAM Policy" }],
      MissingContextValues: [],
      OrganizationsDecisionDetail: { AllowedByOrganizations: true },
      PermissionsBoundaryDecisionDetail: { AllowedByPermissionsBoundary: true },
    },
    // `Resource: "*"` grants: AWS says allowed for a KMS action on a bucket. Not reach.
    { EvalActionName: "kms:Decrypt", EvalResourceName: BUCKET, EvalDecision: "allowed", MissingContextValues: [] },
    { EvalActionName: "kms:Decrypt", EvalResourceName: KEY, EvalDecision: "implicitDeny", MissingContextValues: [] },
    {
      EvalActionName: "cloudtrail:StopLogging",
      EvalResourceName: TRAIL,
      EvalDecision: "explicitDeny",
      OrganizationsDecisionDetail: { AllowedByOrganizations: false },
    },
    {
      EvalActionName: "s3:GetObject",
      EvalResourceName: `${BUCKET}/*`,
      EvalDecision: "allowed",
      MissingContextValues: ["aws:SourceVpce"],
    },
    {
      EvalActionName: "s3:PutBucketPolicy",
      EvalDecision: "implicitDeny",
      ResourceSpecificResults: [{ EvalResourceName: BUCKET, EvalResourceDecision: "allowed" }],
    },
  ],
};

describe("SimulatePrincipalPolicy for blast radius", () => {
  let accounts: string[];
  let deps: { clients: ReturnType<typeof offlineClients> };

  beforeEach(() => {
    iam.reset();
    accounts = [];
    deps = {
      clients: offlineClients({
        iam: (account) => {
          accounts.push(account);
          return new IAMClient({
            region: "us-east-1",
            credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "x" },
          });
        },
      }),
    };
  });
  afterEach(() => iam.reset());

  it("asks from the principal's own account (a spoke principal through its member role) and reads matching kinds only", async () => {
    iam.on(SimulatePrincipalPolicyCommand).resolves(RECORDED as never);
    const { ctx } = makeCtx();
    const { outcome, calls } = await simulatePrincipal(ctx, deps, SPOKE_DEV, JEWELS);
    expect(accounts).toEqual([SPOKE]);
    expect(calls).toBe(1);
    const sent = iam.commandCalls(SimulatePrincipalPolicyCommand).map((c) => c.args[0].input);
    expect(sent).toEqual([
      {
        PolicySourceArn: SPOKE_DEV,
        ActionNames: JEWEL_ACTIONS.filter((a) => ["kms_key", "trail", "s3_bucket", "s3_object"].includes(a.on)).map(
          (a) => a.action,
        ),
        ResourceArns: [KEY, TRAIL, BUCKET, `${BUCKET}/*`],
      },
    ]);
    expect(iam.commandCalls(SimulateCustomPolicyCommand)).toHaveLength(0);
    expect(outcome.ok).toBe(true);
    expect(outcome.sim_ref).toMatch(/^sim\/[0-9a-f]{16}$/);
    expect(outcome.pairs).toEqual([
      { action: "kms:Sign", resource: KEY, decision: "allowed" },
      { action: "s3:PutBucketPolicy", resource: BUCKET, decision: "allowed" },
      { action: "s3:GetObject", resource: `${BUCKET}/*`, decision: "possible" },
    ]);
    expect(outcome.gaps).toEqual(["cross_account_jewels", "missing_context", "resource_policies_not_evaluated"]);
    expect(outcome.checked).toEqual([KEY, TRAIL, BUCKET]);
  });

  it("simulates a hub principal from the hub's client and only against hub jewels", async () => {
    iam.on(SimulatePrincipalPolicyCommand).resolves({ EvaluationResults: [] });
    const { ctx } = makeCtx({ account: HUB_ACCOUNT });
    const { outcome } = await simulatePrincipal(ctx, deps, HUB_ADMIN, JEWELS);
    expect(accounts).toEqual([HUB_ACCOUNT]);
    expect(iam.commandCalls(SimulatePrincipalPolicyCommand)[0]?.args[0].input.ResourceArns).toEqual([HUB_TRAIL]);
    expect(outcome).toMatchObject({ ok: true, pairs: [] });
  });

  it.each([
    { IsTruncated: true },
    { IsTruncated: true, Marker: "" },
    { IsTruncated: true, Marker: " " },
    { IsTruncated: false, Marker: "unexpected" },
    { IsTruncated: true, Marker: "first" },
  ])("discards all simulated decisions on inconsistent continuation %j", async (page) => {
    iam
      .on(SimulatePrincipalPolicyCommand)
      .resolvesOnce({ ...RECORDED, IsTruncated: true, Marker: "first" } as never)
      .resolves(page);
    const plan = planSimulation(SPOKE_DEV, JEWELS);
    const { ctx } = makeCtx();
    expect(await runSimRequests(ctx, deps, plan.account, plan.requests)).toEqual({
      ok: false,
      calls: 2,
      decisions: [],
      page_digests: [],
    });
  });

  it("follows the Marker and gives the same reference for the same answers", async () => {
    const [first, ...rest] = RECORDED.EvaluationResults;
    iam
      .on(SimulatePrincipalPolicyCommand)
      .resolvesOnce({ EvaluationResults: [first as never], IsTruncated: true, Marker: "m1" })
      .resolvesOnce({ EvaluationResults: rest as never, IsTruncated: false });
    const { ctx } = makeCtx();
    const a = (await simulatePrincipal(ctx, deps, SPOKE_DEV, JEWELS)).outcome;
    expect(iam.commandCalls(SimulatePrincipalPolicyCommand).map((c) => c.args[0].input.Marker)).toEqual([
      undefined,
      "m1",
    ]);
    expect(a.pairs).toHaveLength(3);
    iam.reset();
    iam
      .on(SimulatePrincipalPolicyCommand)
      .resolvesOnce({ EvaluationResults: [first as never], IsTruncated: true, Marker: "m1" })
      .resolvesOnce({ EvaluationResults: rest as never, IsTruncated: false });
    const b = (await simulatePrincipal(makeCtx().ctx, deps, SPOKE_DEV, JEWELS)).outcome;
    expect(b.sim_ref).toBe(a.sim_ref);
  });

  it.each(["limiter", "backoff"])("cancels the simulator's pending %s timer without another attempt", async (wait) => {
    vi.useFakeTimers();
    try {
      const { ctx } = makeCtx();
      ctx.clock = systemClock;
      ctx.limiters = new RateLimiters(systemClock);
      if (wait === "limiter") ctx.limiters.bucket("iam").penalize();
      iam.on(SimulatePrincipalPolicyCommand).rejects(throttled());
      const stop = new AbortController();
      const plan = planSimulation(SPOKE_DEV, JEWELS);
      const pending = runSimRequests(ctx, deps, plan.account, plan.requests, stop.signal);
      await vi.advanceTimersByTimeAsync(0);
      expect(vi.getTimerCount()).toBe(1);
      stop.abort();
      expect(vi.getTimerCount()).toBe(0);
      expect(await pending).toMatchObject({ ok: false, calls: wait === "limiter" ? 0 : 1 });
      expect(iam.commandCalls(SimulatePrincipalPolicyCommand)).toHaveLength(wait === "limiter" ? 0 : 1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("answers simulator_unavailable on a denial, a throttle past its retries, a spent budget or a malformed page, and never throws", async () => {
    iam.on(SimulatePrincipalPolicyCommand).rejects(accessDenied());
    const denied = (await simulatePrincipal(makeCtx().ctx, deps, SPOKE_DEV, JEWELS)).outcome;
    expect(denied).toMatchObject({ ok: false, sim_ref: null, pairs: [] });
    expect(denied.gaps).toContain("simulator_unavailable");

    iam.reset();
    iam.on(SimulatePrincipalPolicyCommand).rejects(throttled());
    expect((await simulatePrincipal(makeCtx().ctx, deps, SPOKE_DEV, JEWELS)).outcome.ok).toBe(false);

    iam.reset();
    iam.on(SimulatePrincipalPolicyCommand).resolves(RECORDED as never);
    const spent = makeCtx({ budget: { api_calls: new ApiCallBudget(0) } }).ctx;
    expect((await simulatePrincipal(spent, deps, SPOKE_DEV, JEWELS)).outcome.ok).toBe(false);
    expect(iam.commandCalls(SimulatePrincipalPolicyCommand)).toHaveLength(0);

    iam.reset();
    iam.on(SimulatePrincipalPolicyCommand).resolves({ EvaluationResults: [{ EvalActionName: 7 } as never] });
    expect((await simulatePrincipal(makeCtx().ctx, deps, SPOKE_DEV, JEWELS)).outcome.ok).toBe(false);
  });

  it("refuses a request whose principal is not in the account it is sent from", async () => {
    const run = await runSimRequests(makeCtx().ctx, deps, HUB_ACCOUNT, [
      { principal_arn: SPOKE_DEV, actions: ["kms:Sign"], resource_arns: [KEY] },
    ]);
    expect(run.ok).toBe(false);
    expect(iam.commandCalls(SimulatePrincipalPolicyCommand)).toHaveLength(0);
  });

  it("never calls for a principal it cannot simulate", async () => {
    const { outcome } = await simulatePrincipal(
      makeCtx().ctx,
      deps,
      `arn:aws:sts::${SPOKE}:assumed-role/dev/s`,
      JEWELS,
    );
    expect(outcome).toMatchObject({ ok: false, gaps: ["principal_not_simulable"] });
    expect(iam.commandCalls(SimulatePrincipalPolicyCommand)).toHaveLength(0);
  });

  it("keeps every request inside the follow-up read's ceilings", () => {
    const many = Array.from({ length: 25 }, (_, i) =>
      jewel(`arn:aws:kms:${R}:${SPOKE}:key/k${String(i).padStart(3, "0")}`, "signing_key", SPOKE, `res-${i}`),
    );
    for (const r of planSimulation(SPOKE_DEV, many).requests) {
      expect(r.resource_arns.length).toBeLessThanOrEqual(MAX_SIM_RESOURCES);
      for (const a of r.actions) expect(JEWEL_ACTIONS.map((x) => x.action)).toContain(a);
    }
  });

  it("reads resource-specific results ahead of the action's own decision", () => {
    expect(
      pageDecisions({
        EvaluationResults: [
          {
            EvalActionName: "s3:PutBucketPolicy",
            EvalDecision: "implicitDeny",
            MissingContextValues: ["aws:SourceIp"],
            ResourceSpecificResults: [{ EvalResourceName: BUCKET, EvalResourceDecision: "allowed" }],
          },
        ],
      }),
    ).toEqual([{ action: "s3:PutBucketPolicy", resource: BUCKET, decision: "allowed", missing_context: true }]);
  });

  it("feeds the sweep's cache, from which a suspected case's radius is built with basis simulator", async () => {
    iam.on(SimulatePrincipalPolicyCommand).resolves(RECORDED as never);
    const { ctx } = makeCtx();
    const first = (await simulatePrincipal(ctx, deps, SPOKE_DEV, JEWELS)).outcome;
    const cache = sweepCachePut(EMPTY_SWEEP_CACHE, [first], first.at);
    expect(cache.entries).toHaveLength(1);
    const now = first.at;
    const b = blastRadius({ principals: [{ arn: SPOKE_DEV }], jewels: JEWELS, answers: cache.entries, now });
    expect(b.basis).toBe("simulator");
    expect(b.jewels.map((j) => [j.jewel, j.certainty])).toEqual([
      ["res-1", "allowed"],
      ["res-3", "allowed"],
    ]);
    expect(b.jewels.find((j) => j.jewel === "res-3")?.actions).toEqual(["s3:GetObject", "s3:PutBucketPolicy"]);
    expect(b.missing).toEqual(["cross_account_jewels", "missing_context", "resource_policies_not_evaluated"]);
  });
});
