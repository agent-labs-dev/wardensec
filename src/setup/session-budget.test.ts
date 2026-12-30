import { afterEach, describe, expect, it } from "vitest";
import { WINDOW_CLOSURE_SETTLEMENT_MS } from "../install/deploy-window.js";
import {
  requireSetupStackBudget,
  SetupWindowSessionEnded,
  withSetupWindowSession,
} from "../install/deploy-window-caller.js";
import { forgetRoundTrips, recordRoundTrip } from "../install/network-profile.js";
import { setupSessionWorkLine } from "./go-summary.js";
import { HELD_PLAN } from "./plan.js";
import {
  actStepBudget,
  classifySource,
  earlyRenewalMs,
  effectiveLifetime,
  INSTALLER_MFA_WINDOW_SECONDS,
  mfaAgeLine,
  planSession,
  promptBudget,
  ROLE_CHAIN_CAP_MS,
  remainingMarginForStep,
  SETUP_PROPOSAL_ESTIMATE_MS,
  SOURCE_MODES,
  sessionDisclosure,
  stepOutlastsSignIn,
  WINDOW_CLOSE_BUDGET_MS,
} from "./session-budget.js";

const NOW = Date.parse("2026-12-07T10:00:00Z");
const MIN = 60_000;
const USER = "arn:aws:iam::123456789012:user/jane";
const ROLE = "arn:aws:sts::123456789012:assumed-role/Admin/jane";
const SSO = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/jane";

it("takes a fresh role session early once past half, never by asking for a code, and never twice in a row", () => {
  const hour = { neededMs: 5 * MIN, receivedMs: 60 * MIN, leftMs: 29 * MIN, sourceLeftMs: 4 * 60 * MIN };
  expect(earlyRenewalMs(hour)).toBe(30 * MIN);
  expect(earlyRenewalMs({ ...hour, leftMs: 31 * MIN })).toBeNull();
  // A long step wants more than half.
  expect(earlyRenewalMs({ ...hour, neededMs: 40 * MIN, leftMs: 35 * MIN })).toBe(40 * MIN);
  expect(earlyRenewalMs({ ...hour, sourceLeftMs: null })).toBeNull();
  // A source that ends first cannot help.
  expect(earlyRenewalMs({ ...hour, sourceLeftMs: 29 * MIN })).toBeNull();
  // The fresh one, as the next process receives it.
  expect(earlyRenewalMs({ ...hour, leftMs: 60 * MIN })).toBeNull();
  expect(earlyRenewalMs({ ...hour, receivedMs: Infinity, leftMs: Infinity })).toBeNull();
});

describe("the source mode and its effective lifetime (S1)", () => {
  it.each([
    [USER, NOW + 60 * MIN, "iam_user_mfa"],
    [USER, null, "iam_user_mfa"],
    [SSO, NOW + 8 * 60 * MIN, "refreshable_sso"],
    [ROLE, NOW + 6 * 60 * MIN, "refreshable_role"],
    [ROLE, NOW + 55 * MIN, "chained_role_1h_cap"],
    [ROLE, null, "static_no_refresh"],
    ["arn:aws:iam::123456789012:root", null, "static_no_refresh"],
  ] as const)("%s ending %s is %s", (arn, expiresAtMs, mode) => {
    expect(classifySource({ arn, expiresAtMs, nowMs: NOW })).toBe(mode);
  });

  it("names every mode once", () => {
    expect(new Set(SOURCE_MODES).size).toBe(5);
  });

  it("an MFA session STS issues for 60 minutes is usable for the installer's 50", () => {
    const life = effectiveLifetime("iam_user_mfa", {
      arn: USER,
      expiresAtMs: NOW + 60 * MIN,
      nowMs: NOW,
      mfaStartedMs: NOW,
    });
    expect(life).toEqual({ endMs: NOW + 50 * MIN, cap: "mfa_age", issuanceMs: 50 * MIN });
    expect(INSTALLER_MFA_WINDOW_SECONDS).toBe(3000);
  });

  it("a chained role issues at most one hour", () => {
    expect(effectiveLifetime("chained_role_1h_cap", { arn: ROLE, expiresAtMs: NOW + 40 * MIN, nowMs: NOW })).toEqual({
      endMs: NOW + 40 * MIN,
      cap: "chain",
      issuanceMs: ROLE_CHAIN_CAP_MS,
    });
  });
});

describe("remainingMarginForStep: the one check before every atomic operation (S2)", () => {
  it("budgets one full close for an approved shared window and keeps the strict session boundary", () => {
    const step = actStepBudget({ id: "A08", deploy_window: HELD_PLAN }, 2 * MIN);
    const required = SETUP_PROPOSAL_ESTIMATE_MS + 2 * MIN + WINDOW_CLOSE_BUDGET_MS;
    expect(remainingMarginForStep(step, NOW + 19 * MIN, NOW)).toMatchObject({ fits: true, neededMs: required });
    expect(remainingMarginForStep(step, NOW + required, NOW).fits).toBe(false);
    expect(actStepBudget({ id: "A10", deploy_window: HELD_PLAN }, 58 * MIN).closeMs).toBe(2 * WINDOW_CLOSE_BUDGET_MS);
  });

  it("a stack step owes its proposal, its work and both window closes with their settles", () => {
    const step = actStepBudget({ id: "A06", deploy_window: "held" }, 20 * MIN);
    expect(step).toEqual({ workMs: SETUP_PROPOSAL_ESTIMATE_MS + 20 * MIN, closeMs: 2 * WINDOW_CLOSE_BUDGET_MS });
    expect(step.closeMs).toBeGreaterThanOrEqual(2 * WINDOW_CLOSURE_SETTLEMENT_MS);
    // 25 minutes left, which the typical time plus five minutes would allow, does not start it.
    expect(remainingMarginForStep(step, NOW + 25 * MIN, NOW).fits).toBe(false);
    expect(remainingMarginForStep(step, NOW + 60 * MIN, NOW)).toEqual({
      fits: true,
      neededMs: step.workMs + step.closeMs,
      leftMs: 60 * MIN,
    });
  });

  it("a step whose work and waits fit in 14 minutes starts with 14 minutes left", () => {
    const step = actStepBudget({ id: "A09" }, 10 * MIN);
    expect(remainingMarginForStep(step, NOW + 14 * MIN, NOW).fits).toBe(true);
    expect(remainingMarginForStep(step, NOW + 10 * MIN, NOW).fits).toBe(false);
  });

  it("is the check the deploy-window caller makes before each window it opens", async () => {
    const session = { deadline: NOW + WINDOW_CLOSE_BUDGET_MS + MIN, stepMs: 0, now: () => NOW, owed: () => undefined };
    await withSetupWindowSession(session, () => {
      expect(() => requireSetupStackBudget(WINDOW_CLOSE_BUDGET_MS, 30_000)).not.toThrow();
      const thrown = (() => {
        try {
          requireSetupStackBudget(WINDOW_CLOSE_BUDGET_MS, 2 * MIN);
        } catch (e) {
          return e;
        }
        return null;
      })();
      expect(thrown).toBeInstanceOf(SetupWindowSessionEnded);
      expect((thrown as SetupWindowSessionEnded).neededMs).toBe(2 * MIN + WINDOW_CLOSE_BUDGET_MS);
      return Promise.resolve();
    });
  });

  it("never fails a session with no end", () => {
    expect(remainingMarginForStep({ workMs: 10 * 60 * MIN, closeMs: 0 }, null, NOW).fits).toBe(true);
  });
});

describe("the plan states the source, the chain cap and the prompt budget before the approval (S1)", () => {
  const checkpoints = [40 * MIN, 40 * MIN, 30 * MIN];

  it("a short role session names its end in UTC, the renewal fallback and a checkpoint it cannot carry", () => {
    const s = planSession({
      arn: ROLE,
      expiresAt: new Date(NOW + 58 * MIN),
      mfaStarted: "",
      windowSeconds: 3000,
      estimateMinutes: 110,
      checkpoints: [70 * MIN],
      nowMs: NOW,
      planning: true,
      approvalMfa: false,
    });
    expect(s.mode).toBe("chained_role_1h_cap");
    const text = s.lines.join(" ");
    expect(text).toContain("role session with an hour or less left");
    expect(text).toContain("usable until 10:58 UTC: 58 min left");
    expect(text).toContain("One checkpoint needs about 70 min, longer than one sign-in of this kind lasts");
  });

  it("an IAM user's plan shows the code's spent validity and the exact number of codes", () => {
    const started = Math.floor((NOW - 20 * MIN) / 1000);
    const s = planSession({
      arn: USER,
      auth: "launcher-mfa",
      expiresAt: new Date(started * 1000 + 50 * MIN),
      mfaStarted: String(started),
      windowSeconds: 3000,
      estimateMinutes: 110,
      checkpoints,
      nowMs: NOW,
      planning: true,
      approvalMfa: false,
    });
    expect(s.renewMfa).toBe(true);
    expect(s.freshAtStart).toBe(true);
    expect(s.lines.join(" ")).toContain("an IAM user with an MFA code; the installer accepts a code for 50 minutes");
    const kept = planSession({
      arn: USER,
      auth: "launcher-mfa",
      expiresAt: new Date(started * 1000 + 50 * MIN),
      mfaStarted: String(started),
      windowSeconds: 3000,
      estimateMinutes: 20,
      checkpoints: [20 * MIN],
      nowMs: NOW,
      planning: true,
      approvalMfa: false,
    });
    expect(kept.lines).toContain("Your MFA code was entered 20 min ago: 30 of its 50 min remain.");
    const work = { checkpoints, now: NOW, expiry: null, renewalMs: 50 * MIN, mode: s.mode, freshAtStart: true };
    expect(setupSessionWorkLine(work)).toBe(
      "About 110 minutes of signed-in work. Each MFA code covers 50 min. This plan needs 3 MFA codes after the approval, asked in this terminal: one when the run starts, then one at each of 2 safe checkpoints.",
    );
    expect(setupSessionWorkLine(work, true)).toBe(
      "Of that, about 110 min needs a live AWS sign-in, 3 MFA codes of 50 min each",
    );
    expect(
      promptBudget({ mode: "iam_user_mfa", checkpoints, leftMs: null, issuanceMs: 50 * MIN, freshAtStart: true }),
    ).toEqual({
      renewals: 2,
      codes: 3,
      tooLongMs: null,
    });
  });

  it("counts renewals, never codes, for a role", () => {
    expect(promptBudget({ mode: "refreshable_role", checkpoints, leftMs: 50 * MIN, issuanceMs: 60 * MIN })).toEqual({
      renewals: 2,
      codes: 0,
      tooLongMs: null,
    });
  });

  it("says an MFA code's age against the installer's limit", () => {
    expect(mfaAgeLine(NOW - 59 * MIN, 3000, NOW)).toBe(
      "Your MFA code is 59 minutes old; the installer accepts an MFA sign-in under 50 minutes old.",
    );
    expect(mfaAgeLine(NOW - 10 * MIN, 3000, NOW)).toBe(
      "Your MFA code is 10 minutes old: 40 of the installer's 50 minutes remain.",
    );
  });
});

it("reserves just one close during bootstrap and while parked for release copy", () => {
  expect(actStepBudget({ id: "A02", deploy_window: HELD_PLAN }, 15 * MIN)).toEqual({
    workMs: 15 * MIN,
    closeMs: WINDOW_CLOSE_BUDGET_MS,
  });
  expect(actStepBudget({ id: "A03" }, MIN, true)).toEqual({ workMs: MIN, closeMs: WINDOW_CLOSE_BUDGET_MS });
  expect(actStepBudget({ id: "A03" }, MIN, false).closeMs).toBe(0);
});

it("reserves both installer connection passes only for separate windows", () => {
  const legacy = actStepBudget({ id: "A06c" }, 4 * MIN);
  expect(legacy).toEqual({ workMs: 4 * MIN + 2 * SETUP_PROPOSAL_ESTIMATE_MS, closeMs: 2 * WINDOW_CLOSE_BUDGET_MS });
  expect(remainingMarginForStep(legacy, NOW + legacy.workMs + legacy.closeMs, NOW).fits).toBe(false);
  expect(actStepBudget({ id: "A06c", deploy_window: HELD_PLAN }, 4 * MIN).closeMs).toBe(WINDOW_CLOSE_BUDGET_MS);
});

describe("a step no sign-in of its kind can carry", () => {
  afterEach(forgetRoundTrips);
  const gate = () => {
    const step = actStepBudget({ id: "A06c" }, 4 * MIN);
    return step.workMs + step.closeMs;
  };
  const measured = (ms: number) => {
    forgetRoundTrips();
    for (let i = 0; i < 5; i++) recordRoundTrip(ms);
  };

  it("says so only when a fresh one cannot, and names the network only when the network is why", () => {
    expect(stepOutlastsSignIn(gate(), 50 * MIN)).toBeNull();
    measured(900);
    expect(stepOutlastsSignIn(gate(), 50 * MIN)).toBeNull();
    measured(1500);
    expect(stepOutlastsSignIn(gate(), 50 * MIN)).toEqual({
      cause:
        "The next step needs about 57 min, and one sign-in of this kind lasts 50 min. The network is too slow for it: each request to this Region takes about 1.5 s from here.",
      remedy:
        "Resume this plan from a machine nearer the Region, or plan again with a sign-in that lasts longer, such as IAM Identity Center.",
    });
    // Past an hour no other source helps either.
    expect(stepOutlastsSignIn(70 * MIN, 50 * MIN)?.remedy).toBe("Resume this plan from a machine nearer the Region.");
    // The step's own work is too long: a nearer machine would not help.
    measured(100);
    expect(stepOutlastsSignIn(55 * MIN, 50 * MIN)).toEqual({
      cause: "The next step needs about 55 min, and one sign-in of this kind lasts 50 min.",
      remedy: "Plan again with a sign-in that lasts longer, such as IAM Identity Center.",
    });
  });

  it("says it in the plan too, before the approval", () => {
    measured(1500);
    const life = effectiveLifetime("iam_user_mfa", { arn: USER, expiresAtMs: null, nowMs: NOW, mfaStartedMs: NOW });
    const plan = (checkpoint: number) =>
      sessionDisclosure({ mode: "iam_user_mfa", life, nowMs: NOW, checkpoints: [checkpoint] }).at(-1);
    expect(plan(gate())).toBe(
      "One checkpoint needs about 57 min, longer than one sign-in of this kind lasts. The network is too slow for it: each request to this Region takes about 1.5 s from here. Use a longer-lived source or a machine nearer the Region before approving.",
    );
    forgetRoundTrips();
    expect(plan(55 * MIN)).toBe(
      "One checkpoint needs about 55 min, longer than one sign-in of this kind lasts. Sign in with a longer-lived source before approving.",
    );
  });
});
