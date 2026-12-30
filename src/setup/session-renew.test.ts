import { describe, expect, it } from "vitest";
import { inventory } from "../footprint/__fixtures__/uninstall.js";
import { forgetRoundTrips, recordRoundTrip } from "../install/network-profile.js";
import { answer, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { expiringMfaSession } from "./__fixtures__/expiring-session.js";
import type { BoundCatalogue } from "./catalogue.js";
import { type GoPort, runGo } from "./go.js";
import { GO_RESUME_EXIT, type PlanAct, type WholePlan } from "./go-plan.js";
import { setupSessionWorkLine } from "./go-summary.js";
import { actStepBudget, WINDOW_CLOSE_BUDGET_MS } from "./session-budget.js";
import {
  type BoundRun,
  freshAwsSession,
  GO_RENEW_EXIT,
  principalOf,
  removalWaitSession,
  renewAtCheckpoint,
  type SessionRenewPort,
  setupCheckpoint,
} from "./session-renew.js";
import type { UninstallPorts } from "./uninstall/execute.js";
import { type RemovalStatus, uninstallCommand } from "./uninstall/index.js";
import { uninstallGate } from "./uninstall-gate.js";
import { isInstallerUnread, UNINSTALL_INSTALLER_UNREAD } from "./uninstall-words.js";

const T0 = Date.parse("2026-12-07T10:00:00Z");
const MIN = 60_000;
const SHA = "e".repeat(64);
const RESUME = `warden setup go --plan-sha ${SHA}`;
const ACCOUNT = "123456789012";
const USER = `arn:aws:iam::${ACCOUNT}:user/jane`;
const BOUND: BoundRun = { account: ACCOUNT, partition: "aws", principal: USER, planSha: SHA };
// What a held stack step really takes on the clock: the proposal, its work and both closes with their settles.
const TYPICAL = 31 * MIN;
const STEP_ON_THE_CLOCK = MIN + TYPICAL + 2 * WINDOW_CLOSE_BUDGET_MS;

const act = (id: string, stack = true) =>
  ({
    id,
    title: id,
    does: stack ? "stack" : "check",
    committed: {},
    ...(stack ? { deploy_window: "held" } : {}),
  }) as unknown as PlanAct;

/** A two-stack approved run on one 50-minute MFA code, renewed through the one port when the next stack cannot fit. */
function twoStackRun(o: { port?: (s: ReturnType<typeof expiringMfaSession>) => SessionRenewPort } = {}) {
  const clock = { t: T0 };
  const session = expiringMfaSession({ clock, windowMs: 50 * MIN, identity: BOUND });
  const plan = { acts: [act("A00", false), act("A01", false), act("A05"), act("A06")] } as unknown as WholePlan;
  const states = new Map<string, "done" | "pending">([
    ["A00", "done"],
    ["A01", "done"],
    ["A05", "pending"],
    ["A06", "pending"],
  ]);
  const failed: string[] = [];
  const counts = { approvals: 1, runs: 0 };
  const port: GoPort = {
    catalogue: { acts: [] } as unknown as BoundCatalogue,
    states: async () => new Map(states),
    apply: (a) => {
      session.call(`start ${a.id}`);
      session.leases.add(a.id);
      clock.t += STEP_ON_THE_CLOCK;
      session.call(`end ${a.id}`);
      // A05's close is owed when it ends (its lease stays open), so the turnover must close it first.
      if (a.id !== "A05") session.leases.delete(a.id);
      states.set(a.id, "done");
      return Promise.resolve({ code: 0 });
    },
    delegate: async () => true,
    freshLine: async () => "warden setup go",
    approvedLine: RESUME,
    sessionEnded: () => {
      failed.push("SESSION ENDED");
      return 65;
    },
    renew: async (neededMs) => {
      const end = await renewAtCheckpoint(o.port?.(session) ?? session.port(), BOUND, {
        neededMs,
        now: () => clock.t,
        resume: RESUME,
        columns: 400,
      });
      if (end.state === "renewed") return "renewed";
      if (end.state === "stopped") failed.push(...end.lines);
      return end.exit;
    },
    remainingMs: () => session.end() - clock.t,
    sleep: (ms) => {
      clock.t += ms;
      return Promise.resolve();
    },
    say: () => undefined,
    fail: (lines) => failed.push(...lines),
  };
  return {
    clock,
    session,
    failed,
    counts,
    go: () => {
      counts.runs++;
      return runGo(port, plan, (a) => actStepBudget(a, TYPICAL));
    },
  };
}

describe("test 1: a two-stack run on a 50-minute MFA session renews at the checkpoint", () => {
  it("closes the held lease, renews in process, rechecks the binding and finishes both stacks", async () => {
    const run = twoStackRun();
    expect(await run.go()).toEqual({ state: "finished", done: 4 });
    expect(run.session.events).toEqual(["start A05", "end A05", "close A05", "issue", "start A06", "end A06"]);
    expect(run.session.events.filter((e) => e.startsWith("EXPIRED"))).toEqual([]);
    expect(run.session.leases.size).toBe(0);
    expect(run.failed).toEqual([]);
    expect(run.counts).toEqual({ approvals: 1, runs: 1 });
  });

  it("the plan's code count is the number of codes the run asks for", async () => {
    const run = twoStackRun();
    await run.go();
    const codes = run.session.events.filter((e) => e === "issue").length;
    const checkpoints = [act("A05"), act("A06")].map((a) => {
      const b = actStepBudget(a, TYPICAL);
      return b.workMs + b.closeMs;
    });
    const line = setupSessionWorkLine({
      checkpoints,
      now: T0,
      expiry: T0 + 50 * MIN,
      renewalMs: 50 * MIN,
      mode: "iam_user_mfa",
      freshAtStart: false,
    });
    expect(line).toContain(`This plan needs ${codes} MFA code after the approval`);
    expect(codes).toBe(1);
  });
});

it("gives a cache-clearing sign-in command or the next role refresh time", () => {
  const sso = freshAwsSession("refreshable_sso", T0, "setup profile");
  expect(sso).toContain("aws sso logout");
  expect(sso).toContain("all Identity Center profiles");
  expect(sso).toContain("aws sso login --profile 'setup profile'");
  const assumed = freshAwsSession("chained_role_1h_cap", T0 + 30 * MIN);
  expect(assumed).toContain(new Date(T0 + 15 * MIN).toISOString());
  expect(assumed).not.toContain("aws sso");
});

describe("test 5: one failure at every renewal step refuses cleanly and prints the exact same-plan command", () => {
  const cases: [string, (s: ReturnType<typeof expiringMfaSession>) => SessionRenewPort, RegExp][] = [
    ["wrong account", (s) => s.port({ account: "444455556666" }), /account 444455556666, not the approved account/],
    [
      "wrong principal",
      (s) => s.port({ principal: `arn:aws:iam::${ACCOUNT}:user/mallory` }),
      /user\/mallory, not the approved caller/,
    ],
    ["wrong digest", (s) => s.port({ planSha: "f".repeat(64) }), /not the approved plan eeeeeeee/],
    [
      "expired token",
      (s) => ({ ...s.port(), issue: async () => ({ kind: "failed" as const, why: "AWS answered ExpiredToken." }) }),
      /not issued: AWS answered ExpiredToken/,
    ],
    [
      "unknown outcome",
      (s) => ({ ...s.port(), reconcile: async () => "unknown" as const }),
      /outcome is not known yet/,
    ],
    [
      "a lease that will not close",
      (s) => ({ ...s.port(), closeLeases: async () => 1 }),
      /deploy window is still open/,
    ],
    [
      "a close that cannot be verified",
      (s) => ({ ...s.port(), closeLeases: () => Promise.reject(new Error("throttled")) }),
      /could not be verified closed/,
    ],
  ];

  it.each(cases)("%s", async (_name, port, cause) => {
    const run = twoStackRun({ port });
    const end = await run.go();
    expect(end).toEqual({ state: "stopped", code: 65 });
    const text = run.failed.join("\n");
    expect(text).toMatch(/^GO_SESSION_RENEW_REFUSED: /);
    expect(text).toMatch(cause);
    expect(text).toContain(`Next:\n  ${RESUME}`);
    expect(text).not.toMatch(/review and approve|approve the new plan|make a new plan/i);
    expect(run.session.events).not.toContain("start A06");
    expect(run.session.events).not.toContain("ISSUED WITH A LEASE OPEN");
  });

  it("a lease open at the turnover is closed before the failed issuance, so none is left open", async () => {
    const run = twoStackRun({ port: (s) => s.port({ account: "444455556666" }) });
    await run.go();
    expect(run.session.events.slice(2)).toEqual(["close A05", "issue"]);
    expect(run.session.leases.size).toBe(0);
  });

  it("a fresh sign-in that cannot carry the next step stops with the session's words, not a second approval", async () => {
    const run = twoStackRun({
      port: (s) => ({
        ...s.port(),
        issue: async () => ({ kind: "issued" as const, issuance: { ...BOUND, expiresAtMs: T0 + 40 * MIN } }),
      }),
    });
    await run.go();
    expect(run.failed.join("\n")).toMatch(
      /^GO_SESSION_ENDED: The fresh sign-in lasts 2 min; the next checkpoint needs about 38 min\./,
    );
  });

  it("compares a role by the role, not its session name", () => {
    expect(principalOf("arn:aws:sts::123456789012:assumed-role/Admin/botocore-session-1")).toBe(
      "arn:aws:sts::123456789012:assumed-role/Admin",
    );
    expect(principalOf(USER)).toBe(USER);
    const sso = `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123/jane`;
    expect(principalOf(sso)).toBe(sso);
  });
});

describe("the approved setup run's own port (dispatch)", () => {
  const stops: string[][] = [];
  const base = {
    launched: true,
    mfaDeadline: T0 + 10 * MIN,
    sourceExpiry: null,
    expires: T0 + 10 * MIN,
    bound: BOUND,
    resume: RESUME,
    columns: 200,
    now: () => T0,
    stop: (lines: readonly string[]) => stops.push([...lines]),
  };

  it("hands an IAM user's renewal to the launcher once nothing is pending", async () => {
    const closure = { pending: async () => null, unresolved: async () => [] };
    expect(await setupCheckpoint({ ...base, closure }).renew(30 * MIN)).toBe(GO_RENEW_EXIT);
  });

  it("asks for no code when a whole MFA window cannot carry the step, and says why", async () => {
    stops.length = 0;
    const checkpoint = setupCheckpoint({ ...base, mfaWindowSeconds: 3000 });
    expect(await checkpoint.renew(49 * MIN)).toBe(GO_RENEW_EXIT);
    expect(stops).toEqual([]);
    for (let i = 0; i < 5; i++) recordRoundTrip(1400);
    try {
      expect(await checkpoint.renew(53 * MIN)).toBe(65);
    } finally {
      forgetRoundTrips();
    }
    const said = stops.flat().join(" ").replace(/\s+/g, " ");
    expect(said).toMatch(
      /^GO_SESSION_ENDED: The next step needs about 53 min, and one sign-in of this kind lasts 50 min/,
    );
    expect(said).toContain("each request to this Region takes about 1.4 s from here");
    expect(said).toContain("from a machine nearer the Region");
    expect(said).toContain(RESUME);
  });

  it("re-assumes the installer when the source still covers the checkpoint", async () => {
    const role = {
      ...base,
      mfaDeadline: null,
      sourceExpiry: T0 + 50 * MIN,
      bound: { ...BOUND, principal: "arn:aws:sts::123456789012:assumed-role/Admin/jane" },
    };
    expect(await setupCheckpoint(role).renew(30 * MIN)).toBe(GO_RESUME_EXIT);
  });

  it.each([
    ["a pending window", { pending: async () => "window-key", unresolved: async () => [] }, "still open"],
    ["an unknown outcome", { pending: async () => null, unresolved: async () => [{}] }, "not known yet"],
  ])("refuses with %s and prints the resume command", async (_name, closure, words) => {
    stops.length = 0;
    expect(await setupCheckpoint({ ...base, closure }).renew(30 * MIN)).toBe(65);
    expect(stops.flat().join("\n")).toContain(words);
    expect(stops.flat().join("\n")).toContain(RESUME);
  });

  it.each([
    ["chained role", "Admin/jane", 10, 15],
    ["chained role", "Admin/jane", 50, 55],
    ["role profile", "Admin/jane", 70, 75],
    ["Identity Center", "AWSReservedSSO_Admin_0123/jane", 10, 15],
  ] as const)(
    "hands %s %s with %i minutes remaining to the launcher after settling and closing",
    async (_mode, role, left, needed) => {
      const calls: string[] = [];
      const checkpoint = setupCheckpoint({
        ...base,
        mfaDeadline: null,
        sourceExpiry: T0 + left * MIN,
        bound: { ...BOUND, principal: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}` },
        closure: {
          unresolved: () => {
            calls.push("settled");
            return Promise.resolve([]);
          },
          pending: () => {
            calls.push("closed");
            return Promise.resolve(null);
          },
        },
      });
      expect(checkpoint.covered(needed * MIN)).toBe(false);
      expect(await checkpoint.renew(needed * MIN)).toBe(GO_RENEW_EXIT);
      expect(calls).toEqual(["settled", "closed"]);
    },
  );

  it("never hands off a role with an unresolved operation or open window", async () => {
    for (const failure of ["unresolved", "pending"]) {
      const checkpoint = setupCheckpoint({
        ...base,
        mfaDeadline: null,
        sourceExpiry: T0 + 10 * MIN,
        bound: { ...BOUND, principal: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/jane` },
        closure: {
          unresolved: async () => (failure === "unresolved" ? [{}] : []),
          pending: async () => (failure === "pending" ? "window-key" : null),
        },
      });
      expect(await checkpoint.renew(15 * MIN)).toBe(65);
    }
  });

  it("leaves the stop to the session's own words without a launcher or renewable source", async () => {
    stops.length = 0;
    expect(await setupCheckpoint({ ...base, launched: false }).renew(30 * MIN)).toBe("unavailable");
    const role = {
      ...base,
      mfaDeadline: null,
      sourceExpiry: T0 + 10 * MIN,
      bound: { ...BOUND, principal: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/jane` },
    };
    expect(await setupCheckpoint({ ...role, launched: false }).renew(30 * MIN)).toBe("unavailable");
    expect(await setupCheckpoint({ ...role, expires: null, sourceExpiry: null }).renew(30 * MIN)).toBe("unavailable");
    expect(stops).toEqual([]);
  });

  it("renewAtCheckpoint itself ends a headless source in the exact same-plan command", async () => {
    const port: SessionRenewPort = {
      mode: "iam_user_mfa",
      reconcile: () => Promise.resolve("settled"),
      closeLeases: () => Promise.resolve(0),
      issue: () => Promise.resolve({ kind: "unavailable" }),
    };
    const end = await renewAtCheckpoint(port, BOUND, { neededMs: MIN, now: () => T0, resume: RESUME, columns: 400 });
    expect(end.state === "stopped" && end.lines.join("\n")).toMatch(
      /^GO_SESSION_ENDED: .*\n.*Enter a fresh MFA code when you resume[\s\S]*Next:\n {2}warden setup go --plan-sha e{64}$/,
    );
  });
});

describe("test 3: uninstall --wait over 72 hours on 60-minute MFA sessions", () => {
  function waitWorld(renewing: boolean) {
    const clock = { t: T0 };
    const effectiveAt = T0 + 72 * 60 * MIN;
    const session = expiringMfaSession({
      clock,
      windowMs: 50 * MIN,
      identity: { ...BOUND, planSha: "" },
    });
    const printed: string[] = [];
    const waitSession = removalWaitSession({
      account: ACCOUNT,
      partition: "aws",
      caller: USER,
      sessionEnds: new Date(T0 + 60 * MIN),
      mfa: { startedMs: T0, windowSeconds: 3000 },
      now: () => clock.t,
      ...(renewing
        ? {
            port: {
              ...session.port(),
              issue: async () => {
                const issued = await session.port().issue();
                return { ...issued, issuance: { ...issued.issuance, expiresAtMs: clock.t + 60 * MIN } };
              },
            },
          }
        : {}),
    });
    const run = () =>
      uninstallCommand({
        inventory: () => Promise.resolve(inventory()),
        defend: () => Promise.resolve({ on: false, live_items: 0 }),
        trail: () => Promise.resolve(undefined),
        decommission: () => Promise.resolve(false),
        wait: true,
        waitSession,
        decommissionStatus: (): Promise<RemovalStatus> => {
          session.call("status");
          return Promise.resolve(
            clock.t >= effectiveAt
              ? { state: "in_force", effective_at_ms: effectiveAt }
              : { state: "scheduled", effective_at_ms: effectiveAt },
          );
        },
        refreshInventory: () => {
          session.call("post-lock read");
          return Promise.resolve(null);
        },
        newId: () => "01JABCDEFGHJKMNPQRSTVWXYZ0",
        ask: () => Promise.resolve(inventory().install_id),
        print: (l) => printed.push(...l),
        ports: {} as UninstallPorts,
        now: () => clock.t,
        sleep: (ms) => {
          clock.t += ms;
          return Promise.resolve();
        },
      });
    return { clock, session, printed, run, effectiveAt };
  }

  it("renews through the one port before authorized calls and never calls past the 50-minute MFA age", async () => {
    const w = waitWorld(true);
    await w.run();
    const calls = w.session.events.filter((e) => e !== "issue");
    expect(calls.filter((e) => e.startsWith("EXPIRED"))).toEqual([]);
    expect(calls.at(-1)).toBe("post-lock read");
    expect(w.clock.t).toBeGreaterThanOrEqual(w.effectiveAt);
    // A fresh code roughly every 49 minutes across 72 hours, each before the call that needed it.
    const renewals = w.session.events.filter((e) => e === "issue").length;
    expect(renewals).toBeGreaterThanOrEqual(Math.floor((72 * 60) / 50));
    expect(w.printed.join("\n")).not.toContain("Sign in again and run `warden uninstall --wait`");
  });

  it("a session that cannot renew here hands back the effective time at once and exits 0", async () => {
    const w = waitWorld(false);
    const r = await w.run();
    expect(r).toEqual({ exit: 0, code: null });
    expect(w.session.events).toEqual(["status"]);
    const said = w.printed.join("\n");
    expect(said).toContain(
      "The signed removal takes effect at 2026-12-10T10:00:00Z, and your sign-in ends at 2026-12-07T10:50:00Z.",
    );
    expect(said).toContain("Run `warden uninstall` after 2026-12-10T10:00:00Z with one fresh sign-in");
    expect(said).not.toContain("Sign in again and run `warden uninstall --wait`");
    expect(w.clock.t - T0).toBeLessThan(MIN);
  });
});

describe("the uninstall's installer session honours the MFA age limit and says the age", () => {
  const creds = { accessKeyId: "ASIAEXAMPLE000000001", secretAccessKey: "s".repeat(40), sessionToken: "t".repeat(40) };
  function gate(ageMinutes: number | null, deny = false) {
    const sent: string[] = [];
    const now = T0;
    const g = uninstallGate(
      {
        credentials: creds,
        region: "eu-central-1",
        partition: "aws",
        account: ACCOUNT,
        caller: USER,
        now: () => now,
        ...(ageMinutes === null ? {} : { mfa: { startedMs: now - ageMinutes * MIN, windowSeconds: 3000 } }),
        transport: (req) => {
          sent.push(req.host.split(".")[0] ?? "");
          return Promise.resolve(
            deny
              ? xmlAnswer(
                  "<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>",
                  403,
                )
              : answer(500, "unexpected", {}),
          );
        },
      },
      "abcdefgh",
      "plan",
    );
    return { sent, credentials: () => g.authority.credentials() };
  }

  it("past the window: no AssumeRole is sent and the refusal names the age and the 50 minutes", async () => {
    const g = gate(59);
    const error = await g.credentials().catch((e: unknown) => e);
    expect(isInstallerUnread(error)).toBe(true);
    const words = (error as Error).message;
    expect(words).toContain(
      "Your MFA code is 59 minutes old; the installer accepts an MFA sign-in under 50 minutes old.",
    );
    expect(words).not.toContain("Renew your AWS sign-in");
    expect(g.sent).toEqual([]);
  });

  it("a denial while the age is known names the age, not the sign-in", async () => {
    const error = (await gate(10, true)
      .credentials()
      .catch((e: unknown) => e)) as Error;
    expect(error.message).toContain("MFA code is 10 minutes old");
    expect(error.message).not.toContain("Renew your AWS sign-in");
  });

  it("without an MFA sign-in it keeps its words", async () => {
    const error = (await gate(null, true)
      .credentials()
      .catch((e: unknown) => e)) as Error;
    expect(error.message).toBe(UNINSTALL_INSTALLER_UNREAD);
  });
});
