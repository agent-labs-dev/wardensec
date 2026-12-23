import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import {
  classifyExpiry,
  coversApprovedSession,
  expiredBetweenActs,
  formatDuration,
  freshInstallerWindowSeconds,
  headroom,
  MAX_INSTALLER_WINDOW_SECONDS,
  refreshCommand,
  setupSessionWindow,
  ssoLoginCommand,
} from "./session.js";
import { promptBudget, remainingMarginForStep } from "./session-budget.js";

// The expiry path (setup). The session will run out mid-install; what matters is that each moment gets its own true
// answer rather than one shared lie.

describe("classifyExpiry", () => {
  it("knows every spelling of an over session", () => {
    for (const code of ["ExpiredToken", "ExpiredTokenException", "RequestExpired", "TokenRefreshRequired"]) {
      expect(classifyExpiry(new AwsCallError("cloudformation", "DescribeStacks", code, 403)), code).toBe("expired");
      expect(classifyExpiry(Object.assign(new Error("x"), { name: code })), code).toBe("expired");
    }
  });

  it("does not read a deleted key as an expired session: they need different answers", () => {
    expect(classifyExpiry(new AwsCallError("sts", "GetCallerIdentity", "InvalidClientTokenId", 403))).toBe("other");
  });

  it("separates a denial, a network fault and everything else", () => {
    expect(classifyExpiry(new AwsCallError("cloudformation", "CreateChangeSet", "AccessDenied", 403))).toBe("denied");
    expect(classifyExpiry(new AwsCallError("cloudformation", "CreateChangeSet", "AccessDeniedException", 403))).toBe(
      "denied",
    );
    expect(classifyExpiry(new AwsCallError("sts", "GetCallerIdentity", "Timeout", null))).toBe("network");
    expect(classifyExpiry(Object.assign(new Error("x"), { name: "ECONNREFUSED" }))).toBe("network");
    expect(classifyExpiry(Object.assign(new Error("x"), { name: "ENOTFOUND" }))).toBe("network");
    expect(classifyExpiry(new Error("something"))).toBe("other");
    expect(classifyExpiry(undefined)).toBe("other");
  });
});

describe("formatDuration", () => {
  it("uses the unit an operator thinks in", () => {
    expect(formatDuration(0)).toBe("0 s");
    expect(formatDuration(-5000)).toBe("0 s");
    expect(formatDuration(41_000)).toBe("41 s");
    expect(formatDuration(6 * 60_000)).toBe("6 min");
    expect(formatDuration(59 * 60_000)).toBe("59 min");
    expect(formatDuration((3 * 60 + 41) * 60_000)).toBe("3 h 41 min");
  });
});

describe("headroom", () => {
  const now = Date.parse("2026-09-12T11:11:00.000Z");
  const at = (mins: number) => new Date(now + mins * 60_000);

  it("warns before the operator approves when the step does not fit in the session", () => {
    const h = headroom(at(6), 20 * 60_000, now);
    expect(h.verdict).toBe("tight");
    expect(h.sentence).toContain("about 20 min");
    expect(h.sentence).toContain("expires in 6 min");
    // A warning, not a refusal:. Nothing in the shape of this result can stop an act.
    expect(Object.keys(h)).toEqual(["remainingMs", "typicalMs", "verdict", "sentence"]);
  });

  it("is quiet when there is room", () => {
    const h = headroom(at(221), 20 * 60_000, now);
    expect(h.verdict).toBe("ample");
    expect(h.sentence).toContain("3 h 41 min");
  });

  it("says expired rather than tight once the moment has passed", () => {
    expect(headroom(at(-1), 20 * 60_000, now).verdict).toBe("expired");
    expect(headroom(at(0), 20 * 60_000, now).verdict).toBe("expired");
  });

  it("never calls a session long-lived when only its expiry is missing", () => {
    const h = headroom(null, 20 * 60_000, now, true);
    expect(h.verdict).toBe("unknown");
    expect(h.remainingMs).toBeNull();
    expect(h.sentence).not.toContain("long-lived");
    expect(h.sentence).toContain("session");
    expect(h.sentence).toContain("expiry");
  });

  it("says unknown for a credential with no expiry, and says what that means", () => {
    const h = headroom(null, 20 * 60_000, now);
    expect(h.verdict).toBe("unknown");
    expect(h.remainingMs).toBeNull();
    expect(h.sentence).toContain("long-lived key, not a session");
    expect(h.sentence).toContain("if it is stolen");
  });
});

describe("what the operator is told to run", () => {
  // `aws sso login` alone is a claim about the profile that this function was never in a position to make: it was not
  // allowed to read ~/.aws, and the command fails outright for an MFA profile or a long-lived key. Since it is the
  // only recovery instruction dispatch.ts and execute.ts print, naming one mechanism leaves those operators stuck.
  it("names the profile it was given and states both paths, because it does not know which kind it is", () => {
    const mfa = refreshCommand("example-mfa");
    expect(mfa).toContain("AWS profile example-mfa");
    expect(mfa).toContain("aws sso login --profile example-mfa");
    expect(mfa).toContain("if it is an SSO profile");
    expect(mfa).toContain("MFA or access-key step");
    const fallback = refreshCommand(null);
    expect(fallback).toContain("your default AWS profile");
    expect(fallback).toContain("aws sso login");
    expect(fallback).not.toContain("--profile");
  });

  // The one caller that may name the SSO command is the one the SDK already told: credentials.ts reaches it only from
  // a "the SSO session associated with this profile has expired" error.
  it("keeps a bare sso login command for the profile something has already said is SSO", () => {
    expect(ssoLoginCommand("example-mfa")).toBe("aws sso login --profile example-mfa");
    expect(ssoLoginCommand(null)).toBe("aws sso login");
    expect(ssoLoginCommand("Work SSO")).toBe("aws sso login --profile 'Work SSO'");
    expect(refreshCommand("warden-session")).not.toContain("warden-session");
  });

  it("says nothing is half-done, and where it resumes", () => {
    const text = expiredBetweenActs({
      expiredAt: new Date("2026-09-12T14:52:00.000Z"),
      profile: "p",
      finished: ["A07"],
      next: "A08",
    });
    expect(text).toContain("expired at 14:52");
    expect(text).toContain(
      "Nothing is half-done: A07 finished and is verified against the environment; A08 has not started",
    );
    expect(text).toContain("aws sso login --profile p");
    expect(text).toContain("resumes at A08");
  });

  it("does not claim a step finished when none had started", () => {
    const text = expiredBetweenActs({ expiredAt: null, profile: null, finished: [], next: null });
    expect(text).toContain("Nothing had started yet.");
    expect(text).not.toContain("resumes at");
  });
});

describe("the approved setup session", () => {
  const now = Date.parse("2026-11-27T10:00:00Z");
  const at = (minutes: number) => new Date(now + minutes * 60_000);

  it("adds fifteen minutes to each estimate and keeps the one-hour limit", () => {
    expect(setupSessionWindow(33)).toBe(2880);
    expect(setupSessionWindow(34)).toBe(2940);
    expect(setupSessionWindow(45)).toBe(MAX_INSTALLER_WINDOW_SECONDS);
  });

  it("covers the largest single step on a fresh install, never past one hour (R4-L1)", () => {
    // A fresh EKS estimate of 33 min gives a 48 min window, while its A10 step needs 52.4 min alone:
    // the step's length plus the handoff margin, capped at the one-hour issuer ceiling.
    expect(freshInstallerWindowSeconds(33, [52.4 * 60_000])).toBe(MAX_INSTALLER_WINDOW_SECONDS);
    expect(freshInstallerWindowSeconds(33, [20 * 60_000])).toBe(2880);
    expect(freshInstallerWindowSeconds(33, [90 * 60_000])).toBe(MAX_INSTALLER_WINDOW_SECONDS);
    expect(freshInstallerWindowSeconds(33, [])).toBe(2880);
  });

  it("is wired into the dispatch fresh window with the plan's step sizes", () => {
    // The helper only helps when its one caller sizes the fresh window from the catalogue's steps:
    // disconnecting that sizing at the caller must fail here, not just in the helper's own arithmetic.
    const dispatch = readFileSync(new URL("./dispatch.ts", import.meta.url), "utf8");
    expect(dispatch).toContain("freshInstallerWindowSeconds(estimateMinutes, stepNeeds)");
  });

  it("lets a fresh EKS A10 step fit its issuance, with no too-long checkpoint", () => {
    const now = Date.parse("2026-11-27T10:00:00Z");
    const windowSeconds = freshInstallerWindowSeconds(33, [3_142_000]);
    expect(remainingMarginForStep({ workMs: 3_142_000, closeMs: 0 }, now + windowSeconds * 1000, now)).toEqual({
      fits: true,
      neededMs: 3_142_000,
      leftMs: windowSeconds * 1000,
    });
    expect(
      promptBudget({
        mode: "iam_user_mfa",
        checkpoints: [3_142_000],
        leftMs: windowSeconds * 1000,
        issuanceMs: windowSeconds * 1000,
        freshAtStart: true,
      }).tooLongMs,
    ).toBeNull();
  });

  it("requires the installer's observed expiry through the approved deadline, including at the first write", () => {
    const w = setupSessionWindow(30);
    expect(coversApprovedSession(at(45), at(45).getTime(), now, w)).toBe(true);
    expect(coversApprovedSession(at(44), at(45).getTime(), now, w)).toBe(false);
    expect(coversApprovedSession(null, at(45).getTime(), now, w)).toBe(false);
    expect(coversApprovedSession(at(120), at(90).getTime(), now, setupSessionWindow(90))).toBe(false);
    expect(coversApprovedSession(at(60), at(46).getTime(), now, w)).toBe(false);
    expect(coversApprovedSession(at(60), now, now, w)).toBe(false);
  });
});
