import { describe, expect, it } from "vitest";
import { ConfigInvalidError, SecretMissingError, UsageError } from "./errors.js";
import { EXIT_WORDS, ExitCode, exitCodeForRun, tickOutcome } from "./exit.js";

describe("exit codes", () => {
  it("maps run states to the documented exit codes", () => {
    expect(exitCodeForRun({ state: "COMPLETE", self_drift: false })).toBe(0);
    expect(exitCodeForRun({ state: "PARTIAL", self_drift: false })).toBe(2);
    expect(exitCodeForRun({ state: "DEGRADED", self_drift: false })).toBe(3);
    expect(exitCodeForRun({ state: "FAILED", self_drift: false })).toBe(1);
    expect(exitCodeForRun({ state: "FAILED_POST", self_drift: false })).toBe(1);
  });

  // The subject changed: 70 waits on no post. A run that ends carrying drift exits 70 whatever was delivered.
  it("returns 70 for drift on COMPLETE, PARTIAL and DEGRADED, but not for a failed run", () => {
    expect(exitCodeForRun({ state: "COMPLETE", self_drift: true })).toBe(70);
    expect(exitCodeForRun({ state: "PARTIAL", self_drift: true })).toBe(70);
    expect(exitCodeForRun({ state: "DEGRADED", self_drift: true })).toBe(70);
    expect(exitCodeForRun({ state: "FAILED", self_drift: true })).toBe(1);
    expect(exitCodeForRun({ state: "FAILED_POST", self_drift: true })).toBe(1);
  });

  it("covers every state by drift with exactly the codes 0, 1, 2, 3 and 70", () => {
    const states = ["COMPLETE", "PARTIAL", "DEGRADED", "FAILED", "FAILED_POST"] as const;
    const codes = new Set(
      states.flatMap((state) => [false, true].map((d) => exitCodeForRun({ state, self_drift: d }))),
    );
    expect([...codes].sort((a, b) => a - b)).toEqual([0, 1, 2, 3, 70]);
  });

  it("merges a tick's two sweeps: a full failure is 1, then drift in either sweep is 70", () => {
    const o = (state: "COMPLETE" | "PARTIAL" | "FAILED", self_drift = false) => ({ state, self_drift });
    expect(exitCodeForRun(tickOutcome(o("PARTIAL"), o("COMPLETE", true)))).toBe(70);
    expect(exitCodeForRun(tickOutcome(o("PARTIAL", true), o("COMPLETE")))).toBe(70);
    expect(exitCodeForRun(tickOutcome(o("FAILED"), o("COMPLETE", true)))).toBe(1);
    expect(exitCodeForRun(tickOutcome(o("COMPLETE"), o("PARTIAL")))).toBe(2);
    expect(exitCodeForRun(tickOutcome(o("PARTIAL"), o("FAILED")))).toBe(2);
    expect(exitCodeForRun(tickOutcome(o("PARTIAL"), undefined))).toBe(2);
  });

  it("gives every error class its exit code", () => {
    expect(new UsageError("x").exitCode).toBe(ExitCode.USAGE);
    expect(new SecretMissingError("/var/run/secrets/wardensec/external_id").exitCode).toBe(64);
    const invalid = new ConfigInvalidError("CONFIG_INVALID", "config.yaml", [{ path: "state.bucket", message: "bad" }]);
    expect(invalid.exitCode).toBe(65);
    expect(invalid.message).toContain("state.bucket: bad");
  });

  it("describes exit 2, 64 and 65 accurately for every path that returns them", () => {
    expect(EXIT_WORDS[ExitCode.PARTIAL]).toContain("deployment");
    expect(EXIT_WORDS[ExitCode.PARTIAL]).toContain("verification");
    expect(EXIT_WORDS[ExitCode.PARTIAL]).toContain("approval");
    expect(EXIT_WORDS[ExitCode.USAGE]).toContain("before the command started");
    expect(EXIT_WORDS[ExitCode.CONFIG_INVALID]).toContain("session for this command");
  });
});
