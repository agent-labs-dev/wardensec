import { describe, expect, it } from "vitest";
import { GUARDDUTY_HERE, guardDutyKind, hereEvidence, isGuardDutyType } from "./here.js";

// the closed list of post-exploitation evidence.

describe("exploited = here evidence", () => {
  it("takes code running, backdoor, command and control, mining and runtime privilege escalation", () => {
    expect(guardDutyKind("Backdoor:EC2/C&CActivity.B!DNS")).toBe("remote_execution");
    expect(guardDutyKind("CryptoCurrency:EC2/BitcoinTool.B!DNS")).toBe("remote_execution");
    expect(guardDutyKind("Execution:Runtime/NewBinaryExecuted")).toBe("remote_execution");
    expect(guardDutyKind("Impact:Runtime/CryptoMinerExecuted")).toBe("remote_execution");
    expect(guardDutyKind("PrivilegeEscalation:Runtime/ContainerMountsHostDirectory")).toBe("privilege_escalation");
  });

  it("never takes Recon, brute force, Discovery, Policy or anything else", () => {
    for (const t of [
      "Recon:EC2/PortProbeUnprotectedPort",
      "UnauthorizedAccess:EC2/SSHBruteForce",
      "Discovery:Kubernetes/SuccessfulAnonymousAccess",
      "Policy:Kubernetes/ExposedDashboard",
      "Stealth:IAMUser/CloudTrailLoggingDisabled",
      "Execution:Kubernetes/ExecInKubeSystemPod",
      "Backdoor",
      "Backdoor:",
      "backdoor:EC2/x",
      "Backdoor:EC2/x y",
    ]) {
      expect(guardDutyKind(t)).toBeNull();
    }
    expect(isGuardDutyType("Backdoor:EC2/C&CActivity.B!DNS")).toBe(true);
    for (const [prefix] of GUARDDUTY_HERE) expect(prefix.endsWith(":") || prefix.includes("/")).toBe(true);
  });

  it("counts only evidence dated after the version first ran, fitted to the attack vector", () => {
    const before = { source: "guardduty" as const, type: "Backdoor:EC2/C&CActivity.B", at: "2026-02-01T00:00:00Z" };
    const after = { ...before, at: "2026-03-02T00:00:00Z" };
    const esc = {
      source: "guardduty" as const,
      type: "PrivilegeEscalation:Runtime/RuncContainerEscape",
      at: "2026-03-02T00:00:00Z",
    };
    const since = "2026-03-01T00:00:00Z";
    expect(hereEvidence([before], since, "N")).toEqual([]);
    expect(hereEvidence([after], since, "N")).toEqual([after]);
    expect(hereEvidence([after], since, "A")).toEqual([after]);
    // Remote-execution evidence does not fit a local flaw; privilege escalation fits any vector.
    expect(hereEvidence([after], since, "L")).toEqual([]);
    expect(hereEvidence([esc], since, "L")).toEqual([esc]);
    expect(hereEvidence([after], undefined, "N")).toEqual([]);
  });

  it("an exec from inside the workload's baseline is not evidence; one from outside is", () => {
    const dev = { source: "exec" as const, principal_in_baseline: true, at: "2026-03-02T00:00:00Z" };
    const stranger = { source: "exec" as const, principal_in_baseline: false, at: "2026-03-02T00:00:00Z" };
    expect(hereEvidence([dev], "2026-03-01T00:00:00Z", "N")).toEqual([]);
    expect(hereEvidence([stranger], "2026-03-01T00:00:00Z", "N")).toEqual([stranger]);
  });
});
