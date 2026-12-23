import { describe, expect, it } from "vitest";
import type { ReadOnlyAws } from "../../install/checks/types.js";
import type { ReleaseDirPort } from "../a03.js";
import type { SetupAws } from "../aws.js";
import { handoffEntry } from "./handoff-entry.js";

// `warden handoff org` hands an organization admin what the org tree applies: guards that name Warden's EKS roles. On
// ECS hosting those guards do not cover the tasks (they name no ECS role, and they would refuse the tasks' reads of
// their config objects), so ECS is one account in this release and the hand-off finishes without reading the ledger or writing a bundle.

const ACCOUNT = "111122223333";

function deps(hosting: string | null, orgId?: string) {
  const written: string[] = [];
  const calls: string[] = [];
  const call = async (service: string, action: string, _input: unknown, output: { parse: (v: unknown) => unknown }) => {
    calls.push(action);
    await Promise.resolve();
    if (service === "organizations" && action === "DescribeOrganization")
      return output.parse({ Organization: { Id: "o-abcdefghij" } });
    if (service === "cloudformation" && action === "DescribeStacks")
      return output.parse({
        Stacks: [
          {
            StackName: "wardensec-hub",
            StackId: `arn:aws:cloudformation:us-east-1:${ACCOUNT}:stack/wardensec-hub/0f0e`,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date("2026-11-19T00:00:00Z"),
            Parameters: [
              ...(hosting === null ? [] : [{ ParameterKey: "Hosting", ParameterValue: hosting }]),
              ...(orgId === undefined ? [] : [{ ParameterKey: "OrgId", ParameterValue: orgId }]),
            ],
            Outputs: [],
          },
        ],
      });
    throw new Error(`unexpected ${service}:${action}`);
  };
  const release = { bytes: { text: new Uint8Array([1]), sigs: [], indexes: [] } } as unknown as ReleaseDirPort;
  return {
    calls,
    written,
    d: {
      aws: { call } as unknown as SetupAws,
      readOnly: { call } as unknown as ReadOnlyAws,
      ledger: () => Promise.reject(new Error("unavailable")),
      releaseDir: release,
      trust: { read: () => null, list: () => [] },
      trustDir: "/trust",
      outDir: "/out",
      writeBytes: (path: string) => void written.push(path),
    },
  };
}

describe("warden handoff org on ECS hosting", () => {
  it("declines ECS before organization discovery, ledger access or bundle creation", async () => {
    const { d, written, calls } = deps("ecs");
    const r = await handoffEntry(d);
    expect(r.ok).toBe(false);
    expect(r.lines.join(" ")).toMatch(/EKS only.*ECS/);
    expect(written).toEqual([]);
    expect(calls).toEqual(["DescribeStacks"]);
  });

  it("returns success for single-account EKS without calling the ledger", async () => {
    expect(
      await handoffEntry({
        ...deps("eks", "").d,
        ledger: () => {
          throw new Error("must not read");
        },
      }),
    ).toEqual({ ok: true, lines: ["An organization hand-off is not needed for a single-account install."] });
  });

  it("goes on for an EKS hub, and for a hub that names no hosting", async () => {
    for (const hosting of ["eks", null]) {
      const r = await handoffEntry(deps(hosting).d);
      expect(r.lines.join("\n"), String(hosting)).not.toContain("ECS hosting");
      // It reaches the ledger read, which this hub names no bucket for.
      expect(r.lines.join("\n"), String(hosting)).toContain("The ledger could not be read");
    }
  });
});
