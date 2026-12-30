import { describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { goAccount } from "./bootstrap/__fixtures__/go-account.js";
import { GO_RESUME_EXIT } from "./go.js";

// A plan is reviewed in one place and approved in another: the train, then the office. Each run measures its own
// distance from the Region, and none of it may change what the person approved.

const network = vi.hoisted(() => ({ roundTripMs: null as number | null }));
vi.mock("../install/network-profile.js", async (original) => ({
  ...(await original<typeof import("../install/network-profile.js")>()),
  networkRoundTripMs: () => network.roundTripMs,
}));
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The first build of the catalogue takes seconds. Pay it at import, outside every test's timeout.
buildCatalogue({ release: "v1.4.2" });

const minutes = (text: string) => {
  const found = /Allow about (?:(\d+) h )?(\d+) min/.exec(text);
  if (!found) throw new Error("The plan shows no time.");
  return Number(found[1] ?? 0) * 60 + Number(found[2]);
};

describe.each(["ecs", "eks"] as const)("an approval of an %s install", (hosting) => {
  /** An EKS plan binds the cluster administrator's access objects, so they exist before it is drawn. */
  async function account() {
    if (hosting === "ecs") return goAccount(false);
    const h = goAccount(false, false, undefined, hosting, [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      admittedEks: true,
      peerEdge: true,
    });
    const found = (text: string, pattern: RegExp) => pattern.exec(text.replace(/\\\n */g, ""))?.[1] ?? "";
    const access = await h.run({ eksAccess: true });
    const sha = found(access.text, /setup eks-access --plan-sha ([a-f0-9]{64})/);
    for (let i = 0; i < 2; i++) expect((await h.run({ eksAccess: true, sha })).code).toBe(0);
    const waiting = await h.run({ tty: true });
    const command = found(
      waiting.text + waiting.errors,
      /Cluster administrator runs before approval:\s+(warden --root-sha256=[0-9a-f]{64} setup eks-access [^\n]+)/,
    );
    const seeded = await h.run({ eksAccess: true, parameters: command.trim().split(/\s+/).slice(4) });
    expect(seeded.code, seeded.errors).toBe(0);
    return h;
  }
  async function review(h: ReturnType<typeof goAccount>, roundTripMs: number | null) {
    network.roundTripMs = roundTripMs;
    const shown = await h.run({ tty: true });
    const sha = /--plan-sha ([0-9a-f]{64})/.exec(shown.text)?.[1];
    if (!sha) throw new Error(`No plan to approve: ${shown.errors}`);
    const window = /InstallerMfaWindow +(?:=|<-)\s+(\d+)/.exec(shown.text)?.[1];
    return { sha, window, minutes: minutes(shown.text) };
  }

  it("hashes one plan and one MFA window on every network, and shows each network's own time", async () => {
    const h = await account();
    try {
      const near = await review(h, null);
      expect(near.window).toBe(hosting === "ecs" ? "3240" : "2880");
      for (const roundTripMs of [40, 270, 600, 1500])
        expect(await review(h, roundTripMs), `${roundTripMs} ms`).toMatchObject({ sha: near.sha, window: near.window });
      expect((await review(h, 1500)).minutes).toBeGreaterThan(near.minutes);
    } finally {
      h.restore();
    }
  });

  it.each([
    [40, 40],
    [40, 270],
    [40, 600],
    [270, 600],
    [600, 1500],
    [1500, 600],
    [null, 1500],
  ])("reviewed at %s ms, runs at %s ms", async (reviewed, approved) => {
    const h = await account();
    try {
      const { sha } = await review(h, reviewed);
      network.roundTripMs = approved;
      const run = await h.run({ sha });
      expect(run.errors).not.toContain("The plan changed since that hash was taken");
      expect(run.code, run.errors).toBe(GO_RESUME_EXIT);
    } finally {
      h.restore();
    }
  });
});
