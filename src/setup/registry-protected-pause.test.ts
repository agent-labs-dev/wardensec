import assert from "node:assert/strict";
import { describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { pinned } from "../../tools/pinned.js";
import { STACK_NAMES } from "../install/contract.js";
import { hashOf } from "./__fixtures__/registry-journeys.js";
import { goAccount, requestedStackName } from "./bootstrap/__fixtures__/go-account.js";
import { GO_RESUME_EXIT } from "./go.js";
import { APPROVAL_LIFETIME_MS } from "./go-output.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every goAccount builds the acts catalogue; the first build pays seconds of deploy-policy generation. Pay it at
// import so it never lands inside a test's timeout (tools/acts/index.ts builds once per process).
buildCatalogue({ release: "v1.4.2" });

/** The EKS first install up to its approved plan: the cluster administrator's access objects first, as printed. */
async function approvedEksPlan(h: ReturnType<typeof goAccount>): Promise<string> {
  const reviewed = /warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([a-f0-9]{64})/.exec(
    (await h.run({ eksAccess: true })).text.replace(/\\\n */g, ""),
  )?.[1];
  assert(reviewed);
  expect((await h.run({ eksAccess: true, sha: reviewed })).code).toBe(0);
  expect((await h.run({ eksAccess: true, sha: reviewed })).code).toBe(0);
  const waiting = await h.run({ tty: true });
  const printed =
    /Cluster administrator runs before approval:\s+(warden --root-sha256=[0-9a-f]{64} setup eks-access [^\n]+)/.exec(
      (waiting.text + waiting.errors).replace(/\\\n */g, ""),
    )?.[1];
  assert(printed);
  const [, , , , ...given] = printed.trim().split(/\s+/);
  expect((await h.run({ eksAccess: true, parameters: given })).code).toBe(0);
  expect((await h.run({ tty: true, view: "compact" })).code).toBe(0);
  expect((await h.run({ view: "full" })).code).toBe(0);
  const sha = h
    .journal()
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as { event?: string; status?: string; plan_sha256?: string })
    .filter(({ event, status }) => event === "shown" && status === "go")
    .at(-1)?.plan_sha256;
  assert(sha);
  return sha;
}

it.each(["session", "approval"] as const)(
  "offers the right EKS command when the %s expires before the gate update",
  async (expiry) => {
    let elapsed = 0;
    const h = goAccount(false, false, undefined, "eks", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      admittedEks: true,
      replayStep: (id) => (id === "A06c" ? elapsed : 0),
    });
    try {
      const sha = await approvedEksPlan(h);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const window = Number(h.estate.stacks.get(STACK_NAMES.base)?.parameters.InstallerMfaWindow);
      expect(window).toBeGreaterThan(0);
      h.setSourceTimeOffset(0);
      elapsed = (expiry === "session" ? window * 1000 : APPROVAL_LIFETIME_MS) + 347;
      const approved = { sha, installer: true, approvedBootstrap: true } as const;
      const paused = await h.run(approved);
      expect(paused.code).toBe(65);
      expect(paused.errors).not.toContain("COMMAND_FAILED");
      expect(
        h.estate.aws.calls.some(
          ({ action, input }) =>
            action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wardensec-a06c-"),
        ),
      ).toBe(false);
      const next = /^Next:\n {2}(.+)$/m.exec(paused.errors)?.[1];
      if (expiry === "approval") {
        expect(paused.errors).toContain("GO_APPROVAL_EXPIRED");
        expect(next).toMatch(pinned("setup go"));
        expect(next).not.toContain("--plan-sha");
        return;
      }
      expect(paused.errors).toContain("GO_SESSION_ENDED");
      expect(next).toMatch(pinned("setup go", ` --plan-sha ${sha}`));
      elapsed = 0;
      h.setSourceTimeOffset(0);
      const resumed = await h.run(approved);
      expect(resumed.code, resumed.errors).toBe(0);
      expect(h.appliedProtected.filter(([step]) => step === "a06c")).toHaveLength(1);
    } finally {
      h.restore();
    }
  },
  90_000,
);

// A sign-in that ends between the gate's change set and its execute: the resume adopts the acknowledged change set.
describe("A02 across a sign-in that ends before the gate's execute", () => {
  it.each(["ecs", "eks"] as const)(
    "adopts the acknowledged gate change set after the sign-in ends before its execute (%s)",
    async (hosting) => {
      const h = goAccount(false, false, undefined, hosting, [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        bootstrapProposalFaults: true,
        untokenedProposalEvents: (id) => id.includes(`:stack/${STACK_NAMES.gate}/`),
        ...(hosting === "eks" ? { admittedEks: true as const } : {}),
      });
      try {
        const sha = hosting === "ecs" ? hashOf((await h.run({ tty: true })).text) : await approvedEksPlan(h);
        const gateCall = (action: string) =>
          h.estate.aws.calls.filter(
            (c) =>
              c.action === action &&
              (action === "CreateChangeSet"
                ? requestedStackName(c.input) === STACK_NAMES.gate && c.input.ChangeSetType === "CREATE"
                : String(c.input.ChangeSetName).includes(":changeSet/wd-bootstrap-") &&
                  String(c.input.StackName).includes(`:stack/${STACK_NAMES.gate}/`)),
          );
        const expires = new Date(h.now() + 60 * 60_000).toISOString();
        const paused = await h.run({ sha, expires, endSessionAfterA02Proposal: "gate" });
        expect(paused.code, paused.errors + paused.text.slice(-1500)).toBe(65);
        expect(paused.errors).toContain("GO_SESSION_ENDED");
        expect(gateCall("CreateChangeSet")).toHaveLength(1);
        expect(gateCall("ExecuteChangeSet")).toEqual([]);
        const shell = h.estate.stacks.get(STACK_NAMES.gate);
        expect(shell?.status).toBe("REVIEW_IN_PROGRESS");
        const receipted = shell?.changeSetId;
        assert(receipted);
        const resumed = await h.run({ sha, expires: new Date(h.now() + 60 * 60_000).toISOString() });
        expect(resumed.errors).not.toContain("CFN_OUTCOME_UNKNOWN");
        expect(resumed.code, resumed.errors + resumed.text.slice(-3000)).toBe(GO_RESUME_EXIT);
        expect(gateCall("CreateChangeSet")).toHaveLength(1);
        expect(gateCall("ExecuteChangeSet").map((c) => c.input.ChangeSetName)).toEqual([receipted]);
        expect(
          h.estate.aws.calls.filter(
            (c) =>
              (c.action === "DeleteChangeSet" || c.action === "DeleteStack") &&
              String(c.input.StackName ?? c.input.ChangeSetName).includes(STACK_NAMES.gate),
          ),
        ).toEqual([]);
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.status).toBe("CREATE_COMPLETE");
        const rest = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(rest.code, rest.errors + rest.text.slice(-3000)).toBe(0);
        expect(gateCall("CreateChangeSet")).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    90_000,
  );
});
